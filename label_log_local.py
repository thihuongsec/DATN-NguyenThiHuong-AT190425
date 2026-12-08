#!/usr/bin/env python3
"""Elasticsearch log-labeling entry point using local Ollama inference.

Shared Elasticsearch and sanitization code lives in label_log_common.py;
SOC correlation policies live in label_log_policy_local.py.
"""

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
from label_log_policy_local import (
    add_attack_chain_context, add_auth_correlation_context, add_recon_correlation_context,
    annotate_rule_hints, hard_rule_for_log,
)
from label_log_common import (
    LABELS, NOISY_PREFIXES, POLICY_VERSION, POLL_INTERVAL_SECONDS, RESULTS_DIR,
    START_TIME, TARGET_INDEX, ALLOWED_DATASETS, auth_source_status,
    bulk_index_results, chunk, ensure_target_index, fetch_labeled_source_keys,
    fetch_logs_paginated, load_ip_mapping, save_ip_mapping,
    slim_log as _slim_log, source_ip_scope,
)

# ====== Ollama backend configuration ======

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/generate")
LLM_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5:3b-instruct")
OLLAMA_TIMEOUT = 600
OLLAMA_KEEP_ALIVE = os.environ.get("OLLAMA_KEEP_ALIVE", "10m")

LOCAL_NOISY_PREFIXES = NOISY_PREFIXES + ("log.file.",)


def slim_log(source, ip_mapping):
    return _slim_log(source, ip_mapping, LOCAL_NOISY_PREFIXES)

SYSTEM_PROMPT = f"""SOC analyst. Gan dung 1 nhan/log: {", ".join(LABELS)}.
Normal=benign; Reconnaissance=do tham/quet; Bruteforce=doan/dung thu mat khau; WebAttack=SQL/command injection; ReverseShell=reverse/bind shell; PrivEsc=leo thang dac quyen; PowerShellAttack=PowerShell doc hai, malware, LSASS/credential dumping.

Xet ca log va context, khong chi tu khoa. Rule/threshold/allowlist/rule_hints la goi y, khong ep nhan hay confidence. Gia dinh attacker co the noi bo: IP private, cung subnet, host.ip hoac allowlist khong chung minh benign; IP rieng le cung khong chung minh attack. Dung IP de lien ket, khong coi la danh tinh chac chan (NAT/VPN/DHCP).
Tuong quan source+host+user/service+time, process/session va chuoi recon -> auth/access -> execution/pivot -> ReverseShell/PrivEsc/PowerShell trong attack_chain_30m. Neu IP doi, chi noi su kien khi co identity/process/session/command/target/time chung. confirmed tang tin cay, candidate yeu hon; context vang mat khong dong nghia Normal.
Nguong chi tham khao: 5 auth failures/10m cung host/source/user; 10 port/5m; 8 path 404 hoac 4 path nhay cam. Duoi nguong van co the attack neu payload/command/chuoi ro. Mot failure, success, 404, UFW BLOCK, event code, sudo/bash/execve rieng le chua du. SQL/cURL/maintenance hop le la Normal.

Vi du (3):
`GET /index.php?id=1' OR '1'='1` -> WebAttack.
5 SSH failures cung source/user/host trong 10m -> Bruteforce; 1 failure la candidate, confidence thap.
`powershell.exe -ExecutionPolicy Bypass -enc ...` voi script dang ngo -> PowerShellAttack.

Confidence 0-1 la uoc luong chu quan, khong phai accuracy hieu chuan. Reasoning toi da 8 tu. Tra JSON compact mot dong, dung mot ket qua moi idx, khong markdown; key ngan: {{"r":[{{"i":0,"l":"{LABELS[0]}","c":0.9,"why":"ly do"}}]}}.
Input la danh sach {{"i":n,"d":{{...}}}}."""


# ---------- Model adapter ----------


def call_llm_batch(batch_logs):
    """Gui mot lo log cho Ollama, nhan ve list ket qua {idx, label, confidence, reasoning}."""
    for log in batch_logs:
        match = hard_rule_for_log(log)
        if match:
            label, rule, reason = match
            log.setdefault("policy_context", {}).setdefault("rule_hints", []).append({
                "label": label,
                "rule": rule,
                "reason": reason,
            })
    user_payload = [{"i": i, "d": log} for i, log in enumerate(batch_logs)]
    full_prompt = (
        SYSTEM_PROMPT
        + "\n\nDu lieu dau vao:\n"
        + json.dumps(user_payload, ensure_ascii=False, separators=(",", ":"))
    )

    try:
        resp = requests.post(
            OLLAMA_URL,
            json={
                "model": LLM_MODEL,
                "prompt": full_prompt,
                "stream": False,
                "format": "json",
                "keep_alive": OLLAMA_KEEP_ALIVE,
                "options": {
                    "temperature": 0.1,
                    "num_ctx": 8192,
                    "num_predict": max(128, len(batch_logs) * 48),
                },
            },
            timeout=(10, OLLAMA_TIMEOUT),
        )
    except requests.exceptions.Timeout as exc:
        if len(batch_logs) == 1:
            raise RuntimeError(
                f"Ollama khong tra loi trong {OLLAMA_TIMEOUT}s cho 1 log. "
                "Thu model nho hon (vd qwen2.5:1.5b), kiem tra RAM/VRAM, "
                "hoac tang --ollama-timeout."
            ) from exc
        middle = len(batch_logs) // 2
        print(
            f"  Ollama qua cham voi {len(batch_logs)} log; tu tach thanh "
            f"{middle} va {len(batch_logs) - middle} log de thu lai.",
            file=sys.stderr,
        )
        return call_llm_batch(batch_logs[:middle]) + call_llm_batch(batch_logs[middle:])
    resp.raise_for_status()
    raw_text = resp.json().get("response", "").strip()

    try:
        parsed = json.loads(raw_text)
        results = parsed.get("r", parsed.get("results", []))
    except json.JSONDecodeError:
        print("  !! Loi parse JSON tu model, dung du lieu rong cho lo nay.", file=sys.stderr)
        results = []

    by_idx = {
        r.get("i", r.get("idx")): r
        for r in results
        if isinstance(r, dict) and ("i" in r or "idx" in r)
    }
    final = []
    for i in range(len(batch_logs)):
        r = by_idx.get(i)
        if not r or r.get("l", r.get("label")) not in LABELS:
            raise RuntimeError(
                f"Model tra ket qua thieu/khong hop le cho log idx={i}; dung lo nay de tranh ghi nhan sai."
            )
        confidence = r.get("c", r.get("confidence"))
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or not 0 <= confidence <= 1
        ):
            raise RuntimeError(
                f"Model tra confidence khong hop le cho log idx={i}; confidence phai la so tu 0 den 1."
            )
        final.append({
            "idx": i,
            "label": r.get("l", r.get("label")),
            "confidence": float(confidence),
            "reasoning": r.get("why", r.get("reasoning", "")),
        })
    return annotate_rule_hints(batch_logs, final)




# ---------- Ghi ket qua vao Elasticsearch de xem tren Discover ----------





# ---------- Che do do do on dinh ----------

def run_consistency_check(log_dict, repeat):
    from collections import Counter
    results = []
    for i in range(repeat):
        r = call_llm_batch([log_dict])[0]
        results.append(r["label"])
        print(f"  Lan {i + 1}/{repeat}: {r['label']}")
        time.sleep(0.2)

    counts = Counter(results)
    most_common_label, most_common_count = counts.most_common(1)[0]
    agreement = most_common_count / repeat

    print("\n=== KET QUA DO DO ON DINH ===")
    for label, count in counts.most_common():
        print(f"  {label}: {count}/{repeat} lan")
    print(f"Ty le dong thuan: {agreement:.0%}")
    if agreement < 0.8:
        print("CANH BAO: do on dinh duoi 80%% — can xem xet fine-tune hoac sua prompt.")
    else:
        print("On dinh tot — few-shot prompting co the da du dung.")


# ---------- Main ----------

def run_cycle(args, ip_mapping, processed_keys):
    labeled_by_index, previously_labeled_ids = fetch_labeled_source_keys(args.since)
    for source_index, source_ids in labeled_by_index.items():
        processed_keys.update((source_index, source_id) for source_id in source_ids)
    excluded_by_index = {}
    for source_index, source_id in processed_keys:
        excluded_by_index.setdefault(source_index, set()).add(source_id)
    print(f"Dang tim toi da {args.max_logs} log chua gan nhan tu {args.since}...")
    hits = fetch_logs_paginated(
        args.host, args.since, args.max_logs,
        excluded_keys=excluded_by_index,
        excluded_ids=previously_labeled_ids,
    )
    if not hits:
        print("Chua co log moi chua gan nhan.")
        return
    print(f"Lay duoc {len(hits)} log chua gan nhan.")

    if args.repeat > 0:
        source = hits[0]["_source"]
        first_log = slim_log(source, ip_mapping)
        print(f"\n=== CHE DO KIEM TRA DO ON DINH (model={LLM_MODEL}, repeat={args.repeat}) ===")
        print(f"Log test:\n{json.dumps(first_log, ensure_ascii=False, indent=2)[:500]}\n")
        run_consistency_check(first_log, args.repeat)
        save_ip_mapping(ip_mapping)
        return

    full_batch_count = len(hits) // args.batch_size
    if full_batch_count == 0:
        print(f"Moi co {len(hits)}/{args.batch_size} log; cho them log truoc khi goi model.")
        return
    process_count = full_batch_count * args.batch_size
    if process_count < len(hits):
        print(f"Tam giu lai {len(hits) - process_count} log chua du mot lo {args.batch_size}.")
    hits = hits[:process_count]
    print(f"Chia thanh lo {args.batch_size} log/lan goi model {LLM_MODEL}.")

    slim_logs = []
    meta = []
    for h in hits:
        source = h["_source"]
        model_log = slim_log(source, ip_mapping)
        source_status = auth_source_status(source)
        source_scope = source_ip_scope(source)
        if source_scope != "unknown":
            model_log.setdefault("policy_context", {})["source_ip_scope"] = source_scope
        if source_status is not None:
            model_log.setdefault("policy_context", {})["auth_source_status"] = source_status
        model_log["@timestamp"] = source.get("@timestamp")
        model_log["host.name"] = source.get("host", {}).get("name")
        model_log["data_stream.dataset"] = source.get("data_stream", {}).get("dataset")
        if source.get("event", {}).get("code") is not None:
            model_log["event.code"] = str(source["event"]["code"])
        slim_logs.append(model_log)
        meta.append({
            "log_id": h["_id"],
            "source_index": h["_index"],
            "timestamp": source.get("@timestamp"),
            "host": source.get("host", {}).get("name"),
            "dataset": source.get("data_stream", {}).get("dataset"),
            "event_code": source.get("event", {}).get("code"),
            "source_log_path": source.get("log", {}).get("file", {}).get("path"),
        })

    add_auth_correlation_context(slim_logs)
    add_recon_correlation_context(slim_logs)
    add_attack_chain_context(slim_logs)

    all_records = []
    batches = list(chunk(list(zip(slim_logs, meta)), args.batch_size))

    for b_idx, batch in enumerate(batches):
        batch_logs = [x[0] for x in batch]
        batch_meta = [x[1] for x in batch]
        print(f"Lo {b_idx + 1}/{len(batches)} ({len(batch_logs)} log) -> dang goi model local...")

        results = call_llm_batch(batch_logs)

        for r, m, raw_slim in zip(results, batch_meta, batch_logs):
            record = {
                "@timestamp": m["timestamp"],
                "source_log_id": m["log_id"],
                "source_log_index": m["source_index"],
                "host": {"name": m["host"]},
                "dataset": m["dataset"],
                "source_event_code": str(m["event_code"]) if m["event_code"] is not None else None,
                "source_log_path": m["source_log_path"],
                "label": r["label"],
                "confidence": r.get("confidence"),
                "reasoning": r.get("reasoning", ""),
                "rule_label_hint": r.get("rule_label_hint"),
                "policy_rule": r.get("policy_rule"),
                "correlation_context": raw_slim.get("policy_context", {}),
                "classification_policy": POLICY_VERSION,
                "model_source": f"local:{LLM_MODEL}",
                "masked_log": raw_slim,
            }
            all_records.append(record)

    save_ip_mapping(ip_mapping)

    run_stamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
    if args.out:
        out_base = Path(args.out)
        out_name = f"{out_base.stem}_{run_stamp}{out_base.suffix or '.json'}"
    else:
        out_name = f"labeled_local_{run_stamp}.json"
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = RESULTS_DIR / out_name
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(all_records, f, ensure_ascii=False, indent=2)
    print(f"\nDa ghi {len(all_records)} ban ghi vao file: {out_path}")

    if not args.no_es_write:
        print(f"Dang day ket qua vao Elasticsearch index '{TARGET_INDEX}'...")
        ensure_target_index()
        bulk_index_results(all_records)
        print("Da ghi xong. Vao Kibana Discover, data view 'ai-labeled-logs*' de xem field 'label'.")

    print("\n=== THONG KE NHAN ===")
    counts = {}
    for r in all_records:
        counts[r["label"]] = counts.get(r["label"], 0) + 1
    for label, count in sorted(counts.items(), key=lambda x: -x[1]):
        print(f"  {label}: {count}")

    processed_keys.update((h["_index"], h["_id"]) for h in hits)



def main():
    global LLM_MODEL, OLLAMA_TIMEOUT, OLLAMA_KEEP_ALIVE
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")

    parser = argparse.ArgumentParser(description="Pipeline gan nhan log ELK bang LLM local (Ollama)")
    parser.add_argument("--host", default=None, help="Loc theo host.name (bo qua neu can tuong quan nhieu may)")
    parser.add_argument("--since", default=START_TIME, help=f"Tu thoi diem UTC (ISO8601; mac dinh {START_TIME})")
    parser.add_argument("--max-logs", type=int, default=30, help="So log chua gan nhan toi da moi vong poll")
    parser.add_argument("--poll-interval", type=int, default=POLL_INTERVAL_SECONDS, help="So giay cho giua cac vong poll")
    parser.add_argument("--once", action="store_true", help="Chay mot vong roi thoat")
    parser.add_argument("--batch-size", type=int, default=20, help="So log moi request; chi xu ly cac lo day du")
    parser.add_argument("--ollama-timeout", type=int, default=600, help="Thoi gian cho Ollama moi request (giay)")
    parser.add_argument("--ollama-keep-alive", default=OLLAMA_KEEP_ALIVE, help="Thoi gian giu model trong RAM/VRAM (vd 10m, 1h, 0)")
    parser.add_argument("--model", default=LLM_MODEL, help="Ten model Ollama")
    parser.add_argument("--out", default=None, help="Ten file JSON output")
    parser.add_argument("--no-es-write", action="store_true", help="Khong ghi ket qua vao Elasticsearch")
    parser.add_argument("--repeat", type=int, default=0, help="Bat che do kiem tra do on dinh N lan")
    args = parser.parse_args()

    LLM_MODEL = args.model
    OLLAMA_TIMEOUT = args.ollama_timeout
    OLLAMA_KEEP_ALIVE = args.ollama_keep_alive

    if args.max_logs < 1:
        parser.error("--max-logs phai lon hon 0")
    if args.batch_size < 1:
        parser.error("--batch-size phai lon hon 0")
    if args.max_logs < args.batch_size:
        parser.error("--max-logs phai bang hoac lon hon --batch-size")
    if args.ollama_timeout < 1:
        parser.error("--ollama-timeout phai lon hon 0")

    if args.poll_interval < 1:
        parser.error("--poll-interval phai lon hon 0")

    ip_mapping = load_ip_mapping()
    processed_keys = set()
    print(f"Chi lay dataset: {', '.join(ALLOWED_DATASETS)} (bo qua Fleet Server).")
    print(f"Poll moi {args.poll_interval}s; toi da {args.max_logs} log/vong. Nhan Ctrl+C de dung.")
    single_run = args.once or args.repeat > 0
    while True:
        try:
            run_cycle(args, ip_mapping, processed_keys)
        except KeyboardInterrupt:
            print("Da dung poll.")
            break
        except (requests.exceptions.RequestException, RuntimeError) as exc:
            print(f"LOI trong vong poll: {exc}", file=sys.stderr)
        if single_run:
            break
        print(f"Cho {args.poll_interval}s truoc khi tim log moi...")
        try:
            time.sleep(args.poll_interval)
        except KeyboardInterrupt:
            print("Da dung poll.")
            break


if __name__ == "__main__":
    try:
        main()
    except (requests.exceptions.RequestException, RuntimeError) as exc:
        print(f"LOI: {exc}", file=sys.stderr)
        sys.exit(1)
