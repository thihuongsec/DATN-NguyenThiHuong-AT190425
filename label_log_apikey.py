#!/usr/bin/env python3
"""Elasticsearch log-labeling entry point using the Responses API.

Shared Elasticsearch and sanitization code lives in label_log_common.py;
SOC correlation policies live in label_log_policy_api.py.
"""

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
from label_log_policy_api import (
    add_attack_chain_context, add_auth_correlation_context, add_recon_correlation_context,
    annotate_rule_hints, hard_rule_for_log, PRIVESC_RE, REVERSE_SHELL_RE,
)
from label_log_common import (
    LABELS, POLICY_VERSION, POLL_INTERVAL_SECONDS, RESULTS_DIR,
    START_TIME, TARGET_INDEX, ALLOWED_DATASETS, auth_source_status,
    bulk_index_results, chunk, ensure_target_index, fetch_labeled_source_keys,
    fetch_logs_paginated, flatten, load_ip_mapping, save_ip_mapping, slim_log,
    source_ip_scope,
)

# ====== CAU HINH — sua lai cho dung moi truong cua ban ======

OPENAI_RESPONSES_URL = "https://api.openai.com/v1/responses"
LLM_MODEL = "gpt-6-luna"
LLM_API_KEY = os.environ.get("OPENAI_API_KEY") or os.environ.get("LLM_API_KEY")

CLASSIFICATION_INSTRUCTIONS = f"""SOC analyst. Gan dung 1 nhan/log: {", ".join(LABELS)}.
Normal=benign; Reconnaissance=do tham/quet; Bruteforce=doan/dung thu mat khau; WebAttack=SQL/command injection; ReverseShell=reverse/bind shell; PrivEsc=leo thang dac quyen; PowerShellAttack=PowerShell doc hai, malware, LSASS/credential dumping.

Xet ca log va context, khong chi tu khoa. Rule/threshold/rule_hints la goi y, khong ep nhan hay confidence. Gia dinh attacker co the noi bo: IP private, cung subnet, host.ip hoac allowlist khong chung minh benign; IP rieng le cung khong chung minh attack. Dung IP de lien ket, khong coi la danh tinh chac chan (NAT/VPN/DHCP).
Tuong quan source+host+user/service+time, process/session va chuoi recon -> auth/access -> execution/pivot -> ReverseShell/PrivEsc/PowerShell trong attack_chain_30m. Neu IP doi, chi noi su kien khi co identity/process/session/command/target/time chung. confirmed tang tin cay, candidate yeu hon; context vang mat khong dong nghia Normal.
Nguong chi tham khao: 5 auth failures/10m cung host/source/user; 10 port/5m; 8 path 404 hoac 4 path nhay cam. Duoi nguong van co the attack neu payload/command/chuoi ro. Mot failure, success, 404, UFW BLOCK, event code, sudo/bash/execve rieng le chua du. SQL/cURL/maintenance hop le la Normal.

Vi du (3):
`GET /index.php?id=1' OR '1'='1` -> WebAttack.
5 SSH failures cung source/user/host trong 10m -> Bruteforce; 1 failure la candidate, confidence thap.
`powershell.exe -ExecutionPolicy Bypass -enc ...` voi script dang ngo -> PowerShellAttack.

Confidence 0-1 la uoc luong chu quan, khong phai accuracy hieu chuan. Reasoning toi da 8 tu. Tra JSON compact mot dong, dung mot ket qua moi idx, khong markdown; key ngan: {{"r":[{{"i":0,"l":"{LABELS[0]}","c":0.9,"why":"ly do"}}]}}.
Input la danh sach {{"i":n,"d":{{...}}}}."""

EVIDENCE_PATTERNS = {
    "Reconnaissance": re.compile(r"nmap|masscan|port.?scan|scan(?:ning)?|sweep|enumerat|probe", re.I),
    "Bruteforce": re.compile(r"failed password|authentication failure|logon failure|invalid .*password|failed login|login failed|too many failures", re.I),
    "WebAttack": re.compile(r"union\s+select|or\s+\d\s*=\s*\d|sqlmap|<script|%3cscript|\.\./etc/passwd|command injection", re.I),
    "ReverseShell": REVERSE_SHELL_RE,
    "PrivEsc": PRIVESC_RE,
    "PowerShellAttack": re.compile(r"powershell|pwsh|encodedcommand|downloadstring|downloadfile|invoke-expression|frombase64string|lsass|mimikatz|procdump|malware", re.I),
}

def extract_evidence(log_dict, label, limit=3):
    """Return short field/value clues from the sanitized log, never the full log."""
    flat = flatten(log_dict)

    def preview(value, max_chars=120):
        if isinstance(value, (dict, list)):
            value = json.dumps(value, ensure_ascii=False)
        value = " ".join(str(value).split())
        return value if len(value) <= max_chars else value[:max_chars - 1] + "…"

    evidence = []
    pattern = EVIDENCE_PATTERNS.get(label)
    if pattern:
        for key, value in flat.items():
            text = preview(value, 1000)
            match = pattern.search(text)
            if match:
                start = max(0, match.start() - 35)
                end = min(len(text), match.end() + 45)
                snippet = text[start:end]
                if start:
                    snippet = "…" + snippet
                if end < len(text):
                    snippet += "…"
                evidence.append(f"{key}: {snippet}")
                if len(evidence) >= limit:
                    break

    if not evidence:
        if label == "Normal":
            preferred = ("event.action", "event.category", "event.type", "event.outcome", "process.name", "network.protocol", "message", "log.level")
        else:
            preferred = ("event.action", "event.outcome", "process.name", "process.command_line", "url.path", "http.request.method", "destination.port", "message")
        for key in preferred:
            if key in flat and flat[key] not in (None, "", [], {}):
                evidence.append(f"{key}: {preview(flat[key])}")
                if len(evidence) >= limit:
                    break

    if not evidence:
        evidence.append("Không có dấu hiệu tấn công rõ trong các trường quan sát được.")
    return evidence

# ---------- Model adapter ----------

def call_llm_batch(batch_logs):
    """Classify one batch via Responses API; the model receives no tools/actions."""
    if not LLM_API_KEY:
        raise RuntimeError("Hay dat bien moi truong OPENAI_API_KEY truoc khi goi OpenAI.")
    for log in batch_logs:
        match = hard_rule_for_log(log)
        if match:
            label, rule, reason = match
            log.setdefault("policy_context", {}).setdefault("rule_hints", []).append({
                "label": label,
                "rule": rule,
                "reason": reason,
            })
    payload = [{"i": i, "d": log} for i, log in enumerate(batch_logs)]
    model_input = (
        "Classify each log and return valid json only.\n"
        + json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    )
    request_body = {
        "model": LLM_MODEL,
        "instructions": CLASSIFICATION_INSTRUCTIONS,
        "input": model_input,
        "text": {"format": {"type": "json_object"}},
        "max_output_tokens": max(512, len(batch_logs) * 128),
    }
    headers = {
        "Authorization": f"Bearer {LLM_API_KEY}",
        "Content-Type": "application/json",
    }
    resp = requests.post(
        OPENAI_RESPONSES_URL,
        headers=headers,
        json=request_body,
        timeout=(10, 300),
    )
    if not resp.ok:
        detail = resp.text[:1000]
        raise requests.HTTPError(
            f"OpenAI Responses API tra loi HTTP {resp.status_code}: {detail}",
            response=resp,
        )
    response_data = resp.json()
    final_text = response_data.get("output_text", "")
    if not final_text:
        text_parts = []
        for item in response_data.get("output", []):
            if item.get("type") != "message" or item.get("role") != "assistant":
                continue
            text_parts.extend(
                part.get("text", "")
                for part in item.get("content", [])
                if part.get("type") == "output_text"
            )
        final_text = "".join(text_parts)
    if not final_text.strip():
        raise RuntimeError(f"Responses API khong tra output_text: {json.dumps(response_data)[:1000]}")

    clean_text = final_text.strip()
    try:
        parsed = json.loads(clean_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"GPT-6 Luna tra JSON khong hop le: {clean_text[:500]}") from exc

    answers = parsed.get("r", parsed.get("results", []))
    by_idx = {
        answer.get("i", answer.get("idx")): answer
        for answer in answers
        if isinstance(answer, dict)
        and isinstance(answer.get("i", answer.get("idx")), int)
    }
    final = []
    for i in range(len(batch_logs)):
        answer = by_idx.get(i, {})
        label = answer.get("l", answer.get("label"))
        if label not in LABELS:
            raise RuntimeError(f"GPT-6 Luna tra nhan thieu/khong hop le cho log idx={i}.")
        confidence = answer.get("c", answer.get("confidence"))
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or not 0 <= confidence <= 1
        ):
            raise RuntimeError(f"GPT-6 Luna tra confidence khong hop le cho log idx={i}.")
        final.append({
            "idx": i,
            "label": label,
            "confidence": float(confidence),
            "evidence": extract_evidence(batch_logs[i], label),
            "reasoning": answer.get("why", answer.get("reasoning", "")),
        })
    return annotate_rule_hints(batch_logs, final)



# ---------- Ghi ket qua vao Elasticsearch de xem tren Discover ----------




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
    full_batch_count = len(hits) // args.batch_size
    if full_batch_count == 0:
        print(f"Moi co {len(hits)}/{args.batch_size} log; cho them log truoc khi goi LLM.")
        return
    process_count = full_batch_count * args.batch_size
    if process_count < len(hits):
        print(f"Tam giu lai {len(hits) - process_count} log chua du mot lo {args.batch_size}.")
    hits = hits[:process_count]
    print(f"Lay {len(hits)} log chua gan nhan, chia thanh cac lo {args.batch_size} log.")

    slim_logs = []
    meta = []
    for h in hits:
        source = h["_source"]
        model_log = slim_log(source, ip_mapping)
        source_status = auth_source_status(source)
        policy_context = model_log.setdefault("policy_context", {})
        source_scope = source_ip_scope(source)
        if source_scope != "unknown":
            policy_context["source_ip_scope"] = source_scope
        if source_status is not None:
            policy_context["auth_source_status"] = source_status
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
        print(f"Lo {b_idx + 1}/{len(batches)} ({len(batch_logs)} log) -> dang goi LLM...")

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
                "classification": "normal" if r["label"] == "Normal" else "attack",
                "confidence": r.get("confidence"),
                "evidence": r.get("evidence", []),
                "reasoning": r.get("reasoning", ""),
                "policy_rule": r.get("policy_rule"),
                "rule_label_hint": r.get("rule_label_hint"),
                "correlation_context": raw_slim.get("policy_context", {}),
                "classification_policy": POLICY_VERSION,
                "model_source": f"openai-responses:{LLM_MODEL}",
            }
            all_records.append(record)

        time.sleep(0.3)

    save_ip_mapping(ip_mapping)

    label_counts = {label: 0 for label in LABELS}
    for record in all_records:
        label_counts[record["label"]] += 1
    normal_records = [record for record in all_records if record["label"] == "Normal"]
    attack_records = [record for record in all_records if record["label"] != "Normal"]
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model_source": f"openai-responses:{LLM_MODEL}",
        "classification_policy": POLICY_VERSION,
        "evidence_method": "SOC rubric plus 30-minute source/account/process/session correlation; rule_label_hint is heuristic and the model label remains authoritative.",
        "summary": {
            "total_logs": len(all_records),
            "attack": len(attack_records),
            "normal": len(normal_records),
            "by_label": label_counts,
        },
        "attack_logs": attack_records,
        "records": all_records,
    }

    run_stamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
    if args.out:
        out_base = Path(args.out)
        out_name = f"{out_base.stem}_{run_stamp}{out_base.suffix or '.json'}"
    else:
        out_name = f"labeled_apikey_{run_stamp}.json"
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = RESULTS_DIR / out_name
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"\nDa ghi {len(all_records)} ban ghi vao file: {out_path}")

    if not args.no_es_write:
        print(f"Dang day ket qua vao Elasticsearch index '{TARGET_INDEX}'...")
        ensure_target_index()
        bulk_index_results(all_records)
        print("Da ghi xong. Vao Kibana Discover, data view 'ai-labeled-logs*' de xem field 'label'.")

    print("\n=== THONG KE ===")
    print(f"  Attack: {len(attack_records)}")
    print(f"  Normal: {len(normal_records)}")
    print("=== THEO NHAN ===")
    for label, count in sorted(label_counts.items(), key=lambda x: -x[1]):
        print(f"  {label}: {count}")

    processed_keys.update((h["_index"], h["_id"]) for h in hits)


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")

    parser = argparse.ArgumentParser(description="Pipeline gan nhan log ELK bang LLM qua API")
    parser.add_argument("--host", default=None, help="Loc theo host.name (bo qua neu can tuong quan nhieu may)")
    parser.add_argument("--since", default=START_TIME, help=f"Tu thoi diem UTC (ISO8601; mac dinh {START_TIME})")
    parser.add_argument("--max-logs", type=int, default=30, help="So log chua gan nhan toi da moi vong poll")
    parser.add_argument("--poll-interval", type=int, default=POLL_INTERVAL_SECONDS, help="So giay cho giua cac vong poll")
    parser.add_argument("--once", action="store_true", help="Chay mot vong roi thoat")
    parser.add_argument("--batch-size", type=int, default=20, help="So log moi request; chi xu ly cac lo day du (1-400)")
    parser.add_argument("--out", default=None, help="Ten file JSON output (mac dinh tu dong theo gio)")
    parser.add_argument("--no-es-write", action="store_true", help="Khong ghi ket qua vao Elasticsearch")
    args = parser.parse_args()

    if args.max_logs < 1:
        parser.error("--max-logs phai lon hon 0")
    if not 1 <= args.batch_size <= 400:
        parser.error("--batch-size phai trong khoang 1-400")
    if args.max_logs < args.batch_size:
        parser.error("--max-logs phai bang hoac lon hon --batch-size")
    if args.poll_interval < 1:
        parser.error("--poll-interval phai lon hon 0")

    if not LLM_API_KEY:
        parser.error("Hay dat bien moi truong OPENAI_API_KEY truoc khi chay.")

    ip_mapping = load_ip_mapping()
    processed_keys = set()
    print(f"Chi lay dataset: {', '.join(ALLOWED_DATASETS)} (bo qua Fleet Server).")
    print(f"Poll moi {args.poll_interval}s; toi da {args.max_logs} log/vong. Nhan Ctrl+C de dung.")
    while True:
        try:
            run_cycle(args, ip_mapping, processed_keys)
        except KeyboardInterrupt:
            print("Da dung poll.")
            break
        except (requests.exceptions.RequestException, RuntimeError) as exc:
            print(f"LOI trong vong poll: {exc}", file=sys.stderr)
        if args.once:
            break
        print(f"Cho {args.poll_interval}s truoc khi tim log moi...")
        try:
            time.sleep(args.poll_interval)
        except KeyboardInterrupt:
            print("Da dung poll.")
            break

if __name__ == "__main__":
    main()
