"""Shared Elasticsearch, log preparation, and output helpers for SOC labeling."""

import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
import requests

ES_URL = os.environ.get("ES_URL", "http://localhost:9200")
ES_USER = os.environ.get("ES_USER", "aaddminhihi453")
ES_PASSWORD = os.environ.get("ES_PASSWORD", "xxxxx")
SOURCE_INDEX = "logs-*"
TARGET_INDEX = "ai-labeled-logs"
# Shared poll settings. Edit START_TIME or pass --since when launching a script.
START_TIME = "2026-11-12T08:30:00Z"
POLL_INTERVAL_SECONDS = 20
RESULTS_DIR = Path(__file__).resolve().parent / "result labeled"

DATASET_RULES = {
    "nginx.access": [],
    "nginx.error": [],
    "system.syslog": [],
    "system.auth": [],
    "auditd_manager.auditd": [],
    "mariadb_audit": [],
    "system.security": [],
    "windows.powershell_operational": [],
    "windows.sysmon_operational": [],
}

ALLOWED_DATASETS = tuple(DATASET_RULES) 

EXCLUDED_DATASETS = ("elastic_agent.fleet_server",)

IP_MAPPING_FILE = "ip_mapping.json"

LABELS = [
    "Normal",
    "Reconnaissance",
    "Bruteforce",
    "WebAttack",
    "ReverseShell",
    "PrivEsc",
    "PowerShellAttack",
]

NOISY_PREFIXES = (
    "agent.", "elastic_agent.", "ecs.version", "input.", "log.offset",
    "cloud.", "data_stream.", "event.ingested", "event.created",
    "fileset.", "metricset.", "monitoring.", "host.os.", "host.architecture",
    "host.id", "host.mac",
)

IP_FIELD_CANDIDATES = (
    "source.ip", "destination.ip", "client.ip", "server.ip", "host.ip",
    "winlog.event_data.IpAddress",
)

POLICY_VERSION = "soc-log-labels-v1.5"

# Optional host/account/IP allowlist, for example:
# {"webserver": {"alice": ["192.0.2.10"], "*": ["192.0.2.11"]}}
TRUSTED_AUTH_SOURCES = {}

AUTH_SOURCE_FROM_MESSAGE_RE = re.compile(
    r"\bfrom\s+([0-9a-fA-F:.]+)(?=\s+port\b|\s|$)", re.I
)

def load_ip_mapping():
    if os.path.exists(IP_MAPPING_FILE):
        with open(IP_MAPPING_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}

def save_ip_mapping(mapping):
    with open(IP_MAPPING_FILE, "w", encoding="utf-8") as f:
        json.dump(mapping, f, ensure_ascii=False, indent=2)

def mask_ip(value, mapping):
    if not isinstance(value, str):
        return value
    if value in mapping:
        return mapping[value]
    pseudonym = f"IP_{len(mapping) + 1}"
    mapping[value] = pseudonym
    return pseudonym

def apply_ip_masking(flat_dict, mapping):
    for field in IP_FIELD_CANDIDATES:
        if field in flat_dict and flat_dict[field]:
            value = flat_dict[field]
            flat_dict[field] = (
                [mask_ip(item, mapping) for item in value]
                if isinstance(value, list)
                else mask_ip(value, mapping)
            )
    return flat_dict

def build_query(host_name, since, excluded_keys=None, excluded_ids=None):
    dataset_clauses = []
    for dataset, extra_filters in DATASET_RULES.items():
        dataset_clauses.append({
            "bool": {
                "filter": [{"term": {"data_stream.dataset": dataset}}, *extra_filters]
            }
        })
    filters = [{"bool": {"should": dataset_clauses, "minimum_should_match": 1}}]
    if host_name:
        filters.append({"term": {"host.name": host_name}})
    if since:
        filters.append({"range": {"@timestamp": {"gte": since}}})
    must_not = [{"terms": {"data_stream.dataset": list(EXCLUDED_DATASETS)}}]
    for source_index, source_ids in (excluded_keys or {}).items():
        source_id_list = sorted(source_ids)
        for start in range(0, len(source_id_list), 50000):
            must_not.append({
                "bool": {
                    "filter": [
                        {"term": {"_index": source_index}},
                        {"ids": {"values": source_id_list[start:start + 50000]}},
                    ]
                }
            })
    if excluded_ids:
        excluded_id_list = sorted(excluded_ids)
        for start in range(0, len(excluded_id_list), 50000):
            must_not.append({"ids": {"values": excluded_id_list[start:start + 50000]}})
    return {
        "bool": {
            "filter": filters,
            "must_not": must_not,
        }
    }

def fetch_labeled_source_keys(since):
    """Read source IDs already labeled in the output index."""
    head = requests.head(f"{ES_URL}/{TARGET_INDEX}", auth=(ES_USER, ES_PASSWORD), timeout=30)
    if head.status_code == 404:
        return {}, set()
    head.raise_for_status()

    query = {"bool": {"filter": [{"range": {"@timestamp": {"gte": since}}}]}}
    response = requests.post(
        f"{ES_URL}/{TARGET_INDEX}/_search?scroll=1m",
        auth=(ES_USER, ES_PASSWORD),
        headers={"Content-Type": "application/json"},
        json={"size": 1000, "sort": ["_doc"], "_source": ["source_log_index", "source_log_id"], "query": query},
        timeout=30,
    )
    response.raise_for_status()
    data = response.json()
    scroll_id = data.get("_scroll_id")
    by_index = {}
    unscoped_ids = set()
    try:
        hits = data.get("hits", {}).get("hits", [])
        while hits:
            for hit in hits:
                source = hit.get("_source", {})
                source_id = source.get("source_log_id")
                source_index = source.get("source_log_index")
                if source_id is None:
                    continue
                if source_index:
                    by_index.setdefault(source_index, set()).add(str(source_id))
                else:
                    unscoped_ids.add(str(source_id))
            if not scroll_id:
                break
            response = requests.post(
                f"{ES_URL}/_search/scroll", auth=(ES_USER, ES_PASSWORD),
                headers={"Content-Type": "application/json"},
                json={"scroll": "1m", "scroll_id": scroll_id}, timeout=30,
            )
            response.raise_for_status()
            data = response.json()
            scroll_id = data.get("_scroll_id", scroll_id)
            hits = data.get("hits", {}).get("hits", [])
    finally:
        if scroll_id:
            requests.delete(
                f"{ES_URL}/_search/scroll", auth=(ES_USER, ES_PASSWORD),
                headers={"Content-Type": "application/json"},
                json={"scroll_id": [scroll_id]}, timeout=30,
            )
    return by_index, unscoped_ids

def fetch_logs_paginated(host_name=None, since=START_TIME, max_logs=30, page_size=100,
                         excluded_keys=None, excluded_ids=None):
    """Fetch up to max_logs new source logs using a scroll snapshot."""
    query = build_query(host_name, since, excluded_keys, excluded_ids)
    all_hits = []
    resp = requests.post(
        f"{ES_URL}/{SOURCE_INDEX}/_search?scroll=1m",
        auth=(ES_USER, ES_PASSWORD), headers={"Content-Type": "application/json"},
        json={"size": min(page_size, max_logs), "sort": ["_doc"], "query": query}, timeout=30,
    )
    resp.raise_for_status()
    data = resp.json()
    scroll_id = data.get("_scroll_id")
    try:
        hits = data.get("hits", {}).get("hits", [])
        while hits and len(all_hits) < max_logs:
            all_hits.extend(hits[:max_logs - len(all_hits)])
            if len(all_hits) >= max_logs or not scroll_id:
                break
            resp = requests.post(
                f"{ES_URL}/_search/scroll", auth=(ES_USER, ES_PASSWORD),
                headers={"Content-Type": "application/json"},
                json={"scroll": "1m", "scroll_id": scroll_id}, timeout=30,
            )
            resp.raise_for_status()
            data = resp.json()
            scroll_id = data.get("_scroll_id", scroll_id)
            hits = data.get("hits", {}).get("hits", [])
    finally:
        if scroll_id:
            requests.delete(
                f"{ES_URL}/_search/scroll", auth=(ES_USER, ES_PASSWORD),
                headers={"Content-Type": "application/json"},
                json={"scroll_id": [scroll_id]}, timeout=30,
            )
    return all_hits

def flatten(d, parent_key=""):
    """Lam phang dict long nhau thanh dang 'a.b.c': value (giong field ECS)."""
    items = {}
    for k, v in d.items():
        new_key = f"{parent_key}.{k}" if parent_key else k
        if isinstance(v, dict):
            items.update(flatten(v, new_key))
        else:
            items[new_key] = v
    return items

def auth_source_ip(flat):
    source_ip = (
        flat.get("source.ip")
        or flat.get("client.ip")
        or flat.get("winlog.event_data.IpAddress")
    )
    if source_ip in (None, "", "-"):
        message = str(flat.get("message", ""))
        match = AUTH_SOURCE_FROM_MESSAGE_RE.search(message)
        source_ip = match.group(1) if match else None
    return source_ip

def source_ip_scope(source):
    """Return coarse source-IP scope before pseudonymization; scope never implies trust."""
    flat = flatten(source)
    source_ip = (
        flat.get("source.ip")
        or flat.get("client.ip")
        or flat.get("winlog.event_data.IpAddress")
    )
    if source_ip in (None, "", "-"):
        source_ip = auth_source_ip(flat)
    if source_ip is None:
        return "unknown"
    values = source_ip if isinstance(source_ip, (list, tuple, set)) else [source_ip]
    scopes = set()
    for value in values:
        try:
            address = ipaddress.ip_address(str(value).strip())
        except ValueError:
            continue
        scopes.add("private" if address.is_private else "public")
    if not scopes:
        return "unknown"
    return scopes.pop() if len(scopes) == 1 else "mixed"

def auth_source_status(source):
    """Compare raw source IP with optional host/account allowlist before IP masking."""
    flat = flatten(source)
    if flat.get("data_stream.dataset") not in {"system.auth", "system.security"}:
        return None
    host = flat.get("host.name")
    username = (
        flat.get("user.name")
        or flat.get("user.target.name")
        or flat.get("user.effective.name")
        or flat.get("winlog.event_data.TargetUserName")
    )
    if not username:
        message = str(flat.get("message", ""))
        user_match = re.search(
            r"(?:failed password for|accepted (?:password|publickey|keyboard-interactive) for|invalid user)\s+(?:invalid user\s+)?([^\s'\"]+)",
            message,
            re.I,
        )
        username = user_match.group(1) if user_match else None
    source_ip = auth_source_ip(flat)
    if not host or not username or not source_ip:
        return "unknown"

    host_rules = next(
        (value for key, value in TRUSTED_AUTH_SOURCES.items() if key.casefold() == str(host).casefold()),
        None,
    )
    if not isinstance(host_rules, dict):
        return "not_configured"
    account_key = next(
        (key for key in host_rules if key != "*" and key.casefold() == str(username).casefold()),
        None,
    )
    if account_key is not None:
        allowed = host_rules[account_key]
    elif "*" in host_rules:
        allowed = host_rules["*"]
    else:
        return "not_configured"
    if isinstance(allowed, str):
        allowed = [allowed]
    if not isinstance(allowed, (list, tuple, set)):
        return "not_configured"
    allowed = {str(value).casefold() for value in allowed}
    source_values = source_ip if isinstance(source_ip, (list, tuple, set)) else [source_ip]
    return "trusted" if any(str(value).casefold() in allowed for value in source_values) else "unlisted"

def slim_log(source, ip_mapping, noisy_prefixes=NOISY_PREFIXES):
    flat = flatten(source)
    if flat.get("data_stream.dataset") in {"system.auth", "system.security"}:
        source_ip = auth_source_ip(flat)
        if source_ip and not (flat.get("source.ip") or flat.get("client.ip") or flat.get("winlog.event_data.IpAddress")):
            flat["source.ip"] = source_ip
    slim = {}
    for key, value in flat.items():
        if any(key.startswith(p) for p in noisy_prefixes):
            continue
        slim[key] = value
    slim = apply_ip_masking(slim, ip_mapping)
    return slim

def _timestamp_epoch(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except (TypeError, ValueError, OverflowError):
        return None

def chunk(lst, size):
    for i in range(0, len(lst), size):
        yield lst[i:i + size]

def ensure_target_index():
    """Create the shared result index if it does not exist yet."""
    mapping = {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "label": {"type": "keyword"},
                "classification": {"type": "keyword"},
                "confidence": {"type": "float"},
                "evidence": {"type": "text"},
                "reasoning": {"type": "text"},
                "host.name": {"type": "keyword"},
                "dataset": {"type": "keyword"},
                "source_event_code": {"type": "keyword"},
                "source_log_path": {"type": "keyword"},
                "source_log_id": {"type": "keyword"},
                "source_log_index": {"type": "keyword"},
                "model_source": {"type": "keyword"},
                "policy_rule": {"type": "keyword"},
                "rule_label_hint": {"type": "keyword"},
                "classification_policy": {"type": "keyword"},
                "correlation_context": {"type": "object"},
                "masked_log": {"type": "object"},
            }
        }
    }
    resp = requests.head(f"{ES_URL}/{TARGET_INDEX}", auth=(ES_USER, ES_PASSWORD), timeout=30)
    if resp.status_code == 404:
        r = requests.put(
            f"{ES_URL}/{TARGET_INDEX}", auth=(ES_USER, ES_PASSWORD),
            headers={"Content-Type": "application/json"}, data=json.dumps(mapping), timeout=30,
        )
        r.raise_for_status()
        print(f"Da tao index '{TARGET_INDEX}'.")

def bulk_index_results(records):
    """Index records with deterministic IDs so retries overwrite instead of duplicate."""
    lines = []
    for rec in records:
        stable_key = f"{rec.get('source_log_index', '')}\0{rec.get('source_log_id', '')}"
        output_id = hashlib.sha256(stable_key.encode("utf-8")).hexdigest()
        lines.append(json.dumps({"index": {"_index": TARGET_INDEX, "_id": output_id}}))
        lines.append(json.dumps(rec, ensure_ascii=False))
    payload = "\n".join(lines) + "\n"
    resp = requests.post(
        f"{ES_URL}/_bulk", auth=(ES_USER, ES_PASSWORD),
        headers={"Content-Type": "application/x-ndjson"}, data=payload, timeout=60,
    )
    resp.raise_for_status()
    result = resp.json()
    if result.get("errors"):
        failures = [item for item in result.get("items", []) if item.get("index", {}).get("error")]
        raise RuntimeError(f"Bulk index loi cho {len(failures)} log; cac log nay se duoc thu lai o vong sau.")

