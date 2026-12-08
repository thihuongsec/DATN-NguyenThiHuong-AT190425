"""SOC correlation and rule hint policy used by the API backend."""

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from urllib.parse import unquote_plus 

from label_log_common import _timestamp_epoch, auth_source_ip

AUTH_FAILURE_RE = re.compile(
    r"failed password|authentication failure|failed login|login failed|logon failure|invalid user",
    re.I,
)

AUTH_SUCCESS_RE = re.compile(
    r"accepted (?:password|publickey|keyboard-interactive)|login successful|successful login|authentication succeeded|session opened",
    re.I,
)

SENSITIVE_SCAN_PATH_RE = re.compile(
    r"(?:^|/)(?:\.git|\.env|phpmyadmin|hnap1|evox|sdk|config(?:\.bak)?|backup|"
    r"wp-login\.php|admin|actuator|cgi-bin)(?:/|$)",
    re.I,
)

SQL_ATTACK_RE = re.compile(
    r"\bsqlmap\b|\bunion\s+(?:all\s+)?select\b|['\"]\s*(?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?",
    re.I,
)

COMMAND_INJECTION_RE = re.compile(
    r"(?:;|&&|\|\|?|%3b)\s*(?:id|whoami|uname|cat|curl|wget|bash|sh|nc|ncat|python|perl)\b",
    re.I,
)

REVERSE_SHELL_RE = re.compile(
    r"/dev/tcp/|(?:nc|ncat|netcat)\s+-e\b|socat\s+[^\n]{0,100}(?:exec|pty)|"
    r"bash\s+-i[^\n]{0,100}(?:/dev/tcp|\bnc\s+-|\bsocat\b)",
    re.I,
)

PS_CREDENTIAL_DUMP_RE = re.compile(
    r"mimikatz|sekurlsa|procdump[^\n]{0,100}lsass|comsvcs\.dll[^\n]{0,100}minidump|"
    r"lsass[^\n]{0,100}(?:minidump|mini.?dump|0x1010|0x1410)",
    re.I,
)

PS_DOWNLOAD_EXEC_RE = re.compile(
    r"(?:downloadstring|invoke-webrequest|start-bitstransfer)[^\n]{0,250}"
    r"(?:\biex\b|invoke-expression|start-process)",
    re.I,
)

PRIVESC_RE = re.compile(
    r"(?:\bsudo\s+(?:-i|-[su]\b|(?:su|bash|sh)\b)|\bsu\s+-?\s*root\b|"
    r"\bpkexec\b|\bchmod\s+[^\n]{0,80}\+s\b|\bsetcap[^\n]{0,80}cap_setuid\b|"
    r"\b(?:euid|uid)\s*=\s*0\b|\bcap_setuid\b)",
    re.I,
)

def add_auth_correlation_context(logs):
    """Attach observed 10-minute auth-campaign counts before splitting into batches."""
    by_source = defaultdict(list)
    by_account = defaultdict(list)

    for idx, log in enumerate(logs):
        if log.get("data_stream.dataset") not in {"system.auth", "system.security"}:
            continue
        host = log.get("host.name")
        source_ip = auth_source_ip(log)
        if isinstance(source_ip, list):
            source_ip = ",".join(str(value) for value in source_ip)
        username = (
            log.get("user.name")
            or log.get("user.target.name")
            or log.get("user.effective.name")
            or log.get("winlog.event_data.TargetUserName")
        )
        timestamp = _timestamp_epoch(log.get("@timestamp"))
        if not host or not source_ip or timestamp is None:
            continue

        event_code = str(log.get("event.code", ""))
        outcome = str(log.get("event.outcome", "")).lower()
        message = " ".join(
            str(log.get(key, ""))
            for key in ("message", "event.action", "event.reason", "system.auth.ssh.event")
        )
        if not username:
            user_match = re.search(
                r"(?:failed password for|accepted (?:password|publickey|keyboard-interactive) for|invalid user)\s+(?:invalid user\s+)?([^\s'\"]+)",
                message,
                re.I,
            )
            username = user_match.group(1) if user_match else None
        is_failure = event_code == "4625" or outcome == "failure" or bool(AUTH_FAILURE_RE.search(message))
        is_success = event_code == "4624" or outcome == "success" or bool(AUTH_SUCCESS_RE.search(message))
        if not is_failure and not is_success:
            continue

        entry = {
            "idx": idx,
            "time": timestamp,
            "host": host,
            "source_ip": source_ip,
            "username": str(username) if username else None,
            "is_failure": is_failure,
            "is_success": is_success,
        }
        by_source[(host, source_ip)].append(entry)
        if is_failure and username:
            by_account[(host, source_ip, str(username))].append(timestamp)

    for account_times in by_account.values():
        account_times.sort()

    for source_entries in by_source.values():
        source_entries.sort(key=lambda item: item["time"])
        failure_entries = [item for item in source_entries if item["is_failure"]]
        failure_times = [item["time"] for item in failure_entries]
        for entry in source_entries:
            window_start = entry["time"] - 600
            window_end = entry["time"] + (600 if entry["is_failure"] else 0)
            left = bisect_left(failure_times, window_start)
            right = bisect_right(failure_times, window_end)
            window_entries = failure_entries[left:right]
            source_failure_count = len(window_entries)
            users = {item["username"] for item in window_entries if item["username"]}

            same_account_count = 0
            if entry["username"]:
                account_times = by_account.get(
                    (entry["host"], entry["source_ip"], entry["username"]), []
                )
                same_account_count = bisect_right(account_times, window_end) - bisect_left(account_times, window_start)

            source_status = logs[entry["idx"]].get("policy_context", {}).get("auth_source_status", "not_configured")
            same_account_rule = same_account_count >= 5
            spray_rule = source_failure_count >= 5 and len(users) >= 3
            if entry["is_success"]:
                spray_rule = spray_rule and bool(entry["username"]) and entry["username"] in users
            spray_confirmed = spray_rule
            confirmed = same_account_rule or spray_confirmed
            context = logs[entry["idx"]].setdefault("policy_context", {})
            context.update({
                "auth_failures_same_account_10m": same_account_count,
                "auth_failures_same_source_10m": source_failure_count,
                "auth_distinct_users_same_source_10m": len(users),
                "bruteforce_confirmed": confirmed,
                "auth_spray_candidate": spray_rule,
                "auth_source_status": source_status,
            })
            if confirmed:
                context["rule"] = (
                    "5 failures for same user/source/host in 10m"
                    if same_account_rule else
                    "5 failures from one source to at least 3 users in 10m"
                )

    recompute_local_auth_context(logs)
    add_cross_host_auth_context(logs)

def recompute_local_auth_context(logs):
    """Re-evaluate auth events with rolling windows of exactly 10 minutes."""
    groups = defaultdict(list)
    for idx, log in enumerate(logs):
        if log.get("data_stream.dataset") not in {"system.auth", "system.security"}:
            continue
        host = log.get("host.name")
        source_ip = auth_source_ip(log)
        if isinstance(source_ip, (list, tuple, set)):
            source_ip = ",".join(str(value) for value in source_ip)
        timestamp = _timestamp_epoch(log.get("@timestamp"))
        if not host or not source_ip or timestamp is None:
            continue
        username = log.get("user.name") or log.get("user.target.name") or log.get("user.effective.name") or log.get("winlog.event_data.TargetUserName")
        message = " ".join(str(log.get(key, "")) for key in ("message", "event.action", "event.reason", "system.auth.ssh.event"))
        if not username:
            match = re.search(r"(?:failed password for|accepted (?:password|publickey|keyboard-interactive) for|invalid user)\s+(?:invalid user\s+)?([^\s'\"]+)", message, re.I)
            username = match.group(1) if match else None
        event_code = str(log.get("event.code", ""))
        outcome = str(log.get("event.outcome", "")).lower()
        is_failure = event_code == "4625" or outcome == "failure" or bool(AUTH_FAILURE_RE.search(message))
        is_success = event_code == "4624" or outcome == "success" or bool(AUTH_SUCCESS_RE.search(message))
        if not is_failure and not is_success:
            continue
        context = log.setdefault("policy_context", {})
        context.update({
            "auth_failures_same_account_10m": 0,
            "auth_failures_same_source_10m": 0,
            "auth_distinct_users_same_source_10m": 0,
            "auth_spray_candidate": False,
            "bruteforce_confirmed": False,
        })
        context.pop("rule", None)
        groups[(str(host), str(source_ip))].append({
            "idx": idx, "time": timestamp, "host": str(host), "source_ip": str(source_ip),
            "username": str(username) if username else None,
            "is_failure": is_failure, "is_success": is_success,
            "source_status": context.get("auth_source_status", "not_configured"),
        })

    for events in groups.values():
        failures = sorted((item for item in events if item["is_failure"]), key=lambda item: item["time"])
        failure_times = [item["time"] for item in failures]

        # Each failure-started rolling window is 10 minutes; mark every event in a qualifying campaign.
        for start_idx, first in enumerate(failures):
            right = bisect_right(failure_times, first["time"] + 600)
            window = failures[start_idx:right]
            if not window:
                continue
            user_counts = defaultdict(int)
            for item in window:
                if item["username"]:
                    user_counts[item["username"]] += 1
            users = set(user_counts)
            spray_candidate = len(window) >= 5 and len(users) >= 3
            for item in window:
                context = logs[item["idx"]].setdefault("policy_context", {})
                same_account_count = user_counts.get(item["username"], 0) if item["username"] else 0
                same_account_confirmed = same_account_count >= 5
                spray_confirmed = spray_candidate
                confirmed = same_account_confirmed or spray_confirmed
                context["auth_failures_same_account_10m"] = max(context.get("auth_failures_same_account_10m", 0), same_account_count)
                context["auth_failures_same_source_10m"] = max(context.get("auth_failures_same_source_10m", 0), len(window))
                context["auth_distinct_users_same_source_10m"] = max(context.get("auth_distinct_users_same_source_10m", 0), len(users))
                context["auth_spray_candidate"] = context.get("auth_spray_candidate", False) or spray_candidate
                context["bruteforce_confirmed"] = context.get("bruteforce_confirmed", False) or confirmed
                if confirmed:
                    context["rule"] = (
                        "5 failures for same user/source/host in a rolling 10m window"
                        if same_account_confirmed else
                        "5 failures from one source to at least 3 users in a rolling 10m window"
                    )

        # A successful login is correlated only with failures in the preceding 10 minutes.
        for item in events:
            if not item["is_success"]:
                continue
            left = bisect_left(failure_times, item["time"] - 600)
            right = bisect_right(failure_times, item["time"])
            window = failures[left:right]
            user_counts = defaultdict(int)
            for failure in window:
                if failure["username"]:
                    user_counts[failure["username"]] += 1
            users = set(user_counts)
            same_account_count = user_counts.get(item["username"], 0) if item["username"] else 0
            spray_candidate = len(window) >= 5 and len(users) >= 3 and item["username"] in users
            same_account_confirmed = same_account_count >= 5
            spray_confirmed = spray_candidate
            confirmed = same_account_confirmed or spray_confirmed
            context = logs[item["idx"]].setdefault("policy_context", {})
            context.update({
                "auth_failures_same_account_10m": same_account_count,
                "auth_failures_same_source_10m": len(window),
                "auth_distinct_users_same_source_10m": len(users),
                "auth_spray_candidate": spray_candidate,
                "bruteforce_confirmed": confirmed,
            })
            if confirmed:
                context["rule"] = "successful login follows a confirmed same-source/same-account failure campaign"

def add_cross_host_auth_context(logs):
    """Correlate one source IP across target hosts before records are batched."""
    by_source_ip = defaultdict(list)
    for idx, log in enumerate(logs):
        if log.get("data_stream.dataset") not in {"system.auth", "system.security"}:
            continue
        host = log.get("host.name")
        source_ip = auth_source_ip(log)
        if isinstance(source_ip, (list, tuple, set)):
            source_ip = ",".join(str(value) for value in source_ip)
        username = (
            log.get("user.name") or log.get("user.target.name")
            or log.get("user.effective.name") or log.get("winlog.event_data.TargetUserName")
        )
        timestamp = _timestamp_epoch(log.get("@timestamp"))
        if not host or not source_ip or timestamp is None:
            continue
        event_code = str(log.get("event.code", ""))
        outcome = str(log.get("event.outcome", "")).lower()
        message = " ".join(str(log.get(key, "")) for key in ("message", "event.action", "event.reason", "system.auth.ssh.event"))
        if not username:
            match = re.search(
                r"(?:failed password for|accepted (?:password|publickey|keyboard-interactive) for|invalid user)\s+(?:invalid user\s+)?([^\s'\"]+)",
                message, re.I,
            )
            username = match.group(1) if match else None
        is_failure = event_code == "4625" or outcome == "failure" or bool(AUTH_FAILURE_RE.search(message))
        is_success = event_code == "4624" or outcome == "success" or bool(AUTH_SUCCESS_RE.search(message))
        if not is_failure and not is_success:
            continue
        by_source_ip[str(source_ip)].append({
            "idx": idx, "time": timestamp, "host": str(host),
            "username": str(username) if username else None,
            "is_failure": is_failure, "is_success": is_success,
            "source_status": log.get("policy_context", {}).get("auth_source_status", "not_configured"),
        })

    for source_ip, events in by_source_ip.items():
        events.sort(key=lambda item: item["time"])
        failures = [item for item in events if item["is_failure"]]
        failure_times = [item["time"] for item in failures]
        for start_idx, first in enumerate(failures):
            right = bisect_right(failure_times, first["time"] + 600)
            window = failures[start_idx:right]
            hosts = {item["host"] for item in window}
            targets = {(item["host"], item["username"]) for item in window if item["username"]}
            unlisted_hosts = {item["host"] for item in window if item["source_status"] == "unlisted"}
            candidate = len(window) >= 5 and len(hosts) >= 2 and len(targets) >= 2
            confirmed_campaign = candidate
            for event in window:
                confirmed = confirmed_campaign
                context = logs[event["idx"]].setdefault("policy_context", {})
                context["auth_cross_host_failures_10m"] = max(context.get("auth_cross_host_failures_10m", 0), len(window))
                context["auth_cross_host_distinct_hosts_10m"] = max(context.get("auth_cross_host_distinct_hosts_10m", 0), len(hosts))
                context["auth_cross_host_distinct_host_accounts_10m"] = max(context.get("auth_cross_host_distinct_host_accounts_10m", 0), len(targets))
                context["auth_cross_host_unlisted_hosts_10m"] = max(context.get("auth_cross_host_unlisted_hosts_10m", 0), len(unlisted_hosts))
                context["bruteforce_cross_host_candidate"] = context.get("bruteforce_cross_host_candidate", False) or candidate
                context["bruteforce_cross_host_confirmed"] = context.get("bruteforce_cross_host_confirmed", False) or confirmed
                if confirmed:
                    context["bruteforce_confirmed"] = True
                    context["rule"] = (
                        "5 failures in a rolling 10m window from same source across 2+ hosts and 2+ accounts; "
                        "correlated across target hosts/accounts"
                    )

        for event in events:
            if not event["is_success"]:
                continue
            left = bisect_left(failure_times, event["time"] - 600)
            right = bisect_right(failure_times, event["time"])
            window = failures[left:right]
            hosts = {item["host"] for item in window}
            targets = {(item["host"], item["username"]) for item in window if item["username"]}
            unlisted_hosts = {item["host"] for item in window if item["source_status"] == "unlisted"}
            candidate = len(window) >= 5 and len(hosts) >= 2 and len(targets) >= 2
            target_pair = (event["host"], event["username"])
            confirmed = (
                candidate
                and event["username"] is not None and target_pair in targets
            )
            context = logs[event["idx"]].setdefault("policy_context", {})
            context.update({
                "auth_cross_host_failures_10m": len(window),
                "auth_cross_host_distinct_hosts_10m": len(hosts),
                "auth_cross_host_distinct_host_accounts_10m": len(targets),
                "auth_cross_host_unlisted_hosts_10m": len(unlisted_hosts),
                "bruteforce_cross_host_candidate": candidate,
                "bruteforce_cross_host_confirmed": confirmed,
            })
            if confirmed:
                context["bruteforce_confirmed"] = True
                context["rule"] = "success follows a confirmed same-source cross-host campaign for this host/account"

def add_recon_correlation_context(logs):
    """Attach directory and port-scan thresholds across all fetched records."""
    groups = defaultdict(list)
    cross_host_groups = defaultdict(list)
    for idx, log in enumerate(logs):
        dataset = log.get("data_stream.dataset")
        host = log.get("host.name")
        source_ip = log.get("source.ip") or log.get("client.ip")
        if isinstance(source_ip, list):
            source_ip = ",".join(str(value) for value in source_ip)
        timestamp = _timestamp_epoch(log.get("@timestamp"))
        if not host or not source_ip or timestamp is None:
            continue

        if dataset == "nginx.access":
            try:
                status = int(log.get("http.response.status_code", log.get("status", 0)))
            except (TypeError, ValueError):
                status = 0
            path = str(log.get("url.path") or log.get("url.original") or "").split("?", 1)[0]
            if status == 404 and path:
                event = {"idx": idx, "time": timestamp, "host": str(host), "path": path}
                groups[("directory", host, source_ip)].append(event)
                cross_host_groups[("directory", source_ip)].append(event)
        elif dataset == "system.syslog":
            message = str(log.get("message", ""))
            if "UFW BLOCK" not in message.upper():
                continue
            port = log.get("destination.port")
            if port is None:
                match = re.search(r"\bDPT=(\d{1,5})\b", message, re.I)
                port = match.group(1) if match else None
            if port is not None:
                event = {"idx": idx, "time": timestamp, "host": str(host), "port": str(port)}
                groups[("ports", host, source_ip)].append(event)
                cross_host_groups[("ports", source_ip)].append(event)

    for (kind, _host, _source_ip), events in groups.items():
        events.sort(key=lambda item: item["time"])
        times = [item["time"] for item in events]
        diff = [0] * (len(events) + 1)
        if kind == "directory":
            key = "recon_directory_confirmed"
            reason = "At least 4 distinct sensitive paths or 8 distinct 404 paths within 5m."
        else:
            key = "recon_port_scan_confirmed"
            reason = "At least 10 distinct UFW-blocked destination ports within 5m."

        for event in events:
            left = bisect_left(times, event["time"])
            right = bisect_right(times, event["time"] + 300)
            window = events[left:right]
            if kind == "directory":
                paths = {item["path"] for item in window}
                sensitive = {path for path in paths if SENSITIVE_SCAN_PATH_RE.search(path)}
                confirmed = len(sensitive) >= 4 or (len(paths) >= 8 and len(window) >= 8)
            else:
                confirmed = len({item["port"] for item in window}) >= 10
            if confirmed:
                diff[left] += 1
                diff[right] -= 1

        active = 0
        for i, event in enumerate(events):
            active += diff[i]
            if active:
                context = logs[event["idx"]].setdefault("policy_context", {})
                context[key] = True
                context["rule"] = reason

    for (kind, _source_ip), events in cross_host_groups.items():
        events.sort(key=lambda item: item["time"])
        times = [item["time"] for item in events]
        for event in events:
            left = bisect_left(times, event["time"])
            right = bisect_right(times, event["time"] + 300)
            window = events[left:right]
            hosts = {item["host"] for item in window}
            if kind == "directory":
                targets = {(item["host"], item["path"]) for item in window}
                sensitive = {pair for pair in targets if SENSITIVE_SCAN_PATH_RE.search(pair[1])}
                confirmed = len(hosts) >= 2 and (len(sensitive) >= 4 or len(targets) >= 8)
                target_count = len(targets)
                rule = "Cross-host directory probing: 2+ hosts and 4 sensitive or 8 distinct host/path 404 targets in 5m."
            else:
                targets = {(item["host"], item["port"]) for item in window}
                confirmed = len(hosts) >= 2 and len(targets) >= 10
                target_count = len(targets)
                rule = "Cross-host port scan: 2+ hosts and 10 distinct host/port UFW targets in 5m."
            if len(hosts) >= 2:
                for target_event in window:
                    context = logs[target_event["idx"]].setdefault("policy_context", {})
                    context["recon_cross_host_candidate"] = True
                    context["recon_cross_host_hosts_5m"] = max(context.get("recon_cross_host_hosts_5m", 0), len(hosts))
                    context["recon_cross_host_targets_5m"] = max(context.get("recon_cross_host_targets_5m", 0), target_count)
                    if confirmed:
                        context["recon_cross_host_confirmed"] = True
                        context["rule"] = rule

def attack_signal_types(log):
    dataset = str(log.get("data_stream.dataset", ""))
    text = unquote_plus(
        " ".join(
            str(value)
            for value in log.values()
            if isinstance(value, (str, int, float))
        )
    )
    signals = set()
    if AUTH_FAILURE_RE.search(text) or log.get("policy_context", {}).get("bruteforce_confirmed"):
        signals.add("auth_failure_or_campaign")
    if (
        log.get("policy_context", {}).get("recon_directory_confirmed")
        or log.get("policy_context", {}).get("recon_port_scan_confirmed")
        or log.get("policy_context", {}).get("recon_cross_host_candidate")
        or "UFW BLOCK" in text.upper()
        or re.search(r"\b(?:nmap|masscan)\b", text, re.I)
        or SENSITIVE_SCAN_PATH_RE.search(text)
    ):
        signals.add("reconnaissance")
    if dataset in {"nginx.access", "mariadb_audit"} and (
        SQL_ATTACK_RE.search(text) or COMMAND_INJECTION_RE.search(text)
    ):
        signals.add("web_attack")
    if REVERSE_SHELL_RE.search(text):
        signals.add("reverse_shell")
    if PRIVESC_RE.search(text):
        signals.add("privilege_escalation")
    if (
        dataset in {"windows.powershell_operational", "windows.sysmon_operational"}
        and (PS_CREDENTIAL_DUMP_RE.search(text) or PS_DOWNLOAD_EXEC_RE.search(text))
    ):
        signals.add("powershell_attack")
    return signals

def add_attack_chain_context(logs, window_seconds=1800):
    """Link suspicious events by source, account/host, process entity, or logon session."""
    groups = defaultdict(list)
    for idx, log in enumerate(logs):
        timestamp = _timestamp_epoch(log.get("@timestamp"))
        if timestamp is None:
            continue

        source_ip = (
            log.get("source.ip")
            or log.get("client.ip")
            or log.get("winlog.event_data.IpAddress")
        )
        if isinstance(source_ip, (list, tuple, set)):
            source_ip = ",".join(str(value) for value in source_ip)
        host = log.get("host.name")
        user = (
            log.get("user.id") or log.get("user.name")
            or log.get("user.target.name") or log.get("user.effective.name")
            or log.get("winlog.event_data.TargetUserName")
        )
        process_entity = log.get("process.entity_id")
        session_id = (
            log.get("winlog.logon.id") or log.get("winlog.event_data.LogonId")
            or log.get("auditd.session")
        )
        keys = set()
        if source_ip:
            keys.add(("source_ip", str(source_ip)))
        if host and user:
            keys.add(("host_user", f"{host}|{user}"))
        if process_entity:
            keys.add(("process_entity", str(process_entity)))
        if host and session_id:
            keys.add(("host_session", f"{host}|{session_id}"))

        signals = attack_signal_types(log)
        event = {
            "idx": idx,
            "time": timestamp,
            "host": str(host) if host else "",
            "dataset": str(log.get("data_stream.dataset", "")),
            "signals": signals,
        }
        for key in keys:
            groups[key].append(event)

    related = defaultdict(dict)
    for key, events in groups.items():
        if not any(event["signals"] for event in events):
            continue
        ordered = sorted(events, key=lambda event: event["time"])
        times = [event["time"] for event in ordered]
        for event in ordered:
            left = bisect_left(times, event["time"] - window_seconds)
            right = bisect_right(times, event["time"] + window_seconds)
            window = ordered[left:right]
            signal_counts = defaultdict(int)
            for related_event in window:
                for signal in related_event["signals"]:
                    signal_counts[signal] += 1
            if not signal_counts:
                continue
            summary = {
                "linked_by": key[0],
                "related_events": len(window),
                "hosts": sorted({item["host"] for item in window if item["host"]}),
                "datasets": sorted({item["dataset"] for item in window if item["dataset"]}),
                "signal_counts": dict(signal_counts),
            }
            prior = related[event["idx"]].get(key[0])
            if prior is None or summary["related_events"] > prior["related_events"]:
                related[event["idx"]][key[0]] = summary

    for idx, links in related.items():
        if links:
            logs[idx].setdefault("policy_context", {})["attack_chain_30m"] = list(links.values())

def hard_rule_for_log(log):
    """Return candidate label hints for review; the model remains the final classifier."""
    context = log.get("policy_context", {})
    dataset = log.get("data_stream.dataset", "")
    raw_text = " ".join(str(value) for value in log.values() if isinstance(value, (str, int, float)))
    text = unquote_plus(raw_text)
    if dataset in {"windows.powershell_operational", "windows.sysmon_operational"}:
        event_code = str(log.get("event.code", ""))
        target_image = str(log.get("winlog.event_data.TargetImage", "")).lower()
        source_image = str(log.get("winlog.event_data.SourceImage", "")).lower()
        is_lsass_access = (
            event_code == "10"
            and "lsass.exe" in target_image
            and any(tool in source_image for tool in ("powershell", "procdump", "rundll32", "taskmgr"))
        )
        if PS_CREDENTIAL_DUMP_RE.search(text) or PS_DOWNLOAD_EXEC_RE.search(text) or is_lsass_access:
            return "PowerShellAttack", "explicit_powershell_or_lsass_behavior", "Log contains a credential-dump or download-and-execute indicator."
    if REVERSE_SHELL_RE.search(text):
        return "ReverseShell", "explicit_reverse_shell_command", "Log contains a shell command with an explicit outbound channel."
    if PRIVESC_RE.search(text):
        return "PrivEsc", "explicit_privilege_escalation_indicator", "Log contains a command or privilege indicator that warrants privilege-escalation review."
    if dataset in {"nginx.access", "mariadb_audit"} and (
        SQL_ATTACK_RE.search(text) or COMMAND_INJECTION_RE.search(text)
    ):
        return "WebAttack", "explicit_injection_payload", "Request/SQL contains an explicit injection payload."
    scanner_command = " ".join(str(log.get(key, "")) for key in ("process.name", "process.command_line"))
    if re.search(r"\b(?:nmap|masscan)\b", scanner_command, re.I):
        return "Reconnaissance", "explicit_scan_tool", "Process command line explicitly runs nmap or masscan."
    if context.get("recon_cross_host_confirmed"):
        return "Reconnaissance", "cross_host_scan_threshold_5m", context.get("rule", "")
    if context.get("bruteforce_confirmed"):
        return "Bruteforce", "auth_campaign_threshold", context.get("rule", "")
    if context.get("recon_port_scan_confirmed"):
        return "Reconnaissance", "10_distinct_ports_in_5m", context.get("rule", "")
    if context.get("recon_directory_confirmed"):
        return "Reconnaissance", "directory_scan_threshold_in_5m", context.get("rule", "")
    return None

def annotate_rule_hints(batch_logs, results):
    for idx, log in enumerate(batch_logs):
        match = hard_rule_for_log(log)
        if match:
            label, rule, _ = match
            results[idx]["rule_label_hint"] = label
            results[idx]["policy_rule"] = rule
    return results
