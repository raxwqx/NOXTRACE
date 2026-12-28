"""Local log triage: return line numbers and rule names, not full sensitive log lines."""

from __future__ import annotations
import re
from pathlib import Path
from noxtrace.reporting import make_report

_RULES = [
    ("auth_failure", re.compile(r"failed password|authentication failure|invalid user|login failed", re.I), "Authentication failure indicator"),
    ("privilege_use", re.compile(r"sudo:.*COMMAND=|polkit.*authentication", re.I), "Privilege-use event"),
    ("account_change", re.compile(r"useradd|adduser|passwd.*changed|new user", re.I), "Account-change indicator"),
    ("service_error", re.compile(r"segfault|fatal error|service failed|kernel panic", re.I), "Service/system error"),
    ("permission_denied", re.compile(r"permission denied|access denied|unauthorized", re.I), "Access-control failure"),
    ("suspicious_shell", re.compile(r"\b(curl|wget)\b.*\|\s*(sh|bash)|base64\s+-d|/dev/tcp/", re.I), "Command pattern for manual review"),
]


def triage_log(path_value: str, max_lines: int = 200_000) -> dict:
    if not isinstance(max_lines, int) or isinstance(max_lines, bool) or max_lines < 1:
        return make_report("Log Triage", str(path_value), "error", "Line limit must be a positive integer.")
    try:
        path = Path(path_value).expanduser()
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        return make_report("Log Triage", str(path_value), "error", f"Could not open the supplied path: {exc}")
    try:
        if not path.is_file():
            return make_report("Log Triage", str(path), "error", "Log path is not a regular file.")
        results = []
        match_count = 0
        scanned = 0
        truncated = False
        with path.open("r", encoding="utf-8", errors="replace") as stream:
            for line_number, line in enumerate(stream, 1):
                if line_number > max_lines:
                    truncated = True
                    break
                scanned = line_number
                for rule_id, pattern, label in _RULES:
                    if pattern.search(line):
                        match_count += 1
                        if len(results) < 1000:
                            results.append({"line": line_number, "rule": rule_id, "title": label})
                        break
    except (OSError, ValueError) as exc:
        return make_report("Log Triage", str(path), "error", f"Could not read log: {exc}")
    findings = [{"severity": "REVIEW", "title": item["title"], "detail": f"Rule {item['rule']} matched at line {item['line']}."} for item in results]
    status = "warning" if match_count or truncated else "ok"
    notes = ["Only matching line numbers and rule names are reported to reduce exposure of sensitive log content.", "Heuristic matches require analyst review and are not proof of compromise."]
    if truncated:
        notes.append(f"Stopped at the safety limit of {max_lines} lines; later lines were not reviewed.")
    if match_count > len(results):
        notes.append(f"Only the first {len(results)} match records were stored; match_count covers the full scanned log.")
    summary = (
        f"Stopped at the safety limit of {max_lines} lines after {scanned} line(s); found {match_count} rule match(es)."
        if truncated
        else f"Scanned {scanned} lines and found {match_count} rule match(es)."
    )
    return make_report("Log Triage", str(path), status, summary, {"lines_scanned": scanned, "truncated": truncated, "match_count": match_count, "matches_stored": len(results), "matches": results}, findings, notes)
