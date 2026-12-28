"""Drift Lens: compare two saved NOXTRACE reports offline.

Useful for reviewing what changed between two assessments of the same scope
(for example, newly open ports, new missing headers, or resolved findings).
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from noxtrace.reporting import make_report
from noxtrace.witness import canonical_json, load_report_file, verify_seal

MAX_DATA_CHANGES = 200
MAX_DRIFT_FINDINGS = 250
MAX_PREVIEW_CHARS = 240
# Timing fields that naturally vary between otherwise identical assessments.
VOLATILE_DATA_PATHS = {"data.elapsed_seconds"}


def _preview(value: Any) -> str:
    try:
        text = value if isinstance(value, str) else canonical_json(value)
    except (TypeError, ValueError):
        text = str(value)
    if len(text) > MAX_PREVIEW_CHARS:
        return text[: MAX_PREVIEW_CHARS - 3] + "..."
    return text


class _Changes:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []
        self.total = 0

    def add(self, path: str, kind: str, **fields: Any) -> None:
        self.total += 1
        if len(self.items) < MAX_DATA_CHANGES:
            self.items.append({"path": path, "kind": kind, **fields})


def _multiset(items: list[Any]) -> Counter[str]:
    return Counter(canonical_json(item) for item in items)


def _diff_values(old: Any, new: Any, path: str, changes: _Changes) -> None:
    if path in VOLATILE_DATA_PATHS:
        return
    if isinstance(old, dict) and isinstance(new, dict):
        for key in sorted(set(old) | set(new)):
            child_path = f"{path}.{key}"
            if key not in old:
                changes.add(child_path, "added", new=_preview(new[key]))
            elif key not in new:
                changes.add(child_path, "removed", old=_preview(old[key]))
            else:
                _diff_values(old[key], new[key], child_path, changes)
        return
    if isinstance(old, list) and isinstance(new, list):
        old_counts, new_counts = _multiset(old), _multiset(new)
        added = new_counts - old_counts
        removed = old_counts - new_counts
        if added or removed:
            for item in new:
                canonical = canonical_json(item)
                if added[canonical] > 0:
                    changes.add(path, "added", new=_preview(item))
                    added[canonical] -= 1
            for item in old:
                canonical = canonical_json(item)
                if removed[canonical] > 0:
                    changes.add(path, "removed", old=_preview(item))
                    removed[canonical] -= 1
        elif old_counts != new_counts or canonical_json(old) != canonical_json(new):
            changes.add(path, "reordered", old_count=len(old), new_count=len(new))
        return
    try:
        same = canonical_json(old) == canonical_json(new)
    except (TypeError, ValueError):
        same = old == new
    if not same:
        changes.add(path, "changed", old=_preview(old), new=_preview(new))


def _finding_diff(
    old_findings: list[Any], new_findings: list[Any]
) -> tuple[list[Any], list[Any], int]:
    old_counts = _multiset(old_findings)
    new_counts = _multiset(new_findings)
    removed_counts = old_counts - new_counts
    added_counts = new_counts - old_counts
    removed: list[Any] = []
    for item in old_findings:
        canonical = canonical_json(item)
        if removed_counts[canonical] > 0:
            removed.append(item)
            removed_counts[canonical] -= 1
    added: list[Any] = []
    for item in new_findings:
        canonical = canonical_json(item)
        if added_counts[canonical] > 0:
            added.append(item)
            added_counts[canonical] -= 1
    unchanged = len(new_findings) - len(added)
    return added, removed, unchanged


def _report_summary(label: str, report: dict[str, Any]) -> dict[str, Any]:
    seal = verify_seal(report)
    seal_block = report.get("seal")
    fingerprint = seal_block.get("fingerprint") if isinstance(seal_block, dict) else None
    return {
        "label": label,
        "module": report.get("module"),
        "version": report.get("version"),
        "status": report.get("status"),
        "timestamp_utc": report.get("timestamp_utc"),
        "seal_present": seal["seal_present"],
        "seal_valid": bool(seal["valid"]) if seal["seal_present"] else None,
        "seal_fingerprint": fingerprint if isinstance(fingerprint, str) else None,
    }


def _finding_title(item: Any) -> str:
    if isinstance(item, dict):
        title = item.get("title", item.get("check", "Finding"))
        return str(title)[:200]
    return _preview(item)


def _finding_detail(item: Any) -> str:
    if isinstance(item, dict):
        detail = item.get("detail", item.get("evidence", ""))
        return str(detail)[:500]
    return ""


def compare_reports(
    old: dict[str, Any],
    new: dict[str, Any],
    old_label: str = "old",
    new_label: str = "new",
) -> dict[str, Any]:
    """Compare two NOXTRACE report dictionaries and return a drift report."""
    target = f"{old_label} -> {new_label}"
    for label, report in ((old_label, old), (new_label, new)):
        if not isinstance(report, dict) or report.get("tool") != "NOXTRACE":
            return make_report(
                "Report Drift Lens", target, "error",
                f"{label} input is not a NOXTRACE JSON report.",
            )
        if not isinstance(report.get("data"), dict) or not isinstance(report.get("findings"), list):
            return make_report(
                "Report Drift Lens", target, "error",
                f"{label} report is missing a data object or findings list.",
            )
    if old.get("module") != new.get("module"):
        return make_report(
            "Report Drift Lens", target, "error",
            f"Reports belong to different modules ({old.get('module')!r} vs {new.get('module')!r}); "
            "compare reports from the same module.",
        )

    added_findings, removed_findings, unchanged_findings = _finding_diff(
        old["findings"], new["findings"]
    )
    changes = _Changes()
    _diff_values(old["data"], new["data"], "data", changes)
    status_change = None
    if old.get("status") != new.get("status"):
        status_change = {"from": old.get("status"), "to": new.get("status")}
    target_changed = old.get("target") != new.get("target")

    old_summary = _report_summary(old_label, old)
    new_summary = _report_summary(new_label, new)
    seal_mismatches = [
        label
        for label, summary in ((old_label, old_summary), (new_label, new_summary))
        if summary["seal_present"] and summary["seal_valid"] is False
    ]
    seal_mismatch = bool(seal_mismatches)
    drift_count = (
        len(added_findings)
        + len(removed_findings)
        + changes.total
        + (1 if status_change else 0)
        + (1 if target_changed else 0)
        + len(seal_mismatches)
    )

    findings: list[dict[str, Any]] = []
    if old_summary["seal_present"] and old_summary["seal_valid"] is False:
        findings.append({
            "severity": "HIGH",
            "title": f"Input report seal mismatch: {old_label}",
            "detail": "The supplied report's Witness Seal does not match its contents; treat its values as untrusted.",
        })
    if new_summary["seal_present"] and new_summary["seal_valid"] is False:
        findings.append({
            "severity": "HIGH",
            "title": f"Input report seal mismatch: {new_label}",
            "detail": "The supplied report's Witness Seal does not match its contents; treat its values as untrusted.",
        })
    if target_changed:
        findings.append({
            "severity": "MEDIUM",
            "title": "Target changed between reports",
            "detail": f"{_preview(old.get('target'))} -> {_preview(new.get('target'))}",
        })
    for item in added_findings:
        severity = item.get("severity", "REVIEW") if isinstance(item, dict) else "REVIEW"
        findings.append({
            "severity": str(severity)[:20],
            "title": "New finding: " + _finding_title(item),
            "detail": _finding_detail(item) or "Finding is present only in the new report.",
        })
    for item in removed_findings:
        findings.append({
            "severity": "INFO",
            "title": "Resolved finding: " + _finding_title(item),
            "detail": _finding_detail(item) or "Finding is present only in the old report.",
        })
    if status_change:
        findings.append({
            "severity": "INFO",
            "title": "Report status changed",
            "detail": f"{status_change['from']} -> {status_change['to']}",
        })
    for change in changes.items:
        parts = [f"{key}={value}" for key, value in change.items() if key not in {"path", "kind"}]
        findings.append({
            "severity": "INFO",
            "title": f"Data drift: {change['path']} ({change['kind']})",
            "detail": "; ".join(parts) if parts else f"{change['path']} {change['kind']}",
        })
    findings_truncated = len(findings) > MAX_DRIFT_FINDINGS
    findings = findings[:MAX_DRIFT_FINDINGS]

    notes = [
        "Drift is a review prompt based only on the two supplied report files; it does not prove root cause or compromise.",
        "Timing-only fields (data.elapsed_seconds) are ignored so repeated scans can be compared.",
        "Seal validity checks internal consistency only; compare recorded fingerprints separately when you need an out-of-band check.",
    ]
    for label, summary in ((old_label, old_summary), (new_label, new_summary)):
        if summary["seal_present"] and summary["seal_valid"] is False:
            notes.append(f"{label} report failed Witness Seal verification.")
        elif not summary["seal_present"]:
            notes.append(f"{label} report has no Witness Seal (legacy or altered report); integrity was not checked.")
        else:
            notes.append(f"{label} report Witness Seal verified.")
    if target_changed:
        notes.append("The two reports refer to different targets; confirm that this comparison is intentional.")

    status = "warning" if drift_count or seal_mismatch else "ok"
    if drift_count == 0:
        summary = "No differences found between the two reports (apart from metadata and ignored timing fields)."
    else:
        summary = (
            f"Found {len(added_findings)} added and {len(removed_findings)} removed finding(s), "
            f"{changes.total} data change(s), status_changed={bool(status_change)}, "
            f"target_changed={target_changed}."
        )
        if seal_mismatch:
            summary += f" {len(seal_mismatches)} input report(s) failed Witness Seal verification."
    data = {
        "old": old_summary,
        "new": new_summary,
        "identical": drift_count == 0,
        "drift_count": drift_count,
        "status_change": status_change,
        "target_change": {"from": old.get("target"), "to": new.get("target")} if target_changed else None,
        "findings_added": added_findings,
        "findings_removed": removed_findings,
        "findings_unchanged_count": unchanged_findings,
        "data_changes": changes.items,
        "data_changes_truncated": changes.total > len(changes.items),
        "drift_findings_truncated": findings_truncated,
    }
    return make_report("Report Drift Lens", target, status, summary, data, findings, notes)


def compare_report_files(old_path: str, new_path: str) -> dict[str, Any]:
    """Load two report files and return a Drift Lens report."""
    try:
        old = load_report_file(old_path)
        new = load_report_file(new_path)
    except ValueError as exc:
        return make_report(
            "Report Drift Lens", f"{old_path} -> {new_path}", "error", str(exc)
        )
    return compare_reports(old, new, str(old_path), str(new_path))
