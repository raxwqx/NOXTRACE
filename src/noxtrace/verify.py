"""Verify Witness Seals and optional out-of-band fingerprints of saved reports."""

from __future__ import annotations

import re
from typing import Any

from noxtrace.reporting import make_report
from noxtrace.witness import (
    fingerprint_for_digest,
    load_report_file,
    verify_seal,
)

_FINGERPRINT = re.compile(r"^NT-[0-9A-F]{12}$")


def _normalize_fingerprint(value: str) -> str:
    raw = value.strip().upper() if isinstance(value, str) else ""
    if raw and not raw.startswith("NT-"):
        raw = "NT-" + raw
    if not _FINGERPRINT.fullmatch(raw):
        raise ValueError("Expected fingerprint must look like NT- followed by 12 hexadecimal characters.")
    return raw


def verify_report_document(
    report: Any, label: str, expected_fingerprint: str | None = None
) -> dict[str, Any]:
    """Verify a parsed report and return a Report Verification report."""
    expected: str | None = None
    if expected_fingerprint is not None:
        try:
            expected = _normalize_fingerprint(expected_fingerprint)
        except ValueError as exc:
            return make_report("Report Verification", str(label), "error", str(exc))
    seal = verify_seal(report)
    computed_digest = seal.get("computed_digest")
    computed_fingerprint = (
        fingerprint_for_digest(computed_digest) if isinstance(computed_digest, str) else None
    )
    fingerprint_matches = expected == computed_fingerprint if expected is not None else None
    status = "ok"
    findings: list[dict[str, Any]] = []
    if not seal["seal_present"]:
        status = "warning"
        findings.append({
            "severity": "MEDIUM",
            "title": "Witness Seal missing",
            "detail": "The report has no seal object, so it was not produced by a sealed NOXTRACE release or its seal was removed.",
        })
    elif not seal["valid"]:
        status = "error"
        findings.append({
            "severity": "HIGH",
            "title": "Witness Seal mismatch",
            "detail": seal["reason"],
        })
    if expected is not None and not fingerprint_matches:
        status = "error"
        findings.append({
            "severity": "HIGH",
            "title": "Fingerprint mismatch",
            "detail": f"Expected {expected}, but the supplied report content hashes to {computed_fingerprint or 'unavailable'}.",
        })
    if status == "ok":
        summary = "Report content matches its Witness Seal" + (
            " and the recorded fingerprint." if expected is not None else "."
        )
    elif status == "warning":
        summary = "Report has no Witness Seal; integrity cannot be confirmed from the file alone."
    else:
        summary = "Report integrity check failed; treat the report contents as modified or mismatched."
    notes = [
        "The Witness Seal is an unkeyed SHA-256 integrity check: it detects accidental or unsealed edits, but someone who rewrites a report can recompute it.",
        "For a stronger check, record the NT- fingerprint separately (for example in a ticket) and pass it with --fingerprint.",
        "Verification covers this JSON file's integrity only; it does not prove the report's findings or authorship.",
    ]
    if expected is not None and fingerprint_matches:
        notes.append("The out-of-band fingerprint matched the report contents.")
    module = report.get("module") if isinstance(report, dict) else None
    data = {
        "seal_present": seal["seal_present"],
        "seal_valid": bool(seal["valid"]),
        "reason": seal["reason"],
        "algorithm": seal.get("algorithm"),
        "computed_fingerprint": computed_fingerprint,
        "expected_fingerprint": expected,
        "fingerprint_matches": fingerprint_matches,
        "computed_digest": computed_digest,
        "seal_digest": seal.get("expected_digest"),
        "report_module": module if isinstance(module, str) else None,
        "report_version": report.get("version") if isinstance(report, dict) else None,
        "report_timestamp_utc": report.get("timestamp_utc") if isinstance(report, dict) else None,
    }
    return make_report("Report Verification", str(label), status, summary, data, findings, notes)


def verify_report_file(path_value: str, expected_fingerprint: str | None = None) -> dict[str, Any]:
    """Load a JSON report from disk and verify its Witness Seal."""
    try:
        report = load_report_file(path_value)
    except ValueError as exc:
        return make_report("Report Verification", str(path_value), "error", str(exc))
    return verify_report_document(report, str(path_value), expected_fingerprint)
