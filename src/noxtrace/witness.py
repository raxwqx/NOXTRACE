"""Blind-Side Manifest and Witness Seal: scope disclosure plus offline integrity.

Every NOXTRACE report declares what its module checks and does NOT check, and
carries a SHA-256 content seal. The seal is a self-contained integrity check,
not a digital signature or proof of authorship.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

MAX_REPORT_BYTES = 25 * 1024 * 1024
SEAL_ALGORITHM = "sha256"
SEAL_CANONICALIZATION = "NOXTRACE-SEAL-v1"
FINGERPRINT_PREFIX = "NT-"
FINGERPRINT_HEX_LENGTH = 12

# Module scope cards. Keep these conservative: they describe the module's
# intent, not a promise that every check ran successfully.
MANIFEST_PROFILES: dict[str, dict[str, Any]] = {
    "IP Intelligence": {
        "method": "local classification",
        "network": "none by default; configured resolver only when --ptr is requested",
        "checked": ["IPv4/IPv6 syntax and address-class flags", "optional PTR name lookup"],
        "not_checked": ["geolocation", "reputation or threat feeds", "ownership", "ASN or allocation data"],
    },
    "DNS Intelligence": {
        "method": "resolver query",
        "network": "configured DNS resolver; optional dnspython for MX/NS/TXT/CNAME/PTR",
        "checked": ["selected DNS record types returned by the configured resolver"],
        "not_checked": ["DNSSEC validation", "zone transfers", "reputation", "passive DNS history", "cache freshness"],
    },
    "Domain Validation": {
        "method": "static syntax validation",
        "network": "none",
        "checked": ["IDNA/ASCII hostname normalization", "label and length syntax"],
        "not_checked": ["domain registration or ownership", "DNS resolution", "reputation", "content or intent"],
    },
    "URL Inspection": {
        "method": "static URL parsing",
        "network": "none; page is never opened",
        "checked": ["scheme, host, port and path syntax", "IDNA host normalization", "malformed percent-escape and backslash hints"],
        "not_checked": ["page content or JavaScript", "redirect behavior", "malware or reputation", "whether a site is safe"],
    },
    "TCP Port Scan": {
        "method": "bounded active TCP connect checks",
        "network": "authorized target only; up to 4 resolved addresses and up to 256 ports",
        "checked": ["whether a TCP connection was accepted for each requested address/port pair"],
        "not_checked": ["UDP ports", "service or version fingerprinting", "exploitation", "stealth or evasion", "definitive firewall state"],
    },
    "Web Security Audit": {
        "method": "bounded active HTTP review",
        "network": "authorized target only; one HEAD request, redirects not followed",
        "checked": ["HTTP status and response headers returned to HEAD", "selected security headers", "Set-Cookie flag hints", "HSTS presence on HTTPS"],
        "not_checked": ["GET responses or page bodies", "rendered JavaScript behavior", "redirect destinations", "other paths or subdomains", "exploitability"],
    },
    "TLS Inspection": {
        "method": "bounded active TLS handshake",
        "network": "authorized target only; one TLS handshake",
        "checked": ["leaf certificate validation against the local trust store", "negotiated TLS version, cipher and ALPN", "visible leaf certificate metadata"],
        "not_checked": ["full protocol/cipher matrix", "certificate transparency history", "revocation status", "application behavior or exploitability"],
    },
    "File Fingerprint": {
        "method": "local read-only hashing",
        "network": "none; file is not modified or uploaded",
        "checked": ["SHA-256, SHA-512 and BLAKE2b digests", "file size and size metadata"],
        "not_checked": ["malware detection", "code signature or provenance", "whether file content is safe"],
    },
    "Log Triage": {
        "method": "local heuristic line matching",
        "network": "none",
        "checked": ["line numbers and rule names for bundled patterns up to --max-lines"],
        "not_checked": ["full log content in the report", "timeline reconstruction or cross-host correlation", "complete log coverage", "proof of compromise"],
    },
    "Source Code Audit": {
        "method": "local static pattern matching",
        "network": "none",
        "checked": ["selected risky-pattern regexes in supported source files up to configured limits"],
        "not_checked": ["compilation or execution", "data-flow/taint analysis", "dependency vulnerabilities", "elimination of false positives"],
    },
    "Java Dependency Review": {
        "method": "local XML inventory",
        "network": "none",
        "checked": ["dependency coordinates declared in the local pom.xml", "version-pattern review hints"],
        "not_checked": ["CVE lookup", "transitive dependency resolution", "effective POM/profile evaluation", "Maven build execution"],
    },
    "OSV Vulnerability Lookup": {
        "method": "explicit online advisory lookup",
        "network": "public OSV.dev API; package name, version and ecosystem only after explicit --online",
        "checked": ["advisory records returned by OSV for the exact package/version/ecosystem query"],
        "not_checked": ["runtime exploitability", "transitive dependency tree", "private or non-OSV intelligence", "proof that a package is vulnerability-free"],
    },
    "Local System Snapshot": {
        "method": "local host metadata collection",
        "network": "local hostname address resolution through the configured resolver",
        "checked": ["hostname, platform/runtime metadata, effective UID where supported, resolved local addresses"],
        "not_checked": ["process list", "open ports", "installed packages", "credentials or private files", "overall security posture"],
    },
    "IOC Classifier": {
        "method": "offline syntax classification",
        "network": "none; no reputation lookup",
        "checked": ["whether the indicator matches IP, hash-length, URL or domain syntax"],
        "not_checked": ["reputation or blocklists", "maliciousness", "malware family attribution", "historical context"],
    },
    "Password Audit": {
        "method": "local heuristic estimate",
        "network": "none; supplied value is not stored or transmitted",
        "checked": ["length, character-class diversity, rough entropy estimate and small common-example list"],
        "not_checked": ["breach corpora", "dictionary or cracking resistance", "hash algorithm or reuse detection", "policy compliance"],
    },
    "Case Note": {
        "method": "local structured note",
        "network": "none",
        "checked": ["researcher-authored case name and observation are preserved with length/control-character limits"],
        "not_checked": ["truth or verification of the observation", "automated verdict", "redaction of sensitive content"],
    },
    "Report Verification": {
        "method": "local integrity verification",
        "network": "none",
        "checked": ["Witness Seal digest consistency and optional out-of-band fingerprint match"],
        "not_checked": ["authenticity of the author", "truth of report contents", "digital signature or PKI trust"],
    },
    "Report Drift Lens": {
        "method": "local report comparison",
        "network": "none",
        "checked": ["differences in findings, data fields, status and seal validity between two saved NOXTRACE reports"],
        "not_checked": ["root cause of a change", "activity between assessments", "changes outside the compared report fields"],
    },
}

_DEFAULT_PROFILE: dict[str, Any] = {
    "method": "unspecified module",
    "network": "unknown",
    "checked": [],
    "not_checked": ["Module scope profile is not defined; review the module documentation."],
}


def manifest_for(module: str, status: str) -> dict[str, Any]:
    """Return the Blind-Side Manifest for a report module and status."""
    profile = MANIFEST_PROFILES.get(module, _DEFAULT_PROFILE)
    manifest: dict[str, Any] = {
        "method": profile["method"],
        "network": profile["network"],
        "run_completed": status != "error",
        "checked": list(profile["checked"]),
        "not_checked": list(profile["not_checked"]),
        "human_review_required": status != "error",
    }
    if status == "error":
        manifest["note"] = (
            "The command reported an error; coverage lists describe the module's intended "
            "checks, not necessarily checks that completed."
        )
    return manifest


def canonical_json(value: Any) -> str:
    """Deterministic JSON encoding used for seal hashing."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def load_report_file(path_value: str, max_bytes: int = MAX_REPORT_BYTES) -> dict[str, Any]:
    """Load a JSON report with size limits and clear, non-traceback errors."""
    try:
        path = Path(path_value).expanduser()
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        raise ValueError(f"Could not open report path: {exc}") from exc
    try:
        if not path.is_file():
            raise ValueError("Report path is not an existing regular file.")
        if path.stat().st_size > max_bytes:
            raise ValueError(f"Report exceeds the {max_bytes} byte safety cap.")
        raw = path.read_text(encoding="utf-8")
    except ValueError:
        raise
    except (OSError, UnicodeError, RuntimeError) as exc:
        raise ValueError(f"Could not read JSON report: {exc}") from exc
    try:
        payload = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Report is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("Report root must be a JSON object.")
    return payload


def report_digest(report: dict[str, Any]) -> str:
    """SHA-256 digest of a report with the top-level `seal` field removed."""
    payload = {key: value for key, value in report.items() if key != "seal"}
    encoded = canonical_json(payload).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def fingerprint_for_digest(digest: str) -> str:
    """Short human-comparable fingerprint shown in reports and tickets."""
    return FINGERPRINT_PREFIX + digest[:FINGERPRINT_HEX_LENGTH].upper()


def attach_seal(report: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of the report with a fresh Witness Seal attached."""
    sealed = {key: value for key, value in report.items() if key != "seal"}
    digest = report_digest(sealed)
    sealed["seal"] = {
        "algorithm": SEAL_ALGORITHM,
        "canonicalization": SEAL_CANONICALIZATION,
        "digest": digest,
        "fingerprint": fingerprint_for_digest(digest),
    }
    return sealed


def verify_seal(report: Any) -> dict[str, Any]:
    """Check a report's Witness Seal without trusting the seal's own digest."""
    if not isinstance(report, dict):
        return {
            "seal_present": False, "valid": False, "reason": "Report root must be a JSON object.",
            "algorithm": None, "fingerprint": None, "expected_digest": None, "computed_digest": None,
        }
    seal = report.get("seal")
    try:
        computed = report_digest(report)
    except (TypeError, ValueError) as exc:
        return {
            "seal_present": isinstance(seal, dict), "valid": False,
            "reason": f"Report cannot be canonicalized for hashing: {exc}",
            "algorithm": None, "fingerprint": None, "expected_digest": None, "computed_digest": None,
        }
    if not isinstance(seal, dict):
        return {
            "seal_present": False, "valid": False, "reason": "Report has no Witness Seal.",
            "algorithm": None, "fingerprint": None, "expected_digest": None, "computed_digest": computed,
        }
    algorithm = seal.get("algorithm")
    canonicalization = seal.get("canonicalization")
    expected = seal.get("digest")
    fingerprint = seal.get("fingerprint")
    result: dict[str, Any] = {
        "seal_present": True, "valid": False, "reason": "",
        "algorithm": algorithm, "fingerprint": fingerprint,
        "expected_digest": expected if isinstance(expected, str) else None,
        "computed_digest": computed,
    }
    if algorithm != SEAL_ALGORITHM or canonicalization != SEAL_CANONICALIZATION:
        result["reason"] = "Unsupported seal algorithm or canonicalization."
        return result
    if not isinstance(expected, str) or len(expected) != 64:
        result["reason"] = "Seal digest is malformed."
        return result
    if expected.lower() != computed:
        result["reason"] = "Seal digest does not match report contents."
        return result
    if not isinstance(fingerprint, str) or fingerprint.upper() != fingerprint_for_digest(computed):
        result["reason"] = "Seal fingerprint does not match the digest."
        return result
    result["valid"] = True
    result["reason"] = "Seal digest and fingerprint match."
    return result
