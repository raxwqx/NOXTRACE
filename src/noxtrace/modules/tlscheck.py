"""TLS handshake and certificate validation using Python's trusted CA store."""

from __future__ import annotations
import math
import re
import socket
import ssl
from noxtrace.modules.urlintel import normalize_url_host
from noxtrace.reporting import make_report

_CONTROL = re.compile(r"[\x00-\x20\x7f-\x9f]")


def inspect_tls(host: str, port: int = 443, timeout: float = 4.0) -> dict:
    hostname = host.strip().strip("[]") if isinstance(host, str) else ""
    if (
        not hostname
        or len(hostname) > 253
        or _CONTROL.search(hostname)
    ):
        return make_report("TLS Inspection", str(host), "error", "Provide a hostname/IP, a port in range 1-65535, and a timeout between 0.5 and 30 seconds.")
    try:
        hostname = normalize_url_host(hostname)
    except ValueError as exc:
        return make_report("TLS Inspection", str(host), "error", f"Invalid hostname: {exc}")
    if (
        not isinstance(port, int)
        or isinstance(port, bool)
        or not 1 <= port <= 65535
        or not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or not math.isfinite(timeout)
        or not 0.5 <= timeout <= 30.0
    ):
        return make_report("TLS Inspection", str(host), "error", "Provide a hostname/IP, a port in range 1-65535, and a timeout between 0.5 and 30 seconds.")
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=max(1.0, min(timeout, 10.0))) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as secured:
                try:
                    cert = secured.getpeercert() or {}
                except (ssl.SSLError, ValueError):
                    cert = {}
                cipher = secured.cipher()
                data = {"port": port, "tls_version": secured.version(), "cipher": cipher[0] if cipher else None, "certificate_verified": bool(cert), "subject": cert.get("subject"), "issuer": cert.get("issuer"), "not_before": cert.get("notBefore"), "not_after": cert.get("notAfter"), "alpn_protocol": secured.selected_alpn_protocol()}
                findings = []
                version = secured.version() or ""
                if version in {"TLSv1", "TLSv1.1", "SSLv3"}:
                    findings.append({"severity": "HIGH", "title": "Legacy TLS version", "detail": version})
                if not cert:
                    findings.append({"severity": "MEDIUM", "title": "No peer certificate presented", "detail": "The handshake completed without a certificate object; review the endpoint configuration."})
                notes = ["The result reflects this machine's trust store and current network path."]
                if cert:
                    notes.append("The peer certificate validated against the local trusted CA store.")
                return make_report("TLS Inspection", f"{hostname}:{port}", "warning" if findings else "ok", "TLS handshake completed with certificate validation enabled.", data, findings, notes)
    except ssl.SSLCertVerificationError as exc:
        return make_report("TLS Inspection", f"{hostname}:{port}", "warning", "TLS certificate validation failed.", {"port": port, "certificate_verified": False, "error": str(exc)}, [{"severity": "HIGH", "title": "Certificate validation failed", "detail": str(exc)}], ["Check hostname, expiry, trust chain, and local clock. NOXTRACE does not silently disable validation."])
    except (OSError, ssl.SSLError, TimeoutError, ValueError) as exc:
        return make_report("TLS Inspection", f"{hostname}:{port}", "error", f"TLS connection failed: {type(exc).__name__}: {exc}", {"port": port})
