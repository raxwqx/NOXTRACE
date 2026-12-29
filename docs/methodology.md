# NOXTRACE methodology and limits

## Analysis categories

- **Local/static:** IP classification, URL parsing, domain syntax, indicator syntax, file hashing, password heuristics, source-code pattern review, Maven XML inventory, log-pattern matching, and classic-PCAP metadata inventory.
- **Resolver-based:** DNS lookups and an explicitly requested PTR lookup use the local system's configured resolver.
- **Active, bounded:** TCP connect scans, a single HTTP `HEAD` header audit, and a TLS handshake require the `--authorized` confirmation in the CLI.
- **Report integrity:** every report-producing module emits a Blind-Side Manifest and a Witness Seal; `verify` and `diff` (Drift Lens) inspect saved reports entirely offline.

## Input normalization and validation

- Hostnames and domains accept exactly one trailing dot for compatibility with fully qualified names. Multiple trailing dots are rejected rather than silently trimmed. URL hosts also reject malformed DNS labels, control characters, and broken bracketed IPv6 literals while retaining valid IPv4, IPv6, and IDN forms.
- Internationalized hostnames are normalized to their IDNA ASCII form for domains and URL reports.
- DNS, domain, URL, scan, TLS, and OSV inputs are rejected when they contain whitespace or terminal control characters. This prevents untrusted text from injecting terminal escape sequences or malformed network requests.
- PTR lookup requires an IP address. Requesting PTR for a hostname produces an explanatory note instead of an invalid reverse lookup.
- File, log, Maven, and source-audit paths are expanded safely. Unresolvable `~user` paths and embedded NUL bytes return an error report instead of raising an exception.
- Maven XML is capped at 5 MB, log triage requires a positive line limit, and source review is bounded by file and byte limits.
- OSV ecosystems and timeouts are validated before a request is sent. Malformed advisory rows are skipped, counted, and excluded from the parsed advisory list; only the first 500 records are processed and a truncation note is added when more are returned.
- `web-audit` and `tls` require finite timeouts within explicit bounds (`0.1-30` and `0.5-30` seconds respectively), and the validated value is passed directly to the network call without silent clamping. Web cookie flags are matched by exact attribute name (`Secure`, `HttpOnly`, `SameSite`), not by substring search in the cookie text.
- Log triage stores at most 1000 match records while still counting every match and noting stored truncation. Reaching the line safety limit produces `warning` with `data.truncated: true`, notes, and any findings already collected. Source audit rejects boolean limits, stops at 1000 matches, and sets `matches_truncated` only when matches actually exceed the cap. Runtime record-type values passed to DNS intelligence are validated before lookup.
- TCP port lists reject booleans; duplicate ports are deduplicated and sorted before the port-count check, counting, and scanning. HTTP/TLS/OSV timeout values are validated by each module and passed through as supplied. The Go engine deduplicates and sorts resolved addresses (IPv4 before IPv6) and reports when address truncation occurs; the Java POM engine considers direct child elements only and escapes all JSON control characters.

## Evidence language

An open TCP port only proves that a TCP connection was accepted at the time of the check. A missing HTTP header is a configuration review item. A version string is not proof of a vulnerable build. Syntax classification and password entropy estimates are heuristics. Each report should be interpreted in its stated scope.

## Blind-Side Manifest and Witness Seal

Every report includes:

- `manifest`: module method, network behavior, `checked`, `not_checked`, and `human_review_required`. For `status: "error"` reports, `run_completed` is `false` and a note states that coverage lists describe intended checks, not completed ones.
- `seal`: SHA-256 over canonical JSON (`sort_keys=True`, compact separators, UTF-8, JSON `allow_nan=False`) of the report with the top-level `seal` field removed. The `NT-` fingerprint is the first 12 uppercase hex digits of the digest. The seal is attached to every report created by `make_report`, including error reports.

The seal is an **unkeyed** integrity check. It detects accidental changes and edits made without recomputing the digest, but it is not a digital signature, does not prove authorship, and can be recomputed by anyone who rewrites the report. For out-of-band verification, record the `NT-...` fingerprint separately and pass it with `verify --fingerprint`.

`verify` loads a JSON report with a size cap (25 MB), checks the seal and optional expected fingerprint, and reports: valid -> `ok` (exit `0`); missing seal -> `warning` with a finding (exit `0`, or `3` with `--fail-on-findings`); mismatched seal, malformed seal, fingerprint mismatch, malformed fingerprint, invalid JSON, or non-object root -> `error` (exit `2`).

`diff` (Drift Lens) accepts two JSON reports from the same module and compares findings (as multisets), `data` recursively, report status, and target. Lists report added/removed elements or `reordered` when only order changed; `data.elapsed_seconds` is ignored. Added/removed findings, target change, status change, and input seal mismatches count toward `data.drift_count`; any of them makes `data.identical` false and the report `warning`. If either input has a present but invalid seal, a high-severity integrity finding is added even when data matches, and the summary names the failed verification. Data changes are capped at 200 and findings at 250, with truncation flags. Different modules, wrong tools, or malformed report structure return an error report.

## Automation exit status

Report-producing commands return `0` when the command completed without findings, `2` when the command could not complete or a report could not be written, and `3` when `--fail-on-findings` was supplied and the report contains findings. Exit code `2` takes precedence over `3`. A finding remains a review lead; automation should attach the report for human review rather than treating a non-zero code as proof of exploitability.

## Operational limits

The Python and Go TCP scanners limit each scan to 256 unique ports, cap worker concurrency, and use short configurable timeouts. Web header review performs one `HEAD` request and does not follow redirects. The TLS module validates certificates with the operating system/Python trust store and does not silently disable verification. The Rust engine reads classic PCAP files offline and does not support PCAPNG in this version.

## Reports

JSON and HTML reports are written atomically through a temporary file in the destination directory, so an interrupted write does not truncate an existing report. Human-readable output strips ANSI and terminal control sequences from untrusted report fields and displays the manifest summary and `NT-` seal fingerprint. Reports can still contain target hostnames, paths, local metadata, or analyst notes; review them before sharing.

## Privacy

No telemetry or upload service is implemented. Local reports can still contain hostnames, local machine metadata, file paths, or analyst notes. Inspect them before sharing. Password test values are not copied to report fields or echoed by the CLI.
