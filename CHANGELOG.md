# Changelog

## 0.3.1 - 2026-12-28

### Fixed

- `install.sh` wrapper now falls back to `python` when `python3` is unavailable, and `engine bash-check` reports a clear error with exit code `2` instead of crashing when Bash is missing.
- Log triage at the line safety limit now produces a structured `warning` report with findings, notes, and `data.truncated` instead of a bare early return; source audit marks `matches_truncated` only when more than 1000 matches exist.
- `web-audit` parses cookie attributes (`Secure`, `HttpOnly`, `SameSite`) by attribute name, so values such as `SecureFlag=1` or spaceless `;SameSite=Lax` no longer cause false positives or negatives. Validated timeouts are passed to network calls directly without silent clamping in web, TLS, and OSV checks.
- TCP port validation rejects boolean values and deduplicates/sorts ports before scanning; URL host validation rejects control characters, malformed labels, and broken bracketed IPv6 literals.
- Drift Lens counts input seal mismatches in `drift_count`, sets `data.identical` to `false`, and mentions the failed seal in the summary.
- Go TCP engine deduplicates and deterministically sorts resolved addresses (IPv4 before IPv6) and adds a note when more than four addresses are truncated. Java POM engine reads direct child elements only and escapes all JSON control characters.

### Changed

- README (Turkish), English README, operations/methodology/testing docs, and captures refreshed for v0.3.1, including regenerated terminal screenshots and hidden text captures.
- Version bumped to `0.3.1` in `pyproject.toml` and `src/noxtrace/__init__.py`.

## 0.3.0 - 2026-12-19

### Added

- **Blind-Side Manifest:** every report now includes a `manifest` with the module's method, network behavior, `checked` list, `not_checked` list, and `human_review_required` flag. Terminal reports show a condensed `Scope` / `Not checked` view.
- **Witness Seal:** every report carries a canonical SHA-256 `seal` over all report fields except `seal`, plus a short `NT-...` fingerprint. Error reports are sealed too.
- **`verify` command:** offline verification of a saved JSON report with optional out-of-band `--fingerprint NT-...` matching. Distinguishes valid (`ok`), missing seal (`warning`), and tampered/malformed/mismatched reports (`error`). Interactive menu entries 18–19 and report-loader size cap (25 MB) included.
- **`diff` command (Drift Lens):** offline comparison of two saved reports from the same module. Reports added/removed findings, recursive `data` changes, status changes, target changes, list reordering, and input seal mismatches while ignoring `data.elapsed_seconds`. Supports `--json`, `--output`, `--html`, and `--fail-on-findings`.
- 27 new unit tests covering seals, verification, Drift Lens, CLI exit codes, and audit regressions.

### Fixed

- `web-audit` now requires a finite timeout in the 0.1–30 second range before any request is built.
- `tls` now requires a finite timeout in the 0.5–30 second range instead of silently clamping invalid values.
- OSV lookup validates timeout before network use, notes when advisory records beyond the first 500 were skipped, and exposes `records_truncated`.
- Log triage counts every match while storing at most 1000 match rows, preventing unbounded memory use on large logs and reporting `matches_stored`.
- Source-code audit rejects boolean limit values and reports `matches_truncated` when the 1000-match cap is reached, with an explicit note.
- DNS intelligence validates that all requested record types are strings before performing lookups.
- Drift Lens truncation now keeps input seal-mismatch findings at the top of the report and flags changed targets explicitly.

### Changed

- Version bumped to `0.3.0` in `pyproject.toml` and `src/noxtrace/__init__.py`.
- README (Turkish), English README, methodology, operations guide, security policy, and this changelog updated for the new features and hardening.

## 0.2.0 - 2026-11-19

### Added

- `--fail-on-findings` for every report-producing command. When the report contains findings the process exits with code `3`; command errors return `2`; a completed report without findings returns `0`. The flag works together with `--json`, `--output`, and `--html`.
- Turkish and English documentation for automation exit codes and the new hardening behavior.

### Fixed

- DNS and domain normalization now accept exactly one trailing dot and reject repeated trailing dots instead of silently trimming them.
- PTR lookups require an IP address. A hostname PTR request now receives an explicit note, and resolver failures are handled without crashing.
- Unresolvable `~user` paths and embedded NUL bytes in file, log, Maven, and source-audit paths return an error report instead of raising an exception.
- JSON and HTML reports are written atomically; invalid or unwritable destinations return a clear error and exit code `2`.
- DNS names, domains, URLs, scan targets, TLS hosts, and OSV coordinates containing whitespace or terminal control characters are rejected before use.
- URL reports now use normalized IDNA and trailing-dot hostnames. Malformed percent escapes and backslashes are flagged.
- `web-audit` rejects control characters before building a request, avoiding an unhandled `InvalidURL` exception.
- `log --max-lines` rejects zero, negative, and non-integer limits.
- `pom-audit` enforces a 5 MB file-size cap and handles NUL/parse errors cleanly.
- OSV checks reject unsupported ecosystems before any network request, skip malformed advisory rows, count them in the report, and validate alias/severity shapes.
- TLS inspection handles a missing peer certificate object without crashing.
- Local resolver addresses are sorted numerically with IPv4 before IPv6.
- Case notes enforce length limits and reject terminal control characters while still allowing line breaks and tabs in observations.
- Terminal output strips ANSI and control sequences from untrusted report values.
- CLI scan port-parse errors now produce a complete report envelope with `tool`, `version`, and `timestamp_utc`.

### Changed

- Python CI now runs on Ubuntu, Windows, and macOS across Python 3.10-3.13. The Go, Rust, C, and Java smoke jobs are retained.
- The README, English guide, methodology, operations notes, and security policy were updated for the new feature and fixes.

## 0.1.1 - 2026-10-16

- Reworked the main README as a detailed Turkish onboarding guide and kept the English guide in `README_EN.md`.
- Added terminal captures for the interactive menu, local IP classification, and bounded loopback port check.
- Expanded installation, troubleshooting, command examples, optional engine requirements, and safety explanations.
- Added the README screenshot assets under `assets/screenshots/`.

- Added an original animated cyber-fox/skull startup GIF and a matching offline truecolor terminal animation.
- Added `--no-intro` and `NOXTRACE_NO_INTRO=1` controls to skip the splash.
- Included pre-rendered terminal frames so startup animation requires no image library or internet access.
- Added tests for bundled animation assets and the skip flag.

## 0.1.0 - 2026-10-16

- Initial public-ready NOXTRACE workbench scaffold.
- Added Python CLI, numbered dark-terminal UI, JSON/HTML reporting, DNS/IP/domain/URL, bounded TCP scanning, web header and TLS review, file fingerprinting, log triage, source-pattern audit, Maven dependency inventory, IOC classification, local password heuristic, and case notes.
- Added optional Go, Rust, C, Java, and Bash engines.
- Added offline Python unit tests and GitHub Actions workflows.
