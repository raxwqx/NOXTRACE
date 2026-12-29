<div align="center">
  <img src="assets/noxtrace.svg" width="210" alt="NOXTRACE electric-blue skull and serpent emblem" />
  <br />
  <img src="assets/noxtrace-intro.gif" width="780" alt="Original animated electric-blue cyber fox-skull mask with circuit traces" />
  <h1>NOXTRACE</h1>
  <p><strong>One command. Multiple engines. A clearer security picture.</strong></p>
  <p>A dark, modular security workbench for authorized network assessment, web configuration reviews, local forensics, and structured reporting.</p>
  <p>
    <img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-60A5FA?logo=python&logoColor=white" />
    <img alt="MIT License" src="https://img.shields.io/badge/License-MIT-64748B.svg" />
    <img alt="No required runtime dependencies" src="https://img.shields.io/badge/Runtime%20dependencies-None-334155.svg" />
    <a href="https://github.com/raxwqx/NOXTRACE/actions/workflows/tests.yml"><img alt="Tests" src="https://github.com/raxwqx/NOXTRACE/actions/workflows/tests.yml/badge.svg?branch=main" /></a>
  </p>
  <p><code>Python · Go · Rust · C · Java · Bash</code></p>
  <p><a href="README.md">🇹🇷 Türkçe kullanım kılavuzu</a></p>
  <p><a href="#-features">Features</a> · <a href="#-terminal-screenshots">Screenshots</a> · <a href="#-installation">Installation</a> · <a href="#-usage-guide">Usage</a> · <a href="#-polyglot-engines">Polyglot engines</a> · <a href="#-troubleshooting">Troubleshooting</a> · <a href="#-security-boundaries-and-privacy">Security boundaries</a></p>
</div>

---

## 🌑 What is NOXTRACE?

**NOXTRACE** is an original, extensible command-line workbench. Its Python CLI acts as the entry point, while optional Go, Rust, C, Java, and Bash engines handle specialized jobs. The interface uses a graphite-black palette, white/gray text, and electric-blue accents.

The goal is not to promise that one tool can find every vulnerability. It is to provide **useful, testable modules that explain what they checked, what they found, and what they did not do**. Every report therefore carries a scope card and an integrity fingerprint, and active network actions require an explicit `--authorized` acknowledgement.

> [!IMPORTANT]
> Use active network checks only against systems you own or have explicit permission to assess. NOXTRACE does not include DDoS functionality, stealth/evasion features, credential attacks, exploit delivery, or automated vulnerability exploitation.

## 👀 Terminal screenshots

### Animated startup

The GIF above previews the original startup artwork. In an interactive terminal, a short bundled ANSI-frame animation plays before the menu; no image viewer, network connection, or image library is required. Use `--no-intro` or `NOXTRACE_NO_INTRO=1` to skip it.

### Interactive menu

![NOXTRACE interactive terminal menu](assets/screenshots/menu.png)

### IP intelligence output

![Captured output from NOXTRACE IP intelligence](assets/screenshots/ip-intelligence.png)

### Bounded TCP check on the local loopback interface

![Example NOXTRACE port-check output for 127.0.0.1](assets/screenshots/local-port-scan.png)

<sub>These images were rendered from real v0.3.1 CLI output; they show the Witness Seal fingerprint and the <code>Scope</code> / <code>Not checked</code> manifest lines. IP and port-scan results are examples from one run: timestamps and fingerprints change on every run, and another machine may report different results. The port-check example targets only the local loopback address <code>127.0.0.1</code>.</sub>

## ✨ Features

| Module | What it actually does | Network activity |
|---|---|---|
| **IP Intelligence** | Classifies IPv4/IPv6 addresses: global, private, loopback, link-local, multicast, reserved and unspecified. Optional PTR lookup. | Local analysis; PTR only when requested. |
| **DNS Intelligence** | A/AAAA through the configured resolver. Optional MX/NS/TXT/CNAME lookups through `dnspython`. | DNS queries to the configured resolver. |
| **Domain Validator** | Normalizes IDN hostnames and validates syntax offline. | None. |
| **URL Inspector** | Parses URL structure and flags basic syntax concerns without opening the URL. | None. |
| **Bounded TCP Scan** | TCP connect checks for up to 256 unique selected ports, with timeouts and a concurrency cap. | Active connections; explicit `--authorized` required. |
| **Web Header Audit** | One HTTP `HEAD` request; checks common security headers and cookie flags. Does not follow redirects or send attack payloads. | One request; explicit `--authorized` required. |
| **TLS Inspection** | Validates the peer certificate against the local trust store and reports the negotiated TLS version/cipher. | One TLS handshake; explicit `--authorized` required. |
| **File Fingerprinting** | Computes SHA-256, SHA-512 and BLAKE2b locally. | None; file is not changed or uploaded. |
| **Log Triage** | Checks local logs for a small set of review-worthy patterns; outputs line numbers/rule names, not entire matching lines. | None. |
| **Source Code Audit** | Reviews common source files for risky patterns such as dynamic evaluation, disabled TLS validation, unsafe deserialization, shell invocation and DOM injection sinks. | None; files stay local. |
| **Java/Maven Review** | Reads a local `pom.xml`, inventories dependency coordinates, and flags versions for manual review. | None; not a CVE database scan. |
| **OSV Package Check** | Looks up a selected package/version in the public OSV vulnerability database when you explicitly opt in. | Sends package name/version/ecosystem to OSV.dev; `--online` is required. |
| **IOC Classifier** | Categorizes an IP, domain, URL or hash-shaped value offline. | None; no reputation API. |
| **Password Test-Value Audit** | Estimates length and character diversity locally without retaining or printing the supplied value. | None. Use a test phrase, never a reused real password. |
| **Case Notes & Reports** | Structures analyst-authored observations; produces terminal, JSON, and standalone HTML reports. | Local file output. |
| **Local System Information** | Summarizes hostname, OS/platform, architecture, Python version, effective user ID, and local hostname address resolution. | Hostname resolution may consult the configured name service; no process list or private files are collected. |
| **Automation exit status** | `--fail-on-findings` returns exit code `3` when a report contains findings, `2` on command errors, and `0` for a completed report with no findings. | None. |
| **Polyglot engines** | Optional Go TCP scanner, Rust classic-PCAP inventory, C system snapshot, Java Maven inventory, and Bash lab readiness check. | Depends on the selected engine; some are local-only. |
| **Blind-Side Manifest & Witness Seal** | Every report declares what the module checked and did not check (`manifest`) and carries a SHA-256 seal over its canonical content (`seal`, with an `NT-...` fingerprint). | None; fully local. |
| **Report Verification & Drift Lens** | Verifies a saved JSON report's seal (optionally against an out-of-band `NT-...` fingerprint) and compares findings, data, status, and target changes between two saved reports offline. | None. |

A missing header, open port, old dependency pattern, or syntax flag is **not automatically a confirmed vulnerability**. Results are review leads, not a substitute for expert validation.

## 📦 Requirements

### Core

- Linux, macOS, or Windows. The Python core CLI runs on all three. The `./noxtrace`, `./install.sh`, and `./scripts/check-all.sh` helpers are Bash scripts (on Windows use WSL/Git Bash, or run `python -m noxtrace` with `PYTHONPATH=src`).
- Python **3.10+** for the core tool.
- `unzip` (or the operating system's archive tool) for a ZIP download, and `git` for cloning.
- No required Python runtime dependencies for the core CLI.

Check the Python version:

```bash
python3 --version
# If only the python command is available:
python --version
```

### Optional tools

| Tool | When it is needed |
| --- | --- |
| `dnspython` | MX, NS, TXT, and CNAME records beyond A/AAAA. |
| Go | Go-based bounded TCP scanner engine. |
| Rust + Cargo | Classic-PCAP offline metadata engine (does not claim PCAPNG support). |
| C compiler (`cc`) | C-based local system snapshot. |
| Java 11+ | Maven inventory engine that runs the Java source file directly. |
| Bash | Local lab readiness check (`engine bash-check`). |
| Internet access | Optional OSV vulnerability lookups and `./install.sh --dns`. |

If optional toolchains are missing, the main Python interface keeps working.

## 🚀 Installation

The commands below use Bash (Linux/macOS/WSL/Git Bash). Native Windows terminals can use `python -m noxtrace` with `PYTHONPATH=src`.

> **Windows note:** from the project root in cmd run `set PYTHONPATH=src`, or in PowerShell run `$env:PYTHONPATH="src"`, then run `python -m noxtrace` (or `py -m noxtrace`). Use WSL or Git Bash for `./install.sh`, `./noxtrace`, and the Bash engine.

### Option A: Download ZIP

1. Open the repository page and select **Code → Download ZIP**.
2. Extract it into a working folder, for example:

```bash
mkdir -p ~/projeler
unzip ~/Downloads/NOXTRACE.zip -d ~/projeler
cd ~/projeler/NOXTRACE
```

> If the archive was downloaded as `NOXTRACE (1).zip` or another name, use the real path in the command.

3. Make the launchers executable:

```bash
chmod +x ./noxtrace ./install.sh
```

4. Start the workbench:

```bash
./noxtrace
```

In an interactive terminal, the bundled animation plays before the numbered menu opens. The core CLI works without any installation step. Use `./noxtrace --no-intro` to skip the animation.

### Option B: Install the command name

From the project root:

```bash
./install.sh
noxtrace
```

The installer creates a lightweight launcher at `~/.local/bin/noxtrace`. The core tool needs no pip install and no virtual environment. If your shell says `command not found`, add `~/.local/bin` to `PATH`. For Zsh:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
```

For Bash, use `~/.bashrc` instead. Then verify:

```bash
noxtrace --version
noxtrace
```

Use `noxtrace --no-intro` to skip the animated startup splash, or set `NOXTRACE_NO_INTRO=1` for a one-session opt-out. The standalone GIF preview is in `assets/noxtrace-intro.gif`; the terminal animation uses pre-rendered ANSI frames so Pillow is not required at runtime.

For optional full DNS record support:

```bash
./install.sh --dns
noxtrace dns example.com --types A AAAA MX NS TXT CNAME
```

The `--dns` option needs internet access to create a project-local `.venv` and install `dnspython` there. The generated launcher automatically uses that environment.

### Option C: Clone with Git

```bash
mkdir -p ~/projeler
cd ~/projeler
git clone https://github.com/raxwqx/NOXTRACE.git
cd NOXTRACE
./install.sh
noxtrace
```

To update later:

```bash
cd ~/projeler/NOXTRACE
git pull
```

## 🧭 Usage guide

### Opening the interface

```bash
# From inside the project folder
./noxtrace

# After install.sh, from any folder
noxtrace
```

Type the number of a menu option and press `Enter`. Choose `20` (**Exit**) to quit; `0`, `q`, `quit`, and `exit` also close the menu. Menu entries `18` and `19` are Witness Seal verification and Drift Lens comparison.

From the command line:

```bash
noxtrace --version
noxtrace --help
noxtrace about
```

To skip the animated intro:

```bash
./noxtrace --no-intro
# or
noxtrace --no-intro
```

To disable the intro for one session:

```bash
NOXTRACE_NO_INTRO=1 noxtrace
```

### 1. Inspect an IP address

```bash
noxtrace ip 8.8.8.8
```

Classification is computed **locally** with Python's `ipaddress` module. To also request a real reverse DNS record:

```bash
noxtrace ip 8.8.8.8 --ptr
```

`--ptr` may query DNS; ordinary IP classification does not contact reputation or geolocation services.

### 2. Query DNS records

```bash
noxtrace dns example.com --types A AAAA
```

For MX, NS, TXT, and CNAME records, install the optional DNS extra first:

```bash
./install.sh --dns
noxtrace dns example.com --types A AAAA MX NS TXT CNAME
```

DNS queries are visible to your configured resolver.

### 3. Check domain and URL syntax

```bash
# Offline domain syntax validation
noxtrace domain example.com

# URL syntax inspection; does not open the page
noxtrace url 'https://example.com/login?campaign=test'
```

URL Inspector does not visit links, follow redirects, or send payloads. Hostnames are normalized to IDNA ASCII form when appropriate; control characters, malformed DNS labels, and broken bracketed IPv6 literals are rejected.

### 4. Bounded TCP port checks

Use this only on your own machine or in a lab you are authorized to test:

```bash
noxtrace scan 127.0.0.1 --ports 22,80,443 --timeout 0.2 --authorized
```

`--authorized` confirms that you own the target or have explicit permission. The scanner allows at most 256 unique ports and 32 concurrent connections. Duplicate ports are deduplicated and sorted before scanning; invalid values (including booleans in the module API) are rejected before any connection is attempted. Only TCP connect checks are implemented; no UDP scan, stealth, evasion, or service exploitation. **An open port is not automatically a vulnerability.**

### 5. Web headers and TLS

Replace `YOUR-LAB-HOST` with your own lab host or a target you are explicitly authorized to assess:

```bash
noxtrace web-audit https://YOUR-LAB-HOST --authorized
noxtrace tls YOUR-LAB-HOST --port 443 --authorized
```

Web audit sends a single `HEAD` request, does not follow redirects, and does not send attack payloads. Cookie flags (`Secure`, `HttpOnly`, `SameSite`) are parsed by attribute name rather than by substring search, so values such as `SecureFlag=1` are not treated as `Secure`, while spaceless forms such as `;SameSite=Lax` are still recognized. TLS inspection validates the certificate against the local trust store and reports connection parameters. Web (`0.1–30` s) and TLS (`0.5–30` s) timeouts are validated and then passed directly to the network call without silent clamping. These commands connect to the network and must not be used against systems you do not own or have permission to test.

### 6. Fingerprint a local file

```bash
noxtrace hash ./examples/sample.log
```

Hashes are computed locally without changing or uploading the file.

### 7. Review local logs or source code

```bash
# Review selected patterns in a log file
noxtrace log ./examples/sample.log

# Scan source code for common risky patterns offline
noxtrace code-audit ./src
```

These are static checks. Matches can be false positives, and a clean result does not prove that code is secure. Log triage avoids copying full matching lines into the report. If it reaches the line safety limit, it still returns a structured `warning` report with `data.truncated: true`, any findings collected so far, explanatory notes, and a summary. Source audit sets `matches_truncated` to `true` only when more than 1000 matches actually exist; exactly 1000 matches is not marked as truncated.

### 8. Inventory Java/Maven dependencies

```bash
noxtrace pom-audit ./examples/pom-sample.xml
```

This inventories dependencies in `pom.xml` as an aid to manual review. It is not a full CVE scanner by itself. The optional Java engine reads direct child elements only and escapes all JSON control characters.

### 9. Query known package vulnerabilities with OSV

This feature uses the internet and requires explicit consent. For example:

```bash
noxtrace osv-check requests 2.31.0 --ecosystem PyPI --online
```

Only the package name, version, and ecosystem are sent to OSV.dev. A matching advisory does not prove that the package is exploitable in your application.

### 10. IOC syntax, password test-values, and case notes

```bash
# Offline IP/domain/URL/hash syntax classification
noxtrace ioc 8.8.8.8

# Use a made-up TEST phrase, never a real password
noxtrace password-audit

# Turn an observation into a structured report
noxtrace case-note lab-01 'Expected test service was reachable'

# Return exit code 3 when a report contains findings (useful in CI)
noxtrace code-audit ./src --json --fail-on-findings
```

Password audit prompts with hidden input when no value argument is given. It does not crack passwords, try wordlists, or store the supplied value in the report. Never enter a real or reused password.

### 11. Local system information, engine status, and scope

```bash
# Local host and Python runtime metadata
noxtrace local-info

# Availability of Go, Rust, C, Java, and Bash tools
noxtrace engines

# Example local Bash lab readiness check
noxtrace engine bash-check

# Scope and safety philosophy
noxtrace about
```

`local-info` collects only hostname, platform, architecture, Python version, effective user ID, and local address resolution for the hostname; it does not read process lists, credential stores, or private user files. `engines` prints JSON showing which optional engines are available. Missing optional engines do not block the Python commands.

## 📄 JSON and HTML reports

Most analysis commands can print to the terminal, emit JSON, or write a standalone HTML report:

```bash
mkdir -p reports
noxtrace ip 8.8.8.8 --json
noxtrace dns example.com --types A AAAA --output reports/dns.json
noxtrace web-audit https://YOUR-LAB-HOST --authorized --html reports/web-audit.html
```

Review reports before sharing. They can include target hostnames, local metadata, file paths, or text you supplied.

### Blind-Side Manifest, Witness Seal, and report verification

Every report carries two additional fields:

- **`manifest` (Blind-Side Manifest):** a scope card describing the module's method, the checks it performed (`checked`), and what it deliberately does not check (`not_checked`). The terminal view shows it as `Scope` and `Not checked` lines; error reports mark `run_completed: false`.
- **`seal` (Witness Seal):** a SHA-256 digest of the entire report body (excluding `seal`) over canonical JSON, a short `NT-...` fingerprint, and the algorithm/canonicalization identifiers.

```bash
# Verify a saved report seal and an optional out-of-band fingerprint
noxtrace verify reports/dns.json
noxtrace verify reports/dns.json --fingerprint NT-ABCDEF123456

# Compare two saved reports offline (Drift Lens)
noxtrace diff reports/scan-before.json reports/scan-after.json
noxtrace diff reports/scan-before.json reports/scan-after.json --json --fail-on-findings
```

**Limit of the seal:** the Witness Seal is an unkeyed integrity check. It detects accidental edits and changes made without recomputing the seal, but anyone who rewrites a report can recompute it. It is not a digital signature or proof of authorship. For a stronger check, record the `NT-...` fingerprint separately (for example in a ticket) and compare it with `--fingerprint`. A report whose contents no longer match its seal returns an error status and exit code `2` from `verify`; a legacy report with no seal is reported as `warning` and returns `3` only when `--fail-on-findings` is set.

**Drift Lens:** compares two NOXTRACE JSON reports from the same module. It reports added/removed findings, changes under `data`, status transitions, and target changes. Timing-only fields such as `data.elapsed_seconds` are ignored so repeated scans stay comparable. If either input report's seal fails verification, Drift Lens adds a high-severity mismatch finding, counts the mismatch in `data.drift_count`, sets `data.identical` to `false`, and mentions the failed seal in the summary. Any drift or integrity mismatch makes the report `warning`, so `--fail-on-findings` returns `3`. Comparing different modules returns an error report.

### Automation exit codes

Every report-producing command accepts `--fail-on-findings`:

```bash
noxtrace code-audit ./src --json --fail-on-findings
```

| Exit code | Meaning |
| --- | --- |
| `0` | Completed, no findings in the report. |
| `2` | Command could not complete, or the report file could not be written. |
| `3` | Completed, and the report contains at least one finding. |

The flag works with `--json`, `--output`, and `--html`. Errors take precedence over findings, so a failed command returns `2` even when `--fail-on-findings` is set. A finding is still a review lead, not proof of a vulnerability. Reports are written atomically; an interrupted write cannot truncate an existing file.

```bash
if ! noxtrace code-audit ./src --json --fail-on-findings > review.json; then
  echo "Review findings were reported; inspect review.json."
fi
```

## 🧬 Polyglot engines

The Python CLI is the stable entry point. Other languages are optional companions with independent tasks, not labels added for decoration.

| Language | Engine | Command |
|---|---|---|
| **Python** | Main CLI, analysis modules, and reporting | `noxtrace --help` |
| **Go** | Bounded TCP connect scanner | `noxtrace engine go-scan 127.0.0.1 22,80,443 --authorized` |
| **Rust** | Offline classic-PCAP metadata inventory (not PCAPNG) | `noxtrace engine rust-pcap ./examples/empty.pcap` |
| **C** | Local OS/hostname/architecture/effective-UID snapshot | `noxtrace engine c-system` |
| **Java** | Local Maven `pom.xml` inventory with XML external entities disabled | `noxtrace engine java-pom ./examples/pom-sample.xml` |
| **Bash** | Local toolchain readiness check; makes no network requests | `noxtrace engine bash-check` |

Inspect what's available on your machine:

```bash
noxtrace engines
noxtrace engine bash-check
```

Go and C binaries are built on demand when their engine command is run. Rust compiles through Cargo when requested. Java uses source-file mode and therefore works best with a JDK 11 or newer. The Go engine deduplicates and deterministically sorts resolved addresses (IPv4 before IPv6) and adds a note when more than four addresses are truncated. The Java engine reads direct child XML elements and escapes all JSON control characters. Missing optional toolchains do not prevent the Python CLI from working.

## 🧪 Tests and development

Run from the repository root:

```bash
./scripts/check-all.sh
```

The script runs Python compilation and unit tests and whichever Go, C, Java, and Rust engine checks are available. Engines whose toolchain is not installed are skipped. For engine-specific commands and notes, see [docs/engine-testing.md](docs/engine-testing.md). To run the Python tests alone:

```bash
python3 -m compileall -q src tests
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

GitHub Actions is configured in `/.github/workflows/tests.yml`: Python compilation and unit tests run on Ubuntu, Windows, and Intel macOS (`macos-15-intel`) across Python 3.10–3.13; Go/C/Java polyglot smoke checks and the Rust PCAP smoke check run in separate Ubuntu jobs.

## 🗺️ Project structure

```text
NOXTRACE/
├── assets/
│   ├── noxtrace.svg
│   ├── noxtrace-intro.gif
│   └── screenshots/             # Terminal captures shown in this README
├── docs/                        # Methodology, operations, and engine-testing.md
├── engines/
│   ├── bash/                    # Local lab readiness check
│   ├── c/                       # Local system snapshot
│   ├── go/                      # Bounded TCP scanner
│   ├── java/                    # Maven dependency inventory
│   └── rust/                    # Offline classic-PCAP inventory
├── examples/                    # Harmless log/POM fixtures and a zero-packet classic PCAP
├── scripts/                     # Check and test scripts
├── src/noxtrace/
│   ├── modules/                 # Independent analysis modules
│   ├── intro.py                 # Offline animated terminal splash player
│   ├── intro_frames.ansi        # Pre-rendered frames (no Pillow needed at runtime)
│   ├── cli.py                   # Commands and interactive menu
│   ├── reporting.py             # JSON/HTML reporting
│   ├── witness.py               # Blind-Side Manifest, Witness Seal, size-capped loader
│   ├── verify.py                # Offline seal/fingerprint verification
│   ├── drift.py                 # Offline report comparison (Drift Lens)
│   └── ui.py                    # Dark theme and terminal components
├── .github/workflows/tests.yml  # Ubuntu/Windows/macOS + polyglot CI
├── tests/                       # Offline unit and regression tests
├── install.sh
├── noxtrace                     # Project-local launcher
├── pyproject.toml
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
├── README.md
└── README_EN.md
```

## 🧯 Troubleshooting

### `python3: command not found`

Python 3.10+ may not be installed. On Debian/Ubuntu/Kali:

```bash
sudo apt update
sudo apt install python3
```

On macOS, `python3` usually comes with Xcode Command Line Tools or Homebrew. On Windows, use the python.org installer or the `py` launcher. If only the `python` command exists, use it in place of `python3`.

### `unzip: command not found`

```bash
sudo apt install unzip
```

On macOS and Windows you can also extract the archive with the file manager.

### `bash: command not found` / Bash engine fails

`engine bash-check` looks for Bash and returns a clear error with exit code `2` if it is missing. On Windows, install WSL or Git Bash, or use the Python commands directly.

### `Permission denied: ./noxtrace`

From the project folder:

```bash
chmod +x ./noxtrace ./install.sh
```

### `noxtrace: command not found`

Run `./install.sh` first, then make sure `~/.local/bin` is on `PATH` (see the installation section). From inside the project folder, `./noxtrace` always works as an alternative; on Windows, use `python -m noxtrace`.

### Commands do not work in a native Windows terminal

`./noxtrace` and `./install.sh` are Bash scripts. From the project root in cmd run `set PYTHONPATH=src`, or in PowerShell run `$env:PYTHONPATH="src"`, then run `python -m noxtrace`; alternatively use WSL or Git Bash.

### Intro animation does not appear

A narrow terminal window, `NO_COLOR`, or `TERM=dumb` can disable the animation. Use `./noxtrace --no-intro` to go straight to the menu. Skipping the animation does not affect analysis modules.

### Go/Rust/C/Java engine does not work

The relevant runtime or compiler may be missing. Check with `noxtrace engines`. Python commands remain available for missing optional engines.

## 🔒 Security boundaries and privacy

- Use active checks only on systems you own or are explicitly authorized to assess.
- No DDoS, stress flooding, stealth/evasion, credential guessing, exploit payloads, or automated exploitation are included.
- TCP scanning is limited to a maximum of 256 unique ports, 32 workers, and four resolved addresses.
- Duplicate ports are deduplicated and sorted; boolean port values are rejected before any network activity.
- The web module sends a single `HEAD` request, does not follow redirects, and does not inject payloads. Cookie flags are parsed by attribute name.
- TLS validation uses the local trust store. Certificate failures are reported rather than silently bypassed.
- Validated web/TLS/OSV timeout values are passed directly to network calls rather than silently clamped.
- DNS queries use the configured resolver. IP/domain/URL syntax checks and file hashes are local.
- DNS names, domains, URLs, scan targets, TLS hosts, and OSV coordinates are rejected when they contain whitespace or terminal control characters. URL host validation also rejects malformed DNS labels and broken bracketed IPv6 literals.
- Log triage at the line safety limit returns `warning` with `data.truncated: true` and notes; source audit marks `matches_truncated` only when matches exceed 1000.
- JSON/HTML reports are written atomically; invalid report paths return a clear error instead of a traceback. Terminal output strips control sequences from untrusted values.
- Log triage returns matching line numbers/rule names rather than full matching content.
- Password audit accepts only a local test value and deliberately never stores/prints the supplied secret. Prefer a made-up phrase.
- Every report includes a scope manifest and a SHA-256 Witness Seal. The seal is an unkeyed integrity check, not a digital signature or proof of authorship; record the `NT-...` fingerprint separately when you need out-of-band confirmation.
- Drift Lens counts input seal mismatches as drift (`data.identical: false`, mismatch included in `data.drift_count`) and flags them in the summary.
- Remove tokens, passwords, private details, and sensitive file paths before sharing reports.
- Heuristic output requires human validation. OSV checks query published upstream records but do not prove runtime exploitability. This project does not claim complete vulnerability detection.

Read [SECURITY.md](SECURITY.md), [docs/methodology.md](docs/methodology.md), [docs/operations.md](docs/operations.md), and [docs/engine-testing.md](docs/engine-testing.md) for more detail.

## 🤝 Contributing

Small, testable modules are preferred. A new module should document its network behavior, scope limits, data collected, failure modes, and tests. See [CONTRIBUTING.md](CONTRIBUTING.md).

## 📜 License

MIT. See [LICENSE](LICENSE).

<div align="center">
  <strong>NOXTRACE</strong><br />
  <sub>Know what was checked. Know what was not. 🖤🔵</sub>
</div>
