# Operations quick guide

## Fast start

```bash
./noxtrace
```

Or install into a local environment:

```bash
./install.sh
source .venv/bin/activate
noxtrace --help
```

## Safe test setup

Use a loopback service for initial connectivity checks. For example, start a local HTTP server in a separate terminal:

```bash
python3 -m http.server 8000 --bind 127.0.0.1
```

Then, in the NOXTRACE project terminal:

```bash
./noxtrace scan 127.0.0.1 --ports 8000 --authorized
./noxtrace web-audit http://127.0.0.1:8000 --authorized
```

The `--authorized` option is an explicit scope acknowledgement, not a way to make unauthorized use acceptable.

## Exit codes and automation

Every report-producing command accepts `--fail-on-findings`. This is useful in shell pipelines and CI jobs that should stop when a review-worthy result appears.

| Code | Meaning |
| --- | --- |
| `0` | The command completed and the report contains no findings. |
| `2` | The command could not complete, or a report file could not be written. Check the error message and the report status. |
| `3` | The command completed and the report contains at least one finding. Findings are review hints, not proof of a vulnerability. |

Example:

```bash
noxtrace code-audit ./src --json --fail-on-findings
```

`--fail-on-findings` works together with `--json`, `--output`, and `--html`. When both an error and findings are possible, the error code `2` takes precedence.

```bash
# Stop a pipeline when the source review reports findings
if ! noxtrace code-audit ./src --json --fail-on-findings > review.json; then
  echo "Review findings were reported; inspect review.json."
fi
```

## Report files

`--output` and `--html` write to a temporary file and then move it into place, so an interrupted write does not truncate an existing report. Invalid paths, unresolvable `~user` expansions, and unwritable directories return a clear message and exit code `2`.

Every report carries a Blind-Side Manifest (`manifest`) and a Witness Seal (`seal`, fingerprint `NT-...`). To verify a saved report or compare two saved reports from the same module offline:

```bash
noxtrace verify reports/dns.json
noxtrace verify reports/dns.json --fingerprint NT-ABCDEF123456
noxtrace diff reports/scan-before.json reports/scan-after.json
```

`verify` returns `2` when the seal or expected fingerprint does not match, and `3` for a seal-less legacy report only when `--fail-on-findings` is supplied. `diff` returns `0` when no drift is found, `2` on invalid input, and `3` with `--fail-on-findings` when drift or an input seal mismatch is reported. Record the `NT-...` fingerprint outside the report itself if you need an out-of-band integrity check; the seal is unkeyed and not a digital signature.

## Report integrity and drift

- `manifest` states `method`, `network`, `checked`, and `not_checked` for every module. Error reports set `run_completed: false`.
- `verify` caps report reads at 25 MB and rejects invalid JSON or non-object roots with an error report.
- `diff` compares findings, `data`, status, and target; it flags target changes and input seal mismatches and ignores `data.elapsed_seconds`.
- The Witness Seal digest covers every report field except `seal` itself, so changing a timestamp, version, note, finding, or manifest breaks the seal unless it is recomputed.

## Input limits

NOXTRACE rejects whitespace and terminal control characters in DNS names, domains, URLs, scan targets, TLS hosts, and OSV coordinates. It also caps Maven XML input at 5 MB, log triage at an explicit positive line limit (storing at most 1000 match records), source review at `--max-files` and 1000 matches, saved-report reads at 25 MB, and TCP scans at 256 unique ports. `web-audit` timeouts must be finite and between 0.1 and 30 seconds; TLS timeouts must be between 0.5 and 30 seconds. These are safety limits, not a substitute for authorization.
