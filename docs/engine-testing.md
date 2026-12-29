# Engine testing

This page explains how to test the optional polyglot engines locally.

## Python

```bash
python3 -m compileall -q src tests
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

On systems where only `python` is available, use `python` instead of `python3`. On Windows PowerShell, set `$env:PYTHONPATH = "src"` before running the tests, or run `./scripts/check-all.sh` from Git Bash/WSL.

## Go

```bash
cd engines/go
go test ./...
```

## Rust

```bash
cargo test --manifest-path engines/rust/Cargo.toml
cargo run --quiet --manifest-path engines/rust/Cargo.toml -- pcap ../../examples/empty.pcap
```

## C

```bash
cc -std=c11 -O2 -Wall -Wextra -Werror engines/c/system_audit.c -o /tmp/noxtrace-c
/tmp/noxtrace-c
```

The C engine must print valid JSON and report `network_activity: false`.

## Java

```bash
java engines/java/NoxtracePomAudit.java examples/pom-sample.xml
```

## All available checks

```bash
./scripts/check-all.sh
```

The script skips engines whose compiler or runtime is not installed.
