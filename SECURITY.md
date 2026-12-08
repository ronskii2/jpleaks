# Security Policy

## Reporting a Vulnerability

Please report security issues privately rather than opening a public GitHub issue.

- **Private reporting:** Use GitHub Security Advisories on this repository (`Security` -> `Report a vulnerability`).
- **What to include:** Affected rule or component, minimal reproduction input (synthetic data only — **never** include real credentials or real My Numbers), and expected vs actual behavior.
- **Response timeline:** We aim to acknowledge reports within 48 hours and release a fix within 7 days for high-impact issues (such as bypasses, ReDoS, or redaction failures).

## Security Model & Guarantees

1. **100% offline execution:** `jpleaks` never opens network sockets, sends telemetry, or calls third-party APIs. It is designed for confidential repositories, database dumps, and production logs.
2. **ReDoS immunity:** Pattern matching uses Rust's `regex` engine (finite-automata, linear-time guarantees; no backtracking). Lines longer than 16 KiB and files larger than `--max-file-bytes` (default 5 MiB) are skipped to bound memory and runtime.
3. **Safe CI logging (redacted by default):** Matched values are masked (`cJrA****oysX`) across text, JSON, and SARIF outputs unless `--no-redact` is explicitly set.
4. **Binary safety:** Files containing null bytes in the first 8 KiB are skipped automatically.

## Out of Scope

- Live validity verification of discovered API tokens (intentionally omitted to keep `jpleaks` strictly offline).
- Detecting prefixless tokens embedded in unstructured text with no surrounding service keyword or HTTP header (see *Honest boundaries* in `README.md`).
