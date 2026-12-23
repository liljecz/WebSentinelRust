# WebSentinel (Rust Fork)

**Web Security Posture Auditor** — High-performance CLI tool written in Rust (ported from [Racd25/WebSentinel](https://github.com/Racd25/WebSentinel) in Go) that audits web security configurations, detecting TLS weaknesses, missing security headers, insecure cookie flags, and information exposure.

## Why Rust?

Beyond memory safety and zero-cost abstractions, this Rust port eliminates key bottlenecks from the original sequential Go implementation:

- **Full async concurrency (`tokio::join!`)**: TLS inspection, HTTP→HTTPS redirect check, main HTTPS audit, and sensitive path scanning all run concurrently instead of sequentially.
- **Single-pass main request**: Headers, cookies, and exposure header checks share a single `GET /` response (1 request instead of 3) over a pooled `reqwest` + `rustls` + HTTP/2 client.
- **Concurrent path scanning**: Soft-404 detection followed by parallel `join_all` scanning across all sensitive paths.
- **Release optimizations**: Compiled with `opt-level = 3`, `lto = true`, and `codegen-units = 1`.

## What it does

- **TLS audit**: Protocol versions (TLS 1.2/1.3, detecting handshake failures for legacy TLS 1.0/1.1), certificate expiration & chain trust (`rustls` + `webpki-roots` + `x509-parser`), weak cipher detection, HTTP→HTTPS redirection
- **Security headers**: HSTS, CSP (`unsafe-inline`, `unsafe-eval`, `data:`), `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`
- **Cookie flags**: Validates `Secure`, `HttpOnly`, and `SameSite` attributes on all `Set-Cookie` headers
- **Information exposure**: Detects exposed sensitive paths (`.git/HEAD`, `.env`, backups, etc.) with soft-404 protection and revealing headers (`Server`, `X-Powered-By`)

Produces an **A–F grade** (100-point score) and generates executive reports in **HTML** and **JSON**.

## Usage

```bash
cargo run --release -- --target example.com
```

Or using the compiled binary:

```bash
websentinel --target example.com
websentinel -t example.com --json report.json --html report.html
```

## Build from source

```bash
git clone https://github.com/liljecz/WebSentinelRust.git
cd WebSentinelRust
cargo build --release
```

The optimized binary will be at `target/release/websentinel` (or `target/release/websentinel.exe` on Windows).
