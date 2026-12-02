---
name: security
description: Scans a Laravel for Rust application for security problems (vulnerable crates and npm packages, unsafe settings, exposed files and missing headers) with the security-for-laravel-rust package. Use when asked whether the application is secure, when updating dependencies for security, before a release, or when setting up a scheduled security report.
---

# Security scanner

```sh
laravel security:check                       # dependencies and settings
laravel security:check --url https://shop.example   # and the running site
laravel security:check --json                # for other tools
laravel security:check --fail-on high        # exit code 1 from this severity on, for CI
laravel security:check --mail --unless-clean # the report by email, only when something was found
```

- Fix findings in the order of their severity: `critical`, `high`, `medium`, `low`.
- A vulnerable dependency names the version that fixes it: `cargo update -p <crate>` or `npm update <package>`, then run the tests and scan again.
- A settings finding names the environment variable to change. Change it in the production environment, not in `.env.example`.
- The names and versions of the dependencies are sent to the OSV database (`api.osv.dev`), and nothing else is. `--skip-dependencies` sends nothing.
- A clean report means none of these checks found something. It is not a penetration test.

## In code

```rust
let report = security::scan(&security::Scan::default()).await?;

for finding in &report.findings {
    println!("{:?}: {}", finding.severity, finding.title);
}
```

## Scheduled, by email

```rust
schedule.command("security:check --mail --unless-clean").daily_at("07:00");
```

with `SECURITY_MAIL_TO=security@example.com`.

## Agents

With `mcp-for-laravel-rust` registered, agents get `security_scan`.
