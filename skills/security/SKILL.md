---
name: security
description: Scans a Laravel for Rust application for security problems with the security-for-laravel-rust package, which looks up every crate in Cargo.lock and every package in package-lock.json for known vulnerabilities, checks settings such as APP_DEBUG and the session cookie, and with a URL checks the running site for missing security headers and served files such as .env. Use when asked whether the application is secure, to run a security check or audit, to find or update vulnerable dependencies ("cargo audit", "npm audit", a CVE or RUSTSEC advisory), to check an application before a release or after a deployment, to add a security gate to CI, or to set up a scheduled security report by email.
---

# Security scanner

The `security` crate checks the application itself: its locked dependencies, its settings, and what its running site sends and serves. It adds no routes and no middleware.

Reach for it to answer "is anything known to be wrong here" and to fix what it finds. Not the right tool for:

- refusing attackers at request time (scanners, attacks in the URL, block lists): `firewall-for-laravel-rust`;
- deciding what AI crawlers may do: `ai-bots-for-laravel-rust`;
- flaws in the application's own code, such as a missing authorization check or an injection: the scanner doesn't read code. Review the code for those.

## The loop

1. **Scan.** Call `security_scan`, or run `laravel security:check --json`. Findings come most severe first: `critical`, `high`, `medium`, `low`, `info`.
2. **Fix the most severe finding.** Each one carries `fix`, which says what to do.
3. **Run the tests**, then scan again. Stop when nothing at `medium` or above is left, and tell the user what remains and why.

Report findings by their `id` and `severity`. A clean report means these checks found nothing. Don't call the application secure because of it.

## The command and the tool

```sh
laravel security:check                             # dependencies and settings
laravel security:check --url https://shop.example  # and the running site
laravel security:check --json                      # one object: findings, dependencies_checked, skipped
laravel security:check --fail-on high              # exit status 1 from this severity on (default: medium)
laravel security:check --skip-dependencies         # nothing is sent to the OSV database
laravel security:check --mail --unless-clean       # the report by email, only when something was found
```

Also `--mail-to <ADDRESSES>`, `--cargo-lock <PATH>`, and `--package-lock <PATH>`.

The MCP tool `security_scan` takes two flags: `site` also visits the application's own address (`APP_URL`, and no other), `skip_dependencies` leaves the dependencies out. It answers with the same object as `--json`. A caller with a token of its own needs the ability `security.read`. When the site wasn't visited, `skipped` says "Pass --url": for the tool, that is `site`.

Read `skipped` in every report: it names what wasn't checked, such as a lock file that wasn't found, or the production settings when `APP_ENV` isn't `production`.

## Fixing a finding

| Finding | What to do |
| --- | --- |
| A dependency (`category: dependency`, `id` such as `RUSTSEC-2020-0071` or `GHSA-...`) | `fix` names the version, as in `Update lodash to 4.17.21 or later.`: `cargo update -p <crate>` for `ecosystem: crates.io`, `npm update lodash` for `npm`. When the fixed version isn't a compatible update, change the requirement in `Cargo.toml` or `package.json` and tell the user. When the dependency comes in through another one, update that one |
| "No fixed version of ... is published" | Don't remove the dependency unasked. Tell the user and propose a replacement |
| A setting (`category: configuration`) | `fix` names the variable, such as `Set APP_DEBUG=false.` or `Set SESSION_HTTP_ONLY=true.` It must change in the environment of the server. Tell the user; editing `.env.example` fixes nothing |
| `app-key-missing` | `laravel key:generate` |
| `env-file-not-ignored` | Add `.env` to `.gitignore`. If it was committed before, tell the user that the secrets must change |
| `env-file-in-public`, `served--env`, `served--git-config`, `served-storage-logs-laravel-log` | Secrets were readable. Remove the file or correct the web server's root, and tell the user that every secret in it must change |
| A missing header (`no-strict-transport-security`, `no-frame-protection`, `no-content-type-options`, `no-content-security-policy`, `no-referrer-policy`) | `fix` gives the header to send. Add it in a middleware of the application or at the proxy |

All findings and their severities: see the README section "What is checked".

## In code

```rust
use security::{Scan, Severity};

let report = security::scan(&Scan::default()).await?;

for finding in report.at_least(Severity::High) {
    tracing::warn!(id = %finding.id, "{}", finding.title);
}
```

`Scan` has the fields `skip_dependencies`, `cargo_lock`, `package_lock`, and `url`. `report.worst()` is the most severe severity, or `None`. `scan` fails when the OSV database or the site can't be reached.

## Scheduled, by email

```rust
schedule.command("security:check --mail --unless-clean").daily_at("07:00");
```

with `SECURITY_MAIL_TO=security@example.com,cto@example.com`, the package's only variable. The email goes through the application's mailer; with the `log` mailer it is written to the log. Without an address, the command prints an error and exits with `1`.

## In CI

```yaml
- run: cargo run -- security:check --fail-on high
```

A build that passed last week can fail today without a change, because advisories are filed against old versions. That is intended: don't weaken `--fail-on` to make it pass.

## Mistakes to avoid

- Passing `--url` an address that isn't the user's own site. The check sends requests to it.
- Reading "nothing found" on a developer's machine as "production is safe". Debug mode, HTTPS, the session cookie, and password hashing are only checked when `APP_ENV` is `production`; the scan belongs on the server too.
- Scanning in a test without faking HTTP. The scan asks `api.osv.dev`. In a test, run `app.command("security:check --skip-dependencies")` and assert on its output. `laravel::http::client::fake()` keeps a test from reaching the network.
- Forgetting that the names and versions of the dependencies leave the machine, to the OSV database. Nothing else does. Use `--skip-dependencies` when the user doesn't want that.
- Updating every dependency to fix one. Update the one the finding names, and run the tests.
