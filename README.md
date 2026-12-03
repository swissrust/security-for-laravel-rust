# Security for Laravel Rust

[![crates.io](https://img.shields.io/crates/v/security-for-laravel-rust.svg)](https://crates.io/crates/security-for-laravel-rust)
[![docs.rs](https://img.shields.io/docsrs/security-for-laravel-rust)](https://docs.rs/security-for-laravel-rust)
[![tests](https://github.com/swissrust/security-for-laravel-rust/actions/workflows/tests.yml/badge.svg)](https://github.com/swissrust/security-for-laravel-rust/actions/workflows/tests.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)

A security check for [Laravel for Rust](https://github.com/laravel/rust-framework) applications.

A crate you locked six months ago gets an advisory today, and nothing tells you. A copied `.env` takes `APP_DEBUG=true` to production. The web server's root points one directory too high, and `/.env` is served to whoever asks. None of these fails a test. One command looks for all of them, and answers three questions:

- **Do my dependencies have known vulnerabilities?** Both halves of the application are checked: every crate in `Cargo.lock` and every package in `package-lock.json`.
- **Are my settings safe?** Debug mode in production, a session cookie that travels over HTTP, any website allowed to call the API with a visitor's cookies.
- **What does my site expose?** Missing security headers, and files such as `.env` that should never be served.

```text
$ laravel security:check

Dependencies

  HIGH     lodash 4.17.15: Command Injection in lodash
           GHSA-35jh-r3h4-6jhm, CVE-2021-23337
           Update lodash to 4.17.21 or later.
           https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm

  MEDIUM   time 0.1.43: Potential segfault in the time crate
           RUSTSEC-2020-0071, CVE-2020-26235, GHSA-wcg3-cvx6-7396
           Unix-like operating systems may segfault due to dereferencing a dangling pointer.
           Update time to 0.2.23 or later.
           https://osv.dev/vulnerability/RUSTSEC-2020-0071

Settings

  HIGH     Debug mode is on in production
           debug-in-production
           Error pages show source code, queries, and settings to every visitor, and debugging tools answer anyone.
           Set APP_DEBUG=false.

The running site wasn't visited. Pass --url to check its headers and what it serves.
3 findings found, the worst of them high. 721 dependencies checked.
```

Every finding says what is wrong, why it matters, and what to do. The command exits with status `1` when a finding is `medium` or worse, so the same line is a gate in a pipeline, and with `--mail` on a schedule it is a report in your inbox.

By hand, this is `cargo audit`, `npm audit`, a list of settings to go through at each deployment, and `curl` against your own site. Here it is one command, one report, and one exit status, and the command is part of your application, so it reads the settings the application really runs with.

It finds known vulnerabilities and common mistakes. It doesn't read your code, and a clean report doesn't mean an application is secure: see [what it doesn't do](#what-it-doesnt-do).

Three packages cover neighbouring needs, alone or together:

| Need | Package |
| --- | --- |
| Check your own application: vulnerable dependencies, unsafe settings, exposed files | [Security for Laravel Rust](https://github.com/swissrust/security-for-laravel-rust) |
| Refuse attackers at request time: scanners, attacks in the URL, block lists | [Firewall for Laravel Rust](https://github.com/swissrust/firewall-for-laravel-rust) |
| Recognize the crawlers of AI companies, count them, and refuse the ones you choose | [AI Bots for Laravel Rust](https://github.com/swissrust/ai-bots-for-laravel-rust) |

## Installation

```shell
cargo add security-for-laravel-rust
```

Register the provider in `src/app.rs`:

```rust
Application::configure().with_providers(|providers| {
    providers.add(security::SecurityServiceProvider);
});
```

The check needs no configuration. The package adds no routes, no middleware, and no work to a request.

## Usage

```shell
laravel security:check
```

| Option | What it does |
| --- | --- |
| `--url <URL>` | Also visits the running site, to check its headers and what it serves. |
| `--fail-on <SEVERITY>` | Exits with status `1` when a finding is at least this severe: `info`, `low`, `medium`, `high`, or `critical`. The default is `medium`. |
| `--json` | Prints the report as JSON. |
| `--skip-dependencies` | Leaves the dependencies out, so nothing is sent to the OSV database. |
| `--mail` | Also sends the report by email, to the addresses in `SECURITY_MAIL_TO`. |
| `--mail-to <ADDRESSES>` | Sends it to these addresses instead, separated by commas. |
| `--unless-clean` | With `--mail` or `--mail-to`, sends nothing when no finding is at least as severe as `--fail-on`. |
| `--cargo-lock <PATH>` | The `Cargo.lock` to read, when it isn't in the application's directory. |
| `--package-lock <PATH>` | The `package-lock.json` to read, when it isn't in the application's directory. |

### In a pipeline

The exit status makes the check a gate. This step fails a GitHub Actions run when a finding is `high` or worse:

```yaml
- run: cargo run -- security:check --fail-on high
```

New vulnerabilities are found in old versions every day, so a build that passed last week can fail today without a change of yours. That is the point. Run the check on a schedule as well as on every push.

### As JSON

With `--json`, the report is one object: `findings`, most severe first, `dependencies_checked`, and `skipped`, which names what the check left out and why. A finding about a setting looks like this:

```json
{
  "id": "debug-in-production",
  "severity": "high",
  "category": "configuration",
  "title": "Debug mode is on in production",
  "detail": "Error pages show source code, queries, and settings to every visitor, and debugging tools answer anyone.",
  "fix": "Set APP_DEBUG=false.",
  "dependency": null,
  "aliases": [],
  "url": null
}
```

`category` is `dependency`, `configuration`, or `exposure`. A finding about a dependency names it in `dependency`, with its `ecosystem` (`crates.io` or `npm`), `name`, and `version`. Its `aliases` are the advisory's other names, and its `url` is the advisory's page at osv.dev.

### On the server

Some settings are only wrong on a server: debug mode, a cookie sent over HTTP, a debug build. They are checked when `APP_ENV` is `production`, and otherwise the report says that it left them out. After a deployment, run the check there, and let it look at the site from outside too:

```shell
laravel security:check --url https://example.com
```

### By email

Schedule the check, and new advisories reach you without anyone running anything:

```ini
SECURITY_MAIL_TO=security@example.com,cto@example.com
```

```rust
schedule.command("security:check --mail --unless-clean").daily_at("07:00");
schedule.command("security:check --mail").weekly().mondays().at("07:00");
```

The first line writes only when something was found. The second sends the whole report once a week, so that silence means "nothing found" and not "the check stopped running".

When no address is set and none is given with `--mail-to`, the command prints an error and exits with status `1`.

The email goes through your application's mailer, as a notification. It has a text and an HTML body, and lists every finding with what to do about it. With the default `log` mailer, it is written to the log instead; choose a mailer in the framework's mail configuration first.

To send the report from your own code, notify a `Recipient`:

```rust
use security::{Recipient, ReportNotification, Scan};

let report = security::scan(&Scan::default()).await?;

laravel::notification::to(&Recipient::new("security@example.com"))
    .send(ReportNotification::new(report))
    .await?;
```

To notify your own `User`s, or to post to Slack, write a notification in your application and build its email with `ReportNotification::new(report).message()`.

### From your code

`security::scan` runs the same check and returns the report, for a scheduled task that notifies you, or a page of your own:

```rust
use security::{Scan, Severity};

let report = security::scan(&Scan::default()).await?;

for finding in report.at_least(Severity::High) {
    tracing::warn!(id = %finding.id, "{}", finding.title);
}
```

`report.worst()` is the most severe finding's severity, or `None` when nothing was found. `Scan` has a field for each option of the command: `skip_dependencies`, `cargo_lock`, `package_lock`, and `url`, which makes the scan visit the site too:

```rust
let report = security::scan(&Scan {
    url: Some("https://example.com".to_owned()),
    ..Scan::default()
})
.await?;
```

## What is checked

### Dependencies

The names and versions of the locked dependencies are looked up in the [OSV database](https://osv.dev), which gathers the [RustSec](https://rustsec.org) advisories, the GitHub advisories, and others. That covers what `cargo audit` and `npm audit` each cover, in one run.

- Crates from crates.io are checked. Path and Git dependencies aren't, because advisories are filed against published crates.
- A vulnerability that is filed as both a RustSec and a GitHub advisory is reported once.
- The severity is the one the advisory's database gave it, or else the one its CVSS 3 vector works out to. An advisory nobody rated counts as `medium`. A notice that isn't a vulnerability, such as a crate that is no longer maintained, counts as `info`.
- The fix names the nearest fixed version when it is a compatible update, and otherwise the newest one.

**Only names and versions leave your machine**, the same as with `npm audit`. With `--skip-dependencies`, nothing does.

### Settings

| Finding | Severity | Checked |
| --- | --- | --- |
| `app-key-missing`: `APP_KEY` is not set | critical | always |
| `env-file-in-public`: a `.env` file lies in the public directory | critical | always |
| `cors-any-origin-with-credentials`: any website may call the API with a visitor's cookies | high | always |
| `session-cookie-readable-by-scripts`: JavaScript can read the session cookie | medium | always |
| `session-cookie-sent-cross-site`: the session cookie has `SameSite=None` | medium | always |
| `env-file-not-ignored`: Git doesn't ignore the `.env` file | medium | always |
| `debug-in-production`: `APP_DEBUG` is on | high | in production |
| `session-cookie-not-secure`: the session cookie is sent over HTTP | high | in production |
| `app-url-not-https`: `APP_URL` doesn't use HTTPS | medium | in production |
| `weak-password-hashing`: fewer than 10 bcrypt rounds | medium | in production |
| `debug-build-in-production`: the binary is a debug build | low | in production |

### The site, with `--url`

| Finding | Severity |
| --- | --- |
| `served--env`, `served--git-config`, `served-storage-logs-laravel-log`: the site serves a file with secrets in it | critical |
| `debugbar-open`, `monitor-open`: the [debugbar](https://github.com/swissrust/debugbar-for-laravel-rust) or the [monitor](https://github.com/swissrust/monitor-for-laravel-rust) answers anyone | critical |
| `no-strict-transport-security`: browsers aren't told to insist on HTTPS. Only checked when the address starts with `https://` | medium |
| `no-frame-protection`: other sites can show the site inside a frame | medium |
| `no-content-type-options`: browsers may guess the type of a response | low |
| `no-content-security-policy`: nothing limits what an injected script may do | low |
| `no-referrer-policy`: other sites learn the full address a visitor came from | info |

A file counts as served only when the response contains what the real file would, so an application that answers every path with its own page isn't reported. The check sends six `GET` requests and nothing else. Only point it at a site of your own.

## AI agents

With [MCP for Laravel Rust](https://github.com/swissrust/mcp-for-laravel-rust) in your application, Claude Code and other agents can use the package:

```sh
cargo add mcp-for-laravel-rust
laravel mcp:install
```

| Tool | |
| --- | --- |
| `security_scan` | Scans the application and answers with the findings. With `site`, it also visits the application's own address (`APP_URL`), and no other. With `skip_dependencies`, nothing is sent to the OSV database. |

Ask the agent "is this application secure" or "update what is vulnerable", and it calls `security_scan`, reads the findings with their fixes, and works through them from the most severe down.

The tool answers with the same object as `--json`. A caller with a token of its own (`MCP_TOKENS`) needs the ability `security.read` to call it. The owner of `MCP_TOKEN` and `mcp:serve` at the terminal need none.

`mcp:install` also writes a [skill](skills/security/SKILL.md) that tells coding agents how to use this package.

## What it doesn't do

The check finds *known* vulnerabilities and *common* mistakes. It doesn't read your code or your routes, so it can't find a missing authorization check, a login without a rate limit, or an injection of your own making, and a clean report doesn't mean an application is secure. Vulnerabilities in the operating system, the database, or a container image are outside of what it looks at.

## License

Security for Laravel Rust is open-source software licensed under the [MIT license](LICENSE.md).
