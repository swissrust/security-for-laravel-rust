# Changelog

## 2.0.0

- Needs Laravel for Rust 0.2 and MCP for Laravel Rust 2. An application on Laravel for Rust 0.1 stays on version 1 of this package. Nothing else changes: no code or configuration of an application needs to be touched for this package.

All notable changes to this package are documented here. The package follows [semantic versioning](https://semver.org).

## 1.1.0

- The tools for agents need an ability from callers with a token of their own: `security.read` for `security_scan`. Nothing changes for `MCP_TOKEN` and for `mcp:serve`.
- Needs MCP for Laravel Rust 1.2.

## 1.0.1

Hardening from an audit of the package, and the first version numbered as stable. The audit found no vulnerability here.

- An advisory that OSV answers under another ID than the one asked for is skipped. Before, it ended the check with a panic.

## 0.2.0

- Tools for AI agents through `mcp-for-laravel-rust`: `security_scan`.
- An agent skill, installed by `mcp:install`.
- The report by email: `security:check --mail` sends it to the addresses in `SECURITY_MAIL_TO`, `--mail-to` to others, and `--unless-clean` only when something was found. `ReportNotification` and `Recipient` send it from your own code, through the framework's notifications.
- `debugbar-open` and `monitor-open`: with `--url`, the check reports a debugbar or a monitor that answers anyone.

## 0.1.0

- The first version: the `security:check` command and the `security::scan` function, which look for known vulnerabilities in the crates and npm packages an application has locked, for unsafe settings, and at what the running site sends and serves.
