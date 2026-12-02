//! A security check for [Laravel for Rust](https://github.com/laravel/rust-framework) applications.
//!
//! One command answers three questions:
//!
//! - **Do my dependencies have known vulnerabilities?** Every crate in `Cargo.lock` and every
//!   package in `package-lock.json` is looked up in the [OSV database](https://osv.dev), which
//!   holds the RustSec and GitHub advisories.
//! - **Are my settings safe?** Debug mode in production, a session cookie that travels over
//!   HTTP, any origin allowed to send credentials, and more.
//! - **What does my site expose?** With `--url`, the command visits the site, looks for missing
//!   security headers, and tries to read files that should never be served.
//!
//! # Getting started
//!
//! Register [`SecurityServiceProvider`] in `src/app.rs`:
//!
//! ```no_run
//! use laravel::Application;
//!
//! Application::configure().with_providers(|providers| {
//!     providers.add(security::SecurityServiceProvider);
//! });
//! ```
//!
//! Then run the check:
//!
//! ```shell
//! laravel security:check
//! laravel security:check --url https://example.com
//! laravel security:check --json --fail-on high
//! ```
//!
//! The command exits with status `1` when it finds something at or above `--fail-on`, which is
//! `medium` unless you say otherwise, so a pipeline stops on a new vulnerability.
//!
//! # By email
//!
//! With `--mail`, the report is also sent to the addresses in `SECURITY_MAIL_TO`, through your
//! application's mailer. Schedule the command, and a new vulnerability reaches you without
//! anyone running anything:
//!
//! ```shell
//! laravel security:check --mail
//! ```
//!
//! //! # From your code
//!
//! [`scan`] runs the same check and returns a [`Report`], for a scheduled task that notifies you
//! or a page of your own:
//!
//! ```no_run
//! # async fn example() -> laravel::Result<()> {
//! let report = security::scan(&security::Scan::default()).await?;
//!
//! for finding in report.at_least(security::Severity::High) {
//!     println!("{}: {}", finding.id, finding.title);
//! }
//! # Ok(())
//! # }
//! ```

#![warn(missing_docs)]

mod checks;
mod command;
mod config;
mod cvss;
mod finding;
mod notification;
mod provider;
mod scan;
mod tools;

pub use config::SecurityConfig;
pub use finding::{Category, Dependency, Ecosystem, Finding, Report, Severity};
pub use notification::{Recipient, ReportNotification};
pub use provider::SecurityServiceProvider;
pub use scan::{Scan, scan};
