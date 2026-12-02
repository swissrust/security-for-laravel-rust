//! Settings that are safe on a developer's machine and dangerous on a server.

use std::path::Path;

use laravel::config::Config;
use laravel::config::cors::Allowed;
use laravel::cookie::SameSite;

use crate::finding::{Finding, Severity};

/// The weakest bcrypt cost that still takes an attacker real time for each guess.
const FEWEST_ROUNDS: u32 = 10;

/// What is wrong with the application's settings.
///
/// Some settings only matter on a server, such as debug mode. They are checked when the
/// application runs as `production`, and otherwise named in `skipped`.
pub(crate) fn inspect(config: &Config, skipped: &mut Vec<String>) -> Vec<Finding> {
    let mut findings = everywhere(config);

    if config.app.env.is_production() {
        findings.extend(in_production(config));
    } else {
        skipped.push(format!(
            "The checks for debug mode, HTTPS, the session cookie, and password hashing apply in production, and APP_ENV is `{}`. Run the check on the server, or with APP_ENV=production.",
            config.app.env.as_str()
        ));
    }

    findings
}

fn in_production(config: &Config) -> Vec<Finding> {
    let mut findings = Vec::new();
    let https = config.app.url.starts_with("https://");

    if config.app.debug {
        findings.push(Finding::configuration(
            "debug-in-production",
            Severity::High,
            "Debug mode is on in production",
            "Error pages show source code, queries, and settings to every visitor, and debugging tools answer anyone.",
            "Set APP_DEBUG=false.",
        ));
    }
    if !https {
        findings.push(Finding::configuration(
            "app-url-not-https",
            Severity::Medium,
            "APP_URL doesn't use HTTPS",
            "Links the application generates, such as password resets, travel unencrypted.",
            "Serve the application over HTTPS and set APP_URL to its https:// address.",
        ));
    }
    if !config.session.secure.unwrap_or(https) {
        findings.push(Finding::configuration(
            "session-cookie-not-secure",
            Severity::High,
            "The session cookie is sent over HTTP",
            "Anyone on the network between a visitor and the server can read the cookie and take over the session.",
            "Set SESSION_SECURE_COOKIE=true, or set APP_URL to an https:// address.",
        ));
    }
    // Checked in production only, because tests lower the cost on purpose to run fast.
    if config.hashing.rounds < FEWEST_ROUNDS {
        findings.push(Finding::configuration(
            "weak-password-hashing",
            Severity::Medium,
            "Passwords are hashed with too few rounds",
            "Each round fewer halves the work of guessing a stolen password hash.",
            "Set BCRYPT_ROUNDS to 12 or more.",
        ));
    }
    if cfg!(debug_assertions) {
        findings.push(Finding::configuration(
            "debug-build-in-production",
            Severity::Low,
            "A debug build runs in production",
            "A debug build is several times slower, which makes the application easier to overload.",
            "Deploy the binary that `cargo build --release` writes.",
        ));
    }

    findings
}

fn everywhere(config: &Config) -> Vec<Finding> {
    let mut findings = Vec::new();

    if config.app.key.as_deref().is_none_or(str::is_empty) {
        findings.push(Finding::configuration(
            "app-key-missing",
            Severity::Critical,
            "APP_KEY is not set",
            "Without a key, the application can't encrypt cookies or sign URLs.",
            "Run `laravel key:generate` and keep the key out of version control.",
        ));
    }
    if !config.session.http_only {
        findings.push(Finding::configuration(
            "session-cookie-readable-by-scripts",
            Severity::Medium,
            "JavaScript can read the session cookie",
            "One injected script is enough to steal every visitor's session.",
            "Set SESSION_HTTP_ONLY=true.",
        ));
    }
    if config.session.same_site == SameSite::None {
        findings.push(Finding::configuration(
            "session-cookie-sent-cross-site",
            Severity::Medium,
            "The session cookie is sent with requests from other sites",
            "Other sites can make requests in a visitor's name, which is what SameSite exists to prevent.",
            "Set SESSION_SAME_SITE=lax, unless the application is embedded in other sites on purpose.",
        ));
    }
    if matches!(config.cors.origins, Allowed::Any) && config.cors.credentials {
        findings.push(Finding::configuration(
            "cors-any-origin-with-credentials",
            Severity::High,
            "Any website may call the API with a visitor's cookies",
            "CORS allows every origin and credentials together, so any site a visitor opens can read their data.",
            "List the origins you trust in the CORS configuration, or turn credentials off.",
        ));
    }
    findings.extend(files_in(&config.app.base_path, &config.app.public_path("")));

    findings
}

fn files_in(base: &Path, public: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();

    if public.join(".env").exists() {
        findings.push(Finding::configuration(
            "env-file-in-public",
            Severity::Critical,
            "A .env file lies in the public directory",
            "The web server hands every secret of the application to whoever asks for /.env.",
            "Delete the file from the public directory, and change every secret it held.",
        ));
    }

    let ignored = std::fs::read_to_string(base.join(".gitignore")).is_ok_and(|ignore| {
        ignore
            .lines()
            .any(|line| matches!(line.trim(), ".env" | "/.env" | ".env*" | "/.env*"))
    });
    if base.join(".git").exists() && base.join(".env").exists() && !ignored {
        findings.push(Finding::configuration(
            "env-file-not-ignored",
            Severity::Medium,
            "Git doesn't ignore the .env file",
            "One `git add .` puts the application's secrets into the repository's history for good.",
            "Add `.env` to .gitignore. If it was committed before, change the secrets.",
        ));
    }

    findings
}
