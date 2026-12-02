//! What the running site sends and serves, seen from outside.

use std::time::Duration;

use laravel::http::client::{self, Response};

use crate::finding::{Finding, Severity};

const PATIENCE: Duration = Duration::from_secs(10);

/// A file that should never be served, and a text that only the real file contains, so an
/// application that answers every path with its own page isn't reported.
const SECRET_FILES: [(&str, &str, &str); 3] = [
    ("/.env", "APP_KEY=", "the application's secrets"),
    (
        "/.git/config",
        "[core]",
        "the repository, and with it the source code and its history",
    ),
    (
        "/storage/logs/laravel.log",
        "laravel",
        "the application's log",
    ),
];

/// What is wrong with the site at `url`.
pub(crate) async fn probe(url: &str) -> laravel::Result<Vec<Finding>> {
    let site = url.trim_end_matches('/');
    let page = client::get(site).timeout(PATIENCE).await?;
    let mut findings = missing_headers(&page, site.starts_with("https://"));

    for (path, mark, holds) in SECRET_FILES {
        let file = client::get(format!("{site}{path}"))
            .timeout(PATIENCE)
            .await?;

        if file.successful() && file.text().contains(mark) {
            findings.push(Finding::exposure(
                &format!("served{}", path.replace(['/', '.'], "-")),
                Severity::Critical,
                &format!("The site serves {path}"),
                &format!("Anyone can download {holds}."),
                "Point the web server at the public directory only, and change every secret the file held.",
            ));
        }
    }

    Ok(findings)
}

fn missing_headers(page: &Response, https: bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    let has = |name: &str| page.header(name).is_some();
    let policy = page.header("content-security-policy").unwrap_or_default();

    if https && !has("strict-transport-security") {
        findings.push(Finding::exposure(
            "no-strict-transport-security",
            Severity::Medium,
            "The site doesn't tell browsers to insist on HTTPS",
            "A visitor's first request can be downgraded to HTTP and read on the way.",
            "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
        ));
    }
    if !has("x-frame-options") && !policy.contains("frame-ancestors") {
        findings.push(Finding::exposure(
            "no-frame-protection",
            Severity::Medium,
            "Other sites can show the site inside a frame",
            "A hostile page can lay the site under its own buttons and trick a visitor into clicking.",
            "Send `X-Frame-Options: DENY`, or a Content-Security-Policy with `frame-ancestors`.",
        ));
    }
    if !has("x-content-type-options") {
        findings.push(Finding::exposure(
            "no-content-type-options",
            Severity::Low,
            "Browsers may guess the type of a response",
            "An uploaded file can be run as a script when a browser guesses its type.",
            "Send `X-Content-Type-Options: nosniff`.",
        ));
    }
    if policy.is_empty() {
        findings.push(Finding::exposure(
            "no-content-security-policy",
            Severity::Low,
            "The site has no Content-Security-Policy",
            "Nothing limits what an injected script may load or where it may send data.",
            "Send a Content-Security-Policy that lists the sources the site needs.",
        ));
    }
    if !has("referrer-policy") {
        findings.push(Finding::exposure(
            "no-referrer-policy",
            Severity::Info,
            "The site has no Referrer-Policy",
            "Links to other sites tell them the full address a visitor came from.",
            "Send `Referrer-Policy: strict-origin-when-cross-origin`.",
        ));
    }

    findings
}
