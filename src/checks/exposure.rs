//! What the running site sends and serves, seen from outside.

use std::time::Duration;

use laravel::http::client::{self, Response};

use crate::finding::{Finding, Severity};

const PATIENCE: Duration = Duration::from_secs(10);

/// Something that should never answer a stranger, and how to tell the real thing from an
/// application that answers every path with its own page.
struct Probe {
    path: &'static str,
    id: &'static str,
    title: &'static str,
    detail: &'static str,
    fix: &'static str,
    is_real: fn(&Response) -> bool,
}

const KEEP_FILES_PRIVATE: &str =
    "Point the web server at the public directory only, and change every secret the file held.";

const PROBES: [Probe; 5] = [
    Probe {
        path: "/.env",
        id: "served--env",
        title: "The site serves /.env",
        detail: "Anyone can download the application's secrets.",
        fix: KEEP_FILES_PRIVATE,
        is_real: |file| file.text().contains("APP_KEY="),
    },
    Probe {
        path: "/.git/config",
        id: "served--git-config",
        title: "The site serves /.git/config",
        detail: "Anyone can download the repository, and with it the source code and its history.",
        fix: KEEP_FILES_PRIVATE,
        is_real: |file| file.text().contains("[core]"),
    },
    Probe {
        path: "/storage/logs/laravel.log",
        id: "served-storage-logs-laravel-log",
        title: "The site serves /storage/logs/laravel.log",
        detail: "Anyone can download the application's log.",
        fix: KEEP_FILES_PRIVATE,
        is_real: |file| is_plain_text(file) && file.text().contains("laravel"),
    },
    Probe {
        path: "/_debugbar/requests",
        id: "debugbar-open",
        title: "The debugbar answers anyone",
        detail: "Every visitor can read the queries, logs, and session of other visitors' requests.",
        fix: "Set APP_DEBUG=false and DEBUGBAR_ENABLED=false on the server.",
        is_real: |list| is_json(list) && list.text().trim_start().starts_with('['),
    },
    Probe {
        path: "/_monitor",
        id: "monitor-open",
        title: "The monitor's dashboard answers anyone",
        detail: "Every visitor can read the application's routes, slow queries, and load.",
        fix: "Set APP_DEBUG=false, so the dashboard asks for MONITOR_TOKEN.",
        is_real: |page| page.text().contains("<title>Monitor</title>"),
    },
];

/// What is wrong with the site at `url`.
pub(crate) async fn probe(url: &str) -> laravel::Result<Vec<Finding>> {
    let site = url.trim_end_matches('/');
    let page = client::get(site).timeout(PATIENCE).await?;
    let mut findings = missing_headers(&page, site.starts_with("https://"));

    for probe in &PROBES {
        let answer = client::get(format!("{site}{}", probe.path))
            .timeout(PATIENCE)
            .await?;

        if answer.successful() && (probe.is_real)(&answer) {
            findings.push(Finding::exposure(
                probe.id,
                Severity::Critical,
                probe.title,
                probe.detail,
                probe.fix,
            ));
        }
    }

    Ok(findings)
}

fn is_json(answer: &Response) -> bool {
    answer
        .header("content-type")
        .is_some_and(|kind| kind.contains("json"))
}

fn is_plain_text(answer: &Response) -> bool {
    answer
        .header("content-type")
        .is_none_or(|kind| !kind.contains("html"))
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
