use laravel::foundation::ApplicationBuilder;
use laravel::http::client;
use laravel::notification;
use laravel::testing::prelude::*;
use security::{ReportNotification, SecurityServiceProvider};
use serde_json::{Value, json};

const KEY: &str = "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const LOCKS: &str =
    "--cargo-lock tests/fixtures/Cargo.lock --package-lock tests/fixtures/package-lock.json";

fn configure(envs: &[(&'static str, &'static str)]) -> ApplicationBuilder {
    let mut all = vec![("APP_KEY", KEY)];
    all.extend_from_slice(envs);

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(all)
        .with_providers(|providers| {
            providers.add(SecurityServiceProvider);
        })
}

fn create() -> Application {
    configure(&[]).create()
}

fn careless_in_production() -> Application {
    configure(&[
        ("APP_ENV", "production"),
        ("APP_DEBUG", "true"),
        ("APP_URL", "http://shop.example"),
        ("SESSION_HTTP_ONLY", "false"),
        ("SESSION_SAME_SITE", "none"),
        ("BCRYPT_ROUNDS", "6"),
    ])
    .create()
}

fn careful_in_production() -> Application {
    configure(&[
        ("APP_ENV", "production"),
        ("APP_DEBUG", "false"),
        ("APP_URL", "https://shop.example"),
        ("BCRYPT_ROUNDS", "12"),
    ])
    .create()
}

/// The OSV database's answers for the fixtures, in the order they are asked about: `serde` has no
/// vulnerability, `time` has one that is filed twice, and `lodash` has one.
fn advisories() -> client::HttpFake {
    client::fake()
        .with(
            "api.osv.dev/v1/querybatch",
            json!({ "results": [
                {},
                { "vulns": [{ "id": "GHSA-wcg3-cvx6-7396" }, { "id": "RUSTSEC-2020-0071" }] },
                { "vulns": [{ "id": "GHSA-35jh-r3h4-6jhm" }] },
            ] }),
        )
        .with(
            "api.osv.dev/v1/vulns/RUSTSEC-2020-0071",
            json!({
                "id": "RUSTSEC-2020-0071",
                "summary": "Potential segfault in the time crate",
                "details": "### Impact\n\nUnix-like operating systems may segfault due to dereferencing a dangling pointer.",
                "aliases": ["CVE-2020-26235", "GHSA-wcg3-cvx6-7396"],
                "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" }],
                "affected": [{
                    "package": { "name": "time", "ecosystem": "crates.io" },
                    "ranges": [{ "type": "SEMVER", "events": [
                        { "introduced": "0.0.0-0" }, { "fixed": "0.2.0" },
                        { "introduced": "0.2.7-0" }, { "fixed": "0.2.23" },
                    ] }],
                }],
            }),
        )
        .with(
            "api.osv.dev/v1/vulns/GHSA-wcg3-cvx6-7396",
            json!({
                "id": "GHSA-wcg3-cvx6-7396",
                "summary": "Segmentation fault in time",
                "aliases": ["CVE-2020-26235", "RUSTSEC-2020-0071"],
                "database_specific": { "severity": "MODERATE" },
                "affected": [{
                    "package": { "name": "time", "ecosystem": "crates.io" },
                    "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0.2.7" }, { "fixed": "0.2.23" }] }],
                }],
            }),
        )
        .with(
            "api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm",
            json!({
                "id": "GHSA-35jh-r3h4-6jhm",
                "summary": "Command Injection in lodash",
                "aliases": ["CVE-2021-23337"],
                "database_specific": { "severity": "HIGH" },
                "affected": [{
                    "package": { "name": "lodash", "ecosystem": "npm" },
                    "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "4.17.21" }] }],
                }],
            }),
        )
}

fn ids_of(report: &Value) -> Vec<&str> {
    report["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|finding| finding["id"].as_str())
        .collect()
}

#[laravel::test(app = create)]
async fn vulnerable_dependencies_are_named_with_the_version_that_fixes_them(app: Application) {
    let http = advisories();

    app.command(&format!("security:check {LOCKS}"))
        .await
        .assert_exit_code(1)
        .assert_output_contains("lodash 4.17.15: Command Injection in lodash")
        .assert_output_contains("GHSA-35jh-r3h4-6jhm, CVE-2021-23337")
        .assert_output_contains("Update lodash to 4.17.21 or later.")
        .assert_output_contains("time 0.1.43: Potential segfault in the time crate")
        .assert_output_contains("RUSTSEC-2020-0071, CVE-2020-26235, GHSA-wcg3-cvx6-7396")
        .assert_output_contains(
            "Unix-like operating systems may segfault due to dereferencing a dangling pointer.",
        )
        .assert_output_contains("Update time to 0.2.23 or later.")
        .assert_output_missing("serde")
        .assert_error_output_contains(
            "2 findings found, the worst of them high. 3 dependencies checked.",
        );

    http.assert_sent(|request| {
        request.url().ends_with("/v1/querybatch")
            && request.data()["queries"][0]
                == json!({
                    "package": { "name": "serde", "ecosystem": "crates.io" },
                    "version": "1.0.200",
                })
    });
}

#[laravel::test(app = create)]
async fn a_vulnerability_filed_twice_is_reported_once(app: Application) -> laravel::Result<()> {
    let _http = advisories();

    let run = app.command(&format!("security:check --json {LOCKS}")).await;
    let report: Value = serde_json::from_str(run.output())?;

    assert_eq!(
        ids_of(&report),
        ["GHSA-35jh-r3h4-6jhm", "RUSTSEC-2020-0071"]
    );
    assert_eq!(
        report["findings"][1]["severity"], "medium",
        "rated from its CVSS vector"
    );
    assert_eq!(report["findings"][0]["severity"], "high");
    assert_eq!(
        report["findings"][1]["dependency"],
        json!({ "ecosystem": "crates.io", "name": "time", "version": "0.1.43" })
    );
    assert_eq!(report["dependencies_checked"], 3);

    Ok(())
}

#[laravel::test(app = create)]
async fn the_exit_status_follows_the_severity_asked_for(app: Application) {
    let _http = advisories();

    app.command(&format!("security:check --fail-on critical {LOCKS}"))
        .await
        .assert_successful();
    app.command(&format!("security:check --fail-on high {LOCKS}"))
        .await
        .assert_exit_code(1);
}

#[laravel::test(app = create)]
async fn nothing_is_sent_when_the_dependencies_are_left_out(app: Application) {
    let http = client::fake();

    app.command("security:check --skip-dependencies")
        .await
        .assert_successful()
        .assert_output_contains("The dependencies were left out.")
        .assert_output_contains("apply in production, and APP_ENV is `testing`")
        .assert_output_contains("The running site wasn't visited.")
        .assert_error_output_contains("Nothing found.");

    http.assert_nothing_sent();
}

#[laravel::test(app = create)]
async fn a_lock_file_that_was_named_must_exist(app: Application) {
    let _http = client::fake();

    app.command("security:check --cargo-lock tests/fixtures/missing.lock")
        .await
        .assert_failed();
}

#[laravel::test(app = careless_in_production)]
async fn unsafe_settings_are_found_in_production(app: Application) -> laravel::Result<()> {
    let run = app
        .command("security:check --json --skip-dependencies")
        .await;
    let report: Value = serde_json::from_str(run.output())?;
    let ids = ids_of(&report);

    for expected in [
        "debug-in-production",
        "session-cookie-not-secure",
        "app-url-not-https",
        "session-cookie-readable-by-scripts",
        "session-cookie-sent-cross-site",
        "weak-password-hashing",
    ] {
        assert!(
            ids.contains(&expected),
            "{expected} is found, among {ids:?}"
        );
    }
    assert_eq!(
        report["findings"][0]["severity"], "high",
        "the most severe finding comes first"
    );
    run.assert_exit_code(1);

    Ok(())
}

#[laravel::test(app = careful_in_production)]
async fn safe_settings_pass_in_production(app: Application) -> laravel::Result<()> {
    let run = app
        .command("security:check --json --skip-dependencies")
        .await;
    let report: Value = serde_json::from_str(run.output())?;

    // The tests are a debug build, which the check rightly mentions.
    assert_eq!(ids_of(&report), ["debug-build-in-production"]);
    run.assert_successful();

    Ok(())
}

#[laravel::test(app = create)]
async fn a_site_that_serves_its_secrets_and_sends_no_headers_is_reported(
    app: Application,
) -> laravel::Result<()> {
    let _http = client::fake()
        .with(
            "shop.example/.env",
            "APP_NAME=Shop\nAPP_KEY=base64:c2VjcmV0\n",
        )
        .with("shop.example/.git/config", 404)
        .with(
            "shop.example/storage/*",
            "<html>Every path shows this page</html>",
        )
        .with(
            "shop.example/_debugbar/requests",
            json!([{ "id": "1", "path": "/checkout" }]),
        )
        .with(
            "shop.example/_monitor",
            "<html>Every path shows this page</html>",
        )
        .with("shop.example", "<html>Shop</html>");

    let run = app
        .command("security:check --json --skip-dependencies --url https://shop.example/")
        .await;
    let report: Value = serde_json::from_str(run.output())?;

    assert_eq!(
        ids_of(&report),
        [
            "debugbar-open",
            "served--env",
            "no-frame-protection",
            "no-strict-transport-security",
            "no-content-security-policy",
            "no-content-type-options",
            "no-referrer-policy",
        ]
    );
    run.assert_exit_code(1);

    Ok(())
}

#[laravel::test(app = create)]
async fn a_site_with_its_headers_in_place_passes(app: Application) {
    let _http = client::fake()
        .with("shop.example/.*", 404)
        .with("shop.example/storage/*", 404)
        .with("shop.example/_*", 404)
        .with(
            "shop.example",
            client::response()
                .header("strict-transport-security", "max-age=31536000")
                .header(
                    "content-security-policy",
                    "default-src 'self'; frame-ancestors 'none'",
                )
                .header("x-content-type-options", "nosniff")
                .header("referrer-policy", "strict-origin-when-cross-origin"),
        );

    app.command("security:check --skip-dependencies --url https://shop.example")
        .await
        .assert_successful()
        .assert_error_output_contains("Nothing found.");
}

fn mailing() -> Application {
    configure(&[
        ("APP_NAME", "Shop"),
        (
            "SECURITY_MAIL_TO",
            "security@shop.example, cto@shop.example",
        ),
    ])
    .create()
}

#[laravel::test(app = mailing)]
async fn the_report_is_sent_by_email(app: Application) {
    let _http = advisories();
    let notifications = notification::fake();

    app.command(&format!("security:check --mail {LOCKS}"))
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("The report was sent to 2 addresses.");

    notifications.assert_sent_times::<ReportNotification>(2);
    notifications.assert_sent_where::<ReportNotification>(|sent| {
        let Some(email) = sent.mail() else {
            return false;
        };
        let (text, html) = (
            email.text().unwrap_or_default(),
            email.html().unwrap_or_default(),
        );

        email
            .to()
            .iter()
            .any(|address| address.to_string().contains("cto@shop.example"))
            && email.subject() == "[Shop] Security check: 2 findings, the worst of them high"
            && text.contains("2 findings found. 3 dependencies were checked.")
            && text.contains("[HIGH] lodash 4.17.15: Command Injection in lodash")
            && text.contains("Update lodash to 4.17.21 or later.")
            && html.contains("lodash 4.17.15: Command Injection in lodash")
            && html.contains("RUSTSEC-2020-0071")
    });
}

#[laravel::test(app = mailing)]
async fn a_clean_report_is_sent_unless_asked_not_to(app: Application) {
    let notifications = notification::fake();

    app.command("security:check --skip-dependencies --mail --unless-clean")
        .await
        .assert_successful();
    notifications.assert_nothing_sent();

    app.command("security:check --skip-dependencies --mail-to ops@shop.example")
        .await
        .assert_successful()
        .assert_error_output_contains("The report was sent to 1 address.");
    notifications.assert_sent_where::<ReportNotification>(|sent| {
        sent.mail()
            .is_some_and(|email| email.subject() == "[Shop] Security check: nothing found")
    });
}

#[laravel::test(app = create)]
async fn mailing_without_an_address_is_an_error(app: Application) {
    let notifications = notification::fake();

    app.command("security:check --skip-dependencies --mail")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("SECURITY_MAIL_TO names no address");
    notifications.assert_nothing_sent();
}

#[laravel::test(app = mailing)]
async fn what_an_advisory_says_is_never_markup_in_the_email(app: Application) {
    let _http = client::fake()
        .with(
            "api.osv.dev/v1/querybatch",
            json!({ "results": [{}, {}, { "vulns": [{ "id": "GHSA-0000" }] }] }),
        )
        .with(
            "api.osv.dev/v1/vulns/GHSA-0000",
            json!({ "id": "GHSA-0000", "summary": "<img src=x onerror=alert(1)>", "affected": [] }),
        );
    let notifications = notification::fake();

    app.command(&format!("security:check --mail {LOCKS}")).await;

    notifications.assert_sent_where::<ReportNotification>(|sent| {
        let html = sent
            .mail()
            .and_then(|email| email.html())
            .unwrap_or_default();

        html.contains("&lt;img src=x onerror=alert(1)&gt;") && !html.contains("<img")
    });
}
