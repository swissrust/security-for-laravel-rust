use std::path::PathBuf;

use laravel::console::{Console, command, escape_markup};

use crate::config::{SecurityConfig, addresses_in};
use crate::finding::{Category, Finding, Report, Severity};
use crate::notification::{Recipient, ReportNotification};
use crate::scan::{Scan, scan};

/// Check the application for known vulnerabilities and unsafe settings.
#[command("security:check")]
pub async fn check(
    /// Print the report as JSON.
    #[arg(long)]
    json: bool,
    /// Exit with status 1 when a finding is at least this severe.
    #[arg(long, value_enum, value_name = "SEVERITY", default_value_t = Severity::Medium)]
    fail_on: Severity,
    /// Leave the dependencies out, so nothing is sent to the OSV database.
    #[arg(long)]
    skip_dependencies: bool,
    /// The Cargo.lock to read, when it isn't in the application's directory.
    #[arg(long, value_name = "PATH")]
    cargo_lock: Option<PathBuf>,
    /// The package-lock.json to read, when it isn't in the application's directory.
    #[arg(long, value_name = "PATH")]
    package_lock: Option<PathBuf>,
    /// The address of the running site, to check its headers and what it serves.
    #[arg(long)]
    url: Option<String>,
    /// Also send the report by email, to the addresses in SECURITY_MAIL_TO.
    #[arg(long)]
    mail: bool,
    /// Send the report to these addresses instead, separated by commas.
    #[arg(long, value_name = "ADDRESSES")]
    mail_to: Option<String>,
    /// With --mail or --mail-to, send nothing when no finding is at least as severe as --fail-on.
    #[arg(long)]
    unless_clean: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let report = scan(&Scan {
        skip_dependencies,
        cargo_lock,
        package_lock,
        url,
    })
    .await?;

    if json {
        console.line(serde_json::to_string_pretty(&report)?);
    } else {
        print(&report, console);
    }

    let failed = report.at_least(fail_on).next().is_some();

    if (mail || mail_to.is_some()) && (failed || !unless_clean) {
        let sent = send(report, mail_to.as_deref()).await?;

        // Not on standard output, which holds nothing but the report with --json.
        if sent == 0 {
            console.error("The report wasn't sent: SECURITY_MAIL_TO names no address.");
            return Ok(1);
        }
        console.info(format!(
            "The report was sent to {}.",
            counted_addresses(sent)
        ));
    }

    Ok(u8::from(failed))
}

/// Sends the report to the addresses given, or else to the configured ones. Returns how many
/// it was sent to.
async fn send(report: Report, addresses: Option<&str>) -> laravel::Result<usize> {
    let recipients: Vec<Recipient> = match addresses {
        Some(addresses) => addresses_in(addresses),
        None => laravel::config::config()
            .section::<SecurityConfig>()
            .recipients(),
    }
    .into_iter()
    .map(Recipient::new)
    .collect();

    if !recipients.is_empty() {
        laravel::notification::to(&recipients)
            .send(ReportNotification::new(report))
            .await?;
    }

    Ok(recipients.len())
}

fn counted_addresses(addresses: usize) -> String {
    match addresses {
        1 => "1 address".to_owned(),
        addresses => format!("{addresses} addresses"),
    }
}

fn print(report: &Report, console: &mut Console) {
    for (category, heading) in [
        (Category::Dependency, "Dependencies"),
        (Category::Configuration, "Settings"),
        (Category::Exposure, "Site"),
    ] {
        let mut findings = report
            .findings
            .iter()
            .filter(|finding| finding.category == category)
            .peekable();

        if findings.peek().is_some() {
            console.new_line();
            console.markup(format!("<options=bold>{heading}</>"));
            findings.for_each(|finding| print_finding(finding, console));
        }
    }

    console.new_line();
    for skipped in &report.skipped {
        console.markup(format!("<fg=gray>{}</>", escape_markup(skipped)));
    }

    let checked = format!("{} dependencies checked.", report.dependencies_checked);
    match report.worst() {
        None => console.success(format!("Nothing found. {checked}")),
        Some(worst) => console.warn(format!(
            "{} found, the worst of them {worst}. {checked}",
            counted(report.findings.len())
        )),
    }
}

fn print_finding(finding: &Finding, console: &mut Console) {
    let color = match finding.severity {
        Severity::Critical | Severity::High => "red",
        Severity::Medium => "yellow",
        Severity::Low | Severity::Info => "gray",
    };
    let about = match &finding.dependency {
        Some(dependency) => format!("{} {}: ", dependency.name, dependency.version),
        None => String::new(),
    };

    console.new_line();
    console.markup(format!(
        "  <fg={color};options=bold>{:<8}</> {}",
        finding.severity.as_str().to_uppercase(),
        escape_markup(format!("{about}{}", finding.title)),
    ));

    let names: Vec<&str> = std::iter::once(finding.id.as_str())
        .chain(finding.aliases.iter().map(String::as_str))
        .collect();
    let lines = [
        Some(names.join(", ")),
        Some(finding.detail.clone())
            .filter(|detail| !detail.is_empty() && *detail != finding.title),
        finding.fix.clone(),
        finding.url.clone(),
    ];
    for line in lines.into_iter().flatten() {
        console.markup(format!("           <fg=gray>{}</>", escape_markup(&line)));
    }
}

fn counted(findings: usize) -> String {
    match findings {
        1 => "1 finding".to_owned(),
        findings => format!("{findings} findings"),
    }
}
