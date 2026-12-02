use std::path::PathBuf;

use laravel::console::{Console, command, escape_markup};

use crate::finding::{Category, Finding, Report, Severity};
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

    Ok(u8::from(report.at_least(fail_on).next().is_some()))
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
