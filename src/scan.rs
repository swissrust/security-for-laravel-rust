use std::path::{Path, PathBuf};

use crate::checks::{advisories, exposure, lockfiles, settings};
use crate::finding::{Dependency, Report};

/// What a [`scan`] looks at. The default looks at the application's lock files and settings.
#[derive(Debug, Clone, Default)]
pub struct Scan {
    /// Leaves the dependencies out, so nothing is sent to the OSV database.
    pub skip_dependencies: bool,
    /// The `Cargo.lock` to read, when it isn't in the application's directory.
    pub cargo_lock: Option<PathBuf>,
    /// The `package-lock.json` to read, when it isn't in the application's directory.
    pub package_lock: Option<PathBuf>,
    /// The address of the running site, to look at what it sends and serves.
    pub url: Option<String>,
}

/// Checks the application: its dependencies, its settings, and with a URL, its running site.
///
/// The names and versions of the dependencies are sent to the [OSV database](https://osv.dev),
/// and nothing else is.
///
/// # Errors
///
/// Fails when the OSV database or the site can't be reached, or when a lock file that was named
/// can't be read. A lock file that is only looked for in the application's directory may be
/// missing; the report says so in [`Report::skipped`].
pub async fn scan(options: &Scan) -> laravel::Result<Report> {
    let config = laravel::config::config();
    let mut report = Report::default();

    if options.skip_dependencies {
        report
            .skipped
            .push("The dependencies were left out.".to_owned());
    } else {
        let dependencies = locked(options, &config.app.base_path, &mut report.skipped)?;

        report.dependencies_checked = dependencies.len();
        report
            .findings
            .extend(advisories::find(&dependencies).await?);
    }

    report
        .findings
        .extend(settings::inspect(&config, &mut report.skipped));

    match &options.url {
        Some(url) => report.findings.extend(exposure::probe(url).await?),
        None => report.skipped.push(
            "The running site wasn't visited. Pass --url to check its headers and what it serves."
                .to_owned(),
        ),
    }

    report.sort();

    Ok(report)
}

fn locked(
    options: &Scan,
    base: &Path,
    skipped: &mut Vec<String>,
) -> laravel::Result<Vec<Dependency>> {
    let mut dependencies = Vec::new();

    if let Some(cargo_lock) = read(options.cargo_lock.as_deref(), base, "Cargo.lock", skipped)? {
        dependencies.extend(lockfiles::crates_in(&cargo_lock));
    }
    if let Some(package_lock) = read(
        options.package_lock.as_deref(),
        base,
        "package-lock.json",
        skipped,
    )? {
        dependencies.extend(lockfiles::packages_in(&package_lock)?);
    }

    Ok(dependencies)
}

/// A lock file's text. A file the caller named must exist; the one in the application's
/// directory may be missing, as on a server that only has the binary.
fn read(
    named: Option<&Path>,
    base: &Path,
    file: &str,
    skipped: &mut Vec<String>,
) -> laravel::Result<Option<String>> {
    if let Some(path) = named {
        return std::fs::read_to_string(path).map(Some).map_err(|error| {
            laravel::Error::msg(format!("{} can't be read: {error}", path.display()))
        });
    }

    let found = std::fs::read_to_string(base.join(file)).ok();
    if found.is_none() {
        skipped.push(format!(
            "No {file} was found in {}, so its dependencies weren't checked.",
            base.display()
        ));
    }

    Ok(found)
}
