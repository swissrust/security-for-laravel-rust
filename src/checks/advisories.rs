//! Known vulnerabilities, from the [OSV database](https://osv.dev), which gathers the RustSec
//! and GitHub advisories among others.

use std::collections::{BTreeMap, BTreeSet};

use laravel::http::client;
use serde::Deserialize;
use serde_json::json;

use crate::cvss;
use crate::finding::{Category, Dependency, Finding, Severity};

const API: &str = "https://api.osv.dev/v1";
/// The most queries the database answers in one request.
const BATCH: usize = 1000;

#[derive(Deserialize)]
struct Answers {
    results: Vec<Answer>,
}

#[derive(Default, Deserialize)]
struct Answer {
    #[serde(default)]
    vulns: Vec<Reference>,
}

#[derive(Deserialize)]
struct Reference {
    id: String,
}

#[derive(Deserialize)]
struct Advisory {
    id: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    details: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    severity: Vec<Rating>,
    #[serde(default)]
    database_specific: Specifics,
    #[serde(default)]
    affected: Vec<Affected>,
}

#[derive(Deserialize)]
struct Rating {
    score: String,
}

#[derive(Default, Deserialize)]
struct Specifics {
    /// GitHub's own rating: `LOW`, `MODERATE`, `HIGH`, or `CRITICAL`.
    severity: Option<String>,
    /// RustSec's mark for an advisory that isn't a vulnerability, such as `unmaintained`.
    informational: Option<String>,
}

#[derive(Deserialize)]
struct Affected {
    package: Package,
    #[serde(default)]
    ranges: Vec<Range>,
    #[serde(default)]
    database_specific: Specifics,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    ecosystem: String,
}

#[derive(Deserialize)]
struct Range {
    #[serde(default)]
    events: Vec<Event>,
}

#[derive(Deserialize)]
struct Event {
    fixed: Option<String>,
}

/// The advisories that affect the dependencies, one finding for each dependency and vulnerability.
pub(crate) async fn find(dependencies: &[Dependency]) -> laravel::Result<Vec<Finding>> {
    let mut affected: BTreeMap<String, Vec<&Dependency>> = BTreeMap::new();

    for batch in dependencies.chunks(BATCH) {
        let queries: Vec<_> = batch
            .iter()
            .map(|dependency| {
                json!({
                    "package": { "name": dependency.name, "ecosystem": dependency.ecosystem.as_str() },
                    "version": dependency.version,
                })
            })
            .collect();
        let answers: Answers = client::post(format!("{API}/querybatch"))
            .json(json!({ "queries": queries }))
            .ensure_successful()
            .await?
            .json()?;

        for (dependency, answer) in batch.iter().zip(answers.results) {
            for reference in answer.vulns {
                affected.entry(reference.id).or_default().push(dependency);
            }
        }
    }

    let mut advisories = Vec::with_capacity(affected.len());
    for id in affected.keys() {
        let advisory: Advisory = client::get(format!("{API}/vulns/{id}"))
            .ensure_successful()
            .await?
            .json()?;
        advisories.push(advisory);
    }

    Ok(without_duplicates(advisories)
        .iter()
        .flat_map(|advisory| {
            // OSV may answer with another ID than the one asked for, such as an alias.
            affected
                .get(&advisory.id)
                .into_iter()
                .flatten()
                .map(|dependency| finding_of(advisory, dependency))
        })
        .collect())
}

/// One vulnerability is often filed twice, as a RustSec and as a GitHub advisory that name each
/// other as aliases. The RustSec advisory is kept, because it is the one Rust tools name.
fn without_duplicates(mut advisories: Vec<Advisory>) -> Vec<Advisory> {
    let mut known = BTreeSet::new();
    advisories.sort_by_key(|advisory| !advisory.id.starts_with("RUSTSEC-"));

    advisories
        .into_iter()
        .filter(|advisory| {
            let duplicate = known.contains(&advisory.id)
                || advisory.aliases.iter().any(|alias| known.contains(alias));
            known.insert(advisory.id.clone());
            known.extend(advisory.aliases.iter().cloned());

            !duplicate
        })
        .collect()
}

fn finding_of(advisory: &Advisory, dependency: &Dependency) -> Finding {
    let about_dependency = advisory.affected.iter().filter(|affected| {
        affected.package.name == dependency.name
            && affected.package.ecosystem == dependency.ecosystem.as_str()
    });
    let informational = about_dependency
        .clone()
        .find_map(|affected| affected.database_specific.informational.clone())
        .or_else(|| advisory.database_specific.informational.clone());
    let fixes: Vec<&str> = about_dependency
        .flat_map(|affected| &affected.ranges)
        .flat_map(|range| &range.events)
        .filter_map(|event| event.fixed.as_deref())
        .collect();
    let fixed = fix_for(&dependency.version, &fixes);

    let title = match &informational {
        Some(kind) if advisory.summary.is_empty() => format!("{} is {kind}", dependency.name),
        _ if advisory.summary.is_empty() => first_line_of(&advisory.details),
        _ => advisory.summary.clone(),
    };

    Finding {
        id: advisory.id.clone(),
        severity: severity_of(advisory, informational.is_some()),
        category: Category::Dependency,
        title,
        detail: first_line_of(&advisory.details),
        fix: Some(match fixed {
            Some(fixed) => format!("Update {} to {fixed} or later.", dependency.name),
            None => format!(
                "No fixed version of {} is published. Look for a replacement.",
                dependency.name
            ),
        }),
        dependency: Some(dependency.clone()),
        aliases: advisory.aliases.clone(),
        url: Some(format!("https://osv.dev/vulnerability/{}", advisory.id)),
    }
}

fn severity_of(advisory: &Advisory, informational: bool) -> Severity {
    if informational {
        return Severity::Info;
    }

    let rated_by_database = advisory
        .database_specific
        .severity
        .as_deref()
        .and_then(|severity| match severity.to_ascii_uppercase().as_str() {
            "CRITICAL" => Some(Severity::Critical),
            "HIGH" => Some(Severity::High),
            "MODERATE" | "MEDIUM" => Some(Severity::Medium),
            "LOW" => Some(Severity::Low),
            _ => None,
        });
    let rated_by_vector = || {
        advisory
            .severity
            .iter()
            .find_map(|rating| cvss::severity_of(&rating.score))
    };

    // An advisory nobody rated is still a known vulnerability, so it counts as one to fix soon.
    rated_by_database
        .or_else(rated_by_vector)
        .unwrap_or(Severity::Medium)
}

/// The version to update to: the nearest fixed one when it is a compatible update, and otherwise
/// the newest, because an advisory may list old releases as fixed that later ones broke again.
fn fix_for<'a>(current: &str, fixes: &[&'a str]) -> Option<&'a str> {
    let current = numbers_of(current);
    let newer = || {
        fixes
            .iter()
            .copied()
            .filter(|fixed| numbers_of(fixed) > current)
    };
    let nearest = newer().min_by_key(|fixed| numbers_of(fixed))?;

    if is_compatible(&numbers_of(nearest), &current) {
        Some(nearest)
    } else {
        newer().max_by_key(|fixed| numbers_of(fixed))
    }
}

/// Whether Cargo and npm would take the update without being asked: the same major version, or
/// below 1.0, the same minor version.
fn is_compatible(update: &[u64], current: &[u64]) -> bool {
    match (update.first(), current.first()) {
        (Some(0), Some(0)) => update.get(1) == current.get(1),
        (major, current_major) => major == current_major,
    }
}

/// A version's numbers, enough to order releases. A pre-release orders as its release.
fn numbers_of(version: &str) -> Vec<u64> {
    version
        .split(['-', '+'])
        .next()
        .unwrap_or_default()
        .split('.')
        .map(|number| number.parse().unwrap_or(0))
        .collect()
}

fn first_line_of(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .unwrap_or_default()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_nearest_fix_is_named_when_it_is_a_compatible_update() {
        assert_eq!(fix_for("1.2.0", &["1.2.5", "2.0.3"]), Some("1.2.5"));
        assert_eq!(fix_for("2.0.0", &["1.2.5", "2.0.3"]), Some("2.0.3"));
        assert_eq!(fix_for("0.4.1", &["0.4.9", "0.5.2"]), Some("0.4.9"));
    }

    #[test]
    fn the_newest_fix_is_named_when_every_fix_is_a_breaking_update() {
        assert_eq!(
            fix_for("0.1.43", &["0.2.0", "0.2.1", "0.2.23"]),
            Some("0.2.23")
        );
        assert_eq!(fix_for("3.0.0", &["1.2.5", "2.0.3"]), None);
    }

    #[test]
    fn an_unrated_advisory_counts_as_medium_and_an_informational_one_as_info() {
        let advisory = |severity: Option<&str>, vector: Option<&str>| Advisory {
            id: "TEST-1".to_owned(),
            summary: String::new(),
            details: String::new(),
            aliases: Vec::new(),
            severity: vector
                .into_iter()
                .map(|score| Rating {
                    score: score.to_owned(),
                })
                .collect(),
            database_specific: Specifics {
                severity: severity.map(ToOwned::to_owned),
                informational: None,
            },
            affected: Vec::new(),
        };

        assert_eq!(severity_of(&advisory(None, None), false), Severity::Medium);
        assert_eq!(severity_of(&advisory(None, None), true), Severity::Info);
        assert_eq!(
            severity_of(&advisory(Some("MODERATE"), None), false),
            Severity::Medium
        );
        assert_eq!(
            severity_of(
                &advisory(
                    Some("HIGH"),
                    Some("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
                ),
                false
            ),
            Severity::High
        );
        assert_eq!(
            severity_of(
                &advisory(None, Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")),
                false
            ),
            Severity::Critical
        );
    }
}
