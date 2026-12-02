use std::fmt;

use laravel::console::clap;
use serde::{Deserialize, Serialize};

/// How much a [`Finding`] matters.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Worth knowing, such as a crate that is no longer maintained.
    Info,
    /// A weakness that is hard to use on its own.
    Low,
    /// A weakness to fix soon. Also what an advisory without a rating counts as.
    Medium,
    /// A weakness to fix now.
    High,
    /// A weakness that gives away the application or its data.
    Critical,
}

impl Severity {
    /// The severity's name, such as `high`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// What a [`Finding`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// A dependency with a known vulnerability.
    Dependency,
    /// A setting of the application.
    Configuration,
    /// Something the running site sends or serves.
    Exposure,
}

/// Where a [`Dependency`] comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Ecosystem {
    /// A crate from crates.io, read from `Cargo.lock`.
    #[serde(rename = "crates.io")]
    Crates,
    /// A package from npm, read from `package-lock.json`.
    #[serde(rename = "npm")]
    Npm,
}

impl Ecosystem {
    /// The ecosystem's name in the OSV database.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Crates => "crates.io",
            Self::Npm => "npm",
        }
    }
}

/// One locked dependency.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Dependency {
    /// Where the dependency comes from.
    pub ecosystem: Ecosystem,
    /// The crate's or package's name.
    pub name: String,
    /// The locked version.
    pub version: String,
}

/// One thing the check found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// The advisory's ID, such as `RUSTSEC-2020-0071`, or the check's name, such as `debug-in-production`.
    pub id: String,
    /// How much it matters.
    pub severity: Severity,
    /// What it is about.
    pub category: Category,
    /// What was found, in a line.
    pub title: String,
    /// Why it matters.
    pub detail: String,
    /// What to do about it.
    pub fix: Option<String>,
    /// The affected dependency, for a finding about one.
    pub dependency: Option<Dependency>,
    /// The advisory's other names, such as its CVE.
    pub aliases: Vec<String>,
    /// Where to read more.
    pub url: Option<String>,
}

impl Finding {
    pub(crate) fn configuration(
        id: &str,
        severity: Severity,
        title: &str,
        detail: &str,
        fix: &str,
    ) -> Self {
        Self::about(Category::Configuration, id, severity, title, detail, fix)
    }

    pub(crate) fn exposure(
        id: &str,
        severity: Severity,
        title: &str,
        detail: &str,
        fix: &str,
    ) -> Self {
        Self::about(Category::Exposure, id, severity, title, detail, fix)
    }

    fn about(
        category: Category,
        id: &str,
        severity: Severity,
        title: &str,
        detail: &str,
        fix: &str,
    ) -> Self {
        Self {
            id: id.to_owned(),
            severity,
            category,
            title: title.to_owned(),
            detail: detail.to_owned(),
            fix: Some(fix.to_owned()),
            dependency: None,
            aliases: Vec::new(),
            url: None,
        }
    }
}

/// What one run of the check found.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// The findings, most severe first.
    pub findings: Vec<Finding>,
    /// How many dependencies were looked up.
    pub dependencies_checked: usize,
    /// What the check couldn't do, and why, such as a lock file it didn't find.
    pub skipped: Vec<String>,
}

impl Report {
    /// The findings at or above a severity.
    pub fn at_least(&self, severity: Severity) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(move |finding| finding.severity >= severity)
    }

    /// The most severe finding's severity, or `None` when nothing was found.
    pub fn worst(&self) -> Option<Severity> {
        self.findings.iter().map(|finding| finding.severity).max()
    }

    pub(crate) fn sort(&mut self) {
        self.findings
            .sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.id.cmp(&b.id)));
    }
}
