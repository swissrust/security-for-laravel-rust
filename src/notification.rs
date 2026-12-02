use laravel::mail::{Address, Message};
use laravel::notification;
use laravel::notification::ReceivesMail;

use crate::finding::{Category, Finding, Report, Severity};

/// Someone who receives a report by email.
///
/// ```no_run
/// # async fn example(report: security::Report) -> laravel::Result<()> {
/// use security::{Recipient, ReportNotification};
///
/// laravel::notification::to(&Recipient::new("security@example.com"))
///     .send(ReportNotification::new(report))
///     .await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    /// The email address.
    pub email: String,
}

impl Recipient {
    /// A recipient with an email address.
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
        }
    }
}

impl ReceivesMail for Recipient {
    fn mail_address(&self) -> Option<Address> {
        Some(Address::new(&self.email))
    }
}

/// A report as a notification, for [`Recipient`]s.
///
/// To notify a type of your own, such as your `User`, or to post to Slack, write a notification
/// in your application and build its email with [`ReportNotification::message`].
#[derive(Debug, Clone)]
pub struct ReportNotification {
    /// What the check found.
    pub report: Report,
    /// The application's name, for the subject. The default is `APP_NAME`.
    pub application: String,
}

impl ReportNotification {
    /// A notification about a report of this application.
    pub fn new(report: Report) -> Self {
        Self {
            report,
            application: laravel::config::config().app.name.clone(),
        }
    }

    /// The report as an email, with a text and an HTML body. It has no recipient yet.
    pub fn message(&self) -> Message {
        Message::new()
            .subject(self.subject())
            .text(self.text())
            .html(self.html())
    }

    fn subject(&self) -> String {
        match self.report.worst() {
            None => format!("[{}] Security check: nothing found", self.application),
            Some(worst) => format!(
                "[{}] Security check: {}, the worst of them {worst}",
                self.application,
                counted(self.report.findings.len()),
            ),
        }
    }

    fn summary(&self) -> String {
        let checked = format!(
            "{} dependencies were checked.",
            self.report.dependencies_checked
        );

        match self.report.findings.len() {
            0 => format!("Nothing was found. {checked}"),
            findings => format!("{} found. {checked}", capitalized(&counted(findings))),
        }
    }

    fn text(&self) -> String {
        let mut text = format!("{}\n", self.summary());

        for (heading, findings) in self.sections() {
            text.push_str(&format!(
                "\n{}\n{}\n",
                heading.to_uppercase(),
                "-".repeat(heading.len())
            ));

            for finding in findings {
                text.push_str(&format!(
                    "\n[{}] {}\n",
                    finding.severity.as_str().to_uppercase(),
                    title_of(finding)
                ));
                for line in details_of(finding) {
                    text.push_str(&format!("  {line}\n"));
                }
            }
        }

        if !self.report.skipped.is_empty() {
            text.push_str("\nNot checked\n-----------\n");
            for skipped in &self.report.skipped {
                text.push_str(&format!("- {skipped}\n"));
            }
        }

        text
    }

    fn html(&self) -> String {
        let mut html = format!(
            "<div style=\"font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif;font-size:15px;line-height:1.5;color:#1f2328;max-width:680px\">\
             <p style=\"font-size:17px;margin:0 0 20px\"><strong>{}</strong></p>",
            escaped(&self.summary())
        );

        for (heading, findings) in self.sections() {
            html.push_str(&format!(
                "<h2 style=\"font-size:13px;letter-spacing:.06em;text-transform:uppercase;color:#59636e;border-bottom:1px solid #d1d9e0;padding-bottom:6px;margin:28px 0 12px\">{}</h2>",
                escaped(heading)
            ));

            for finding in findings {
                html.push_str(&format!(
                    "<div style=\"margin:0 0 16px;padding-left:12px;border-left:3px solid {color}\">\
                     <div><span style=\"font-size:11px;font-weight:700;color:{color}\">{severity}</span> \
                     <strong>{title}</strong></div>",
                    color = color_of(finding.severity),
                    severity = finding.severity.as_str().to_uppercase(),
                    title = escaped(&title_of(finding)),
                ));
                for line in details_of(finding) {
                    html.push_str(&format!(
                        "<div style=\"color:#59636e;font-size:14px\">{}</div>",
                        escaped(&line)
                    ));
                }
                html.push_str("</div>");
            }
        }

        if !self.report.skipped.is_empty() {
            html.push_str("<p style=\"color:#59636e;font-size:13px;margin-top:28px\">");
            for skipped in &self.report.skipped {
                html.push_str(&format!("{}<br>", escaped(skipped)));
            }
            html.push_str("</p>");
        }

        html.push_str("</div>");
        html
    }

    fn sections(&self) -> Vec<(&'static str, Vec<&Finding>)> {
        [
            (Category::Dependency, "Dependencies"),
            (Category::Configuration, "Settings"),
            (Category::Exposure, "Site"),
        ]
        .into_iter()
        .map(|(category, heading)| {
            let findings: Vec<&Finding> = self
                .report
                .findings
                .iter()
                .filter(|finding| finding.category == category)
                .collect();

            (heading, findings)
        })
        .filter(|(_, findings)| !findings.is_empty())
        .collect()
    }
}

#[notification]
impl ReportNotification {
    fn mail(&self, _recipient: &Recipient) -> Message {
        self.message()
    }
}

fn title_of(finding: &Finding) -> String {
    match &finding.dependency {
        Some(dependency) => format!(
            "{} {}: {}",
            dependency.name, dependency.version, finding.title
        ),
        None => finding.title.clone(),
    }
}

fn details_of(finding: &Finding) -> Vec<String> {
    let names: Vec<&str> = std::iter::once(finding.id.as_str())
        .chain(finding.aliases.iter().map(String::as_str))
        .collect();

    [
        Some(names.join(", ")),
        Some(finding.detail.clone())
            .filter(|detail| !detail.is_empty() && *detail != finding.title),
        finding.fix.clone(),
        finding.url.clone(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn color_of(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "#cf222e",
        Severity::Medium => "#9a6700",
        Severity::Low | Severity::Info => "#59636e",
    }
}

fn counted(findings: usize) -> String {
    match findings {
        1 => "1 finding".to_owned(),
        findings => format!("{findings} findings"),
    }
}

fn capitalized(text: &str) -> String {
    let mut characters = text.chars();

    match characters.next() {
        Some(first) => first.to_uppercase().chain(characters).collect(),
        None => String::new(),
    }
}

/// Advisories are written by strangers, so their text is never put into the email as markup.
fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
