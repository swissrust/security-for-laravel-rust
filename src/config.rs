use laravel::config::Section;

/// The package's configuration, read from the `SECURITY_*` environment variables.
#[derive(Debug, Clone, Section)]
pub struct SecurityConfig {
    /// Who receives the report by email when `security:check` runs with `--mail`: one or more
    /// addresses, separated by commas.
    #[env("SECURITY_MAIL_TO")]
    pub mail_to: Option<String>,
}

impl SecurityConfig {
    /// The addresses in [`SecurityConfig::mail_to`].
    pub fn recipients(&self) -> Vec<String> {
        addresses_in(self.mail_to.as_deref().unwrap_or_default())
    }
}

pub(crate) fn addresses_in(list: &str) -> Vec<String> {
    list.split(',')
        .map(str::trim)
        .filter(|address| !address.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}
