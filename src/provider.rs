use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

/// Registers the `security:check` command.
///
/// ```no_run
/// use laravel::Application;
///
/// Application::configure().with_providers(|providers| {
///     providers.add(security::SecurityServiceProvider);
/// });
/// ```
pub struct SecurityServiceProvider;

impl ServiceProvider for SecurityServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.discover(env!("CARGO_CRATE_NAME"));
        crate::tools::register();
        mcp::skill("security", include_str!("../skills/security/SKILL.md"));
    }
}
