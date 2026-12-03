//! What AI agents can do with the scanner, through the application's MCP server.

use mcp::Tool;
use serde_json::json;

use crate::scan::Scan;

pub(crate) fn register() {
    mcp::register(
        Tool::new(
            "security_scan",
            "Checks this application for security problems: known vulnerabilities in its locked crates and npm \
             packages, unsafe settings, and on request what the running site sends and serves. Answers with the \
             findings, each with its severity and how to fix it. The names and versions of the dependencies are \
             sent to the OSV database.",
        )
        .flag("site", "Also checks the running site at the application's own address (APP_URL): its headers and what it exposes.")
        .flag("skip_dependencies", "Leaves the dependencies out, so nothing is sent to the OSV database.")
        .requires("security.read")
        .handle(|arguments| async move {
            let options = Scan {
                skip_dependencies: arguments["skip_dependencies"].as_bool().unwrap_or(false),
                // Only the application's own address: an agent that could name any address
                // could make the server ask around in its internal network.
                url: arguments["site"].as_bool().unwrap_or(false).then(|| laravel::config::config().app.url.clone()),
                ..Scan::default()
            };
            let report = crate::scan(&options).await.map_err(|error| error.to_string())?;

            Ok(json!(report))
        }),
    );
}
