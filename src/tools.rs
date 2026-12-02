//! What AI agents can do with the scanner, through the application's MCP server.

use mcp::Tool;
use serde_json::json;

use crate::scan::Scan;

pub(crate) fn register() {
    mcp::register(
        Tool::new(
            "security_scan",
            "Checks this application for security problems: known vulnerabilities in its locked crates and npm \
             packages, unsafe settings, and with a URL, what the running site sends and serves. Answers with the \
             findings, each with its severity and how to fix it. The names and versions of the dependencies are \
             sent to the OSV database.",
        )
        .optional_text("url", "The address of the running site, to check its headers and what it exposes.")
        .flag("skip_dependencies", "Leaves the dependencies out, so nothing is sent to the OSV database.")
        .handle(|arguments| async move {
            let options = Scan {
                skip_dependencies: arguments["skip_dependencies"].as_bool().unwrap_or(false),
                url: arguments["url"].as_str().map(ToOwned::to_owned),
                ..Scan::default()
            };
            let report = crate::scan(&options).await.map_err(|error| error.to_string())?;

            Ok(json!(report))
        }),
    );
}
