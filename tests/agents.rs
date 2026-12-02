use laravel::testing::prelude::*;
use security::SecurityServiceProvider;
use serde_json::{Value, json};

fn create() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("MCP_TOKEN", "agent-agent-agent-agent-agent-agent"),
        ])
        .with_providers(|providers| {
            providers.add(SecurityServiceProvider);
            providers.add(mcp::McpServiceProvider);
        })
        .create()
}

async fn tool(app: &Application, name: &str, arguments: Value) -> Value {
    let answer: Value = app
        .post("/api/mcp")
        .header("authorization", "Bearer agent-agent-agent-agent-agent-agent")
        .json(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": arguments } }))
        .await
        .assert_ok()
        .json();

    answer["result"].clone()
}

#[laravel::test(app = create)]
async fn an_agent_scans_the_application(app: Application) {
    let report = tool(&app, "security_scan", json!({ "skip_dependencies": true })).await;

    assert_eq!(report["isError"], false);
    assert!(report["structuredContent"]["findings"].is_array());
}

#[laravel::test(app = create)]
async fn the_skill_is_offered(_app: Application) {
    assert!(
        mcp::skills()
            .iter()
            .any(|(name, contents)| name == "security" && contents.contains("security:check"))
    );
}
