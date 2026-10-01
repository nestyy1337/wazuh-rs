"""The coverage checker must fail when routes or test calls change."""

from pathlib import Path
import tempfile
import unittest

import api_coverage


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / "src").mkdir()
        (self.root / "tests").mkdir()
        self.source = self.root / "src/agents.rs"
        self.source.write_text('impl Agents { pub async fn list(&self) { self.0.batch(Method::GET, &["agents"], &[], None).await } }')
        self.test = self.root / "tests/manager.rs"
        self.test.write_text('#[tokio::test] async fn wire() { let server = Server::start(handler).await; let client = server.manager(); client.agents().list().await.unwrap(); }')
        self.manifest = {"typed": {"GET /agents": {
            "source": "src/agents.rs", "methods": ["Agents.list"], "test": "tests/manager.rs:wire",
        }}}
        self.operations = {"GET /agents": {"parameters": []}}

    def check(self):
        api_coverage.validate(self.root, self.operations, self.manifest)

    def test_method_and_route_must_match(self):
        self.check()
        for old, new in [('"agents"', '"groups"'), ("Method::GET", "Method::DELETE"), ("fn list", "fn removed")]:
            original = self.source.read_text()
            self.source.write_text(original.replace(old, new))
            with self.assertRaises(ValueError):
                self.check()
            self.source.write_text(original)

    def test_named_offline_test_must_call_the_method(self):
        self.check()
        for code in [
            '#[tokio::test] async fn wire() { let server = Server::start(handler).await; client.agents().groups().await.unwrap(); }',
            '#[tokio::test] async fn wire() { let server = Server::start(handler).await; /* client.agents().list() */ }',
            '#[tokio::test] #[ignore] async fn wire() { let server = Server::start(handler).await; client.agents().list().await.unwrap(); }',
            '#[tokio::test] async fn wire() { let server = Server::start(handler).await; client.agents().list(); }',
            '#[tokio::test] async fn wire() { let server = Server::start(handler).await; assert!(client.agents().list().await.is_err()); }',
        ]:
            self.test.write_text(code)
            with self.assertRaises(ValueError):
                self.check()

    def test_aliases_and_static_parameter_values(self):
        self.source.write_text('impl Health { pub async fn agent_stats(&self, agent: &AgentId) { self.0.batch(Method::GET, &["agents", agent.as_str(), "stats", "agent"], &[], None).await } }')
        self.test.write_text('#[tokio::test] async fn wire() { let server = Server::start(handler).await; let health = client.health(); health.agent_stats().await.unwrap(); }')
        self.manifest["typed"] = {"GET /agents/{agent_id}/stats/{component}": {
            "source": "src/agents.rs", "methods": ["Health.agent_stats"], "test": "tests/manager.rs:wire",
        }}
        self.operations = {"GET /agents/{agent_id}/stats/{component}": {"parameters": [
            {"in": "path", "name": "component", "schema": {"enum": ["agent", "logcollector"]}},
        ]}}
        self.check()
        self.source.write_text(self.source.read_text().replace('"agent"', '"invalid"'))
        with self.assertRaises(ValueError):
            self.check()

    def test_macro_routes_are_read_from_the_implementation(self):
        self.source.write_text('macro_rules! list { ($method:ident, $route:literal) => { pub async fn $method(&self) { self.0.batch(Method::GET, &["security", $route], &[], None).await } }; } impl Security { list!(users, "users"); }')
        self.test.write_text('#[tokio::test] async fn wire() { let server = Server::start(handler).await; server.manager().security().users().await.unwrap(); }')
        self.manifest["typed"] = {"GET /security/users": {
            "source": "src/agents.rs", "methods": ["Security.users"], "test": "tests/manager.rs:wire",
        }}
        self.operations = {"GET /security/users": {"parameters": []}}
        self.check()
        self.source.write_text(self.source.read_text().replace('"security"', '"wrong"'))
        with self.assertRaises(ValueError):
            self.check()

    def test_content_kind_selectors_and_delegates_are_checked(self):
        self.source.write_text('impl ContentKind { fn route(self) -> &str { match self { Self::Rules => "rules", Self::Decoders => "decoders", Self::Lists => "lists" } } } impl ContentFiles { pub async fn list(&self) { self.client.batch(Method::GET, &[self.kind.route(), "files"], &[], None).await } }')
        self.test.write_text('#[tokio::test] async fn wire() { let server = Server::start(handler).await; server.manager().content(ContentKind::Rules).list().await.unwrap(); }')
        self.manifest["typed"] = {"GET /rules/files": {
            "source": "src/agents.rs", "methods": ["ContentFiles.list"], "content_kind": "Rules", "test": "tests/manager.rs:wire",
        }}
        self.operations = {"GET /rules/files": {"parameters": []}}
        self.check()
        self.source.write_text(self.source.read_text().replace('Self::Rules => "rules"', 'Self::Rules => "decoders"'))
        with self.assertRaises(ValueError):
            self.check()

        self.source.write_text('impl Agents { pub async fn list(&self) { self.list_with_mode().await } pub async fn list_with_mode(&self) { self.0.batch(Method::GET, &["agents"], &[], None).await } }')
        self.test.write_text('#[tokio::test] async fn wire() { let server = Server::start(handler).await; server.manager().agents().list().await.unwrap(); }')
        self.manifest["typed"] = {"GET /agents": {
            "source": "src/agents.rs", "methods": ["Agents.list"], "test": "tests/manager.rs:wire",
        }}
        self.operations = {"GET /agents": {"parameters": []}}
        self.check()
        self.source.write_text(self.source.read_text().replace('"agents"', '"groups"'))
        with self.assertRaises(ValueError):
            self.check()


if __name__ == "__main__":
    unittest.main()
