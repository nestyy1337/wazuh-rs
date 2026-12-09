"""Regression tests for normalized OpenAPI contracts."""

import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from jsonschema.exceptions import ValidationError

module = importlib.util.spec_from_file_location("check_contracts", Path(__file__).with_name("check-contracts.py"))
checker = importlib.util.module_from_spec(module)
module.loader.exec_module(checker)


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.schema = {
            "type": "object",
            "properties": {"description": {"type": "string"}},
        }
        self.spec = {
            "components": {"schemas": {"Payload": self.schema}},
            "paths": {"/fixture": {"get": {"responses": {"200": {
                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Payload"}}},
            }}}}},
        }

    def test_property_names_are_not_documentation(self):
        for name in [*checker.NOTES, "x-field", "$ref"]:
            with self.subTest(name=name):
                self.schema["properties"] = {name: {"type": "string"}}
                baseline = checker.fingerprints(self.spec)
                self.schema["properties"][name] = {"type": "integer", "nullable": True}
                self.assertNotEqual(checker.fingerprints(self.spec), baseline)

    def test_literal_defaults_and_enum_values_are_preserved(self):
        for keyword in ["default", "enum"]:
            with self.subTest(keyword=keyword):
                value = {"description": "stored", "example": 1, "x-field": True, "$ref": "literal"}
                self.schema[keyword] = [value] if keyword == "enum" else value
                baseline = checker.fingerprints(self.spec)
                value["description"] = "changed"
                self.assertNotEqual(checker.fingerprints(self.spec), baseline)

    def test_documentation_is_ignored_on_nested_schema_objects(self):
        baseline = checker.fingerprints(self.spec)
        self.schema["description"] = "new prose"
        self.schema["properties"]["description"].update(example="sample", **{"x-note": "prose"})
        self.assertEqual(checker.fingerprints(self.spec), baseline)

    def test_headers_and_security_names_survive_normalization(self):
        response = self.spec["paths"]["/fixture"]["get"]["responses"]["200"]
        response["headers"] = {"x-version": {"schema": {"type": "string"}}}
        baseline = checker.fingerprints(self.spec)
        response["headers"]["x-version"]["schema"]["type"] = "integer"
        self.assertNotEqual(checker.fingerprints(self.spec), baseline)
        self.spec["security"] = [{"description": ["read"]}]
        baseline = checker.fingerprints(self.spec)
        self.spec["security"][0]["description"] = ["write"]
        self.assertNotEqual(checker.fingerprints(self.spec), baseline)

    def test_constraints_and_recursive_references(self):
        baseline = checker.fingerprints(self.spec)
        for keyword, value in [("required", ["description"]), ("nullable", True), ("additionalProperties", False)]:
            changed = copy.deepcopy(self.spec)
            changed["components"]["schemas"]["Payload"][keyword] = value
            self.assertNotEqual(checker.fingerprints(changed), baseline)
        self.schema["properties"]["next"] = {"$ref": "#/components/schemas/Payload"}
        normalized = checker.contract(self.spec, {"$ref": "#/components/schemas/Payload"})
        self.assertEqual(normalized["properties"]["next"], {"$ref": "#/components/schemas/Payload"})

    def test_field_diffs_resolve_refs_escape_paths_and_keep_boolean_types(self):
        changed = copy.deepcopy(self.spec)
        changed["components"]["schemas"]["Payload"]["properties"]["description"] = {"type": "integer", "nullable": True}
        report = checker.drift_report(self.spec, changed, "baseline", "candidate", {"GET /fixture": {}})
        self.assertIn("/responses/200/content/application~1json/schema/properties/description/type", report)
        self.assertIn('"string" | "integer"', report)
        self.assertIn("/nullable | added", report)
        self.assertIn("baseline", report)
        self.assertEqual(checker.differences({"a/b~c": False}, {"a/b~c": 0}), [("/a~1b~0c", "changed", False, 0)])

    def test_field_report_ignores_prose_and_identifies_removed_routes(self):
        changed = copy.deepcopy(self.spec)
        changed["components"]["schemas"]["Payload"]["description"] = "changed prose"
        report = checker.drift_report(self.spec, changed, "baseline", "candidate", {"GET /fixture": {}})
        self.assertNotIn("## `GET /fixture`", report)
        changed["paths"] = {}
        report = checker.drift_report(self.spec, changed, "baseline", "candidate", {"GET /fixture": {}})
        self.assertIn("Removed operation: `GET /fixture`", report)

    def test_fixture_applicability_is_explicit_and_does_not_skip_invalid_declared_bodies(self):
        manifest = {"spec": {"version": "new"}, "typed": {"GET /fixture": {}}}
        fixture = {"method": "GET", "path": "/fixture", "status": 200,
                   "versions": ["new"], "response": {"description": "valid"}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixtures = root / "tests/fixtures/contracts"
            fixtures.mkdir(parents=True)
            retained = fixtures / "fixture.json"
            retained.write_text(json.dumps(fixture))
            with patch.object(checker, "ROOT", root):
                self.assertEqual(checker.validate_fixtures(self.spec, manifest), 1)
                with self.assertRaisesRegex(ValueError, "no retained contract fixtures"):
                    checker.validate_fixtures(self.spec, manifest, "old")
                fixture["versions"].append("old")
                fixture["response"]["description"] = 123
                retained.write_text(json.dumps(fixture))
                with self.assertRaises(ValidationError):
                    checker.validate_fixtures(self.spec, manifest, "old")


if __name__ == "__main__":
    unittest.main()


def release(tag, draft=False, prerelease=False):
    return {"tag_name": tag, "draft": draft, "prerelease": prerelease,
            "html_url": f"https://github.com/wazuh/wazuh/releases/tag/{tag}"}


class UpstreamTests(unittest.TestCase):
    def test_only_complete_stable_versions_count(self):
        self.assertEqual(checker.stable_version("v4.14.11"), (4, 14, 11))
        for invalid in ["vv4.14.8", "4.14", "4.14.8.1", "4.014.8", "4.14.8-rc1", "v5.0.0-beta5"]:
            with self.subTest(tag=invalid):
                self.assertIsNone(checker.stable_version(invalid))

    def test_candidates_cover_backports_and_newer_lines(self):
        releases = [release(tag) for tag in ["v4.10.5", "v4.10.6", "v4.13.1", "v4.14.8", "v4.14.11", "v4.15.0", "v5.0.1"]]
        releases += [release("v4.14.12-rc1"), release("v5.1.0", prerelease=True), release("v6.0.0", draft=True)]
        tags = [row["tag_name"] for row in checker.release_candidates(releases, ["4.10.5", "4.13.1", "4.14.8"])]
        self.assertEqual(tags, ["v4.10.6", "v4.13.1", "v4.14.11", "v4.15.0", "v5.0.1"])
        with self.assertRaises(ValueError):
            checker.release_candidates(releases, ["4.12.0"])

    def test_reports_flag_new_releases_and_unreadable_specifications(self):
        spec = {"paths": {"/a": {"get": {"responses": {}}}}}
        current = checker.fingerprints(spec)
        manifest = {"spec": {"version": "4.14.8", "sha256": "pinned"}, "typed": {"GET /a": {}}}
        releases = [release("v4.14.8"), release("v4.14.11")]
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(checker, "load_spec", return_value=(spec, "new")):
                report = checker.watch_upstream(manifest, current, ["4.14.8"], releases, directory)
            self.assertTrue(report["needs_review"])
            self.assertEqual(report["releases"][0]["changes"], {"added": [], "removed": [], "changed": []})
            self.assertIn("4.14.11: review required", (Path(directory) / "upstream.md").read_text())

            with patch.object(checker, "load_spec", side_effect=ValueError("spec moved")):
                report = checker.watch_upstream(manifest, current, ["4.14.8"], releases, directory)
            self.assertTrue(report["specification_errors"])
            self.assertIn("Changes are unknown", (Path(directory) / "upstream.md").read_text())

            with patch.object(checker, "load_spec", return_value=(spec, "pinned")):
                report = checker.watch_upstream(manifest, current, ["4.14.8"], [release("v4.14.8")], directory)
            self.assertFalse(report["needs_review"])
