"""Regression tests for normalized OpenAPI contracts."""

import copy
import importlib.util
from pathlib import Path
import unittest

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


if __name__ == "__main__":
    unittest.main()
