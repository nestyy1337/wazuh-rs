# /// script
# requires-python = ">=3.11"
# dependencies = ["PyYAML==6.0.3", "openapi-schema-validator==0.6.3", "tree-sitter==0.25.2", "tree-sitter-rust==0.24.0"]
# ///
"""Check pinned Wazuh contracts, declared typed coverage and shared JSON fixtures."""

import argparse
import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

import yaml
from openapi_schema_validator import OAS30ReadValidator, OAS30WriteValidator
sys.dont_write_bytecode = True

from api_coverage import validate as validate_coverage

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "ci/contracts.json"
METHODS = {"get", "put", "post", "delete", "patch", "head", "options"}
NOTES = {"description", "summary", "example", "examples", "externalDocs", "tags"}
MAPS = {"properties", "patternProperties", "definitions", "$defs", "responses", "headers", "content", "encoding", "securitySchemes", "links", "callbacks"}
LITERALS = {"default", "enum", "const", "value", "scopes", "mapping"}


def load_spec(location):
    if location.startswith("https://"):
        data = subprocess.run(
            ["curl", "--fail", "--silent", "--show-error", "--retry", "2", "--max-time", "30", location],
            check=True, capture_output=True,
        ).stdout
    else:
        data = Path(location).read_bytes()
    return yaml.safe_load(data), hashlib.sha256(data).hexdigest()


def resolve(spec, reference):
    if not reference.startswith("#/"):
        raise ValueError(f"external reference not supported: {reference}")
    value = spec
    for part in reference[2:].split("/"):
        value = value[part.replace("~1", "/").replace("~0", "~")]
    return value


def contract(spec, value, seen=frozenset(), context="object"):
    """Strip annotations on OpenAPI objects, preserving map names and literal data."""
    if context == "literal":
        return value
    if isinstance(value, list):
        return [contract(spec, item, seen, context) for item in value]
    if not isinstance(value, dict):
        return value
    if context == "map":
        return {key: contract(spec, item, seen) for key, item in value.items()}
    if "$ref" in value:
        reference = value["$ref"]
        if reference in seen:
            return {"$ref": reference}
        target = resolve(spec, reference) | {k: v for k, v in value.items() if k != "$ref"}
        return contract(spec, target, seen | {reference})
    normalized = {}
    for key, item in value.items():
        if key in NOTES or key.startswith("x-"):
            continue
        child_context = "literal" if key in LITERALS else "map" if key in MAPS or key == "security" else "object"
        normalized[key] = contract(spec, item, seen, child_context)
    return normalized


def fingerprints(spec):
    result = {}
    for path, item in spec["paths"].items():
        for method, operation in item.items():
            if method not in METHODS:
                continue
            effective = dict(operation)
            effective["parameters"] = item.get("parameters", []) + operation.get("parameters", [])
            effective.setdefault("security", spec.get("security", []))
            effective["securitySchemes"] = spec.get("components", {}).get("securitySchemes", {})
            encoded = json.dumps(contract(spec, effective), sort_keys=True, separators=(",", ":"), default=str)
            result[f"{method.upper()} {path}"] = hashlib.sha256(encoded.encode()).hexdigest()
    return dict(sorted(result.items()))


def operations(spec):
    result = {}
    for path, item in spec["paths"].items():
        for method, operation in item.items():
            if method in METHODS:
                parameters = item.get("parameters", []) + operation.get("parameters", [])
                result[f"{method.upper()} {path}"] = operation | {"parameters": [
                    resolve(spec, p["$ref"]) if "$ref" in p else p for p in parameters
                ]}
    return result


def validate_fixtures(spec, manifest):
    count = 0
    for path in sorted((ROOT / "tests/fixtures/contracts").glob("*.json")):
        fixture = json.loads(path.read_text())
        key = f'{fixture["method"]} {fixture["path"]}'
        if key not in manifest["typed"]:
            raise ValueError(f"fixture has no declared typed operation: {path}")
        operation = spec["paths"][fixture["path"]][fixture["method"].lower()]
        parameters = [resolve(spec, p["$ref"]) if "$ref" in p else p for p in operation.get("parameters", [])]
        query_parameters = {p["name"]: p for p in parameters if p["in"] == "query"}
        for name, value in fixture.get("query", {}).items():
            schema = query_parameters[name]["schema"]
            OAS30WriteValidator(spec).evolve(schema=schema).validate(query_value(contract(spec, schema), value))
            count += 1
        for field, validator in [("request", OAS30WriteValidator), ("response", OAS30ReadValidator)]:
            if field not in fixture:
                continue
            content = operation["requestBody"] if field == "request" else operation["responses"][str(fixture["status"])]
            if "$ref" in content:
                content = resolve(spec, content["$ref"])
            schema = content["content"]["application/json"]["schema"]
            validator(spec).evolve(schema=schema).validate(fixture[field])
            count += 1
    if count == 0:
        raise ValueError("no retained contract fixtures validated")
    return count


def query_value(schema, value):
    match schema.get("type"):
        case "boolean":
            if value not in ("true", "false"):
                raise ValueError("non-canonical boolean query value")
            return value == "true"
        case "integer":
            return int(value)
        case "number":
            return float(value)
        case "array":
            return [query_value(schema["items"], part) for part in value.split(",")]
        case _:
            return value


def self_test():
    tests = unittest.defaultTestLoader.discover(str(ROOT / "ci"), pattern="test_*.py")
    if not unittest.TextTestRunner(verbosity=1).run(tests).wasSuccessful():
        raise ValueError("contract checker regression tests failed")
    schema = {"type": "string", "default": "first", "enum": ["first", "second"], "nullable": False}
    spec = {"components": {"schemas": {"Value": schema}}, "paths": {"/fixture": {"get": {"responses": {"200": {"schema": {"$ref": "#/components/schemas/Value"}}}}}}}
    baseline = fingerprints(spec)
    for field, value in [("default", "second"), ("enum", ["first"]), ("nullable", True)]:
        changed = copy.deepcopy(spec)
        changed["components"]["schemas"]["Value"][field] = value
        assert fingerprints(changed) != baseline, field
    documented = copy.deepcopy(spec)
    documented["components"]["schemas"]["Value"]["description"] = "new prose"
    assert fingerprints(documented) == baseline
    secured = copy.deepcopy(spec)
    secured["security"] = [{"bearer": []}]
    assert fingerprints(secured) != baseline
    nullable = {"type": "string", "nullable": True}
    OAS30ReadValidator(nullable).validate(None)
    print("contract fingerprint self-tests passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", help="offline copy of the pinned specification")
    parser.add_argument("--compare", help="candidate specification URL or file; reports drift without changing the pin")
    parser.add_argument("--update", action="store_true", help="explicitly regenerate operation fingerprints for the existing pin")
    parser.add_argument("--self-test", action="store_true", help="exercise the contract fingerprint drift detector")
    parser.add_argument("--list-missing", action="store_true", help="list operations without declared typed coverage")
    args = parser.parse_args()
    if args.self_test:
        self_test()
    manifest = json.loads(MANIFEST.read_text())
    spec, digest = load_spec(args.spec or manifest["spec"]["url"])
    if digest != manifest["spec"]["sha256"]:
        raise ValueError("specification SHA256 differs from the reviewed pin")
    actual = fingerprints(spec)
    if args.update:
        manifest["operations"] = actual
    elif actual != manifest["operations"]:
        raise ValueError("contract inventory differs; review before regenerating")
    validate_coverage(ROOT, operations(spec), manifest)
    indexer = json.loads((ROOT / "ci/indexer-security-contracts.json").read_text())
    validate_coverage(ROOT, {key: {} for key in indexer["typed"]}, indexer)
    fixtures = validate_fixtures(spec, manifest)
    if args.update:
        MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n")
    print(f'{len(manifest["typed"])}/{len(actual)} manager operations mapped to Rust methods and offline tests; {fixtures} fixture bodies/query fields validated')
    print(f'{len(indexer["typed"])} native indexer security routes mapped to Rust methods and offline tests')
    if args.list_missing:
        for key in sorted(actual.keys() - manifest["typed"].keys()):
            print(key)
    if args.compare:
        candidate, _ = load_spec(args.compare)
        compared = fingerprints(candidate)
        for label, keys in [("added", compared.keys() - actual.keys()), ("removed", actual.keys() - compared.keys()), ("changed", {k for k in actual.keys() & compared.keys() if actual[k] != compared[k]})]:
            print(f"{label}: {len(keys)}")
            for key in sorted(keys):
                print(f"  {key}")


if __name__ == "__main__":
    main()
