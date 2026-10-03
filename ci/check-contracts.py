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


def normalized_operations(spec):
    result = {}
    for path, item in spec["paths"].items():
        for method, operation in item.items():
            if method not in METHODS:
                continue
            effective = dict(operation)
            effective["parameters"] = item.get("parameters", []) + operation.get("parameters", [])
            effective.setdefault("security", spec.get("security", []))
            effective["securitySchemes"] = spec.get("components", {}).get("securitySchemes", {})
            result[f"{method.upper()} {path}"] = contract(spec, effective)
    return dict(sorted(result.items()))


def fingerprints(spec):
    return {key: hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()
            for key, value in normalized_operations(spec).items()}


def differences(before, after, path=""):
    if isinstance(before, dict) and isinstance(after, dict):
        changes = []
        for key in sorted(before.keys() | after.keys()):
            child = path + "/" + key.replace("~", "~0").replace("/", "~1")
            if key not in before:
                changes.append((child, "added", None, after[key]))
            elif key not in after:
                changes.append((child, "removed", before[key], None))
            else:
                changes.extend(differences(before[key], after[key], child))
        return changes
    if isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        return [change for index, (left, right) in enumerate(zip(before, after))
                for change in differences(left, right, f"{path}/{index}")]
    return [] if type(before) is type(after) and before == after else [(path or "/", "changed", before, after)]


def drift_report(spec, candidate, digest, candidate_digest, typed):
    original = normalized_operations(spec)
    compared = normalized_operations(candidate)
    lines = ["# Wazuh contract changes", "",
             f"Baseline SHA256: `{digest}`. Candidate SHA256: `{candidate_digest}`.", "",
             "Field changes for typed operations. This does not classify compatibility or establish deployed support.", ""]
    for key in sorted(original.keys() ^ compared.keys()):
        lines.append(f"- {'Added' if key in compared else 'Removed'} operation: `{key}`")
    for key in sorted(typed.keys() & original.keys() & compared.keys()):
        changes = differences(original[key], compared[key])
        if not changes:
            continue
        lines += ["", f"## `{key}`", "", "| Field | Change | Before | After |", "| --- | --- | --- | --- |"]
        for path, kind, before, after in changes:
            cells = [path, kind, json.dumps(before, sort_keys=True, default=str), json.dumps(after, sort_keys=True, default=str)]
            cells = [(cell[:157] + "..." if len(cell) > 160 else cell).replace("|", "\\|").replace("\n", " ") for cell in cells]
            lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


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


def validate_fixtures(spec, manifest, version=None):
    count = 0
    version = version or manifest["spec"]["version"]
    for path in sorted((ROOT / "tests/fixtures/contracts").glob("*.json")):
        fixture = json.loads(path.read_text())
        key = f'{fixture["method"]} {fixture["path"]}'
        if key not in manifest["typed"]:
            raise ValueError(f"fixture has no declared typed operation: {path}")
        versions = fixture.get("versions", [manifest["spec"]["version"]])
        if not isinstance(versions, list) or not versions or any(not isinstance(item, str) or not item for item in versions) or len(versions) != len(set(versions)):
            raise ValueError(f"fixture versions must be nonempty unique version strings: {path}")
        if version not in versions:
            continue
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
    parser.add_argument("--compare-report", type=Path, help="write field-level Markdown changes for --compare")
    parser.add_argument("--compare-fixtures", help="validate fixtures applicable to a reviewed comparison version")
    parser.add_argument("--update", action="store_true", help="explicitly regenerate operation fingerprints for the existing pin")
    parser.add_argument("--self-test", action="store_true", help="exercise the contract fingerprint drift detector")
    parser.add_argument("--list-missing", action="store_true", help="list operations without declared typed coverage")
    args = parser.parse_args()
    if (args.compare_report or args.compare_fixtures) and not args.compare:
        parser.error("--compare-report and --compare-fixtures require --compare")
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
        candidate, candidate_digest = load_spec(args.compare)
        if args.compare_fixtures:
            pins = {pin["version"]: pin for pin in manifest.get("comparisons", [])}
            pin = pins.get(args.compare_fixtures)
            if not pin or candidate_digest != pin["sha256"] or candidate["info"]["version"] != args.compare_fixtures:
                raise ValueError("comparison fixture version or SHA256 differs from the reviewed pin")
            checked = validate_fixtures(candidate, manifest, args.compare_fixtures)
            print(f'{checked} fixture bodies/query fields validated against {args.compare_fixtures}; not deployed compatibility evidence')
        compared = fingerprints(candidate)
        for label, keys in [("added", compared.keys() - actual.keys()), ("removed", actual.keys() - compared.keys()), ("changed", {k for k in actual.keys() & compared.keys() if actual[k] != compared[k]})]:
            print(f"{label}: {len(keys)}")
            for key in sorted(keys):
                print(f"  {key}")
        if args.compare_report:
            args.compare_report.write_text(drift_report(spec, candidate, digest, candidate_digest, manifest["typed"]))


if __name__ == "__main__":
    main()
