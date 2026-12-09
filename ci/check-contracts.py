# /// script
# requires-python = ">=3.11"
# dependencies = ["PyYAML==6.0.3", "openapi-schema-validator==0.6.3", "tree-sitter==0.25.2", "tree-sitter-rust==0.24.0"]
# ///
"""Check pinned Wazuh contracts, declared typed coverage and shared JSON fixtures."""

import argparse
import copy
import hashlib
import json
import re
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
    document = yaml.safe_load(data)
    if not isinstance(document, dict) or not isinstance(document.get("paths"), dict):
        raise ValueError("specification does not contain an OpenAPI paths object")
    return document, hashlib.sha256(data).hexdigest()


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


def stable_version(tag):
    match = re.fullmatch(r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", tag)
    return tuple(map(int, match.groups())) if match else None


def release_candidates(releases, reviewed):
    """The newest stable release of each reviewed line and of every newer line.

    Older lines matter too: Wazuh backports fixes, such as 4.10.5 after 4.14.8.
    """
    stable = {}
    for release in releases:
        version = stable_version(release["tag_name"])
        if version is not None and not release["draft"] and not release["prerelease"]:
            stable[version] = release
    if not stable:
        raise ValueError("no stable Wazuh releases returned")
    lines = {stable_version(version)[:2] for version in reviewed}
    newest_line = max(lines)
    lines |= {version[:2] for version in stable if version[:2] > newest_line}
    candidates = []
    for line in sorted(lines):
        matches = [version for version in stable if version[:2] == line]
        if not matches:
            raise ValueError(f"no stable release found for reviewed line {line}")
        candidates.append(stable[max(matches)])
    return candidates


def watch_upstream(manifest, current, reviewed, releases, directory):
    """Compare stable releases with the pinned contract and write reports.

    Pins are never changed here: a new release needs its notes and source
    reviewed and the live matrix run, even when no schema changed.
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    pinned = manifest["spec"]
    rows = []
    for release in release_candidates(releases, reviewed):
        tag = release["tag_name"]
        version = ".".join(map(str, stable_version(tag)))
        line = stable_version(tag)[:2]
        known = [item for item in reviewed if stable_version(item)[:2] == line]
        baseline = max(known, key=stable_version) if known else pinned["version"]
        url = f"https://raw.githubusercontent.com/wazuh/wazuh/{tag}/api/api/spec/spec.yaml"
        row = {"version": version, "release_url": release["html_url"], "spec_url": url,
               "reviewed": baseline, "new_line": not known,
               "needs_review": stable_version(tag) != stable_version(baseline),
               "source_compare_url": f"https://github.com/wazuh/wazuh/compare/v{baseline}...{tag}"}
        try:
            candidate, digest = load_spec(url)
            compared = fingerprints(candidate)
        except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError, subprocess.SubprocessError) as error:
            row.update(needs_review=True, specification_error=f"{type(error).__name__}: {error}")
        else:
            changes = operation_changes(current, compared)
            row.update(sha256=digest, changes=changes,
                       typed_changes={kind: [key for key in keys if key in manifest["typed"]] for kind, keys in changes.items()})
            if version == pinned["version"] and digest != pinned["sha256"]:
                row["needs_review"] = True
        rows.append(row)

    report = {"needs_review": any(row["needs_review"] for row in rows),
              "specification_errors": any("specification_error" in row for row in rows), "releases": rows}
    (directory / "upstream.json").write_text(json.dumps(report, indent=2) + "\n")
    lines = ["# Wazuh upstream compatibility review", "",
             f"Contract changes are relative to the {pinned['version']} pin. Stable releases only; pins are never updated automatically.",
             "A newer release needs its release notes and source reviewed and the live matrix run, even with no schema change.", ""]
    for row in rows:
        lines += [f'## {row["version"]}: {"review required" if row["needs_review"] else "matches the reviewed version"}',
                  f'- [Release]({row["release_url"]}), [manager specification]({row["spec_url"]}), [source comparison]({row["source_compare_url"]})',
                  f'- Newest reviewed version in this line: {row["reviewed"] if not row["new_line"] else "none, new line"}.',
                  f'- SHA256 `{row.get("sha256", "unavailable")}`.']
        if "specification_error" in row:
            lines.append(f'- Specification could not be checked: {row["specification_error"]}. Changes are unknown, not zero.')
        for kind, keys in row.get("changes", {}).items():
            lines.append(f'- {kind}: {len(keys)} operations, {len(row["typed_changes"][kind])} typed.')
            lines.extend(f"  - `{key}`" for key in row["typed_changes"][kind])
        lines.append("")
    (directory / "upstream.md").write_text("\n".join(lines) + "\n")
    print(f'upstream review required: {report["needs_review"]}; report: {directory / "upstream.md"}')
    return report


def operation_changes(before, after):
    return {
        "added": sorted(after.keys() - before.keys()),
        "removed": sorted(before.keys() - after.keys()),
        "changed": sorted(key for key in before.keys() & after.keys() if before[key] != after[key]),
    }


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
    parser.add_argument("--watch-upstream", metavar="DIRECTORY", help="compare the newest stable releases with the pin and write reports; never changes pins")
    parser.add_argument("--releases", help="offline GitHub releases JSON array for --watch-upstream")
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
        for label, keys in operation_changes(actual, compared).items():
            print(f"{label}: {len(keys)}")
            for key in keys:
                print(f"  {key}")
        if args.compare_report:
            args.compare_report.write_text(drift_report(spec, candidate, digest, candidate_digest, manifest["typed"]))
    if args.watch_upstream:
        if args.releases:
            releases = json.loads(Path(args.releases).read_text())
        else:
            pages = json.loads(subprocess.run(
                ["gh", "api", "--paginate", "--slurp", "repos/wazuh/wazuh/releases?per_page=100"],
                check=True, capture_output=True, timeout=120,
            ).stdout)
            releases = [release for page in pages for release in page]
        reviewed = [row["version"] for row in json.loads((ROOT / "ci/matrix.json").read_text())["include"]]
        watch_upstream(manifest, actual, reviewed, releases, args.watch_upstream)


if __name__ == "__main__":
    main()
