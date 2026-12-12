#!/usr/bin/env python3
"""Resolve an official prerelease into a pinned, observation-only matrix."""

import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parent.parent
APT = "https://packages-dev.wazuh.com/pre-release/apt/"
PACKAGES = APT + "dists/unstable/main/binary-amd64/Packages"
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)-(alpha(?:\.?\d+)?|beta(?:\.?\d+)?|rc(?:\.?\d+)?)")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class Unavailable(Exception):
    """An exact official candidate artifact is absent or cannot be verified."""


def fetch(url):
    headers = {"User-Agent": "wazuh-rs-prerelease-resolver"}
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if url.startswith("https://api.github.com/") and token:
        headers["Authorization"] = f"Bearer {token}"

    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as response:
            return response.read()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            raise Unavailable(f"official artifact is unpublished: {url} (HTTP 404)") from error
        raise RuntimeError(f"could not read {url}: HTTP {error.code}") from error


def fetch_json(url):
    return json.loads(fetch(url))


def docker_commit(version):
    ref = fetch_json(f"https://api.github.com/repos/wazuh/wazuh-docker/git/ref/tags/v{version}")
    obj = ref["object"]
    # GitHub refs may point to lightweight commits or annotated tag objects.
    for _ in range(8):
        if obj["type"] == "commit":
            if not re.fullmatch(r"[0-9a-f]{40}", obj["sha"]):
                raise ValueError("wazuh-docker tag has an invalid commit SHA")
            return obj["sha"]
        if obj["type"] != "tag":
            break
        obj = fetch_json(f"https://api.github.com/repos/wazuh/wazuh-docker/git/tags/{obj['sha']}")["object"]

    raise ValueError("wazuh-docker tag does not resolve to a commit")


def image(component, version):
    name = f"wazuh/wazuh-{component}"
    tag = fetch_json(f"https://hub.docker.com/v2/repositories/{name}/tags/{version}")
    matches = {item["digest"] for item in tag["images"]
               if item.get("os") == "linux" and item.get("architecture") == "amd64"}
    if not matches:
        raise Unavailable(f"official {name}:{version} has no linux/amd64 image")
    if len(matches) != 1 or not DIGEST.fullmatch(next(iter(matches))):
        raise ValueError(f"official {name}:{version} has ambiguous or invalid image digests")

    return f"{name}:{version}@{next(iter(matches))}"


def paragraphs(text):
    entries = []
    for block in text.strip().split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if line and not line[0].isspace():
                key, value = line.split(":", 1)
                fields[key] = value.strip()
        entries.append(fields)

    return entries


def deb_members(data):
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("agent package is not a Debian archive")

    offset = 8
    while offset < len(data):
        header = data[offset:offset + 60]
        if len(header) != 60 or header[58:] != b"`\n":
            raise ValueError("agent package has a malformed archive header")
        size = int(header[48:58])
        offset += 60
        body = data[offset:offset + size]
        if len(body) != size:
            raise ValueError("agent package has a truncated archive member")
        yield header[:16].decode().strip().rstrip("/"), body
        offset += size + size % 2


def verify_package(data, expected_version, version):
    control = None
    embedded = None
    for name, body in deb_members(data):
        if not (name.startswith("control.tar.") or name.startswith("data.tar.")):
            continue
        with tarfile.open(fileobj=io.BytesIO(body), mode="r:*") as archive:
            for member in archive:
                path = member.name.removeprefix("./")
                if name.startswith("control.") and path == "control":
                    control = paragraphs(archive.extractfile(member).read().decode())[0]
                elif name.startswith("data.") and path == "var/ossec/VERSION.json":
                    embedded = json.load(archive.extractfile(member))

    if control is None or any(control.get(key) != value for key, value in {
        "Package": "wazuh-agent", "Architecture": "amd64", "Version": expected_version,
    }.items()):
        raise ValueError("downloaded agent control metadata does not match the APT index")
    if embedded is None:
        raise Unavailable(
            f"official agent package for {version} cannot be verified: the package has no "
            "var/ossec/VERSION.json with an exact prerelease stage; legacy VERSION and "
            "REVISION identify the base version only"
        )

    base, stage = version.split("-", 1)
    if embedded.get("version") != base or embedded.get("stage") != stage:
        # The prerelease repository replaces packages at the same URL between RCs.
        # Refuse a newer RC or final package even when its Debian version matches.
        raise Unavailable(f"official agent package for {version} is unavailable: embedded VERSION.json is {embedded!r}")


def agent(version):
    base = version.split("-", 1)[0]
    entries = [item for item in paragraphs(fetch(PACKAGES).decode())
               if item.get("Package") == "wazuh-agent" and item.get("Architecture") == "amd64"
               and re.fullmatch(re.escape(base) + r"-\d+", item.get("Version", ""))]
    if not entries:
        raise Unavailable(f"official prerelease APT index has no amd64 wazuh-agent {base}: {PACKAGES}")
    if len(entries) != 1:
        raise ValueError(f"official APT index has multiple agent revisions for {version}")

    entry = entries[0]
    filename = entry["Filename"]
    if not re.fullmatch(r"pool/main/w/wazuh-agent/wazuh-agent_" + re.escape(entry["Version"]) + r"_amd64\.deb", filename):
        raise ValueError("official APT index has an unexpected agent filename")
    checksum = entry["SHA256"]
    if not re.fullmatch(r"[0-9a-f]{64}", checksum):
        raise ValueError("official APT index has an invalid agent SHA256")

    url = APT + filename
    data = fetch(url)
    if hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError(f"agent SHA256 does not match the official APT index: {url}")
    verify_package(data, entry["Version"], version)

    return {"agent_url": url, "agent_sha256": checksum, "agent_package_version": entry["Version"]}


def resolve(version, matrix):
    match = VERSION.fullmatch(version)
    if not match:
        raise ValueError("version must be an exact prerelease such as 4.14.12-rc1")
    release = fetch_json(f"https://api.github.com/repos/wazuh/wazuh/releases/tags/v{version}")
    if release.get("tag_name") != f"v{version}" or not release.get("prerelease") or release.get("draft"):
        raise ValueError(f"v{version} is not a published official prerelease")

    commit = docker_commit(version)
    compose = fetch(f"https://raw.githubusercontent.com/wazuh/wazuh-docker/{commit}/single-node/docker-compose.yml").decode()
    for component in ("manager", "indexer"):
        if not re.search(r"^\s*image:\s*wazuh/wazuh-" + component + ":" + re.escape(version) + r"\s*$", compose, re.MULTILINE):
            raise ValueError(f"wazuh-docker v{version} does not use the exact {component} candidate")

    manager = image("manager", version)
    indexer = image("indexer", version)
    if int(match[1]) != 4:
        raise ValueError(f"the matrix fixture supports Wazuh 4.x; {version} needs a separate deployment fixture")
    config_root = "/usr/share/wazuh-indexer"
    if re.search(r"/usr/share/wazuh-indexer/config/opensearch\.yml", compose):
        config_root += "/config"
    row = {
        "version": version,
        "policy": "observe",
        "extended_inventory": tuple(map(int, match.group(1, 2))) >= (4, 14),
        "native_workflows": False,
        "manager": manager,
        "indexer": indexer,
        "docker_source": commit,
        "indexer_config_root": config_root,
        **agent(version),
    }
    result = copy.deepcopy(matrix)
    result["include"] = [row]

    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    try:
        matrix = json.loads((ROOT / "ci/matrix.json").read_text())
        result = resolve(args.version, matrix)
        args.output.write_text(json.dumps(result, indent=2) + "\n")
    except Unavailable as error:
        print(f"prerelease unavailable: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, tarfile.TarError) as error:
        print(f"prerelease resolution failed: {error}", file=sys.stderr)
        return 1

    print(f"resolved {args.version} to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
