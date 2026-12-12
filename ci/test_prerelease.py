"""Offline checks for official candidate artifact resolution."""

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import urllib.error


spec = importlib.util.spec_from_file_location("prerelease", Path(__file__).with_name("prerelease.py"))
resolver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(resolver)


def package(version="4.14.12", stage="rc1", deb_version="4.14.12-1"):
    members = [("debian-binary", b"2.0\n")]
    for name, path, body in [
        ("control.tar.gz", "./control", f"Package: wazuh-agent\nArchitecture: amd64\nVersion: {deb_version}\n".encode()),
        ("data.tar.gz", "./var/ossec/VERSION.json", json.dumps({"version": version, "stage": stage}).encode()),
    ]:
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            info = tarfile.TarInfo(path)
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))
        members.append((name, stream.getvalue()))

    result = b"!<arch>\n"
    for name, body in members:
        result += f"{name:<16}{0:<12}{0:<6}{0:<6}{0:<8}{len(body):<10}`\n".encode() + body
        if len(body) % 2:
            result += b"\n"

    return result


class PrereleaseTests(unittest.TestCase):
    def setUp(self):
        self.version = "4.14.12-rc1"
        self.matrix = json.loads((resolver.ROOT / "ci/matrix.json").read_text())
        self.original = copy.deepcopy(self.matrix)
        self.data = package()
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.apt = ("Package: wazuh-agent\nArchitecture: amd64\nVersion: 4.14.12-1\n"
                    "Filename: pool/main/w/wazuh-agent/wazuh-agent_4.14.12-1_amd64.deb\n"
                    f"SHA256: {self.digest}\n")
        self.compose = ("    image: wazuh/wazuh-manager:4.14.12-rc1\n"
                        "    image: wazuh/wazuh-indexer:4.14.12-rc1\n"
                        "      - config.yml:/usr/share/wazuh-indexer/config/opensearch.yml\n")
        self.ref = {"type": "commit", "sha": "a" * 40}

    def fetch(self, url):
        if url == resolver.PACKAGES:
            return self.apt.encode()
        if url.endswith(".deb"):
            return self.data
        if url.endswith("docker-compose.yml"):
            return self.compose.encode()
        if "/releases/tags/" in url:
            return json.dumps({"tag_name": "v" + self.version, "prerelease": True, "draft": False}).encode()
        if "/git/ref/" in url:
            return json.dumps({"object": self.ref}).encode()
        if "hub.docker.com/" in url:
            return json.dumps({"images": [
                {"os": "linux", "architecture": "arm64", "digest": "sha256:" + "b" * 64},
                {"os": "linux", "architecture": "amd64", "digest": "sha256:" + "c" * 64},
            ]}).encode()
        raise AssertionError(f"unexpected request {url}")

    def resolve(self):
        with patch.object(resolver, "fetch", side_effect=self.fetch):
            return resolver.resolve(self.version, self.matrix)

    def test_full_matrix_copy_is_observe_only_and_exactly_pinned(self):
        result = self.resolve()
        self.assertEqual(self.matrix, self.original)
        self.assertEqual({k: v for k, v in result.items() if k != "include"},
                         {k: v for k, v in self.original.items() if k != "include"})
        self.assertEqual(len(result["include"]), 1)
        row = result["include"][0]
        self.assertEqual(row["version"], self.version)
        self.assertEqual(row["policy"], "observe")
        self.assertFalse(row["native_workflows"])
        self.assertTrue(row["extended_inventory"])
        self.assertNotIn("upgrade", row)
        self.assertNotIn("upgrade_cases", row)
        self.assertEqual(row["docker_source"], "a" * 40)
        self.assertEqual(row["manager"], "wazuh/wazuh-manager:4.14.12-rc1@sha256:" + "c" * 64)
        self.assertEqual(row["indexer_config_root"], "/usr/share/wazuh-indexer/config")
        self.assertEqual(row["agent_package_version"], "4.14.12-1")
        self.assertEqual(row["agent_sha256"], self.digest)
        self.assertTrue(row["agent_url"].startswith(resolver.APT))

    def test_stable_and_other_candidate_packages_are_never_substituted(self):
        for stage in ("", "rc2", "final"):
            with self.subTest(stage=stage):
                self.data = package(stage=stage)
                self.apt = self.apt.replace(self.digest, hashlib.sha256(self.data).hexdigest())
                self.digest = hashlib.sha256(self.data).hexdigest()
                with self.assertRaisesRegex(resolver.Unavailable, "embedded VERSION.json"):
                    self.resolve()

    def test_legacy_package_without_stage_metadata_is_refused(self):
        data = package().replace(b"data.tar.gz", b"none.tar.gz")
        with self.assertRaisesRegex(resolver.Unavailable, "legacy VERSION and REVISION identify the base version only"):
            resolver.verify_package(data, "4.14.12-1", self.version)

    def test_optional_stage_numbers_and_dots_match_the_monitor_grammar(self):
        for stage in ("alpha", "alpha1", "alpha.1", "beta", "beta2", "beta.2", "rc", "rc3", "rc.3"):
            with self.subTest(stage=stage):
                self.assertIsNotNone(resolver.VERSION.fullmatch("4.14.12-" + stage))

    def test_package_hash_and_control_version_are_verified(self):
        self.data += b"corrupt"
        with self.assertRaisesRegex(ValueError, "SHA256"):
            self.resolve()

        self.data = package(deb_version="4.14.11-1")
        self.apt = self.apt.replace(self.digest, hashlib.sha256(self.data).hexdigest())
        with self.assertRaisesRegex(ValueError, "control metadata"):
            self.resolve()

    def test_missing_package_is_unavailable_without_stable_fallback(self):
        self.apt = self.apt.replace("Version: 4.14.12-1", "Version: 4.14.11-1")
        with self.assertRaisesRegex(resolver.Unavailable, "APT index has no"):
            self.resolve()

    def test_rejects_non_candidate_and_wrong_docker_source(self):
        for version in ("4.14.12", "latest", "4.14.12-rc1/other"):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "exact prerelease"):
                resolver.resolve(version, self.matrix)

        self.compose = self.compose.replace(":4.14.12-rc1", ":4.14.11")
        with self.assertRaisesRegex(ValueError, "exact manager candidate"):
            self.resolve()

    def test_annotated_source_tag_resolves_to_commit(self):
        self.ref = {"type": "tag", "sha": "b" * 40}
        original_fetch = self.fetch

        def fetch(url):
            if "/git/tags/" in url:
                return json.dumps({"object": {"type": "commit", "sha": "d" * 40}}).encode()
            return original_fetch(url)

        with patch.object(resolver, "fetch", side_effect=fetch):
            self.assertEqual(resolver.docker_commit(self.version), "d" * 40)

    def test_platform_digest_must_exist_and_be_unambiguous(self):
        for images, error in [([], resolver.Unavailable), ([
            {"os": "linux", "architecture": "amd64", "digest": "sha256:" + "a" * 64},
            {"os": "linux", "architecture": "amd64", "digest": "sha256:" + "b" * 64},
        ], ValueError)]:
            with self.subTest(images=images), patch.object(resolver, "fetch_json", return_value={"images": images}):
                with self.assertRaises(error):
                    resolver.image("manager", self.version)

    def test_http_absence_and_server_failure_have_different_exit_status(self):
        for status, expected in [(404, resolver.Unavailable), (403, RuntimeError), (500, RuntimeError)]:
            error = urllib.error.HTTPError("https://example.com", status, "failed", None, None)
            with self.subTest(status=status), patch.object(resolver.urllib.request, "urlopen", side_effect=error):
                with self.assertRaises(expected):
                    resolver.fetch("https://example.com")

    def test_cli_writes_only_successful_resolution(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "matrix.json"
            args = ["--version", self.version, "--output", str(output)]
            with patch.object(resolver, "fetch", side_effect=self.fetch), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(resolver.main(args), 0)
            self.assertEqual(json.loads(output.read_text())["include"][0]["version"], self.version)
            output.unlink()

            for error, status in [(resolver.Unavailable("unpublished"), 2), (ValueError("invalid"), 1)]:
                with patch.object(resolver, "resolve", side_effect=error), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(resolver.main(args), status)
                self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
