"""Keep the candidate build and tag workflow on the same versionCode scheme."""

import unittest

from release_version import release_version


class ReleaseVersionTest(unittest.TestCase):
    def test_stable_and_prerelease_versions(self):
        for version, code, prerelease in (
            ("3.6.1", 3_060_100, "false"),
            ("3.6.1-rc.1", 3_060_100, "true"),
            ("3.6.1.2", 3_060_102, "false"),
            ("3.6.1.2-rc.1", 3_060_102, "true"),
        ):
            with self.subTest(version=version):
                self.assertEqual(release_version("v" + version), {
                    "tag": "v" + version,
                    "version": version,
                    "code": code,
                    "prerelease": prerelease,
                })

    def test_each_release_can_update_the_previous_one(self):
        # Android only installs an update whose versionCode is higher.
        tags = ("v5.2.1", "v5.2.1.1", "v5.2.1.99", "v5.2.2", "v5.3.0.1", "v6.0.0")
        codes = [release_version(tag)["code"] for tag in tags]
        self.assertEqual(codes, sorted(set(codes)))

    def test_android_version_code_bounds(self):
        self.assertEqual(release_version("v0.0.0.1")["code"], 1)
        self.assertEqual(release_version("v2100.0.0")["code"], 2_100_000_000)
        for tag in ("v0.0.0", "v2100.0.0.1", "v3.100.0", "v3.0.100", "v3.6.1.0", "v3.6.1.100"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                release_version(tag)

    def test_malformed_tags_cannot_write_workflow_outputs(self):
        for tag in (
            "3.6.1", "v03.6.1", "v3.6.1-", "v3.6.1\ncode=1", "v3.6.1+build", "v3.6.1.01", "v3.6.1.1.1",
        ):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                release_version(tag)
