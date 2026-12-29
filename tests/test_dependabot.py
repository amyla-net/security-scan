"""Regression tests for the repository's scheduled update policy."""

import unittest
from pathlib import Path

import yaml


class DependabotTests(unittest.TestCase):
    def test_scheduled_updates_only_allow_minor_and_patch(self):
        path = Path(__file__).resolve().parents[1] / ".github/dependabot.yml"
        config = yaml.safe_load(path.read_text(encoding="utf-8"))
        self.assertEqual(config["version"], 2)
        paths = {"github-actions": "/", "pip": "/scripts/requirements"}
        self.assertCountEqual([item["package-ecosystem"] for item in config["updates"]], paths)
        for update in config["updates"]:
            eco = update["package-ecosystem"]
            with self.subTest(ecosystem=eco):
                self.assertEqual(update["directory"], paths[eco])
                self.assertEqual(update["schedule"]["interval"], "weekly")
                self.assertEqual(update["schedule"]["day"], "monday")
                self.assertEqual(update["schedule"]["timezone"], "Europe/Berlin")
                self.assertEqual(update["schedule"]["time"], "06:50")
                self.assertEqual(update["cooldown"], {"default-days": 7})
                self.assertEqual(update["open-pull-requests-limit"], 3)
                self.assertEqual(len(update["allow"]), 1)
                rule = update["allow"][0]
                self.assertEqual(rule["dependency-name"], "*")
                self.assertCountEqual(
                    rule["update-types"],
                    ["version-update:semver-minor", "version-update:semver-patch"],
                )
                self.assertEqual(len(update["groups"]), 1)
                group = next(iter(update["groups"].values()))
                self.assertEqual(group["applies-to"], "version-updates")
                self.assertCountEqual(group["update-types"], ["minor", "patch"])
