import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_scan as scan


class PolicyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "repository"
        self.root.mkdir()
        self.reports = Path(temporary.name) / "reports"
        self.reports.mkdir()
        environment = patch.dict(os.environ, {"GITHUB_WORKSPACE": str(self.root)}, clear=True)
        environment.start()
        self.addCleanup(environment.stop)

    def test_scanner_gates_inherit_or_override_in_both_directions(self):
        for scanner in scan.SCANNERS:
            suffix = "ERRORS" if scanner == "phpstan" else "FINDINGS"
            key = f"SCAN_{scanner.upper()}_FAIL_ON_{suffix}"
            summary = {"tools": {scanner: {"status": "completed", "findings_in_fail_severities": 1}}}
            for value, expected in (("auto", [True, False]), ("false", [True, True]), ("true", [False, False])):
                with self.subTest(scanner=scanner, value=value), patch.dict(os.environ, {key: value}):
                    self.assertEqual(expected, [scan.gate_result(summary, {}, strict) for strict in (False, True)])

    def test_overrides_are_independent_and_cannot_suppress_failures(self):
        os.environ.update(SCAN_SEMGREP_FAIL_ON_FINDINGS="false", SCAN_PHPSTAN_FAIL_ON_ERRORS="true")
        tools = {
            "semgrep": {"status": "completed", "findings_in_fail_severities": 1},
            "phpstan": {"status": "completed", "findings_in_fail_severities": 0},
        }
        summary = {"tools": tools}
        self.assertTrue(scan.gate_result(summary, {}, True))
        self.assertFalse(scan.gate_result(summary, {"status": "failed"}, False))
        self.assertFalse(scan.gate_result({**summary, "configuration_error": True}, {}, False))
        tools["semgrep"]["status"] = "failed"
        self.assertFalse(scan.gate_result(summary, {}, False))
        tools["semgrep"]["status"] = "completed"
        tools["phpstan"]["findings_in_fail_severities"] = 1
        self.assertFalse(scan.gate_result(summary, {}, False))

    def test_semgrep_profile_is_opt_in_with_local_and_explicit_rules(self):
        local = self.root / ".semgrep.yml"
        local.write_text("rules: []")
        os.environ["SCAN_SEMGREP_EXTRA_CONFIGS"] = "p/ci,p/extra"
        for explicit, selected in (("", str(local)), ("p/custom", "p/custom")):
            with self.subTest(explicit=explicit), patch.dict(os.environ, SCAN_SEMGREP_CONFIG=explicit):
                self.assertEqual([selected, "p/ci", "p/extra"], scan.selected_semgrep_configs(self.root, "laravel"))
                os.environ["SCAN_SEMGREP_INCLUDE_PROFILE"] = "true"
                self.assertCountEqual([*scan.PROFILE_RULES["laravel"], selected, "p/extra"],
                                      scan.selected_semgrep_configs(self.root, "laravel"))

    def trivy(self, vulnerabilities=None, **inputs):
        if vulnerabilities is None:
            vulnerabilities = [{"Severity": "LOW"}]

        def fake_command(command, root, environment, report=None, *, timeout=900):
            scan.save_json(Path(command[command.index("--output") + 1]), {
                "SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem",
                "Results": [{"Target": "app.lock", "Vulnerabilities": vulnerabilities}],
            })
            return 0, ""

        with patch.dict(os.environ, inputs), patch.object(scan, "install", return_value=sys.executable), \
                patch.object(scan, "run_command", side_effect=fake_command) as run:
            state = scan.Scanner(self.root, self.reports, "laravel").raw_scan("trivy")
            self.assertEqual("completed", state["status"])
            if inputs.get("SCAN_TRIVY_TIMEOUT") == "15m":
                self.assertEqual(960, run.call_args.kwargs["timeout"])
            return run.call_args.args[0], state

    def test_trivy_default_and_custom_arguments(self):
        def values(command, flag):
            return [command[i + 1] for i, arg in enumerate(command) if arg == flag]

        default, _ = self.trivy()
        self.assertEqual(["vuln,misconfig"], values(default, "--scanners"))
        self.assertEqual(["10m"], values(default, "--timeout"))
        self.assertEqual(scan.PROFILE_EXCLUDES["laravel"], values(default, "--skip-dirs"))
        self.assertNotIn("--ignore-unfixed", default)
        self.assertNotIn("--severity", default)

        custom, _ = self.trivy(SCAN_TRIVY_SCAN_SECRETS="true", SCAN_TRIVY_IGNORE_UNFIXED="true",
                               SCAN_TRIVY_SCAN_SEVERITIES="HIGH,CRITICAL", SCAN_TRIVY_TIMEOUT="15m",
                               SCAN_TRIVY_SKIP_DIRS="cache,build", SCAN_TRIVY_EXTRA_SKIP_DIRS="build\ntmp")
        self.assertCountEqual(["vuln", "misconfig", "secret"], values(custom, "--scanners")[0].split(","))
        self.assertIn("--ignore-unfixed", custom)
        self.assertEqual(["HIGH,CRITICAL"], values(custom, "--severity"))
        self.assertEqual(["15m"], values(custom, "--timeout"))
        self.assertEqual(["cache", "build", "tmp"], values(custom, "--skip-dirs"))

    def test_trivy_scope_tracks_scan_filters_individually(self):
        _, baseline = self.trivy()
        for key, value in (("SCAN_SECRETS", "true"), ("IGNORE_UNFIXED", "true"),
                           ("SCAN_SEVERITIES", "HIGH"), ("SKIP_DIRS", "cache"), ("EXTRA_SKIP_DIRS", "tmp")):
            with self.subTest(key=key):
                _, changed = self.trivy(**{f"SCAN_TRIVY_{key}": value})
                self.assertNotEqual(baseline["scope_hash"], changed["scope_hash"])

    def test_trivy_gate_severities_only_affect_blocking_counts(self):
        command, baseline = self.trivy()
        other_command, changed = self.trivy(SCAN_TRIVY_FAIL_SEVERITIES="LOW,MEDIUM")
        self.assertEqual(command, other_command)
        self.assertEqual(baseline["scope_hash"], changed["scope_hash"])
        self.assertEqual(0, baseline["findings_in_fail_severities"])
        self.assertEqual(1, changed["findings_in_fail_severities"])
        payload = {"Results": [{"Vulnerabilities": [{"Severity": "HIGH"}], "Secrets": [{"Severity": "LOW"}]}]}
        with patch.dict(os.environ, SCAN_TRIVY_FAIL_SEVERITIES="CRITICAL"):
            self.assertEqual((2, 0), scan.counts("trivy", payload))

    def test_trivy_fixable_gate_preserves_unpatched_findings_in_upload(self):
        findings = [
            {"VulnerabilityID": "unpatched", "Severity": "HIGH"},
            {"VulnerabilityID": "patchable", "Severity": "CRITICAL", "FixedVersion": "2.0"},
            {"VulnerabilityID": "below-threshold", "Severity": "MEDIUM", "FixedVersion": "1.1"},
        ]
        for selected, blocking in ((findings[:1], 0), (findings, 1)):
            with self.subTest(blocking=blocking):
                command, state = self.trivy(selected, SCAN_TRIVY_FAIL_ONLY_FIXABLE="true",
                                            SCAN_TRIVY_IGNORE_UNFIXED="false")
                self.assertIn("--ignore-unfixed=false", command)
                self.assertEqual(len(selected), state["findings"])
                self.assertEqual(blocking, state["findings_in_fail_severities"])
                summary = {"tools": {"trivy": state}}
                scan.save_json(self.reports / "summary.json", summary)
                body, _ = scan.multipart(summary, self.reports, "")
                report = (self.reports / "trivy.json").read_bytes()
                self.assertEqual(selected, json.loads(report)["Results"][0]["Vulnerabilities"])
                self.assertIn(report, body)
                self.assertEqual(not blocking, scan.gate_result(summary, {"status": "completed"}, True))

    def test_fixable_gate_needs_a_version_and_a_blocking_severity(self):
        for severity in ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
            for version in (None, "", "  ", "1.2.3", "1.2.3, 2.0.1"):
                with self.subTest(severity=severity, fixed_version=version):
                    payload = {"Results": [{"Vulnerabilities": [{"Severity": severity, "FixedVersion": version}]}]}
                    severe = severity in ("HIGH", "CRITICAL")
                    self.assertEqual((1, int(severe)), scan.counts("trivy", payload))
                    with patch.dict(os.environ, SCAN_TRIVY_FAIL_ONLY_FIXABLE="true"):
                        eligible = severe and bool((version or "").strip())
                        self.assertEqual((1, int(eligible)), scan.counts("trivy", payload))

    def test_fixable_gate_leaves_other_trivy_categories_and_custom_severities_intact(self):
        payload = {"Results": [{
            "Vulnerabilities": [{"Severity": "MEDIUM"}, {"Severity": "MEDIUM", "FixedVersion": "2"}],
            "Secrets": [{"Severity": "CRITICAL"}],
            "Misconfigurations": [{"Severity": "HIGH"}],
            "Licenses": [{"Severity": "LOW"}],
        }]}
        with patch.dict(os.environ, SCAN_TRIVY_FAIL_ONLY_FIXABLE="true"):
            self.assertEqual((5, 2), scan.counts("trivy", payload))
            os.environ["SCAN_TRIVY_FAIL_SEVERITIES"] = "MEDIUM"
            self.assertEqual((5, 1), scan.counts("trivy", payload))

    def test_fixable_gate_keeps_scan_scope_separate_from_report_filters(self):
        (self.root / "trivy.yaml").write_text("vulnerability:\n  ignore-unfixed: true\n")
        base_cmd, base = self.trivy(SCAN_TRIVY_IGNORE_UNFIXED="auto")
        self.assertFalse(any(arg.startswith("--ignore-unfixed") for arg in base_cmd))
        full_cmd, full = self.trivy(SCAN_TRIVY_IGNORE_UNFIXED="false")
        self.assertIn("--ignore-unfixed=false", full_cmd)
        self.assertNotEqual(base["scope_hash"], full["scope_hash"])
        policy_cmd, policy = self.trivy(SCAN_TRIVY_IGNORE_UNFIXED="false", SCAN_TRIVY_FAIL_ONLY_FIXABLE="true")
        self.assertEqual(full_cmd, policy_cmd)
        self.assertEqual(full["scope_hash"], policy["scope_hash"])
        with self.assertRaises(ValueError):
            self.trivy(SCAN_TRIVY_FAIL_ONLY_FIXABLE="treu")

    def test_trivy_only_publishes_valid_reports_without_secret_material(self):
        def fake_command(command, root, environment, report=None, *, timeout=900):
            raw = Path(command[command.index("--output") + 1])
            self.assertFalse(raw.is_relative_to(self.reports))
            scan.save_json(raw, {
                "SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem",
                "Results": [{"Target": "src/file", "Secrets": [{
                    "RuleID": "fixture", "StartLine": 2, "Severity": "HIGH",
                    "Match": "private-value", "Code": {"Lines": [{"Content": "private-value"}]},
                }]}],
            })
            return exit_code, ""

        with patch.dict(os.environ, SCAN_TRIVY_SCAN_SECRETS="true"), \
                patch.object(scan, "install", return_value="trivy"), \
                patch.object(scan, "run_command", side_effect=fake_command):
            runner = scan.Scanner(self.root, self.reports, "php")
            path = self.reports / "trivy.json"
            exit_code = 1
            self.assertEqual("failed", runner.raw_scan("trivy")["status"])
            self.assertFalse(path.exists())
            exit_code = 0
            state = runner.raw_scan("trivy")
            self.assertEqual(1, state["findings_in_fail_severities"])
            self.assertIn("fixture", path.read_text())
            self.assertNotIn("private-value", path.read_text())
            self.assertFalse((self.reports.parent / "trivy.raw.json").exists())

    def test_invalid_policy_never_silently_disables_a_gate(self):
        with patch.dict(os.environ, SCAN_TRIVY_FAIL_SEVERITIES="HGIH"), self.assertRaises(ValueError):
            scan.counts("trivy", {})
        with patch.dict(os.environ, SCAN_TRIVY_TIMEOUT="0m"), self.assertRaises(ValueError):
            self.trivy()
        with patch.dict(os.environ, SCAN_GITLEAKS_FAIL_ON_FINDINGS="fales"), self.assertRaises(ValueError):
            scan.gate_result({"tools": {"gitleaks": {"status": "completed"}}}, {}, True)

    def test_trivy_gate_handles_lowercase_and_unknown_severities(self):
        payload = {"Results": [{"Secrets": [{"severity": "high"}, {"Severity": None}, {}]}]}
        self.assertEqual((3, 1), scan.counts("trivy", payload))
        with patch.dict(os.environ, SCAN_TRIVY_FAIL_SEVERITIES="UNKNOWN"):
            self.assertEqual((3, 2), scan.counts("trivy", payload))

    def test_trivy_scope_includes_active_secret_rules(self):
        for name in ("trivy-secret.yaml", "custom-rules.yaml"):
            if name == "custom-rules.yaml":
                (self.root / "trivy.yaml").write_text("secret:\n  config: custom-rules.yaml\n")
            rules = self.root / name
            rules.write_text("rules: []")
            _, baseline = self.trivy(SCAN_TRIVY_SCAN_SECRETS="true")
            _, disabled = self.trivy()
            rules.write_text("disable-rules: [example]")
            self.assertNotEqual(baseline["scope_hash"], self.trivy(SCAN_TRIVY_SCAN_SECRETS="true")[1]["scope_hash"])
            self.assertEqual(disabled["scope_hash"], self.trivy()[1]["scope_hash"])
        (self.root / "trivy.yaml").write_text("secret:\n  config: ../outside.yaml\n")
        (self.root.parent / "outside.yaml").write_text("rules: []")
        with self.assertRaises(ValueError):
            self.trivy(SCAN_TRIVY_SCAN_SECRETS="true")

    def test_explicit_empty_secret_config_ignores_default_rules_file(self):
        (self.root / "trivy.yaml").write_text('secret:\n  config: ""\n')
        _, baseline = self.trivy(SCAN_TRIVY_SCAN_SECRETS="true")
        outside = self.root.parent / "outside.yaml"
        outside.write_text("rules: []")
        (self.root / "trivy-secret.yaml").symlink_to(outside)
        _, after = self.trivy(SCAN_TRIVY_SCAN_SECRETS="true")
        self.assertEqual(baseline["scope_hash"], after["scope_hash"])

    def test_explicit_paths_enable_auto_audits_without_root_lockfiles(self):
        for name in ("composer_audit", "npm_audit"):
            key = "SCAN_RUN_" + name.upper()
            paths = "SCAN_" + name.upper() + "_PATHS"
            with self.subTest(scanner=name), patch.dict(os.environ, {key: "auto"}):
                self.assertFalse(scan.enabled(self.root, name))
                os.environ[paths] = "apps/one\napps/two"
                self.assertTrue(scan.enabled(self.root, name))
                os.environ[key] = "false"
                self.assertFalse(scan.enabled(self.root, name))

    def test_action_sends_only_policy_flags_to_gate(self):
        action = yaml.safe_load((Path(__file__).resolve().parents[1] / "action.yml").read_text())
        scan_step, upload, gate = action["runs"]["steps"]
        for name, spec in action["inputs"].items():
            if "-fail-on-" in name or name == "fail-on-findings":
                step = gate
                self.assertEqual("false" if name == "fail-on-findings" else "auto", spec["default"])
            elif name in {"token", "ingest-url", "scan-target-id"}:
                step = upload
            else:
                step = scan_step
            self.assertIn("${{ inputs." + name + " }}", step["env"].values())
        self.assertNotIn("SCAN_TOKEN", scan_step["env"])
        self.assertNotIn("SCAN_TOKEN", gate["env"])
