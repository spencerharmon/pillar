#!/usr/bin/env python3
"""Stdlib-only schema and CLI regression tests for the StreamDB comparator."""

import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


sys.dont_write_bytecode = True
SCRIPT = Path(__file__).with_name("streamdb-perf-compare.py")
SPEC = importlib.util.spec_from_file_location("streamdb_perf_compare", SCRIPT)
compare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare)


HOME_ONE = {
    "arch": "x86_64",
    "cpu_model": "Intel(R) Xeon(R) CPU E5-2670 0 @ 2.60GHz",
    "isa": {"aes": True, "pclmulqdq": True, "avx2": False,
            "sha_ni": False, "avx512f": False},
}
FAST = {
    "arch": "x86_64",
    "cpu_model": "AMD EPYC 7B13 64-Core Processor",
    "isa": {"aes": True, "pclmulqdq": True, "avx2": True,
            "sha_ni": True, "avx512f": False},
}


def measurement(host=HOME_ONE):
    return {
        "schema_version": 2,
        "host_class": copy.deepcopy(host),
        "op_count": 2000,
        "fold_count": 2000,
        "payload_bytes": 1024,
        "samples": 7,
        "public_op_ns": 100.0,
        "encrypted_op_ns": 110.0,
        "public_fold_ns": 200.0,
        "encrypted_fold_ns": 220.0,
        "op_delta_pct": 10.0,
        "fold_delta_pct": 10.0,
    }


def limits():
    return {
        "public_op_ns": 125.0,
        "encrypted_op_ns": 137.5,
        "public_fold_ns": 250.0,
        "encrypted_fold_ns": 275.0,
        "op_delta_pct": 20.0,
        "fold_delta_pct": 20.0,
    }


def metric_lines(stdout):
    return [line for line in stdout.splitlines() if ": value=" in line]


def refresh_deltas(report):
    for operation in ("op", "fold"):
        report[f"{operation}_delta_pct"] = (
            report[f"encrypted_{operation}_ns"] / report[f"public_{operation}_ns"]
            - 1
        ) * 100


class CompareTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.baseline_path = Path(self.temp.name) / "baseline.json"
        self.report_path = Path(self.temp.name) / "report.json"
        self.report = measurement()
        self.baseline = {"entries": [{
            "measurement": measurement(),
            "limits": limits(),
        }]}
        self.write_inputs()

    @property
    def entry(self):
        return self.baseline["entries"][0]

    def write_report(self):
        self.report_path.write_text(json.dumps(self.report), encoding="utf-8")

    def write_inputs(self):
        self.write_report()
        # Canonical layout (as --update-baseline writes it), so updates may proceed.
        self.baseline_path.write_text(
            json.dumps(self.baseline, indent=2) + "\n", encoding="utf-8")

    def run_main(self, update=False):
        stdout, stderr = io.StringIO(), io.StringIO()
        args = (["--update-baseline"] if update else []) + [
            str(self.baseline_path), str(self.report_path),
        ]
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = compare.main(args)
        return status, stdout.getvalue(), stderr.getvalue()

    def assert_malformed(self):
        self.write_inputs()
        status, stdout, stderr = self.run_main()
        self.assertEqual(status, 2, (stdout, stderr))
        self.assertEqual(stdout, "")
        self.assertIn("error:", stderr)

    def cli(self, *options):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *options,
             str(self.baseline_path), str(self.report_path)],
            capture_output=True, text=True, check=False,
        )

    def test_pass_prints_all_six_metrics_without_changing_baseline(self):
        before = self.baseline_path.read_bytes()
        status, stdout, stderr = self.run_main()
        self.assertEqual(status, 0, stderr)
        self.assertEqual(len(metric_lines(stdout)), 6)
        self.assertEqual(stdout.splitlines()[0],
                         "host_class: " + compare.host_class_id(HOME_ONE))
        for key in compare.METRICS:
            self.assertIn(f"{key}: value=", stdout)
        self.assertEqual(stdout.count("target="), 6)
        self.assertEqual(stdout.count("headroom="), 6)
        self.assertEqual(self.baseline_path.read_bytes(), before)

    def test_each_raw_profile_regresses_independently(self):
        for key in compare.RAW_METRICS:
            with self.subTest(key=key):
                self.report = measurement()
                self.report[key] = self.entry["limits"][key] + 1
                refresh_deltas(self.report)
                # Isolate raw failures from the separate overhead ceilings.
                for delta in compare.DELTA_METRICS:
                    self.entry["limits"][delta] = 1000
                self.write_inputs()
                status, stdout, stderr = self.run_main()
                self.assertEqual(status, 1, stderr)
                failures = [line for line in stdout.splitlines() if "FAIL" in line]
                self.assertEqual(len(failures), 1)
                self.assertTrue(failures[0].startswith(key + ":"))
                self.assertEqual(len(metric_lines(stdout)), 6)

    def test_isolated_delta_growth_with_all_raw_metrics_within_limits(self):
        for operation in ("op", "fold"):
            with self.subTest(operation=operation):
                self.report = measurement()
                self.report[f"encrypted_{operation}_ns"] *= 1.15
                refresh_deltas(self.report)
                for key in compare.RAW_METRICS:
                    self.assertLessEqual(self.report[key], self.entry["limits"][key])
                self.write_inputs()
                status, stdout, stderr = self.run_main()
                self.assertEqual(status, 1, stderr)
                failures = [line for line in stdout.splitlines() if "FAIL" in line]
                self.assertEqual(len(failures), 1)
                self.assertTrue(failures[0].startswith(f"{operation}_delta_pct:"))

    def test_inclusive_limits(self):
        for key in compare.METRICS:
            self.entry["limits"][key] = self.report[key]
        self.write_inputs()
        self.assertEqual(self.run_main()[0], 0)

    def test_every_required_key_in_report_measurement_and_limits(self):
        original = copy.deepcopy(self.baseline)
        for location, keys in (
            ("report", compare.REPORT_KEYS),
            ("measurement", compare.REPORT_KEYS),
            ("limits", compare.METRICS),
            ("entry", ("measurement", "limits")),
            ("baseline", ("entries",)),
            ("host_class", compare.HOST_CLASS_KEYS),
            ("isa", compare.ISA_FLAGS),
        ):
            for key in keys:
                with self.subTest(location=location, key=key):
                    self.report = measurement()
                    self.baseline = copy.deepcopy(original)
                    target = {
                        "report": self.report,
                        "baseline": self.baseline,
                        "entry": self.entry,
                        "host_class": self.report["host_class"],
                        "isa": self.report["host_class"]["isa"],
                    }.get(location) or self.entry[location]
                    del target[key]
                    self.assert_malformed()

    def test_invalid_numeric_values_in_every_metric(self):
        original = copy.deepcopy(self.baseline)
        for location in ("report", "measurement", "limits"):
            for key in compare.METRICS:
                bad_values = [float("nan"), float("inf"), -float("inf"),
                              True, False, "10", None, [], {}, 10 ** 400]
                bad_values += [0, -1] if key in compare.RAW_METRICS else (
                    [-1] if location == "limits" else [-100, -101]
                )
                for value in bad_values:
                    with self.subTest(location=location, key=key, value=value):
                        self.report = measurement()
                        self.baseline = copy.deepcopy(original)
                        target = self.report if location == "report" else self.entry[location]
                        target[key] = value
                        self.assert_malformed()

    def test_invalid_counts_and_schema(self):
        for location in ("report", "measurement"):
            for key in ("schema_version",) + compare.WORKLOAD_FIELDS:
                invalid = [True, False, 0, -1, 1.0, "7", None,
                           float("nan"), float("inf")]
                if key == "samples":
                    invalid += [1, 2, 4, 8]
                if key == "schema_version":
                    invalid += [1, 3]
                for value in invalid:
                    with self.subTest(location=location, key=key, value=value):
                        self.report = measurement()
                        self.entry["measurement"] = measurement()
                        target = self.report if location == "report" else self.entry[location]
                        target[key] = value
                        self.assert_malformed()

    def test_workload_mismatch_for_every_field(self):
        for key in compare.WORKLOAD_FIELDS:
            with self.subTest(key=key):
                self.report = measurement()
                self.report[key] += 2
                self.assert_malformed()

    def test_inconsistent_deltas_and_absolute_only_tolerance(self):
        for location in ("report", "measurement"):
            for key in compare.DELTA_METRICS:
                for offset in (0.002, -0.002):
                    with self.subTest(location=location, key=key, offset=offset):
                        self.report = measurement()
                        self.entry["measurement"] = measurement()
                        target = self.report if location == "report" else self.entry[location]
                        target[key] += offset
                        self.assert_malformed()
        report = measurement()
        report["op_delta_pct"] += 0.0009
        compare.validate_report(report)
        report["encrypted_op_ns"] = 1e12
        refresh_deltas(report)
        report["op_delta_pct"] += 0.1
        with self.assertRaises(ValueError):
            compare.validate_report(report)

    def test_negative_noise_and_zero_delta_are_valid(self):
        for encrypted in (90.0, 100.0):
            with self.subTest(encrypted=encrypted):
                self.report["encrypted_op_ns"] = encrypted
                self.report["encrypted_fold_ns"] = encrypted * 2
                refresh_deltas(self.report)
                self.write_inputs()
                self.assertEqual(self.run_main()[0], 0)
                self.assertEqual(self.run_main(update=True)[0], 0)
                updated = compare.load_json(self.baseline_path)
                for key in compare.DELTA_METRICS:
                    self.assertEqual(updated["entries"][0]["limits"][key], 10)
        self.entry["measurement"] = copy.deepcopy(self.report)
        for key in compare.DELTA_METRICS:
            self.entry["limits"][key] = 0
        self.write_inputs()
        self.assertEqual(self.run_main()[0], 0)

    def test_limits_cannot_be_below_measurement(self):
        for key in compare.METRICS:
            with self.subTest(key=key):
                old = self.entry["limits"][key]
                self.entry["limits"][key] = self.entry["measurement"][key] - 1
                self.assert_malformed()
                self.entry["limits"][key] = old

    def test_extra_keys_and_non_object_containers(self):
        original = copy.deepcopy(self.baseline)
        for location in ("report", "baseline", "entry", "measurement", "limits",
                         "host_class", "isa"):
            for value in ([], None, 1, "object", {"extra": 1}):
                with self.subTest(location=location, value=value):
                    self.report = measurement()
                    self.baseline = copy.deepcopy(original)
                    if isinstance(value, dict):
                        target = {
                            "report": self.report,
                            "baseline": self.baseline,
                            "entry": self.entry,
                            "host_class": self.report["host_class"],
                            "isa": self.report["host_class"]["isa"],
                        }.get(location) or self.entry[location]
                        target.update(value)
                    elif location == "report":
                        self.report = value
                    elif location == "baseline":
                        self.baseline = value
                    elif location == "entry":
                        self.baseline["entries"][0] = value
                    elif location == "host_class":
                        self.report["host_class"] = value
                    elif location == "isa":
                        self.report["host_class"]["isa"] = value
                    else:
                        self.entry[location] = value
                    self.assert_malformed()
        for value in ([], {}, None, 1, "entries"):
            with self.subTest(entries=value):
                self.report = measurement()
                self.baseline = {"entries": value}
                self.assert_malformed()

    def test_malformed_json_and_duplicate_keys_at_every_level(self):
        for path in (self.report_path, self.baseline_path):
            for text in ("", "{", "{} {}", '{"x":1,}', "NaN", "Infinity", "-Infinity"):
                with self.subTest(path=path.name, text=text):
                    self.write_inputs()
                    path.write_text(text, encoding="utf-8")
                    self.assertEqual(self.run_main()[0], 2)
        for path, original, needle in (
            (self.report_path, self.report, '"public_op_ns": 100.0'),
            (self.report_path, self.report, '"schema_version": 2'),
            (self.report_path, self.report, '"cpu_model": "Intel'),
            (self.report_path, self.report, '"avx2": false'),
            (self.report_path, self.report, '"host_class":'),
            (self.baseline_path, self.baseline, '"arch": "x86_64"'),
            (self.baseline_path, self.baseline, '"entries":'),
            (self.baseline_path, self.baseline, '"public_op_ns": 100.0'),
            (self.baseline_path, self.baseline, '"public_op_ns": 125.0'),
            (self.baseline_path, self.baseline, '"measurement":'),
        ):
            with self.subTest(path=path.name, needle=needle):
                self.write_inputs()
                duplicate = needle + " {}, " + needle if needle.endswith(":") else (
                    needle + '", ' + needle if needle.endswith("Intel") else
                    needle + ", " + needle
                )
                path.write_text(json.dumps(original).replace(needle, duplicate, 1), encoding="utf-8")
                status, _, stderr = self.run_main()
                self.assertEqual(status, 2)
                self.assertIn("duplicate JSON key", stderr)
        self.write_inputs()
        self.report_path.write_text(
            json.dumps(self.report).replace('"public_op_ns": 100.0', '"public_op_ns": 1e999'),
            encoding="utf-8",
        )
        self.assertEqual(self.run_main()[0], 2)

    def test_explicit_update_cli_creates_and_replaces_own_entry(self):
        self.baseline_path.unlink()
        for existing in (False, True):
            with self.subTest(existing=existing):
                if existing:
                    # Re-measure the same class: its entry is replaced in place.
                    self.report["public_op_ns"] = 104.0
                    refresh_deltas(self.report)
                    self.write_report()
                result = self.cli("--update-baseline")
                self.assertEqual(result.returncode, 0, result.stderr)
                updated = compare.load_json(self.baseline_path)
                self.assertEqual(len(updated["entries"]), 1)
                entry = updated["entries"][0]
                self.assertEqual(entry["measurement"], self.report)
                self.assertEqual(entry["limits"], compare.derive_entry(self.report)["limits"])
                if not existing:
                    self.assertEqual(entry["limits"], limits())
                self.assertEqual(
                    self.baseline_path.read_text(encoding="utf-8"),
                    compare.serialize(updated),
                )
                result = self.cli()
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_update_refuses_invalid_or_noncanonical_existing_baseline(self):
        for text in (
            "old invalid baseline",
            json.dumps(self.baseline),  # valid but not canonical layout
            json.dumps({"measurement": measurement(), "limits": limits()}),  # v1 shape
        ):
            with self.subTest(text=text[:30]):
                self.baseline_path.write_text(text, encoding="utf-8")
                before = self.baseline_path.read_bytes()
                status, stdout, stderr = self.run_main(update=True)
                self.assertEqual(status, 2, (stdout, stderr))
                self.assertIn("error:", stderr)
                self.assertEqual(self.baseline_path.read_bytes(), before)

    def test_missing_baseline_cli_never_bootstraps(self):
        self.baseline_path.unlink()
        result = self.cli()
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.baseline_path.exists())

    def test_missing_report_cli_compare_and_update(self):
        before = self.baseline_path.read_bytes()
        self.report_path.unlink()
        for options in ((), ("--update-baseline",)):
            result = self.cli(*options)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(self.baseline_path.read_bytes(), before)

    def test_invalid_update_never_touches_baseline(self):
        invalid_reports = []
        for key in compare.REPORT_KEYS:
            report = measurement()
            del report[key]
            invalid_reports.append(json.dumps(report))
        report = measurement()
        report["op_delta_pct"] = 15
        invalid_reports.append(json.dumps(report))
        report = measurement()
        for key in compare.RAW_METRICS:
            report[key] = 1.7e308
        refresh_deltas(report)
        invalid_reports.append(json.dumps(report))
        invalid_reports += ["{", '{"x": 1, "x": 2}', "NaN"]
        valid = (json.dumps(self.baseline, indent=2) + "\n").encode()
        for existing in (b"keep exactly\n", valid, None):
            for text in invalid_reports:
                with self.subTest(existing=existing, text=text):
                    if existing is not None:
                        self.baseline_path.write_bytes(existing)
                    else:
                        self.baseline_path.unlink(missing_ok=True)
                    self.report_path.write_text(text, encoding="utf-8")
                    self.assertEqual(self.run_main(update=True)[0], 2)
                    if existing is not None:
                        self.assertEqual(self.baseline_path.read_bytes(), existing)
                    else:
                        self.assertFalse(self.baseline_path.exists())

    def test_regression_cli_exit_one(self):
        self.report["encrypted_op_ns"] = 130
        refresh_deltas(self.report)
        self.write_inputs()
        self.assertEqual(self.cli().returncode, 1)


    # ---- host-class calibration -------------------------------------------

    def two_class_baseline(self):
        """HOME_ONE (slow, limits as setUp) + FAST (limits 1/4 of HOME_ONE's)."""
        fast = measurement(FAST)
        for key in compare.RAW_METRICS:
            fast[key] /= 4
        self.baseline["entries"].append(compare.derive_entry(fast))
        return fast

    def test_selects_entry_matching_report_host_class(self):
        fast = self.two_class_baseline()
        # Slow host at its own measurement: passes its own (slow) limits ...
        self.write_inputs()
        status, stdout, stderr = self.run_main()
        self.assertEqual(status, 0, (stdout, stderr))
        self.assertIn(compare.host_class_id(HOME_ONE), stdout)
        self.assertIn("public_op_ns: value=100 target=125 ", stdout)
        # ... and the SAME timings reported from the fast class fail its limits:
        # a regression on a fast host cannot hide under a slow host's limits.
        self.report = copy.deepcopy(self.report)
        self.report["host_class"] = copy.deepcopy(FAST)
        self.write_inputs()
        status, stdout, stderr = self.run_main()
        self.assertEqual(status, 1, (stdout, stderr))
        self.assertIn(compare.host_class_id(FAST), stdout)
        self.assertEqual(len([line for line in metric_lines(stdout) if "FAIL" in line]), 4)
        # The fast class at its own measurement passes.
        self.report = fast
        self.write_inputs()
        self.assertEqual(self.run_main()[0], 0)
        # Selection is order-independent.
        self.baseline["entries"].reverse()
        self.write_inputs()
        self.assertEqual(self.run_main()[0], 0)

    def test_delta_limits_are_per_class(self):
        self.two_class_baseline()
        self.baseline["entries"][1]["limits"]["op_delta_pct"] = 10.5
        self.report["encrypted_op_ns"] = 111.0  # 11 % > FAST 10.5, < HOME_ONE 20
        refresh_deltas(self.report)
        self.write_inputs()
        self.assertEqual(self.run_main()[0], 0)
        self.report["host_class"] = copy.deepcopy(FAST)
        for key in compare.RAW_METRICS:
            self.report[key] /= 4
        refresh_deltas(self.report)
        self.write_inputs()
        status, stdout, _ = self.run_main()
        self.assertEqual(status, 1)
        failures = [line for line in metric_lines(stdout) if "FAIL" in line]
        self.assertEqual(len(failures), 1)
        self.assertTrue(failures[0].startswith("op_delta_pct:"))

    def test_unknown_host_class_fails_closed_without_fallback(self):
        self.two_class_baseline()
        variants = []
        for flag in compare.ISA_FLAGS:
            host = copy.deepcopy(HOME_ONE)
            host["isa"][flag] = not host["isa"][flag]
            variants.append(host)
        host = copy.deepcopy(HOME_ONE)
        host["cpu_model"] = "Intel(R) Xeon(R) CPU E5-2680 0 @ 2.70GHz"
        variants.append(host)
        host = copy.deepcopy(HOME_ONE)
        host["arch"] = "aarch64"
        variants.append(host)
        for host in variants:
            with self.subTest(host=host):
                # Timings that would PASS any existing class: still not a pass.
                self.report = measurement(host)
                self.write_inputs()
                before = self.baseline_path.read_bytes()
                status, stdout, stderr = self.run_main()
                self.assertEqual(status, compare.EXIT_UNKNOWN_HOST, (stdout, stderr))
                self.assertNotIn("PASS", stdout)
                self.assertIn("unknown host class", stderr)
                self.assertIn(compare.host_class_id(host), stderr)
                self.assertIn("`scripts/streamdb-perf-benchmark.sh --update-baseline`", stderr)
                self.assertEqual(self.baseline_path.read_bytes(), before)
        result = self.cli()
        self.assertEqual(result.returncode, 3)
        self.assertIn("unknown host class", result.stderr)

    def test_update_adds_or_replaces_only_its_class_byte_identically(self):
        self.two_class_baseline()
        self.write_inputs()
        original = self.baseline_path.read_text(encoding="utf-8")
        fast_block = json.dumps(self.baseline["entries"][1], indent=2)
        fast_block = fast_block.replace("\n", "\n    ")
        self.assertIn("    " + fast_block, original)
        # Replace HOME_ONE (first entry): FAST's text survives verbatim.
        self.report["public_op_ns"] = 300.0
        refresh_deltas(self.report)
        self.write_report()
        self.assertEqual(self.run_main(update=True)[0], 0)
        updated_text = self.baseline_path.read_text(encoding="utf-8")
        updated = compare.load_json(self.baseline_path)
        self.assertEqual(updated["entries"][1], self.baseline["entries"][1])
        self.assertIn("    " + fast_block, updated_text)
        self.assertEqual(updated["entries"][0], compare.derive_entry(self.report))
        self.assertEqual(updated_text.replace(
            "    " + json.dumps(updated["entries"][0], indent=2).replace("\n", "\n    "), ""),
            original.replace(
            "    " + json.dumps(self.baseline["entries"][0], indent=2).replace("\n", "\n    "), ""))
        # Add a third, unknown class: both existing entries are byte-identical prefixes.
        third = copy.deepcopy(HOME_ONE)
        third["cpu_model"] = "Intel(R) Core(TM) i7-8700 CPU @ 3.20GHz"
        third["isa"]["avx2"] = True
        self.report = measurement(third)
        self.write_report()
        self.assertEqual(self.run_main(update=True)[0], 0)
        added_text = self.baseline_path.read_text(encoding="utf-8")
        added = compare.load_json(self.baseline_path)
        self.assertEqual(added["entries"][:2], updated["entries"])
        self.assertEqual(added["entries"][2]["measurement"]["host_class"], third)
        self.assertTrue(added_text.startswith(updated_text[:-len("\n  ]\n}\n")]))
        self.assertEqual(self.run_main()[0], 0)

    def test_duplicate_host_class_entries_rejected(self):
        self.baseline["entries"].append(copy.deepcopy(self.entry))
        self.assert_malformed()
        before = self.baseline_path.read_bytes()
        self.assertEqual(self.run_main(update=True)[0], 2)
        self.assertEqual(self.baseline_path.read_bytes(), before)

    def test_invalid_host_class_fields_rejected(self):
        bad = {
            "arch": ["", "X86_64", "x86-64", "x 86", 1, None, True, [], "a" * 33],
            "cpu_model": ["", " Intel", "Intel ", "Intel  Xeon", "Intel\tXeon",
                          "Intel\nXeon", "Intel\u0000", 1, None, True, [], {},
                          "x" * 257],
        }
        for location in ("report", "measurement"):
            for key, values in bad.items():
                for value in values:
                    with self.subTest(location=location, key=key, value=value):
                        self.report = measurement()
                        self.entry["measurement"] = measurement()
                        target = self.report if location == "report" else self.entry["measurement"]
                        target["host_class"][key] = value
                        self.assert_malformed()
            for flag in compare.ISA_FLAGS:
                for value in (0, 1, None, "true", "false", [], 1.0):
                    with self.subTest(location=location, flag=flag, value=value):
                        self.report = measurement()
                        self.entry["measurement"] = measurement()
                        target = self.report if location == "report" else self.entry["measurement"]
                        target["host_class"]["isa"][flag] = value
                        self.assert_malformed()
        # A report without host identity (v1 shape) is rejected even with update.
        self.report = measurement()
        self.report["schema_version"] = 1
        del self.report["host_class"]
        self.write_inputs()
        before = self.baseline_path.read_bytes()
        for update in (False, True):
            self.assertEqual(self.run_main(update=update)[0], 2)
            self.assertEqual(self.baseline_path.read_bytes(), before)

    def test_tracked_baseline_is_valid_and_canonical(self):
        tracked = SCRIPT.with_name("streamdb-perf-baseline.json")
        if not tracked.exists():
            # Bootstrap only: comparison without it still fails (exit 2).
            self.skipTest("no tracked baseline yet")
        baseline = compare.load_json(tracked)
        first = baseline["entries"][0]["measurement"]
        compare.validate_baseline(baseline, first)
        self.assertEqual(tracked.read_text(encoding="utf-8"), compare.serialize(baseline))


if __name__ == "__main__":
    unittest.main()
