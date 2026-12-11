#!/usr/bin/env python3
"""Compare StreamDB timings against the baseline entry for the report's host class.

Only --update-baseline may create/change a baseline, and only the current host
class's entry. A host class with no entry fails closed (exit 3)."""

import argparse
import json
import math
from pathlib import Path
import sys


SCHEMA_VERSION = 2
UPDATE_COMMAND = "scripts/streamdb-perf-benchmark.sh --update-baseline"
WORKLOAD_FIELDS = ("op_count", "fold_count", "payload_bytes", "samples")
RAW_METRICS = (
    "public_op_ns", "encrypted_op_ns", "public_fold_ns", "encrypted_fold_ns",
)
DELTA_METRICS = ("op_delta_pct", "fold_delta_pct")
METRICS = RAW_METRICS + DELTA_METRICS
HOST_CLASS_KEYS = ("arch", "cpu_model", "isa")
ISA_FLAGS = ("aes", "pclmulqdq", "avx2", "sha_ni", "avx512f")
REPORT_KEYS = ("schema_version", "host_class") + WORKLOAD_FIELDS + METRICS
MAX_CPU_MODEL = 256
EXIT_REGRESSION, EXIT_MALFORMED, EXIT_UNKNOWN_HOST = 1, 2, 3


class UnknownHostClass(Exception):
    """The report's host class has no reviewed baseline entry."""


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError(f"nonfinite JSON number: {value}")


def load_json(path):
    return json.loads(
        Path(path).read_text(encoding="utf-8"),
        object_pairs_hook=unique_object,
        parse_constant=reject_constant,
    )


def exact_keys(value, keys, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    missing = set(keys) - value.keys()
    extra = value.keys() - set(keys)
    if missing or extra:
        raise ValueError(
            f"{label}: missing keys {sorted(missing)}, extra keys {sorted(extra)}"
        )


def finite_number(value, label):
    if type(value) not in (int, float):
        raise ValueError(f"{label} must be a finite number (not bool)")
    try:
        finite = math.isfinite(value)
    except OverflowError:
        finite = False
    if not finite:
        raise ValueError(f"{label} must be a finite number")


def validate_host_class(host, label):
    exact_keys(host, HOST_CLASS_KEYS, label)
    arch = host["arch"]
    if (type(arch) is not str or not arch or len(arch) > 32
            or not all(c.isascii() and (c.islower() or c.isdigit() or c == "_")
                       for c in arch)):
        raise ValueError(f"{label}.arch must be a lowercase ASCII architecture name")
    model = host["cpu_model"]
    if (type(model) is not str or not model or len(model) > MAX_CPU_MODEL
            or not model.isprintable() or model != " ".join(model.split())):
        raise ValueError(
            f"{label}.cpu_model must be a non-empty, printable, "
            f"whitespace-normalized string of <= {MAX_CPU_MODEL} chars"
        )
    exact_keys(host["isa"], ISA_FLAGS, f"{label}.isa")
    for flag in ISA_FLAGS:
        if type(host["isa"][flag]) is not bool:
            raise ValueError(f"{label}.isa.{flag} must be a boolean")
    return host


def host_class_id(host):
    present = [flag for flag in ISA_FLAGS if host["isa"][flag]]
    absent = [flag for flag in ISA_FLAGS if not host["isa"][flag]]
    return (
        f"{host['arch']} | {host['cpu_model']} | "
        f"isa +{','.join(present) or '-'} -{','.join(absent) or '-'}"
    )


def validate_report(report):
    exact_keys(report, REPORT_KEYS, "measurement")
    if (type(report["schema_version"]) is not int
            or report["schema_version"] != SCHEMA_VERSION):
        raise ValueError(f"schema_version must be integer {SCHEMA_VERSION}")
    validate_host_class(report["host_class"], "host_class")
    for key in WORKLOAD_FIELDS:
        if type(report[key]) is not int or report[key] <= 0:
            raise ValueError(f"{key} must be a positive integer")
    if report["samples"] < 3 or report["samples"] % 2 == 0:
        raise ValueError("samples must be odd and >= 3")
    for key in METRICS:
        finite_number(report[key], key)
        if key in RAW_METRICS and report[key] <= 0:
            raise ValueError(f"{key} must be positive")
        if key in DELTA_METRICS and report[key] <= -100:
            raise ValueError(f"{key} must be > -100")
    for operation in ("op", "fold"):
        key = f"{operation}_delta_pct"
        expected = (
            report[f"encrypted_{operation}_ns"] / report[f"public_{operation}_ns"]
            - 1
        ) * 100
        if not math.isfinite(expected) or not math.isclose(
            report[key], expected, rel_tol=0, abs_tol=0.001
        ):
            raise ValueError(f"{key} is inconsistent with raw timings")
    return report


def validate_entry(entry, report, label):
    exact_keys(entry, ("measurement", "limits"), label)
    measurement = validate_report(entry["measurement"])
    limits = entry["limits"]
    exact_keys(limits, METRICS, f"{label}.limits")
    for key in METRICS:
        finite_number(limits[key], f"limits.{key}")
        if key in RAW_METRICS and limits[key] <= 0:
            raise ValueError(f"limits.{key} must be positive")
        if key in DELTA_METRICS and limits[key] < 0:
            raise ValueError(f"limits.{key} must be >= 0")
        if limits[key] < measurement[key]:
            raise ValueError(f"limits.{key} is below baseline measurement")
    for key in WORKLOAD_FIELDS:
        if measurement[key] != report[key]:
            raise ValueError(f"workload mismatch: {key} ({label})")
    return entry


def validate_baseline(baseline, report):
    exact_keys(baseline, ("entries",), "baseline")
    entries = baseline["entries"]
    if type(entries) is not list or not entries:
        raise ValueError("baseline.entries must be a non-empty list")
    seen = set()
    for index, entry in enumerate(entries):
        validate_entry(entry, report, f"entries[{index}]")
        identity = host_class_id(entry["measurement"]["host_class"])
        if identity in seen:
            raise ValueError(f"duplicate baseline entry for host class: {identity}")
        seen.add(identity)
    return baseline


def select_entry(baseline, report):
    """The entry whose host class equals the report's; never another class's."""
    for entry in baseline["entries"]:
        if entry["measurement"]["host_class"] == report["host_class"]:
            return entry
    raise UnknownHostClass(host_class_id(report["host_class"]))


def derive_entry(report):
    return {
        "measurement": report,
        "limits": {
            key: report[key] * 1.25 if key in RAW_METRICS
            else max(0, report[key]) + 10
            for key in METRICS
        },
    }


def serialize(baseline):
    return json.dumps(baseline, indent=2, allow_nan=False) + "\n"


def update_baseline(path, report):
    """Add or replace ONLY the report's host-class entry; others stay byte-identical."""
    if path.exists():
        text = path.read_text(encoding="utf-8")
        baseline = validate_baseline(load_json(path), report)
        if serialize(baseline) != text:
            raise ValueError(
                f"{path} is not in canonical form; refusing to rewrite other "
                "host-class entries (restore it from version control)"
            )
        entries = list(baseline["entries"])
    else:
        entries = []
    entry = derive_entry(report)
    for index, existing in enumerate(entries):
        if existing["measurement"]["host_class"] == report["host_class"]:
            entries[index] = entry
            break
    else:
        entries.append(entry)
    updated = {"entries": entries}
    # Validate derived limits too: finite inputs can overflow on scaling.
    validate_baseline(updated, report)
    path.write_text(serialize(updated), encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--update-baseline", action="store_true")
    parser.add_argument("baseline", metavar="BASELINE", type=Path)
    parser.add_argument("report", metavar="REPORT", type=Path)
    args = parser.parse_args(argv)
    try:
        report = validate_report(load_json(args.report))
        identity = host_class_id(report["host_class"])
        if args.update_baseline:
            update_baseline(args.baseline, report)
            print(f"Updated baseline entry for host class: {identity}")
            print(f"Updated baseline: {args.baseline}")
            return 0
        baseline = validate_baseline(load_json(args.baseline), report)
        limits = select_entry(baseline, report)["limits"]
        print(f"host_class: {identity}")
        failed = False
        for key in METRICS:
            value, target = report[key], limits[key]
            regression = value > target
            failed |= regression
            unit = "ns" if key in RAW_METRICS else "percentage points"
            print(
                f"{key}: value={value:.9g} target={target:.9g} "
                f"headroom={target - value:.9g} {unit} "
                f"{'FAIL' if regression else 'PASS'}"
            )
        return EXIT_REGRESSION if failed else 0
    except UnknownHostClass as error:
        print(
            f"error: unknown host class [{error}]: {args.baseline} has no reviewed "
            "entry for it, and another class's limits are never used. To calibrate "
            f"this class, run `{UPDATE_COMMAND}` on this host class, review the "
            "added entry (only this class's entry changes), and commit it.",
            file=sys.stderr,
        )
        return EXIT_UNKNOWN_HOST
    except (OSError, ValueError, UnicodeError, OverflowError, RecursionError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_MALFORMED


if __name__ == "__main__":
    sys.exit(main())
