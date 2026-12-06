#!/usr/bin/env python3
"""Validate host-audit machine outputs against the shared contract.

Used by every platform's CI job, so the Linux, Windows and macOS auditors are
held to one schema and one set of output rules:

  python3 shared/tools/validate-output.py \
      --json out.json drift.json --jsonl out.jsonl --sarif out.sarif \
      --drift drift.json --expect-tool vps-audit

Needs the pinned validator: pip install "jsonschema==4.23.0".
Files are read as UTF-8 with an optional BOM (Windows PowerShell writes one).
"""
import argparse
import json
import os
import sys

from jsonschema import Draft202012Validator, validators

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCHEMA = os.path.join(ROOT, "shared", "schema", "host-audit.schema.json")


def load(path):
    with open(path, encoding="utf-8-sig") as fh:
        return json.load(fh)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", nargs="*", default=[], help="--json documents to validate against the schema")
    ap.add_argument("--jsonl", nargs="*", default=[], help="--jsonl streams (one object per check)")
    ap.add_argument("--sarif", nargs="*", default=[], help="--sarif documents")
    ap.add_argument("--drift", nargs="*", default=[], help="self-compare --baseline runs: nothing new or removed")
    ap.add_argument("--no-regressions", action="store_true", help="also require no regressed checks in --drift files")
    ap.add_argument("--expect-tool", help="required tool.name (vps-audit, winserver-audit, mac-audit)")
    ap.add_argument("--min-results", type=int, default=1, help="minimum number of results per --json document")
    a = ap.parse_args()

    schema = load(SCHEMA)
    cls = validators.validator_for(schema, default=Draft202012Validator)
    cls.check_schema(schema)
    validator = cls(schema)

    for f in a.json:
        doc = load(f)
        validator.validate(doc)
        n = len(doc["results"])
        assert n >= a.min_results, f"{f}: {n} results, expected at least {a.min_results}"
        if a.expect_tool:
            assert doc["tool"]["name"] == a.expect_tool, f"{f}: tool.name is {doc['tool']['name']!r}"
        ids = [r["id"] for r in doc["results"]]
        assert len(ids) == len(set(ids)), f"{f}: duplicate check ids"
        print(f"{f}: valid against shared/schema/host-audit.schema.json ({n} results)")

    for f in a.jsonl:
        with open(f, encoding="utf-8-sig") as fh:
            lines = [json.loads(line) for line in fh if line.strip()]
        assert lines and all("id" in x and "hostname" in x for x in lines), f"{f}: bad JSONL"
        print(f"{f}: {len(lines)} valid objects")

    for f in a.sarif:
        sarif = load(f)
        assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"], f"{f}: bad SARIF envelope"
        print(f"{f}: valid SARIF 2.1.0 envelope")

    for f in a.drift:
        drift = load(f)["drift"]
        assert drift["new"] == [] and drift["removed"] == [], f"{f}: {drift}"
        # Volatile checks (cpu, memory) can legitimately change between two
        # runs on a busy runner, so regressions are only asserted on request.
        if a.no_regressions:
            assert drift["regressed"] == [], f"{f}: {drift}"
        print(f"{f}: self-compare shows the same check set" + (" and no regressions" if a.no_regressions else ""))

    return 0


if __name__ == "__main__":
    sys.exit(main())
