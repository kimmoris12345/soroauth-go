#!/usr/bin/env python3
"""Report the advisory scan's findings and fail the build on the gating ones.

This reads the report the workflow's osv-scanner step wrote; it does not run
the scanner itself. The previous version did, with osv-scanner v1's argument
form (`osv-scanner <lockfile>...`), which v2 rejects with exit 127, and it
named only root-level lockfiles, so the nested modules under adapters/,
bindings/, examples/, integrations/, mutation/, server/ and testdata/ were
never scanned. It also parsed stdout as JSON without asking the scanner for
JSON, so a successful scan's human-readable output would not have parsed
either.

Which findings fail is decided by .github/advisory-policy.json, not by this
script: a finding fails when it comes from a gating lockfile (the ones whose
contents reach a consumer of this library) and its advisory is not
acknowledged there with a reason. Everything else is printed and does not fail.

Without that policy the job failed on any advisory in any of the 22 lockfiles
in this repository, including the e2e Rust test contract and Node dev
dependencies, so it could never pass and therefore gated nothing.

Both failure modes stay fail-closed: a report that cannot be read, and a policy
file that is missing or malformed, are each an error rather than a clean scan.
A policy that cannot be loaded must not silently widen into "nothing gates".

Exit status:
  0  the scan ran and every finding was non-gating or acknowledged
  1  at least one gating, unacknowledged finding; or the report or the policy
     is missing or unreadable
"""

import json
import sys
from pathlib import Path

DEFAULT_REPORT = Path("/tmp/osv.json")
SUMMARY_PATH = Path("/tmp/advisory-scan-results.json")
POLICY_PATH = Path(__file__).resolve().parent.parent / "advisory-policy.json"


def load_policy(path):
    """Read the gating policy. Raises rather than defaulting to anything.

    A missing or malformed policy must not degrade into "no finding gates":
    that would turn a broken file into a silently passing scan, which is the
    failure this job exists to prevent.
    """
    policy = json.loads(path.read_text(encoding="utf-8"))
    sources = policy["rule_1_gating_sources"]["sources"]
    acknowledged = policy["rule_2_acknowledged"]["advisories"]
    if not isinstance(sources, list) or not sources:
        raise ValueError("rule_1_gating_sources.sources must be a non-empty list")
    if not isinstance(acknowledged, dict):
        raise ValueError("rule_2_acknowledged.advisories must be an object")
    for advisory, entry in acknowledged.items():
        for field in ("module", "reason", "verified"):
            if not str(entry.get(field, "")).strip():
                raise ValueError(f"acknowledged {advisory} has no {field}")
    return sources, acknowledged


def is_gating(source, gating_sources, repo_root, warn):
    """True when this finding's lockfile is one the policy gates on.

    The gating list holds repository-relative paths and osv-scanner reports
    absolute ones, so the source is resolved against the repository root and
    compared exactly.

    Suffix matching is wrong here and was the first thing I got wrong: the entry
    "go.mod" matched "adapters/pkcs11/go.mod" by suffix, which silently gated
    every nested module. Exact comparison after relativising is the only form
    that distinguishes the root module from the seven nested ones.

    A path that does not resolve under the repository root cannot be one of the
    listed files, so it is not gating -- but it is reported through `warn`
    rather than dropped, because a scanner that starts reporting paths from
    somewhere else should be noticed and not silently exempted.
    """
    gating = {Path(c.replace("\\", "/").strip("/")) for c in gating_sources}
    try:
        relative = Path(source).resolve().relative_to(repo_root)
    except (ValueError, OSError):
        warn(f"{source} is not under {repo_root}; treating it as non-gating")
        return False
    return relative in gating


def severity_of(vulnerability):
    """Best available severity label for one vulnerability."""
    for entry in vulnerability.get("severity") or []:
        score = entry.get("score")
        if score:
            return f"{entry.get('type', 'score')}:{score}"
    database = vulnerability.get("database_specific") or {}
    return database.get("severity") or "unspecified"


def findings_from(report):
    """Flatten osv-scanner v2's results into one row per vulnerability."""
    rows = []
    for result in report.get("results") or []:
        source = (result.get("source") or {}).get("path", "unknown")
        for entry in result.get("packages") or []:
            package = entry.get("package") or {}
            for vulnerability in entry.get("vulnerabilities") or []:
                rows.append(
                    {
                        "source": source,
                        "ecosystem": package.get("ecosystem", "unknown"),
                        "package": package.get("name", "unknown"),
                        "version": package.get("version", "unknown"),
                        "id": vulnerability.get("id", "unknown"),
                        "severity": severity_of(vulnerability),
                        "summary": (vulnerability.get("summary") or "").strip(),
                    }
                )
    return rows


def main():
    report_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_REPORT

    if not report_path.exists():
        print(f"::error ::no scan report at {report_path}; refusing to report a clean scan")
        return 1
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as error:
        print(f"::error ::could not read {report_path}: {error}; refusing to report a clean scan")
        return 1

    try:
        gating_sources, acknowledged = load_policy(POLICY_PATH)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print(f"::error ::could not load {POLICY_PATH}: {error}; refusing to report a clean scan")
        return 1

    rows = findings_from(report)
    sources = sorted({(result.get("source") or {}).get("path", "?") for result in report.get("results") or []})
    print(f"scanned {len(sources)} lockfile(s)")

    repo_root = POLICY_PATH.parent.parent
    unresolved = []
    for row in rows:
        row["gating_source"] = is_gating(
            row["source"], gating_sources, repo_root, unresolved.append)
        row["acknowledged"] = row["id"] in acknowledged
        row["fails_build"] = row["gating_source"] and not row["acknowledged"]

    SUMMARY_PATH.write_text(json.dumps(rows, indent=2), encoding="utf-8")

    def show(row):
        return (f"  [{row['ecosystem']}] {row['package']} {row['version']} "
                f"{row['id']} ({row['severity']}) in {row['source']}")

    for message in unresolved:
        print(f"::warning ::{message}")

    blocking = [r for r in rows if r["fails_build"]]
    acked = [r for r in rows if r["gating_source"] and r["acknowledged"]]
    other = [r for r in rows if not r["gating_source"]]

    if not rows:
        print("no vulnerability findings")

    if other:
        print(f"\n{len(other)} finding(s) outside the gating lockfiles (reported, not gating):")
        for row in other:
            print(show(row))

    if acked:
        print(f"\n{len(acked)} acknowledged finding(s) in a gating lockfile:")
        for row in acked:
            print(show(row))
            print(f"      acknowledged: {acknowledged[row['id']]['reason']}")

    if not blocking:
        print("\nno gating, unacknowledged findings")
        return 0

    print(f"::error ::{len(blocking)} gating vulnerability finding(s)")
    for row in blocking:
        print(show(row))
        if row["summary"]:
            print(f"      {row['summary']}")
        print("      Fix it, or acknowledge it in .github/advisory-policy.json with a "
              "reason and the command that shows the affected package is not reachable.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
