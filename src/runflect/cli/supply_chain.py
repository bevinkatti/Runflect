"""Supply-chain repository scan CLI command."""

from __future__ import annotations

import argparse
import json
import sys

from ..supply_chain import ScanError, scan_repository, write_report
from ..terminal import color_enabled, paint


def _supply_chain_scan(args: argparse.Namespace) -> int:
    try:
        report = scan_repository(args.repository)
        if args.output:
            write_report(report, args.output)
    except ScanError as error:
        print(f"supply-chain scan failed: {error}", file=sys.stderr)
        return 2
    except OSError:
        print("supply-chain report could not be read or written", file=sys.stderr)
        return 3

    if args.json:
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    else:
        summary = report["summary"]
        print(f"Runflect Supply Chain {report['scanner_version']} | {report['repository']['name']}")
        counts = summary.get("findings_by_severity", {})
        coverage = report["coverage"]
        print(f"Files: {summary['files_examined']}  Nodes: {summary['node_count']}  Edges: {summary['edge_count']}  Findings: {summary['finding_count']}")
        print("Severity: " + "  ".join(f"{name.upper()} {counts.get(name, 0)}" for name in ("critical", "high", "medium", "low", "info")))
        print(f"Coverage: {len(coverage['parse_errors'])} parse error(s), {len(coverage['unsupported'])} unsupported item(s)")
        findings = sorted(report["findings"], key=lambda item: ({"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(item["severity"], 5), item["rule_id"], item["location"]["path"]))
        for finding in findings[:30]:
            location = finding["location"]
            line = f":{location['line']}" if location["line"] else ""
            severity_color = {"critical": "red", "high": "red", "medium": "yellow", "low": "muted", "info": "blue"}.get(finding["severity"])
            print(f"{paint(finding['severity'].upper(), severity_color, enabled=color_enabled(no_color=getattr(args, 'no_color', False))):8} {finding['rule_id']} {location['path']}{line}: {finding['title']}")
            if finding.get("remediation"):
                print(f"  Remediation: {finding['remediation']}")
        if len(findings) > 30:
            print(f"... {len(findings) - 30} additional findings; inspect the JSON report for full evidence.")
        if args.output:
            print("Full report written.")

    ranks = {"none": 99, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    minimum = ranks[args.fail_on]
    return 1 if any(ranks[finding["severity"]] >= minimum for finding in report["findings"]) else 0
