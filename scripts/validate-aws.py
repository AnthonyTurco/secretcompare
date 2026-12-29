"""Check an approved fixture scan and print only aggregate measurements."""
import argparse
import collections
import json
import pathlib
import subprocess
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("config", type=pathlib.Path)
parser.add_argument("--binary", default="./secretcompare")
parser.add_argument("--expected-findings", type=int, required=True)
parser.add_argument("--scale", action="store_true", help="require 50 accounts x 3 regions x 500 secrets")
parser.add_argument("--all-regions", action="store_true")
args = parser.parse_args()
if args.scale and args.all_regions:
    parser.error("use explicit regions for scale measurements")
with tempfile.TemporaryDirectory() as folder:
    report = pathlib.Path(folder) / "run.json"
    cmd = [args.binary, "--config", args.config, "--format", "json", "--out", report,
           "--fail-on-incomplete"]
    if args.scale:
        cmd += ["--concurrency", "8", "--requests-per-vault", "8"]
    else:
        cmd += ["--verify", "--assert-read-only"]
    if args.all_regions:
        cmd.append("--all-regions")
    start = time.monotonic()
    result = subprocess.run(cmd, stdout=subprocess.DEVNULL)
    elapsed = time.monotonic() - start
    if not report.exists():
        raise SystemExit("No report produced")
    doc = json.loads(report.read_bytes())

meta = doc["meta"]
coverage = doc["coverage"] or []
counts = collections.Counter()
regions = collections.defaultdict(set)
for row in coverage:
    counts.update(row.get("metrics", {}))
    regions[row["account_id"]].add(row["region"])
findings = doc["findings"] or []
ok = (result.returncode == int(args.expected_findings > 0)
      and not meta["incomplete"] and len(findings) == args.expected_findings
      and coverage and all(r["status"] == "ok" and not r["skipped"] and not r["capped"]
                           for r in coverage))
if args.scale:
    ok = (ok and elapsed < 900 and len(coverage) == 150 and len(regions) == 50
          and all(len(v) == 3 for v in regions.values())
          and all(r["scanned"] == 500 for r in coverage))
else:
    checks = doc.get("read_only", [])
    ok = (ok and len(regions) >= 2 and len(checks) >= len(regions)
          and all(c["checked"] and not c.get("allowed") for c in checks)
          and all(f["verified"] and not f.get("unverified") for f in findings))
print(json.dumps(dict(passed=bool(ok), seconds=round(elapsed, 3), version=meta["version"],
                      accounts=len(regions), vaults=len(coverage), scanned=meta["secrets_scanned"],
                      skipped=meta["secrets_skipped"], findings=len(findings), metrics=counts)))
raise SystemExit(0 if ok else 1)
