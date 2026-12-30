"""Exercise the CLI and session-protected GUI without calling cloud services."""
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

image, version, arch = sys.argv[1:]
host = "http://127.0.0.1:8787"
docker = ["docker", "run", "--platform", "linux/" + arch, "--read-only",
          "--cap-drop=ALL", "--security-opt=no-new-privileges"]
actual = subprocess.check_output(docker + ["--rm", "--network=none", image, "--version"], text=True)
if actual.strip() != "secretcompare " + version:
    raise SystemExit("CLI version mismatch")

container = subprocess.check_output(
    docker + ["-d", "-p", "127.0.0.1:8787:8787", image, "--gui"], text=True
).strip()
try:
    for _ in range(60):
        logs = subprocess.check_output(["docker", "logs", container], text=True)
        token = re.search(re.escape(host) + r"/#([0-9a-f]{64})", logs)
        if token:
            break
        time.sleep(0.25)
    else:
        raise SystemExit("GUI did not start")
    with urllib.request.urlopen(host + "/guide/", timeout=10) as response:
        if b"Scan guide" not in response.read():
            raise SystemExit("Missing guide")
    request = urllib.request.Request(host + "/api/about", b"", {"Origin": host, "X-Session": token.group(1)})
    with urllib.request.urlopen(request, timeout=10) as response:
        build = json.load(response)
    revision = subprocess.check_output(
        ["docker", "inspect", "--format", '{{index .Config.Labels "org.opencontainers.image.revision"}}', container], text=True
    ).strip()
    if build["version"] != version or not re.fullmatch("[0-9a-f]{40}", revision) or build["commit"] != revision:
        raise SystemExit("About details differ from the running image")
    body = json.dumps({"config":{"accounts":[{"account_id":"111122223333"}]},"allRegions":True}).encode()
    request = urllib.request.Request(host + "/api/config", body, {"Origin":host,"Content-Type":"application/json"})
    try:
        urllib.request.urlopen(request, timeout=10)
        raise SystemExit("Unauthenticated config accepted")
    except urllib.error.HTTPError as error:
        if error.code != 403:
            raise
    request.add_header("X-Session", token.group(1))
    with urllib.request.urlopen(request, timeout=10) as response:
        if b"all_regions: true" not in response.read():
            raise SystemExit("Configuration export failed")
    fixture = Path(__file__).resolve().parents[1] / "internal/report/testdata/legacy-fields.csv"
    request = urllib.request.Request(
        host + "/api/report?from=csv&to=json", fixture.read_bytes(),
        {"Origin": host, "Content-Type": "text/csv", "X-Session": token.group(1)},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        result = json.load(response)
    if (not result["meta"]["coverage_unknown"] or not result["meta"]["incomplete"]
            or len(result["findings"]) != 1 or len(result["findings"][0]["members"]) != 2
            or result["meta"]["csv_single_secret_groups"] != 1):
        raise SystemExit("Legacy CSV import produced incorrect groups or coverage")
    print("CLI, About, guide, session, configuration and legacy CSV checks passed for", arch)
finally:
    subprocess.run(["docker", "rm", "-f", container], check=True, stdout=subprocess.DEVNULL)
