"""Zero-dependency Dockerfile CIS-style security linter emitting JSON findings."""
import json
import re
import sys
from pathlib import Path

SECRET_ENV_RE = re.compile(r"(PASSWORD|SECRET|TOKEN|API_KEY)\s*=", re.IGNORECASE)


def audit_dockerfile(text: str) -> dict:
    findings = []
    lines = text.splitlines()
    has_user = False
    has_healthcheck = False
    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()
        if upper.startswith("FROM ") and ":LATEST" in upper:
            findings.append({"line": idx, "rule": "DA001", "severity": "HIGH", "msg": "Avoid :latest base image tag"})
        if upper.startswith("FROM ") and ":" not in line.split()[1]:
            findings.append({"line": idx, "rule": "DA002", "severity": "HIGH", "msg": "Pin explicit image version tag"})
        if upper.startswith("USER "):
            has_user = True
            if line.split()[1].lower() in ("root", "0"):
                findings.append({"line": idx, "rule": "DA003", "severity": "HIGH", "msg": "Do not run container as root"})
        if upper.startswith("HEALTHCHECK "):
            has_healthcheck = True
        if upper.startswith("ADD ") and ("http://" in line or "https://" in line):
            findings.append({"line": idx, "rule": "DA004", "severity": "MEDIUM", "msg": "Avoid remote URLs in ADD; use curl/COPY"})
        if upper.startswith("ENV ") and SECRET_ENV_RE.search(line):
            findings.append({"line": idx, "rule": "DA005", "severity": "CRITICAL", "msg": "Possible secret baked into ENV"})
    if not has_user:
        findings.append({"line": 0, "rule": "DA006", "severity": "MEDIUM", "msg": "Missing non-root USER instruction"})
    if not has_healthcheck:
        findings.append({"line": 0, "rule": "DA007", "severity": "LOW", "msg": "Missing HEALTHCHECK instruction"})
    return {"passed": not any(f["severity"] in ("HIGH", "CRITICAL") for f in findings), "findings": findings}


if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("Dockerfile")
    res = audit_dockerfile(path.read_text(encoding="utf-8"))
    print(json.dumps(res, indent=2))
    sys.exit(0 if res["passed"] else 1)
