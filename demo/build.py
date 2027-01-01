"""Builds the demo page from what CI recorded: the requests sent to the rendered Nginx
config, the TLS scan, and the converge run on a fresh Ubuntu server with its audits.

    python3 demo/build.py <out dir> <requests transcript> <testssl.json> <converge evidence dir>
"""

from __future__ import annotations

import json
import re
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).parent
ROOT = HERE.parent


def lynis(path: Path) -> dict[str, object] | None:
    if not path.is_file():
        return None
    index, warnings, suggestions = None, [], []
    for line in path.read_text(errors="replace").splitlines():
        if line.startswith("hardening_index="):
            index = int(line.split("=", 1)[1])
        elif line.startswith(("warning[]=", "suggestion[]=")):
            kind, rest = line.split("=", 1)
            test_id, text = (rest.split("|") + ["", ""])[:2]
            (warnings if kind.startswith("warning") else suggestions).append({"id": test_id, "text": text})
    return {"index": index, "warnings": warnings, "suggestions": suggestions}


def recap(path: Path) -> dict[str, object] | None:
    if not path.is_file():
        return None
    text = path.read_text()
    m = re.search(r"target\s*:\s*ok=(\d+)\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)\s+skipped=(\d+)", text)
    tasks = []
    current = None
    for line in text.splitlines():
        if t := re.match(r"(?:TASK|RUNNING HANDLER) \[(.+?)\]", line):
            current = t[1]
        elif current and (s := re.match(r"(ok|changed|skipping|failed|fatal):", line)):
            tasks.append({"task": current, "status": s[1]})
            current = None
    keys = ("ok", "changed", "unreachable", "failed", "skipped")
    return {"recap": dict(zip(keys, map(int, m.groups()), strict=True)) if m else None, "tasks": tasks}


def testssl(path: Path) -> dict[str, object] | None:
    if not path.is_file():
        return None
    scan = json.loads(path.read_text())["scanResult"][0]
    pick = lambda section: [  # noqa: E731
        {k: f.get(k, "") for k in ("id", "severity", "finding", "cve")} for f in scan.get(section, [])
    ]
    rating = {f["id"]: f["finding"] for f in scan.get("rating", [])}
    return {
        "grade": rating.get("overall_grade", ""),
        "protocols": pick("protocols"),
        "ciphers": pick("ciphers") + pick("fs")[:1],
        "vulnerabilities": pick("vulnerabilities"),
        "headers": pick("headerResponse"),
        "clients": [
            {"client": f["id"].removeprefix("clientsimulation-"), "finding": f["finding"]}
            for f in scan.get("browserSimulations", [])
        ],
    }


def main(out: Path, transcript: Path, tls: Path, evidence: Path) -> None:
    roles = sorted(p.name for p in (ROOT / "ansible" / "roles").iterdir() if p.is_dir())
    tasks = sum(
        len(re.findall(r"^- name:", p.read_text(), flags=re.M))
        for p in (ROOT / "ansible" / "roles").glob("*/tasks/*.yml")
    )
    read = lambda name: (evidence / name).read_text(errors="replace") if (evidence / name).is_file() else ""  # noqa: E731
    first = recap(evidence / "converge-1.txt")
    if first and (handover := recap(evidence / "bootstrap.txt")):
        first["tasks"] = handover["tasks"] + first["tasks"]
    data = {
        "built": datetime.now(UTC).isoformat(timespec="seconds"),
        "roles": roles,
        "tasks": tasks,
        "requests": transcript.read_text().rstrip(),
        "tls": testssl(tls),
        "lynis": {"before": lynis(evidence / "lynis-before.dat"), "after": lynis(evidence / "lynis-after.dat")},
        "converge": [first, recap(evidence / "converge-2.txt")],
        "checks": read("checks.txt"),
        "ssh_audit": read("ssh-audit.txt"),
        "backup": read("backup.txt"),
        "attack": read("attack.txt"),
        "login": read("login.txt"),
        "no_key": read("no-key.txt"),
        "certificate": read("certificate.txt"),
        "backup_alarm": read("backup-alarm.txt"),
        "reboot": read("reboot.txt"),
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "data.json").write_text(json.dumps(data))
    for f in ("index.html", "app.js", "demo.css"):
        shutil.copy(HERE / f, out / f)
    shutil.copytree(HERE / "fonts", out / "fonts", dirs_exist_ok=True)
    lb, la = data["lynis"]["before"], data["lynis"]["after"]
    print(
        f"wrote {out}: TLS grade {data['tls'] and data['tls']['grade']}, "
        f"Lynis {lb and lb['index']} -> {la and la['index']}, "
        f"second run {data['converge'][1] and data['converge'][1]['recap']}"
    )


if __name__ == "__main__":
    main(*(Path(a) for a in sys.argv[1:5]))
