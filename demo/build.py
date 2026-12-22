"""Builds the demo page from the Nginx run transcript and the code in this repository.

    python3 demo/build.py <out dir> <transcript>
"""

from __future__ import annotations

import html
import re
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).parent
ROOT = HERE.parent


def count(pattern: str, paths: list[Path]) -> int:
    return sum(len(re.findall(pattern, p.read_text(), flags=re.M)) for p in paths)


def main(out: Path, transcript: Path) -> None:
    roles = sorted(p.name for p in (ROOT / "ansible" / "roles").iterdir() if p.is_dir())
    tasks = count(r"^- name:", list((ROOT / "ansible" / "roles").glob("*/tasks/*.yml")))
    facts = (
        f"<span class='chip'>Ansible roles: {', '.join(roles)}</span>"
        f"<span class='chip'>{tasks} Ansible tasks</span>"
        "<span class='chip'>Terraform: Proxmox VMs from a cloud-init template</span>"
        "<span class='chip'>Terraform: Cloudflare DNS, TLS settings, tunnel</span>"
    )
    page = (HERE / "index.html").read_text()
    page = page.replace("{{FACTS}}", facts)
    page = page.replace("{{RUN}}", html.escape(transcript.read_text().rstrip()))
    page = page.replace("{{WHEN}}", datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"))
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text(page)
    shutil.copy(HERE / "demo.css", out / "demo.css")
    print(f"wrote {out / 'index.html'}")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
