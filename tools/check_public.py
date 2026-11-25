#!/usr/bin/env python3
"""公开投影白名单/来源及Runner静态护栏，不执行安装或宣称宿主显示通过。"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(root):
    errors = []
    publication = json.loads((root / "publication.json").read_text())
    expected_repo = {
        "agent-install": "greenpng/adsos4-agent-install",
        "ad-sdk": "greenpng/adsos4-ad-sdk",
    }[publication["kind"]]
    if publication["repository"] != expected_repo or publication["visibility"] != "public":
        errors.append("public destination mismatch")
    allowed = set()
    distribution = {"README.md", "AGENTS.md", ".gitignore", "tools/check_public.py",
                    ".github/workflows/checks.yml", "runner-acceptance.md"}
    distribution |= {"tests/test_template.py"} if publication["kind"] == "agent-install" else {"LICENSE", "NOTICE.md"}
    for item in publication["files"]:
        rel = item["path"]
        if not rel or rel.startswith("/") or any(p in {"", ".", ".."} for p in rel.split("/")):
            errors.append("unsafe public file path")
            continue
        if rel in allowed:
            errors.append("duplicate public path")
        allowed.add(rel)
        path = root / rel
        if path.is_symlink() or not path.is_file():
            errors.append("missing or linked public input: " + rel)
            continue
        if sha(path.read_bytes()) != item["sha256"]:
            errors.append("public bytes drift: " + rel)
        if item["type"] == "source":
            origin = item["source_path"]
            if publication["kind"] == "agent-install":
                v3_ok = origin == "installer/scripts/node.sh" and rel == "legacy-v3/" + origin
                v4_ok = origin in {"src/install/adsos4_agent_install.py", "src/install/install_test.py"} and rel == origin[len("src/"):]
                if not (v3_ok or v4_ok):
                    errors.append("private source outside approved projection: " + rel)
            else:
                permitted = origin.startswith(("modules/ad-suite/sdk/", "modules/ad-suite/web/sdk/"))
                if not permitted or rel != "legacy-v3/" + origin:
                    errors.append("private source outside approved projection: " + rel)
        elif item["type"] != "distribution" or rel not in distribution:
            errors.append("unapproved distribution file: " + rel)
    actual = {p.relative_to(root).as_posix() for p in root.rglob("*")
              if (p.is_file() or p.is_symlink())
              and not ({".git", "__pycache__"} & set(p.relative_to(root).parts))}
    if actual != allowed | {"publication.json"}:
        errors.append("unlisted or missing public files")
    workflows = list((root / ".github/workflows").glob("*.yml"))
    if not workflows:
        errors.append("missing hosted Runner configuration")
    for workflow in workflows:
        text = workflow.read_text()
        for forbidden in ("self-hosted", "pull_request_target", "workflow_run", "secrets.",
                          "write-all", "contents: write", "id-token: write", "sudo "):
            if forbidden in text:
                errors.append("unsafe Runner capability: " + forbidden)
        if "contents: read" not in text or "workflow_dispatch:" not in text:
            errors.append("workflow must be explicit manual dispatch with read-only token")
        if "persist-credentials: false" not in text or "timeout-minutes:" not in text:
            errors.append("missing credential persistence/timeout guard")
        for line in text.splitlines():
            if "uses:" in line and not re.search(r"uses: [\w./-]+@[0-9a-f]{40}(?:\s|$)", line):
                errors.append("action is not pinned to full commit")
    return errors


def main():
    root = Path(__file__).resolve().parents[1]
    errors = check(root)
    for error in errors:
        print("FAIL:", error)
    if not errors:
        print("PASS: public projection and hosted Runner guards; install/display NOT TESTED")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
