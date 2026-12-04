"""Dump normalized tfparse output for each test fixture, so two builds can be diffed.

Usage: python scripts/output_snapshot.py <out_dir> [fixture_dir ...]

Each fixture is copied to a temp dir and `terraform get` fetches its modules
(when terraform is on PATH). The random block ids are replaced with the
referenced block's path, and temp paths with <root>, so a diff of two
snapshots shows only real output changes.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from tfparse import load_from_path

REPO = Path(__file__).resolve().parent.parent
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def collect_ids(node, ids):
    if isinstance(node, dict):
        meta = node.get("__tfmeta")
        if isinstance(meta, dict) and isinstance(node.get("id"), str):
            ids[node["id"]] = meta.get("path") or meta.get("label") or "?"
        for v in node.values():
            collect_ids(v, ids)
    elif isinstance(node, list):
        for v in node:
            collect_ids(v, ids)


def normalize(node, ids, root):
    if isinstance(node, dict):
        return {k: normalize(v, ids, root) for k, v in sorted(node.items())}
    if isinstance(node, list):
        items = [normalize(v, ids, root) for v in node]
        # Block lists have no stable order guarantee; sort them by path.
        if items and all(isinstance(i, dict) and "__tfmeta" in i for i in items):
            items.sort(key=lambda i: json.dumps(i["__tfmeta"], sort_keys=True))
        return items
    if isinstance(node, str):
        node = node.replace(root, "<root>")
        return UUID_RE.sub(lambda m: f"<ref:{ids.get(m.group(0), 'unknown')}>", node)
    return node


def snapshot(fixture, out_dir, tf_bin):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / fixture.name
        shutil.copytree(fixture, work)
        if tf_bin:
            subprocess.run(
                [tf_bin, "get"],
                cwd=work,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        try:
            result = load_from_path(work)
        except Exception as e:  # record the failure, it is part of the output
            result = {"__error__": f"{type(e).__name__}: {e}"}
        ids = {}
        collect_ids(result, ids)
        data = normalize(result, ids, str(work))
    (out_dir / f"{fixture.name}.json").write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n"
    )


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    out_dir = Path(sys.argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)
    fixtures = [Path(p) for p in sys.argv[2:]] or sorted(
        p for p in (REPO / "tests" / "terraform").iterdir() if p.is_dir()
    )
    tf_bin = shutil.which("terraform")
    if not tf_bin:
        print("warning: terraform not on PATH, remote modules will not resolve")
    os.environ.setdefault("TF_PLUGIN_CACHE_DIR", str(REPO / ".tfcache"))
    for fixture in fixtures:
        print(f"snapshot: {fixture.name}")
        snapshot(fixture, out_dir, tf_bin)


if __name__ == "__main__":
    main()
