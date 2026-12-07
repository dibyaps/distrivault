#!/usr/bin/env python3
"""Generate reports/index.html from `go test -json` and benchmark output."""
from __future__ import annotations

import html
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
EVENTS_FILE = REPORTS / "test_events.json"
BENCH_FILE = REPORTS / "bench_pool.txt"
META_FILE = ROOT / "scripts" / "test_metadata.json"
TEMPLATE_FILE = ROOT / "scripts" / "report_template.html"
OUT_FILE = REPORTS / "index.html"


def git_sha() -> str:
    sha = os.environ.get("GITHUB_SHA", "").strip()
    if sha:
        return sha[:7]
    try:
        return subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return "local"


def parse_go_test_json(path: Path) -> list[dict]:
    meta = json.loads(META_FILE.read_text(encoding="utf-8")) if META_FILE.exists() else {}
    results: list[dict] = []
    if not path.exists():
        return results

    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        action = ev.get("Action")
        test_name = ev.get("Test")
        # Record top-level tests (skip subtests with '/' to keep table clean).
        if action in ("pass", "fail", "skip") and test_name and "/" not in test_name:
            pkg = ev.get("Package", "").replace("github.com/dibyaps/distrivault/", "")
            elapsed = ev.get("Elapsed", 0.0)
            info = meta.get(test_name, {})
            results.append({
                "name": test_name,
                "package": pkg,
                "status": action,
                "elapsed": f"{elapsed:.2f}s",
                "category": info.get("category", "General"),
                "description": info.get("description", "Automated Go unit/integration test."),
            })
    return results


def main() -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    tests = parse_go_test_json(EVENTS_FILE)
    total = len(tests)
    passed = sum(1 for t in tests if t["status"] == "pass")
    failed = sum(1 for t in tests if t["status"] == "fail")
    rate = f"{(passed / total * 100):.1f}%" if total else "0.0%"

    bench_text = (
        BENCH_FILE.read_text(encoding="utf-8", errors="replace").strip()
        if BENCH_FILE.exists()
        else "No benchmark output captured."
    )

    html_tpl = TEMPLATE_FILE.read_text(encoding="utf-8")
    tests_json = json.dumps(tests).replace("<", "\\u003c").replace(">", "\\u003e")
    replacements = {
        "{{COMMIT_SHA}}": html.escape(git_sha()),
        "{{GENERATED_AT}}": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "{{TOTAL_TESTS}}": str(total),
        "{{PASSED_TESTS}}": str(passed),
        "{{FAILED_TESTS}}": str(failed),
        "{{FAILED_CLASS}}": "bad" if failed else "ok",
        "{{PASS_RATE}}": rate,
        "{{BENCH_OUTPUT}}": html.escape(bench_text),
        "{{TESTS_JSON}}": tests_json,
    }
    for k, v in replacements.items():
        html_tpl = html_tpl.replace(k, v)

    OUT_FILE.write_text(html_tpl, encoding="utf-8")
    print(f"Generated {OUT_FILE} ({passed}/{total} passed)")


if __name__ == "__main__":
    main()
