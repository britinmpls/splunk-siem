"""Validate every SimpleXML dashboard query against live Splunk.

Resolves tokens with representative defaults, composes base + post-process searches,
runs each as a oneshot job, and reports errors / empty panels.

Usage: python -m execution.validate_dashboards [--entity win-dc-128]
"""

from __future__ import annotations

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Sequence

from execution.package_app import DEFAULT_APP_DIR, PROJECT_ROOT
from execution.utils.env_loader import load_splunk_env, mask_sensitive_text
from execution.utils.splunk_client import SplunkClient

TOKEN_RE = re.compile(r"\$([A-Za-z0-9_.]+)(?:\|[a-z]+)?\$")


def default_tokens(entity: str) -> dict[str, str]:
    """Representative token values matching each dashboard's default selections."""
    return {
        "telemetry_mode": "`risk_data_base`",
        "tactic_filter": "*",
        "dataset_filter": "*",
        "priority_filter": "*",
        "entity_filter": "*",
        "selected_entity": entity,
        "selected_priority": "Critical - Active Breach",
        "time_range.earliest": "0",
        "time_range.latest": "now",
        "rule_filter": "*",
        "status_filter": "*",
        "disposition_filter": "*",
        "selected_triage_id": "seed-triage-1",
    }


def resolve(text: str, tokens: dict[str, str], unresolved: set[str]) -> str:
    def _sub(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in tokens:
            return tokens[key]
        unresolved.add(key)
        return match.group(0)

    return TOKEN_RE.sub(_sub, text)


def collect_searches(root: ET.Element) -> list[tuple[str, str, str | None, str | None]]:
    """Return (title, query, base_id, own_id) for every <search> that has a <query>."""
    parents = {child: parent for parent in root.iter() for child in parent}
    results: list[tuple[str, str, str | None, str | None]] = []
    for search in root.iter("search"):
        q_el = search.find("query")
        if q_el is None or not (q_el.text or "").strip():
            continue
        title = "(fieldset input)"
        node: ET.Element | None = search
        while node is not None:
            node = parents.get(node)
            if node is not None and node.tag in ("panel", "input"):
                t_el = node.find("title") if node.tag == "panel" else node.find("label")
                title = (t_el.text or "").strip() if t_el is not None else node.tag
                break
        results.append((title, q_el.text.strip(), search.get("base"), search.get("id")))
    return results


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate dashboard SPL against live Splunk.")
    parser.add_argument("--entity", dest="entity", default="win-dc-128")
    preferred_views = PROJECT_ROOT / "splunk_app" / "rba_siem" / "default" / "data" / "ui" / "views"
    default_dir = preferred_views if preferred_views.is_dir() else (DEFAULT_APP_DIR / "default" / "data" / "ui" / "views")
    parser.add_argument("--views-dir", type=Path, default=default_dir)
    args = parser.parse_args(argv)

    cfg = load_splunk_env()
    client = SplunkClient(cfg)
    tokens = default_tokens(args.entity)
    target_app = "rba_siem"
    try:
        trg_rows = client.run_oneshot_search(
            "search index=triage triage_id=* | eval ev_num=coalesce(tonumber(event_epoch), tonumber(_time)) "
            "| sort 0 - ev_num | dedup triage_id | where approval_status=\"pending\" | head 1 | table triage_id",
            earliest="0",
            latest="now",
            app=target_app,
            max_count=1,
        )
        if trg_rows and trg_rows[0].get("triage_id"):
            tokens["selected_triage_id"] = str(trg_rows[0]["triage_id"])
    except Exception:  # noqa: BLE001
        pass
    failures = 0
    total = 0

    for view in sorted(args.views_dir.glob("*.xml")):
        root = ET.parse(view).getroot()
        searches = collect_searches(root)
        base_queries = {sid: q for _, q, base, sid in searches if sid and not base}
        print(f"\n=== {view.name} ({len(searches)} searches) ===")
        for title, query, base_id, _sid in searches:
            total += 1
            unresolved: set[str] = set()
            full = query
            if base_id:
                if base_id not in base_queries:
                    print(f"  [FAIL] {title}: unknown base search id '{base_id}'")
                    failures += 1
                    continue
                full = base_queries[base_id] + "\n" + query
            full = resolve(full, tokens, unresolved)
            if unresolved:
                print(f"  [WARN] {title}: unresolved tokens {sorted(unresolved)}")
            try:
                rows = client.run_oneshot_search(full, earliest="0", latest="now", max_count=50, timeout=240.0)
            except Exception as exc:  # noqa: BLE001
                msg = mask_sensitive_text(str(exc), cfg.secrets_list()).replace("\n", " ")
                print(f"  [FAIL] {title}: {msg[:260]}")
                failures += 1
                continue
            tag = "OK  " if rows else "EMPTY"
            if not rows:
                failures += 1
            print(f"  [{tag}] {title}: {len(rows)} rows")

    print(f"\nSummary: {total - failures}/{total} panels populated, {failures} failing/empty")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
