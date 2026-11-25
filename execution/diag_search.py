"""Run an ad-hoc SPL oneshot search against the local Splunk and print JSON rows.

Usage: python -m execution.diag_search "<spl>" [--app rba_siem] [--limit 5]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from execution.utils.env_loader import load_splunk_env, mask_sensitive_text
from execution.utils.splunk_client import SplunkClient


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ad-hoc Splunk oneshot search.")
    parser.add_argument("spl", nargs="?", default="", help="SPL query string")
    parser.add_argument("--file", type=Path, default=None, help="Read SPL from a UTF-8 file")
    parser.add_argument("--app", default="rba_siem")
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args(argv)
    spl_text = args.file.read_text(encoding="utf-8").strip() if args.file else args.spl
    if not spl_text:
        print("[error] Provide SPL text or --file", file=sys.stderr)
        return 2

    cfg = load_splunk_env()
    client = SplunkClient(cfg)
    try:
        rows = client.run_oneshot_search(
            spl_text, earliest="0", latest="now", app=args.app, max_count=args.limit
        )
    except Exception as exc:  # noqa: BLE001
        print(mask_sensitive_text(f"[error] {exc}", cfg.secrets_list()), file=sys.stderr)
        return 1
    print(json.dumps(rows[: args.limit], indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
