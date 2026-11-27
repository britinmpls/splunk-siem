"""Splunk App validator and `.spl` tarball builder for `rba_siem`.

Validates:
  1. `.conf` and `.meta` Splunk INI files (supporting trailing `\\` line continuations,
     `[]` default stanzas, `#` comments, `[risk]`/`[triage]` index definitions, and
     verifying every `transforms.conf` CSV `filename` exists in `lookups/`).
  2. `.csv` lookup tables (UTF-8 without BOM, exact header schemas for core lookups,
     uniform column counts, non-empty rows for static catalogs, and header-only seed
     support for dynamic scheduled `outputlookup` tables).
  3. `.xml` SimpleXML views and navigation menus (well-formed XML via `ElementTree`).

Builds `dist/rba_siem.spl` as a deterministic `.tar.gz` archive rooted at
`rba_siem/` with Unix forward slashes, normalized LF line endings for text configs,
and `0755`/`0644` POSIX permissions.
"""

from __future__ import annotations

import argparse
import csv
import io
import sys
import tarfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_APP_DIR = PROJECT_ROOT / "splunk_app" / "rba_siem"
DEFAULT_OUTPUT_SPL = PROJECT_ROOT / "dist" / "rba_siem.spl"

EXPECTED_CSV_HEADERS: dict[str, list[str]] = {
    "detection_severity.csv": [
        "rule_id",
        "mitre_technique_id",
        "rule_title",
        "mitre_tactic",
        "kill_chain_phase",
        "signal_type",
        "base_severity",
        "impact_weight",
        "decay_halflife_hrs",
        "description",
    ],
    "asset_criticality.csv": [
        "entity_pattern",
        "entity_type",
        "criticality_tier",
        "asset_category",
        "criticality_multiplier",
    ],
    "control_suppressions.csv": [
        "process_or_source_pattern",
        "control_name",
        "trust_credit_score",
        "suppression_multiplier",
    ],
    "log_source_mappings.csv": [
        "sourcetype_pattern",
        "vendor_product",
        "entity_field_preference",
        "event_category",
        "enabled",
        "notes",
    ],
    "entity_allowlist.csv": [
        "entity_pattern",
        "entity_class",
        "action",
        "reason",
    ],
    "rule_ground_truth.csv": [
        "rule_id",
        "dataset_pattern",
    ],
    "notable_history.csv": [
        "notable_id",
        "triggered_epoch",
        "search_name",
        "risk_object",
        "score",
    ],
    "pipeline_health.csv": [
        "checked_epoch",
        "source_events",
        "risk_events",
        "source_max_indextime",
        "risk_max_indextime",
        "source_ingest_lag_sec",
        "risk_scoring_lag_sec",
        "pipeline_delta_lag_sec",
        "pipeline_status",
    ],
    "incremental_scored_ids.csv": [
        "risk_event_id",
        "scored_epoch",
    ],
    "baseline_entity_stats.csv": [
        "risk_object",
        "risk_object_type",
        "peer_group",
        "sample_hours",
        "entity_median_hr",
        "entity_mad_hr",
        "entity_p95_hr",
        "total_events",
        "distinct_procs",
        "known_sources",
        "active_hours_bitmap",
        "dominant_hours_count",
        "updated_epoch",
    ],
    "baseline_peer_stats.csv": [
        "peer_group",
        "criticality_tier",
        "peer_sample_buckets",
        "peer_median_hr",
        "peer_mad_hr",
        "peer_p95_hr",
        "updated_epoch",
    ],
    "baseline_proc_seen.csv": [
        "host_proc_key",
        "risk_object",
        "norm_image_lc",
        "exec_count",
        "first_seen_epoch",
        "last_seen_epoch",
    ],
    "baseline_markov_transitions.csv": [
        "transition_key",
        "peer_group",
        "prev_state",
        "next_state",
        "transition_count",
        "prev_total",
        "transition_prob",
        "updated_epoch",
    ],
    "baseline_cusum_state.csv": [
        "risk_object",
        "peer_group",
        "cusum_pos",
        "cusum_buckets",
        "peak_cusum",
        "last_bucket_hr",
        "updated_epoch",
    ],
    "baseline_graph_ppr.csv": [
        "risk_object",
        "direct_risk",
        "ppr_score",
        "diffused_risk",
        "amplification_ratio",
        "neighbor_count",
        "top_neighbors",
        "ring_role",
        "updated_epoch",
    ],
}

STATIC_NONEMPTY_CSVS: frozenset[str] = frozenset(
    {
        "detection_severity.csv",
        "asset_criticality.csv",
        "control_suppressions.csv",
        "log_source_mappings.csv",
        "entity_allowlist.csv",
        "rule_ground_truth.csv",
    }
)

REQUIRED_APP_FILES: tuple[str, ...] = (
    "default/app.conf",
    "default/indexes.conf",
    "default/transforms.conf",
    "default/macros.conf",
    "default/savedsearches.conf",
    "metadata/default.meta",
    "lookups/detection_severity.csv",
    "lookups/asset_criticality.csv",
    "lookups/control_suppressions.csv",
    "default/data/ui/nav/default.xml",
)

TEXT_LF_EXTENSIONS: frozenset[str] = frozenset(
    {".conf", ".meta", ".csv", ".xml", ".md", ".txt", ".json", ".yml", ".yaml", ".sh"}
)

EXCLUDED_NAMES: frozenset[str] = frozenset(
    {"__pycache__", ".DS_Store", "Thumbs.db", ".git", "passwords.conf"}
)


class AppValidationError(ValueError):
    """Raised when one or more Splunk app validation checks fail."""


@dataclass
class ValidationReport:
    """Structured summary of Splunk app static validation."""

    app_dir: Path
    conf_files_checked: list[str] = field(default_factory=list)
    csv_files_checked: list[str] = field(default_factory=list)
    xml_files_checked: list[str] = field(default_factory=list)
    stanza_counts: dict[str, int] = field(default_factory=dict)
    csv_row_counts: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        """Return True when zero validation errors were recorded."""
        return len(self.errors) == 0


def parse_splunk_conf(content: str, source_name: str = "<conf>") -> dict[str, dict[str, str]]:
    """Parse a Splunk `.conf` or `.meta` file with trailing-backslash continuation support."""
    if content.startswith("\ufeff"):
        raise AppValidationError(f"{source_name}: UTF-8 BOM detected; Splunk requires UTF-8 no-BOM.")

    normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = normalized.split("\n")

    logical_lines: list[tuple[int, str]] = []
    idx = 0
    total = len(raw_lines)
    while idx < total:
        start_line_no = idx + 1
        current = raw_lines[idx]
        stripped_check = current.lstrip()
        if stripped_check.startswith("#"):
            idx += 1
            continue

        accumulated = current
        while accumulated.endswith("\\") and (idx + 1) < total:
            idx += 1
            accumulated = accumulated[:-1] + "\n" + raw_lines[idx]
        logical_lines.append((start_line_no, accumulated))
        idx += 1

    stanzas: dict[str, dict[str, str]] = {}
    current_stanza = "__global__"

    for line_no, raw_entry in logical_lines:
        stripped = raw_entry.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if stripped.startswith("[") and "\n" not in stripped:
            if not stripped.endswith("]"):
                raise AppValidationError(
                    f"{source_name}:{line_no}: Unclosed stanza header: {stripped!r}"
                )
            stanza_name = stripped[1:-1].strip()
            stanzas.setdefault(stanza_name, {})
            current_stanza = stanza_name
            continue

        if "=" not in raw_entry:
            preview = stripped.splitlines()[0][:80]
            raise AppValidationError(
                f"{source_name}:{line_no}: Expected 'key = value' or '[stanza]', got {preview!r}"
            )

        key_part, val_part = raw_entry.split("=", 1)
        key = key_part.strip()
        if not key:
            raise AppValidationError(f"{source_name}:{line_no}: Empty attribute key before '='")

        stanzas.setdefault(current_stanza, {})[key] = val_part.strip()

    return stanzas


def validate_csv_file(
    csv_path: Path,
    expected_header: Sequence[str] | None = None,
    *,
    require_data_rows: bool = True,
) -> int:
    """Validate a Splunk lookup CSV file and return its data row count."""
    raw_bytes = csv_path.read_bytes()
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise AppValidationError(
            f"{csv_path.name}: UTF-8 BOM found; save lookup CSV as UTF-8 without BOM."
        )

    text = raw_bytes.decode("utf-8")
    reader = csv.reader(io.StringIO(text))
    rows = [row for row in reader if any(cell.strip() != "" for cell in row)]
    if not rows:
        raise AppValidationError(f"{csv_path.name}: CSV lookup file is empty (missing header).")

    header = [col.strip() for col in rows[0]]
    if any(col == "" for col in header):
        raise AppValidationError(f"{csv_path.name}: Header contains empty column name: {header}")

    if expected_header is not None and header != list(expected_header):
        raise AppValidationError(
            f"{csv_path.name}: Header mismatch. Expected {list(expected_header)}, got {header}"
        )

    data_rows = rows[1:]
    if require_data_rows and not data_rows:
        raise AppValidationError(f"{csv_path.name}: Lookup CSV must contain at least 1 data row.")

    col_count = len(header)
    for row_idx, row in enumerate(data_rows, start=2):
        if len(row) != col_count:
            raise AppValidationError(
                f"{csv_path.name}:{row_idx}: Expected {col_count} columns, found {len(row)}."
            )

    return len(data_rows)


def validate_xml_file(xml_path: Path) -> str:
    """Validate well-formedness and root element of a Splunk UI XML file."""
    raw_bytes = xml_path.read_bytes()
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise AppValidationError(f"{xml_path.name}: UTF-8 BOM found in XML file.")

    text = raw_bytes.decode("utf-8")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise AppValidationError(f"{xml_path.name}: Malformed XML ({exc})") from exc

    allowed_roots = {"form", "dashboard", "nav", "view"}
    if root.tag not in allowed_roots:
        raise AppValidationError(
            f"{xml_path.name}: Unexpected root XML tag <{root.tag}>; "
            f"expected one of {sorted(allowed_roots)}."
        )
    return root.tag


def validate_app_directory(
    app_dir: str | Path = DEFAULT_APP_DIR,
    *,
    require_complete_mvp: bool = True,
) -> ValidationReport:
    """Run static validation across `.conf`, `.meta`, `.csv`, and `.xml` files."""
    resolved_dir = Path(app_dir).resolve()
    report = ValidationReport(app_dir=resolved_dir)

    if not resolved_dir.is_dir():
        report.errors.append(f"App directory does not exist: {resolved_dir}")
        return report

    if require_complete_mvp:
        for rel_req in REQUIRED_APP_FILES:
            target = resolved_dir / rel_req
            if not target.is_file():
                report.errors.append(f"Missing required app file: {rel_req}")

    # 1. Validate .conf and .meta files
    conf_candidates = sorted(
        list(resolved_dir.rglob("*.conf")) + list(resolved_dir.rglob("*.meta"))
    )
    for conf_path in conf_candidates:
        rel_label = conf_path.relative_to(resolved_dir).as_posix()
        try:
            content = conf_path.read_text(encoding="utf-8")
            stanzas = parse_splunk_conf(content, source_name=rel_label)
            report.conf_files_checked.append(rel_label)
            non_global = [s for s in stanzas if s != "__global__"]
            report.stanza_counts[rel_label] = len(non_global)

            if rel_label == "default/indexes.conf":
                if "attack_data" in stanzas:
                    report.errors.append(
                        "default/indexes.conf must NOT redefine [attack_data] (already exists on target)."
                    )
                if "risk" not in stanzas:
                    report.errors.append("default/indexes.conf must define [risk] stanza.")
                for idx_name, idx_attrs in stanzas.items():
                    if idx_name in ("__global__", "default", ""):
                        continue
                    for req_key in ("homePath", "coldPath", "thawedPath"):
                        if req_key not in idx_attrs:
                            report.errors.append(
                                f"default/indexes.conf [{idx_name}] missing required key '{req_key}'."
                            )

            if rel_label == "default/transforms.conf" and require_complete_mvp:
                for tf_stanza, tf_attrs in stanzas.items():
                    if tf_stanza == "__global__":
                        continue
                    csv_filename = tf_attrs.get("filename", "").strip()
                    if csv_filename:
                        expected_csv = resolved_dir / "lookups" / csv_filename
                        if not expected_csv.is_file():
                            report.errors.append(
                                f"default/transforms.conf [{tf_stanza}] references missing lookup "
                                f"'lookups/{csv_filename}'."
                            )
        except (OSError, UnicodeDecodeError, AppValidationError) as exc:
            report.errors.append(str(exc))

    # 2. Validate .csv lookup files
    for csv_path in sorted(resolved_dir.rglob("*.csv")):
        rel_label = csv_path.relative_to(resolved_dir).as_posix()
        expected = EXPECTED_CSV_HEADERS.get(csv_path.name)
        must_have_rows = csv_path.name in STATIC_NONEMPTY_CSVS
        try:
            row_count = validate_csv_file(
                csv_path,
                expected_header=expected,
                require_data_rows=must_have_rows,
            )
            report.csv_files_checked.append(rel_label)
            report.csv_row_counts[rel_label] = row_count
        except (OSError, UnicodeDecodeError, AppValidationError) as exc:
            report.errors.append(str(exc))

    # 3. Validate .xml UI files
    xml_candidates = sorted(resolved_dir.rglob("*.xml"))
    if require_complete_mvp:
        views_dir = resolved_dir / "default" / "data" / "ui" / "views"
        view_xmls = list(views_dir.glob("*.xml")) if views_dir.is_dir() else []
        if not view_xmls:
            report.errors.append("No SimpleXML dashboard views found in default/data/ui/views/.")

    for xml_path in xml_candidates:
        rel_label = xml_path.relative_to(resolved_dir).as_posix()
        try:
            validate_xml_file(xml_path)
            report.xml_files_checked.append(rel_label)
        except (OSError, UnicodeDecodeError, AppValidationError) as exc:
            report.errors.append(str(exc))

    return report


def normalize_source_index_expr(source_index: str) -> str:
    """Normalize a bare index name or full SPL expression for `[rba_telemetry_base]`."""
    cleaned = source_index.strip()
    if not cleaned:
        return "index=attack_data"
    if "=" in cleaned or " " in cleaned or "(" in cleaned:
        return cleaned
    return f"index={cleaned}"


def configure_source_index_macro(
    app_dir: str | Path = DEFAULT_APP_DIR,
    source_index: str = "attack_data",
) -> Path:
    """Write `<app_dir>/local/macros.conf` overriding `[rba_telemetry_base]`."""
    resolved_app = Path(app_dir).resolve()
    local_macros = resolved_app / "local" / "macros.conf"
    local_macros.parent.mkdir(parents=True, exist_ok=True)
    expr = normalize_source_index_expr(source_index)
    content = (
        "# Automatically generated dataset source override\n"
        "[rba_telemetry_base]\n"
        f"definition = {expr}\n"
        "iseval = 0\n"
    )
    local_macros.write_text(content, encoding="utf-8", newline="\n")
    return local_macros


def build_spl_package(
    app_dir: str | Path = DEFAULT_APP_DIR,
    output_spl: str | Path = DEFAULT_OUTPUT_SPL,
    *,
    app_root_name: str = "rba_siem",
    source_index_expr: str | None = None,
    require_complete_mvp: bool = True,
) -> tuple[Path, ValidationReport]:
    """Validate `app_dir` and build a POSIX-compliant `.spl` (`.tar.gz`) package."""
    resolved_app = Path(app_dir).resolve()
    resolved_out = Path(output_spl).resolve()

    report = validate_app_directory(resolved_app, require_complete_mvp=require_complete_mvp)
    if not report.is_valid:
        joined = "\n  - ".join(report.errors)
        raise AppValidationError(f"Splunk app validation failed:\n  - {joined}")

    resolved_out.parent.mkdir(parents=True, exist_ok=True)

    all_paths = sorted(resolved_app.rglob("*"), key=lambda p: p.relative_to(resolved_app).as_posix())

    with tarfile.open(resolved_out, mode="w:gz") as tar:
        root_info = tarfile.TarInfo(name=f"{app_root_name}")
        root_info.type = tarfile.DIRTYPE
        root_info.mode = 0o755
        root_info.uid = 0
        root_info.gid = 0
        root_info.uname = "splunk"
        root_info.gname = "splunk"
        root_info.mtime = int(resolved_app.stat().st_mtime)
        tar.addfile(root_info)

        for item in all_paths:
            if any(part in EXCLUDED_NAMES or part.endswith(".pyc") for part in item.parts):
                continue

            rel_posix = item.relative_to(resolved_app).as_posix()
            arcname = f"{app_root_name}/{rel_posix}"
            stat_res = item.stat()

            tar_info = tarfile.TarInfo(name=arcname)
            tar_info.uid = 0
            tar_info.gid = 0
            tar_info.uname = "splunk"
            tar_info.gname = "splunk"
            tar_info.mtime = int(stat_res.st_mtime)

            if item.is_dir():
                tar_info.type = tarfile.DIRTYPE
                tar_info.mode = 0o755
                tar.addfile(tar_info)
            elif item.is_file():
                tar_info.type = tarfile.REGTYPE
                is_bin_script = rel_posix.startswith("bin/") and item.suffix in {".sh", ".py"}
                tar_info.mode = 0o755 if is_bin_script else 0o644

                raw_data = item.read_bytes()
                if item.suffix.lower() in TEXT_LF_EXTENSIONS:
                    raw_data = raw_data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")

                tar_info.size = len(raw_data)
                tar.addfile(tar_info, fileobj=io.BytesIO(raw_data))

        # Write optional local/macros.conf override for dataset-agnostic source telemetry
        if source_index_expr and not (resolved_app / "local" / "macros.conf").is_file():
            norm_expr = normalize_source_index_expr(source_index_expr)
            if not (resolved_app / "local").is_dir():
                local_dir_info = tarfile.TarInfo(name=f"{app_root_name}/local")
                local_dir_info.type = tarfile.DIRTYPE
                local_dir_info.mode = 0o755
                local_dir_info.uname = "splunk"
                local_dir_info.gname = "splunk"
                tar.addfile(local_dir_info)

            macros_content = (
                f"# Automatically generated dataset source override\n"
                f"[rba_telemetry_base]\n"
                f"definition = {norm_expr}\n"
                f"iseval = 0\n"
            ).encode("utf-8")
            macros_info = tarfile.TarInfo(name=f"{app_root_name}/local/macros.conf")
            macros_info.type = tarfile.REGTYPE
            macros_info.mode = 0o644
            macros_info.uname = "splunk"
            macros_info.gname = "splunk"
            macros_info.size = len(macros_content)
            tar.addfile(macros_info, fileobj=io.BytesIO(macros_content))

    return resolved_out, report


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for validating and packaging `rba_siem.spl`."""
    parser = argparse.ArgumentParser(
        description="Validate Splunk RBA app files and build dist/rba_siem.spl."
    )
    parser.add_argument(
        "--app-dir",
        type=Path,
        default=DEFAULT_APP_DIR,
        help="Path to splunk_app/rba_siem directory.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_SPL,
        help="Destination path for built .spl archive.",
    )
    parser.add_argument(
        "--source-index",
        type=str,
        default=None,
        help="Optional source telemetry index expression override (e.g. 'index=wineventlog').",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate .conf, .csv, and .xml files without writing the .spl archive.",
    )
    args = parser.parse_args(argv)

    if args.validate_only:
        report = validate_app_directory(args.app_dir, require_complete_mvp=True)
        if not report.is_valid:
            print("Validation FAILED:", file=sys.stderr)
            for err in report.errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        print(
            f"Validation OK: {len(report.conf_files_checked)} conf/meta, "
            f"{len(report.csv_files_checked)} csv, {len(report.xml_files_checked)} xml files."
        )
        return 0

    try:
        spl_path, report = build_spl_package(
            args.app_dir,
            args.output,
            source_index_expr=args.source_index,
            require_complete_mvp=True,
        )
    except AppValidationError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    size_kb = spl_path.stat().st_size / 1024.0
    print(
        f"Built {spl_path} ({size_kb:.1f} KB) | "
        f"confs={len(report.conf_files_checked)}, "
        f"csvs={len(report.csv_files_checked)}, "
        f"xmls={len(report.xml_files_checked)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
