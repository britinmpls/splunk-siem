"""Detection-as-Code registry, stdlib YAML parser/emitter, and drift checker.

Implements a zero-dependency YAML subset parser/serializer tailored to Splunk
Security Content style detection manifests (`detections/RBA-*.yml`), validates
zero drift against `savedsearches.conf` and `detection_severity.csv`, and emits
`splunk_app/rba_siem/lookups/rule_ground_truth.csv`.

CLI usage:
  python -m execution.detections --check
  python -m execution.detections --generate-lookup
  python -m execution.detections --scaffold RBA-013 --title "Process Injection" --mitre T1055 --tactic "Defense Evasion"
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from execution.package_app import DEFAULT_APP_DIR, parse_splunk_conf

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DETECTIONS_DIR = PROJECT_ROOT / "detections"
DEFAULT_GROUND_TRUTH_CSV = DEFAULT_APP_DIR / "lookups" / "rule_ground_truth.csv"

RULE_STANZA_RE = re.compile(r"^RBA\s*-\s*(RBA-[A-Z0-9]+)\b")
YAML_SAFE_UNQUOTED_RE = re.compile(r"^[A-Za-z0-9_./-]+$")


class YamlFormatError(ValueError):
    """Raised when a detection YAML document violates supported syntax."""


class DetectionDriftError(ValueError):
    """Raised when `detections/*.yml` drifts from Splunk `.conf` or lookup CSVs."""


@dataclass(frozen=True)
class DetectionSpec:
    """Typed Splunk Security Content style RBA detection specification."""

    name: str
    id: str
    version: int
    status: str
    type: str
    description: str
    mitre_attack_technique: list[str]
    data_source: list[str]
    search: str
    risk_score: dict[str, Any]
    ground_truth_cohorts: list[str]
    tests: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        """Convert to ordered dictionary for YAML serialization."""
        return {
            "name": self.name,
            "id": self.id,
            "version": self.version,
            "status": self.status,
            "type": self.type,
            "description": self.description,
            "mitre_attack_technique": list(self.mitre_attack_technique),
            "data_source": list(self.data_source),
            "search": self.search,
            "risk_score": dict(self.risk_score),
            "ground_truth_cohorts": list(self.ground_truth_cohorts),
            "tests": [dict(t) for t in self.tests],
        }


def _parse_yaml_scalar(raw: str) -> Any:
    text = raw.strip()
    if text == "":
        return ""
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ('"', "'"):
        quote = text[0]
        inner = text[1:-1]
        if quote == '"':
            out: list[str] = []
            idx = 0
            while idx < len(inner):
                ch = inner[idx]
                if ch == "\\" and idx + 1 < len(inner):
                    nxt = inner[idx + 1]
                    escapes = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
                    out.append(escapes.get(nxt, nxt))
                    idx += 2
                    continue
                out.append(ch)
                idx += 1
            return "".join(out)
        return inner.replace("''", "'")

    comment_pos = text.find(" #")
    if comment_pos != -1:
        text = text[:comment_pos].rstrip()

    if text.startswith("[") and text.endswith("]"):
        inner_list = text[1:-1].strip()
        if not inner_list:
            return []
        return [_parse_yaml_scalar(part) for part in _split_inline_sequence(inner_list)]

    lowered = text.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in ("null", "~"):
        return None

    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    return text


def _split_inline_sequence(inner: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    idx = 0
    while idx < len(inner):
        ch = inner[idx]
        if in_quote:
            if ch == "\\" and in_quote == '"' and idx + 1 < len(inner):
                buf.append(inner[idx + 1])
                idx += 2
                continue
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'"):
                in_quote = ch
                buf.append(ch)
            elif ch == ",":
                parts.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        idx += 1
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _split_yaml_key_val(line: str, line_no: int) -> tuple[str, str]:
    in_quote: str | None = None
    for idx, ch in enumerate(line):
        if in_quote:
            if ch == "\\" and in_quote == '"':
                continue
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'"):
                in_quote = ch
            elif ch == ":" and (idx + 1 == len(line) or line[idx + 1] == " "):
                key = line[:idx].strip()
                rest = line[idx + 1 :].strip()
                if not key:
                    raise YamlFormatError(f"Line {line_no}: empty mapping key")
                if len(key) >= 2 and key[0] == key[-1] and key[0] in ('"', "'"):
                    key = str(_parse_yaml_scalar(key))
                return key, rest
    raise YamlFormatError(f"Line {line_no}: expected 'key: value', got {line!r}")


def load_yaml(text: str) -> dict[str, Any]:
    """Parse a YAML subset document into a Python dictionary."""
    if text.startswith("\ufeff"):
        raise YamlFormatError("UTF-8 BOM is not permitted in detection YAML files.")

    prepared: list[tuple[int, int, str]] = []
    for line_no, raw_line in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
        if "\t" in raw_line:
            raise YamlFormatError(f"Line {line_no}: tabs are not allowed in YAML indentation.")
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped == "---":
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        prepared.append((line_no, indent, stripped))

    if not prepared:
        return {}

    parsed, next_idx = _parse_yaml_block(prepared, 0, prepared[0][1])
    if next_idx != len(prepared):
        extra_line = prepared[next_idx][0]
        raise YamlFormatError(f"Line {extra_line}: unexpected trailing content at root.")
    if not isinstance(parsed, dict):
        raise YamlFormatError("Top-level YAML document must be a mapping.")
    return parsed


def _parse_yaml_block(
    lines: list[tuple[int, int, str]],
    start_idx: int,
    base_indent: int,
) -> tuple[Any, int]:
    _, first_indent, first_content = lines[start_idx]
    if first_indent != base_indent:
        raise YamlFormatError(
            f"Line {lines[start_idx][0]}: inconsistent indentation (expected {base_indent}, got {first_indent})."
        )
    if first_content == "-" or first_content.startswith("- "):
        return _parse_yaml_sequence(lines, start_idx, base_indent)
    return _parse_yaml_mapping(lines, start_idx, base_indent)


def _parse_yaml_mapping(
    lines: list[tuple[int, int, str]],
    start_idx: int,
    base_indent: int,
) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = {}
    idx = start_idx
    while idx < len(lines):
        line_no, indent, content = lines[idx]
        if indent < base_indent:
            break
        if indent > base_indent:
            raise YamlFormatError(f"Line {line_no}: unexpected indent {indent} inside mapping.")
        if content == "-" or content.startswith("- "):
            break

        key, rest = _split_yaml_key_val(content, line_no)
        idx += 1
        if rest == "":
            if idx < len(lines) and lines[idx][1] > base_indent:
                child_indent = lines[idx][1]
                child_val, idx = _parse_yaml_block(lines, idx, child_indent)
                result[key] = child_val
            else:
                result[key] = ""
        else:
            result[key] = _parse_yaml_scalar(rest)
    return result, idx


def _parse_yaml_sequence(
    lines: list[tuple[int, int, str]],
    start_idx: int,
    base_indent: int,
) -> tuple[list[Any], int]:
    items: list[Any] = []
    idx = start_idx
    while idx < len(lines):
        line_no, indent, content = lines[idx]
        if indent < base_indent:
            break
        if indent > base_indent:
            raise YamlFormatError(f"Line {line_no}: unexpected indent {indent} inside sequence.")
        if not (content == "-" or content.startswith("- ")):
            break

        after_dash = content[1:].strip()
        idx += 1
        if after_dash == "":
            if idx >= len(lines) or lines[idx][1] <= base_indent:
                items.append(None)
            else:
                child_val, idx = _parse_yaml_block(lines, idx, lines[idx][1])
                items.append(child_val)
            continue

        if _looks_like_mapping_entry(after_dash):
            key, rest = _split_yaml_key_val(after_dash, line_no)
            item_map: dict[str, Any] = {}
            item_indent = base_indent + 2
            if rest == "":
                if idx < len(lines) and lines[idx][1] > item_indent:
                    nested_val, idx = _parse_yaml_block(lines, idx, lines[idx][1])
                    item_map[key] = nested_val
                else:
                    item_map[key] = ""
            else:
                item_map[key] = _parse_yaml_scalar(rest)

            if idx < len(lines) and lines[idx][1] >= item_indent:
                extra_indent = lines[idx][1]
                extra_map, idx = _parse_yaml_mapping(lines, idx, extra_indent)
                item_map.update(extra_map)
            items.append(item_map)
        else:
            items.append(_parse_yaml_scalar(after_dash))
    return items, idx


def _looks_like_mapping_entry(fragment: str) -> bool:
    if fragment.startswith(('"', "'")):
        return False
    colon_pos = fragment.find(":")
    if colon_pos <= 0:
        return False
    return colon_pos + 1 == len(fragment) or fragment[colon_pos + 1] == " "


def _format_yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if (
        text != ""
        and YAML_SAFE_UNQUOTED_RE.fullmatch(text)
        and text.lower() not in {"true", "false", "null", "yes", "no", "on", "off"}
        and not re.fullmatch(r"-?\d+(\.\d+)?", text)
    ):
        return text
    escaped = (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def dump_yaml(data: Mapping[str, Any]) -> str:
    """Serialize a Python mapping to clean, deterministic 2-space indented YAML."""
    lines = _emit_yaml_mapping(data, indent=0)
    return "\n".join(lines) + "\n"


def _emit_yaml_mapping(mapping: Mapping[str, Any], indent: int) -> list[str]:
    pad = " " * indent
    out: list[str] = []
    for key, val in mapping.items():
        if isinstance(val, Mapping):
            out.append(f"{pad}{key}:")
            out.extend(_emit_yaml_mapping(val, indent + 2))
        elif isinstance(val, list):
            if not val:
                out.append(f"{pad}{key}: []")
            else:
                out.append(f"{pad}{key}:")
                out.extend(_emit_yaml_sequence(val, indent + 2))
        else:
            out.append(f"{pad}{key}: {_format_yaml_scalar(val)}")
    return out


def _emit_yaml_sequence(seq: Sequence[Any], indent: int) -> list[str]:
    pad = " " * indent
    out: list[str] = []
    for item in seq:
        if isinstance(item, Mapping):
            entries = list(item.items())
            if not entries:
                out.append(f"{pad}- {{}}")
                continue
            first_k, first_v = entries[0]
            if isinstance(first_v, (Mapping, list)):
                out.append(f"{pad}- {first_k}:")
                if isinstance(first_v, Mapping):
                    out.extend(_emit_yaml_mapping(first_v, indent + 4))
                else:
                    out.extend(_emit_yaml_sequence(first_v, indent + 4))
            else:
                out.append(f"{pad}- {first_k}: {_format_yaml_scalar(first_v)}")

            if len(entries) > 1:
                rest_map = dict(entries[1:])
                out.extend(_emit_yaml_mapping(rest_map, indent + 2))
        else:
            out.append(f"{pad}- {_format_yaml_scalar(item)}")
    return out


def parse_detection_file(yml_path: Path) -> DetectionSpec:
    """Load and validate a single `detections/RBA-*.yml` file."""
    raw = load_yaml(yml_path.read_text(encoding="utf-8"))
    required_keys = (
        "name",
        "id",
        "version",
        "status",
        "type",
        "description",
        "mitre_attack_technique",
        "data_source",
        "search",
        "risk_score",
        "ground_truth_cohorts",
        "tests",
    )
    missing = [k for k in required_keys if k not in raw]
    if missing:
        raise YamlFormatError(f"{yml_path.name}: missing required keys {missing}")

    rule_id = str(raw["id"]).strip()
    if yml_path.stem != rule_id:
        raise YamlFormatError(f"{yml_path.name}: filename stem must match id={rule_id!r}")

    techniques = raw["mitre_attack_technique"]
    if not isinstance(techniques, list) or not techniques:
        raise YamlFormatError(f"{yml_path.name}: mitre_attack_technique must be a non-empty list")

    data_sources = raw["data_source"]
    if not isinstance(data_sources, list) or not data_sources:
        raise YamlFormatError(f"{yml_path.name}: data_source must be a non-empty list")

    risk_score = raw["risk_score"]
    if not isinstance(risk_score, dict):
        raise YamlFormatError(f"{yml_path.name}: risk_score must be a mapping")
    for rs_key in (
        "mitre_tactic",
        "kill_chain_phase",
        "signal_type",
        "base_severity",
        "impact_weight",
        "decay_halflife_hrs",
    ):
        if rs_key not in risk_score:
            raise YamlFormatError(f"{yml_path.name}: risk_score missing {rs_key!r}")

    cohorts = raw["ground_truth_cohorts"]
    if not isinstance(cohorts, list) or not cohorts:
        raise YamlFormatError(f"{yml_path.name}: ground_truth_cohorts must be a non-empty list")

    tests = raw["tests"]
    if not isinstance(tests, list) or not tests:
        raise YamlFormatError(f"{yml_path.name}: tests must be a non-empty list")

    return DetectionSpec(
        name=str(raw["name"]).strip(),
        id=rule_id,
        version=int(raw["version"]),
        status=str(raw["status"]).strip(),
        type=str(raw["type"]).strip(),
        description=str(raw["description"]).strip(),
        mitre_attack_technique=[str(t).strip() for t in techniques],
        data_source=[str(ds).strip() for ds in data_sources],
        search=str(raw["search"]).strip(),
        risk_score=dict(risk_score),
        ground_truth_cohorts=[str(c).strip() for c in cohorts],
        tests=[dict(t) for t in tests if isinstance(t, dict)],
    )


def load_all_detections(detections_dir: Path = DEFAULT_DETECTIONS_DIR) -> dict[str, DetectionSpec]:
    """Load all `.yml` files in `detections_dir` keyed by rule `id`."""
    if not detections_dir.is_dir():
        raise FileNotFoundError(f"Detections directory not found: {detections_dir}")
    specs: dict[str, DetectionSpec] = {}
    for yml_path in sorted(detections_dir.glob("*.yml")):
        spec = parse_detection_file(yml_path)
        if spec.id in specs:
            raise YamlFormatError(f"Duplicate detection id {spec.id!r} in {yml_path.name}")
        specs[spec.id] = spec
    if not specs:
        raise YamlFormatError(f"No detection .yml files found in {detections_dir}")
    return specs


def extract_savedsearch_rules(savedsearches_path: Path) -> dict[str, tuple[str, dict[str, str]]]:
    """Extract `rule_id -> (stanza_name, attrs)` for all `[RBA - RBA-*]` stanzas."""
    stanzas = parse_splunk_conf(
        savedsearches_path.read_text(encoding="utf-8"),
        source_name="default/savedsearches.conf",
    )
    rules: dict[str, tuple[str, dict[str, str]]] = {}
    for stanza_name, attrs in stanzas.items():
        match = RULE_STANZA_RE.match(stanza_name)
        if match:
            rule_id = match.group(1)
            rules[rule_id] = (stanza_name, attrs)
    return rules


def load_severity_rows(severity_csv_path: Path) -> dict[str, dict[str, str]]:
    """Load `detection_severity.csv` rows keyed by `rule_id`."""
    with severity_csv_path.open("r", encoding="utf-8", newline="") as fh:
        return {row["rule_id"].strip(): row for row in csv.DictReader(fh)}


def check_detections_drift(
    detections_dir: Path = DEFAULT_DETECTIONS_DIR,
    app_dir: Path = DEFAULT_APP_DIR,
    ground_truth_csv: Path | None = None,
) -> list[str]:
    """Return a list of drift or schema errors across YAML, `.conf`, and `.csv`."""
    errors: list[str] = []
    try:
        specs = load_all_detections(detections_dir)
    except (OSError, YamlFormatError) as exc:
        return [str(exc)]

    saved_path = app_dir / "default" / "savedsearches.conf"
    severity_path = app_dir / "lookups" / "detection_severity.csv"
    gt_path = ground_truth_csv or (app_dir / "lookups" / "rule_ground_truth.csv")

    saved_rules = extract_savedsearch_rules(saved_path) if saved_path.is_file() else {}
    severity_rows = load_severity_rows(severity_path) if severity_path.is_file() else {}

    yaml_ids = set(specs.keys())
    saved_ids = set(saved_rules.keys())
    severity_rba_ids = {rid for rid in severity_rows if rid.startswith("RBA-")}

    if saved_path.is_file():
        missing_in_yaml = sorted((saved_ids | severity_rba_ids) - yaml_ids)
        if missing_in_yaml:
            errors.append(
                f"Rules present in Splunk app but missing YAML in {detections_dir.name}/: {missing_in_yaml}"
            )

        extra_in_yaml = sorted(yaml_ids - saved_ids)
        if extra_in_yaml:
            errors.append(
                f"Rules in {detections_dir.name}/ missing from savedsearches.conf: {extra_in_yaml}"
            )

    for rule_id, spec in sorted(specs.items()):
        if rule_id in saved_rules:
            stanza_name, attrs = saved_rules[rule_id]
            if spec.name != stanza_name:
                errors.append(
                    f"{rule_id}: YAML name {spec.name!r} != savedsearches.conf stanza {stanza_name!r}"
                )
            conf_desc = attrs.get("description", "").strip()
            if spec.description != conf_desc:
                errors.append(
                    f"{rule_id}: description drift between {rule_id}.yml and savedsearches.conf"
                )
            conf_search = attrs.get("search", "").strip()
            if spec.search != conf_search:
                errors.append(
                    f"{rule_id}: search drift between {rule_id}.yml and savedsearches.conf"
                )
            if "`" not in spec.search:
                errors.append(f"{rule_id}: search in {rule_id}.yml must reference Splunk macros")

        if severity_rows:
            if rule_id not in severity_rows:
                errors.append(f"{rule_id}: missing row in detection_severity.csv")
            else:
                srow = severity_rows[rule_id]
                primary_tech = srow["mitre_technique_id"].strip()
                if primary_tech not in spec.mitre_attack_technique:
                    errors.append(
                        f"{rule_id}: primary technique {primary_tech!r} from detection_severity.csv "
                        f"not in YAML mitre_attack_technique={spec.mitre_attack_technique}"
                    )
                rs = spec.risk_score
                if str(rs.get("mitre_tactic", "")).strip() != srow["mitre_tactic"].strip():
                    errors.append(
                        f"{rule_id}: mitre_tactic drift ({rs.get('mitre_tactic')!r} vs {srow['mitre_tactic']!r})"
                    )
                if str(rs.get("kill_chain_phase", "")).strip() != srow["kill_chain_phase"].strip():
                    errors.append(
                        f"{rule_id}: kill_chain_phase drift ({rs.get('kill_chain_phase')!r} vs {srow['kill_chain_phase']!r})"
                    )
                if str(rs.get("signal_type", "")).strip() != srow["signal_type"].strip():
                    errors.append(
                        f"{rule_id}: signal_type drift ({rs.get('signal_type')!r} vs {srow['signal_type']!r})"
                    )
                if float(rs.get("base_severity", -1)) != float(srow["base_severity"]):
                    errors.append(f"{rule_id}: base_severity drift against detection_severity.csv")
                if round(float(rs.get("impact_weight", -1)), 4) != round(
                    float(srow["impact_weight"]), 4
                ):
                    errors.append(f"{rule_id}: impact_weight drift against detection_severity.csv")
                if float(rs.get("decay_halflife_hrs", -1)) != float(srow["decay_halflife_hrs"]):
                    errors.append(f"{rule_id}: decay_halflife_hrs drift against detection_severity.csv")

    if not gt_path.is_file():
        errors.append(f"Missing lookup CSV: {gt_path}")
    else:
        expected_pairs = [
            (rid, pattern)
            for rid, spec in sorted(specs.items())
            for pattern in spec.ground_truth_cohorts
        ]
        with gt_path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            if reader.fieldnames != ["rule_id", "dataset_pattern"]:
                errors.append(
                    f"rule_ground_truth.csv header must be ['rule_id', 'dataset_pattern'], got {reader.fieldnames}"
                )
            else:
                actual_pairs = [
                    (r["rule_id"].strip(), r["dataset_pattern"].strip()) for r in reader
                ]
                if actual_pairs != expected_pairs:
                    errors.append(
                        "rule_ground_truth.csv rows out of sync with detections/*.yml "
                        "(run `python -m execution.detections --generate-lookup`)."
                    )

    return errors


def generate_ground_truth_csv(
    detections_dir: Path = DEFAULT_DETECTIONS_DIR,
    output_csv: Path = DEFAULT_GROUND_TRUTH_CSV,
) -> Path:
    """Generate `splunk_app/rba_siem/lookups/rule_ground_truth.csv` from `detections/*.yml`."""
    specs = load_all_detections(detections_dir)
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    with output_csv.open("w", encoding="utf-8", newline="\n") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(["rule_id", "dataset_pattern"])
        for rule_id, spec in sorted(specs.items()):
            for pattern in spec.ground_truth_cohorts:
                writer.writerow([rule_id, pattern])
    return output_csv


def scaffold_detection(
    rule_id: str,
    title: str,
    mitre_technique: str,
    tactic: str,
    *,
    detections_dir: Path = DEFAULT_DETECTIONS_DIR,
    app_dir: Path = DEFAULT_APP_DIR,
    output_gt_csv: Path = DEFAULT_GROUND_TRUTH_CSV,
) -> Path:
    """Scaffold a new detection manifest `detections/<RULE_ID>.yml`."""
    clean_id = rule_id.strip().upper()
    if not re.fullmatch(r"RBA-[A-Z0-9]+", clean_id):
        raise ValueError(f"Rule ID must match pattern 'RBA-XXXX', got {clean_id!r}")

    yml_path = detections_dir / f"{clean_id}.yml"
    if yml_path.is_file():
        raise FileExistsError(f"Detection manifest already exists: {yml_path}")

    macro_num = clean_id.lower().replace("-", "_")
    spec = DetectionSpec(
        name=f"RBA - {clean_id} {title.strip()}",
        id=clean_id,
        version=1,
        status="development",
        type="TTP",
        description=f"Detects {title.strip()} ({mitre_technique.strip()})",
        mitre_attack_technique=[mitre_technique.strip()],
        data_source=["Sysmon EventID 1", "Windows Security 4688"],
        search=(
            f"`rba_telemetry_base` | `normalize_telemetry` | where `cond_{macro_num}` "
            f'| `resolve_entity` | `calculate_rba_score("{clean_id}")` '
            f'| fields - _raw | collect index=risk marker="source_app=rba_siem,rule={clean_id}"'
        ),
        risk_score={
            "mitre_tactic": tactic.strip(),
            "kill_chain_phase": "Active Foothold",
            "signal_type": "Indicator",
            "base_severity": 25,
            "impact_weight": 0.40,
            "decay_halflife_hrs": 24,
        },
        ground_truth_cohorts=[f"{mitre_technique.strip()}*"],
        tests=[
            {
                "name": f"Detection test for {clean_id}",
                "attack_data_cohort": mitre_technique.strip(),
                "expected_fire": True,
            }
        ],
    )
    detections_dir.mkdir(parents=True, exist_ok=True)
    yml_path.write_text(dump_yaml(spec.to_dict()), encoding="utf-8", newline="\n")

    generate_ground_truth_csv(detections_dir, output_gt_csv)
    return yml_path


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for `execution.detections`."""
    parser = argparse.ArgumentParser(
        description="Validate Detection-as-Code YAML registry, scaffold new rules, and generate lookups."
    )
    parser.add_argument(
        "--detections-dir",
        type=Path,
        default=DEFAULT_DETECTIONS_DIR,
        help="Path to detections/ YAML directory.",
    )
    parser.add_argument(
        "--app-dir",
        type=Path,
        default=DEFAULT_APP_DIR,
        help="Path to splunk_app/rba_siem.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail with non-zero exit code if detections/*.yml drifts from Splunk conf/CSV.",
    )
    parser.add_argument(
        "--generate-lookup",
        action="store_true",
        help="Regenerate splunk_app/rba_siem/lookups/rule_ground_truth.csv from detections/*.yml.",
    )
    parser.add_argument(
        "--scaffold",
        type=str,
        default=None,
        metavar="RULE_ID",
        help="Scaffold a new detection manifest (e.g. RBA-013).",
    )
    parser.add_argument(
        "--title",
        type=str,
        default="New Security Detection",
        help="Human-readable rule title for scaffolding.",
    )
    parser.add_argument(
        "--mitre",
        type=str,
        default="T1055",
        help="MITRE ATT&CK technique ID for scaffolding (e.g. T1055).",
    )
    parser.add_argument(
        "--tactic",
        type=str,
        default="Defense Evasion",
        help="MITRE ATT&CK tactic name for scaffolding.",
    )
    args = parser.parse_args(argv)

    if args.scaffold:
        scaffolded = scaffold_detection(
            args.scaffold,
            args.title,
            args.mitre,
            args.tactic,
            detections_dir=args.detections_dir,
            app_dir=args.app_dir,
        )
        print(f"[scaffold] Created {scaffolded}")
        return 0

    if args.generate_lookup:
        out_csv = generate_ground_truth_csv(
            args.detections_dir,
            args.app_dir / "lookups" / "rule_ground_truth.csv",
        )
        print(f"[lookup] Generated {out_csv}")

    if args.check or not args.generate_lookup:
        drift_errors = check_detections_drift(args.detections_dir, args.app_dir)
        if drift_errors:
            print("Detection-as-Code check FAILED:", file=sys.stderr)
            for err in drift_errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        specs = load_all_detections(args.detections_dir)
        print(f"[check] OK: {len(specs)} detection YAML specs verified with zero drift.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
