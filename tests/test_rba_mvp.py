"""Comprehensive unittest suite for Enterprise RBA SIEM MVP.

Covers:
  1. `QuotaGuard` token-bucket rate limiting, exponential backoff, `Retry-After` handling,
     URL/header sanitization, and multipart encoding.
  2. `env_loader` `.env` parsing, precedence, `SecretValue` masking, and `mask_sensitive_text`.
  3. `SplunkClient` SPL query normalization, auth header generation, and response parsing.
  4. Lookup CSV schemas and value constraints (`detection_severity.csv`,
     `asset_criticality.csv`, `control_suppressions.csv`, `log_source_mappings.csv`,
     `entity_allowlist.csv`, `rule_ground_truth.csv`, etc.).
  5. Splunk `.conf` & `.meta` syntax, required stanzas, and `[risk]` / `[triage]` index configuration.
  6. SimpleXML dashboard & navigation well-formedness (`default/data/ui/`).
  7. End-to-end `.spl` tarball build (`dist/rba_siem.spl`) verifying POSIX forward slashes,
     `rba_siem/` root folder, LF line normalization, and `0755`/`0644` permissions.
  8. Repository-wide zero-banned-terminology enforcement scanner.
"""

from __future__ import annotations

import csv
import re
import tarfile
import tempfile
import unittest
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

from execution.package_app import (
    DEFAULT_APP_DIR,
    EXPECTED_CSV_HEADERS,
    AppValidationError,
    build_spl_package,
    parse_splunk_conf,
    validate_app_directory,
)
from execution.utils.env_loader import (
    MASK_PLACEHOLDER,
    SecretValue,
    SplunkEnvConfig,
    load_splunk_env,
    mask_sensitive_text,
    parse_dotenv_content,
)
from execution.utils.quota_guard import (
    HttpRequestError,
    QuotaExceededError,
    QuotaGuard,
    TokenBucketRateLimiter,
    build_multipart_form_data,
    sanitize_headers,
)
from execution.utils.splunk_client import (
    SplunkClient,
    _is_free_license_remote_block,
    normalize_spl_query,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]

BANNED_WORDS: tuple[str, ...] = (
    "epidemic",
    "epidemiolog",
    "pathogen",
    "virulen",
    "sepsis",
    "septic",
    "cytokine",
    "necro",
    "prodromal",
    "comorbid",
    "vaccin",
    "immun",
    "dendritic",
    "matzinger",
    "antigen",
    "lymphatic",
    "vascular",
    "parenchyma",
    "endocrine",
    "epithelial",
    "circulatory",
    "ribosome",
    "hematolog",
    "erythrocyte",
    "apopto",
    "symptom",
    "clinical",
    "patient",
    "contagio",
    "organ_system",
    "organ_role",
    "seir",
    "bio_rba",
    "biorba",
    "bio-0",
    "bio-a",
)


class FakeClock:
    """Deterministic monotonic clock & sleep tracker for rate-limiter tests."""

    def __init__(self, initial: float = 100.0) -> None:
        self.now: float = initial
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class TestQuotaGuard(unittest.TestCase):
    """Verify rate limiting, retry backoff, and credential sanitization."""

    def test_token_bucket_refill_and_timeout(self) -> None:
        clock = FakeClock()
        limiter = TokenBucketRateLimiter(
            rate_per_second=2.0,
            burst_capacity=3.0,
            clock_fn=clock,
            sleep_fn=clock.sleep,
        )
        self.assertEqual(limiter.acquire(3.0, timeout=1.0), 0.0)
        waited = limiter.acquire(2.0, timeout=2.0)
        self.assertAlmostEqual(waited, 1.0, places=3)

        with self.assertRaises(QuotaExceededError):
            limiter.acquire(3.0, timeout=0.2)

    def test_exponential_backoff_and_decorator_retry(self) -> None:
        clock = FakeClock()
        guard = QuotaGuard(
            rate_per_second=50.0,
            burst_capacity=50.0,
            max_retries=3,
            base_backoff_sec=0.5,
            max_backoff_sec=4.0,
            jitter_ratio=0.0,
            clock_fn=clock,
            sleep_fn=clock.sleep,
        )

        attempts = 0

        @guard.guard
        def flaky_operation() -> str:
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                raise HttpRequestError("Temporary 503", status_code=503, url="https://127.0.0.1:8089")
            return "recovered"

        result = flaky_operation()
        self.assertEqual(result, "recovered")
        self.assertEqual(attempts, 3)
        self.assertEqual(clock.slept, [0.5, 1.0])

    def test_non_retryable_4xx_fails_immediately(self) -> None:
        clock = FakeClock()
        guard = QuotaGuard(
            max_retries=3,
            jitter_ratio=0.0,
            clock_fn=clock,
            sleep_fn=clock.sleep,
        )
        calls = 0

        def unauthorized_call() -> None:
            nonlocal calls
            calls += 1
            raise HttpRequestError("Unauthorized", status_code=401, url="https://user:secret@host:8089/api")

        with self.assertRaises(HttpRequestError) as ctx:
            guard.execute(unauthorized_call)

        self.assertEqual(calls, 1)
        self.assertNotIn("secret", ctx.exception.url)
        self.assertIn("host:8089", ctx.exception.url)

    def test_retry_after_header_and_multipart_builder(self) -> None:
        guard = QuotaGuard(base_backoff_sec=0.5, max_backoff_sec=10.0, jitter_ratio=0.0)
        self.assertEqual(guard.compute_backoff(0, retry_after_header="3.5"), 3.5)
        self.assertEqual(guard.compute_backoff(0, retry_after_header="99"), 10.0)

        masked = sanitize_headers({"Authorization": "Bearer top_secret", "Accept": "application/json"})
        self.assertEqual(masked["Authorization"], MASK_PLACEHOLDER)
        self.assertEqual(masked["Accept"], "application/json")

        body, ctype = build_multipart_form_data(
            fields={"name": "rba_siem", "update": "true"},
            files={"appfile": ("rba_siem.spl", b"FAKE_SPL_BYTES", "application/gzip")},
            boundary="FixedBoundary123",
        )
        self.assertEqual(ctype, "multipart/form-data; boundary=FixedBoundary123")
        self.assertIn(b'name="name"\r\n\r\nrba_siem\r\n', body)
        self.assertIn(b'filename="rba_siem.spl"', body)
        self.assertIn(b"FAKE_SPL_BYTES", body)


class TestEnvLoader(unittest.TestCase):
    """Verify `.env` parsing and strict credential masking."""

    def test_secret_value_never_leaks_in_str_repr_or_format(self) -> None:
        raw_secret = "Sup3rS3cr3tSplunkP@ss!"
        sec = SecretValue(raw_secret)
        self.assertTrue(sec.is_set())
        self.assertEqual(sec.get_secret_value(), raw_secret)
        self.assertNotIn(raw_secret, repr(sec))
        self.assertNotIn(raw_secret, str(sec))
        self.assertNotIn(raw_secret, f"{sec:>20}")
        self.assertEqual(str(sec), MASK_PLACEHOLDER)

    def test_parse_dotenv_and_load_splunk_env_masking(self) -> None:
        raw_env = """
        # Comment line
        export SPLUNK_HOST="127.0.0.1"
        SPLUNK_MGMT_PORT=8089 # inline comment
        SPLUNK_WEB_PORT=8000
        SPLUNK_USERNAME='admin'
        SPLUNK_PASSWORD="MyUltraSecretPassword#123"
        SPLUNK_TOKEN='JwtSecretTokenXYZ987'
        SPLUNK_VERIFY_SSL=false
        SPLUNK_SOURCE_INDEX=attack_data
        """
        parsed = parse_dotenv_content(raw_env)
        self.assertEqual(parsed["SPLUNK_HOST"], "127.0.0.1")
        self.assertEqual(parsed["SPLUNK_MGMT_PORT"], "8089")
        self.assertEqual(parsed["SPLUNK_PASSWORD"], "MyUltraSecretPassword#123")
        self.assertEqual(parsed["SPLUNK_TOKEN"], "JwtSecretTokenXYZ987")
        self.assertEqual(parsed["SPLUNK_SOURCE_INDEX"], "attack_data")

        with tempfile.TemporaryDirectory() as tmp_dir:
            env_file = Path(tmp_dir) / ".env"
            env_file.write_text(raw_env, encoding="utf-8")
            cfg = load_splunk_env(env_file, include_home_env=False, include_os_environ=False)

        self.assertTrue(cfg.has_credentials())
        self.assertNotIn("MyUltraSecretPassword#123", repr(cfg))
        self.assertNotIn("JwtSecretTokenXYZ987", repr(cfg))
        safe_dict = cfg.to_safe_dict()
        self.assertEqual(safe_dict["password"], MASK_PLACEHOLDER)
        self.assertEqual(safe_dict["token"], MASK_PLACEHOLDER)

        scrubbed = mask_sensitive_text(
            "Failed auth with MyUltraSecretPassword#123 and JwtSecretTokenXYZ987",
            cfg.secrets_list(),
        )
        self.assertNotIn("MyUltraSecretPassword#123", scrubbed)
        self.assertNotIn("JwtSecretTokenXYZ987", scrubbed)


class TestSplunkClientUnit(unittest.TestCase):
    """Verify SPL query normalization and auth header construction."""

    def test_normalize_spl_query(self) -> None:
        self.assertEqual(
            normalize_spl_query("index=attack_data | head 5"),
            "search index=attack_data | head 5",
        )
        self.assertEqual(
            normalize_spl_query("| metadata type=sourcetypes index=attack_data"),
            "| metadata type=sourcetypes index=attack_data",
        )
        self.assertEqual(
            normalize_spl_query("`evaluate_all_rba_detections`"),
            "search `evaluate_all_rba_detections`",
        )

    def test_auth_header_precedence(self) -> None:
        token_cfg = SplunkEnvConfig(
            password=SecretValue("pass123"),
            token=SecretValue("jwt_abc"),
        )
        client_tok = SplunkClient(token_cfg)
        self.assertEqual(client_tok._build_auth_headers()["Authorization"], "Bearer jwt_abc")

        basic_cfg = SplunkEnvConfig(password=SecretValue("pass123"), token=SecretValue(""))
        client_basic = SplunkClient(basic_cfg)
        self.assertTrue(client_basic._build_auth_headers()["Authorization"].startswith("Basic "))

    def test_free_license_remote_block_detection(self) -> None:
        msg = (
            '{"messages":[{"type":"WARN","text":"Remote login disabled because you are using '
            'a free license which does not provide authentication."}]}'
        )
        self.assertTrue(_is_free_license_remote_block(msg))
        self.assertFalse(_is_free_license_remote_block('{"messages":[{"text":"Login failed"}]}'))


class TestSplunkAppAndPackage(unittest.TestCase):
    """Validate `splunk_app/rba_siem` CSV lookups, `.conf` syntax, XML views, and `.spl` tarball."""

    def test_multiline_conf_parser_supports_splunk_continuations(self) -> None:
        sample_conf = (
            "# Comment\n"
            "[]\n"
            "access = read : [ * ], write : [ admin ]\n\n"
            "[eval_macro]\n"
            "definition = search index=attack_data \\\n"
            "| eval risk_score = 42 \\\n"
            "| stats count by host\n"
        )
        stanzas = parse_splunk_conf(sample_conf, "test.conf")
        self.assertIn("", stanzas)
        self.assertIn("eval_macro", stanzas)
        self.assertIn("| stats count by host", stanzas["eval_macro"]["definition"])

        with self.assertRaises(AppValidationError):
            parse_splunk_conf("[unclosed_stanza\nkey = val\n", "broken.conf")

    def test_full_app_static_validation_and_lookup_schemas(self) -> None:
        report = validate_app_directory(DEFAULT_APP_DIR, require_complete_mvp=True)
        self.assertTrue(
            report.is_valid,
            msg="Splunk app validation errors:\n  - " + "\n  - ".join(report.errors),
        )

        # Verify detection_severity.csv contains RBA-001 .. RBA-012 + RBA-A01 .. RBA-A04
        severity_csv = DEFAULT_APP_DIR / "lookups" / "detection_severity.csv"
        with severity_csv.open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(list(rows[0].keys()), EXPECTED_CSV_HEADERS["detection_severity.csv"])
        rule_ids = {r["rule_id"].strip() for r in rows}
        for idx in range(1, 18):
            self.assertIn(f"RBA-{idx:03d}", rule_ids)
        for idx in range(1, 10):
            self.assertIn(f"RBA-A{idx:02d}", rule_ids)

        for row in rows:
            if row["rule_id"] != "*":
                self.assertGreater(float(row["base_severity"]), 0.0)
                self.assertGreaterEqual(float(row["impact_weight"]), 0.0)
                self.assertGreater(float(row["decay_halflife_hrs"]), 0.0)

        # Verify macros.conf key stanzas
        macros = parse_splunk_conf(
            (DEFAULT_APP_DIR / "default" / "macros.conf").read_text(encoding="utf-8"),
            "macros.conf",
        )
        for required_macro in (
            "rba_telemetry_base",
            "normalize_telemetry",
            "resolve_entity",
            "calculate_rba_score(1)",
            "evaluate_all_rba_detections",
        ):
            self.assertIn(required_macro, macros, f"Missing required macro [{required_macro}]")

        saved = parse_splunk_conf(
            (DEFAULT_APP_DIR / "default" / "savedsearches.conf").read_text(encoding="utf-8"),
            "savedsearches.conf",
        )
        self.assertGreaterEqual(len(saved), 21, "Expected >=21 saved searches")

    def test_build_spl_tarball_structure_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_spl = Path(tmp_dir) / "rba_siem.spl"
            built_path, report = build_spl_package(DEFAULT_APP_DIR, out_spl)
            self.assertTrue(built_path.is_file())
            self.assertTrue(report.is_valid)

            with tarfile.open(built_path, mode="r:gz") as tar:
                members = tar.getmembers()
                names = [m.name for m in members]
                self.assertIn("rba_siem", names)
                self.assertIn("rba_siem/default/app.conf", names)
                self.assertIn("rba_siem/default/macros.conf", names)
                self.assertIn("rba_siem/default/savedsearches.conf", names)
                self.assertIn("rba_siem/lookups/detection_severity.csv", names)
                self.assertIn("rba_siem/default/data/ui/nav/default.xml", names)

                for member in members:
                    self.assertNotIn("\\", member.name)
                    self.assertTrue(
                        member.name == "rba_siem" or member.name.startswith("rba_siem/")
                    )
                    if member.isdir():
                        self.assertEqual(member.mode, 0o755)
                    elif member.isfile():
                        self.assertIn(member.mode, (0o644, 0o755))

                    if member.isfile() and member.name.endswith((".conf", ".csv", ".xml", ".meta")):
                        extracted = tar.extractfile(member)
                        assert extracted is not None
                        raw = extracted.read()
                        self.assertNotIn(b"\r\n", raw, f"CRLF found in archived {member.name}")

            # Verify dataset-agnostic source_index_expr embeds rba_siem/local/macros.conf
            custom_spl = Path(tmp_dir) / "rba_siem_custom.spl"
            build_spl_package(
                DEFAULT_APP_DIR,
                custom_spl,
                source_index_expr="index=windows OR index=security",
            )
            with tarfile.open(custom_spl, mode="r:gz") as tar:
                local_member = tar.extractfile("rba_siem/local/macros.conf")
                assert local_member is not None
                local_text = local_member.read().decode("utf-8")
                self.assertIn("[rba_telemetry_base]", local_text)
                self.assertIn("definition = index=windows OR index=security", local_text)


class TestSimpleXmlDrilldownWiring(unittest.TestCase):
    """Verify SimpleXML drilldown token wiring across all 7 SOC dashboards."""

    VIEWS_DIR: Path = DEFAULT_APP_DIR / "default" / "data" / "ui" / "views"

    def _collect_view_form_tokens(self) -> dict[str, set[str]]:
        """Map each view name to valid `form.<token>` query parameter keys."""
        view_tokens: dict[str, set[str]] = {}
        for xml_path in sorted(self.VIEWS_DIR.glob("*.xml")):
            root = ET.fromstring(xml_path.read_text(encoding="utf-8"))
            tokens: set[str] = set()
            for inp in root.findall(".//fieldset/input"):
                tok = (inp.get("token") or "").strip()
                if not tok:
                    continue
                tokens.add(tok)
                if (inp.get("type") or "").strip() == "time":
                    tokens.add(f"{tok}.earliest")
                    tokens.add(f"{tok}.latest")
            view_tokens[xml_path.stem] = tokens
        return view_tokens

    def test_bubble_chart_drilldown_resolves_entity_not_metric_column(self) -> None:
        scc_xml = (self.VIEWS_DIR / "soc_command_center.xml").read_text(encoding="utf-8")
        root = ET.fromstring(scc_xml)

        bubble_panel: ET.Element | None = None
        for panel in root.findall(".//panel"):
            title_el = panel.find("title")
            if title_el is not None and "Signal Fidelity vs. Impact Severity Bubble Chart" in (
                title_el.text or ""
            ):
                bubble_panel = panel
                break

        self.assertIsNotNone(bubble_panel, "Bubble chart panel missing in soc_command_center.xml")
        assert bubble_panel is not None

        chart_el = bubble_panel.find("chart")
        self.assertIsNotNone(chart_el)
        assert chart_el is not None

        options = {
            (opt.get("name") or ""): (opt.text or "").strip()
            for opt in chart_el.findall("option")
        }
        self.assertEqual(options.get("charting.chart"), "bubble")
        self.assertEqual(options.get("charting.drilldown"), "all")

        drilldown = chart_el.find("drilldown")
        self.assertIsNotNone(drilldown, "Bubble chart missing <drilldown> block")
        assert drilldown is not None

        eval_el = drilldown.find("eval[@token='clicked_entity']")
        self.assertIsNotNone(
            eval_el,
            "Bubble chart <drilldown> must compute defensive <eval token='clicked_entity'>",
        )
        assert eval_el is not None
        eval_expr = (eval_el.text or "").strip()
        self.assertIn("'row.risk_object'", eval_expr)
        self.assertIn("'click.value'", eval_expr)
        for metric_col in ("Base_Severity", "Net_Impact", "Escalated_Risk_Bubble"):
            self.assertIn(metric_col, eval_expr)

        link_el = drilldown.find("link")
        self.assertIsNotNone(link_el, "Bubble chart <drilldown> missing <link>")
        assert link_el is not None
        link_href = (link_el.text or "").strip()

        # Regression check: raw $click.name2$ in 4-col bubble charts resolves to "Net_Impact"
        self.assertNotIn("form.entity_filter=$click.name2", link_href)
        self.assertNotIn("selected_entity=$click.name2", link_href)
        self.assertIn("/app/rba_siem/entity_risk_queue?", link_href)
        self.assertIn("form.entity_filter=$clicked_entity|u$", link_href)
        self.assertIn("selected_entity=$clicked_entity|u$", link_href)
        self.assertIn("form.telemetry_mode=$telemetry_mode|u$", link_href)
        self.assertIn("form.time_range.earliest=$time_range.earliest|u$", link_href)
        self.assertIn("form.time_range.latest=$time_range.latest|u$", link_href)

    def test_entity_risk_queue_entity_filter_change_handler_syncs_selected_entity(self) -> None:
        erq_xml = (self.VIEWS_DIR / "entity_risk_queue.xml").read_text(encoding="utf-8")
        root = ET.fromstring(erq_xml)

        entity_input = root.find(".//fieldset/input[@token='entity_filter']")
        self.assertIsNotNone(entity_input, "entity_filter input missing in entity_risk_queue.xml")
        assert entity_input is not None
        self.assertEqual(entity_input.get("type"), "text")

        change_el = entity_input.find("change")
        self.assertIsNotNone(
            change_el,
            "entity_filter input must define <change> to sync selected_entity on URL/form changes",
        )
        assert change_el is not None

        conditions = change_el.findall("condition")
        self.assertGreaterEqual(len(conditions), 2)

        unset_Conditions = [
            c for c in conditions if c.find("unset[@token='selected_entity']") is not None
        ]
        set_conditions = [
            c for c in conditions if c.find("set[@token='selected_entity']") is not None
        ]
        self.assertGreaterEqual(len(unset_Conditions), 1)
        self.assertEqual(len(set_conditions), 1)
        set_el = set_conditions[0].find("set[@token='selected_entity']")
        assert set_el is not None
        self.assertEqual((set_el.text or "").strip(), "$value$")

    def test_all_seven_views_cross_dashboard_drilldown_links_and_row_tokens(self) -> None:
        view_tokens = self._collect_view_form_tokens()
        self.assertEqual(
            set(view_tokens.keys()),
            {
                "soc_command_center",
                "entity_risk_queue",
                "risk_event_timeline",
                "triage_queue",
                "mitre_killchain_matrix",
                "detection_quality",
                "platform_health",
            },
        )

        builtin_views = {"search", "reports"}
        row_token_re = re.compile(r"(?:\$row\.([^$|]+)(?:\|[a-z]+)?\$|'row\.([^']+)')")

        for xml_path in sorted(self.VIEWS_DIR.glob("*.xml")):
            root = ET.fromstring(xml_path.read_text(encoding="utf-8"))

            # Verify every <drilldown><link> targets a valid view and valid form.<token> inputs
            for link_el in root.findall(".//drilldown//link"):
                href = (link_el.text or "").strip()
                self.assertTrue(href.startswith("/app/rba_siem/"), f"{xml_path.name}: bad link {href}")
                parsed = urllib.parse.urlsplit(href)
                target_view = parsed.path.rsplit("/", 1)[-1]
                self.assertTrue(
                    target_view in view_tokens or target_view in builtin_views,
                    f"{xml_path.name}: unknown drilldown target view '{target_view}'",
                )
                qs_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
                if target_view in view_tokens:
                    allowed_form_keys = view_tokens[target_view]
                    for key, val in qs_pairs:
                        self.assertTrue(val.strip() != "", f"{xml_path.name}: empty param {key}")
                        if key.startswith("form."):
                            bare_tok = key[len("form.") :]
                            self.assertIn(
                                bare_tok,
                                allowed_form_keys,
                                f"{xml_path.name}: '{key}' not defined as <input> in {target_view}.xml",
                            )

            # Verify every table <drilldown> $row.<field>$ / 'row.<field>' exists in query text
            for table_el in root.findall(".//table"):
                dd_el = table_el.find("drilldown")
                q_el = table_el.find("./search/query")
                if dd_el is None or q_el is None:
                    continue
                query_text = q_el.text or ""
                dd_serialized = ET.tostring(dd_el, encoding="unicode")
                for m in row_token_re.finditer(dd_serialized):
                    col_name = (m.group(1) or m.group(2) or "").strip()
                    self.assertIn(
                        col_name,
                        query_text,
                        f"{xml_path.name}: table drilldown references missing column '{col_name}'",
                    )


class TestZeroBannedTerminology(unittest.TestCase):
    """Enforce strict zero banned/medical terminology across all project files."""

    def test_zero_medical_terminology_across_repo(self) -> None:
        pattern = re.compile("|".join(re.escape(w) for w in BANNED_WORDS), re.IGNORECASE)
        allowed_extensions = {".conf", ".csv", ".xml", ".yml", ".py", ".md", ".json"}
        violations: list[str] = []

        for p in PROJECT_ROOT.rglob("*"):
            if not p.is_file() or p.suffix.lower() not in allowed_extensions:
                continue

            rel_str = str(p.relative_to(PROJECT_ROOT)).replace("\\", "/")

            # Skip agent internals, git, caches, test definition itself, and legacy directory pending deletion
            if (
                rel_str.startswith(".agent/")
                or rel_str.startswith(".git/")
                or "/__pycache__/" in rel_str
                or rel_str == "tests/test_rba_mvp.py"
                or rel_str.startswith("splunk_app/bio_rba_siem/")
                or rel_str == "tests/test_bio_rba_mvp.py"
            ):
                continue

            try:
                content = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            matches = pattern.findall(content)
            if matches:
                sample_matches = sorted(set(m.lower() for m in matches))[:5]
                violations.append(f"{rel_str}: found {sample_matches}")

        self.assertEqual(
            violations,
            [],
            msg="Banned terminology found in repository files:\n  - " + "\n  - ".join(violations),
        )


if __name__ == "__main__":
    unittest.main()
