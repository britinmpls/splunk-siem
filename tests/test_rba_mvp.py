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
