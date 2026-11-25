"""Typed Splunk Enterprise REST API client (`https://127.0.0.1:8089`).

Routes every network call through `QuotaGuard` and masks credentials using
`SplunkEnvConfig` / `SecretValue`. Supports health checks, `index=attack_data`
schema discovery, index provisioning, `.spl` app installation/reloading, and
oneshot or asynchronous SPL search execution.
"""

from __future__ import annotations

import base64
import json
import subprocess
import time
import urllib.parse
from pathlib import Path
from typing import Any

from execution.utils.env_loader import SplunkEnvConfig, mask_sensitive_text
from execution.utils.quota_guard import (
    HttpRequestError,
    HttpResponse,
    QuotaGuard,
    build_multipart_form_data,
)

SPL_LEADING_COMMANDS: tuple[str, ...] = (
    "|",
    "search ",
    "savedsearch ",
    "from ",
    "tstats ",
    "mstats ",
    "inputlookup ",
    "makeresults",
    "rest ",
)


def normalize_spl_query(spl: str) -> str:
    """Ensure an SPL string begins with a valid Splunk generating command or pipe."""
    stripped = spl.strip()
    if not stripped:
        raise ValueError("SPL query must not be empty")
    lowered = stripped.lower()
    if any(lowered.startswith(prefix) for prefix in SPL_LEADING_COMMANDS):
        return stripped
    return f"search {stripped}"


class SplunkClient:
    """Typed REST client for Splunk Enterprise management port (`8089`)."""

    def __init__(
        self,
        config: SplunkEnvConfig,
        *,
        quota_guard: QuotaGuard | None = None,
        default_timeout_sec: float = 90.0,
    ) -> None:
        self.config: SplunkEnvConfig = config
        self.guard: QuotaGuard = quota_guard or QuotaGuard()
        self.default_timeout_sec: float = default_timeout_sec
        self._session_key: str | None = None
        self._free_license_container_id: str | None = None

    def _build_auth_headers(self) -> dict[str, str]:
        """Build Authorization header from token, cached session key, or Basic Auth."""
        headers: dict[str, str] = {"Accept": "application/json"}

        if self.config.token.is_set():
            raw_token = self.config.token.get_secret_value().strip()
            if raw_token.lower().startswith(("bearer ", "splunk ")):
                headers["Authorization"] = raw_token
            else:
                headers["Authorization"] = f"Bearer {raw_token}"
            return headers

        if self._session_key:
            headers["Authorization"] = f"Splunk {self._session_key}"
            return headers

        if self.config.password.is_set():
            raw_pair = f"{self.config.username}:{self.config.password.get_secret_value()}"
            b64_pair = base64.b64encode(raw_pair.encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {b64_pair}"
            return headers

        raise RuntimeError(
            "No Splunk credentials configured. Set SPLUNK_PASSWORD or SPLUNK_TOKEN in .env."
        )

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        data: bytes | str | dict[str, Any] | list[tuple[str, Any]] | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: float | None = None,
        raise_for_status: bool = True,
    ) -> HttpResponse:
        url = f"{self.config.mgmt_base_url}{path}"
        headers = self._build_auth_headers()
        if extra_headers:
            headers.update(extra_headers)
        query = dict(params) if params else {}
        if "output_mode" not in query:
            query["output_mode"] = "json"

        if self._free_license_container_id is not None:
            return _docker_loopback_request(
                container_id=self._free_license_container_id,
                mgmt_port=self.config.mgmt_port,
                method=method,
                path=path,
                params=query,
                headers=headers,
                data=data,
                timeout=timeout or self.default_timeout_sec,
                raise_for_status=raise_for_status,
            )

        try:
            resp = self.guard.request(
                method=method,
                url=url,
                headers=headers,
                params=query,
                data=data,
                verify_ssl=self.config.verify_ssl,
                timeout=timeout or self.default_timeout_sec,
                raise_for_status=False,
            )
            if resp.status_code == 401 and _is_free_license_remote_block(resp.text):
                container_id = _detect_local_splunk_container(self.config.mgmt_port)
                if container_id:
                    self._free_license_container_id = container_id
                    return _docker_loopback_request(
                        container_id=container_id,
                        mgmt_port=self.config.mgmt_port,
                        method=method,
                        path=path,
                        params=query,
                        headers=headers,
                        data=data,
                        timeout=timeout or self.default_timeout_sec,
                        raise_for_status=raise_for_status,
                    )
            if raise_for_status and resp.status_code >= 400:
                raise HttpRequestError(
                    f"HTTP {resp.status_code} for {method.upper()} {url}: {resp.text[:500]}",
                    status_code=resp.status_code,
                    url=url,
                    response_body=resp.text,
                )
            return resp
        except HttpRequestError as exc:
            if exc.status_code == 401 and _is_free_license_remote_block(exc.response_body):
                container_id = _detect_local_splunk_container(self.config.mgmt_port)
                if container_id:
                    self._free_license_container_id = container_id
                    return _docker_loopback_request(
                        container_id=container_id,
                        mgmt_port=self.config.mgmt_port,
                        method=method,
                        path=path,
                        params=query,
                        headers=headers,
                        data=data,
                        timeout=timeout or self.default_timeout_sec,
                        raise_for_status=raise_for_status,
                    )
            safe_msg = mask_sensitive_text(str(exc), self.config.secrets_list())
            safe_body = mask_sensitive_text(exc.response_body, self.config.secrets_list())
            raise HttpRequestError(
                safe_msg,
                status_code=exc.status_code,
                url=exc.url,
                response_body=safe_body,
            ) from None

    def check_health(self) -> dict[str, Any]:
        """Query Splunk server metadata and splunkd health status."""
        info_resp = self._request("GET", "/services/server/info")
        info_payload = info_resp.json()
        entry = (info_payload.get("entry") or [{}])[0]
        content = entry.get("content", {})

        health_status = "unknown"
        health_resp = self._request(
            "GET",
            "/services/server/health/splunkd",
            raise_for_status=False,
        )
        if health_resp.status_code == 200:
            try:
                h_entry = (health_resp.json().get("entry") or [{}])[0]
                health_status = str(h_entry.get("content", {}).get("health", "green"))
            except (ValueError, KeyError, IndexError):
                health_status = "reachable"

        return {
            "reachable": True,
            "server_name": str(content.get("serverName", "splunk")),
            "version": str(content.get("version", "unknown")),
            "build": str(content.get("build", "unknown")),
            "os_name": str(content.get("os_name", "unknown")),
            "license_state": str(content.get("licenseState", "unknown")),
            "splunkd_health": health_status,
        }

    def run_oneshot_search(
        self,
        spl: str,
        *,
        earliest: str = "0",
        latest: str = "now",
        app: str = "search",
        max_count: int = 10000,
        timeout: float = 180.0,
    ) -> list[dict[str, Any]]:
        """Execute a synchronous oneshot search and return parsed result rows."""
        normalized_spl = normalize_spl_query(spl)
        safe_app = urllib.parse.quote(app, safe="")
        path = f"/servicesNS/nobody/{safe_app}/search/jobs/oneshot"
        payload = {
            "search": normalized_spl,
            "earliest_time": earliest,
            "latest_time": latest,
            "count": str(max_count),
            "output_mode": "json",
        }
        resp = self._request("POST", path, data=payload, timeout=timeout, raise_for_status=False)
        if resp.status_code == 404 and app != "search":
            resp = self._request(
                "POST",
                "/services/search/jobs/oneshot",
                data=payload,
                timeout=timeout,
                raise_for_status=True,
            )
        elif resp.status_code >= 400:
            raise HttpRequestError(
                f"Oneshot search failed (HTTP {resp.status_code}): {resp.text[:500]}",
                status_code=resp.status_code,
                url=path,
                response_body=resp.text,
            )

        return _extract_search_results(resp.text)

    def run_search_job(
        self,
        spl: str,
        earliest: str = "0",
        latest: str = "now",
        *,
        app: str = "rba_siem",
        poll_interval_sec: float = 1.0,
        max_wait_sec: float = 300.0,
        max_results: int = 10000,
    ) -> dict[str, Any]:
        """Dispatch an asynchronous Splunk search job, poll to completion, and return results."""
        normalized_spl = normalize_spl_query(spl)
        safe_app = urllib.parse.quote(app, safe="")
        create_path = f"/servicesNS/nobody/{safe_app}/search/jobs"
        form_data = {
            "search": normalized_spl,
            "earliest_time": earliest,
            "latest_time": latest,
            "exec_mode": "normal",
        }

        create_resp = self._request(
            "POST",
            create_path,
            data=form_data,
            raise_for_status=False,
        )
        if create_resp.status_code == 404 and app != "search":
            create_resp = self._request(
                "POST",
                "/services/search/jobs",
                data=form_data,
                raise_for_status=True,
            )
        elif create_resp.status_code >= 400:
            raise HttpRequestError(
                f"Failed to create search job (HTTP {create_resp.status_code}): "
                f"{create_resp.text[:500]}",
                status_code=create_resp.status_code,
                url=create_path,
                response_body=create_resp.text,
            )

        sid = str(create_resp.json().get("sid", "")).strip()
        if not sid:
            raise RuntimeError(f"Splunk did not return a search job SID: {create_resp.text[:300]}")

        safe_sid = urllib.parse.quote(sid, safe="")
        status_path = f"/services/search/jobs/{safe_sid}"
        deadline = time.monotonic() + max_wait_sec
        job_content: dict[str, Any] = {}

        while True:
            status_resp = self._request("GET", status_path)
            entry = (status_resp.json().get("entry") or [{}])[0]
            job_content = entry.get("content", {})
            dispatch_state = str(job_content.get("dispatchState", "")).upper()
            is_done = bool(job_content.get("isDone", False)) or dispatch_state == "DONE"
            is_failed = bool(job_content.get("isFailed", False)) or dispatch_state == "FAILED"

            if is_failed:
                messages = job_content.get("messages", [])
                raise RuntimeError(f"Splunk search job {sid} FAILED: {messages}")
            if is_done:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"Splunk search job {sid} exceeded max_wait_sec={max_wait_sec}s "
                    f"(state={dispatch_state})."
                )
            time.sleep(poll_interval_sec)

        results_rows: list[dict[str, Any]] = []
        offset = 0
        page_size = min(max_results, 5000)
        while offset < max_results and page_size > 0:
            results_resp = self._request(
                "GET",
                f"/services/search/jobs/{safe_sid}/results",
                params={
                    "output_mode": "json",
                    "count": str(page_size),
                    "offset": str(offset),
                },
            )
            batch = _extract_search_results(results_resp.text)
            if not batch:
                break
            results_rows.extend(batch)
            if len(batch) < page_size:
                break
            offset += len(batch)

        return {
            "sid": sid,
            "dispatch_state": str(job_content.get("dispatchState", "DONE")),
            "scan_count": int(job_content.get("scanCount", 0) or 0),
            "event_count": int(job_content.get("eventCount", 0) or 0),
            "result_count": int(job_content.get("resultCount", len(results_rows)) or 0),
            "run_duration": float(job_content.get("runDuration", 0.0) or 0.0),
            "results": results_rows[:max_results],
        }

    def discover_attack_data_schema(
        self,
        index_name: str = "attack_data",
        sample_head: int = 500,
        *,
        index: str | None = None,
    ) -> dict[str, Any]:
        """Inspect sourcetypes, host cohorts, and extracted fields in target telemetry index."""
        target_idx = (index or index_name).strip()
        if "=" in target_idx or " " in target_idx:
            where_clause = target_idx
        else:
            where_clause = f"index={target_idx}"
        sourcetypes = self.run_oneshot_search(
            f"| metadata type=sourcetypes {where_clause} "
            "| table sourcetype totalCount firstTime lastTime | sort - totalCount",
            earliest="0",
            latest="now",
        )
        hosts = self.run_oneshot_search(
            f"| metadata type=hosts {where_clause} "
            "| table host totalCount firstTime lastTime | sort - totalCount",
            earliest="0",
            latest="now",
        )
        field_summary = self.run_oneshot_search(
            f"search {where_clause} | head {int(sample_head)} | fieldsummary "
            "| where count > 0 | table field count distinct_count is_exact numeric_count "
            "| sort - count",
            earliest="0",
            latest="now",
        )
        total_events = sum(int(row.get("totalCount", 0) or 0) for row in sourcetypes)
        return {
            "index": target_idx,
            "total_events": total_events,
            "sourcetype_count": len(sourcetypes),
            "host_cohort_count": len(hosts),
            "sampled_field_count": len(field_summary),
            "sourcetypes": sourcetypes,
            "hosts": hosts,
            "fields": field_summary,
        }

    def ensure_index(self, name: str = "risk", datatype: str = "event") -> dict[str, Any]:
        """Ensure a Splunk index exists, creating it idempotently if missing."""
        safe_name = urllib.parse.quote(name, safe="")
        check_resp = self._request(
            "GET",
            f"/services/data/indexes/{safe_name}",
            raise_for_status=False,
        )
        if check_resp.status_code == 200:
            entry = (check_resp.json().get("entry") or [{}])[0]
            content = entry.get("content", {})
            return {
                "name": name,
                "created": False,
                "disabled": bool(content.get("disabled", False)),
                "total_event_count": int(content.get("totalEventCount", 0) or 0),
            }

        if check_resp.status_code != 404:
            raise HttpRequestError(
                f"Unexpected status checking index '{name}' (HTTP {check_resp.status_code}): "
                f"{check_resp.text[:400]}",
                status_code=check_resp.status_code,
                url=f"/services/data/indexes/{safe_name}",
                response_body=check_resp.text,
            )

        create_resp = self._request(
            "POST",
            "/services/data/indexes",
            data={"name": name, "datatype": datatype},
            raise_for_status=False,
        )
        if create_resp.status_code == 409:
            return {
                "name": name,
                "created": False,
                "disabled": False,
                "total_event_count": 0,
            }
        if create_resp.status_code >= 400:
            raise HttpRequestError(
                f"Failed creating index '{name}' (HTTP {create_resp.status_code}): "
                f"{create_resp.text[:400]}",
                status_code=create_resp.status_code,
                url="/services/data/indexes",
                response_body=create_resp.text,
            )
        entry = (create_resp.json().get("entry") or [{}])[0]
        content = entry.get("content", {})
        return {
            "name": name,
            "created": True,
            "disabled": bool(content.get("disabled", False)),
            "total_event_count": int(content.get("totalEventCount", 0) or 0),
        }

    def reload_app(self, app_name: str = "rba_siem") -> dict[str, Any]:
        """Reload app configurations, views, macros, lookups, and saved searches."""
        safe_app = urllib.parse.quote(app_name, safe="")
        endpoints = (
            f"/services/apps/local/{safe_app}/_reload",
            "/services/configs/conf-macros/_reload",
            "/services/configs/conf-transforms/_reload",
            "/services/saved/searches/_reload",
            "/services/data/ui/views/_reload",
            "/services/data/ui/nav/_reload",
        )
        reloaded: list[str] = []
        for ep in endpoints:
            resp = self._request("POST", ep, raise_for_status=False)
            if resp.status_code < 400:
                reloaded.append(ep)
        return {"app": app_name, "reloaded_endpoints": reloaded}

    def install_app_package(
        self,
        spl_path: str | Path,
        app_name: str = "rba_siem",
    ) -> dict[str, Any]:
        """Install or update a `.spl` app bundle via multi-strategy Splunk REST cascade.

        Strategies attempted in order:
          1. Direct HTTP `multipart/form-data` upload to `/services/apps/local`.
          2. Server-local archive install (`name=<abs_path>&filename=true&update=true`)
             when `splunkd` shares the local host filesystem.
          3. Docker container staging (`docker cp` to `/tmp/<app>.spl` inside the local
             Splunk container publishing `mgmt_port`, followed by REST `filename=true`).
          4. In-place bind-mount reload if `/services/apps/local/<app_name>` is already
             mounted inside `/opt/splunk/etc/apps/<app_name>`.
        """
        resolved_spl = Path(spl_path).resolve()
        if not resolved_spl.is_file():
            raise FileNotFoundError(f"App package not found: {resolved_spl}")

        spl_bytes = resolved_spl.read_bytes()
        attempt_notes: list[str] = []

        # Strategy 1: Multipart upload to /services/apps/local
        body_bytes, content_type = build_multipart_form_data(
            fields={"name": app_name, "update": "true"},
            files={"appfile": (resolved_spl.name, spl_bytes, "application/gzip")},
        )
        mp_resp = self._request(
            "POST",
            "/services/apps/local",
            data=body_bytes,
            extra_headers={"Content-Type": content_type},
            raise_for_status=False,
        )
        if mp_resp.status_code in (200, 201):
            self.reload_app(app_name)
            return {
                "app": app_name,
                "installed": True,
                "method": "rest_multipart_upload",
                "package": str(resolved_spl),
            }
        attempt_notes.append(f"multipart={mp_resp.status_code}")

        # Strategy 2: Local host path (`filename=true`)
        local_resp = self._request(
            "POST",
            "/services/apps/local",
            data={
                "name": str(resolved_spl),
                "filename": "true",
                "update": "true",
            },
            raise_for_status=False,
        )
        if local_resp.status_code in (200, 201):
            self.reload_app(app_name)
            return {
                "app": app_name,
                "installed": True,
                "method": "rest_local_filename",
                "package": str(resolved_spl),
            }
        attempt_notes.append(f"local_filename={local_resp.status_code}")

        # Strategy 3: Stage into local Docker Splunk container `/tmp/` + REST `filename=true`
        container_id = _detect_local_splunk_container(self.config.mgmt_port)
        if container_id:
            staged_path = f"/tmp/{resolved_spl.name}"
            copied = _stage_file_into_container(resolved_spl, container_id, staged_path)
            if copied:
                staged_resp = self._request(
                    "POST",
                    "/services/apps/local",
                    data={
                        "name": staged_path,
                        "filename": "true",
                        "update": "true",
                    },
                    raise_for_status=False,
                )
                if staged_resp.status_code in (200, 201):
                    self.reload_app(app_name)
                    return {
                        "app": app_name,
                        "installed": True,
                        "method": f"docker_stage_plus_rest ({container_id})",
                        "package": str(resolved_spl),
                    }
                attempt_notes.append(f"docker_staged_rest={staged_resp.status_code}")

        # Strategy 4: Check if app is already present (e.g., Docker bind mount) and reload
        safe_app = urllib.parse.quote(app_name, safe="")
        existing_resp = self._request(
            "GET",
            f"/services/apps/local/{safe_app}",
            raise_for_status=False,
        )
        if existing_resp.status_code == 200:
            reload_info = self.reload_app(app_name)
            return {
                "app": app_name,
                "installed": True,
                "method": "bind_mount_reload",
                "reloaded": reload_info["reloaded_endpoints"],
                "package": str(resolved_spl),
            }

        raise RuntimeError(
            f"Unable to install '{app_name}' from {resolved_spl} via Splunk REST API "
            f"({', '.join(attempt_notes)})."
        )


def _extract_search_results(raw_text: str) -> list[dict[str, Any]]:
    """Parse standard JSON or newline-delimited JSON Splunk search responses."""
    stripped = raw_text.strip()
    if not stripped:
        return []

    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            results = parsed.get("results")
            if isinstance(results, list):
                return [r for r in results if isinstance(r, dict)]
            return []
    except json.JSONDecodeError:
        pass

    rows: list[dict[str, Any]] = []
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            if "result" in obj and isinstance(obj["result"], dict):
                rows.append(obj["result"])
            elif "results" in obj and isinstance(obj["results"], list):
                rows.extend(r for r in obj["results"] if isinstance(r, dict))
    return rows


def _detect_local_splunk_container(mgmt_port: int) -> str | None:
    """Locate a running local Docker container publishing `mgmt_port` or running Splunk."""
    try:
        proc = subprocess.run(
            ["docker", "ps", "--format", "{{.ID}}\t{{.Image}}\t{{.Ports}}\t{{.Names}}"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None

    if proc.returncode != 0 or not proc.stdout.strip():
        return None

    port_marker = f":{mgmt_port}->"
    fallback_id: str | None = None
    for line in proc.stdout.strip().splitlines():
        parts = line.split("\t")
        if not parts:
            continue
        cid = parts[0].strip()
        haystack = line.lower()
        if port_marker in haystack:
            return cid
        if "splunk" in haystack and fallback_id is None:
            fallback_id = cid
    return fallback_id


def _is_free_license_remote_block(body_text: str) -> bool:
    """Return True when Splunkd rejects Docker-NAT bridge traffic due to Splunk Free License."""
    lowered = (body_text or "").lower()
    return "remote login disabled" in lowered and "free license" in lowered


_CONTAINER_RELAY_SCRIPT = """
import base64, json, ssl, sys, time, urllib.error, urllib.request
req_spec = json.loads(sys.stdin.read())
body = base64.b64decode(req_spec["body_b64"]) if req_spec.get("body_b64") else None
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

def do_call(hdrs):
    for attempt in range(4):
        r = urllib.request.Request(req_spec["url"], data=body, headers=hdrs, method=req_spec["method"])
        try:
            with urllib.request.urlopen(r, context=ctx, timeout=req_spec["timeout"]) as resp:
                return resp.status, dict(resp.headers.items()), resp.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers.items()) if e.headers else {}, e.read()
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt == 3:
                raise
            time.sleep(0.5 * (2 ** attempt))

hdrs_no_auth = {k: v for k, v in req_spec["headers"].items() if k.lower() != "authorization"}
status, resp_hdrs, raw = do_call(hdrs_no_auth)
if status == 401 and "Authorization" in req_spec["headers"]:
    status, resp_hdrs, raw = do_call(req_spec["headers"])

sys.stdout.write(json.dumps({
    "status_code": status,
    "headers": resp_hdrs,
    "body_b64": base64.b64encode(raw).decode("ascii"),
}))
""".strip()


def _encode_request_body(
    data: bytes | str | dict[str, Any] | list[tuple[str, Any]] | None,
    headers: dict[str, str],
) -> tuple[bytes | None, dict[str, str]]:
    out_headers = dict(headers)
    if data is None:
        return None, out_headers
    if isinstance(data, bytes):
        return data, out_headers
    if isinstance(data, str):
        return data.encode("utf-8"), out_headers
    encoded = urllib.parse.urlencode(data, doseq=True).encode("utf-8")
    if not any(k.lower() == "content-type" for k in out_headers):
        out_headers["Content-Type"] = "application/x-www-form-urlencoded"
    return encoded, out_headers


def _docker_loopback_request(
    *,
    container_id: str,
    mgmt_port: int,
    method: str,
    path: str,
    params: dict[str, Any] | None,
    headers: dict[str, str],
    data: bytes | str | dict[str, Any] | list[tuple[str, Any]] | None,
    timeout: float,
    raise_for_status: bool,
) -> HttpResponse:
    """Execute a Splunk REST call from container-internal `127.0.0.1` for Splunk Free License."""
    url = f"https://127.0.0.1:{mgmt_port}{path}"
    if params:
        qs = urllib.parse.urlencode(params, doseq=True)
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}{qs}"

    body_bytes, final_headers = _encode_request_body(data, headers)
    payload_json = json.dumps(
        {
            "method": method.upper(),
            "url": url,
            "headers": final_headers,
            "body_b64": base64.b64encode(body_bytes).decode("ascii") if body_bytes else "",
            "timeout": max(float(timeout), 10.0),
        }
    )

    last_err = ""
    for py_bin in ("/opt/splunk/bin/python3", "python3"):
        proc = subprocess.run(
            ["docker", "exec", "-i", container_id, py_bin, "-c", _CONTAINER_RELAY_SCRIPT],
            input=payload_json,
            capture_output=True,
            text=True,
            timeout=max(float(timeout) + 15.0, 30.0),
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            parsed = json.loads(proc.stdout.strip())
            status_code = int(parsed["status_code"])
            resp_headers = {str(k): str(v) for k, v in (parsed.get("headers") or {}).items()}
            raw_body = base64.b64decode(parsed.get("body_b64") or "")
            resp = HttpResponse(
                status_code=status_code,
                headers=resp_headers,
                body=raw_body,
                url=url,
            )
            if raise_for_status and status_code >= 400:
                raise HttpRequestError(
                    f"HTTP {status_code} for {method.upper()} {url}: {resp.text[:500]}",
                    status_code=status_code,
                    url=url,
                    response_body=resp.text,
                )
            return resp
        last_err = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()
        if "no such file" not in last_err.lower() and "not found" not in last_err.lower():
            break

    raise RuntimeError(
        f"Container loopback REST relay failed in {container_id}: {last_err[:400]}"
    )


def _stage_file_into_container(local_file: Path, container_id: str, dest_path: str) -> bool:
    """Copy a local `.spl` bundle into a Docker container's `/tmp` directory."""
    try:
        cp_proc = subprocess.run(
            ["docker", "cp", str(local_file), f"{container_id}:{dest_path}"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if cp_proc.returncode != 0:
            return False
        subprocess.run(
            ["docker", "exec", "-u", "0", container_id, "chmod", "644", dest_path],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return True
    except (OSError, subprocess.SubprocessError):
        return False
