# SOP: Splunk Docker Deployment & Free-License NAT Handling

## Context & Root Cause
When running `splunk/splunk:latest` on Docker Desktop (Windows/macOS) under the **Splunk Free License**, port-forwarded management calls from the host (`https://127.0.0.1:8089`) arrive inside the container from the Docker NAT gateway IP rather than `127.0.0.1`. Splunk Free rejects non-loopback REST calls with:
> `HTTP 401: Remote login disabled because you are using a free license which does not provide authentication.`

## Standard Operating Procedure
1. **Never weaken `server.conf` (`allowRemoteLogin=always`)** on the target Splunk instance.
2. `execution/utils/splunk_client.py` automatically detects this exact `HTTP 401` Free-License NAT response via `_is_free_license_remote_block()`, locates the local Splunk container publishing `mgmt_port`, and switches to `_docker_loopback_request()` (stdin-piped JSON relay over `/opt/splunk/bin/python3` hitting true container loopback `https://127.0.0.1:8089` with zero secrets on CLI arguments).
3. Enterprise/Trial licenses continue using standard TLS Basic/Bearer REST authentication over `QuotaGuard`.
4. **TLS Context Hardening**: When `verify_ssl=False`, construct `ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)` directly (`CERT_NONE`) rather than `ssl.create_default_context()` so stale host `SSL_CERT_FILE` paths after OS restarts never raise `FileNotFoundError`.
5. **Dataset-Agnostic Source Index**: Override `[rba_telemetry_base]` via `--source-index <index_or_spl>` or `SPLUNK_SOURCE_INDEX` in `.env` (`local/macros.conf`), never by hardcoding index names inside saved searches or views.
