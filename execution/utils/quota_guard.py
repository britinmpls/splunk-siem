"""Token-bucket rate limiter and exponential-backoff HTTP guard.

Provides zero-dependency HTTP execution via Python's standard library (`urllib` + `ssl`),
with optional `requests` support when installed. All outbound API and Splunk REST requests
must pass through `QuotaGuard` per the Senior Engineer Protocol.
"""

from __future__ import annotations

import functools
import json
import random
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Literal, Mapping, TypeVar

try:
    import requests as _requests_lib
    import urllib3 as _urllib3_lib

    HAS_REQUESTS = True
except ImportError:  # pragma: no cover - optional dependency
    _requests_lib = None  # type: ignore[assignment]
    _urllib3_lib = None  # type: ignore[assignment]
    HAS_REQUESTS = False

T = TypeVar("T")

SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key"}
)


class QuotaExceededError(RuntimeError):
    """Raised when token-bucket acquisition exceeds the configured wait timeout."""


class HttpRequestError(RuntimeError):
    """Raised when an HTTP request fails after exhausting retry attempts."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        url: str = "",
        response_body: str = "",
    ) -> None:
        super().__init__(message)
        self.status_code: int | None = status_code
        self.url: str = _sanitize_url(url)
        self.response_body: str = response_body


@dataclass(frozen=True)
class HttpResponse:
    """Immutable HTTP response container returned by `QuotaGuard.request`."""

    status_code: int
    headers: dict[str, str]
    body: bytes
    url: str = ""

    @property
    def text(self) -> str:
        """Decode body bytes as UTF-8 text with safe replacement."""
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        """Deserialize UTF-8 JSON body."""
        return json.loads(self.text)


def _sanitize_url(url: str) -> str:
    """Strip userinfo credentials from a URL before including in exceptions."""
    if not url:
        return ""
    try:
        parsed = urllib.parse.urlsplit(url)
        if parsed.username or parsed.password:
            host = parsed.hostname or ""
            netloc = f"{host}:{parsed.port}" if parsed.port else host
            return urllib.parse.urlunsplit(
                (parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment)
            )
    except ValueError:
        return "<invalid-url>"
    return url


def sanitize_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Return a copy of HTTP headers with sensitive credentials masked."""
    if not headers:
        return {}
    masked: dict[str, str] = {}
    for key, val in headers.items():
        if key.lower() in SENSITIVE_HEADER_NAMES:
            masked[key] = "********"
        else:
            masked[key] = val
    return masked


def build_multipart_form_data(
    fields: Mapping[str, str],
    files: Mapping[str, tuple[str, bytes, str]],
    boundary: str | None = None,
) -> tuple[bytes, str]:
    """Encode `multipart/form-data` body and `Content-Type` header using stdlib only.

    Args:
        fields: Key-value form fields.
        files: Mapping of form field name to `(filename, raw_bytes, mime_type)`.
        boundary: Optional explicit boundary token.

    Returns:
        Tuple of `(encoded_body_bytes, content_type_header)`.
    """
    chosen_boundary = boundary or f"----RbaSiemBoundary{uuid.uuid4().hex}"
    chunks: list[bytes] = []

    for field_name, field_value in fields.items():
        chunks.append(f"--{chosen_boundary}\r\n".encode("utf-8"))
        chunks.append(
            f'Content-Disposition: form-data; name="{field_name}"\r\n\r\n'.encode("utf-8")
        )
        chunks.append(f"{field_value}\r\n".encode("utf-8"))

    for field_name, (filename, content, content_type) in files.items():
        chunks.append(f"--{chosen_boundary}\r\n".encode("utf-8"))
        chunks.append(
            (
                f'Content-Disposition: form-data; name="{field_name}"; '
                f'filename="{filename}"\r\n'
            ).encode("utf-8")
        )
        chunks.append(f"Content-Type: {content_type}\r\n\r\n".encode("utf-8"))
        chunks.append(content)
        chunks.append(b"\r\n")

    chunks.append(f"--{chosen_boundary}--\r\n".encode("utf-8"))
    body = b"".join(chunks)
    header = f"multipart/form-data; boundary={chosen_boundary}"
    return body, header


class TokenBucketRateLimiter:
    """Thread-safe token-bucket rate limiter."""

    def __init__(
        self,
        rate_per_second: float = 10.0,
        burst_capacity: float = 20.0,
        *,
        clock_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if rate_per_second <= 0:
            raise ValueError("rate_per_second must be positive")
        if burst_capacity <= 0:
            raise ValueError("burst_capacity must be positive")

        self.rate_per_second: float = float(rate_per_second)
        self.burst_capacity: float = float(burst_capacity)
        self._tokens: float = float(burst_capacity)
        self._clock_fn: Callable[[], float] = clock_fn
        self._sleep_fn: Callable[[float], None] = sleep_fn
        self._last_refill: float = self._clock_fn()
        self._lock: threading.Lock = threading.Lock()

    @property
    def available_tokens(self) -> float:
        """Inspect current token count after applying elapsed time refill."""
        with self._lock:
            self._refill_locked()
            return self._tokens

    def _refill_locked(self) -> None:
        now = self._clock_fn()
        elapsed = max(0.0, now - self._last_refill)
        if elapsed > 0.0:
            self._tokens = min(
                self.burst_capacity,
                self._tokens + elapsed * self.rate_per_second,
            )
            self._last_refill = now

    def acquire(self, tokens: float = 1.0, timeout: float | None = 30.0) -> float:
        """Acquire tokens from the bucket, sleeping if necessary.

        Args:
            tokens: Number of tokens to consume (must be <= `burst_capacity`).
            timeout: Maximum seconds to wait before raising `QuotaExceededError`.

        Returns:
            Total time spent waiting in seconds.
        """
        if tokens <= 0:
            raise ValueError("tokens must be positive")
        if tokens > self.burst_capacity:
            raise ValueError("requested tokens exceed burst_capacity")

        start = self._clock_fn()
        waited_total = 0.0

        while True:
            with self._lock:
                self._refill_locked()
                if self._tokens >= tokens:
                    self._tokens -= tokens
                    return waited_total
                deficit = tokens - self._tokens
                wait_needed = deficit / self.rate_per_second

            if timeout is not None:
                elapsed_overall = self._clock_fn() - start
                if elapsed_overall + wait_needed > timeout:
                    raise QuotaExceededError(
                        f"Rate limiter timeout ({timeout:.2f}s) exceeded waiting "
                        f"for {tokens:.2f} token(s)."
                    )

            sleep_step = max(0.001, wait_needed)
            self._sleep_fn(sleep_step)
            waited_total += sleep_step


class QuotaGuard:
    """Rate-limiting and exponential-backoff execution guard for HTTP & API calls."""

    def __init__(
        self,
        *,
        rate_per_second: float = 12.0,
        burst_capacity: float = 24.0,
        max_retries: int = 4,
        base_backoff_sec: float = 0.4,
        max_backoff_sec: float = 12.0,
        jitter_ratio: float = 0.25,
        retryable_statuses: tuple[int, ...] = (429, 500, 502, 503, 504),
        acquire_timeout_sec: float | None = 30.0,
        clock_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
        rng: random.Random | None = None,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        if base_backoff_sec < 0 or max_backoff_sec < 0:
            raise ValueError("backoff values must be >= 0")

        self.limiter = TokenBucketRateLimiter(
            rate_per_second=rate_per_second,
            burst_capacity=burst_capacity,
            clock_fn=clock_fn,
            sleep_fn=sleep_fn,
        )
        self.max_retries: int = max_retries
        self.base_backoff_sec: float = base_backoff_sec
        self.max_backoff_sec: float = max_backoff_sec
        self.jitter_ratio: float = max(0.0, min(1.0, jitter_ratio))
        self.retryable_statuses: tuple[int, ...] = retryable_statuses
        self.acquire_timeout_sec: float | None = acquire_timeout_sec
        self._sleep_fn: Callable[[float], None] = sleep_fn
        self._rng: random.Random = rng or random.Random()

    def compute_backoff(self, attempt: int, retry_after_header: str | None = None) -> float:
        """Calculate backoff delay in seconds for a 0-indexed retry attempt."""
        if retry_after_header:
            try:
                parsed_retry = float(retry_after_header.strip())
                if parsed_retry >= 0:
                    return min(self.max_backoff_sec, parsed_retry)
            except ValueError:
                pass

        raw_delay = min(
            self.max_backoff_sec,
            self.base_backoff_sec * (2**attempt),
        )
        if self.jitter_ratio > 0 and raw_delay > 0:
            jitter_span = raw_delay * self.jitter_ratio
            raw_delay = max(
                0.0,
                raw_delay + self._rng.uniform(-jitter_span, jitter_span),
            )
        return min(self.max_backoff_sec, raw_delay)

    def execute(
        self,
        func: Callable[[], T],
        *,
        retry_on_exceptions: tuple[type[BaseException], ...] = (
            TimeoutError,
            ConnectionError,
            urllib.error.URLError,
        ),
    ) -> T:
        """Execute a callable under rate-limiting and retry protection."""
        last_exc: BaseException | None = None
        for attempt in range(self.max_retries + 1):
            self.limiter.acquire(1.0, timeout=self.acquire_timeout_sec)
            try:
                return func()
            except HttpRequestError as exc:
                last_exc = exc
                if (
                    exc.status_code is None
                    or exc.status_code not in self.retryable_statuses
                    or attempt >= self.max_retries
                ):
                    raise
                delay = self.compute_backoff(attempt)
                self._sleep_fn(delay)
            except retry_on_exceptions as exc:
                last_exc = exc
                if attempt >= self.max_retries:
                    raise
                delay = self.compute_backoff(attempt)
                self._sleep_fn(delay)

        assert last_exc is not None
        raise last_exc

    def guard(
        self,
        func: Callable[..., T],
    ) -> Callable[..., T]:
        """Decorator wrapping any function with `QuotaGuard.execute`."""

        @functools.wraps(func)
        def _wrapped(*args: Any, **kwargs: Any) -> T:
            return self.execute(lambda: func(*args, **kwargs))

        return _wrapped

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        data: bytes | str | Mapping[str, Any] | list[tuple[str, Any]] | None = None,
        verify_ssl: bool = False,
        timeout: float = 60.0,
        backend: Literal["urllib", "requests", "auto"] = "urllib",
        raise_for_status: bool = True,
    ) -> HttpResponse:
        """Perform a rate-limited, retry-hardened HTTP request.

        Uses Python stdlib `urllib.request` by default so zero third-party packages
        are required, while supporting `requests` when `backend="requests"` or `"auto"`.
        """
        full_url = _append_query_params(url, params)
        encoded_body, merged_headers = _prepare_payload_and_headers(data, headers)
        upper_method = method.upper().strip()

        use_requests = (backend == "requests") or (backend == "auto" and HAS_REQUESTS)
        if backend == "requests" and not HAS_REQUESTS:
            raise RuntimeError("backend='requests' requested, but 'requests' is not installed.")

        last_error: HttpRequestError | None = None

        for attempt in range(self.max_retries + 1):
            self.limiter.acquire(1.0, timeout=self.acquire_timeout_sec)
            try:
                if use_requests:
                    response = self._send_via_requests(
                        method=upper_method,
                        url=full_url,
                        headers=merged_headers,
                        body=encoded_body,
                        verify_ssl=verify_ssl,
                        timeout=timeout,
                    )
                else:
                    response = self._send_via_urllib(
                        method=upper_method,
                        url=full_url,
                        headers=merged_headers,
                        body=encoded_body,
                        verify_ssl=verify_ssl,
                        timeout=timeout,
                    )
            except HttpRequestError as net_err:
                last_error = net_err
                if attempt < self.max_retries:
                    self._sleep_fn(self.compute_backoff(attempt))
                    continue
                raise

            if response.status_code in self.retryable_statuses and attempt < self.max_retries:
                retry_after = _find_header_case_insensitive(response.headers, "Retry-After")
                self._sleep_fn(self.compute_backoff(attempt, retry_after))
                continue

            if raise_for_status and response.status_code >= 400:
                snippet = response.text[:600]
                raise HttpRequestError(
                    f"HTTP {response.status_code} for {upper_method} {_sanitize_url(full_url)}: {snippet}",
                    status_code=response.status_code,
                    url=full_url,
                    response_body=response.text,
                )

            return response

        assert last_error is not None
        raise last_error

    @staticmethod
    def _send_via_urllib(
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        verify_ssl: bool,
        timeout: float,
    ) -> HttpResponse:
        ssl_context: ssl.SSLContext | None = None
        if url.lower().startswith("https://"):
            if not verify_ssl:
                ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ssl_context.check_hostname = False
                ssl_context.verify_mode = ssl.CERT_NONE
            else:
                try:
                    ssl_context = ssl.create_default_context()
                except FileNotFoundError:
                    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ssl_context.load_default_certs()

        req = urllib.request.Request(
            url=url,
            data=body,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ssl_context) as resp:
                raw_body = resp.read()
                resp_headers = {k: v for k, v in resp.headers.items()}
                return HttpResponse(
                    status_code=int(resp.status),
                    headers=resp_headers,
                    body=raw_body,
                    url=_sanitize_url(url),
                )
        except urllib.error.HTTPError as http_err:
            err_body = http_err.read() if http_err.fp is not None else b""
            err_headers = {k: v for k, v in http_err.headers.items()} if http_err.headers else {}
            return HttpResponse(
                status_code=int(http_err.code),
                headers=err_headers,
                body=err_body,
                url=_sanitize_url(url),
            )
        except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as exc:
            raise HttpRequestError(
                f"Transport error connecting to {_sanitize_url(url)}: {exc}",
                status_code=None,
                url=url,
            ) from exc

    @staticmethod
    def _send_via_requests(
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        verify_ssl: bool,
        timeout: float,
    ) -> HttpResponse:
        assert _requests_lib is not None
        if not verify_ssl and _urllib3_lib is not None:
            _urllib3_lib.disable_warnings(_urllib3_lib.exceptions.InsecureRequestWarning)
        try:
            resp = _requests_lib.request(
                method=method,
                url=url,
                headers=headers,
                data=body,
                verify=verify_ssl,
                timeout=timeout,
            )
            return HttpResponse(
                status_code=int(resp.status_code),
                headers={str(k): str(v) for k, v in resp.headers.items()},
                body=bytes(resp.content),
                url=_sanitize_url(url),
            )
        except _requests_lib.RequestException as exc:
            raise HttpRequestError(
                f"Transport error connecting to {_sanitize_url(url)}: {exc}",
                status_code=None,
                url=url,
            ) from exc


def _append_query_params(url: str, params: Mapping[str, Any] | None) -> str:
    if not params:
        return url
    filtered = [(str(k), str(v)) for k, v in params.items() if v is not None]
    if not filtered:
        return url
    encoded = urllib.parse.urlencode(filtered, doseq=True)
    separator = "&" if "?" in url else "?"
    return f"{url}{separator}{encoded}"


def _prepare_payload_and_headers(
    data: bytes | str | Mapping[str, Any] | list[tuple[str, Any]] | None,
    headers: Mapping[str, str] | None,
) -> tuple[bytes | None, dict[str, str]]:
    merged_headers: dict[str, str] = dict(headers) if headers else {}
    has_content_type = any(k.lower() == "content-type" for k in merged_headers)

    if data is None:
        return None, merged_headers
    if isinstance(data, bytes):
        return data, merged_headers
    if isinstance(data, str):
        if not has_content_type:
            merged_headers["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"
        return data.encode("utf-8"), merged_headers
    if isinstance(data, (Mapping, list)):
        encoded_form = urllib.parse.urlencode(data, doseq=True).encode("utf-8")
        if not has_content_type:
            merged_headers["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"
        return encoded_form, merged_headers

    raise TypeError(f"Unsupported request payload type: {type(data)!r}")


def _find_header_case_insensitive(headers: Mapping[str, str], target: str) -> str | None:
    target_lower = target.lower()
    for key, val in headers.items():
        if key.lower() == target_lower:
            return val
    return None
