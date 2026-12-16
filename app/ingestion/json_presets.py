"""Structured JSON access-log presets: Caddy and Traefik (P2a).

Each preset maps one JSON object per line onto the shared
:class:`~app.ingestion.combined.CombinedRecord` using the same
normalization, privacy and rejection machinery as the text presets:
UTC timestamps with retained offsets, HMAC client pseudonyms, discarded
query values, minimized Referers, masked secrets, nullable measured
timing (absent stays ``None``, present-but-invalid rejects the line)
and fixed withheld diagnostics that never carry attacker bytes.

Documented field subsets (fixtures in ``tests/fixtures/json/`` are the
contract; unknown extra keys are ignored, never stored):

Caddy ``caddy_json`` (``http.log.access`` ``handled request`` shape):
``ts`` epoch seconds (int/float), ``request.method/host/uri/proto``,
``request.headers`` (``User-Agent``/``Referer`` first values),
``request.client_ip`` (fallback ``remote_ip``), ``status``, ``size``,
``duration`` seconds (float).

Traefik ``traefik_json`` (Common Log Format JSON shape):
``StartUTC`` RFC3339, ``ClientHost``, ``RequestMethod``,
``RequestPath``, ``RequestProtocol``, ``RequestAddr``,
``DownstreamStatus``, ``DownstreamContentSize``, ``Duration``
nanoseconds, ``TLSVersion``. User-Agent/Referer stay ``None`` unless
the deployment captures them as headers (absent, never invented).

Bounds: standard line/field limits apply; JSON objects nest at most the
documented ``request``/``headers``/``tls`` levels (anything deeper is
ignored, never traversed); floats are fixed to microsecond precision
before validation; integer byte/timing values carry explicit magnitude
caps. Structural problems reject as ``malformed_line``; bad field
values reuse the shared reason codes (``invalid_time``,
``invalid_status``, ``invalid_bytes``, ``invalid_timing``,
``invalid_host``).
"""

from __future__ import annotations

import json

from app.ingestion import combined as _combined
from app.ingestion.combined import (
    CapturedOriginal,
    CombinedRecord,
    ExtendedMetadata,
    Limits,
    LineRejection,
    TimingInvalid,
)

CADDY_JSON = "caddy_json"
TRAEFIK_JSON = "traefik_json"
P2_PRESETS = (CADDY_JSON, TRAEFIK_JSON)

#: Documented nesting ceiling: top level plus ``request`` plus
#: ``headers``/``tls`` values. Deeper structures are ignored, never
#: traversed, so adversarial nesting cannot recurse.
_MAX_DEPTH = 3
_MAX_INT_BYTES = 2**63 - 1


def _reject(reason: str, limits: Limits, *, line_number: int, byte_offset: int) -> LineRejection:
    return LineRejection(line_number, byte_offset, reason, _combined._excerpt(reason, limits))


def _is_num(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _as_text(value: object, *, limit: int) -> str | None:
    if not isinstance(value, str) or not value or len(value) > limit:
        return None
    return value


def _first_header(headers: object, name: str, limits: Limits) -> str | None:
    """First value of a header mapping (list or plain string)."""
    if not isinstance(headers, dict):
        return None
    for key, value in headers.items():
        if not isinstance(key, str) or key.lower() != name.lower():
            continue
        if isinstance(value, str):
            return value if len(value) <= limits.max_user_agent_len else None
        if isinstance(value, list) and value and isinstance(value[0], str):
            first = value[0]
            return first if len(first) <= limits.max_user_agent_len else None
        return None
    return None


def _parse_object(raw: bytes, limits: Limits) -> tuple[dict | None, str | None]:
    if len(raw) > limits.max_line_bytes:
        return None, "oversized_line"
    try:
        line = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, "invalid_encoding"
    if not line.strip():
        return None, "malformed_line"
    try:
        obj = json.loads(line)
    except (ValueError, RecursionError):
        return None, "malformed_line"
    if not isinstance(obj, dict):
        return None, "malformed_line"
    return obj, None


def _client_pseudonym(ip_value: object, hmac_key: bytes) -> tuple[str, str | None, str | None]:
    """Return (pseudonym, plaintext_ip, error_reason)."""
    if not isinstance(ip_value, str) or not ip_value:
        return "", None, "malformed_line"
    valid = _combined.validate_original_ip(ip_value)
    if valid is None:
        return "", None, "invalid_host"
    return _combined.pseudonymize_client(valid, hmac_key), valid, None


def _status(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 100 <= value <= 599 else None


def _bytes(value: object) -> int | None:
    """Nullable byte count; present-but-bad is signaled by _BYTES_BAD."""
    if value is None or value == "-":
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        return _BYTES_BAD  # type: ignore[return-value]
    if value < 0 or value > _MAX_INT_BYTES:
        return _BYTES_BAD  # type: ignore[return-value]
    return value


_BYTES_BAD = object()


def _seconds_to_ms(value: object) -> float | None:
    """Nullable seconds timing; present-but-bad raises TimingInvalid."""
    if value is None or value == "-":
        return None
    if not _is_num(value) or value < 0:  # type: ignore[operator]
        raise TimingInvalid("invalid seconds timing")
    try:
        return _combined.normalize_seconds_to_ms(f"{float(value):.6f}")
    except TimingInvalid:
        raise
    except (ValueError, OverflowError) as exc:
        raise TimingInvalid("invalid seconds timing") from exc


def _build_record(
    *,
    source_id: str,
    format_id: str,
    hmac_key: bytes,
    line_number: int,
    byte_offset: int,
    file_dev: int,
    file_ino: int,
    limits: Limits,
    capture_original: bool,
    pseudonym: str,
    plaintext_ip: str | None,
    timestamp_utc,
    tz_offset_minutes: int,
    request,
    status: int,
    bytes_sent: int | None,
    referer_host: str | None,
    referer_scheme: str | None,
    referer_path: str | None,
    user_agent: str | None,
    server_host: str | None,
    request_time_ms: float | None,
    tls_protocol: str | None,
    duration_ms: float | None = None,
) -> CombinedRecord | tuple:
    record = CombinedRecord(
        source_id=source_id,
        format_id=format_id,
        line_number=line_number,
        byte_offset=byte_offset,
        file_dev=file_dev,
        file_ino=file_ino,
        client_pseudonym=pseudonym,
        timestamp_utc=timestamp_utc,
        tz_offset_minutes=tz_offset_minutes,
        request=request,
        status=status,
        bytes_sent=bytes_sent,
        referer_host=referer_host,
        user_agent=user_agent,
        duration_ms=duration_ms,
        extra=ExtendedMetadata(
            server_host=server_host,
            referer_scheme=referer_scheme,
            referer_path=referer_path,
            request_time_ms=request_time_ms,
            tls_protocol=tls_protocol,
        ),
    )
    if not capture_original:
        return record
    if plaintext_ip is None:
        return (record, None)
    return (record, CapturedOriginal(plaintext_ip))


def _common_fields(
    *,
    raw_request: str,
    limits: Limits,
    referer_raw: str,
    user_agent_raw: str | None,
) -> tuple | LineRejection:
    """Shared request/referer/UA normalization; returns tuple or rejection data."""
    try:
        request = _combined._normalize_request(raw_request, limits)
    except ValueError as exc:
        reason = str(exc)
        if reason not in ("empty_request", "malformed_request", "oversized_target"):
            reason = "malformed_request"
        return ("reject", reason)
    if len(referer_raw) > limits.max_referer_len:
        return ("reject", "oversized_referer")
    if user_agent_raw is None or user_agent_raw == "-":
        normalized_ua = None
    else:
        if len(user_agent_raw) > limits.max_user_agent_len:
            return ("reject", "oversized_user_agent")
        normalized_ua = _combined.mask_secrets(_combined._strip_controls(user_agent_raw)) or None
    try:
        referer_scheme, referer_path = _combined._normalize_referer_path(referer_raw, limits)
    except ValueError:
        return ("reject", "oversized_referer")
    referer_host = _combined._normalize_referer(referer_raw)
    return ("ok", request, referer_host, referer_scheme, referer_path, normalized_ua)


def _server_host(value: object, limits: Limits) -> tuple[str | None, str | None]:
    """Return (host, error_reason); port suffixes are stripped."""
    if value is None or value == "-":
        return None, None
    if not isinstance(value, str) or not value:
        return None, "invalid_host"
    bare = value.rsplit(":", 1)[0] if value.count(":") == 1 else value
    if not bare:
        return None, "invalid_host"
    try:
        return _combined._normalize_host(bare, limits), None
    except ValueError:
        return None, "invalid_host"


def _parse_caddy(
    obj: dict,
    *,
    source_id: str,
    hmac_key: bytes,
    line_number: int,
    byte_offset: int,
    file_dev: int,
    file_ino: int,
    limits: Limits,
    capture_original: bool,
) -> CombinedRecord | LineRejection | tuple:
    def bad(reason: str) -> LineRejection:
        return _reject(reason, limits, line_number=line_number, byte_offset=byte_offset)

    request_obj = obj.get("request")
    if not isinstance(request_obj, dict):
        return bad("malformed_line")
    method = _as_text(request_obj.get("method"), limit=limits.max_method_len)
    uri = _as_text(request_obj.get("uri"), limit=limits.max_target_len)
    proto = _as_text(request_obj.get("proto"), limit=64)
    if method is None or uri is None or proto is None:
        return bad("malformed_line")
    ts = obj.get("ts")
    if not _is_num(ts):
        return bad("invalid_time")
    try:
        timestamp_utc, tz_offset = _combined._normalize_epoch_time(
            f"{float(ts):.6f}", _combined.EPOCH_S_TIME
        )
    except ValueError:
        return bad("invalid_time")
    status = _status(obj.get("status"))
    if status is None:
        return bad("invalid_status")
    size = _bytes(obj.get("size"))
    if size is _BYTES_BAD:
        return bad("invalid_bytes")
    try:
        duration_ms = _seconds_to_ms(obj.get("duration"))
    except TimingInvalid:
        return bad("invalid_timing")
    ip_value = request_obj.get("client_ip", request_obj.get("remote_ip"))
    pseudonym, plaintext_ip, ip_error = _client_pseudonym(ip_value, hmac_key)
    if ip_error is not None:
        return bad(ip_error)
    headers = request_obj.get("headers")
    if headers is not None and not isinstance(headers, dict):
        return bad("malformed_line")
    referer_raw = _first_header(headers, "Referer", limits) or "-"
    ua_raw = _first_header(headers, "User-Agent", limits)
    if ua_raw is not None and len(ua_raw) > limits.max_user_agent_len:
        return bad("oversized_user_agent")
    common = _common_fields(
        raw_request=f"{method} {uri} {proto}",
        limits=limits,
        referer_raw=referer_raw,
        user_agent_raw=ua_raw,
    )
    if common[0] == "reject":
        return bad(common[1])
    _, request, referer_host, referer_scheme, referer_path, normalized_ua = common
    host_value = request_obj.get("host")
    server_host, host_error = _server_host(host_value, limits)
    if host_error is not None:
        return bad(host_error)
    return _build_record(
        source_id=source_id,
        format_id=CADDY_JSON,
        hmac_key=hmac_key,
        line_number=line_number,
        byte_offset=byte_offset,
        file_dev=file_dev,
        file_ino=file_ino,
        limits=limits,
        capture_original=capture_original,
        pseudonym=pseudonym,
        plaintext_ip=plaintext_ip,
        timestamp_utc=timestamp_utc,
        tz_offset_minutes=tz_offset,
        request=request,
        status=status,
        bytes_sent=size,
        referer_host=referer_host,
        referer_scheme=referer_scheme,
        referer_path=referer_path,
        user_agent=normalized_ua,
        server_host=server_host,
        request_time_ms=None,
        tls_protocol=None,
        duration_ms=duration_ms,
    )


def _parse_traefik(
    obj: dict,
    *,
    source_id: str,
    hmac_key: bytes,
    line_number: int,
    byte_offset: int,
    file_dev: int,
    file_ino: int,
    limits: Limits,
    capture_original: bool,
) -> CombinedRecord | LineRejection | tuple:
    def bad(reason: str) -> LineRejection:
        return _reject(reason, limits, line_number=line_number, byte_offset=byte_offset)

    start = obj.get("StartUTC")
    if not isinstance(start, str) or not start:
        return bad("invalid_time")
    try:
        timestamp_utc, tz_offset = _combined._normalize_iso8601_time(start)
    except ValueError:
        return bad("invalid_time")
    method = _as_text(obj.get("RequestMethod"), limit=limits.max_method_len)
    path = _as_text(obj.get("RequestPath"), limit=limits.max_target_len)
    proto = _as_text(obj.get("RequestProtocol"), limit=64)
    if method is None or path is None or proto is None:
        return bad("malformed_line")
    status = _status(obj.get("DownstreamStatus"))
    if status is None:
        return bad("invalid_status")
    size = _bytes(obj.get("DownstreamContentSize"))
    if size is _BYTES_BAD:
        return bad("invalid_bytes")
    duration = obj.get("Duration")
    duration_ms: float | None = None
    if duration is not None:
        if isinstance(duration, bool) or not isinstance(duration, int) or duration < 0:
            return bad("invalid_timing")
        try:
            duration_ms = _combined.normalize_seconds_to_ms(f"{duration / 1e9:.6f}")
        except TimingInvalid:
            return bad("invalid_timing")
    pseudonym, plaintext_ip, ip_error = _client_pseudonym(obj.get("ClientHost"), hmac_key)
    if ip_error is not None:
        return bad(ip_error)
    common = _common_fields(
        raw_request=f"{method} {path} {proto}",
        limits=limits,
        referer_raw="-",
        user_agent_raw=None,
    )
    if common[0] == "reject":
        return bad(common[1])
    _, request, referer_host, referer_scheme, referer_path, normalized_ua = common
    host_value = obj.get("RequestHost", obj.get("RequestAddr"))
    server_host, host_error = _server_host(host_value, limits)
    if host_error is not None:
        return bad(host_error)
    tls_raw = obj.get("TLSVersion")
    tls_protocol: str | None = None
    if tls_raw not in (None, "-"):
        if not isinstance(tls_raw, str):
            return bad("invalid_tls")
        try:
            tls_protocol = _combined._normalize_tls(tls_raw)
        except ValueError:
            return bad("invalid_tls")
    return _build_record(
        source_id=source_id,
        format_id=TRAEFIK_JSON,
        hmac_key=hmac_key,
        line_number=line_number,
        byte_offset=byte_offset,
        file_dev=file_dev,
        file_ino=file_ino,
        limits=limits,
        capture_original=capture_original,
        pseudonym=pseudonym,
        plaintext_ip=plaintext_ip,
        timestamp_utc=timestamp_utc,
        tz_offset_minutes=tz_offset,
        request=request,
        status=status,
        bytes_sent=size,
        referer_host=referer_host,
        referer_scheme=referer_scheme,
        referer_path=referer_path,
        user_agent=normalized_ua,
        server_host=server_host,
        request_time_ms=None,
        tls_protocol=tls_protocol,
        duration_ms=duration_ms,
    )


def parse_json_line(
    raw: bytes,
    *,
    source_id: str,
    format_id: str,
    hmac_key: bytes,
    line_number: int = 0,
    byte_offset: int = 0,
    file_dev: int = 0,
    file_ino: int = 0,
    limits: Limits | None = None,
    capture_original: bool = False,
) -> CombinedRecord | LineRejection | tuple:
    """Parse one JSON access-log line with the Caddy/Traefik preset."""
    limits = limits or Limits()
    obj, error = _parse_object(raw, limits)
    kwargs = {
        "source_id": source_id,
        "hmac_key": hmac_key,
        "line_number": line_number,
        "byte_offset": byte_offset,
        "file_dev": file_dev,
        "file_ino": file_ino,
        "limits": limits,
        "capture_original": capture_original,
    }
    if error is not None or obj is None:
        item: CombinedRecord | LineRejection | tuple = _reject(
            error or "malformed_line",
            limits,
            line_number=line_number,
            byte_offset=byte_offset,
        )
    elif format_id == CADDY_JSON:
        item = _parse_caddy(obj, **kwargs)
    elif format_id == TRAEFIK_JSON:
        item = _parse_traefik(obj, **kwargs)
    else:
        raise ValueError(f"unknown JSON format_id: {format_id!r}")
    # Mirror the text-path contract: with capture_original, rejections
    # arrive as (rejection, None) — no original ever rides a rejection.
    if capture_original and isinstance(item, LineRejection):
        return (item, None)
    return item
