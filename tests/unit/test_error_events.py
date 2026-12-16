"""P2b unit tests: error envelope validation.

Hand-verified against the documented envelope contract. Synthetic only.
"""

from app.ingestion.combined import Limits
from app.ingestion.error_events import MAX_MESSAGE_LEN, ErrorEvent, parse_error_line


def parse(raw: bytes):
    return parse_error_line(raw, line_number=1)


def test_valid_envelope():
    event = parse(b'{"ts": "2026-10-28T10:15:33Z", "level": "error", "message": "boom"}\n')
    assert isinstance(event, ErrorEvent)
    assert (event.timestamp_utc.isoformat(), event.level, event.message) == (
        "2026-10-28T10:15:33+00:00",
        "error",
        "boom",
    )


def test_level_normalization():
    assert (
        parse(b'{"ts": "2026-10-28T10:15:33Z", "level": "WARN", "message": "m"}\n').level
        == "warning"
    )
    assert (
        parse(b'{"ts": "2026-10-28T10:15:33Z", "level": "Critical", "message": "m"}\n').level
        == "critical"
    )


def test_secrets_masked_at_parse_time():
    event = parse(
        b'{"ts": "2026-10-28T10:15:33Z", "level": "error",'
        b' "message": "failed with password=hunter2 inside"}\n'
    )
    assert isinstance(event, ErrorEvent)
    assert "hunter2" not in event.message
    assert "password" in event.message


def test_rejections():
    from app.ingestion.combined import LineRejection

    cases = [
        (
            b'{"ts": "27/Oct/2026:10:15:33 +0000", "level": "error", "message": "m"}\n',
            "invalid_time",
        ),
        (b'{"ts": "2026-10-28T10:15:33Z", "level": "fatal", "message": "m"}\n', "malformed_line"),
        (b'{"ts": "2026-10-28T10:15:33Z", "level": "error", "message": ""}\n', "malformed_line"),
        (b'{"ts": "2026-10-28T10:15:33Z", "level": "error"}\n', "malformed_line"),
        (b"[1,2]\n", "malformed_line"),
        (b"not json\n", "malformed_line"),
        (b"\xff\xfe{}\n", "invalid_encoding"),
    ]
    for raw, reason in cases:
        item = parse(raw)
        assert isinstance(item, LineRejection) and item.reason == reason, raw
        assert "<withheld>" in item.excerpt


def test_oversized_message_rejects():
    from app.ingestion.combined import LineRejection

    big = (
        b'{"ts": "2026-10-28T10:15:33Z", "level": "error", "message": "'
        + b"x" * (MAX_MESSAGE_LEN + 1)
        + b'"}\n'
    )
    item = parse(big)
    assert isinstance(item, LineRejection) and item.reason == "oversized_field"
    item = parse_error_line(
        b'{"ts": "2026-10-28T10:15:33Z", "level": "error", "message": "m"}\n',
        limits=Limits(max_line_bytes=10),
    )
    assert isinstance(item, LineRejection) and item.reason == "oversized_line"
