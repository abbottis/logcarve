"""P5 unit tests: rule boundaries, signatures, fail-closed delivery.

AL-01 boundary values per rule; AL-04 payload capture (minimized,
signed, no forbidden data). Synthetic rows only; the webhook
``transport`` seam stands in for the network — zero sockets.
"""

from datetime import UTC, datetime, timedelta

from app.analytics import alerts
from app.analytics.rules import Rule
from app.db import site_settings
from app.db.database import connect, writer_transaction
from app.db.migrations_runner import migrate
from app.notify import coordinator, webhook

NOW = datetime(2026, 10, 29, 12, 0, 0, tzinfo=UTC)


def _db(tmp_path):
    db = tmp_path / "alerts.sqlite3"
    migrate(db)
    return db


def _insert_request(conn, *, ts, status=200, path="/", agent="TestAgent/1.0"):
    conn.execute(
        "INSERT INTO requests (import_id, site_id, source_id, file_fingerprint,"
        " byte_offset, line_number, ts_utc, method, path, status,"
        " client_pseudonym, user_agent)"
        " VALUES (1, 'default', 's', 'fp', ?, ?, ?, 'GET', ?, ?, 'p', ?)",
        (
            _insert_request.counter,
            _insert_request.counter,
            ts.isoformat(),
            path,
            status,
            agent,
        ),
    )
    _insert_request.counter += 1


_insert_request.counter = 0


def _parents(conn, *, with_import=True, import_finished_at="2026-01-01T00:00:00+00:00"):
    conn.execute(
        "INSERT OR IGNORE INTO sites (id, name, hostname, timezone, created_at)"
        " VALUES ('default', 's', 'example.org', 'UTC', '2026-10-29T00:00:00+00:00')"
    )
    conn.execute(
        "INSERT OR IGNORE INTO log_sources (id, site_id, server_type, format_id,"
        " path_alias) VALUES ('s', 'default', 'nginx', 'nginx_combined', 'a.log')"
    )
    if with_import:
        conn.execute(
            "INSERT OR IGNORE INTO imports (id, source_id, file_fingerprint, file_size,"
            " started_at, finished_at, status)"
            " VALUES (1, 's', 'fp', 10, '2026-01-01T00:00:00+00:00', ?, 'completed')",
            (import_finished_at,),
        )


def _seed(conn, rows, **parents_kwargs):
    # Counter stays monotonic per process: re-seeding the same table
    # must not reuse (fingerprint, byte_offset) unique keys.
    with conn:
        _parents(conn, **parents_kwargs)
        for kwargs in rows:
            _insert_request(conn, **kwargs)


def _settings(**overrides):
    base = {
        "alerts_enabled": "1",
        "alert_webhook_url": "https://hooks.example.test/logcarve",
        "alert_webhook_secret": "s3cret-seed-value-16",
        "alert_error_rate_pct": "5",
        "alert_404_count": "50",
        "alert_stale_hours": "24",
        "alert_digest_enabled": "1",
    }
    base.update(overrides)
    return base


def _ai_rule():
    return Rule(
        id="test-ai-crawler",
        version=1,
        category="ai_crawler",
        title="Test AI crawler",
        meaning="synthetic claim-only rule",
        ua_contains=["TestCrawlerAI"],
    )


def test_error_rate_fires_at_exact_threshold():
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / "t.sqlite3"
        migrate(database)
        conn = connect(database)
        try:
            recent = NOW - timedelta(minutes=30)
            rows = [{"ts": recent, "status": 500, "path": f"/e{i}"} for i in range(5)]
            rows += [{"ts": recent, "status": 200, "path": f"/o{i}"} for i in range(95)]
            _seed(conn, rows)
            report = alerts.evaluate(conn, "default", [], _settings(), now=NOW)
        finally:
            conn.close()
    error = next(r for r in report["rules"] if r["rule_id"] == "error_rate")
    assert error["fired"] is True
    assert error["current"]["error_rate_pct"] == 5.0
    assert error["window"] == {
        "time_from": (NOW - timedelta(minutes=60)).isoformat(),
        "time_to": NOW.isoformat(),
    }


def test_error_rate_below_threshold_and_small_sample_stay_quiet():
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / "t.sqlite3"
        migrate(database)
        conn = connect(database)
        try:
            recent = NOW - timedelta(minutes=30)
            _seed(conn, [{"ts": recent, "status": 500} for _ in range(5)])
            report = alerts.evaluate(conn, "default", [], _settings(), now=NOW)
        finally:
            conn.close()
    error = next(r for r in report["rules"] if r["rule_id"] == "error_rate")
    # 100% of 5 requests: below the minimum sample, never a spike.
    assert error["fired"] is False


def test_not_found_spike_needs_threshold_and_baseline():
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / "t.sqlite3"
        migrate(database)
        conn = connect(database)
        try:
            recent = NOW - timedelta(minutes=30)
            old = NOW - timedelta(hours=12)
            rows = [{"ts": recent, "status": 404, "path": f"/n{i}"} for i in range(50)]
            rows += [{"ts": old, "status": 200, "path": "/"}]
            _seed(conn, rows)
            report = alerts.evaluate(conn, "default", [], _settings(alert_404_count="50"), now=NOW)
            hot = next(r for r in report["rules"] if r["rule_id"] == "not_found_spike")
            assert hot["fired"] is True
            assert hot["baseline"]["hourly_mean"] == 0.0
            report2 = alerts.evaluate(conn, "default", [], _settings(alert_404_count="51"), now=NOW)
            cold = next(r for r in report2["rules"] if r["rule_id"] == "not_found_spike")
            assert cold["fired"] is False
        finally:
            conn.close()


def test_new_ai_crawler_claim_only_and_baseline_aware():
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / "t.sqlite3"
        migrate(database)
        conn = connect(database)
        try:
            rules = [_ai_rule()]
            _seed(
                conn,
                [
                    {
                        "ts": NOW - timedelta(hours=2),
                        "status": 200,
                        "path": "/",
                        "agent": "TestCrawlerAI/1.0",
                    }
                ],
            )
            report = alerts.evaluate(conn, "default", rules, _settings(), now=NOW)
            new_ai = next(r for r in report["rules"] if r["rule_id"] == "new_ai_crawler")
            assert new_ai["fired"] is True
            assert new_ai["current"]["new_rule_ids"] == ["test-ai-crawler"]
            assert "claimed" in new_ai["limitation"]
            # Same claim inside the 30d baseline: no longer new.
            _seed(
                conn,
                [
                    {
                        "ts": NOW - timedelta(days=10),
                        "status": 200,
                        "path": "/old",
                        "agent": "TestCrawlerAI/1.0",
                    }
                ],
            )
            report2 = alerts.evaluate(conn, "default", rules, _settings(), now=NOW)
            quiet = next(r for r in report2["rules"] if r["rule_id"] == "new_ai_crawler")
            assert quiet["fired"] is False
        finally:
            conn.close()


def test_stale_data_first_class_and_empty_quiet():
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / "t.sqlite3"
        migrate(database)
        conn = connect(database)
        try:
            # No imports, no requests: quiet, never "stale".
            with conn:
                _parents(conn, with_import=False)
            report = alerts.evaluate(conn, "default", [], _settings(), now=NOW)
            stale = next(r for r in report["rules"] if r["rule_id"] == "stale_data")
            assert stale["fired"] is False
            assert stale["current"]["last_data_at"] is None
            # Old data beyond the threshold: fires with the age stated.
            _seed(
                conn,
                [{"ts": NOW - timedelta(hours=30), "status": 200, "path": "/"}],
            )
            report2 = alerts.evaluate(conn, "default", [], _settings(), now=NOW)
            stale2 = next(r for r in report2["rules"] if r["rule_id"] == "stale_data")
            assert stale2["fired"] is True
            assert stale2["current"]["age_hours"] == 30.0
        finally:
            conn.close()


def test_unparsable_thresholds_fall_back_to_defaults():
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / "t.sqlite3"
        migrate(database)
        conn = connect(database)
        try:
            recent = NOW - timedelta(minutes=30)
            rows = [{"ts": recent, "status": 500, "path": f"/e{i}"} for i in range(5)]
            rows += [{"ts": recent, "status": 200, "path": f"/o{i}"} for i in range(95)]
            _seed(conn, rows)
            report = alerts.evaluate(
                conn, "default", [], _settings(alert_error_rate_pct="bogus"), now=NOW
            )
        finally:
            conn.close()
    error = next(r for r in report["rules"] if r["rule_id"] == "error_rate")
    assert error["fired"] is True


def test_signature_round_trip_and_constant_time_compare():
    body = webhook.canonical_body({"b": 1, "a": [2]})
    assert body == b'{"a":[2],"b":1}'
    sig = webhook.signature_for("s3cret-seed-value-16", body)
    assert sig.startswith("sha256=")
    assert webhook.verify_signature("s3cret-seed-value-16", body, sig) is True
    assert webhook.verify_signature("wrong-secret-value-00", body, sig) is False


def test_send_signed_fails_closed():
    delivered, error = webhook.send_signed("", "s3cret-seed-value-16", {"a": 1})
    assert (delivered, error) == (False, "webhook_url_missing")
    delivered, error = webhook.send_signed("https://hooks.example.test/x", "", {"a": 1})
    assert (delivered, error) == (False, "webhook_secret_missing")
    delivered, error = webhook.send_signed(
        "http://hooks.example.test/x", "s3cret-seed-value-16", {"a": 1}
    )
    assert (delivered, error) == (False, "webhook_url_rejected")


def test_send_signed_retries_then_reports():
    calls = []

    def _flaky(url, body, headers):
        calls.append((url, body, headers))
        if len(calls) < 3:
            return False, "connect_failed"
        return True, None

    delivered, error = webhook.send_signed(
        "https://hooks.example.test/x", "s3cret-seed-value-16", {"a": 1}, transport=_flaky
    )
    assert delivered is True and error is None
    assert len(calls) == 3

    def _down(url, body, headers):
        return False, "connect_failed"

    delivered, error = webhook.send_signed(
        "https://hooks.example.test/x", "s3cret-seed-value-16", {"a": 1}, transport=_down
    )
    assert delivered is False and error == "connect_failed"


def test_coordinator_transitions_and_minimized_payload():
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / "t.sqlite3"
        migrate(database)
        with writer_transaction(database) as conn:
            conn.execute(
                "INSERT INTO sites (id, name, hostname, timezone, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                ("default", "s", "example.org", "UTC", "2026-10-29T00:00:00+00:00"),
            )
        sent = []

        def _capture(url, body, headers):
            sent.append((url, body, headers))
            return True, None

        with writer_transaction(database) as conn:
            site_settings.set_many(conn, "default", _settings())
            recent = NOW - timedelta(minutes=30)
            rows = [{"ts": recent, "status": 500, "path": f"/e{i}"} for i in range(10)]
            rows += [{"ts": recent, "status": 200, "path": f"/o{i}"} for i in range(90)]
            _seed(conn, rows)
            first = coordinator.run_evaluation(conn, "default", [], now=NOW, transport=_capture)
        assert first["enabled"] is True
        new_transition = next(t for t in first["transitions"] if t["rule_id"] == "error_rate")
        assert new_transition == {
            "rule_id": "error_rate",
            "state": "new",
            "notified": True,
        }
        assert len(sent) == 1
        url, body, headers = sent[0]
        assert url == "https://hooks.example.test/logcarve"
        payload = __import__("json").loads(body)
        assert payload["type"] == "alert"
        assert payload["rule_id"] == "error_rate"
        text = body.decode("utf-8")
        for forbidden in ("TestAgent", "s3cret", "query", "pseudonym", "203.0.113"):
            assert forbidden not in text, forbidden
        assert webhook.verify_signature(
            "s3cret-seed-value-16", body, headers[webhook.SIGNATURE_HEADER]
        )
        # Second tick while still firing: ongoing, no re-notify.
        with writer_transaction(database) as conn:
            second = coordinator.run_evaluation(conn, "default", [], now=NOW, transport=_capture)
        ongoing = next(t for t in second["transitions"] if t["rule_id"] == "error_rate")
        assert ongoing["notified"] is False
        assert ongoing["state"] == "ongoing"
        assert len(sent) == 1
        # Quiet data resolves and notifies the resolution.
        with writer_transaction(database) as conn:
            conn.execute("DELETE FROM requests")
            _seed(conn, [{"ts": NOW - timedelta(minutes=5), "status": 200}])
            third = coordinator.run_evaluation(conn, "default", [], now=NOW, transport=_capture)
        resolved = next(t for t in third["transitions"] if t["rule_id"] == "error_rate")
        assert resolved["state"] == "resolved"
        assert resolved["notified"] is True
        assert len(sent) == 2
