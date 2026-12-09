import hashlib
import io
import importlib.util
import json
import tempfile
import threading
import unittest
from unittest import mock
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROOT = Path(__file__).resolve().parents[2]
DISPATCHER = load_module(
    "aegis_dispatcher",
    ROOT / "wazuh/active-response/aegis-soar-dispatcher.py",
)
ACTIVE_RESPONSE = load_module(
    "aegis_active_response",
    ROOT / "wazuh/active-response/aegis-soar-active-response.py",
)


class FakeHandler(BaseHTTPRequestHandler):
    statuses = []
    requests = []
    mutex = threading.Lock()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)

        with self.mutex:
            self.requests.append({
                "body": body,
                "timestamp": self.headers.get("X-Aegis-Timestamp"),
                "signature": self.headers.get("X-Aegis-Signature"),
            })
            status = self.statuses.pop(0) if self.statuses else 202

        self.send_response(status)
        self.end_headers()
        self.wfile.write(b"test response")

    def log_message(self, *args):
        pass


class DispatcherQueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-dispatch-test-")
        self.root = Path(self.temp.name)
        self.pending = self.root / "pending"
        self.dead = self.root / "dead-letter"
        self.pending.mkdir()
        self.secret = b"test-secret-for-aegis-hmac-validation-32bytes"
        self.secret_file = self.root / "hmac.key"
        self.secret_file.write_bytes(self.secret)

        FakeHandler.statuses = []
        FakeHandler.requests = []

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeHandler)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

        DISPATCHER.SPOOL_ROOT = self.root
        DISPATCHER.PENDING = self.pending
        DISPATCHER.DEAD_LETTER = self.dead
        DISPATCHER.LOCK_FILE = self.root / "dispatcher.lock"
        DISPATCHER.SECRET_FILE = self.secret_file
        DISPATCHER.WEBHOOK_URL = (
            f"http://127.0.0.1:{self.server.server_port}/v1/alerts"
        )
        DISPATCHER.TIMEOUT_SECONDS = 2
        DISPATCHER.MAX_EVENT_AGE_SECONDS = 300
        DISPATCHER.MAX_DELIVERY_ATTEMPTS = 5

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def make_alert(self, event_id, event_time=None):
        return {
            "id": event_id,
            "timestamp": (
                event_time or datetime.now(timezone.utc)
            ).isoformat(),
            "rule": {"id": "100501"},
        }

    def enqueue(self, alert, filename=None):
        body = json.dumps(alert).encode()
        name = filename or f"{alert['id']}.json"
        path = self.pending / name
        path.write_bytes(body)
        return path, body

    def test_successful_delivery_removes_event_and_retry_state(self):
        path, body = self.enqueue(self.make_alert("success-1"))
        retry = path.with_suffix(".retry")
        retry.write_text("1")

        FakeHandler.statuses = [202]
        self.assertEqual(DISPATCHER.main(), 0)

        self.assertFalse(path.exists())
        self.assertFalse(retry.exists())
        self.assertEqual(len(FakeHandler.requests), 1)

        request = FakeHandler.requests[0]
        expected = DISPATCHER._sign(
            body, request["timestamp"], self.secret
        )
        self.assertEqual(request["signature"], expected)

    def test_transient_failure_retries_and_then_succeeds(self):
        path, _ = self.enqueue(self.make_alert("retry-1"))
        FakeHandler.statuses = [503, 202]

        self.assertEqual(DISPATCHER.main(), 1)
        self.assertTrue(path.exists())
        self.assertEqual(path.with_suffix(".retry").read_text().strip(), "1")

        self.assertEqual(DISPATCHER.main(), 0)
        self.assertFalse(path.exists())
        self.assertFalse(path.with_suffix(".retry").exists())
        self.assertEqual(len(FakeHandler.requests), 2)

    def test_retry_limit_moves_event_to_dead_letter(self):
        path, _ = self.enqueue(self.make_alert("retry-limit-1"))
        FakeHandler.statuses = [503, 503, 503, 503, 503]

        for attempt in range(4):
            self.assertEqual(DISPATCHER.main(), 1)
            self.assertTrue(path.exists(), f"event vanished on attempt {attempt + 1}")

        self.assertEqual(DISPATCHER.main(), 0)

        dead_event = self.dead / path.name
        self.assertTrue(dead_event.exists())
        self.assertFalse(path.exists())

        reason = json.loads(
            (self.dead / f"{path.stem}.reason").read_text()
        )
        self.assertEqual(reason["attempts"], 5)
        self.assertEqual(reason["reason"], "retry_limit:http_503")

    def test_permanent_http_error_dead_letters_event(self):
        path, _ = self.enqueue(self.make_alert("permanent-1"))
        FakeHandler.statuses = [401]

        self.assertEqual(DISPATCHER.main(), 0)
        self.assertFalse(path.exists())
        self.assertTrue((self.dead / path.name).exists())

        reason = json.loads(
            (self.dead / f"{path.stem}.reason").read_text()
        )
        self.assertEqual(reason["reason"], "http_401")

    def test_stale_event_is_dead_lettered_without_http_request(self):
        old_time = datetime.now(timezone.utc) - timedelta(minutes=10)
        path, _ = self.enqueue(self.make_alert("stale-1", old_time))

        self.assertEqual(DISPATCHER.main(), 0)
        self.assertFalse(path.exists())
        self.assertTrue((self.dead / path.name).exists())
        self.assertEqual(len(FakeHandler.requests), 0)

        reason = json.loads(
            (self.dead / f"{path.stem}.reason").read_text()
        )
        self.assertEqual(reason["reason"], "stale_event")

    def test_missing_timestamp_is_dead_lettered(self):
        path, _ = self.enqueue({"id": "missing-time"})
        self.assertEqual(DISPATCHER.main(), 0)
        self.assertTrue((self.dead / path.name).exists())
        self.assertEqual(len(FakeHandler.requests), 0)

    def test_future_event_is_dead_lettered(self):
        future = datetime.now(timezone.utc) + timedelta(minutes=10)
        path, _ = self.enqueue(self.make_alert("future-1", future))

        self.assertEqual(DISPATCHER.main(), 0)
        self.assertTrue((self.dead / path.name).exists())
        self.assertEqual(len(FakeHandler.requests), 0)

    def test_failed_event_does_not_block_later_event(self):
        first_time = datetime.now(timezone.utc) - timedelta(seconds=2)
        second_time = datetime.now(timezone.utc) - timedelta(seconds=1)

        first, first_body = self.enqueue(
            self.make_alert("first-ordered", first_time),
            "20261202T100000.000000Z_first.json",
        )
        second, second_body = self.enqueue(
            self.make_alert("second-ordered", second_time),
            "20261202T100001.000000Z_second.json",
        )

        FakeHandler.statuses = [503, 202]
        self.assertEqual(DISPATCHER.main(), 1)

        self.assertTrue(first.exists())
        self.assertFalse(second.exists())
        self.assertEqual(len(FakeHandler.requests), 2)
        self.assertEqual(
            [item["body"] for item in FakeHandler.requests],
            [first_body, second_body],
        )

    def test_short_hmac_secret_prevents_delivery(self):
        self.secret_file.write_bytes(b"too-short")
        self.enqueue(self.make_alert("short-secret-1"))

        self.assertEqual(DISPATCHER.main(), 1)
        self.assertEqual(len(FakeHandler.requests), 0)


class ActiveResponseQueueTests(unittest.TestCase):
    def test_concurrent_duplicate_event_is_enqueued_once(self):
        with tempfile.TemporaryDirectory(prefix="aegis-enqueue-test-") as temp:
            ACTIVE_RESPONSE.SPOOL = Path(temp)
            timestamp = datetime.now(timezone.utc)
            body = b'{"id":"concurrent-event"}'

            with ThreadPoolExecutor(max_workers=16) as pool:
                results = list(pool.map(
                    lambda _: ACTIVE_RESPONSE._write_durable(
                        body, "concurrent-event", timestamp
                    ),
                    range(16),
                ))

            queued = list(ACTIVE_RESPONSE.SPOOL.glob("*.json"))
            self.assertEqual(sum(results), 1)
            self.assertEqual(len(queued), 1)
            self.assertEqual(queued[0].read_bytes(), body)

    def test_event_filename_contains_timestamp_and_digest(self):
        with tempfile.TemporaryDirectory(prefix="aegis-filename-test-") as temp:
            ACTIVE_RESPONSE.SPOOL = Path(temp)
            timestamp = datetime(2026, 12, 2, tzinfo=timezone.utc)
            event_id = "filename-event"
            ACTIVE_RESPONSE._write_durable(b'{"id":"filename-event"}', event_id, timestamp)

            digest = hashlib.sha256(event_id.encode()).hexdigest()
            expected = f"20261202T000000.000000Z_{digest}.json"
            self.assertTrue((ACTIVE_RESPONSE.SPOOL / expected).exists())


class DispatcherIsolationTests(DispatcherQueueTests):
    def test_unexpected_event_exception_does_not_block_later_event(self):
        first, _ = self.enqueue(
            self.make_alert("unexpected-first"), "001_first.json"
        )
        second, _ = self.enqueue(
            self.make_alert("unexpected-second"), "002_second.json"
        )

        calls = []

        def deliver(path, secret):
            calls.append(path.name)
            if path == first:
                raise OSError("simulated spool failure")
            path.unlink()
            return True

        with mock.patch.object(DISPATCHER, "_deliver", side_effect=deliver):
            with mock.patch.object(DISPATCHER, "_dead_letter"):
                self.assertEqual(DISPATCHER.main(), 1)

        self.assertEqual(calls, ["001_first.json", "002_second.json"])
        self.assertTrue(first.exists())
        self.assertFalse(second.exists())

    def test_dead_letter_failure_does_not_block_later_event(self):
        first, _ = self.enqueue(
            self.make_alert("dead-letter-first"), "001_first.json"
        )
        second, _ = self.enqueue(
            self.make_alert("dead-letter-second"), "002_second.json"
        )

        calls = []

        def deliver(path, secret):
            calls.append(path.name)
            if path == first:
                raise ValueError("simulated event processing failure")
            path.unlink()
            return True

        with mock.patch.object(DISPATCHER, "_deliver", side_effect=deliver):
            with mock.patch.object(
                DISPATCHER,
                "_dead_letter",
                side_effect=OSError("simulated dead-letter disk failure"),
            ):
                self.assertEqual(DISPATCHER.main(), 1)

        self.assertEqual(calls, ["001_first.json", "002_second.json"])
        self.assertTrue(first.exists())
        self.assertFalse(second.exists())


class ActiveResponseMainTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-active-main-")
        ACTIVE_RESPONSE.SPOOL = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def run_main(self, message):
        class FakeStdin:
            def __init__(self, payload):
                self.buffer = io.BytesIO(payload)

        payload = (
            message if isinstance(message, bytes)
            else json.dumps(message).encode()
        )

        with mock.patch.object(
            ACTIVE_RESPONSE.sys, "stdin", FakeStdin(payload)
        ):
            return ACTIVE_RESPONSE.main()

    def valid_message(self, event_id="active-main-event"):
        now = datetime.now(timezone.utc).isoformat()
        alert = {
            "id": event_id,
            "timestamp": now,
            "agent": {"name": ACTIVE_RESPONSE.ALLOWED_AGENT},
            "rule": {"id": next(iter(ACTIVE_RESPONSE.ALLOWED_RULE_IDS))},
            "full_log": json.dumps({"time": now}),
        }
        return {"command": "add", "parameters": {"alert": alert}}

    def test_main_enqueues_valid_alert_and_reports_duplicate(self):
        message = self.valid_message()

        self.assertEqual(self.run_main(message), 0)
        self.assertEqual(self.run_main(message), 0)

        queued = list(ACTIVE_RESPONSE.SPOOL.glob("*.json"))
        self.assertEqual(len(queued), 1)

    def test_main_rejects_malformed_json(self):
        self.assertEqual(self.run_main(b"{invalid-json"), 1)
        self.assertEqual(list(ACTIVE_RESPONSE.SPOOL.glob("*.json")), [])

    def test_main_rejects_oversized_input(self):
        oversized = b"x" * (ACTIVE_RESPONSE.MAX_INPUT_BYTES + 1)
        self.assertEqual(self.run_main(oversized), 1)
        self.assertEqual(list(ACTIVE_RESPONSE.SPOOL.glob("*.json")), [])

    def test_main_ignores_non_add_command(self):
        self.assertEqual(self.run_main({"command": "delete"}), 0)
        self.assertEqual(list(ACTIVE_RESPONSE.SPOOL.glob("*.json")), [])

    def test_main_ignores_disallowed_agent(self):
        message = self.valid_message()
        message["parameters"]["alert"]["agent"]["name"] = "untrusted-agent"

        self.assertEqual(self.run_main(message), 0)
        self.assertEqual(list(ACTIVE_RESPONSE.SPOOL.glob("*.json")), [])


if __name__ == "__main__":
    unittest.main()
