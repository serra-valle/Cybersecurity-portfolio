import asyncio
import json
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import httpx

from aegis_soar.config import Settings
from aegis_soar.main import create_app
from aegis_soar.security import sign_request


SECRET = b"aegis-integration-test-secret-32-bytes-minimum"


class ASGISyncClient:
    """Synchronous test adapter using HTTPX's ASGI transport."""

    def __init__(self, app):
        self.app = app

    def _request(self, method, path, **kwargs):
        async def send():
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://testserver",
            ) as client:
                return await client.request(method, path, **kwargs)

        return asyncio.run(send())

    def get(self, path, **kwargs):
        return self._request("GET", path, **kwargs)

    def post(self, path, **kwargs):
        return self._request("POST", path, **kwargs)

    def close(self):
        return None


def make_settings(secret_file, **overrides):
    values = {
        "secret_file": Path(secret_file),
        "allowed_agent": "kali-aegis-lab",
        "allowed_rule_ids": frozenset({"100501", "100502"}),
        "evict_rule_ids": frozenset({"100502"}),
        "allowed_namespaces": frozenset({"aegis-unified-policy"}),
        "target_label_key": "aegis.security/response-target",
        "target_label_value": "true",
        "endpoint_label_key": "aegis.security/endpoint-enabled",
        "endpoint_enabled_value": "true",
        "endpoint_disabled_value": "false",
        "quarantine_label_key": "aegis.security/status",
        "quarantine_label_value": "quarantined",
        "quarantine_policy_name": "aegis-quarantine-default-deny",
        "network_policy_enforcement_confirmed": True,
        "delete_unmanaged_pods": False,
        "max_clock_skew_seconds": 300,
        "max_alert_age_seconds": 300,
        "max_request_bytes": 1048576,
    }
    values.update(overrides)
    return Settings(**values)


def make_alert(**overrides):
    alert = {
        "id": "http-integration-event-001",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent": {"name": "kali-aegis-lab"},
        "rule": {"id": "100501"},
        "full_log": json.dumps({
            "time": datetime.now(timezone.utc).isoformat(),
            "rule": "Aegis HTTP integration test",
            "output_fields": {
                "k8s.ns.name": "aegis-unified-policy",
                "k8s.pod.name": "aegis-http-test-pod",
            },
        }),
    }
    alert.update(overrides)
    return alert


class HTTPHandlerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.secret_path = Path(self.temp.name) / "hmac.key"
        self.secret_path.write_bytes(SECRET)
        self.settings = make_settings(self.secret_path)
        self.app = create_app(self.settings, object(), object())
        self.client = ASGISyncClient(self.app)

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def post_signed(self, body):
        timestamp = str(int(time.time()))
        signature = sign_request(body, timestamp, SECRET)
        return self.client.post(
            "/v1/alerts",
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-Aegis-Timestamp": timestamp,
                "X-Aegis-Signature": signature,
            },
        )

    def test_invalid_signature_returns_401(self):
        body = json.dumps(make_alert()).encode()
        response = self.client.post(
            "/v1/alerts",
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-Aegis-Timestamp": str(int(time.time())),
                "X-Aegis-Signature": "0" * 64,
            },
        )
        self.assertEqual(response.status_code, 401)

    def test_oversized_request_returns_413(self):
        settings = make_settings(
            self.secret_path,
            max_request_bytes=1024,
        )
        client = ASGISyncClient(create_app(settings, object(), object()))
        try:
            response = client.post(
                "/v1/alerts",
                content=b"x" * 2048,
            )
            self.assertEqual(response.status_code, 413)
        finally:
            client.close()

    def test_malformed_json_returns_422(self):
        response = self.post_signed(b"{not-json")
        self.assertEqual(response.status_code, 422)

    def test_stale_original_event_returns_422(self):
        alert = make_alert()
        alert["full_log"] = json.dumps({
            "time": "2020-01-01T00:00:00Z",
            "rule": "Stale event",
            "output_fields": {
                "k8s.ns.name": "aegis-unified-policy",
                "k8s.pod.name": "aegis-http-test-pod",
            },
        })
        response = self.post_signed(json.dumps(alert).encode())
        self.assertEqual(response.status_code, 422)

    def test_wrong_agent_is_ignored(self):
        alert = make_alert(agent={"name": "untrusted-agent"})
        response = self.post_signed(json.dumps(alert).encode())
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json()["status"], "ignored")

    def test_wrong_rule_is_ignored(self):
        alert = make_alert(rule={"id": "999999"})
        response = self.post_signed(json.dumps(alert).encode())
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json()["status"], "ignored")

    def test_disallowed_namespace_is_ignored(self):
        alert = make_alert()
        record = json.loads(alert["full_log"])
        record["output_fields"]["k8s.ns.name"] = "default"
        alert["full_log"] = json.dumps(record)
        response = self.post_signed(json.dumps(alert).encode())
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json()["status"], "ignored")

    def test_short_secret_returns_503(self):
        self.secret_path.write_bytes(b"too-short")
        response = self.post_signed(json.dumps(make_alert()).encode())
        self.assertEqual(response.status_code, 503)

    def test_missing_secret_returns_503(self):
        self.secret_path.unlink()
        response = self.client.post(
            "/v1/alerts",
            content=json.dumps(make_alert()).encode(),
        )
        self.assertEqual(response.status_code, 503)

    def test_successful_alert_invokes_quarantine(self):
        body = json.dumps(make_alert()).encode()
        expected = {"status": "quarantined", "reason": "test_quarantine"}

        with patch("aegis_soar.main.quarantine_pod", return_value=expected) as action:
            response = self.post_signed(body)

        self.assertEqual(response.status_code, 202)
        action.assert_called_once()
        self.assertEqual(response.json()["status"], "quarantined")

    def test_readiness_fails_without_dataplane_attestation(self):
        settings = make_settings(
            self.secret_path,
            network_policy_enforcement_confirmed=False,
        )
        client = ASGISyncClient(create_app(settings, object(), object()))
        try:
            response = client.get("/readyz")
            self.assertEqual(response.status_code, 503)
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
