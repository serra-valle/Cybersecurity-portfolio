#!/usr/bin/env python3
"""Sign, age-check and reliably deliver queued Wazuh alerts."""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import shutil
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SPOOL_ROOT = Path(os.getenv("AEGIS_SOAR_SPOOL_ROOT", "/var/ossec/queue/aegis-soar"))
PENDING = SPOOL_ROOT / "pending"
DEAD_LETTER = SPOOL_ROOT / "dead-letter"
LOCK_FILE = SPOOL_ROOT / "dispatcher.lock"
SECRET_FILE = Path(os.getenv("AEGIS_SOAR_HMAC_SECRET_FILE", "/etc/aegis-soar/hmac.key"))
WEBHOOK_URL = os.getenv("AEGIS_SOAR_WEBHOOK_URL", "http://127.0.0.1:18080/v1/alerts")
TIMEOUT_SECONDS = 8
MAX_EVENT_AGE_SECONDS = int(os.getenv("AEGIS_MAX_ALERT_AGE_SECONDS", "300"))
MAX_DELIVERY_ATTEMPTS = int(os.getenv("AEGIS_MAX_DELIVERY_ATTEMPTS", "5"))
TRANSIENT_STATUSES = {408, 425, 429, 500, 502, 503, 504}


def _sign(body: bytes, timestamp: str, secret: bytes) -> str:
    message = timestamp.encode("ascii") + b"." + body
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def _original_event_time(alert: dict[str, Any]) -> datetime:
    value = alert.get("timestamp")
    full_log = alert.get("full_log")

    if isinstance(full_log, str):
        try:
            record = json.loads(full_log)
            if isinstance(record, dict) and record.get("time"):
                value = record["time"]
        except (json.JSONDecodeError, TypeError):
            pass

    if not isinstance(value, str) or not value.strip():
        raise ValueError("missing_event_timestamp")

    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("invalid_event_timestamp") from exc

    if parsed.tzinfo is None:
        raise ValueError("timezone_missing")

    return parsed.astimezone(timezone.utc)


def _retry_file(path: Path) -> Path:
    return path.with_suffix(".retry")


def _attempts(path: Path) -> int:
    try:
        return max(0, int(_retry_file(path).read_text(encoding="ascii").strip()))
    except FileNotFoundError:
        return 0
    except (ValueError, OSError):
        # Corrupt state must not reset the retry budget.
        return MAX_DELIVERY_ATTEMPTS


def _write_attempts(path: Path, attempts: int) -> None:
    destination = _retry_file(path)
    descriptor, temporary_name = tempfile.mkstemp(prefix=".retry-", dir=path.parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="ascii") as handle:
            handle.write(f"{attempts}\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, destination)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)


def _dead_letter(path: Path, reason: str, attempts: int) -> None:
    DEAD_LETTER.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(DEAD_LETTER, 0o700)

    target = DEAD_LETTER / path.name
    shutil.move(str(path), str(target))

    retry_path = _retry_file(path)
    if retry_path.exists():
        shutil.move(str(retry_path), str(DEAD_LETTER / retry_path.name))

    reason_path = DEAD_LETTER / f"{path.stem}.reason"
    reason_path.write_text(
        json.dumps({
            "reason": reason,
            "attempts": attempts,
            "dead_lettered_at": datetime.now(timezone.utc).isoformat(),
        }, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.chmod(reason_path, 0o600)
    print(f"aegis_dispatch dead_letter event_file={path.name} reason={reason}")


def _deliver(path: Path, secret: bytes) -> bool:
    try:
        body = path.read_bytes()
        alert = json.loads(body)
        if not isinstance(alert, dict):
            raise ValueError("alert_not_object")

        event_time = _original_event_time(alert)
        age = (datetime.now(timezone.utc) - event_time).total_seconds()

        if age > MAX_EVENT_AGE_SECONDS:
            _dead_letter(path, "stale_event", _attempts(path))
            return True

        if age < -MAX_EVENT_AGE_SECONDS:
            _dead_letter(path, "future_event_timestamp", _attempts(path))
            return True

    except (OSError, json.JSONDecodeError, ValueError) as exc:
        _dead_letter(path, str(exc) or type(exc).__name__, _attempts(path))
        return True

    attempts = _attempts(path) + 1
    _write_attempts(path, attempts)

    # This is the transport-signing time, not the original event time.
    timestamp = str(int(time.time()))
    request = urllib.request.Request(
        WEBHOOK_URL,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Aegis-Timestamp": timestamp,
            "X-Aegis-Signature": _sign(body, timestamp, secret),
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            if response.status in (200, 202):
                path.unlink(missing_ok=True)
                _retry_file(path).unlink(missing_ok=True)
                print(f"aegis_dispatch delivered event_file={path.name} status={response.status}")
                return True

            if response.status in TRANSIENT_STATUSES:
                reason = f"http_{response.status}"
            else:
                _dead_letter(path, f"http_{response.status}", attempts)
                return True

    except urllib.error.HTTPError as exc:
        if exc.code in TRANSIENT_STATUSES:
            reason = f"http_{exc.code}"
        else:
            _dead_letter(path, f"http_{exc.code}", attempts)
            return True

    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = f"transport_{type(exc).__name__}"

    if attempts >= MAX_DELIVERY_ATTEMPTS:
        _dead_letter(path, f"retry_limit:{reason}", attempts)
        return True

    print(
        f"aegis_dispatch retry_scheduled event_file={path.name} "
        f"attempt={attempts}/{MAX_DELIVERY_ATTEMPTS} reason={reason}"
    )
    return False


def main() -> int:
    PENDING.mkdir(mode=0o700, parents=True, exist_ok=True)
    SPOOL_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_descriptor = os.open(LOCK_FILE, os.O_CREAT | os.O_RDWR, 0o600)

    try:
        fcntl.flock(lock_descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock_descriptor)
        return 0

    had_delivery_failure = False
    try:
        secret = SECRET_FILE.read_bytes().strip()
        if len(secret) < 32:
            print("aegis_dispatch secret_missing_or_too_short")
            return 1

        for path in sorted(PENDING.glob("*.json")):
            try:
                if not _deliver(path, secret):
                    # Retryable delivery failure; continue with later events.
                    had_delivery_failure = True
            except Exception as exc:
                # Isolate unexpected per-event failures. A failed dead-letter
                # operation must not prevent processing the remaining queue.
                had_delivery_failure = True
                print(
                    f"aegis_dispatch event_processing_error "
                    f"event_file={path.name} error={type(exc).__name__}"
                )
                try:
                    if path.exists():
                        _dead_letter(
                            path,
                            f"processing_error:{type(exc).__name__}",
                            _attempts(path),
                        )
                except Exception as dead_letter_exc:
                    print(
                        f"aegis_dispatch dead_letter_error "
                        f"event_file={path.name} "
                        f"error={type(dead_letter_exc).__name__}"
                    )
                continue

        return 1 if had_delivery_failure else 0

    except OSError as exc:
        print(f"aegis_dispatch startup_error error={type(exc).__name__}")
        return 1
    finally:
        os.close(lock_descriptor)


if __name__ == "__main__":
    raise SystemExit(main())
