#!/usr/bin/env python3
"""Durably enqueue allowlisted Wazuh Active Response alerts for Aegis SOAR."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_INPUT_BYTES = 1_048_576
ALLOWED_AGENT = os.getenv("AEGIS_ALLOWED_AGENT", "kali-aegis-lab")
ALLOWED_RULE_IDS = {"100501", "100502"}
SPOOL = Path(os.getenv(
    "AEGIS_SOAR_SPOOL_DIR",
    "/var/ossec/queue/aegis-soar/pending",
))


def _event_timestamp(alert: dict[str, Any]) -> datetime | None:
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
        return None

    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None

    if parsed.tzinfo is None:
        return None

    return parsed.astimezone(timezone.utc)


def _write_durable(body: bytes, event_id: str, timestamp: datetime | None) -> bool:
    SPOOL.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(SPOOL, 0o700)

    digest = hashlib.sha256(event_id.encode("utf-8")).hexdigest()
    prefix = (
        timestamp.strftime("%Y%m%dT%H%M%S.%fZ")
        if timestamp
        else "00000000T000000.000000Z"
    )
    destination = SPOOL / f"{prefix}_{digest}.json"
    lock_path = SPOOL / ".enqueue.lock"

    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)

        # Check all timestamp prefixes while holding the lock.
        if any(SPOOL.glob(f"*_{digest}.json")):
            print("aegis_active_response duplicate_ignored", file=sys.stderr)
            return False

        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".aegis-", dir=SPOOL
        )
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(body)
                handle.flush()
                os.fsync(handle.fileno())

            # Hard-link creation is atomic and cannot overwrite an existing event.
            os.link(temporary_name, destination)

            directory_fd = os.open(SPOOL, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)

            return True
        finally:
            if os.path.exists(temporary_name):
                os.unlink(temporary_name)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)

def main() -> int:
    raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        print("aegis_active_response rejected oversized input", file=sys.stderr)
        return 1

    try:
        message: Any = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        print("aegis_active_response rejected invalid JSON", file=sys.stderr)
        return 1

    if not isinstance(message, dict) or message.get("command") != "add":
        return 0

    parameters = message.get("parameters")
    alert = parameters.get("alert") if isinstance(parameters, dict) else None
    if not isinstance(alert, dict):
        return 0

    rule = alert.get("rule") or {}
    agent = alert.get("agent") or {}
    rule_id = str(rule.get("id", ""))
    agent_name = str(agent.get("name", ""))

    if rule_id not in ALLOWED_RULE_IDS or agent_name != ALLOWED_AGENT:
        return 0

    body = json.dumps(alert, sort_keys=True, separators=(",", ":")).encode("utf-8")
    event_id = str(alert.get("id") or hashlib.sha256(body).hexdigest())

    try:
        enqueued = _write_durable(body, event_id, _event_timestamp(alert))
    except (OSError, ValueError, TypeError) as exc:
        print(
            f"aegis_active_response enqueue_failed error={type(exc).__name__}",
            file=sys.stderr,
        )
        return 1

    if not enqueued:
        print(
            f"aegis_active_response duplicate_ignored "
            f"event_id={hashlib.sha256(event_id.encode()).hexdigest()[:16]}",
            file=sys.stderr,
        )
        return 0

    print(
        f"aegis_active_response enqueued rule_id={rule_id} "
        f"event_id={hashlib.sha256(event_id.encode()).hexdigest()[:16]}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
