"""Alerting. Sends Slack-compatible JSON to SECRETSENTRY_WEBHOOK_URL (works with Slack/Teams/Discord-style
incoming webhooks). Only ever sends the masked secret, never the raw value.

SECRETSENTRY_ALERT_MIN = low|medium|high|critical (default: high)
"""
from __future__ import annotations

import json
import os
import time
import urllib.request

RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def threshold() -> int:
    return RANK.get(os.environ.get("SECRETSENTRY_ALERT_MIN", "high"), 2)


def should_alert(severity: str) -> bool:
    return RANK.get(severity, 0) >= threshold()


def webhook_sink(url: str):
    def send(f: dict) -> None:
        body = {"text": f":rotating_light: SecretSentry {f['severity'].upper()} (score {f['score']}): "
                        f"{f['service']} secret `{f['masked']}` status={f['status']} in {f['location_count']} location(s)"}
        req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10).read()
    return send


def default_sink():
    url = os.environ.get("SECRETSENTRY_WEBHOOK_URL")
    return webhook_sink(url) if url else None


def deliver(sink, finding: dict) -> float | None:
    """Send an alert; return delivery latency in ms (None on failure). Never raises into the pipeline."""
    t0 = time.perf_counter()
    try:
        sink(finding)
    except Exception:
        return None
    return round((time.perf_counter() - t0) * 1000, 1)
