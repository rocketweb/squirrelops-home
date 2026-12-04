"""Unit tests for alert dispatcher -- device info toggle."""

from __future__ import annotations

from squirrelops_home_sensor.alerts.dispatcher import format_slack_payload


def test_format_slack_payload_with_device_info():
    """Detailed mode includes source_mac and device_id."""
    payload = {
        "severity": "high",
        "title": "Decoy Trip",
        "alert_type": "decoy.trip",
        "source_ip": "192.168.1.50",
        "source_mac": "AA:BB:CC:DD:EE:FF",
        "device_id": 42,
        "created_at": "2026-01-01T00:00:00Z",
    }
    result = format_slack_payload(payload, include_device_info=True)
    blocks_text = str(result["blocks"])
    assert "AA:BB:CC:DD:EE:FF" in blocks_text
    assert "42" in blocks_text


def test_format_slack_payload_without_device_info():
    """Default mode excludes source_mac and device_id."""
    payload = {
        "severity": "high",
        "title": "Decoy Trip",
        "alert_type": "decoy.trip",
        "source_ip": "192.168.1.50",
        "source_mac": "AA:BB:CC:DD:EE:FF",
        "device_id": 42,
        "created_at": "2026-01-01T00:00:00Z",
    }
    result = format_slack_payload(payload, include_device_info=False)
    blocks_text = str(result["blocks"])
    assert "AA:BB:CC:DD:EE:FF" not in blocks_text


def test_slack_digest_lists_titles_without_identifiers():
    from squirrelops_home_sensor.alerts.dispatcher import format_slack_digest

    payloads = [
        {
            "severity": "high", "title": f"Decoy tripped {i}", "source_ip": "192.0.2.9",
            "source_mac": "00:00:5e:00:53:09", "summary": "secret detail",
            "created_at": "2026-12-02T10:00:00Z",
        }
        for i in range(25)
    ]
    message = format_slack_digest(payloads)
    rendered = str(message)

    assert message["text"] == "25 SquirrelOps alerts were held while Slack was unreachable"
    assert "Decoy tripped 0" in rendered and "Decoy tripped 19" in rendered
    assert "Decoy tripped 20" not in rendered
    assert "and 5 more" in rendered
    for leaked in ("192.0.2.9", "00:00:5e", "secret detail"):
        assert leaked not in rendered


def test_slack_message_says_when_it_was_delivered_late():
    payload = {
        "severity": "high", "title": "Decoy tripped", "created_at": "2026-12-02T10:00:00Z",
        "delivery": {"attempt": 3, "delayed_seconds": 1840},
    }
    message = format_slack_payload(payload)
    assert "Delivered late: attempt 3, 30 min after the alert" in str(message)
    assert "Delivered late" not in str(format_slack_payload({**payload, "delivery": None}))
