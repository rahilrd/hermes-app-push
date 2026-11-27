"""Unit tests for per-bot ACTION alert buttons in notices.py.

Standalone: loads the local plugin package directly and seals with a throwaway X25519 key pair.
Never touches ~/.hermes or any real gateway.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import sys
import types
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _load_plugin_module(name: str):
    pkg = "hermes_app_push_unit"
    if pkg not in sys.modules:
        mod = types.ModuleType(pkg)
        mod.__path__ = [str(PLUGIN_DIR)]
        sys.modules[pkg] = mod
    full = f"{pkg}.{name}"
    if full in sys.modules:
        return sys.modules[full]
    spec = importlib.util.spec_from_file_location(full, PLUGIN_DIR / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[full] = module
    spec.loader.exec_module(module)
    return module


crypto = _load_plugin_module("crypto")
notices = _load_plugin_module("notices")


def _device_and_key() -> tuple[dict, X25519PrivateKey]:
    priv = X25519PrivateKey.generate()
    pub_b64 = base64.b64encode(priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
    device = {
        "token": "ab" * 32,
        "environment": "development",
        "topic": "co.caffeinatedcode.hermes.dev",
        "public_key": pub_b64,
    }
    return device, priv


def _unseal(priv: X25519PrivateKey, envelope: dict) -> dict:
    return crypto.open_envelope(priv, envelope)


def test_action_notice_seals_buttons_and_uses_action_category(monkeypatch):
    monkeypatch.setattr(notices, "redact", lambda text: str(text or ""))
    device, priv = _device_and_key()
    notice = notices.action(
        action_id="act-1",
        session_id="20261126_site",
        chat="Site Chotu",
        gateway_name="Home Server",
        title="Tile delivery arrived",
        body="Mark this task done or ask for a photo.",
        buttons=[
            {"id": "done", "title": "Done"},
            {"id": "pay", "title": "Approve Invoice", "money": True},
            {"id": "done", "title": "Duplicate id skipped"},
            {"id": "photo", "title": "Send Photo"},
            {"id": "extra", "title": "Fourth button capped"},
        ],
        bot="Site Chotu",
        profile="site-chotu",
    )
    assert notice.category == notices.ACTION
    req = notices.apns_request(device, notice, {"id": "inst_1", "name": "Home Server"}, open_count=1, resolved=[])
    aps = req["payload"]["aps"]
    assert aps["category"] == "ACTION"
    assert aps["alert"] == {"title": "Hermes has an action for you", "body": "Open Hermes to see it."}
    assert aps["interruption-level"] == "active"
    assert req["collapse_id"] == "act-1"

    content = _unseal(priv, req["payload"]["hermes"])
    assert content["kind"] == "action"
    assert content["category"] == "ACTION"
    assert content["bot"] == "Site Chotu"
    assert content["profile"] == "site-chotu"
    assert content["buttons"] == [
        {"id": "done", "title": "Done"},
        {"id": "pay", "title": "Approve Invoice", "money": True},
        {"id": "photo", "title": "Send Photo"},
    ]


def test_action_notice_fails_closed_when_redactor_unavailable(monkeypatch):
    monkeypatch.setattr(notices, "redact", lambda text: "")
    device, priv = _device_and_key()
    notice = notices.action(
        action_id="act-2",
        session_id="20261126_monesh",
        chat="Monesh",
        gateway_name="Home Server",
        title="Secret title",
        body="Secret body",
        buttons=[{"id": "done", "title": "Done"}],
        bot="Monesh",
    )
    assert notice.category == notices.OPEN
    req = notices.apns_request(device, notice, {"id": "inst_1", "name": "Home Server"}, open_count=0, resolved=[])
    assert req["payload"]["aps"]["category"] == "OPEN"
    content = _unseal(priv, req["payload"]["hermes"])
    assert content["buttons"] == []
    assert "Secret" not in content["title"]
    assert "Secret" not in content["body"]


def test_flagged_or_payment_approval_never_uses_action_category(monkeypatch):
    monkeypatch.setattr(notices, "redact", lambda text: str(text or ""))
    device, _priv = _device_and_key()

    flagged = notices.approval(
        request_id="req-flag",
        session_id="s1",
        chat="Pattu",
        gateway_name="Home Server",
        command="rm -rf /tmp/x",
        description="recursive delete",
        choices=["once", "deny"],
        expires_at=None,
        smart_denied=True,
    )
    flagged.extra["buttons"] = [{"id": "ok", "title": "Allow"}]
    assert flagged.category == notices.OPEN
    req_flagged = notices.apns_request(device, flagged, {"id": "inst_1", "name": "Home Server"}, open_count=1, resolved=[])
    assert req_flagged["payload"]["aps"]["category"] == "OPEN"

    payment = notices.approval(
        request_id="req-pay",
        session_id="s2",
        chat="Monesh",
        gateway_name="Home Server",
        command="Fill card Visa *4242 on https://example.com/checkout",
        description="card fill",
        choices=["once", "deny"],
        expires_at=None,
        surface=notices.PAYMENT_SURFACE,
    )
    payment.extra["buttons"] = [{"id": "fill", "title": "Fill Card", "money": True}]
    assert payment.category == notices.OPEN
    req_pay = notices.apns_request(device, payment, {"id": "inst_1", "name": "Home Server"}, open_count=1, resolved=[])
    assert req_pay["payload"]["aps"]["category"] == "OPEN"


def test_reply_with_buttons_keeps_reply_category(monkeypatch):
    monkeypatch.setattr(notices, "redact", lambda text: str(text or ""))
    device, _priv = _device_and_key()
    reply = notices.reply(
        session_id="s3",
        chat="Pattu",
        gateway_name="Home Server",
        text="Finished.",
        turn_id="t1",
        seconds=5.0,
    )
    reply.extra["buttons"] = [{"id": "ok", "title": "OK"}]
    assert reply.category == notices.REPLY
    req = notices.apns_request(device, reply, {"id": "inst_1", "name": "Home Server"}, open_count=0, resolved=[])
    assert req["payload"]["aps"]["category"] == "REPLY"


def test_a_whatsapp_watch_report_reads_as_its_card_and_draft():
    """27 Nov 2026: the push showed Watchman's hidden chat tag and dropped the draft (a code fence)."""

    report = ("<!-- wa: business:145@lid -->\n**Mum (Mum, business, 17:14)**: \"What r u saying\"\n\n"
              "```\nSorry Mum.\nJust say 1 or 2.\n```\nSource: Mike chat")
    notice = notices.task(job_id="5d59", name="WhatsApp watch", gateway_name="HQ", text=report, failed=False)
    assert notice.title == "Watchman · draft ready"
    assert notice.body == "Mum: What r u saying\nDraft: Sorry Mum. Just say 1 or 2."
    other = notices.task(job_id="x", name="Project status", gateway_name="HQ", text="<!-- x -->\nAll good", failed=False)
    assert other.body == "All good" and other.title == "Project status"


def test_a_whatsapp_watch_report_of_settled_cards_sends_no_alert():
    """28 Nov 2026: a recheck that finds nothing waiting writes a "Settled:" card, and no alert goes."""
    settled = "<!-- wa: business:1@g.us -->\n**Bhavana (ETID @ Pune Design, business, 00:16)**: Ok\nSettled: Aparna answered at 00:20"
    assert notices.quiet_watch_report("WhatsApp watch", settled)
    draft = ("<!-- wa: business:145@lid -->\n**Mum (Mum, business, 17:14)**: Hi\nSettled: done\n\n"
             "<!-- wa: business:2@lid -->\n**Shafi (Shafi, business, 17:20)**: RA3?\n```\nSending today.\n```")
    assert not notices.quiet_watch_report("WhatsApp watch", draft)
    assert notices.whatsapp_watch_body(draft) == "Shafi: RA3?\nDraft: Sending today."
    assert not notices.quiet_watch_report("Project status", settled)
