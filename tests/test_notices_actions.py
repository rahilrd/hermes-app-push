"""Unit tests for per-bot ACTION alert buttons in notices.py.

Standalone: loads the local plugin package directly and seals with a throwaway X25519 key pair.
Never touches ~/.hermes or any real gateway.
"""
from __future__ import annotations

import base64
import importlib.util
import json
from datetime import datetime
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


def test_watchman_payload_is_active_redacted_and_sealed(monkeypatch):
    monkeypatch.setattr(notices, "redact", lambda text: text.replace("raw-secret", "[redacted]"))
    device, key = _device_and_key()
    gateway = {"id": "inst_1", "name": "Home Server"}
    report = ("<!-- wa: business:145@lid -->\n**Ada (Project group, business, 17:14)**: Is raw-secret printed?\n"
              "```\nNo.\n\nHere is raw-secret.\n```\nSource: Test fixture")
    notice, = notices.whatsapp_cards(report, now=_AT)
    push = notices.apns_request(device, notice, gateway, open_count=0, resolved=[])
    assert push["priority"] == 10
    assert len(push["collapse_id"]) == 63 and push["collapse_id"].startswith("wa:")
    raw = json.dumps(push)
    assert not any(text in raw for text in ("Ada", "Project group", "145@lid", "raw-secret", "[redacted]", "Home Server"))
    assert push["payload"]["aps"]["interruption-level"] == "active"
    assert push["payload"]["aps"]["alert"] == {"title": "Draft ready", "body": "Open Hermes to see it."}
    assert push["payload"]["aps"]["category"] == "DRAFT"
    content = _unseal(key, push["payload"]["hermes"])
    assert content["thread"] == "wa:business:145@lid"
    assert content["whatsapp"] == {"card_id": notice.id, "account": "business", "jid": "145@lid",
                                   "sender": "Ada", "chat": "Project group", "incoming": "Is [redacted] printed?",
                                   "draft": "No.\n\nHere is [redacted]."}


def test_long_draft_never_offers_to_copy_an_excerpt(monkeypatch):
    monkeypatch.setattr(notices, "redact", lambda text: text)
    device, key = _device_and_key()
    gateway = {"id": "inst_1", "name": "Home Server"}
    long_draft = "你好🎈" * 1_000
    notice, = notices.whatsapp_cards(f"<!-- wa: personal:2@lid -->\n**Ava**: Hi\nDraft: {long_draft}")
    push = notices.apns_request(device, notice, gateway, open_count=0, resolved=[])
    assert len(json.dumps(push["payload"]).encode()) <= notices.MAX_PAYLOAD
    assert push["payload"]["aps"]["category"] == "DRAFT_NOTE"
    sealed = _unseal(key, push["payload"]["hermes"])["whatsapp"]
    assert sealed["draft_unavailable"] and "draft" not in sealed
    assert notice.extra["whatsapp"]["draft"] == long_draft


def test_settled_untagged_and_widget_cards_do_not_notify():
    report = ("<!-- wa: business:1@g.us -->\n**Bea**: Thanks\nSettled: Answered.\n"
              "<!-- wa: personal:2@lid -->\n**Mae**: Please transfer.\n"
              '```widget\n{"type":"approval","money":true}\n```\n'
              "**Kit** (business, 17:14): See you\n```\nBye\n```")
    assert notices.whatsapp_cards(report, now=_AT) == []
    other, = notices.cron_notices(job_id="x", name="Project status", gateway_name="HQ", text=report, failed=False)
    assert other.kind == "task" and other.title == "Project status"
    failed, = notices.cron_notices(job_id="x", name="WhatsApp watch", gateway_name="HQ", text="Failed", failed=True)
    assert failed.kind == "task_failed"


_AT = datetime(2026, 11, 29, 21, 0).astimezone()


def test_watchman_message_time_reads_the_header():
    at = _AT
    assert notices.message_time("Mital (Personal, 26 Nov, 1:31 pm)", at) == at.replace(day=26, hour=13, minute=31, second=0, microsecond=0)
    assert notices.message_time("Ada (Project group, business, 17:14)", at) == at.replace(hour=17, minute=14, second=0, microsecond=0)
    # A time alone later than now is yesterday's.
    assert notices.message_time("Bo (business, 11:50 pm)", at) == at.replace(day=28, hour=23, minute=50, second=0, microsecond=0)
    assert notices.message_time("Cy (business, 31 Dec 2025, 9:05 am)", at).year == 2025
    assert notices.message_time("Di (personal)", at) is None
    new_year = datetime(2027, 1, 1, 9, 0).astimezone()
    assert notices.message_time("Ed (business, 31 Dec, 11:00 pm)", new_year).year == 2026


def test_watchman_alerts_once_per_message_and_never_for_old_ones():
    card = "<!-- wa: personal:150@lid -->\n**Mital (Personal, {when})**: I need to talk\nDraft: {draft}"
    first, = notices.whatsapp_cards(card.format(when="29 Nov, 8:40 pm", draft="Calling you now."), now=_AT)
    reworded, = notices.whatsapp_cards(card.format(when="29 Nov, 8:40 pm", draft="I'll call you shortly."), now=_AT)
    assert first.id != reworded.id and first.alert_key == reworded.alert_key
    other, = notices.whatsapp_cards(card.format(when="29 Nov, 8:45 pm", draft="Calling you now."), now=_AT)
    assert other.alert_key != first.alert_key
    # 80 hours old, as Mital's was on 29 Nov 2026: drafted, never alerted.
    assert notices.whatsapp_cards(card.format(when="26 Nov, 1:31 pm", draft="Sorry I missed you."), now=_AT) == []
    assert len(notices.whatsapp_cards(card.format(when="29 Nov, 9:05 am", draft="Hi"), now=_AT)) == 1
    assert notices.whatsapp_cards(card.format(when="29 Nov, 8:59 am", draft="Hi"), now=_AT) == []


def test_watchman_reads_a_header_time_in_hermes_zone_not_the_hosts(monkeypatch):
    """R-321: on a UTC host a header "1:39 pm" written in Singapore time read as 13:39 UTC, so a
    minute-old message looked 16 hours old and its alert was dropped."""
    import time

    import pytest
    hermes_time = pytest.importorskip("hermes_time")
    from datetime import timedelta
    from zoneinfo import ZoneInfo
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    monkeypatch.setenv("HERMES_TIMEZONE", "Asia/Singapore")
    hermes_time.reset_cache()
    try:
        sent = datetime.now(ZoneInfo("Asia/Singapore"))
        card = "<!-- wa: personal:150@lid -->\n**Mital (Personal, {when})**: I need to talk\nDraft: Calling you now."
        # A time alone (the app's form for today) and a day with a time 20 hours back, past ALERT_MAX_AGE.
        assert len(notices.whatsapp_cards(card.format(when=f"{sent:%H:%M}"))) == 1
        old = sent - timedelta(hours=20)
        assert notices.whatsapp_cards(card.format(when=f"{old.day} {old:%b}, {old:%H:%M}")) == []
    finally:
        monkeypatch.undo()
        time.tzset()
        hermes_time.reset_cache()


def test_draft_alert_names_the_sender_and_what_they_asked_without_phone_numbers(monkeypatch):
    """R-410: the Watchman alert shows who wrote and the first line they asked, never a phone number."""
    monkeypatch.setattr(notices, "redact", lambda text: text)
    report = ("<!-- wa: business:6591234567@s.whatsapp.net -->\n"
              "**Shafi (Business, 20:40)**: \"Can you confirm the panel size for the master wardrobe, "
              "and is the laminate 1 mm or 0.8 mm?\"\n"
              "```\nConfirmed, 2400 x 600 mm.\n```\nSource: Test fixture\n\n"
              "<!-- wa: business:120363@g.us -->\n"
              "**+91 98765 43210 (Pune Site Team, business, 20:45)**: Call me on +65 9123 4567 about the 2026-12-03 drop\n"
              "```\nWill call.\n```\nSource: Test fixture")
    direct, group = (card.extra["whatsapp"] for card in notices.whatsapp_cards(report, now=_AT))
    assert (direct["sender"], direct["chat"]) == ("Shafi", "")  # one name, not "Shafi · Shafi"
    assert direct["incoming"] == "Can you confirm the panel size for the master wardrobe, and is the laminate 1 mm…"
    assert len(direct["incoming"]) <= 81
    assert (group["sender"], group["chat"]) == ("", "Pune Site Team")
    assert group["incoming"] == "Call me on [number] about the 2026-12-03 drop"
    assert not any(digits in json.dumps([direct, group]) for digits in ("98765", "43210", "9123 4567"))


def test_phone_numbers_are_masked_by_shape_and_the_lock_screen_names_the_gateway(monkeypatch):
    """R-410 review: a number before a full stop or comma, and "(+65) ...", are masked whole; an invoice
    number or a date is not. A hidden preview says "Draft ready on <gateway>"."""
    assert notices.no_phone("Call +91 98765 43210.", "[number]") == "Call [number]."
    assert notices.no_phone("Call +91 98765 43210, then send", "[number]") == "Call [number], then send"
    assert notices.no_phone("Ring (+65) 8123-4567 now", "[number]") == "Ring [number] now"
    assert notices.no_phone("Mobile 98765 43210 or 9876543210", "[number]") == "Mobile [number] or [number]"
    for kept in ("Inv 20250708 is due", "Drop on 2026-12-03", "INR 1,51,71,535 paid", "Panel 2400 x 600 mm"):
        assert notices.no_phone(kept, "[number]") == kept
    monkeypatch.setattr(notices, "redact", lambda text: text)
    # The header time is now's, so the alert is never "old" whatever the hour the test runs.
    report = f"<!-- wa: business:145@lid -->\n**Ada (Business, {notices._hermes_now():%H:%M})**: Hi\nDraft: Hello"
    card, = notices.cron_notices(job_id="x", name="WhatsApp watch", gateway_name="Home Server", text=report, failed=False)
    assert card.hidden == "Draft ready on Home Server"


# R-370: a failed scheduled task alerts once, with one plain reason line and Run Again.
_GENERIC = ("⚠️ Cron 'Morning brief' failed: Connection refused by mail server. See the full run with "
            "`hermes cron runs abc123` (output saved under ~/.hermes/cron/output/abc123/); run it again with "
            "`hermes cron run abc123`, edit it with `hermes cron edit abc123`, or pause it with `hermes cron pause abc123`.")
_STALL = ("⚠️ Cron 'Site Chotu digest' failed: the job stalled, it stopped doing anything for too long and was cut "
          "off. Check what it was doing in the saved output under ~/.hermes/cron/output/x/ (`hermes cron runs x`), "
          "then run it again with `hermes cron run x`.")


def test_failure_reason_is_one_plain_line():
    assert notices.failure_reason(_GENERIC) == "Connection refused by mail server."
    assert notices.failure_reason(_STALL) == ("The job stalled, it stopped doing anything for too long and was "
                                              "cut off.")
    assert notices.failure_reason("Failed") == ""


def test_failed_task_carries_run_again_and_reason(monkeypatch):
    monkeypatch.setattr(notices, "redact", lambda text: str(text or "").replace("s3cret", "***"))
    n, = notices.cron_notices(job_id="abc123", name="Morning brief", gateway_name="HQ", text=_GENERIC, failed=True)
    assert n.kind == "task_failed" and n.body == "Connection refused by mail server."
    assert n.extra["job_id"] == "abc123" and n.extra["buttons"] == [{"id": "run_again", "title": "Run Again"}]
    assert n.category == notices.ACTION
    # A finished task, and a failure with no job id to run, keep the plain TASK card.
    ok, = notices.cron_notices(job_id="abc123", name="Morning brief", gateway_name="HQ", text="Done", failed=False)
    assert "buttons" not in ok.extra and ok.category == notices.TASK
    anon, = notices.cron_notices(job_id="", name="Watch", gateway_name="HQ", text=_GENERIC, failed=True)
    assert "buttons" not in anon.extra and anon.category == notices.TASK


def test_failed_task_reason_is_redacted_and_never_raw(monkeypatch):
    monkeypatch.setattr(notices, "redact", lambda text: str(text or "").replace("s3cret", "***"))
    leaked = "⚠️ Cron 'Sync' failed: token s3cret rejected. See the full run with `hermes cron runs j`."
    n, = notices.cron_notices(job_id="j", name="Sync", gateway_name="HQ", text=leaked, failed=True)
    assert n.body == "Token *** rejected."
    # The cause isn't on the first line: "Failed." only, never Hermes' multi-line text.
    later = "Run summary\nsecond line s3cret\n⚠️ Cron 'Sync' failed: boom."
    n, = notices.cron_notices(job_id="j", name="Sync", gateway_name="HQ", text=later, failed=True)
    assert n.body == "Failed."
    # A redactor that can't run fails closed.
    monkeypatch.setattr(notices, "redact", lambda text: "")
    n, = notices.cron_notices(job_id="j", name="Sync", gateway_name="HQ", text=leaked, failed=True)
    assert n.body == "Failed."


def test_card_with_uncaptured_text_makes_no_notice():
    report = ("<!-- wa: business:1@s.whatsapp.net -->\n**Ava (Chat, business, 4 Dec 02:15)**: Message text not captured "
              "because the watch output was truncated\nNeeds you: Reply to Ava.")
    assert notices.whatsapp_cards(report, now=_AT) == []
