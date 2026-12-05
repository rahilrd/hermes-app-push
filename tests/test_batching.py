"""Batching and quiet hours (docs/notifications.md §2, Batches), against the plugin's own code.

Standalone, like test_notices_actions.py: loads the local package, a throwaway state folder, a fake clock
and a fake relay queue. Never touches ~/.hermes or any real gateway.
"""
from __future__ import annotations

import asyncio
import base64
import importlib
import sys
import tempfile
import time
import types
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PLUGIN_DIR = Path(__file__).resolve().parents[1]
PKG = "hermes_app_push_unit"
if PKG not in sys.modules:
    _pkg = types.ModuleType(PKG)
    _pkg.__path__ = [str(PLUGIN_DIR)]
    sys.modules[PKG] = _pkg
core = importlib.import_module(f"{PKG}.core")
notices = importlib.import_module(f"{PKG}.notices")
store_module = importlib.import_module(f"{PKG}.store")

SG, IST = ZoneInfo("Asia/Singapore"), ZoneInfo("Asia/Kolkata")


def at(zone: ZoneInfo, day: int, hour: int, minute: int = 0) -> float:
    """A moment on December ``day`` 2026 as the ``zone`` clock reads it."""
    return datetime(2026, 12, day, hour, minute, tzinfo=zone).timestamp()


class Rig:
    """A Push with one registered phone, its sends caught in ``sent``, and a clock the test sets."""

    def __init__(self, monkeypatch, zone_name: str | None):
        self.now = 0.0
        monkeypatch.setattr(time, "time", lambda: self.now)
        self.push = core.Push(store=store_module.Store(Path(tempfile.mkdtemp(prefix="app-push-batch-"))))
        self.sent: list = []
        self.push.relay.enqueue = lambda delivery: self.sent.append(delivery) or True
        key = base64.b64encode(X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
        self.now = at(SG, 7, 12)
        args = {"device_id": "phone-1", "token": "ab" * 32, "topic": "co.caffeinatedcode.hermes.dev",
                "environment": "development", "public_key": key}
        self.push.relay.ensure_installation = lambda client=None: "inst"
        self.push.register({**args, **({"time_zone": zone_name} if zone_name else {})})

    def at(self, moment: float) -> "Rig":
        self.now = moment
        return self

    def kinds(self) -> list[str]:
        return [d.label for d in self.sent]


def reply(bot: str, n: int = 1) -> notices.Notice:
    note = notices.Notice(kind="reply", id=f"r{n}", title="Chat", body="Done.", extra={"seconds": 90, "bot": bot})
    return note


def draft() -> notices.Notice:
    return notices.Notice(kind="draft", id="d1", thread="wa:business:x@s.whatsapp.net", title="", body="",
                          alert_key="k1", extra={"whatsapp": {"draft": "On my way", "sender": "Ravi"}})


def approval() -> notices.Notice:
    return notices.approval(request_id="a1", session_id="s1", chat="Chat", gateway_name="mini", command="ls",
                            description="", choices=["once", "deny"], expires_at=None)


def test_windows_follow_the_phones_clock():
    batch = lambda moment, zone: datetime.fromtimestamp(core._next_at(moment, zone, core.BATCH_HOURS), zone)
    assert batch(at(SG, 7, 9), SG).hour == 13 and batch(at(SG, 7, 9), SG).day == 7
    assert batch(at(SG, 7, 13, 0), SG).hour == 18          # on the hour: that batch has gone
    assert batch(at(SG, 7, 18, 30), SG).hour == 8 and batch(at(SG, 7, 18, 30), SG).day == 8
    assert batch(at(SG, 7, 3), SG).hour == 8 and batch(at(SG, 7, 3), SG).day == 7
    # The same instants on the India clock (UTC+5:30) read hours earlier in Singapore.
    assert core._next_at(at(IST, 7, 9), IST, core.BATCH_HOURS) == at(IST, 7, 13)
    assert core._quiet(SG, at(SG, 7, 22)) and core._quiet(SG, at(SG, 7, 7, 59)) and not core._quiet(SG, at(SG, 7, 8))
    assert core._quiet(IST, at(SG, 7, 1))  # 01:00 in Singapore is 22:30 the evening before in India
    assert core._quiet(IST, at(IST, 7, 22, 30))


def test_draft_at_23_goes_at_8(monkeypatch):
    rig = Rig(monkeypatch, "Asia/Singapore")
    rig.at(at(SG, 7, 23)).push.deliver(draft())
    assert rig.sent == []
    assert rig.at(at(SG, 8, 7, 59)).push.flush_batches() == 0 and rig.sent == []
    assert rig.at(at(SG, 8, 8, 1)).push.flush_batches() == 1
    assert rig.kinds() == ["kind=draft held"]
    assert rig.sent[0].request["expiration"] > rig.now
    assert rig.at(at(SG, 8, 8, 2)).push.flush_batches() == 0  # sent once


def test_draft_in_the_day_goes_at_once(monkeypatch):
    rig = Rig(monkeypatch, "Asia/Singapore")
    rig.at(at(SG, 7, 15)).push.deliver(draft())
    assert rig.kinds() == ["kind=draft id=d1"]


def test_report_at_9_goes_at_13_one_summary_per_bot(monkeypatch):
    rig = Rig(monkeypatch, "Asia/Singapore")
    rig.at(at(SG, 7, 9))
    for bot, n in (("Atlas", 1), ("Atlas", 2), ("Pip", 3)):
        assert rig.push.deliver(reply(bot, n)) == 1  # counted as reached, so a routine's twin stays quiet
    assert rig.sent == []
    assert rig.at(at(SG, 7, 12, 59)).push.flush_batches() == 0
    assert rig.at(at(SG, 7, 13, 1)).push.flush_batches() == 2
    assert rig.kinds() == ["kind=digest", "kind=digest"]
    assert rig.push.store.read()["held_batch"] == {}


def test_summary_counts_by_kind():
    note = notices.digest(name="Atlas", profile="atlas", counts={"reply": 2, "task": 1}, gateway_name="mini")
    assert (note.title, note.body, note.kind) == ("Atlas: 3 updates", "2 replies, 1 task finished", "background")


def test_approval_at_2_goes_at_once(monkeypatch):
    rig = Rig(monkeypatch, "Asia/Singapore")
    rig.at(at(SG, 7, 2)).push.deliver(approval())
    assert rig.kinds() == ["kind=approval id=a1"]


def test_nothing_goes_at_night_even_after_an_outage(monkeypatch):
    rig = Rig(monkeypatch, "Asia/Singapore")
    rig.at(at(SG, 7, 15)).push.deliver(reply("Atlas"))   # due 18:00, but the gateway was down
    assert rig.at(at(SG, 7, 23)).push.flush_batches() == 0 and rig.sent == []
    assert rig.at(at(SG, 8, 8, 1)).push.flush_batches() == 1


def test_held_notices_outlive_24_hours_but_not_48(monkeypatch):
    rig = Rig(monkeypatch, "Asia/Singapore")
    rig.at(at(SG, 7, 9)).push.deliver(reply("Atlas"))
    assert rig.at(at(SG, 8, 10)).push.flush_batches() == 1       # 25 hours later: still sent
    rig.sent.clear()
    rig.at(at(SG, 8, 10)).push.deliver(reply("Atlas", 2))
    assert rig.at(at(SG, 10, 11)).push.flush_batches() == 0      # 49 hours later: dropped
    assert rig.push.store.read()["held_batch"] == {}


def test_india_phone_uses_its_own_clock(monkeypatch):
    rig = Rig(monkeypatch, "Asia/Kolkata")
    rig.at(at(IST, 7, 9)).push.deliver(reply("Atlas"))          # 11:30 in Singapore
    assert rig.at(at(IST, 7, 12, 59)).push.flush_batches() == 0  # 15:29 in Singapore: not yet
    assert rig.at(at(IST, 7, 13, 1)).push.flush_batches() == 1
    rig.sent.clear()
    rig.at(at(IST, 7, 22, 30)).push.deliver(draft())            # 01:00 in Singapore, but 22:30 at the phone
    assert rig.sent == []
    assert rig.at(at(IST, 8, 7, 59)).push.flush_batches() == 0
    assert rig.at(at(IST, 8, 8, 1)).push.flush_batches() == 1


def test_register_keeps_a_good_zone_and_ignores_a_bad_one(monkeypatch):
    rig = Rig(monkeypatch, "Asia/Kolkata")
    assert rig.push.store.devices()["phone-1"]["time_zone"] == "Asia/Kolkata"
    device = rig.push.store.devices()["phone-1"]
    rig.push.register({"device_id": "phone-1", "token": device["token"], "topic": device["topic"],
                       "environment": "development", "public_key": device["public_key"], "time_zone": "Mars/Base"})
    assert rig.push.store.devices()["phone-1"]["time_zone"] == "Asia/Kolkata"
    assert core._zone({}) == ZoneInfo("Asia/Singapore")


def test_scheduled_task_through_cron_is_held(monkeypatch):
    rig = Rig(monkeypatch, "Asia/Singapore")
    rig.at(at(SG, 7, 9))
    posted = []
    rig.push.relay.post = lambda *a, **k: posted.append(a) or {"status": 200}
    message = "Cronjob Response: Nightly tidy\n(job_id: j1)\n-------------\n\nAll done."
    asyncio.run(rig.push.send_cron("all", message, "j1"))
    assert posted == [] and rig.sent == []
    assert rig.at(at(SG, 7, 13, 1)).push.flush_batches() == 1


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
