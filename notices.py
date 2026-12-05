"""What each Hermes event sends (docs/notifications.md §2), as data.

``Notice`` is the content the app shows; it is sealed per device. ``apns_request`` wraps it with the
routing fields the relay and APNs need: category, interruption level, collapse id, expiry, and a
fallback alert that names only the kind ("Hermes needs your OK") so nothing readable leaves the
gateway even if the extension can't decrypt.

Never put a secret, password, code or sudo password in a notice. Hooks never hand those to plugins,
and every command or prompt text that does go in is passed through Hermes's redactor first.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import logging
import re
import time
from datetime import datetime, timedelta
from dataclasses import asdict, dataclass, field
from typing import Any

from . import crypto

APPROVAL, QUESTION, REPLY, MESSAGE, TASK, OPEN = "APPROVAL", "QUESTION", "REPLY", "MESSAGE", "TASK", "OPEN"
CARD, BOARD = "CARD", "BOARD"  # a board card needs you (Reply, Open); a card's other news (Open)
MEMORY = "MEMORY"  # an approval titled "Save to memory?": Save, Don't Save (docs/memory.md)
DRAFT, DRAFT_NOTE = "DRAFT", "DRAFT_NOTE"
ACTION = "ACTION"  # per-bot alert with 1 to 3 plugin-supplied buttons (id, title, money)
# A card fill waiting for the person's OK (tools/browser_vault_tool.py _confirm_payment_fill): Hermes
# asks through the gateway's approval queue under this surface, and the app answers it only on its card,
# with Face ID (docs/web.md §4.3).
PAYMENT_SURFACE = "vault-payment"

KINDS = {
    # kind: (category, interruption level, relevance, fallback title)
    "approval": (APPROVAL, "time-sensitive", 1.0, "Hermes needs your OK"),
    "question": (QUESTION, "time-sensitive", 0.9, "Hermes has a question"),
    "password": (OPEN, "time-sensitive", 1.0, "Hermes needs a password"),
    "reply": (REPLY, "active", 0.5, "Hermes replied"),
    "task": (TASK, "passive", 0.3, "A scheduled task finished"),
    "task_failed": (TASK, "active", 0.6, "A scheduled task failed"),
    "draft": (DRAFT, "active", 0.6, "Draft ready"),
    "message": (MESSAGE, "active", 0.6, "New message"),
    "background": (OPEN, "passive", 0.2, "Background work finished"),
    "test": (OPEN, "active", 0.4, "Push notifications are on"),
    # The Board (docs/board.md §5). Never "task": in the app, tasks are scheduled jobs.
    "card_needs_you": (CARD, "time-sensitive", 1.0, "A card needs you"),
    "card_review": (BOARD, "active", 0.6, "A card is ready for review"),
    "card_stopped": (BOARD, "active", 0.6, "A card stopped"),
    "card_done": (BOARD, "passive", 0.3, "A card is done"),
    # What Hermes Learned (docs/learned.md): a tidy that changed something. Opens Tidying.
    "tidied": (OPEN, "passive", 0.2, "Hermes tidied its skills"),
    # A widget request in a reply (docs/widgets.md §12): Open only, answered on its card.
    "widget": (OPEN, "time-sensitive", 1.0, "Hermes needs your OK"),
    # A per-bot alert with 1 to 3 plugin-supplied buttons (id, title, money).
    "action": (ACTION, "active", 0.8, "Hermes has an action for you"),
}
CARD_KINDS = ("card_needs_you", "card_review", "card_stopped", "card_done")

MAX_BODY = 400
MAX_COMMAND = 600
MAX_CHOICES = 3
MAX_BUTTONS = 3
MAX_BUTTON_ID = 40
MAX_BUTTON_TITLE = 40
MAX_PAYLOAD = 4096  # the relay's limit on a payload's JSON, and APNs's


@dataclass
class Notice:
    kind: str
    id: str
    title: str
    body: str
    subtitle: str = ""
    hidden: str = ""           # Lock Screen text when details are hidden: the kind and the gateway
    thread: str = ""           # threadIdentifier: the chat (session key), room id or task id
    summary: str = ""          # summaryArgument: the chat title
    session_id: str = ""       # durable session key, for opening the chat
    request_id: str = ""       # what an answer (approval.respond / clarify) targets
    expires_at: float | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    # One WhatsApp message, however often Watchman re-cards it: a Watchman alert is sent once per key.
    alert_key: str = ""

    @property
    def category(self) -> str:
        if opens_only(self):
            return OPEN
        if self.kind == "approval" and self.extra.get("memory"):
            return MEMORY
        if self.kind == "action" or (self.kind == "task_failed" and self.extra.get("buttons")):
            return ACTION if self.extra.get("buttons") else OPEN
        if self.kind == "draft" and not self.extra["whatsapp"].get("draft"):
            return DRAFT_NOTE
        return KINDS[self.kind][0]

    def content(self, gateway: dict, open_count: int, resolved: list[str], read: dict | None = None) -> dict:
        """``read``: the chats and rooms read lately (``store.recent_reads``), so the service extension clears
        their notifications whenever this one arrives (docs/notifications.md §2, Reading)."""
        fields = asdict(self)
        extra = fields.pop("extra")
        data = {k: v for k, v in fields.items() if v not in ("", None, {})}
        data.update(extra)
        data.update({"v": 1, "category": self.category, "gateway": gateway, "open": open_count,
                     "resolved": resolved[:20], "sent_at": round(time.time(), 3)})
        if read and (read.get("chats") or read.get("rooms")):
            data["read"] = {"chats": [list(r) for r in read.get("chats") or []],
                            "rooms": [list(r) for r in read.get("rooms") or []]}
        return data


# -- text helpers ------------------------------------------------------------------------------------

def redact(text: str) -> str:
    """Hermes's own redactor, forced; empty when it can't run (never fall back to the raw text)."""
    if not text:
        return ""
    try:
        from agent.redact import redact_sensitive_text
        return redact_sensitive_text(str(text), force=True)
    except Exception:
        return ""


ELLIPSIS = "…"


def clip(text: str, limit: int) -> str:
    """The text on one line in at most ``limit`` UTF-8 bytes: the relay and APNs count bytes, and a
    character outside ASCII takes two to four."""
    return cut(re.sub(r"\s+", " ", str(text or "")).strip(), limit)


def cut(text: str, limit: int) -> str:
    """``text`` in at most ``limit`` UTF-8 bytes, cut between characters and ended with "…" when cut:
    the app reads that as clipped, and a clipped command never offers Allow (security scan F7)."""
    data = text.encode()
    if len(data) <= limit:
        return text
    kept = data[: max(0, limit - len(ELLIPSIS.encode()))].decode("utf-8", errors="ignore")
    return kept.rstrip() + ELLIPSIS


# Every pattern here reads reply, room and cron text the agent wrote, so none may take more than
# one pass over it: a run of "[" with no "]", a long word inside ::widget{…}, or many lines of blank
# space made the earlier ones quadratic, holding the GIL for seconds (security scan F28).
_MARKDOWN = [(re.compile(r"```.*?```", re.S), " "), (re.compile(r"`([^`]*)`"), r"\1"),
             (re.compile(r"\*\*([^*]+)\*\*"), r"\1"), (re.compile(r"(?<!\w)\*([^*]+)\*(?!\w)"), r"\1"),
             (re.compile(r"^#+[ \t]*", re.M), ""), (re.compile(r"\[([^\[\]\n]+)\]\([^()\n]+\)"), r"\1"),
             (re.compile(r"^[ \t]*[-*+][ \t]+", re.M), "• ")]
# What a notice reads of a reply: its opening lines are all it shows.
MAX_PLAIN = 64_000


_WIDGET_OPEN = re.compile(r"(`{3,})widget")
_WIDGET_LINE = re.compile(r"^[ \t]*::widget\{(?P<attrs>[^\n]*)\}[ \t]*$", re.M)
_WIDGET_ATTR = re.compile(r'(?<![\w-])([A-Za-z_][\w-]*)\s*=\s*"((?:[^"\\]|\\.)*)"')
PRIVATE_WIDGET = "Hermes sent a widget."


def _stored_widget(widget_id: str) -> dict | None:
    """The newest revision hermes-app-widgets stored for a directive's id, if that plugin runs here."""
    if not re.fullmatch(r"w_[A-Za-z0-9]{6,40}", widget_id or ""):
        return None
    try:
        from .store import _root_home
        from pathlib import Path
        record = json.loads((Path(_root_home()) / "widgets" / f"{widget_id}.json").read_text())
        return record["revisions"][-1]
    except Exception:
        return None


def _widget_blocks(text: str) -> list[tuple[int, int, str]]:
    """Each ```widget block as (start, end, body), found line by line: an opener that never closes
    costs no second pass, the next opener simply takes over."""
    blocks: list[tuple[int, int, str]] = []
    opener: tuple[int, str, int] | None = None
    position = 0
    for line in text.split("\n"):
        if opener is not None and line.rstrip(" \t") == opener[1]:
            start, _fence, body = opener
            blocks.append((start, position + len(line), text[body:max(body, position - 1)]))
            opener = None
        elif match := _WIDGET_OPEN.match(line):
            opener = (position, match.group(1), position + len(line) + 1)
        position += len(line) + 1
    return blocks


def _is_private(payload: dict) -> bool:
    """Private unless it says normal, read failing closed (payload-contract.md §10)."""
    return str(payload.get("sensitivity") or "normal") != "normal"


REQUEST_TYPES = ("approval", "choice", "form")


def widget_requests(text: str) -> list[dict]:
    """The open requests a reply carries: approvals, questions and forms not yet resolved, as
    hermes-app-widgets stored them for its directive lines, or as its inline blocks carry them.
    Suggested follow-ups aren't requests."""
    if "widget" not in (text or ""):
        return []
    found: list[dict] = []
    for match in _WIDGET_LINE.finditer(text):
        attrs = {k: re.sub(r"\\(.)", r"\1", v) for k, v in _WIDGET_ATTR.findall(match["attrs"])}
        stored = _stored_widget(attrs.get("id", ""))
        if stored:
            found.append(stored)
    for _start, _end, body in _widget_blocks(text):
        try:
            payload = json.loads(body)
        except ValueError:
            continue
        if isinstance(payload, dict):
            found.append(payload)
    return [p for p in found if p.get("type") in REQUEST_TYPES and isinstance(p.get("id"), str)
            and not p.get("resolution") and p.get("style") != "suggestions"]


def widget_text(text: str) -> str:
    """Widgets read as their plain text in a notice, and a private one as "Hermes sent a widget."
    (docs/widgets/payload-contract.md §9): an inline block becomes its fallback_text, a directive line
    its alt."""
    def block(body: str) -> str:
        try:
            payload = json.loads(body)
        except ValueError:
            return ""
        if not isinstance(payload, dict) or _is_private(payload):
            return PRIVATE_WIDGET
        return str(payload.get("fallback_text") or payload.get("title") or PRIVATE_WIDGET)

    def line(match: re.Match) -> str:
        attrs = {k: re.sub(r"\\(.)", r"\1", v) for k, v in _WIDGET_ATTR.findall(match["attrs"])}
        stored = _stored_widget(attrs.get("id", ""))
        if stored is not None and _is_private(stored):
            return PRIVATE_WIDGET
        return attrs.get("alt") or PRIVATE_WIDGET

    if "widget" not in text:
        return text
    pieces, last = [], 0
    for start, end, body in _widget_blocks(text):
        pieces += [text[last:start], block(body)]
        last = end
    pieces.append(text[last:])
    return _WIDGET_LINE.sub(line, "".join(pieces))


def plain(markdown: str) -> str:
    text = widget_text(str(markdown or "")[:MAX_PLAIN])
    for pattern, replacement in _MARKDOWN:
        text = pattern.sub(replacement, text)
    return text


def first_lines(markdown: str, lines: int = 2, limit: int = 240, *, breaks: bool = False) -> str:
    """The text's opening lines, plain. ``breaks`` keeps them as lines (a reply's points read as points
    in the notification) instead of one run of text."""
    rows = [clip(row, limit) for row in plain(markdown).splitlines() if row.strip()]
    if not breaks:
        return clip(" ".join(rows[:lines]), limit)
    return cut("\n".join(rows[:lines]), limit)


def short_hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:24]


# -- builders ---------------------------------------------------------------------------------------

def approval(*, request_id: str, session_id: str, chat: str, gateway_name: str, command: str,
             description: str, choices: list[str], expires_at: float | None, smart_denied: bool = False,
             surface: str = "", bot: str = "") -> Notice:
    command = clip(redact(command), MAX_COMMAND)
    description = clip(redact(description), 200)
    # A card fill also goes out flagged: app builds from before card fills knew only `smart_denied`,
    # and refuse Allow from a banner and the Lock Screen for it.
    smart_denied = smart_denied or surface == PAYMENT_SURFACE
    if description.startswith("Save to memory"):
        # The memory tool asking before it saves: the entry is the one memory text a push carries.
        return Notice(
            kind="approval", id=request_id, request_id=request_id, session_id=session_id, thread=session_id,
            summary=chat, title=f"{bot} wants to remember something" if bot else "Hermes wants to remember something",
            subtitle=chat, body=clip(command, 240), hidden=f"Wants to remember something on {gateway_name}",
            expires_at=expires_at,
            extra={"command": command, "description": description, "choices": [c for c in choices if c != "always"],
                   "memory": True, "surface": surface, **({"bot": bot} if bot else {})})
    shown = clip(command, 80) or "a command"
    return Notice(
        kind="approval", id=request_id, request_id=request_id, session_id=session_id, thread=session_id,
        summary=chat, title=f"{bot} needs your OK" if bot else "Hermes needs your OK", subtitle=chat,
        body=f"Run {shown} on {gateway_name}?", hidden=f"Needs your OK on {gateway_name}", expires_at=expires_at,
        extra={"command": command, "description": description, "choices": choices, "smart_denied": smart_denied,
               "surface": surface, **({"bot": bot} if bot else {})})


def question(*, request_id: str, session_id: str, chat: str, gateway_name: str, questions: list[dict],
             prompt: str, expires_at: float | None, bot: str = "") -> Notice:
    first = questions[0] if questions else {}
    text = clip(redact(first.get("question") or prompt), MAX_BODY)
    choices = [clip(redact(c), 60) for c in (first.get("choices") or [])][:MAX_CHOICES]
    cleaned = [{"question": clip(redact(q.get("question", "")), MAX_BODY),
                "choices": [clip(redact(c), 60) for c in (q.get("choices") or [])][:8],
                "multi_select": bool(q.get("multi_select"))} for q in questions[:4]]
    return Notice(
        kind="question", id=request_id, request_id=request_id, session_id=session_id, thread=session_id,
        summary=chat, title=f"{bot} has a question" if bot else "Hermes has a question", subtitle=chat,
        body=text or "Open Hermes to answer.", hidden=f"Has a question on {gateway_name}", expires_at=expires_at,
        extra={"choices": choices if len(questions) <= 1 and not first.get("multi_select") else [],
               "questions": cleaned, **({"bot": bot} if bot else {})})


def password(*, request_id: str, session_id: str, chat: str, gateway_name: str, what: str,
             expires_at: float | None) -> Notice:
    # ``what`` is the command a sudo password is for, redacted; never a value.
    what = clip(redact(what), 120)
    return Notice(
        kind="password", id=request_id, request_id=request_id, session_id=session_id, thread=session_id,
        summary=chat, title="Hermes needs a password", subtitle=chat,
        body=f"For {what}" if what else "Open Hermes to enter it.", hidden=f"Needs a password on {gateway_name}",
        expires_at=expires_at)


def reply(*, session_id: str, turn_id: str, chat: str, gateway_name: str, text: str, seconds: float) -> Notice:
    # The gist of the answer, not just "Hermes replied": the first lines, enough to act on.
    return Notice(
        kind="reply", id=f"reply-{short_hash(session_id)}", session_id=session_id, thread=session_id, summary=chat,
        title=chat or "Hermes", body=first_lines(text, 4, 480, breaks=True) or "Hermes finished.",
        hidden=f"Reply ready on {gateway_name}", extra={"turn_id": turn_id, "seconds": round(seconds)})


def widget(*, payload: dict, session_id: str, chat: str, gateway_name: str, bot: str = "") -> Notice:
    """A widget request in a reply (docs/notifications.md §2): "<Bot> needs your OK" with the
    widget's title, or only "<Bot> sent a request" for a private one. Open only: it's answered on
    its card, where Face ID and the signature are."""
    who = bot or "Hermes"
    private = _is_private(payload)
    title = clip(redact(str(payload.get("title") or "")), 120)
    expires_at = None
    with contextlib.suppress(Exception):
        expires_at = datetime.fromisoformat(str(payload.get("expires_at")).replace("Z", "+00:00")).timestamp()
    return Notice(
        kind="widget", id=payload["id"], request_id=payload["id"], session_id=session_id, thread=session_id,
        summary=chat, title=f"{who} sent a request" if private else f"{who} needs your OK", subtitle=chat,
        body="Open Hermes to answer." if private or not title else title,
        hidden=f"Needs your OK on {gateway_name}", expires_at=expires_at,
        extra={"widget_type": payload.get("type"), "private": private, **({"bot": bot} if bot else {})})


_HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_WA_TAG = re.compile(r"<!--\s*wa:\s*(business|personal):([A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.]{1,32})\s*-->", re.I)
_WA_HEADER = re.compile(r"^\*\*(?P<label>[^*]+?)\*\*(?P<rest>.*)$")
_WA_FENCE = re.compile(r"^(`{3,})([A-Za-z0-9_-]*)[ \t]*$")
_WA_NEED = re.compile(r"^needs you\b[,:. \t]*", re.I)
_UNREAD_TEXT = re.compile(r"text not captured|watch output was (?:cut|truncated)", re.I)
_BOT_CRON = re.compile(r'^\[Cronjob "([^"\n]+)" output [^\n]*\]\n\n')


def is_watch_job(name: str) -> bool:
    return "whatsapp watch" in name.casefold()


def watch_bot_output(message: str) -> str | None:
    """The inbound wrapper Hermes writes for a cron delivery to its Bot Chat."""
    match = _BOT_CRON.match(message)
    return message[match.end():] if match and is_watch_job(match[1]) else None


# A Watchman alert is for news: a message older than this is drafted but never alerted (Rahil,
# 29 Nov 2026: rechecks re-alerted 80-hour-old messages).
ALERT_MAX_AGE = 12 * 3600

_CLOCK = re.compile(r"\b(\d{1,2})[:.](\d{2})\s*([ap])?\.?m?\b", re.I)
_DAY = re.compile(r"\b(\d{1,2})\s+(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?(?:\s+(\d{4}))?\b", re.I)
_MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]


def message_time(label: str, now: datetime) -> datetime | None:
    """When a card's message came, from its header ("Mital (Personal, 26 Nov, 1:31 pm)"), in now's
    time zone. A time alone is the latest such time at or before now, as the app reads it
    (`WhatsAppCard.sentAt`). None when the header gives no time."""
    details = label.partition(" (")[2]
    clock = _CLOCK.search(details)
    if not clock:
        return None
    hour, minute = int(clock[1]), int(clock[2])
    if clock[3]:
        hour = hour % 12 + (12 if clock[3].lower() == "p" else 0)
    if hour > 23 or minute > 59:
        return None
    if day := _DAY.search(details):
        year = int(day[3]) if day[3] else now.year
        try:
            sent = now.replace(year=year, month=_MONTHS.index(day[2][:3].lower()) + 1, day=int(day[1]),
                               hour=hour, minute=minute, second=0, microsecond=0)
        except ValueError:
            return None
        # "31 Dec" read on 1 January is last year's.
        return sent.replace(year=year - 1) if not day[3] and sent - now > timedelta(days=1) else sent
    sent = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    return sent - timedelta(days=1) if sent > now + timedelta(minutes=5) else sent


def _hermes_now() -> datetime:
    """Now in Hermes' configured zone (the zone Watchman writes header times in), else the host's
    (R-321: a UTC host read Singapore header times 8 hours off)."""
    try:
        import hermes_time

        return hermes_time.now()
    except Exception:  # noqa: BLE001 - no Hermes here: the host's zone
        return datetime.now().astimezone()


# A run of digits that could be a phone number; `_is_phone` decides. "(+65)" is taken whole, and a full
# stop or comma after it still ends it.
_DIGITS = re.compile(r"(?<![\w/.,])(?:\(?\+)?\d[\d ()-]*\d(?![\w/])")
ASKED_MAX = 80


def _is_phone(run: str) -> bool:
    """A country code and 8 to 15 digits, 8 to 10 digits grouped as a phone is ("9123 4567",
    "98765-43210"), or an Indian mobile written bare. "Inv 20250708" and an ISO date are not."""
    digits = re.sub(r"\D", "", run)
    if "+" in run:
        return 8 <= len(digits) <= 15
    if re.fullmatch(r"\d{4}-\d\d-\d\d", run):
        return False
    if re.search(r"\d[ -]\d", run):
        return 8 <= len(digits) <= 10
    return bool(re.fullmatch(r"[6-9]\d{9}", run))


def no_phone(text: str, mark: str = "") -> str:
    """``text`` with every phone number swapped for ``mark``: a sender or chat with no name gives ""."""
    masked = _DIGITS.sub(lambda m: mark if _is_phone(m[0]) else m[0], text)
    return re.sub(r"\s{2,}", " ", masked).strip(" ,·-")


def asked(text: str) -> str:
    """The first line of what they asked, at most ASKED_MAX characters cut at a word, no phone numbers."""
    line = no_phone(clip(text, MAX_BODY), "[number]")
    if len(line) <= ASKED_MAX:
        return line
    head = line[:ASKED_MAX + 1]
    return (head.rsplit(" ", 1)[0] if " " in head else line[:ASKED_MAX]).rstrip(" ,;:-") + ELLIPSIS


def whatsapp_cards(text: str, now: datetime | None = None, gateway_name: str = "") -> list[Notice]:
    """Tagged Watchman cards (docs/tasks.md §8). Read line by line so tags inside drafts and
    fenced widget payloads can't be mistaken for more cards. A card about a message older than
    ALERT_MAX_AGE is left out: it is in the app, but it isn't news."""
    now = now.astimezone() if now else _hermes_now()
    cards: list[Notice] = []
    tag: tuple[str, str] | None = None
    header: tuple[str, str, str, str] | None = None
    draft_lines: list[str] = []
    need: str | None = None
    settled = inline = False
    fence = ""
    draft_fence = False

    def finish():
        if not tag or not header or settled:
            return
        label, sender, chat, incoming = header
        draft = "\n".join(draft_lines).strip()
        if not draft and need is None:
            return
        # Watchman can't act on a card whose message text it never read (a cut watch output): log it, make no alert.
        if _UNREAD_TEXT.search(f"{incoming} {need or ''} {draft}"):
            logging.getLogger(__name__).warning("skipped a Watchman card with no message text: %s", label)
            return
        account, jid = tag
        thread = f"wa:{account}:{jid}"
        sent = message_time(label, now)
        if sent and (now - sent).total_seconds() > ALERT_MAX_AGE:
            return
        card_id = "wa-" + short_hash(json.dumps([thread, label, incoming, draft, need], ensure_ascii=False))
        # The message, not the draft: a reworded draft or a recheck of the same message is no new alert.
        message = sent.isoformat(timespec="minutes") if sent else [label, incoming]
        alert_key = "wa-" + short_hash(json.dumps([thread, message], ensure_ascii=False))
        # The banner reads "Shafi" or "Shafi · group" over the first line they asked (R-410).
        who, where = no_phone(clip(redact(sender), 100)), no_phone(clip(redact(chat), 140))
        fields = {"card_id": card_id, "account": account, "jid": jid, "sender": who,
                  "chat": "" if where == who else where, "incoming": asked(redact(incoming))}
        if draft and (safe_draft := redact(draft)):
            fields["draft"] = safe_draft
        elif draft:
            fields["draft_unavailable"] = True
        if need is not None:
            fields["needs_you"] = clip(redact(need), MAX_BODY)
        cards.append(Notice(kind="draft", id=card_id, thread=thread, title="", body="", extra={"whatsapp": fields},
                            hidden=f"Draft ready on {gateway_name}" if gateway_name else "Draft ready",
                            alert_key=alert_key))

    for raw in text.split("\n"):
        raw = raw.removesuffix("\r")
        line = raw.strip()
        if fence:
            if line == fence:
                fence = ""
            elif draft_fence:
                draft_lines.append(raw)
            continue
        if match := _WA_TAG.fullmatch(line):
            finish()
            tag = (match[1].lower(), match[2])
            header = None
            draft_lines, need, settled, inline = [], None, False, False
        elif (match := _WA_HEADER.match(line)) and not inline:
            label, rest = match["label"].strip(), match["rest"].strip()
            if header:
                finish()
                tag, header = None, None
            if not tag:
                continue
            if label.endswith(":"):
                label = label[:-1].rstrip()
            else:
                if rest.startswith("(") and ")" in rest:
                    metadata, rest = rest.split(")", 1)
                    label += " " + metadata + ")"
                rest = rest.lstrip()
                if not rest.startswith(":"):
                    continue
                rest = rest[1:].strip()
            sender, _, details = label.partition(" (")
            chat = ", ".join(part for raw_part in details.removesuffix(")").split(",") if (part := raw_part.strip())
                             and not part.lower().startswith(("personal", "business"))
                             and not re.search(r"\d+:\d+|^\d+ [A-Za-z]{3} \d{4}$", part))
            incoming = rest.strip('"“”')
            if match := _WA_NEED.match(rest):
                need, incoming = rest[match.end():], ""
            header = (label, sender, chat or sender, incoming)
        elif match := _WA_FENCE.fullmatch(line):
            fence = match[1]
            draft_fence = bool(header and need is None and not settled and not draft_lines
                               and match[2].lower() in ("", "text", "plaintext"))
            inline = False
        elif not header:
            continue
        elif line.lower().startswith("draft:") and need is None and not settled and not draft_lines:
            inline = True
            if rest := line[6:].strip():
                draft_lines.append(rest)
        elif line.lower().startswith(("source:", "attach:")):
            inline = False
        elif inline:
            draft_lines.append(raw)
        elif not draft_lines and need is None:
            if match := _WA_NEED.match(line):
                need = line[match.end():]
            elif line.lower().startswith("settled:"):
                settled = True
    if fence and draft_fence:
        draft_lines.clear()
    finish()
    return cards


def cron_notices(*, job_id: str, name: str, gateway_name: str, text: str, failed: bool) -> list[Notice]:
    if not failed and is_watch_job(name):
        return whatsapp_cards(text, gateway_name=gateway_name)
    return [task(job_id=job_id, name=name, gateway_name=gateway_name, text=text, failed=failed)]


RUN_AGAIN = {"id": "run_again", "title": "Run Again"}  # the app runs the job (POST /api/jobs/{id}/run)
_FAILED_HEAD = re.compile(r"^\W*(?:Cron(?: job| watchdog| monitor)?\s+'[^']*'\s+)?(?:\w+\s+)?failed:?\s*", re.I)
_NEXT_STEP = re.compile(r"\.\s+(?=[A-Z`])")


def failure_reason(text: str) -> str:
    """One plain line from Hermes' failure notice (cron/scheduler_failure_copy.py): the cause after
    "Cron '<name>' failed:", without the hermes cron commands that follow it."""
    line = plain(_HTML_COMMENT.sub("", text or "")).strip().splitlines()
    head = _FAILED_HEAD.match(line[0] if line else "")
    if head is None:
        return ""  # the cause isn't on the first line: the caller says "Failed." only
    line = line[0][head.end():].strip()
    line = _NEXT_STEP.split(line, 1)[0].strip().rstrip(".")
    return clip(line[:1].upper() + line[1:], 160) + "." if line else ""


def task(*, job_id: str, name: str, gateway_name: str, text: str, failed: bool) -> Notice:
    body = first_lines(_HTML_COMMENT.sub("", text), 4, 400, breaks=True)
    extra: dict[str, Any] = {"job_id": job_id, "failed": failed}
    if failed and job_id:
        # Only the redacted cause from the notice's first line, never Hermes' raw notice.
        body = redact(failure_reason(text)) or "Failed."
        extra["buttons"] = [dict(RUN_AGAIN)]
    return Notice(
        kind="task_failed" if failed else "task", id=f"task-{short_hash(job_id or name)}",
        thread=f"task:{job_id or name}", summary=name, title=name or "Scheduled task",
        subtitle="Failed" if failed else "", body=body or ("Failed." if failed else "Done."),
        hidden=(f"A task failed on {gateway_name}" if failed else f"A task finished on {gateway_name}"),
        extra=extra)


def card(kind: str, *, card_id: str, board: str, title: str, who: str, profile: str, project_id: str,
         gateway_name: str, text: str) -> Notice:
    """A board card: needs you (with the question), ready for review, stopped, or done. One notice
    per card at a time (the id collapses them); the thread is the board."""
    name = clip(redact(title), 80) or "A card"
    who = who or "Hermes"
    if kind == "card_needs_you":
        heading, subtitle, fallback = f"{who} needs you on “{name}”", "", "Open Hermes to answer."
        hidden = f"A card needs you on {gateway_name}"
    elif kind == "card_review":
        heading, subtitle, fallback = "Ready for review", name, "Open Hermes to review it."
        hidden = f"A card is ready for review on {gateway_name}"
    elif kind == "card_stopped":
        heading, subtitle, fallback = "Stopped", name, "It stopped before it was done."
        hidden = f"A card stopped on {gateway_name}"
    else:
        heading, subtitle, fallback = "Done", name, "Done."
        hidden = f"A card is done on {gateway_name}"
    return Notice(
        kind=kind, id=f"card-{short_hash(card_id)}", thread=f"board:{board or 'default'}", summary=name,
        title=heading, subtitle=subtitle, body=first_lines(redact(text), 4, 400) or fallback, hidden=hidden,
        extra={"card_id": card_id, "board": board or "default", "project_id": project_id or "",
               "card_title": name, **({"bot": who} if who != "Hermes" else {}), "assignee": profile or ""})


def tidied(*, profile: str, who: str, gateway_name: str, run: str, merged: int, archived: int,
           stale: int) -> Notice:
    """One quiet notice per Bot after its curator tidied: "Merged 2 overlapping skills and archived 3
    unused ones." The id collapses it with the previous tidy's."""
    parts = []
    if merged:
        parts.append(f"merged {merged} overlapping skill{'' if merged == 1 else 's'}")
    if archived:
        parts.append(f"archived {archived} unused one{'' if archived == 1 else 's'}")
    if stale:
        parts.append(f"marked {stale} as stale")
    sentence = ", ".join(parts[:-1]) + " and " + parts[-1] if len(parts) > 1 else "".join(parts)
    key = profile or "default"
    return Notice(
        kind="tidied", id=f"tidy-{short_hash(key)}", thread=f"learned:{key}", title=f"{who} tidied its skills",
        body=(sentence[:1].upper() + sentence[1:] + ".") if sentence else "Its skills are tidier.",
        hidden=f"Skills were tidied on {gateway_name}",
        extra={"run": run, "merged": merged, "archived": archived, "stale": stale,
               **({"profile": profile, "bot": who} if profile else {})})


DIGEST_WORDS = {  # a held notice's kind as a summary counts it: (one, many)
    "reply": ("reply", "replies"), "task": ("task finished", "tasks finished"),
    "task_failed": ("task failed", "tasks failed"), "message": ("message", "messages"),
    "card_needs_you": ("card needs you", "cards need you"), "card_review": ("card to review", "cards to review"),
    "card_stopped": ("card stopped", "cards stopped"), "card_done": ("card done", "cards done"),
    "tidied": ("skills tidy", "skills tidies"), "action": ("action", "actions"),
}


def digest(*, name: str, profile: str, counts: dict[str, int], gateway_name: str) -> Notice:
    """One summary per Bot for the notices held for a batch (docs/notifications.md §2, Batches): "Atlas: 3
    updates" over "2 replies, 1 task finished". Only kinds and counts: no held text is kept or sent. It
    travels as ``background`` (the app already shows that kind's own title and body), so the relay's
    kind-only titles need nothing new."""
    total = sum(counts.values())
    parts = [f"{n} {DIGEST_WORDS.get(kind, ('update', 'updates'))[0 if n == 1 else 1]}" for kind, n in counts.items()]
    return Notice(
        kind="background", id=f"digest-{short_hash(name)}-{int(time.time())}", thread=f"digest:{short_hash(name)}",
        summary=name, title=f"{name}: {total} update{'' if total == 1 else 's'}", body=clip(", ".join(parts), 240),
        hidden=f"Updates on {gateway_name}", extra={"digest": True, "bot": name, **({"profile": profile} if profile else {})})


def message(*, room_id: str, room: str, member_id: str, bot: str, gateway_name: str, text: str,
            mention: bool, turn: str = "", update: bool = False) -> Notice:
    """A Bot's message in a room. ``turn`` is the Bot's turn: its notices share one place on the device.
    ``update`` is the rest of a turn already announced (what the Bot said after a pause): it replaces
    the first notice quietly, with no second alert."""
    extra = {"room_id": room_id, "member_id": member_id, "bot": bot, "mention": mention}
    if turn:
        extra["turn"] = turn
    if update:
        extra["update"] = True
    return Notice(
        kind="message", id=f"msg-{short_hash(room_id + member_id + str(time.time()))}", thread=f"room:{room_id}",
        summary=room, title=bot or member_id, subtitle=room, body=first_lines(text, 3, 300, breaks=True),
        hidden=f"New message on {gateway_name}", extra=extra)


def clean_buttons(buttons: list[dict] | None) -> list[dict[str, Any]]:
    """Normalizes 1 to 3 plugin-supplied alert buttons: id, redacted title, money flag."""
    cleaned: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in buttons or []:
        if not isinstance(raw, dict):
            continue
        bid = re.sub(r"[^A-Za-z0-9._-]", "", str(raw.get("id") or "").strip())[:MAX_BUTTON_ID]
        title = clip(redact(str(raw.get("title") or "")), MAX_BUTTON_TITLE)
        if not bid or not title or bid in seen:
            continue
        seen.add(bid)
        entry: dict[str, Any] = {"id": bid, "title": title}
        if raw.get("money"):
            entry["money"] = True
        cleaned.append(entry)
        if len(cleaned) == MAX_BUTTONS:
            break
    return cleaned


def action(*, action_id: str, session_id: str, chat: str, gateway_name: str, title: str, body: str,
           buttons: list[dict], bot: str = "", profile: str = "", expires_at: float | None = None) -> Notice:
    """A per-bot alert carrying 1 to 3 plugin-supplied buttons (id, title, money)."""
    cleaned = clean_buttons(buttons)
    who = bot or "Hermes"
    heading = clip(redact(title), 120) or f"{who} needs your action"
    text = first_lines(redact(body), 4, MAX_BODY, breaks=True) or "Open Hermes to see it."
    extra: dict[str, Any] = {"buttons": cleaned}
    if bot:
        extra["bot"] = bot
    if profile:
        extra["profile"] = profile
    return Notice(
        kind="action", id=action_id or f"action-{short_hash(session_id + heading)}",
        session_id=session_id, thread=session_id, summary=chat, title=heading, subtitle=chat,
        body=text, hidden=f"Needs your action on {gateway_name}", expires_at=expires_at, extra=extra,
    )


# -- APNs requests ---------------------------------------------------------------------------------

def opens_only(notice: Notice) -> bool:
    """An approval answered only on its card in the app, never from a notification or the Lock Screen:
    a command Hermes's safety check flagged, or a card fill."""
    return notice.kind == "approval" and bool(notice.extra.get("smart_denied")
                                              or notice.extra.get("surface") == PAYMENT_SURFACE)


def apns_request(device: dict, notice: Notice, gateway: dict, open_count: int, resolved: list[str],
                 read: dict | None = None) -> dict:
    _, level, relevance, fallback = KINDS[notice.kind]
    category = notice.category
    if category == MEMORY:
        level, fallback = "active", "Hermes wants to remember something"
    if notice.kind == "widget" and notice.extra.get("widget_type") != "approval":
        level, relevance = "active", 0.8  # a question or a form waits; only approvals are time sensitive
    if notice.kind == "message" and notice.extra.get("update"):
        level, relevance = "passive", 0.2  # the rest of a message already announced: no second sound or banner
    if opens_only(notice):
        # Answered on its card in the app, never from a banner: even the fallback notification (before
        # the app's extension runs) offers no Allow.
        category = OPEN
    aps: dict[str, Any] = {
        "alert": {"title": fallback, "body": "Open Hermes to see it."},
        "mutable-content": 1, "category": category, "interruption-level": level, "relevance-score": relevance,
    }
    if level != "passive":
        aps["sound"] = "default"
    content = notice.content(gateway, open_count, resolved, read)
    _fit(aps, content)
    request = {
        "token": device["token"], "environment": device.get("environment", "production"), "topic": device["topic"],
        "push_type": "alert", "priority": 10 if level in ("time-sensitive", "active") else 5,
        "payload": {"aps": aps, "hermes": crypto.seal(device["public_key"], content)},
    }
    if notice.kind == "draft":
        # APNs needs a stable per-chat key. The relay doesn't get the device encryption key or
        # the address that went into this handle.
        digest = hmac.new(device["public_key"].encode(), notice.thread.encode(), "sha256").hexdigest()
        request["collapse_id"] = "wa:" + digest[:60]
    elif notice.kind == "message" and notice.extra.get("turn"):
        # One place per Bot turn, so what it says after a pause replaces the first notice.
        digest = hmac.new(device["public_key"].encode(), f"{notice.thread}|{notice.extra['turn']}".encode(), "sha256").hexdigest()
        request["collapse_id"] = "msg:" + digest[:60]
    elif notice.request_id or notice.kind in ("reply", "task", "task_failed", "tidied", "action", *CARD_KINDS):
        request["collapse_id"] = (notice.request_id or notice.id)[:64]
    expiry = notice.expires_at or time.time() + 86_400
    request["expiration"] = int(expiry)
    return request


def payload_size(aps: dict, content: dict) -> int:
    """The bytes of ``{"aps", "hermes": seal(content)}`` as the relay counts them, without sealing: the
    envelope's box is base64 of nonce (12) + the compact JSON + tag (16), as ``crypto.seal`` makes it."""
    plain = len(json.dumps(content, ensure_ascii=False, separators=(",", ":")).encode())
    envelope = {"v": 1, "epk": "A" * 44, "box": "A" * (4 * -(-(plain + 28) // 3))}
    return len(json.dumps({"aps": aps, "hermes": envelope}, ensure_ascii=False, separators=(",", ":")).encode())


def _fit(aps: dict, content: dict) -> None:
    """Makes a notice fit the relay's limit. First the oldest reads it lists go: they're a hint the next
    notice, an app refresh or coming back to the app also brings. Then its longest text is halved until
    it fits (a long command, a description, four questions with their choices), each cut marked "…"."""
    read = content.get("read")
    while read and payload_size(aps, content) > MAX_PAYLOAD:
        kinds = [kind for kind in ("chats", "rooms") if read[kind]]
        oldest = min(kinds, key=lambda kind: read[kind][-1][1])
        read[oldest].pop()
        if not read["chats"] and not read["rooms"]:
            content.pop("read")
            break
    whatsapp = content.get("whatsapp")
    if whatsapp and "draft" in whatsapp and payload_size(aps, content) > MAX_PAYLOAD:
        # Copy Draft always copies the whole redacted draft. Long ones stay in Watchman.
        whatsapp.pop("draft")
        whatsapp["draft_unavailable"] = True
        aps["category"] = content["category"] = DRAFT_NOTE
    while payload_size(aps, content) > MAX_PAYLOAD:
        texts = _texts(content)
        if not texts:
            break
        holder, key, size = max(texts, key=lambda text: text[2])
        if size <= MIN_TEXT:
            break
        holder[key] = cut(holder[key], max(MIN_TEXT, size // 2))
    if payload_size(aps, content) > MAX_PAYLOAD:
        # Only the ids are left to give: the requests answered lately, then the extra questions.
        content.pop("resolved", None)
        if content.get("questions"):
            content["questions"] = content["questions"][:1]


MIN_TEXT = 24  # bytes: a cut never leaves less of a text than this
_TRIMMABLE = ("body", "description", "command", "subtitle", "summary", "title", "card_title", "detail")


def _texts(content: dict) -> list[tuple[Any, Any, int]]:
    """Each text a notice carries that may be cut, as (holder, key, UTF-8 bytes): the notice's own and its
    questions' texts and choices."""
    texts = [(content, key, len(content[key].encode())) for key in _TRIMMABLE if isinstance(content.get(key), str)]
    for question in content.get("questions") or []:
        if isinstance(question, dict) and isinstance(question.get("question"), str):
            texts.append((question, "question", len(question["question"].encode())))
        choices = question.get("choices") if isinstance(question, dict) else None
        for index, choice in enumerate(choices or []):
            if isinstance(choice, str):
                texts.append((choices, index, len(choice.encode())))
    return [text for text in texts if text[2] > MIN_TEXT]


def withdraw_request(device: dict, ids: list[str], gateway: dict, open_count: int, read: dict | None = None) -> dict:
    """A background push: the app (or the next extension run) removes these delivered notices. ``read``, as
    a notice lists it: the app sets the badge from what it knows, so it hears the latest reads first."""
    content = {"v": 1, "kind": "withdraw", "ids": ids, "gateway": gateway, "open": open_count,
               "sent_at": round(time.time(), 3)}
    if read:
        content["read"] = read
    return {"token": device["token"], "environment": device.get("environment", "production"),
            "topic": device["topic"], "push_type": "background", "priority": 5, "expiration": int(time.time() + 900),
            "payload": {"aps": {"content-available": 1}, "hermes": crypto.seal(device["public_key"], content)}}


def sync_request(device: dict, sessions: list[str], gateway: dict, open_count: int, profile: str | None = None,
                 read: dict | None = None) -> dict:
    """A background push: these chats changed, so the app reads them now and is up to date when the person
    comes back to it. ``read`` as for a withdrawal."""
    content = {"v": 1, "kind": "sync", "sessions": sessions, "gateway": gateway, "open": open_count,
               "sent_at": round(time.time(), 3)}
    if read:
        content["read"] = read
    if profile:
        content["profile"] = profile
    return {"token": device["token"], "environment": device.get("environment", "production"),
            "topic": device["topic"], "push_type": "background", "priority": 5, "expiration": int(time.time() + 1800),
            "payload": {"aps": {"content-available": 1}, "hermes": crypto.seal(device["public_key"], content)}}


def read_request(device: dict, read: dict, gateway: dict, open_count: int) -> dict:
    """A background push: these chats and rooms were read on another device since this one was last in the
    app, so it removes the notifications sent before each was read and sets the badge. ``read`` is shaped
    like a notice's (``{chats: [[id, at], …], rooms}``) and names everything read since then, with the last
    six hours' other reads, so a later one replaces an earlier one (collapse id ``read``)."""
    content = {"v": 1, "kind": "read", "read": {"chats": list(read.get("chats") or []),
                                                "rooms": list(read.get("rooms") or [])},
               "gateway": gateway, "open": open_count, "sent_at": round(time.time(), 3)}
    return {"token": device["token"], "environment": device.get("environment", "production"),
            "topic": device["topic"], "push_type": "background", "priority": 5, "collapse_id": "read",
            "expiration": int(time.time() + 3600),
            "payload": {"aps": {"content-available": 1}, "hermes": crypto.seal(device["public_key"], content)}}


def badge_request(device: dict, count: int) -> dict:
    """A badge-only push: the app icon's count, nothing shown and nothing sealed (the relay takes exactly
    ``{aps: {badge}}`` at priority 5), for when the app isn't woken."""
    return {"token": device["token"], "environment": device.get("environment", "production"),
            "topic": device["topic"], "push_type": "alert", "priority": 5, "collapse_id": "badge",
            "expiration": int(time.time() + 3600), "payload": {"aps": {"badge": max(0, min(int(count), 9999))}}}


def activity_request(device: dict, activity: dict, state: dict, *, event: str = "update", alert: bool = False,
                     dismiss_after: float | None = None) -> dict:
    """A Live Activity update. ``content-state`` carries only the phase in the clear; the rest is sealed
    and the widget opens it with the same device key as the extension."""
    now = int(time.time())
    aps: dict[str, Any] = {
        "timestamp": now, "event": event,
        "content-state": {"phase": state.get("phase", "working"), "sealed": crypto.seal(device["public_key"], state)},
        "stale-date": now + 900, "relevance-score": 100 if state.get("phase") == "needsYou" else 50,
    }
    if alert:
        aps["alert"] = {"title": KINDS["approval"][3], "body": "Open Hermes to answer."}
        aps["sound"] = "default"
    if event == "end":
        aps["dismissal-date"] = int(now + (dismiss_after if dismiss_after is not None else 240))
    return {"token": activity["token"], "environment": device.get("environment", "production"),
            "topic": f"{device['topic']}.push-type.liveactivity", "push_type": "liveactivity",
            "priority": 10 if alert or event == "end" else 5, "payload": {"aps": aps}}
