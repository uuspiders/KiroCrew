"""Member accounts: people who sign in to the member listener with a username and password.

The owner makes a one-time join link that names the person (``display_name``). The
person opens it, picks a username and a password, and becomes a member; from then on
they sign in with those. Three record kinds live in one store, so a join (use the
link, add the member, open a session) is one write:

* ``members``: ``member_id`` (random hex, never changes, the principal's subject),
  ``username`` (unique), ``display_name``, ``password_hash``
  (:mod:`kiro_crew.shared_crew.member_passwords`), ``status`` (``active`` or
  ``disabled``), ``created_at``, ``last_login_at``;
* ``invites``: ``secret_sha256``, ``display_name``, ``created_at``, ``expires_at``,
  ``used_at`` and ``member_id`` once used. A link is ``<invite id>.<secret>`` and
  works once;
* ``sessions``, keyed by the SHA-256 of the session token: ``member_id``,
  ``created_at``, ``expires_at``.

Only digests of the link secret and the session token are stored, so a copy of the
file admits no one. The store lives under ``<data_home>/.vault/shared-crew-members/``;
the ``.vault`` subtree is masked from every sandbox mode. It is read once when the
listener starts, so a request answers from memory; this process is the only writer.
Disabling a member, resetting their password or deleting them removes every session
they hold, so their next request is refused.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from kiro_crew.atomic_write import atomic_write
from kiro_crew.owner_only_files import mkdirs_owner_only
from kiro_crew.shared_crew import access_set
from kiro_crew.shared_crew.contracts import MemberGuest
from kiro_crew.shared_crew.member_passwords import normalize_username, username_problem
from kiro_crew.shared_crew.tailscale_invite_store import clean_alias

logger = logging.getLogger(__name__)

ROOT_LEAF = "shared-crew-members"
STATE_FILE = "members.json"
SCHEMA = 1
MAX_MEMBERS = 64
MAX_INVITES = 64
#: Sessions one member may hold at once; a new sign-in past it drops the oldest.
MAX_SESSIONS_PER_MEMBER = 16
INVITE_TTL_SECS = 24 * 3600
MIN_INVITE_TTL_SECS = 300
MAX_INVITE_TTL_SECS = 30 * 24 * 3600
SESSION_TTL_SECS = 20 * 3600
MAX_DISPLAY_CHARS = 64
_ID_HEX_CHARS = 12
#: A used or expired link stays listed this long, so the owner sees what happened to it.
_SPENT_INVITE_KEEP_SECS = 7 * 24 * 3600

STATUS_ACTIVE = "active"
STATUS_DISABLED = "disabled"

CODE_INVITE_INVALID = "invite_invalid"
CODE_USERNAME_TAKEN = "username_taken"
CODE_MEMBER_LIMIT = "member_limit"
CODE_INVITE_LIMIT = "invite_limit"
CODE_UNREADABLE = "members_unreadable"
CODE_NOT_FOUND = "not_found"

_LOCK = threading.Lock()
_cache: dict[str, dict[str, dict[str, Any]]] | None = None
_unreadable = False


def _now() -> float:
    """Wall-clock seconds. One seam, so tests move the clock without touching ``time``."""
    return time.time()


class MemberStoreError(Exception):
    """A store operation was refused; :attr:`code` says why."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def root() -> Path:
    from kiro_crew.config.paths import config_dir

    return config_dir() / ".vault" / ROOT_LEAF


def _empty() -> dict[str, dict[str, dict[str, Any]]]:
    return {"members": {}, "invites": {}, "sessions": {}}


def _rows(data: dict[str, Any], key: str, required: str) -> dict[str, dict[str, Any]]:
    rows = data.get(key)
    if not isinstance(rows, dict) or any(
        not isinstance(row, dict) or not isinstance(row.get(required), str) for row in rows.values()
    ):
        raise MemberStoreError(CODE_UNREADABLE)
    return rows


def _read() -> dict[str, dict[str, dict[str, Any]]]:
    path = root() / STATE_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return _empty()
    except (OSError, ValueError) as exc:
        raise MemberStoreError(CODE_UNREADABLE) from exc
    if (
        not isinstance(data, dict)
        or type(data.get("schema")) is not int
        or data["schema"] != SCHEMA
    ):
        raise MemberStoreError(CODE_UNREADABLE)
    return {
        "members": _rows(data, "members", "password_hash"),
        "invites": _rows(data, "invites", "secret_sha256"),
        "sessions": _rows(data, "sessions", "member_id"),
    }


def _state() -> dict[str, dict[str, dict[str, Any]]]:
    global _cache, _unreadable
    if _cache is None:
        try:
            _cache = _read()
        except MemberStoreError:
            logger.warning("member store %s could not be read, so no member is admitted", root())
            _cache, _unreadable = _empty(), True
    return _cache


def _writable() -> dict[str, dict[str, dict[str, Any]]]:
    """A copy of the store to change. Never one standing in for an unreadable file."""
    global _cache, _unreadable
    if _cache is None or _unreadable:
        _cache, _unreadable = _read(), False
    state = _state()
    return {kind: dict(rows) for kind, rows in state.items()}


def _commit(state: dict[str, dict[str, dict[str, Any]]]) -> None:
    global _cache
    _prune(state, _now())
    mkdirs_owner_only(root())
    payload = json.dumps({"schema": SCHEMA, **state}, indent=2, sort_keys=True)
    atomic_write(root() / STATE_FILE, payload, restrict_to_owner=True)
    _cache = state


def _prune(state: dict[str, dict[str, dict[str, Any]]], now: float) -> None:
    for key, row in list(state["sessions"].items()):
        if float(row.get("expires_at") or 0) <= now or row.get("member_id") not in state["members"]:
            del state["sessions"][key]
    for key, row in list(state["invites"].items()):
        spent = row.get("used_at") or float(row.get("expires_at") or 0) <= now
        if spent and now - float(row.get("expires_at") or 0) > _SPENT_INVITE_KEEP_SECS:
            del state["invites"][key]


def _digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _new_id(taken: dict[str, Any]) -> str:
    while True:
        candidate = secrets.token_hex(_ID_HEX_CHARS // 2)
        if candidate not in taken:
            return candidate


def _guest(member_id: str, row: dict[str, Any]) -> MemberGuest:
    return MemberGuest(
        member_id=member_id,
        username=str(row.get("username") or ""),
        display_name=str(row.get("display_name") or ""),
    )


def warm() -> None:
    """Read the store now, so a request never reads the disk. Blocking."""
    with _LOCK:
        _state()


# ── join links ──


def _live_invite(credential: object, now: float) -> tuple[str, dict[str, Any]] | None:
    if not isinstance(credential, str):
        return None
    invite_id, dot, secret = credential.partition(".")
    if not dot or not secret:
        return None
    row = _state()["invites"].get(invite_id)
    if row is None:
        hmac.compare_digest(_digest(secret), _digest(""))
        return None
    if not hmac.compare_digest(_digest(secret), str(row["secret_sha256"])):
        return None
    if row.get("used_at") or float(row.get("expires_at") or 0) <= now:
        return None
    return invite_id, row


def create_invite(display_name: object, ttl_secs: object = None) -> tuple[str, str, float]:
    """Make a join link; returns ``(invite_id, credential, expires_at)``. The credential is not stored."""
    name = clean_alias(display_name, MAX_DISPLAY_CHARS)
    ttl = INVITE_TTL_SECS
    if isinstance(ttl_secs, int) and not isinstance(ttl_secs, bool):
        ttl = min(max(ttl_secs, MIN_INVITE_TTL_SECS), MAX_INVITE_TTL_SECS)
    with _LOCK:
        state = _writable()
        now = _now()
        _prune(state, now)
        open_invites = [
            r
            for r in state["invites"].values()
            if not r.get("used_at") and float(r.get("expires_at") or 0) > now
        ]
        if len(open_invites) >= MAX_INVITES:
            raise MemberStoreError(CODE_INVITE_LIMIT)
        invite_id = _new_id(state["invites"])
        secret = secrets.token_urlsafe(32)
        expires_at = now + ttl
        state["invites"][invite_id] = {
            "secret_sha256": _digest(secret),
            "display_name": name,
            "created_at": now,
            "expires_at": expires_at,
        }
        _commit(state)
    return invite_id, f"{invite_id}.{secret}", expires_at


def revoke_invite(invite_id: str) -> bool:
    with _LOCK:
        state = _writable()
        if invite_id not in state["invites"]:
            return False
        del state["invites"][invite_id]
        _commit(state)
    return True


def invite_display_name(credential: object) -> str | None:
    """The name a live, unused link was made for, or ``None`` when it would not admit anyone."""
    with _LOCK:
        found = _live_invite(credential, _now())
    return None if found is None else str(found[1].get("display_name") or "")


def join(credential: object, username: object, password_hash: str) -> tuple[MemberGuest, str]:
    """Use a join link: add the member and open their first session.

    Returns ``(guest, session_token)``. The link is checked again under the store
    lock, so of two joins racing on one link exactly one succeeds. Raises
    :class:`MemberStoreError` (``invite_invalid``, ``username_invalid``,
    ``username_taken``, ``member_limit``).
    """
    name = normalize_username(username)
    problem = username_problem(name)
    with _LOCK:
        state = _writable()
        now = _now()
        found = _live_invite(credential, now)
        if found is None:
            raise MemberStoreError(CODE_INVITE_INVALID)
        if problem:
            raise MemberStoreError(problem)
        if any(r.get("username") == name for r in state["members"].values()):
            raise MemberStoreError(CODE_USERNAME_TAKEN)
        if len(state["members"]) >= MAX_MEMBERS:
            raise MemberStoreError(CODE_MEMBER_LIMIT)
        invite_id, invite = found
        member_id = _new_id(state["members"])
        state["members"][member_id] = {
            "username": name,
            "display_name": str(invite.get("display_name") or "") or name,
            "password_hash": password_hash,
            "status": STATUS_ACTIVE,
            "created_at": now,
            "last_login_at": now,
            "invite_id": invite_id,
        }
        state["invites"][invite_id] = {**invite, "used_at": now, "member_id": member_id}
        token = _open_session(state, member_id, now)
        _commit(state)
        return _guest(member_id, state["members"][member_id]), token


# ── sign-in and sessions ──


def password_hash_for(username: object) -> tuple[str, str] | None:
    """``(member_id, password_hash)`` of an active member, for a sign-in check."""
    name = normalize_username(username)
    with _LOCK:
        for member_id, row in _state()["members"].items():
            if row.get("username") == name and row.get("status") == STATUS_ACTIVE:
                return member_id, str(row["password_hash"])
    return None


def _open_session(state: dict[str, dict[str, dict[str, Any]]], member_id: str, now: float) -> str:
    token = secrets.token_urlsafe(32)
    state["sessions"][_digest(token)] = {
        "member_id": member_id,
        "created_at": now,
        "expires_at": now + SESSION_TTL_SECS,
    }
    held = sorted(
        (float(r.get("created_at") or 0), key)
        for key, r in state["sessions"].items()
        if r.get("member_id") == member_id
    )
    for _created, key in held[: max(0, len(held) - MAX_SESSIONS_PER_MEMBER)]:
        del state["sessions"][key]
    return token


def open_session(member_id: str, password_hash: str) -> str | None:
    """Open a session for *member_id* after a password check.

    *password_hash* is the hash the check ran against: when the password was
    reset, or the member disabled, between the check and now, no session opens.
    """
    with _LOCK:
        state = _writable()
        row = state["members"].get(member_id)
        if row is None or row.get("status") != STATUS_ACTIVE:
            return None
        if not hmac.compare_digest(str(row.get("password_hash")), password_hash):
            return None
        now = _now()
        state["members"][member_id] = {**row, "last_login_at": now}
        token = _open_session(state, member_id, now)
        _commit(state)
    return token


def verify_session(token: object) -> MemberGuest | None:
    """The active member *token* signs in, or ``None``. Answers from memory."""
    if not isinstance(token, str) or not token or len(token) > 128:
        return None
    state = _state()
    row = state["sessions"].get(_digest(token))
    if row is None or float(row.get("expires_at") or 0) <= _now():
        return None
    member_id = str(row.get("member_id") or "")
    member = state["members"].get(member_id)
    if member is None or member.get("status") != STATUS_ACTIVE:
        return None
    return _guest(member_id, member)


def end_session(token: object) -> None:
    if not isinstance(token, str) or not token:
        return
    with _LOCK:
        key = _digest(token)
        if key not in _state()["sessions"]:
            return
        state = _writable()
        state["sessions"].pop(key, None)
        _commit(state)


# ── the owner's management ──


def _change_member(member_id: str, **fields: Any) -> bool:
    with _LOCK:
        state = _writable()
        row = state["members"].get(member_id)
        if row is None:
            return False
        if "status" in fields and fields["status"] == row.get("status"):
            return True
        state["members"][member_id] = {**row, **fields}
        for key, session in list(state["sessions"].items()):
            if session.get("member_id") == member_id:
                del state["sessions"][key]
        _commit(state)
        if "status" in fields:
            access_set.set_member_revoked(member_id, fields["status"] == STATUS_DISABLED)
    return True


def disable(member_id: str) -> bool:
    """Disable a member and end every session they hold. ``False`` when there is none."""
    return _change_member(member_id, status=STATUS_DISABLED)


def enable(member_id: str) -> bool:
    return _change_member(member_id, status=STATUS_ACTIVE)


def reset_password(member_id: str, password_hash: str) -> bool:
    """Set a new password and end every session the member holds."""
    return _change_member(member_id, password_hash=password_hash)


def delete(member_id: str) -> bool:
    """Remove a member and every session they hold."""
    with _LOCK:
        state = _writable()
        if member_id not in state["members"]:
            return False
        del state["members"][member_id]
        _commit(state)
        access_set.set_member_revoked(member_id, True)
    return True


def member(member_id: str) -> MemberGuest | None:
    row = _state()["members"].get(member_id)
    return None if row is None else _guest(member_id, row)


def has_members() -> bool:
    """Whether anyone holds an account or an open join link."""
    state = _state()
    now = _now()
    return bool(state["members"]) or any(
        not r.get("used_at") and float(r.get("expires_at") or 0) > now
        for r in state["invites"].values()
    )


def public_members() -> list[dict[str, Any]]:
    """Each member as the owner's list shows them, oldest first. Never a hash."""
    from kiro_crew.shared_crew.identity import member_principal

    state = _state()
    now = _now()
    rows = []
    for member_id, row in state["members"].items():
        sessions = sum(
            1
            for s in state["sessions"].values()
            if s.get("member_id") == member_id and float(s.get("expires_at") or 0) > now
        )
        rows.append(
            {
                "id": member_id,
                "username": str(row.get("username") or ""),
                "display_name": str(row.get("display_name") or ""),
                "status": str(row.get("status") or STATUS_ACTIVE),
                "created_at": float(row.get("created_at") or 0.0),
                "last_login_at": float(row.get("last_login_at") or 0.0),
                "sessions": sessions,
                "principal_id": member_principal(member_id).id,
            }
        )
    return sorted(rows, key=lambda r: (r["created_at"], r["id"]))


def public_invites() -> list[dict[str, Any]]:
    """Each join link as the owner's list shows it, oldest first. Never a secret."""
    now = _now()
    rows = []
    for invite_id, row in _state()["invites"].items():
        expires_at = float(row.get("expires_at") or 0.0)
        if row.get("used_at"):
            state = "used"
        elif expires_at <= now:
            state = "expired"
        else:
            state = "open"
        rows.append(
            {
                "id": invite_id,
                "display_name": str(row.get("display_name") or ""),
                "created_at": float(row.get("created_at") or 0.0),
                "expires_at": expires_at,
                "state": state,
                "member_id": str(row.get("member_id") or ""),
            }
        )
    return sorted(rows, key=lambda r: (r["created_at"], r["id"]))


def _reset_for_tests() -> None:
    global _cache, _unreadable
    with _LOCK:
        _cache, _unreadable = None, False


__all__ = [
    "CODE_INVITE_INVALID",
    "CODE_INVITE_LIMIT",
    "CODE_MEMBER_LIMIT",
    "CODE_NOT_FOUND",
    "CODE_UNREADABLE",
    "CODE_USERNAME_TAKEN",
    "MAX_INVITES",
    "MAX_MEMBERS",
    "MemberGuest",
    "MemberStoreError",
    "STATUS_ACTIVE",
    "STATUS_DISABLED",
    "create_invite",
    "delete",
    "disable",
    "enable",
    "end_session",
    "has_members",
    "invite_display_name",
    "join",
    "member",
    "open_session",
    "password_hash_for",
    "public_invites",
    "public_members",
    "reset_password",
    "revoke_invite",
    "verify_session",
    "warm",
]
