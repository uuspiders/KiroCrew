"""Owner routes for member accounts (``shared_crew.members``, ``dashboard.member_gate``).

Every route is owner-only, with the gate the Tailscale and SSM invite routes use: a
member is a collaborator and can neither make a join link nor manage another member.
A join link's credential is returned once, by the create route, and is never stored
or readable again. Disabling, deleting or resetting a member's password ends every
session they hold and closes their open dashboard sockets.
"""

from __future__ import annotations

import asyncio
import functools
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from aiohttp import web

from kiro_crew.shared_crew import access_set, member_passwords, members
from kiro_crew.shared_crew.identity import PROVIDER_MEMBER
from kiro_crew.shared_crew.preview import preview_only
from kiro_crew.shared_crew.routes_invites import WS_ACTOR_KEY, _actor, _error, _json, _owner_refusal

logger = logging.getLogger(__name__)

STATUS_PATH = "/api/shared-crew/members"
INVITES_PATH = "/api/shared-crew/members/invites"
INVITE_PATH = "/api/shared-crew/members/invites/{invite_id}"
MEMBER_PATH = "/api/shared-crew/members/{member_id}"
DISABLE_PATH = "/api/shared-crew/members/{member_id}/disable"
ENABLE_PATH = "/api/shared-crew/members/{member_id}/enable"
PASSWORD_PATH = "/api/shared-crew/members/{member_id}/password"

CODE_NOT_ACTIVE = "members_not_active"
_GATE_APP_KEY = "member_gate_ref"
_MAX_TTL_HOURS = members.MAX_INVITE_TTL_SECS // 3600


def _audit(operation: str, outcome: str, actor: str, resource: str = "") -> None:
    try:
        from kiro_crew.sel import sel

        sel().log_api_access(
            caller=actor or "crew",
            operation=f"shared_crew.member.{operation}",
            outcome=outcome,
            source="shared-crew-members",
            resources=resource,
        )
    except Exception:  # noqa: BLE001 -- the audit never breaks the action
        logger.debug("member audit write failed", exc_info=True)


def _holder(request: web.Request) -> Any:
    return request.app.get(_GATE_APP_KEY)


def governed(
    handler: Callable[[web.Request], Awaitable[Any]],
) -> Callable[[web.Request], Awaitable[Any]]:
    """404 while an enterprise origin policy keeps the member listener off."""

    @functools.wraps(handler)
    async def gated(request: web.Request) -> Any:
        holder = _holder(request)
        if getattr(holder, "withdrawn", False) or getattr(holder, "reason", "") == "governed":
            raise web.HTTPNotFound()
        return await handler(request)

    return gated


def _owner_only(
    handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
) -> Callable[[web.Request], Awaitable[web.StreamResponse]]:
    @functools.wraps(handler)
    async def gated(request: web.Request) -> web.StreamResponse:
        refused = await _owner_refusal(request)
        if refused is not None:
            return refused
        return await handler(request)

    return gated


def _status_body(holder: Any) -> dict[str, Any]:
    gate = getattr(holder, "gate", None)
    return {
        "state": getattr(holder, "state", "off") if holder is not None else "off",
        "reason": (
            getattr(holder, "reason", "not_configured") if holder is not None else "not_configured"
        ),
        "port": getattr(holder, "port", 0) if holder is not None else 0,
        "public_origin": getattr(holder, "public_origin", "") if holder is not None else "",
        "url": gate.base_url() if gate is not None else "",
        "members": members.public_members(),
        "invites": members.public_invites(),
    }


@preview_only
@governed
@_owner_only
async def api_status(request: web.Request) -> web.StreamResponse:
    return web.json_response(await asyncio.to_thread(_status_body, _holder(request)))


@preview_only
@governed
@_owner_only
async def api_create_invite(request: web.Request) -> web.StreamResponse:
    gate = getattr(_holder(request), "gate", None)
    if gate is None:
        return _error(409, CODE_NOT_ACTIVE)
    body = await _json(request)
    if body is None:
        return _error(400, "bad_request")
    ttl_hours = body.get("ttl_hours")
    if ttl_hours is not None and (
        not isinstance(ttl_hours, int)
        or isinstance(ttl_hours, bool)
        or not 1 <= ttl_hours <= _MAX_TTL_HOURS
    ):
        return _error(400, "bad_ttl")
    try:
        await asyncio.to_thread(access_set.require_first_share_ack)
    except access_set.AccessError as exc:
        return _error(409, exc.code)
    actor = _actor(request)
    try:
        invite_id, credential, expires_at = await asyncio.to_thread(
            members.create_invite,
            body.get("display_name"),
            None if ttl_hours is None else ttl_hours * 3600,
        )
    except members.MemberStoreError as exc:
        await asyncio.to_thread(_audit, "invite.create", "denied", actor)
        return _error(503 if exc.code == members.CODE_UNREADABLE else 409, exc.code)
    await asyncio.to_thread(_audit, "invite.create", "ok", actor, f"invite:{invite_id}")
    rows = await asyncio.to_thread(members.public_invites)
    row = next((r for r in rows if r["id"] == invite_id), {})
    return web.json_response(
        {"invite": row, "url": gate.join_url(credential), "expires_at": expires_at}
    )


@preview_only
@governed
@_owner_only
async def api_revoke_invite(request: web.Request) -> web.StreamResponse:
    invite_id = request.match_info["invite_id"]
    removed = await asyncio.to_thread(members.revoke_invite, invite_id)
    if not removed:
        return _error(404, "not_found")
    await asyncio.to_thread(_audit, "invite.revoke", "ok", _actor(request), f"invite:{invite_id}")
    return web.json_response({"revoked": True})


def _member_socket(ws: Any, member_id: str) -> bool:
    principal = getattr(ws.get(WS_ACTOR_KEY), "principal", None)
    return (
        principal is not None
        and principal.provider == PROVIDER_MEMBER
        and principal.subject == member_id
    )


async def close_member_sockets(app: web.Application, member_id: str) -> int:
    """Close the open dashboard sockets of *member_id*. Never raises."""
    from aiohttp import WSCloseCode

    from kiro_crew.dashboard.ws_close_log import close_from_server

    closed = 0
    state = app.get("state")
    for ws in list(getattr(state, "_ws_clients", None) or ()):
        try:
            if not ws.closed and _member_socket(ws, member_id):
                await close_from_server(ws, WSCloseCode.POLICY_VIOLATION, b"access revoked")
                closed += 1
        except Exception:  # noqa: BLE001 -- one socket never blocks the rest
            logger.debug("closing a member's socket failed", exc_info=True)
    return closed


async def _ending(
    request: web.Request, operation: str, change: Callable[[str], bool]
) -> web.StreamResponse:
    member_id = request.match_info["member_id"]
    changed = await asyncio.to_thread(change, member_id)
    if not changed:
        return _error(404, "not_found")
    await asyncio.to_thread(_audit, operation, "ok", _actor(request), f"account:{member_id}")
    closed = await close_member_sockets(request.app, member_id)
    return web.json_response({"ok": True, "closed_connections": closed})


@preview_only
@governed
@_owner_only
async def api_disable(request: web.Request) -> web.StreamResponse:
    return await _ending(request, "disable", members.disable)


@preview_only
@governed
@_owner_only
async def api_enable(request: web.Request) -> web.StreamResponse:
    member_id = request.match_info["member_id"]
    if not await asyncio.to_thread(members.enable, member_id):
        return _error(404, "not_found")
    await asyncio.to_thread(_audit, "enable", "ok", _actor(request), f"account:{member_id}")
    return web.json_response({"ok": True})


@preview_only
@governed
@_owner_only
async def api_delete(request: web.Request) -> web.StreamResponse:
    return await _ending(request, "delete", members.delete)


@preview_only
@governed
@_owner_only
async def api_reset_password(request: web.Request) -> web.StreamResponse:
    member_id = request.match_info["member_id"]
    body = await _json(request)
    if body is None:
        return _error(400, "bad_request")
    found = await asyncio.to_thread(members.member, member_id)
    if found is None:
        return _error(404, "not_found")
    password = body.get("password")
    problem = member_passwords.password_problem(password, found.username)
    if problem:
        return _error(400, problem)
    password_hash = await asyncio.to_thread(member_passwords.hash_password, str(password))
    return await _ending(
        request, "password.reset", lambda mid: members.reset_password(mid, password_hash)
    )


def register(app: web.Application) -> None:
    """Register the member routes on *app*."""
    app.router.add_get(STATUS_PATH, api_status)
    app.router.add_post(INVITES_PATH, api_create_invite)
    app.router.add_delete(INVITE_PATH, api_revoke_invite)
    app.router.add_post(DISABLE_PATH, api_disable)
    app.router.add_post(ENABLE_PATH, api_enable)
    app.router.add_post(PASSWORD_PATH, api_reset_password)
    app.router.add_delete(MEMBER_PATH, api_delete)
