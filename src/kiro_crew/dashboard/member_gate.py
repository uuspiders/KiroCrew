"""The member listener: a loopback port for a reverse proxy that serves member accounts.

Teammates reach this machine through a reverse proxy the owner runs (Caddy, nginx)
that terminates HTTPS and connects to ``127.0.0.1:<members_port>``. That connection
comes from loopback, which is what the owner's own browser looks like, so the proxy
gets a port of its own and a request is a member request because of the port it
arrived on, never because of anything it says (the SSM listener's rule,
:mod:`kiro_crew.dashboard.ssm_gate`).

Every request on that port is decided here and never reaches the token flow:

* the only credential is a member session (``shared_crew.members``), opened by a
  join link or a sign-in and kept in an ``HttpOnly`` cookie;
* a dashboard token, an app token and the internal secret mean nothing on this
  port, so a proxied connection can never be the owner (the owner subject is never
  assigned here, and ``Provenance.MEMBER_ACCOUNT`` never satisfies an owner gate);
* strict internal paths are refused;
* ``/join``, ``/login`` and ``/logout`` are served here, as plain pages;
* a disabled member, a reset password or a sign-out ends the session on the next
  request, and an open WebSocket or event stream is closed within
  :data:`REVERIFY_SECS`.

The middleware chain is built before the bind with an empty :class:`GateRef` under
:data:`APP_KEY`, so every layer that runs before token auth can tell a request on
this port by its socket (``origin.member_gate_for``).
"""

from __future__ import annotations

import asyncio
import html
import ipaddress
import logging
import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from kiro_crew.dashboard import member_copy
from kiro_crew.shared_crew import member_passwords, member_throttle, members
from kiro_crew.shared_crew.contracts import MEMBER_GUEST_REQUEST_KEY, MEMBER_REQUEST_KEY

if TYPE_CHECKING:
    from aiohttp import web

    from kiro_crew.config.sections_shared_crew import SharedCrewConfig

logger = logging.getLogger(__name__)

#: aiohttp app key of the listener's :class:`GateRef`.
APP_KEY = "member_gate_ref"
COOKIE_PREFIX = "mc_member_"
JOIN_PATH = "/join"
LOGIN_PATH = "/login"
LOGOUT_PATH = "/logout"
#: The dashboard's own sign-out, which on this port ends the member session too.
API_LOGOUT_PATH = "/api/auth/logout"
#: How often an open WebSocket or event stream checks that its session is still live.
REVERIFY_SECS = 15.0
CODE_REFUSED = "member_refused"
#: Set on a signed-out refusal, so the dashboard sends the browser to ``/login``.
SIGN_IN_HEADER = "X-Member-Sign-In"
REFUSE_SIGNED_OUT = "signed_out"
REFUSE_INTERNAL = "internal_path"
_MAX_FORM_BYTES = 8 * 1024

STATE_OFF = "off"
STATE_ACTIVE = "active"
STATE_UNAVAILABLE = "unavailable"
REASON_DISABLED = "not_configured"
REASON_PORT_IN_USE = "port_in_use"
REASON_GOVERNED = "governed"
REASON_BIND_FAILED = "bind_failed"


@dataclass
class MemberGate:
    """Decides every request that arrives on the member listener."""

    port: int
    #: ``scheme://host[:port]`` the proxy serves, or ``""``.
    public_origin: str = ""

    def owns(self, request: web.Request) -> bool:
        """Whether *request* arrived on the member listener's loopback port."""
        transport = getattr(request, "transport", None)
        if transport is None:
            return False
        try:
            info = transport.get_extra_info("sockname")
        except Exception:  # noqa: BLE001 - an unreadable socket address owns nothing
            return False
        if not isinstance(info, (tuple, list)) or len(info) < 2:
            return False
        host, port = info[0], info[1]
        if not isinstance(host, str) or port != self.port:
            return False
        try:
            return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
        except ValueError:
            return False

    @property
    def secure(self) -> bool:
        """Whether the browser reaches the listener over HTTPS, so cookies are ``Secure``."""
        return self.public_origin.startswith("https://")

    def origins(self) -> set[str]:
        """The browser origins this listener serves: the public one and its loopback ones."""
        found = local_origins(self.port)
        if self.public_origin:
            found.add(self.public_origin)
        return found

    def hosts(self) -> set[str]:
        """The ``Host`` names a request on this port may carry."""
        return {h for h in (urlsplit(o).hostname for o in self.origins()) if h}

    def base_url(self) -> str:
        return self.public_origin or f"http://localhost:{self.port}"

    def join_url(self, credential: str) -> str:
        return f"{self.base_url()}{JOIN_PATH}?token={credential}"


@dataclass
class GateRef:
    """The member gate the middleware chain reads, filled in once the port is bound."""

    gate: MemberGate | None = None
    #: Set, never cleared, when a live ``dashboard_origins`` policy stops permitting the
    #: member origins after the bind. The gate stays, so a request on this port is still
    #: judged here; only the origin trust and the owner routes are withdrawn.
    withdrawn: bool = False
    state: str = STATE_OFF
    reason: str = REASON_DISABLED
    port: int = 0
    public_origin: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


def local_origins(port: int) -> set[str]:
    from kiro_crew.dashboard.urls import dashboard_origin

    return {
        o for o in (dashboard_origin(f"http://{h}:{port}") for h in ("localhost", "127.0.0.1")) if o
    }


# ── responses ──


def _wants_html(request: web.Request) -> bool:
    return request.method in ("GET", "HEAD") and "text/html" in request.headers.get("Accept", "")


def _no_store(response: web.StreamResponse) -> web.StreamResponse:
    response.headers["Cache-Control"] = "no-store"
    # ``same-origin``, not ``no-referrer``: under ``no-referrer`` a browser sends
    # ``Origin: null`` with the page's own form POST, which the CSRF check refuses.
    # The join link's token still never reaches another origin.
    response.headers["Referrer-Policy"] = "same-origin"
    return response


def _page(copy: dict[str, str], title: str, body: str, *, status: int = 200) -> web.Response:
    from aiohttp import web

    document = (
        f'<!doctype html><html lang="{copy["lang"]}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Kiro Crew: {html.escape(title)}</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:24rem;margin:4rem auto;"
        "padding:0 1rem}label{display:block;margin:.75rem 0 .25rem}"
        "input{width:100%;box-sizing:border-box;padding:.5rem;font-size:1rem}"
        "button{margin-top:1rem;padding:.5rem 1rem;font-size:1rem}"
        ".err{color:#b00020}</style></head><body>"
        f'<h1 style="font-size:1.25rem">{html.escape(title)}</h1>{body}</body></html>'
    )
    return _no_store(web.Response(status=status, text=document, content_type="text/html"))  # type: ignore[return-value]


def _error_line(copy: dict[str, str], code: str) -> str:
    if not code:
        return ""
    text = copy.get(code, copy["bad_request"])
    return f'<p class="err" role="alert">{html.escape(text)}</p>'


def login_page(
    copy: dict[str, str], code: str = "", *, status: int = 200, username: str = ""
) -> web.Response:
    body = (
        f"{_error_line(copy, code)}"
        f'<form method="post" action="{LOGIN_PATH}">'
        f'<label for="u">{copy["username"]}</label>'
        f'<input id="u" name="username" autocomplete="username" required value="{html.escape(username)}">'
        f'<label for="p">{copy["password"]}</label>'
        '<input id="p" name="password" type="password" autocomplete="current-password" required>'
        f'<button type="submit">{copy["login"]}</button></form>'
    )
    return _page(copy, copy["login"], body, status=status)


def join_page(
    copy: dict[str, str],
    credential: str,
    display_name: str,
    code: str = "",
    *,
    status: int = 200,
    username: str = "",
) -> web.Response:
    who = f"<p>{html.escape(copy['invite'].format(name=display_name))}</p>" if display_name else ""
    body = (
        f"{who}{_error_line(copy, code)}"
        f'<form method="post" action="{JOIN_PATH}">'
        f'<input type="hidden" name="token" value="{html.escape(credential)}">'
        f'<label for="u">{copy["username"]}</label>'
        f'<input id="u" name="username" autocomplete="username" required value="{html.escape(username)}">'
        f'<label for="p">{copy["password"]}</label>'
        '<input id="p" name="password" type="password" autocomplete="new-password" required '
        f'minlength="{member_passwords.MIN_PASSWORD_CHARS}">'
        f'<label for="p2">{copy["repeat"]}</label>'
        '<input id="p2" name="password2" type="password" autocomplete="new-password" required>'
        f'<button type="submit">{copy["create"]}</button></form>'
    )
    return _page(copy, copy["join"], body, status=status)


def refusal_response(request: web.Request, reason: str) -> web.StreamResponse:
    """A refusal: the sign-in page for a browser, JSON for everything else."""
    from aiohttp import web

    if reason == REFUSE_SIGNED_OUT and _wants_html(request):
        return _redirect(LOGIN_PATH)
    message = "This path is not available here." if reason == REFUSE_INTERNAL else "Sign in first."
    status = 403 if reason == REFUSE_INTERNAL else 401
    response = web.json_response(
        {"error": message, "code": CODE_REFUSED, "reason": reason}, status=status
    )
    if reason == REFUSE_SIGNED_OUT:
        # The open dashboard reads this and goes to the sign-in page: a session the
        # owner ended mid-use otherwise reads as an offline gateway.
        response.headers[SIGN_IN_HEADER] = "1"
    return _no_store(response)


def _redirect(location: str) -> web.Response:
    from aiohttp import web

    return _no_store(web.Response(status=303, headers={"Location": location}))  # type: ignore[return-value]


def cookie_name(request: web.Request, gate: MemberGate) -> str:
    """``mc_member_<port>``, keyed by the port the browser connects to.

    A cookie is scoped by host, not port, so the port keeps two Crews served from
    one host apart. Never the dashboard's ``mc_token_<port>`` name.
    """
    from kiro_crew.dashboard.token_auth_tokens import _cookie_port_from_host

    return f"{COOKIE_PREFIX}{_cookie_port_from_host(request, gate.port)}"


def _set_session_cookie(
    response: web.StreamResponse, request: web.Request, gate: MemberGate, token: str
) -> None:
    # Lax: the first page after a sign-in is a same-site navigation, and a Lax cookie
    # is still withheld from cross-site POSTs and subresources.
    response.set_cookie(
        cookie_name(request, gate),
        token,
        httponly=True,
        samesite="Lax",
        secure=gate.secure,
        path="/",
        max_age=int(members.SESSION_TTL_SECS),
    )


def _clear_session_cookie(
    response: web.StreamResponse, request: web.Request, gate: MemberGate
) -> None:
    response.del_cookie(cookie_name(request, gate), path="/")


# ── the pages ──


async def _form(request: web.Request) -> dict[str, str] | None:
    if request.content_length is not None and request.content_length > _MAX_FORM_BYTES:
        return None
    try:
        data = await request.post()
    except Exception:  # noqa: BLE001 -- an unreadable body is a bad request
        return None
    return {k: v for k, v in data.items() if isinstance(v, str)}


def _retry_response(
    request: web.Request, wait: float, page: Callable[..., web.Response]
) -> web.Response:
    response = page("throttled", status=429)
    response.headers["Retry-After"] = str(max(1, int(wait) + 1))
    return response


async def _serve_join(
    request: web.Request, gate: MemberGate, log_auth: Callable[[web.Request, str, str, str], None]
) -> web.StreamResponse:
    copy = member_copy.for_browser(request.headers.get("Accept-Language", ""))
    addresses = member_throttle.ADDRESSES
    address = member_throttle.client_address(request)
    if request.method in ("GET", "HEAD"):
        credential = request.query.get("token") or ""
        name = await asyncio.to_thread(members.invite_display_name, credential)
        if name is None:
            return _page(
                copy, copy["join"], _error_line(copy, members.CODE_INVITE_INVALID), status=410
            )
        return join_page(copy, credential, name)
    if request.method != "POST":
        return _page(copy, copy["join"], "", status=405)
    form = await _form(request)
    if form is None:
        return _page(copy, copy["join"], _error_line(copy, "bad_request"), status=400)
    credential = form.get("token", "")
    username = member_passwords.normalize_username(form.get("username"))
    password = form.get("password", "")
    wait = addresses.retry_after(address)
    if wait > 0:
        return _retry_response(
            request, wait, lambda code, status: join_page(copy, credential, "", code, status=status)
        )
    name = await asyncio.to_thread(members.invite_display_name, credential)
    if name is None:
        addresses.fail(address)
        log_auth(request, "", "denied", "member: join link refused")
        return _page(copy, copy["join"], _error_line(copy, members.CODE_INVITE_INVALID), status=410)

    def again(code: str) -> web.Response:
        return join_page(copy, credential, name or "", code, status=400, username=username)

    problem = member_passwords.username_problem(username) or member_passwords.password_problem(
        password, username
    )
    if problem:
        return again(problem)
    if password != form.get("password2", ""):
        return again("password_mismatch")
    password_hash = await asyncio.to_thread(member_passwords.hash_password, password)
    try:
        guest, token = await asyncio.to_thread(members.join, credential, username, password_hash)
    except members.MemberStoreError as exc:
        if exc.code == members.CODE_INVITE_INVALID:
            addresses.fail(address)
        return again(exc.code)
    log_auth(request, f"account:{guest.member_id}", "granted", "member joined")
    _audit("join", "ok", guest.member_id)
    response = _redirect("/")
    _set_session_cookie(response, request, gate, token)
    return response


async def _serve_login(
    request: web.Request, gate: MemberGate, log_auth: Callable[[web.Request, str, str, str], None]
) -> web.StreamResponse:
    copy = member_copy.for_browser(request.headers.get("Accept-Language", ""))
    if request.method in ("GET", "HEAD"):
        return login_page(copy)
    if request.method != "POST":
        return login_page(copy, status=405)
    form = await _form(request)
    if form is None:
        return login_page(copy, "bad_credentials", status=400)
    username = member_passwords.normalize_username(form.get("username"))
    password = form.get("password", "")
    users, addresses = member_throttle.USERS, member_throttle.ADDRESSES
    address = member_throttle.client_address(request)
    wait = max(users.retry_after(username), addresses.retry_after(address))
    if wait > 0:
        log_auth(request, "", "denied", "member: sign-in throttled")
        return _retry_response(
            request,
            wait,
            lambda code, status: login_page(copy, code, status=status, username=username),
        )
    found = await asyncio.to_thread(members.password_hash_for, username)
    if found is None:
        await asyncio.to_thread(member_passwords.burn)
        token = None
    else:
        member_id, stored = found
        matched = await asyncio.to_thread(member_passwords.verify_password, password, stored)
        token = (
            await asyncio.to_thread(members.open_session, member_id, stored) if matched else None
        )
    if token is None:
        users.fail(username)
        addresses.fail(address)
        if max(users.retry_after(username), addresses.retry_after(address)) > 0:
            _audit("login_throttled", "denied", "")
        log_auth(request, "", "denied", "member: wrong username or password")
        return login_page(copy, "bad_credentials", status=401, username=username)
    users.clear(username)
    log_auth(request, f"account:{member_id}", "granted", "member signed in")
    _audit("login", "ok", member_id)
    response = _redirect("/")
    _set_session_cookie(response, request, gate, token)
    return response


async def _serve_logout(request: web.Request, gate: MemberGate) -> web.StreamResponse:
    from aiohttp import web

    token = request.cookies.get(cookie_name(request, gate), "")
    if token:
        await asyncio.to_thread(members.end_session, token)
    response: web.StreamResponse
    if request.path == API_LOGOUT_PATH:
        response = _no_store(web.json_response({"ok": True}))
    else:
        response = _redirect(LOGIN_PATH)
    _clear_session_cookie(response, request, gate)
    return response


def _audit(operation: str, outcome: str, member_id: str) -> None:
    try:
        from kiro_crew.sel import sel

        sel().log_api_access(
            caller=f"account:{member_id}" if member_id else "anonymous",
            operation=f"shared_crew.member.{operation}",
            outcome=outcome,
            source="shared-crew-members",
            resources=f"account:{member_id}" if member_id else "",
        )
    except Exception:  # noqa: BLE001 -- the audit never breaks the action
        logger.debug("member audit write failed", exc_info=True)


# ── every request ──


async def _run_with_reverify(
    request: web.Request,
    token: str,
    guest: members.MemberGuest,
    handler: Callable[[web.Request], Awaitable[Any]],
    *,
    interval: float | None = None,
) -> Any:
    """Run *handler*, closing the connection when *guest*'s session stops verifying."""

    async def _watch() -> None:
        while True:
            await asyncio.sleep(REVERIFY_SECS if interval is None else interval)
            current = members.verify_session(token)
            if current is None or current.member_id != guest.member_id:
                logger.info("member session no longer verifies; closing its connection")
                transport = getattr(request, "transport", None)
                if transport is not None:
                    transport.close()
                return

    watcher = asyncio.create_task(_watch())
    try:
        return await handler(request)
    finally:
        watcher.cancel()


async def admit(
    request: web.Request,
    gate: MemberGate,
    handler: Callable[[web.Request], Awaitable[Any]],
    *,
    strict_internal: bool,
    log_auth: Callable[[web.Request, str, str, str], None],
    publish: Callable[[web.Request], Awaitable[Any]],
) -> web.StreamResponse:
    """Decide *request*, which arrived on the member port, and run *handler* when it is admitted."""
    from kiro_crew.dashboard.origin import mark_audit_claimed

    if strict_internal or "X-Internal-Secret" in request.headers:
        mark_audit_claimed(request)
        log_auth(request, "", "denied", "member: internal path")
        return refusal_response(request, REFUSE_INTERNAL)
    path = request.path
    # Each page writes its own audit record; the redirect or page it returns never
    # reaches the request audit.
    if path == JOIN_PATH:
        mark_audit_claimed(request)
        return await _serve_join(request, gate, log_auth)
    if path == LOGIN_PATH:
        mark_audit_claimed(request)
        return await _serve_login(request, gate, log_auth)
    if path in (LOGOUT_PATH, API_LOGOUT_PATH) and request.method == "POST":
        # POST only: a GET is what an image or a link from another page can send.
        mark_audit_claimed(request)
        return await _serve_logout(request, gate)
    token = request.cookies.get(cookie_name(request, gate), "")
    guest = members.verify_session(token)
    if guest is None:
        mark_audit_claimed(request)
        log_auth(request, "", "denied", "member: no valid session")
        return refusal_response(request, REFUSE_SIGNED_OUT)
    subject = f"account:{guest.member_id}"
    request["user"] = subject
    request["app"] = ""
    request["auth_token"] = ""
    request[MEMBER_REQUEST_KEY] = True
    request[MEMBER_GUEST_REQUEST_KEY] = guest
    request["is_dashboard_user"] = True
    request["auth_from_query_token"] = False
    log_auth(request, subject, "granted", "member session")
    await publish(request)
    return await _run_with_reverify(request, token, guest, handler)  # type: ignore[no-any-return]


# ── start ──


def _origins_permitted(gate: MemberGate) -> bool:
    """Whether the ``dashboard_origins`` policy lets every member origin be trusted. Blocking."""
    from kiro_crew.dashboard.urls import origin_permitted

    return all(origin_permitted(o, audit_tool="member_listener") for o in sorted(gate.origins()))


def resolve(
    cfg: SharedCrewConfig, dashboard_port: int, entry_port: int = 0
) -> tuple[str, str, MemberGate | None]:
    """``(state, reason, gate)`` for the listener. Blocking: it reads the member store.

    The port must differ from the dashboard's, the SSM listener's (when it runs) and
    the entry port's (*entry_port*, ``0`` when off); the others keep theirs.
    """
    if not cfg.members:
        return STATE_OFF, REASON_DISABLED, None
    port = cfg.members_port
    if port in (dashboard_port, cfg.ssm_port if cfg.ssm else -1, entry_port or -1):
        return STATE_UNAVAILABLE, REASON_PORT_IN_USE, None
    gate = MemberGate(port=port, public_origin=cfg.members_public_origin)
    if not _origins_permitted(gate):
        return STATE_UNAVAILABLE, REASON_GOVERNED, None
    members.warm()
    return STATE_ACTIVE, "", gate


async def start_after_bind(
    app: web.Application,
    runner: web.AppRunner,
    cfg: SharedCrewConfig,
    dashboard_port: int,
    ref: GateRef,
    *,
    entry_port: int = 0,
) -> list[web.BaseSite]:
    """After the dashboard bind: bind ``127.0.0.1:<members_port>`` and record the result.

    Never raises: the listener is an addition, and its failure adds nothing.
    """
    from aiohttp import web

    ref.port, ref.public_origin = cfg.members_port, cfg.members_public_origin
    try:
        state, reason, gate = await asyncio.to_thread(resolve, cfg, dashboard_port, entry_port)
    except Exception:  # noqa: BLE001
        logger.warning("member listener could not be resolved", exc_info=True)
        state, reason, gate = STATE_UNAVAILABLE, REASON_BIND_FAILED, None
    ref.state, ref.reason = state, reason
    if gate is None:
        if state != STATE_OFF:
            logger.info("member listener %s (%s)", state, reason)
        return []
    # The gate is set before the site accepts a connection and withdrawn if the bind
    # fails, so a connection on this port is never served unchecked.
    ref.gate = gate
    site = web.TCPSite(runner, "127.0.0.1", gate.port, reuse_address=os.name == "posix")
    try:
        await site.start()
    except OSError as exc:
        logger.warning("member listener could not bind 127.0.0.1:%d: %s", gate.port, exc)
        ref.gate = None
        ref.state, ref.reason = STATE_UNAVAILABLE, REASON_BIND_FAILED
        return []
    logger.info(
        "member listener on 127.0.0.1:%d (accounts only, public %s)",
        gate.port,
        gate.public_origin or "not set",
    )
    return [site]


__all__ = [
    "API_LOGOUT_PATH",
    "APP_KEY",
    "COOKIE_PREFIX",
    "GateRef",
    "JOIN_PATH",
    "LOGIN_PATH",
    "LOGOUT_PATH",
    "MemberGate",
    "REVERIFY_SECS",
    "SIGN_IN_HEADER",
    "admit",
    "cookie_name",
    "local_origins",
    "refusal_response",
    "resolve",
    "start_after_bind",
]
