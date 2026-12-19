"""Shared Crew member accounts: the store, passwords, the member listener and its owner routes.

The invariant under test: a reverse proxy in front of the member port connects from
loopback, which is what the owner's own browser looks like, so a connection on the
member port is never the owner whatever it carries. The gate tests use real sockets:
one aiohttp app, the real token middleware, and two loopback sites.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import aiohttp
import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from kiro_crew.config.sections_shared_crew import (
    SHARED_CREW_EXPOSURE_FLAGS,
    SharedCrewConfig,
    public_origin_from,
    shared_crew_config_from,
)
from kiro_crew.dashboard import member_gate, tailnet_live_allowlist
from kiro_crew.dashboard.handlers.source_providers import (
    is_host_owner_dashboard_request,
    is_owner_dashboard_request,
)
from kiro_crew.dashboard.origin import (
    check_host,
    check_origin,
    is_direct_local_request,
    is_listener_guest_request,
    is_member_request,
    is_proxied_request,
)
from kiro_crew.dashboard.token_auth import generate_token, token_auth_middleware
from kiro_crew.shared_crew import (
    access_set,
    collaborators,
    crew_mode,
    member_passwords,
    member_throttle,
    members,
    routes_members,
)
from kiro_crew.shared_crew.contracts import (
    MEMBER_GUEST_REQUEST_KEY,
    MEMBER_REQUEST_KEY,
    ActorContext,
    MemberGuest,
    Provenance,
    Transport,
)
from kiro_crew.shared_crew.identity import PROVIDER_MEMBER, actor_of, member_principal

PASSWORD = "correct horse battery"


@pytest.fixture(autouse=True)
def _isolated(_floor_monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    import kiro_crew.dashboard.revocation_gen as rg
    import kiro_crew.dashboard.token_auth as ta

    _floor_monkeypatch.setenv("KIROCREW_SHARED_CREW_PREVIEW", "1")
    _floor_monkeypatch.setattr("kiro_crew.config.loader.config_dir", lambda: tmp_path)
    _floor_monkeypatch.setattr(members, "root", lambda: tmp_path / "members")
    # Cheap hashes: the cost parameter is not what these tests are about.
    _floor_monkeypatch.setattr(member_passwords, "SCRYPT_N", 2**4)
    _floor_monkeypatch.setattr(rg, "_gen", 0)
    _floor_monkeypatch.setattr(ta, "_revoked_store_singleton", None)
    members._reset_for_tests()
    member_throttle._reset_for_tests()
    ta._state.clear_all()
    tailnet_live_allowlist.reset_for_tests()
    access_set.reset_for_tests()
    access_set.install((), owner_login="owner@example.com", owner_user_id="11")
    yield
    ta._state.clear_all()
    members._reset_for_tests()
    member_throttle._reset_for_tests()
    tailnet_live_allowlist.reset_for_tests()
    access_set.reset_for_tests()


def _hash(password: str = PASSWORD) -> str:
    return member_passwords.hash_password(password)


def _member(username: str = "dana", display: str = "Dana Lee") -> tuple[MemberGuest, str]:
    _id, credential, _exp = members.create_invite(display)
    return members.join(credential, username, _hash())


# ── config ──


def test_members_is_off_by_default_and_reads_off_for_anything_but_true() -> None:
    assert "members" in SHARED_CREW_EXPOSURE_FLAGS
    cfg = SharedCrewConfig()
    assert (cfg.members, cfg.members_port, cfg.members_public_origin) == (False, 5478, "")
    assert shared_crew_config_from({"members": True}).members is True
    for raw in ("true", 1, None, [True]):
        assert shared_crew_config_from({"members": raw}).members is False
    assert shared_crew_config_from({"members_port": 80}).members_port == 1024


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://crew.example.com", "https://crew.example.com"),
        ("HTTPS://Crew.Example.com/", "https://crew.example.com"),
        ("https://10.0.0.5:8443", "https://10.0.0.5:8443"),
        ("http://10.0.0.5:8443", ""),
        ("http://crew.example.com", ""),
        ("http://localhost:8080", "http://localhost:8080"),
        ("https://crew.example.com/path", ""),
        ("https://user@crew.example.com", ""),
        ("ftp://crew.example.com", ""),
        ("https://crew.example.com:99999", ""),
        ("https://exa mple.com", ""),
        (42, ""),
    ],
)
def test_the_public_origin_reads_only_a_plain_origin(raw: object, expected: str) -> None:
    assert public_origin_from(raw) == expected
    assert shared_crew_config_from({"members_public_origin": raw}).members_public_origin == expected


# ── passwords ──


def test_a_password_hash_verifies_and_carries_its_parameters() -> None:
    stored = _hash()
    assert stored.startswith("scrypt$16$8$1$")
    assert member_passwords.verify_password(PASSWORD, stored) is True
    assert member_passwords.verify_password(PASSWORD + "x", stored) is False
    assert _hash() != stored  # salted


@pytest.mark.parametrize(
    "stored",
    ["", "plain", "scrypt$16$8$1$AAAA", "scrypt$1048576$8$1$AAAA$AAAA", "md5$1$1$1$AA$AA"],
)
def test_a_malformed_or_oversized_hash_matches_nothing(stored: str) -> None:
    assert member_passwords.verify_password(PASSWORD, stored) is False


@pytest.mark.parametrize(
    ("password", "code"),
    [
        ("short", member_passwords.CODE_PASSWORD_TOO_SHORT),
        ("x" * 300, member_passwords.CODE_PASSWORD_TOO_LONG),
        ("password1234", member_passwords.CODE_PASSWORD_WEAK),
        ("abababababababab", member_passwords.CODE_PASSWORD_WEAK),
        ("dana-is-my-password", member_passwords.CODE_PASSWORD_WEAK),
        (PASSWORD, ""),
    ],
)
def test_password_rules(password: str, code: str) -> None:
    assert member_passwords.password_problem(password, "dana") == code


@pytest.mark.parametrize("name", ["ab", "-dana", "Dana Lee", "d" * 33, "dana!"])
def test_a_bad_username_is_refused(name: str) -> None:
    assert member_passwords.username_problem(name) == member_passwords.CODE_USERNAME_INVALID


# ── the store ──


def test_a_join_link_works_once_and_names_the_person() -> None:
    _id, credential, expires_at = members.create_invite("Dana Lee")
    assert expires_at > time.time()
    assert members.invite_display_name(credential) == "Dana Lee"
    guest, token = members.join(credential, " Dana ", _hash())
    assert (guest.username, guest.display_name) == ("dana", "Dana Lee")
    assert members.verify_session(token) == guest
    assert members.invite_display_name(credential) is None
    with pytest.raises(members.MemberStoreError) as err:
        members.join(credential, "other", _hash())
    assert err.value.code == members.CODE_INVITE_INVALID


def test_two_joins_racing_on_one_link_admit_exactly_one() -> None:
    import concurrent.futures

    _id, credential, _exp = members.create_invite("Dana")
    password_hash = _hash()

    def attempt(name: str) -> str:
        try:
            members.join(credential, name, password_hash)
            return "ok"
        except members.MemberStoreError as exc:
            return exc.code

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        results = list(pool.map(attempt, [f"user{i:02d}" for i in range(8)]))
    assert results.count("ok") == 1
    assert len(members.public_members()) == 1


def test_a_tampered_expired_or_revoked_link_admits_no_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    invite_id, credential, _exp = members.create_invite("Dana")
    for bad in (credential + "x", invite_id + ".nope", "", "no-dot", None, 7):
        assert members.invite_display_name(bad) is None
    later = time.time() + members.INVITE_TTL_SECS + 1
    monkeypatch.setattr(members, "_now", lambda: later)
    assert members.invite_display_name(credential) is None
    monkeypatch.undo()
    _id2, other, _exp2 = members.create_invite("Eve")
    assert members.revoke_invite(_id2) is True
    assert members.invite_display_name(other) is None


def test_a_username_is_unique() -> None:
    _member("dana")
    _id, credential, _exp = members.create_invite("Other Dana")
    with pytest.raises(members.MemberStoreError) as err:
        members.join(credential, "DANA", _hash())
    assert err.value.code == members.CODE_USERNAME_TAKEN
    # The refused join did not spend the link.
    assert members.invite_display_name(credential) == "Other Dana"


def test_the_store_holds_only_digests(tmp_path: Path) -> None:
    _id, credential, _exp = members.create_invite("Dana")
    _guest, token = members.join(credential, "dana", _hash())
    text = (tmp_path / "members" / members.STATE_FILE).read_text()
    assert credential.split(".", 1)[1] not in text
    assert token not in text
    assert PASSWORD not in text


def test_sessions_survive_a_restart_and_expire(monkeypatch: pytest.MonkeyPatch) -> None:
    guest, token = _member()
    members._reset_for_tests()
    assert members.verify_session(token) == guest
    later = time.time() + members.SESSION_TTL_SECS + 1
    monkeypatch.setattr(members, "_now", lambda: later)
    assert members.verify_session(token) is None


@pytest.mark.parametrize("action", ["disable", "delete", "reset"])
def test_disable_delete_and_reset_end_every_session(action: str) -> None:
    guest, token = _member()
    found = members.password_hash_for("dana")
    assert found is not None
    second = members.open_session(guest.member_id, found[1])
    assert second is not None and members.verify_session(second) == guest
    if action == "disable":
        assert members.disable(guest.member_id) is True
        assert members.password_hash_for("dana") is None
    elif action == "delete":
        assert members.delete(guest.member_id) is True
    else:
        assert members.reset_password(guest.member_id, _hash("another long phrase")) is True
        # A sign-in checked against the old hash opens nothing.
        assert members.open_session(guest.member_id, found[1]) is None
    assert members.verify_session(token) is None
    assert members.verify_session(second) is None


def test_a_member_holds_a_bounded_number_of_sessions() -> None:
    guest, first = _member()
    found = members.password_hash_for("dana")
    assert found is not None
    for _ in range(members.MAX_SESSIONS_PER_MEMBER):
        members.open_session(guest.member_id, found[1])
    assert members.verify_session(first) is None


def test_an_unreadable_store_admits_no_one_and_is_not_overwritten(tmp_path: Path) -> None:
    _guest, token = _member()
    path = tmp_path / "members" / members.STATE_FILE
    path.write_text("{not json")
    members._reset_for_tests()
    assert members.verify_session(token) is None
    with pytest.raises(members.MemberStoreError):
        members.create_invite("Eve")
    assert path.read_text() == "{not json"


def test_member_accounts_count_as_access_for_the_first_share() -> None:
    assert access_set.nobody_else_has_access() is True
    members.create_invite("Dana")
    assert access_set.nobody_else_has_access() is False


# ── the throttle ──


def test_the_throttle_locks_after_free_failures_and_doubles() -> None:
    throttle = member_throttle.Throttle()
    for _ in range(member_throttle.FREE_FAILURES - 1):
        throttle.fail("user:dana", now=100.0)
    assert throttle.retry_after("user:dana", now=100.0) == 0
    throttle.fail("user:dana", now=100.0)
    assert throttle.retry_after("user:dana", now=100.0) == member_throttle.BASE_LOCK_SECS
    throttle.fail("user:dana", now=100.0)
    assert throttle.retry_after("user:dana", now=100.0) == 2 * member_throttle.BASE_LOCK_SECS
    assert throttle.retry_after("user:other", now=100.0) == 0
    throttle.clear("user:dana")
    assert throttle.retry_after("user:dana", now=100.0) == 0


def test_the_client_address_is_the_nearest_proxy_entry() -> None:
    req = make_mocked_request("GET", "/", headers={"X-Forwarded-For": "6.6.6.6, 203.0.113.9"})
    assert member_throttle.client_address(req) == "203.0.113.9"
    spoofed = make_mocked_request("GET", "/", headers={"X-Real-IP": "6.6.6.6"})
    assert member_throttle.client_address(spoofed) != "6.6.6.6"


# ── identity and teammate rights ──


def test_the_member_principal_is_keyed_by_the_member_id_alone() -> None:
    p = member_principal("abc123", "Dana Lee", "dana")
    assert (p.provider, p.subject, p.provenance) == (
        PROVIDER_MEMBER,
        "abc123",
        Provenance.MEMBER_ACCOUNT,
    )
    assert p.id == member_principal("abc123", "Renamed", "other").id
    assert p.display.name == "Dana Lee"
    assert crew_mode.viewer_via(p) == "member"


def test_a_member_actor_is_a_collaborator() -> None:
    actor = ActorContext(
        principal=member_principal("abc123", "Dana"), request_id="r", transport=Transport.HTTP
    )
    assert collaborators.is_collaborator_actor(actor) is True


def _mocked(sockname: tuple[str, int], headers: dict[str, str] | None = None, **extra: object):
    transport = SimpleNamespace(
        get_extra_info=lambda name, default=None: {
            "peername": ("127.0.0.1", 50000),
            "sockname": sockname,
        }.get(name, default)
    )
    req = make_mocked_request(
        "POST", "/api/x", headers=headers or {}, transport=transport, app=web.Application()
    )
    for key, value in extra.items():
        req[key] = value
    return req


def test_a_member_request_is_never_direct_local() -> None:
    guest = MemberGuest("abc123", "dana", "Dana")
    req = _mocked(
        ("127.0.0.1", 5478),
        {"Host": "localhost"},
        **{MEMBER_REQUEST_KEY: True, MEMBER_GUEST_REQUEST_KEY: guest},
    )
    assert is_member_request(req) and is_listener_guest_request(req)
    assert is_direct_local_request(req) is False
    assert is_proxied_request(req) is True


def _with_gate(req: Any, gate: member_gate.MemberGate) -> Any:
    req.app[member_gate.APP_KEY] = member_gate.GateRef(gate=gate)
    req.app["allowed_origins"] = {"http://localhost:5476", "http://127.0.0.1:5476"}
    return req


def test_the_member_port_answers_to_its_own_host_and_origin_only() -> None:
    gate = member_gate.MemberGate(port=5478, public_origin="https://crew.example.com")
    on_port = ("127.0.0.1", 5478)
    good = _with_gate(
        _mocked(on_port, {"Host": "crew.example.com", "Origin": "https://crew.example.com"}), gate
    )
    assert check_host(good) is True and check_origin(good) is True
    dashboard_origin = _with_gate(
        _mocked(on_port, {"Host": "crew.example.com", "Origin": "http://localhost:5476"}), gate
    )
    assert check_origin(dashboard_origin) is False
    other_host = _with_gate(_mocked(on_port, {"Host": "evil.example.com"}), gate)
    assert check_host(other_host) is False
    # No Origin on a write: the loopback carve-out does not apply behind the proxy.
    no_origin = _with_gate(_mocked(on_port, {"Host": "crew.example.com"}), gate)
    assert check_origin(no_origin) is False
    # The dashboard port never answers to the member's public host.
    main = _with_gate(_mocked(("127.0.0.1", 5476), {"Host": "crew.example.com"}), gate)
    assert check_host(main) is False


# ── the gate: real sockets, the real token middleware ──

OWNER = "local-app"


async def _whoami(request: web.Request) -> web.Response:
    actor = actor_of(request)
    return web.json_response(
        {
            "user": request.get("user"),
            "provenance": actor.principal.provenance.value,
            "subject": actor.principal.subject,
            "owner_gate": is_owner_dashboard_request(request),
            "host_owner": is_host_owner_dashboard_request(request),
            "direct_local": is_direct_local_request(request),
        }
    )


class Servers:
    def __init__(
        self, main: int, member: int, ref: member_gate.GateRef, app: web.Application
    ) -> None:
        self.main = main
        self.member = member
        self.ref = ref
        self.app = app


@pytest_asyncio.fixture
async def servers() -> AsyncIterator[Servers]:
    ref = member_gate.GateRef()
    app = web.Application(
        middlewares=[
            token_auth_middleware(
                internal_secret="s3cret", internal_paths=frozenset({"/api/internal-only"})
            )
        ]
    )
    app[member_gate.APP_KEY] = ref
    app["state"] = SimpleNamespace(owner_id="", _ws_clients=[])
    app.router.add_get("/api/whoami", _whoami)
    app.router.add_get("/api/internal-only", _whoami)
    app.router.add_get("/api/slow", _slow)
    app["slow_started"] = asyncio.Event()
    routes_members.register(app)
    runner = web.AppRunner(app)
    await runner.setup()
    ports: list[int] = []
    for _ in range(2):
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        ports.append(site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]
    ref.gate = member_gate.MemberGate(port=ports[1])
    ref.state, ref.port = member_gate.STATE_ACTIVE, ports[1]
    try:
        yield Servers(ports[0], ports[1], ref, app)
    finally:
        await runner.cleanup()


async def _slow(request: web.Request) -> web.Response:
    request.app["slow_started"].set()
    await asyncio.sleep(30)
    return web.json_response({})


def _client() -> aiohttp.ClientSession:
    return aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar())


async def _call(
    port: int,
    method: str,
    path: str,
    *,
    cookies: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    data: Any = None,
    json_body: Any = None,
    params: dict[str, str] | None = None,
) -> tuple[int, str, aiohttp.ClientResponse]:
    async with _client() as client:
        async with client.request(
            method,
            f"http://127.0.0.1:{port}{path}",
            cookies=cookies,
            headers=headers,
            data=data,
            json=json_body,
            params=params,
            allow_redirects=False,
        ) as resp:
            return resp.status, await resp.text(), resp


def _session_cookie(resp: aiohttp.ClientResponse, port: int) -> dict[str, str]:
    morsel = resp.cookies.get(f"{member_gate.COOKIE_PREFIX}{port}")
    assert morsel is not None and morsel.value
    assert morsel["httponly"] and morsel["samesite"] == "Lax"
    return {morsel.key: morsel.value}


@pytest.mark.asyncio
async def test_the_member_port_refuses_without_a_session_whatever_it_carries(
    servers: Servers,
) -> None:
    owner_token = generate_token(OWNER, ttl_seconds=600)
    status, _body, resp = await _call(servers.member, "GET", "/api/whoami")
    assert status == 401 and resp.headers[member_gate.SIGN_IN_HEADER] == "1"
    status, _body, _resp = await _call(
        servers.member, "GET", "/api/whoami", params={"token": owner_token}
    )
    assert status == 401
    status, _body, _resp = await _call(
        servers.member, "GET", "/api/whoami", headers={"X-Internal-Secret": "s3cret"}
    )
    assert status == 403
    status, _body, resp = await _call(servers.member, "GET", "/", headers={"Accept": "text/html"})
    assert status == 303 and resp.headers["Location"] == member_gate.LOGIN_PATH


@pytest.mark.asyncio
async def test_join_then_sign_in_names_the_member_never_the_owner(servers: Servers) -> None:
    _id, credential, _exp = members.create_invite("Dana Lee")
    status, body, _resp = await _call(
        servers.member, "GET", member_gate.JOIN_PATH, params={"token": credential}
    )
    assert status == 200 and "Dana Lee" in body
    # A browser sends ``Origin: null`` with a form POST from a no-referrer page.
    assert _resp.headers["Referrer-Policy"] == "same-origin"
    form = {"token": credential, "username": "dana", "password": PASSWORD, "password2": PASSWORD}
    status, _body, resp = await _call(servers.member, "POST", member_gate.JOIN_PATH, data=form)
    assert status == 303 and resp.headers["Location"] == "/"
    cookie = _session_cookie(resp, servers.member)
    status, body, _resp = await _call(servers.member, "GET", "/api/whoami", cookies=cookie)
    assert status == 200
    import json

    seen = json.loads(body)
    assert seen["user"].startswith("account:")
    assert seen["provenance"] == Provenance.MEMBER_ACCOUNT.value
    assert seen["owner_gate"] is True  # a teammate on an ordinary route
    assert seen["host_owner"] is False
    assert seen["direct_local"] is False
    # The link is spent.
    status, _body, _resp = await _call(servers.member, "POST", member_gate.JOIN_PATH, data=form)
    assert status == 410
    # Sign out, then sign in with the password.
    status, _body, resp = await _call(
        servers.member, "POST", member_gate.LOGOUT_PATH, cookies=cookie
    )
    assert status == 303
    status, _body, _resp = await _call(servers.member, "GET", "/api/whoami", cookies=cookie)
    assert status == 401
    status, _body, resp = await _call(
        servers.member,
        "POST",
        member_gate.LOGIN_PATH,
        data={"username": "DANA", "password": PASSWORD},
    )
    assert status == 303
    cookie = _session_cookie(resp, servers.member)
    status, _body, _resp = await _call(servers.member, "GET", "/api/whoami", cookies=cookie)
    assert status == 200


@pytest.mark.asyncio
async def test_a_member_session_means_nothing_on_the_dashboard_port(servers: Servers) -> None:
    _guest, token = _member()
    status, _body, _resp = await _call(
        servers.main,
        "GET",
        "/api/whoami",
        cookies={f"{member_gate.COOKIE_PREFIX}{servers.member}": token},
    )
    assert status in (401, 403)


@pytest.mark.asyncio
async def test_join_refuses_weak_passwords_and_mismatches(servers: Servers) -> None:
    _id, credential, _exp = members.create_invite("Dana")
    base = {"token": credential, "username": "dana"}
    for password, password2 in (("short", "short"), (PASSWORD, PASSWORD + "x")):
        status, _body, _resp = await _call(
            servers.member,
            "POST",
            member_gate.JOIN_PATH,
            data={**base, "password": password, "password2": password2},
        )
        assert status == 400
    assert members.invite_display_name(credential) == "Dana"


@pytest.mark.asyncio
async def test_wrong_passwords_are_throttled_and_answer_alike(servers: Servers) -> None:
    _member()
    answers = set()
    for username in ("dana", "nobody"):
        status, body, _resp = await _call(
            servers.member,
            "POST",
            member_gate.LOGIN_PATH,
            data={"username": username, "password": "wrong password here"},
            headers={"X-Forwarded-For": f"198.51.100.{len(answers) + 1}"},
        )
        assert status == 401
        answers.add(body.replace('value="nobody"', 'value="dana"'))
    assert len(answers) == 1
    for _ in range(member_throttle.FREE_FAILURES):
        await _call(
            servers.member,
            "POST",
            member_gate.LOGIN_PATH,
            data={"username": "dana", "password": "wrong password here"},
            headers={"X-Forwarded-For": "198.51.100.7"},
        )
    status, _body, resp = await _call(
        servers.member,
        "POST",
        member_gate.LOGIN_PATH,
        data={"username": "dana", "password": PASSWORD},
        headers={"X-Forwarded-For": "198.51.100.8"},
    )
    assert status == 429 and int(resp.headers["Retry-After"]) >= 1


@pytest.mark.asyncio
async def test_a_member_cannot_use_the_owner_routes(servers: Servers) -> None:
    _guest, token = _member()
    cookie = {f"{member_gate.COOKIE_PREFIX}{servers.member}": token}
    status, _body, _resp = await _call(
        servers.member, "GET", routes_members.STATUS_PATH, cookies=cookie
    )
    assert status == 403
    status, _body, _resp = await _call(
        servers.member,
        "POST",
        routes_members.INVITES_PATH,
        cookies=cookie,
        json_body={"display_name": "Eve"},
    )
    assert status == 403


@pytest.mark.asyncio
async def test_the_owner_makes_a_link_and_disabling_closes_open_requests(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(access_set, "require_first_share_ack", lambda: None)
    owner = {"token": generate_token(OWNER, ttl_seconds=600)}
    status, body, _resp = await _call(
        servers.main,
        "POST",
        routes_members.INVITES_PATH,
        params=owner,
        json_body={"display_name": "Dana Lee", "ttl_hours": 2},
    )
    assert status == 200, body
    import json

    created = json.loads(body)
    assert created["url"].startswith(f"http://localhost:{servers.member}/join?token=")
    credential = created["url"].split("token=", 1)[1]
    guest, token = members.join(credential, "dana", _hash())
    assert members.verify_session(token) == guest

    monkeypatch.setattr(member_gate, "REVERIFY_SECS", 0.05)
    cookie = {f"{member_gate.COOKIE_PREFIX}{servers.member}": token}
    status, _body, _resp = await _call(servers.member, "GET", "/api/whoami", cookies=cookie)
    assert status == 200
    pending = asyncio.ensure_future(_call(servers.member, "GET", "/api/slow", cookies=cookie))
    await asyncio.wait_for(servers.app["slow_started"].wait(), timeout=10)
    status, body, _resp = await _call(
        servers.main,
        "POST",
        routes_members.DISABLE_PATH.format(member_id=guest.member_id),
        params=owner,
    )
    assert status == 200, body
    try:
        outcome = await asyncio.wait_for(pending, timeout=5)
    except aiohttp.ClientError:
        outcome = None
    # The server closed the held request. aiohttp's client retries an idempotent GET on a
    # connection the server dropped, and that retry is refused: the session is gone.
    assert outcome is None or outcome[0] == 401, outcome[:2]
    status, _body, _resp = await _call(servers.member, "GET", "/api/whoami", cookies=cookie)
    assert status == 401
    status, body, _resp = await _call(servers.main, "GET", routes_members.STATUS_PATH, params=owner)
    rows = json.loads(body)["members"]
    assert [(r["username"], r["status"], r["sessions"]) for r in rows] == [("dana", "disabled", 0)]
    assert "password_hash" not in body


@pytest.mark.asyncio
async def test_routes_answer_404_without_the_preview(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("KIROCREW_SHARED_CREW_PREVIEW", raising=False)
    from kiro_crew.shared_crew import preview

    monkeypatch.setattr(preview, "preview_enabled", lambda: False)
    owner = {"token": generate_token(OWNER, ttl_seconds=600)}
    status, _body, _resp = await _call(
        servers.main, "GET", routes_members.STATUS_PATH, params=owner
    )
    assert status == 404


# ── start ──


def test_resolve_refuses_the_dashboard_and_ssm_ports() -> None:
    cfg = shared_crew_config_from({"members": True, "members_port": 5476})
    assert member_gate.resolve(cfg, 5476)[:2] == (
        member_gate.STATE_UNAVAILABLE,
        member_gate.REASON_PORT_IN_USE,
    )
    cfg = shared_crew_config_from(
        {"members": True, "ssm": True, "ssm_port": 6000, "members_port": 6000}
    )
    assert member_gate.resolve(cfg, 5476)[1] == member_gate.REASON_PORT_IN_USE
    assert member_gate.resolve(SharedCrewConfig(), 5476)[0] == member_gate.STATE_OFF


@pytest.mark.parametrize("contents", ['{"schema":999}', "[]", '{"schema":1,"members":[]}'])
def test_unknown_or_invalid_member_store_is_preserved(tmp_path: Path, contents: str) -> None:
    _guest, token = _member()
    path = tmp_path / "members" / members.STATE_FILE
    path.write_text(contents)
    members._reset_for_tests()
    assert members.verify_session(token) is None
    with pytest.raises(members.MemberStoreError) as error:
        members.create_invite("Eve")
    assert error.value.code == members.CODE_UNREADABLE
    assert path.read_text() == contents


def test_enable_is_idempotent_and_reopens_only_future_sessions() -> None:
    guest, token = _member()
    pid = member_principal(guest.member_id).id
    assert members.enable(guest.member_id)
    assert members.verify_session(token) == guest
    assert members.disable(guest.member_id)
    assert access_set.principal_removed(pid)
    assert members.enable(guest.member_id)
    assert not access_set.principal_removed(pid)
    assert members.verify_session(token) is None


@pytest.mark.asyncio
async def test_member_pages_use_browser_language_and_escape_names(servers: Servers) -> None:
    headers = {"Accept-Language": "en;q=0.4, zh-CN, fr;q=0.1"}
    status, page, _ = await _call(servers.member, "GET", "/login", headers=headers)
    assert status == 200 and 'lang="zh-CN"' in page and "登录" in page
    _, token, _ = members.create_invite("Dana & Lee")
    status, page, _ = await _call(
        servers.member, "GET", "/join", headers=headers, params={"token": token}
    )
    assert status == 200 and "创建账号" in page and "Dana &amp; Lee" in page
    status, page, _ = await _call(servers.member, "GET", "/join", headers=headers)
    assert status == 410 and "已过期" in page
    status, page, _ = await _call(
        servers.member, "GET", "/login", headers={"Accept-Language": "zh;q=0"}
    )
    assert status == 200 and 'lang="en"' in page and "Sign in" in page
