# Sharing a Crew with a team over a LAN or a server

This guide covers the case where several teammates reach **one** Kiro Crew over a
local network, through a reverse proxy you run, and sign in with a username and
password — the **Member accounts** path. It does not use Tailscale, the Kiro relay
or AWS SSM. For those paths and for the general remote/mobile setup, see
[remote-and-mobile.md](remote-and-mobile.md); for the Shared Crew model as a whole,
see [../system-specs/modules/shared-crew.md](../system-specs/modules/shared-crew.md).

## Read this first: what a teammate can do

Member accounts are **one more admission channel, not a reduced-privilege account**.
Once a member signs in, they are a Shared Crew *teammate*, identical in rights to a
Tailscale or SSM teammate. There are no roles and no per-account permissions in this
release.

A teammate has the owner's rights **except** the owner-only routes
(`shared_crew/teammate_access.py`, `is_owner_only_for_teammates`): the Terminal, the
credential-minting routes, managed environments, the live-target cutover, cron secret
grants, turning remote access off, channel-connection writes, and the admission
config keys. Everything else is open — **including YOLO approval, cron scripts and
installing apps, all of which reach the host machine**. So being unable to open the
Terminal does **not** mean a member is sandboxed off the host.

The consequence for deployment: only invite people you trust with near-root access to
this machine. The security boundary is admission (who you give a join link to), not a
permission scope.

## Why a reverse proxy, and never a bare LAN bind

The dashboard's main port binds loopback only (`127.0.0.1`); this is fixed in code,
not a setting. A request that reaches the main port straight from loopback is judged
to be the **owner** (`local_operator`) and gets full rights. Binding that port to
`0.0.0.0` would move the owner entrance onto the network, so anyone on the LAN who
holds a main-port token would be the owner — able to change the security policy,
auto-approve every tool (YOLO), run arbitrary commands, and read every file. Do not
do this.

The member listener solves it the safe way: it is a **separate loopback port** that
**never treats a connection as the owner**. You run a reverse proxy (Caddy or nginx)
on the same machine that binds the LAN and forwards to the member port. The proxy's
LAN exposure is safe because what sits behind it is the member listener, which forces
a member sign-in and refuses every owner-only route.

```
   teammate's browser ──► proxy  0.0.0.0:8080 ──► 127.0.0.1:5478 (member listener)
       (on the LAN)       (you run, on this host)      (never the owner)
```

## Prerequisites

- Shared Crew is behind a release gate. Start the gateway with the environment
  variable `KIROCREW_SHARED_CREW_PREVIEW=1` (the owner may instead store the choice
  through the dashboard; the variable is the reliable one for a service). The gateway
  reads it **once at start**.
- A reverse proxy on the host: Caddy (simplest) or nginx.

## Step 1 — turn on the member listener

Set these under `dashboard.shared_crew` in the data home's `config.json`
(`~/.kiro/crew/config.json` by default, or `$KIROCREW_HOME/config.json`). All three
are `restart=True`, so they apply on the next gateway start.

```json
{
  "dashboard": {
    "shared_crew": {
      "members": true,
      "members_port": 5478,
      "members_public_origin": ""
    }
  }
}
```

- `members` — on/off. Only a literal `true` turns it on.
- `members_port` — the loopback port the listener binds (1024–65535, default 5478).
  Point the proxy here.
- `members_public_origin` — the address teammates open, **as the proxy serves it**.
  Join links use it, and only requests on the member port may name it as their `Host`
  and `Origin`.

### The `members_public_origin` rule (a real gotcha)

The value must be an **https origin**, or **`http://localhost:<port>`**. A plain
`http://<LAN-IP>:<port>` (http and not localhost) is rejected and read as empty.
When it is empty, only `http://localhost:<member port>` works, which a teammate on
another machine cannot reach. So for real LAN access you have two choices:

1. **Give the proxy HTTPS** (recommended). Caddy does this for you with a local CA,
   or you supply a certificate. Then set, for example,
   `"members_public_origin": "https://crew.example.com"` or
   `"https://192.0.2.29"`.
2. **Tunnel over SSH / port-forward to `localhost`** on each teammate's machine and
   leave the origin empty; each teammate opens `http://localhost:<member port>`.

Do not try to make join links work over plain `http://<LAN-IP>` — the gateway will
drop the origin.

## Step 2 — run the reverse proxy

Replace the example address `192.0.2.29` with your server's address.

### Caddy (automatic local HTTPS)

`Caddyfile`:

```
192.0.2.29 {
    tls internal
    reverse_proxy 127.0.0.1:5478
}
```

Run `caddy run`. Caddy serves HTTPS with its local CA; teammates trust that CA once,
or accept the browser warning on a trusted LAN. Set
`"members_public_origin": "https://192.0.2.29"` to match.

### nginx (you supply a certificate)

```nginx
server {
    listen 8443 ssl;
    server_name 192.0.2.29;

    ssl_certificate     /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;

    location / {
        proxy_pass http://127.0.0.1:5478;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

Set `"members_public_origin": "https://192.0.2.29:8443"` to match.

## Step 3 — restart the gateway and invite teammates

1. Restart the gateway so the member settings and the preview gate take effect.
2. As the owner, open **Settings → People → Member accounts**, which appears once the
   listener is configured. Make a one-time **join link** (name + validity, 1 hour to
   7 days). The link is shown once; copy it.
3. Send the link to the teammate. They open it, pick a username (3–32 of
   `a-z 0-9 . _ -`) and a password (12–256 chars, not a common one, not containing the
   username, at least four distinct characters), and sign in.
4. Manage members from the same page: disable, enable, reset password, delete. Any of
   these ends every session that member holds.

Limits: at most 64 members and 64 open join links. A session lasts 20 hours and
survives a restart; a member holds at most 16.

## Deploying on a server (native, no Docker)

The same shape moves to a server unchanged: the gateway runs natively (as a service),
and Caddy runs natively beside it, forwarding to the member listener on loopback. No
containers. This is the recommended long-term shape when you do not want to maintain a
container image.

What stays constant from the LAN setup above:

- The gateway must start with `KIROCREW_SHARED_CREW_PREVIEW=1` in its environment (the
  preview gate and the member listener are both start-time reads). If the gateway runs
  as a systemd/launchd service, put the variable in the service's environment, not in
  an interactive shell.
- `config.json` carries the Step 1 member settings, with `members_public_origin` set to
  the public HTTPS address Caddy serves (e.g. `https://crew.example.com`).
- Only Caddy's HTTPS port faces the network. The gateway's own ports (the dashboard
  main port and the member port) stay on loopback and are never bound to the network.

### Running Caddy as a background service

`caddy run --config <Caddyfile>` runs in the foreground and needs privilege for port
443. For a server, install Caddy's own service so it starts on boot and restarts on
failure:

- Linux: Caddy's apt/yum packages ship a `caddy.service`; put your Caddyfile at
  `/etc/caddy/Caddyfile` and `systemctl enable --now caddy`.
- macOS (Homebrew): `sudo brew services start caddy` runs it as a service; it reads
  `$(brew --prefix)/etc/Caddyfile` by default, so point that at your file or copy it
  there.

On a public server, replace the self-signed "local_certs" with a real certificate:
set `members_public_origin` to a DNS name you control (e.g.
`https://crew.example.com`) and let Caddy obtain a Let's Encrypt certificate
automatically — drop the "local_certs" block and Caddy does this on its own when the
site address is a public domain that resolves to the server.

Checklist before you expose it:

- Only Caddy's HTTPS port is reachable from the network; the gateway's own ports stay
  on loopback.
- `members_public_origin` equals exactly what Caddy serves (scheme, host, port), or
  join links are refused.
- The data home (`~/.kiro/crew` or `$KIROCREW_HOME`) is backed up; losing it loses
  member accounts and sessions.
- You trust every person you hand a join link to with host-level access (YOLO, cron
  scripts and app installs reach the host).

## Troubleshooting

- **Join link / sign-in page refuses with a Host or Origin error** —
  `members_public_origin` does not match what the proxy sends, or it was dropped for
  not being https / localhost. Re-read Step 1's origin rule.
- **Teammate cannot reach the page at all** — the proxy is not binding the LAN, or the
  member port is not reachable from the proxy. Confirm the proxy listens on the LAN
  interface and forwards to `127.0.0.1:5478` (or the gateway container's member port).
- **Member settings seem ignored after a restart** — the gateway did not start with
  `KIROCREW_SHARED_CREW_PREVIEW=1`, so the whole member path reads as off. Confirm the
  variable is in the gateway's start environment (`ps eww <pid>` on the host).
- **A teammate hits "owner only" on something** — expected: that route is owner-only
  for teammates. See the list at the top of this guide.
