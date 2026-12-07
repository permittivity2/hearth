# login -- sign in with a suite account

`hearth enable login` (needs `identity` and `web` enabled) runs Hearth's login service,
`hearth-login.service`, a small Mojolicious daemon listening on `127.0.0.1:8081` and fronted by the
web feature at `login.<base_domain>`. Signing in with an account from `hearth account` sets one
session cookie (`hearth_session`, HttpOnly, SameSite=Lax, Domain=`<base_domain>`) that every site
under `base_domain` can see; sessions live in `identity.sessions`.

```
GET  /login            the form (?next=/where/to/go -- only relative paths or hosts under base_domain)
POST /login            email + password -> 302 with the session cookie; 401 and the form otherwise
GET  /whoami           {"account_id":1,"email":"...","display_name":"...","roles":["admin"],"expires_at":"..."}
                       from the cookie or `Authorization: Bearer <session id>`; 401 when not signed in
GET|POST /logout       ends the session
GET  /healthz          {"ok":true,"hearthd":"0.6.0","db":"ok"}
```

Other services check a visitor by calling `/whoami` with the cookie, or let nginx do it: a web site
with `auth: true` uses `auth_request` against `/whoami` and forwards `X-Hearth-Account`,
`X-Hearth-Email` and `X-Hearth-Roles` to the app (`docs/web.md`). Every sign-in, failure and sign-out
is an `identity.audit` event.

## Config

```yaml
features:
  login:
    enabled: true
    listen: http://127.0.0.1:8081   # where the daemon listens; nginx proxies login.<base_domain> to it
    session_days: 30
```

## How it runs

- Before the unit starts, hearth creates the system group `hearth` and the user `hearth-login`
  (in that group), and makes `/etc/hearth/secrets` 0750 root:hearth and the database password 0640
  root:hearth, so daemons read secrets without being root. The unit is hardened (NoNewPrivileges,
  ProtectSystem=strict, PrivateTmp, ...), restarts on failure, and runs with `MOJO_REVERSE_PROXY=1`.
- After an upgrade of hearthd, `hearth apply` restarts a daemon that still runs the old version
  (`/healthz` reports it).
- Plain HTTP for now: the cookie gets the `Secure` flag as soon as requests arrive over TLS
  (`X-Forwarded-Proto: https`).
- Expired sessions are deleted daily by `hearth-identity-purge.timer` (the identity feature).

## Verbs

```
sudo hearth login status     is the daemon answering, which version, database ok
hearth login url             http://login.<base_domain>/
```
