"""A fake Hearth API in-process, as the server answers today and as the night contract describes the second factor
(section 1): the index, the sign-in by Basic, refresh, introspect, the account, blocks, sessions, personal tokens,
the admin guard, the admin step-up and the 2fa abilities. The `api` fixture is a server whose index lists
/auth/admin-token (the step-up exists); `api_today` one without it, like a hearthd before the second factor.

Every request is kept in api.log as (method, path, headers, body) so a test can check what hearth-cli sent. Nothing
here touches the real home: `home` points HEARTH_CLI_CONFIG and XDG_CACHE_HOME into a temporary directory. `run`
calls hearth-cli's main with an argument list and answers (exit code, stdout, stderr); `secrets` is the queue of
answers to every prompt (a password, a code), in order."""

import base64
import collections
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from hearth_cli import abilities, cli

STEP_UP_ABILITIES = [
    {"id": "admin-token", "title": "Get an admin token", "method": "POST", "path": "/api/v1/auth/admin-token", "who": "signed-in", "scope": "write",
     "summary": "The one-hour admin token, for a code from the authenticator.", "params": [{"name": "code", "in": "body", "required": False, "about": "The six digits."},
                                                                                       {"name": "recovery_code", "in": "body", "required": False, "about": "Or one recovery code."}]},
    {"id": "second-factor", "title": "Show the second factor", "method": "GET", "path": "/api/v1/auth/second-factor", "who": "signed-in", "scope": "write", "summary": "Whether one is enrolled.", "params": []},
    {"id": "enrol-totp", "title": "Enrol an authenticator", "method": "POST", "path": "/api/v1/auth/second-factor/totp", "who": "signed-in", "scope": "write", "summary": "The secret and the recovery codes.", "params": []},
    {"id": "confirm-totp", "title": "Confirm the authenticator", "method": "POST", "path": "/api/v1/auth/second-factor/totp/confirm", "who": "signed-in", "scope": "write", "summary": "One code confirms.", "params": [{"name": "code", "in": "body", "required": True, "about": "The six digits."}]},
    {"id": "disable-totp", "title": "Turn the authenticator off", "method": "DELETE", "path": "/api/v1/auth/second-factor/totp", "who": "signed-in", "scope": "write", "summary": "With a current code.", "params": [{"name": "code", "in": "body", "required": False, "about": "A current code."}]},
]


class FakeApi:
    def __init__(self, step_up=True):
        self.step_up = step_up
        self.accounts = {
            "ann@example.com": {"id": 1, "password": "ann-password-1", "roles": ["user"], "display_name": "Ann"},
            "bob@example.com": {"id": 2, "password": "bob-password-1", "roles": ["admin", "user"], "display_name": "Bob"},
        }
        self.tokens = {}      # token -> {email, kind: session|admin|personal, scope}
        self.refresh = {}     # refresh token -> email
        self.spent_refresh = set()
        self.blocks = {"ann@example.com": ["deals@ann.example.com"], "bob@example.com": []}
        self.factor = {}      # email -> {"enrolled": bool, "recovery": [...]}
        self.code_tries = collections.Counter()
        self.log = []
        self.expire_next_bearer = False
        self.n = 0
        self.index_calls = 0

    def index(self, roles):
        """The index as the account sees it: the admin abilities only for an account holding the admin role."""
        # the shipped index carries the step-up abilities since the server grew them; a hearthd from before
        # the second factor (api_today) is the shipped index without them
        step_up_ids = {a["id"] for a in STEP_UP_ABILITIES} | {"remove-totp"}
        shipped = abilities.shipped_index()["abilities"]
        base = shipped if self.step_up else [a for a in shipped if a["id"] not in step_up_ids]
        return {"version": "v1", "hearthd": "9.9.9-fake", "abilities": [a for a in base if a["who"] != "admin" or "admin" in roles]}

    def mint(self, email, kind, scope):
        self.n += 1
        tok = f"{kind}-{self.n:04d}-" + "x" * 40
        self.tokens[tok] = {"email": email, "kind": kind, "scope": scope}
        return tok

    def pair(self, email):
        self.n += 1
        rt = f"refresh-{self.n:04d}-" + "r" * 40
        self.refresh[rt] = email
        acct = self.accounts[email]
        return {"token": self.mint(email, "session", "write"), "refresh_token": rt, "expires_in": 86400, "token_type": "Bearer",
                "account_id": acct["id"], "email": email, "roles": acct["roles"], "scope": "write"}


class Handler(BaseHTTPRequestHandler):
    api = None

    def log_message(self, *a):
        pass

    def answer(self, status, body, headers=None):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        return json.loads(raw) if raw else {}

    def bearer(self):
        auth = self.headers.get("Authorization") or ""
        return auth[7:] if auth.startswith("Bearer ") else None

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def do_PUT(self):
        self.handle_any("PUT")

    def do_PATCH(self):
        self.handle_any("PATCH")

    def do_DELETE(self):
        self.handle_any("DELETE")

    def handle_any(self, method):
        api = self.api
        parts = urlsplit(self.path)
        path, query = parts.path, {k: v[0] for k, v in parse_qs(parts.query).items()}
        body = self.body()
        api.log.append((method, path, dict(self.headers), body, query))
        if method == "POST" and path == "/api/v1/auth/login":
            auth = self.headers.get("Authorization") or ""
            if not auth.startswith("Basic "):
                return self.answer(400, {"error": "the Authorization header is not Basic base64(email:password)"})
            email, _, pw = base64.b64decode(auth[6:]).decode().partition(":")
            acct = api.accounts.get(email)
            if email == "slow@example.com":
                return self.answer(429, {"error": "too many failed sign-ins for this address or from here; wait 15 minutes"}, {"Retry-After": "900"})
            if not acct or acct["password"] != pw:
                return self.answer(401, {"error": "that email and password do not match an active account"})
            return self.answer(200, api.pair(email))
        if method == "POST" and path == "/api/v1/auth/refresh":
            rt = body.get("refresh_token")
            if rt in api.refresh:
                email = api.refresh.pop(rt)
                api.spent_refresh.add(rt)
                return self.answer(200, api.pair(email))
            return self.answer(401, {"error": "that refresh token is not valid any more: sign in again"}, {"WWW-Authenticate": "Bearer"})
        # everything else carries a bearer token
        tok = self.bearer()
        if api.expire_next_bearer and tok in api.tokens:
            api.expire_next_bearer = False
            del api.tokens[tok]
        me = api.tokens.get(tok)
        if not me:
            return self.answer(401, {"error": "not signed in"}, {"WWW-Authenticate": "Bearer"})
        email = me["email"]
        acct = api.accounts[email]
        if method == "GET" and path == "/api/v1":
            # the index is the account's own and needs the token like the rest of the reference (nothing of it is public)
            api.index_calls += 1
            return self.answer(200, api.index(acct["roles"]))
        if path.startswith("/api/v1/admin/"):
            if me["kind"] != "admin" and me["scope"] != "admin":
                return self.answer(403, {"error": "needs an admin token"})
            if "admin" not in acct["roles"]:
                return self.answer(403, {"error": "needs the admin role"})
        if method == "POST" and path == "/api/v1/auth/logout":
            del api.tokens[tok]
            return self.answer(200, {"ok": True})
        if method == "GET" and path == "/api/v1/auth/introspect":
            return self.answer(200, {"active": True, "account_id": acct["id"], "email": email, "display_name": acct["display_name"], "roles": acct["roles"],
                                     "scope": me["scope"], "kind": me["kind"], "expires_at": "2026-12-25T10:00:00Z", "name": None})
        if method == "GET" and path == "/api/v1/account":
            return self.answer(200, {"account_id": acct["id"], "email": email, "display_name": acct["display_name"], "roles": acct["roles"], "status": "active",
                                     "created_at": "2026-12-01T09:00:00Z", "recovery_email": None, "domain": email.split("@")[0] + ".example.com",
                                     "limits": {"mail": {"limit_mb": 1048576, "own_limit": False, "over": False}}, "usage": {},
                                     "token": {"kind": me["kind"], "scope": me["scope"], "name": None, "expires_at": "2026-12-25T09:00:00Z"}})
        if method == "PATCH" and path == "/api/v1/account":
            acct["display_name"] = body.get("display_name", acct["display_name"])
            return self.answer(200, {"account_id": acct["id"], "email": email, "display_name": acct["display_name"], "recovery_email": body.get("recovery_email"), "changed": list(body)})
        if method == "POST" and path == "/api/v1/auth/password":
            if body.get("current") != acct["password"]:
                return self.answer(403, {"error": "the current password is not right"})
            acct["password"] = body["new"]
            return self.answer(200, {"ok": True, "other_sessions_ended": 1})
        if method == "GET" and path == "/api/v1/blocks":
            items = [{"address": a, "kind": "domain", "blocked": True, "blocked_at": "2026-12-10T09:30:00Z", "blocked_via": "api", "last_seen": None, "messages": None} for a in api.blocks[email]]
            return self.answer(200, {"items": items, "total": len(items)})
        if method == "POST" and path == "/api/v1/blocks":
            a = (body.get("address") or "").lower()
            own = email.split("@")[0] + ".example.com"
            if not a.endswith("@" + own):
                return self.answer(404, {"error": f"{a} is not one of your addresses (yours are anything@{own})"})
            if a in api.blocks[email]:
                return self.answer(200, {"address": a, "blocked": True, "how": "already"})
            api.blocks[email].append(a)
            return self.answer(201, {"address": a, "blocked": True, "how": "added"})
        if method == "DELETE" and path.startswith("/api/v1/blocks/"):
            a = path[len("/api/v1/blocks/"):].lower()
            if a not in api.blocks[email]:
                return self.answer(404, {"error": f"{a} is not a blocked address of yours"})
            api.blocks[email].remove(a)
            return self.answer(200, {"address": a, "blocked": False})
        if method == "GET" and path == "/api/v1/auth/sessions":
            return self.answer(200, {"items": [{"id": "3f9a1c2b7d4e", "created_at": "2026-12-24T09:00:00Z", "last_seen_at": "2026-12-24T09:30:00Z", "expires_at": "2027-01-23T09:00:00Z",
                                                "client": "203.0.113.9", "user_agent": self.headers.get("User-Agent"), "via": "api", "current": True}], "total": 1})
        if method == "POST" and path == "/api/v1/auth/tokens":
            if body.get("scope") == "admin":
                return self.answer(400, {"error": "admin abilities run on a one-hour admin token from /auth/admin-token, never on a personal token"})
            return self.answer(201, {"token": api.mint(email, "personal", body.get("scope") or "write"), "id": "9c1d2e3f4a5b", "name": body.get("name"),
                                     "scope": body.get("scope") or "write", "expires_at": "2027-03-24T10:00:00Z", "days": body.get("expires_days")})
        if method == "GET" and path == "/api/v1/admin/accounts":
            items = [{"account_id": a["id"], "email": e, "display_name": a["display_name"], "status": "active", "roles": a["roles"]} for e, a in api.accounts.items() if query.get("q", "") in e]
            return self.answer(200, {"items": items, "total": len(items), "counts": {"active": 2}})
        if method == "GET" and path == "/api/v1/admin/fleet":
            return self.answer(200, {"nodes": [{"name": "node-a", "ok": True}], "generated_at": "2026-12-24T10:00:00Z", "by": email})
        if method == "POST" and path == "/api/v1/admin/requests":
            return self.answer(201, {"request_id": 8, "kind": body.get("kind"), "args": {k: v for k, v in body.items() if k != "kind"}, "state": "queued"})
        if api.step_up and path.startswith("/api/v1/auth/second-factor") or path == "/api/v1/auth/admin-token":
            return self.second_factor(method, path, body, me, email)
        return self.answer(404, {"error": "no such ability"})

    def second_factor(self, method, path, body, me, email):
        api = self.api
        f = api.factor.setdefault(email, {"enrolled": False, "recovery": []})
        if path == "/api/v1/auth/admin-token":
            if not api.step_up:
                return self.answer(404, {"error": "no such ability"})
            if "admin" not in api.accounts[email]["roles"]:
                return self.answer(403, {"error": "needs the admin role"})
            if not f["enrolled"]:
                return self.answer(403, {"error": "an administrator needs a second factor: enrol one on the account page (or POST /auth/second-factor/totp)", "how": "/auth/second-factor"})
            if api.code_tries[email] >= 5:
                return self.answer(429, {"error": "too many wrong codes; wait ten minutes"}, {"Retry-After": "600"})
            ok = body.get("code") == "123456" or (body.get("recovery_code") in f["recovery"])
            if body.get("recovery_code") in f["recovery"]:
                f["recovery"].remove(body["recovery_code"])
            if not ok:
                api.code_tries[email] += 1
                return self.answer(401, {"error": "that code is not right"})
            return self.answer(200, {"token": api.mint(email, "admin", "admin"), "expires_in": 3600, "scope": "admin", "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600))})
        if method == "GET" and path == "/api/v1/auth/second-factor":
            return self.answer(200, {"required": True, "enrolled": ["totp"] if f["enrolled"] else [], "recovery_codes_left": len(f["recovery"])})
        if method == "POST" and path == "/api/v1/auth/second-factor/totp":
            f["pending"] = True
            return self.answer(200, {"secret": "JBSWY3DPEHPK3PXP", "otpauth": f"otpauth://totp/example.com:{email}?secret=JBSWY3DPEHPK3PXP&issuer=example.com",
                                     "recovery_codes": [f"rc{i:02d}-aaaa-bbbb" for i in range(10)]})
        if method == "POST" and path == "/api/v1/auth/second-factor/totp/confirm":
            if body.get("code") != "123456":
                return self.answer(401, {"error": "that code is not right"})
            f["enrolled"] = True
            f["recovery"] = [f"rc{i:02d}-aaaa-bbbb" for i in range(10)]
            return self.answer(200, {"enrolled": True})
        if method == "DELETE" and path == "/api/v1/auth/second-factor/totp":
            if me["kind"] != "admin" and body.get("code") != "123456":
                return self.answer(401, {"error": "that code is not right"})
            f["enrolled"] = False
            return self.answer(200, {"enrolled": False})
        return self.answer(404, {"error": "no such ability"})


def _serve(step_up):
    api = FakeApi(step_up=step_up)
    handler = type("H", (Handler,), {"api": api})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)   # a quick shutdown at teardown
    thread.start()
    api.url = f"http://127.0.0.1:{server.server_address[1]}"
    api.server = server
    return api


@pytest.fixture
def api():
    a = _serve(step_up=True)
    yield a
    a.server.shutdown()


@pytest.fixture
def api_today():
    a = _serve(step_up=False)
    yield a
    a.server.shutdown()


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HEARTH_CLI_CONFIG", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.delenv("HEARTH_CLI_PROFILE", raising=False)
    monkeypatch.delenv("_ARGCOMPLETE", raising=False)
    return tmp_path


@pytest.fixture
def secrets(monkeypatch):
    """The answers to the prompts, in order; a prompt with no answer left fails the test in words."""
    class Queue(collections.deque):
        prompts = None
    queue = Queue()
    prompts = []

    def fake_read_secret(prompt):
        prompts.append(prompt)
        if not queue:
            raise AssertionError(f"hearth-cli asked {prompt!r} and the test had no answer for it")
        return queue.popleft()

    monkeypatch.setattr(cli, "read_secret", fake_read_secret)
    queue.prompts = prompts
    return queue


@pytest.fixture
def run(capsys):
    def _run(*argv):
        code = cli.main(list(argv))
        out = capsys.readouterr()
        return code, out.out, out.err
    return _run


@pytest.fixture
def signed_in(api, run, secrets):
    """ann, signed in to the fake suite under the profile example.com."""
    secrets.append("ann-password-1")
    code, out, err = run("login", "--api", api.url, "ann@example.com")
    assert code == 0, err
    secrets.prompts.clear()   # the tests count the prompts after the sign-in
    return api


@pytest.fixture
def admin_signed_in(api, run, secrets):
    """bob, an administrator, signed in; his authenticator enrolled on the fake server."""
    secrets.append("bob-password-1")
    code, out, err = run("login", "--api", api.url, "bob@example.com")
    assert code == 0, err
    secrets.prompts.clear()   # the tests count the prompts after the sign-in
    api.factor["bob@example.com"] = {"enrolled": True, "recovery": ["rc00-aaaa-bbbb", "rc01-aaaa-bbbb"]}
    return api
