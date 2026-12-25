"""The HTTP side: one Client for the calls, one Session for the tokens around them.

Client sends a request to the API and answers (status, body, headers) or raises ApiError with the server's own
words (`error` in the JSON answer; never a whole HTML page). Session owns a profile's tokens: it picks the token
a call needs, refreshes a sign-in token once on a 401 and retries, steps up to the one-hour admin token for an
admin ability -- asking the authenticator code through the callable it was given -- and saves whatever changed.
The orchestration lives here, not in the command code, so every generated command behaves alike.
"""

import base64
import platform
import re
import time
from datetime import datetime, timedelta, timezone

import requests

from . import __version__, store

# A short connect timeout: api.<bd> may have several addresses (one per edge) and a network that reaches only some
# of them should fail over in seconds, not wait the whole read timeout on each.
CONNECT_TIMEOUT = 3.05
READ_TIMEOUT = 30
USER_AGENT = f"hearth-cli/{__version__} ({platform.system()} {platform.release()})"
# an admin token is taken as expired this long before the server would say so, so a call does not die on the edge
EXPIRY_MARGIN = 30


class ApiError(Exception):
    """A call that did not succeed: the status (0 when the server could not be reached) and plain words."""

    def __init__(self, status, message, body=None, headers=None):
        self.status = status
        self.message = message
        self.body = body if isinstance(body, dict) else {}
        self.headers = headers or {}
        super().__init__(message)


def _error_text(resp, body):
    if isinstance(body, dict) and body.get("error"):
        return str(body["error"])
    text = resp.text if isinstance(resp.text, str) else ""
    if "<" in text or not text.strip():
        return resp.reason or f"the server answered {resp.status_code}"
    return text.strip()[:200]


def _iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text):
    """An ISO 8601 time in UTC as the API writes them ('2026-12-24T10:00:00Z'), to an aware datetime; None otherwise."""
    if not isinstance(text, str):
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class Client:
    def __init__(self, api, ca=None, timeout=READ_TIMEOUT):
        self.api = api.rstrip("/")
        self.ca = ca
        self.timeout = timeout

    def request(self, method, path, token=None, basic=None, json=None, params=None):
        """One call under /api/v1 (path starts with /api/v1/...). token puts a Bearer header on it; basic, a pair
        (email, password), the Basic header the sign-in takes. Answers (status, body, headers); the body is the
        decoded JSON, {} when there was none. A status outside 2xx raises ApiError."""
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        elif basic:
            raw = f"{basic[0]}:{basic[1]}".encode("utf-8")
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
        try:
            resp = requests.request(method, self.api + path, headers=headers, json=json, params=params,
                                    timeout=(CONNECT_TIMEOUT, self.timeout), verify=self.ca if self.ca else True)
        except requests.exceptions.SSLError as e:
            raise ApiError(0, f"the certificate of {self.api} could not be verified ({_reason(e)}); a suite with its own CA needs --ca <file> at login") from e
        except requests.exceptions.RequestException as e:
            raise ApiError(0, f"could not reach {self.api}: {_reason(e)}") from e
        try:
            body = resp.json() if resp.content else {}
        except ValueError:
            body = {}
        if not resp.ok:
            raise ApiError(resp.status_code, _error_text(resp, body), body, dict(resp.headers))
        return resp.status_code, body, dict(resp.headers)


def _reason(e):
    text = str(e)
    m = re.search(r"\[Errno \d+\] ([^')]+)", text) or re.search(r"\(([^()]*)\)\)?$", text)
    text = m.group(1) if m else text
    return text.strip()[:160] or "connection failed"


class NotSignedIn(ApiError):
    def __init__(self, message="not signed in: hearth-cli login <email>"):
        super().__init__(401, message)


class Session:
    """A profile's tokens around a Client.

    ask_code is called with no arguments when an admin ability needs the one-hour admin token and none is held:
    it answers the authenticator code (or a recovery code), or None when there is no one to ask. offers_step_up
    says whether the server's index lists POST /api/v1/auth/admin-token: against a server without it an admin
    ability is sent with the sign-in token and the server's answer is relayed as it is."""

    def __init__(self, name, api, ca=None, ask_code=None, offers_step_up=False):
        self.name = name
        self.client = Client(api, ca=ca)
        self.ask_code = ask_code
        self.offers_step_up = offers_step_up
        self.tokens = store.load_tokens(name) if name else None

    # ---- the sign-in and its tokens
    def sign_in(self, email, password):
        _, body, _ = self.client.request("POST", "/api/v1/auth/login", basic=(email, password))
        now = datetime.now(timezone.utc)
        self.tokens = {
            "token": body["token"], "refresh_token": body.get("refresh_token"),
            "expires_at": _iso(now + timedelta(seconds=int(body.get("expires_in") or 86400))),
            "email": body.get("email") or email, "scope": body.get("scope"), "roles": body.get("roles") or [],
        }
        store.save_tokens(self.name, self.tokens)
        return body

    def sign_out(self):
        """Ends the session on the server when it still can, and drops the tokens here either way."""
        err = None
        if self.tokens:
            try:
                self.client.request("POST", "/api/v1/auth/logout", token=self.tokens["token"])
            except ApiError as e:
                if e.status not in (401, 400):
                    err = e
        store.clear_tokens(self.name)
        self.tokens = None
        if err:
            raise err

    def _refresh(self):
        """One refresh, never a loop: the new pair saved and the new token answered, or None when the refresh token
        is dead (signed out elsewhere, or spent)."""
        rt = (self.tokens or {}).get("refresh_token")
        if not rt:
            return None
        try:
            _, body, _ = self.client.request("POST", "/api/v1/auth/refresh", json={"refresh_token": rt})
        except ApiError:
            return None
        if not body.get("token"):
            return None
        self.tokens["token"] = body["token"]
        if body.get("refresh_token"):
            self.tokens["refresh_token"] = body["refresh_token"]
        self.tokens["expires_at"] = _iso(datetime.now(timezone.utc) + timedelta(seconds=int(body.get("expires_in") or 86400)))
        store.save_tokens(self.name, self.tokens)
        return body["token"]

    def _with_sign_in_token(self, method, path, **kw):
        if not self.tokens:
            raise NotSignedIn()
        try:
            return self.client.request(method, path, token=self.tokens["token"], **kw)
        except ApiError as e:
            if e.status != 401:
                raise
        new = self._refresh()
        if new is None:
            store.clear_tokens(self.name)
            self.tokens = None
            raise NotSignedIn("signed out: hearth-cli login")
        return self.client.request(method, path, token=new, **kw)

    # ---- the admin token
    def admin_seconds_left(self):
        """How long the stored admin token has, in seconds; 0 when there is none or it has run out."""
        t = self.tokens or {}
        if not t.get("admin_token"):
            return 0
        until = parse_time(t.get("admin_expires_at"))
        if until is None:
            return 0
        return max(0, int((until - datetime.now(timezone.utc)).total_seconds()))

    def step_up(self):
        """POST /auth/admin-token with the sign-in token and a code from ask_code: the one-hour admin token, saved."""
        if not self.tokens:
            raise NotSignedIn()
        code = self.ask_code() if self.ask_code else None
        if not code:
            raise ApiError(1, "an admin ability needs the authenticator code: run this from a terminal")
        code = code.strip().replace(" ", "")
        body = {"code": code} if re.fullmatch(r"\d{6,8}", code) else {"recovery_code": code}
        try:
            _, ans, _ = self._with_sign_in_token("POST", "/api/v1/auth/admin-token", json=body)
        except ApiError as e:
            if e.status == 403 and e.body.get("how"):
                raise ApiError(403, "an administrator needs a second factor before the admin abilities: enrol one with "
                                    "`hearth-cli 2fa enrol`, or in the Security section of the account page") from e
            if e.status == 404:
                raise ApiError(404, "the server does not offer /auth/admin-token yet: it needs a hearthd with the second factor") from e
            raise
        now = datetime.now(timezone.utc)
        self.tokens["admin_token"] = ans["token"]
        self.tokens["admin_expires_at"] = ans.get("expires_at") or _iso(now + timedelta(seconds=int(ans.get("expires_in") or 3600)))
        store.save_tokens(self.name, self.tokens)
        return ans["token"]

    def drop_admin_token(self):
        if self.tokens and self.tokens.pop("admin_token", None) is not None:
            self.tokens.pop("admin_expires_at", None)
            store.save_tokens(self.name, self.tokens)

    def _with_admin_token(self, method, path, **kw):
        if not self.tokens:
            raise NotSignedIn()
        token = self.tokens.get("admin_token") if self.admin_seconds_left() > EXPIRY_MARGIN else None
        stepped = False
        if not token:
            token = self.step_up()
            stepped = True
        try:
            return self.client.request(method, path, token=token, **kw)
        except ApiError as e:
            if e.status != 401 or stepped:
                raise
        # the admin token was ended on the server (an hour is up by its clock, or the session was signed out): once more
        self.drop_admin_token()
        token = self.step_up()
        return self.client.request(method, path, token=token, **kw)

    # ---- the one entry point the commands use
    def call(self, method, path, who="signed-in", json=None, params=None):
        """Sends the call with the token it needs and answers (status, body, headers)."""
        kw = {"json": json, "params": params}
        if who == "anyone":
            return self.client.request(method, path, **kw)
        if who == "admin" and self.offers_step_up:
            return self._with_admin_token(method, path, **kw)
        return self._with_sign_in_token(method, path, **kw)
