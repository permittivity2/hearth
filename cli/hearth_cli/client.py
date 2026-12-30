"""The HTTP side: one Client for the calls, one Session for the tokens around them.

Client sends a request to the API and answers (status, body, headers) or raises ApiError with the server's own
words (`error` in the JSON answer; never a whole HTML page). The body is the decoded JSON -- or, when the answer is
a file (a Content-Type that is not JSON, or a Content-Disposition that says attachment), a Bytes that streams it,
so a download is never held in memory. A request body may be a MultipartBody: the files are streamed from disk
with the Content-Length told up front, and the body rewinds for a retry; or a RawBody, one stretch of a file as the
bytes of the request (a part of an upload in parts). Session owns a profile's tokens: it picks
the token a call needs, refreshes a sign-in token once on a 401 and retries, steps up to the one-hour admin token
for an admin ability -- asking the authenticator code through the callable it was given -- and saves whatever
changed. The orchestration lives here, not in the command code, so every generated command behaves alike.
"""

import base64
import mimetypes
import os
import platform
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from email.message import Message

import requests

from . import __version__, store

# A short connect timeout: api.<bd> may have several addresses (one per edge) and a network that reaches only some
# of them should fail over in seconds, not wait the whole read timeout on each.
CONNECT_TIMEOUT = 3.05
READ_TIMEOUT = 30
# a call that carries or fetches a file: the server answers an upload once it has placed every file
BODY_TIMEOUT = 120
CHUNK = 65536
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


def disposition_filename(value):
    """The file name a Content-Disposition header carries (filename*=UTF-8''... or filename="..."), as a bare name
    with no directory in it; None when the header names none."""
    if not value:
        return None
    m = Message()
    m["Content-Disposition"] = value
    name = m.get_filename()
    if not name:
        return None
    name = os.path.basename(name.replace("\\", "/")).strip()
    return name if name and name not in (".", "..") else None


def is_file_answer(headers, status=200):
    """Whether an answer is a file rather than JSON: a Content-Type that is not JSON, or an attachment. An answer
    with nothing in it (204, or no type and no length) is no file: it is an empty JSON answer."""
    ctype = (headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    disposition = (headers.get("Content-Disposition") or "").strip().lower()
    if disposition.startswith("attachment"):
        return True
    if status == 204 or (not ctype and (headers.get("Content-Length") or "0") == "0"):
        return False
    return ctype != "application/json"


class Bytes:
    """A file answer, streamed: the name the server gave (None when it gave none), the content type, the length when
    told, and chunks() to read it once."""

    def __init__(self, resp):
        self.resp = resp
        self.filename = disposition_filename(resp.headers.get("Content-Disposition"))
        self.content_type = (resp.headers.get("Content-Type") or "application/octet-stream").split(";", 1)[0].strip()
        try:
            self.length = int(resp.headers.get("Content-Length"))
        except (TypeError, ValueError):
            self.length = None

    def chunks(self):
        try:
            yield from self.resp.iter_content(CHUNK)
        except requests.exceptions.RequestException as e:
            raise ApiError(0, f"the download broke off: {_reason(e)}") from e
        finally:
            self.resp.close()


class MultipartBody:
    """A multipart/form-data body streamed from disk: fields (name, value) and files (field, local path, name on the
    form), the whole length known from the files' sizes, so the request carries Content-Length and no copy of the
    files is ever held. read() hands it out in pieces, as the HTTP layer asks; rewind() starts over for a retry."""

    def __init__(self, fields=(), files=()):
        self.boundary = "hearth-cli-" + secrets.token_hex(16)
        self.content_type = f"multipart/form-data; boundary={self.boundary}"
        self.parts = []
        for name, value in fields:
            head = f'--{self.boundary}\r\nContent-Disposition: form-data; name="{_quote(name)}"\r\n\r\n'.encode()
            self.parts.append((head, str(value).encode("utf-8"), None, 0))
        for field, path, filename in files:
            size = os.stat(path).st_size
            mime = mimetypes.guess_type(filename)[0] or "application/octet-stream"
            head = (f'--{self.boundary}\r\nContent-Disposition: form-data; name="{_quote(field)}"; filename="{_quote(filename)}"\r\n'
                    f"Content-Type: {mime}\r\n\r\n").encode("utf-8")
            self.parts.append((head, None, path, size))
        self.tail = f"--{self.boundary}--\r\n".encode()
        self.length = sum(len(h) + (len(v) if v is not None else s) + 2 for h, v, _, s in self.parts) + len(self.tail)
        self.rewind()

    def __len__(self):
        return self.length

    def rewind(self):
        self._pieces = self._generate()
        self._buffer = b""

    def _generate(self):
        for head, value, path, size in self.parts:
            yield head
            if value is not None:
                yield value
            else:
                sent = 0
                with open(path, "rb") as f:
                    while sent < size:
                        block = f.read(min(CHUNK, size - sent))
                        if not block:
                            break
                        sent += len(block)
                        yield block
                if sent < size:
                    yield b"\0" * (size - sent)   # the file shrank under us: the length promised is kept
            yield b"\r\n"
        yield self.tail

    def __iter__(self):
        return self._pieces

    def read(self, n=-1):
        while n < 0 or len(self._buffer) < n:
            try:
                self._buffer += next(self._pieces)
            except StopIteration:
                break
        if n < 0:
            out, self._buffer = self._buffer, b""
        else:
            out, self._buffer = self._buffer[:n], self._buffer[n:]
        return out


class RawBody:
    """One stretch of a local file as a request body -- a part of an upload in parts: `length` bytes from `offset`, read from
    disk in pieces as the HTTP layer asks, the length told up front (Content-Length, never chunked); rewind() starts over
    for a retry. A file that shrank under us ends the body short, and the server says the part is the wrong length."""

    content_type = "application/octet-stream"

    def __init__(self, path, offset=0, length=None):
        size = os.stat(path).st_size
        self.path, self.offset = path, offset
        self.length = max(0, size - offset) if length is None else max(0, min(length, size - offset))
        self._f = None
        self.rewind()

    def __len__(self):
        return self.length

    def rewind(self):
        if self._f is not None:
            self._f.close()
        self._f = None
        self._left = self.length

    def read(self, n=-1):
        if self._left <= 0:
            self.close()
            return b""
        if self._f is None:
            self._f = open(self.path, "rb")
            self._f.seek(self.offset)
        want = self._left if n is None or n < 0 else min(n, self._left)
        block = self._f.read(want)
        if not block:
            self._left = 0
            self.close()
            return b""
        self._left -= len(block)
        if self._left <= 0:
            self.close()
        return block

    def close(self):
        if self._f is not None:
            self._f.close()
            self._f = None

    def __iter__(self):
        while True:
            block = self.read(CHUNK)
            if not block:
                return
            yield block


def _quote(text):
    return str(text).replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")


class Client:
    def __init__(self, api, ca=None, timeout=READ_TIMEOUT):
        self.api = api.rstrip("/")
        self.ca = ca
        self.timeout = timeout

    def request(self, method, path, token=None, basic=None, json=None, params=None, data=None, accept=None):
        """One call under /api/v1 (path starts with /api/v1/...). token puts a Bearer header on it; basic, a pair
        (email, password), the Basic header the sign-in takes; json a JSON body, data a MultipartBody. Answers
        (status, body, headers); the body is the decoded JSON, {} when there was none, or a Bytes when the answer is
        a file. A status outside 2xx raises ApiError."""
        headers = {"User-Agent": USER_AGENT, "Accept": accept or "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        elif basic:
            raw = f"{basic[0]}:{basic[1]}".encode("utf-8")
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
        if data is not None:
            headers["Content-Type"] = data.content_type
            data.rewind()
        timeout = BODY_TIMEOUT if data is not None else self.timeout
        try:
            resp = requests.request(method, self.api + path, headers=headers, json=json, data=data, params=params,
                                    timeout=(CONNECT_TIMEOUT, timeout), verify=self.ca if self.ca else True, stream=True)
        except requests.exceptions.SSLError as e:
            raise ApiError(0, f"the certificate of {self.api} could not be verified ({_reason(e)}); a realm with its own CA needs --ca <file> at login") from e
        except requests.exceptions.RequestException as e:
            raise ApiError(0, f"could not reach {self.api}: {_reason(e)}") from e
        if resp.ok and is_file_answer(resp.headers, resp.status_code):
            return resp.status_code, Bytes(resp), dict(resp.headers)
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


class NeedsSecondFactor(ApiError):
    """The sign-in wants the second factor before it hands out a token: the server's 403 with its `attempt`, the
    `methods` the account has (totp, mail), `mail_to` (masked) when the mail factor is on, and how long the attempt
    lives. finish_sign_in settles it."""

    def __init__(self, body):
        super().__init__(403, body.get("error") or "needs a second factor", body)
        self.attempt = body.get("attempt")
        self.methods = body.get("methods") or []
        self.mail_to = body.get("mail_to")
        self.expires_in = int(body.get("expires_in") or 600)


# a mailed code's approval is waited for this long, asking every few seconds
POLL_SECONDS = 3
POLL_MAX = 600


class Session:
    """A profile's tokens around a Client.

    ask_code is called with no arguments when an admin ability needs the one-hour admin token and none is held:
    it answers the authenticator code (or a recovery code), the word `mail` to have a code mailed, or None when there
    is no one to ask; ask_mail_code is then called with the masked address and answers the mailed code, or an empty
    string to wait for the mail's Approve button. say prints a line for the person (standard error). sleep is time's,
    a test hands in its own. offers_step_up says whether the server's index lists POST /api/v1/auth/admin-token:
    against a server without it an admin ability is sent with the sign-in token and the server's answer is relayed
    as it is."""

    def __init__(self, name, api, ca=None, ask_code=None, offers_step_up=False, ask_mail_code=None, say=None, sleep=time.sleep):
        self.name = name
        self.client = Client(api, ca=ca)
        self.ask_code = ask_code
        self.ask_mail_code = ask_mail_code
        self.say = say or (lambda text: None)
        self.sleep = sleep
        self.offers_step_up = offers_step_up
        self.tokens = store.load_tokens(name) if name else None
        self.device = None

    # ---- the sign-in and its tokens
    def _keep_pair(self, body, email):
        now = datetime.now(timezone.utc)
        self.tokens = {
            "token": body["token"], "refresh_token": body.get("refresh_token"),
            "expires_at": _iso(now + timedelta(seconds=int(body.get("expires_in") or 86400))),
            "email": body.get("email") or email, "scope": body.get("scope"), "roles": body.get("roles") or [],
        }
        store.save_tokens(self.name, self.tokens)
        if body.get("browser_token"):
            store.save_browser(self.name, body["browser_token"], body.get("browser_expires_at"))
        return body

    def sign_in(self, email, password, browser=None, device=None):
        """The password as HTTP Basic; the trusted-device token, when this box holds one, and this profile's device
        ({uuid, name, kind}: the session belongs to it) in the body. Raises NeedsSecondFactor when the account has a factor
        and the device is not trusted: finish_sign_in then (with the same device)."""
        self.device = device
        extra = {k: v for k, v in (("browser", browser), ("device", device)) if v}
        try:
            _, body, _ = self.client.request("POST", "/api/v1/auth/login", basic=(email, password), json=extra or None)
        except ApiError as e:
            if e.status == 403 and e.body.get("how") == "/auth/login/second-factor" and e.body.get("attempt"):
                raise NeedsSecondFactor(e.body) from None
            raise
        return self._keep_pair(body, email)

    def finish_sign_in(self, attempt, email, code=None, send=False, trust=False):
        """POST /auth/login/second-factor: a code (the app's six digits, the mail's ten, or a recovery code), `send`
        to have a code mailed (answers the 202 body), or neither to ask whether the mail's Approve button was pressed
        (None while it waits). A 200 keeps the pair, and the browser_token when trust was asked."""
        body = {"attempt": attempt}
        if send:
            body["send"] = "mail"
        elif code:
            code = code.strip().replace(" ", "")
            body["code" if re.fullmatch(r"\d{6,10}", code) else "recovery_code"] = code
        if trust:
            body["trust"] = True
        if getattr(self, "device", None) and not send:
            body["device"] = self.device
        status, ans, _ = self.client.request("POST", "/api/v1/auth/login/second-factor", json=body)
        if status == 202:
            return ans if send else None
        return self._keep_pair(ans, email)

    def wait_for_approval(self, attempt, email, trust=False):
        """Poll the attempt every few seconds until the mail's Approve button signs it in; ApiError when it is refused
        or runs out."""
        waited = 0
        while waited < POLL_MAX:
            self.sleep(POLL_SECONDS)
            waited += POLL_SECONDS
            ans = self.finish_sign_in(attempt, email, trust=trust)
            if ans is not None:
                return ans
        raise ApiError(410, "the mailed code was not approved in time: sign in again")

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
        except ApiError as e:
            # a locked account (hearthd 0.135): the answer says why and how to unlock it -- that, not "signed out"
            if isinstance(e.body, dict) and e.body.get("locked"):
                raise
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

    def _admin_token_call(self, body):
        try:
            return self._with_sign_in_token("POST", "/api/v1/auth/admin-token", json=body)
        except ApiError as e:
            if e.status == 403 and e.body.get("how"):
                raise ApiError(403, "an administrator needs a second factor before the admin abilities: enrol one with "
                                    "`hearth-cli 2fa enrol` (or `2fa mail on`), or in the Security section of the account page") from e
            if e.status == 404 and "admin-token" not in (e.body.get("error") or ""):
                raise ApiError(404, "the server does not offer /auth/admin-token yet: it needs a hearthd with the second factor") from e
            raise

    def step_up(self):
        """POST /auth/admin-token with the sign-in token and a code from ask_code: the one-hour admin token, saved.
        The word `mail` has a code and an approve link mailed to the recovery address first (the mail factor); the
        mailed code is then asked for, or the mail's Approve button waited for."""
        if not self.tokens:
            raise NotSignedIn()
        code = self.ask_code() if self.ask_code else None
        if not code:
            raise ApiError(1, "an admin ability needs the authenticator code: run this from a terminal")
        code = code.strip().replace(" ", "")
        if code.lower() == "mail":
            _, sent, _ = self._admin_token_call({"send": "mail"})
            self.say(f"a code was mailed to {sent.get('to') or 'your recovery address'}; it works for {int(sent.get('expires_in') or 600) // 60} minutes")
            code = (self.ask_mail_code(sent.get("to")) if self.ask_mail_code else "") or ""
            code = code.strip().replace(" ", "")
            if not code:
                self.say("waiting for the mail's Approve button...")
                ans = self._wait_for_step_up()
            else:
                _, ans, _ = self._admin_token_call({"code": code})
        else:
            body = {"code": code} if re.fullmatch(r"\d{6,10}", code) else {"recovery_code": code}
            _, ans, _ = self._admin_token_call(body)
        now = datetime.now(timezone.utc)
        self.tokens["admin_token"] = ans["token"]
        self.tokens["admin_expires_at"] = ans.get("expires_at") or _iso(now + timedelta(seconds=int(ans.get("expires_in") or 3600)))
        store.save_tokens(self.name, self.tokens)
        return ans["token"]

    def _wait_for_step_up(self):
        """GET /auth/second-factor every few seconds until the session's mailed code is approved, then the admin token
        on an empty body; ApiError when it is refused or runs out."""
        waited = 0
        while waited < POLL_MAX:
            self.sleep(POLL_SECONDS)
            waited += POLL_SECONDS
            _, state, _ = self._with_sign_in_token("GET", "/api/v1/auth/second-factor")
            ch = state.get("challenge") or {}
            if ch.get("status") == "approved":
                _, ans, _ = self._admin_token_call({})
                return ans
            if ch.get("status") in ("refused", "expired") or not ch:
                raise ApiError(410, "the mailed code was refused or ran out: try again")
        raise ApiError(410, "the mailed code was not approved in time: try again")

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
    def call(self, method, path, who="signed-in", json=None, params=None, data=None, accept=None):
        """Sends the call with the token it needs and answers (status, body, headers); the body is a Bytes when the
        answer is a file. data is a MultipartBody (an upload); accept the Accept header when not JSON alone."""
        kw = {"json": json, "params": params, "data": data, "accept": accept}
        if who == "anyone":
            return self.client.request(method, path, **kw)
        if who == "admin" and self.offers_step_up:
            return self._with_admin_token(method, path, **kw)
        return self._with_sign_in_token(method, path, **kw)
