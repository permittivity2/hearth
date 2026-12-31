"""hearth-cli: the arguments and the commands.

    hearth-cli [-j] login [--profile <bd>] [--api <url>] [--ca <file>] [--mail] [--trust] <email>
                                                                            sign in (the password is asked for; then the second factor, when the
                                                                            account has one: a code, or --mail for one mailed; --trust keeps this
                                                                            device trusted for 30 days)
    hearth-cli logout | whoami | update                                     sign out; who the token is; refresh the ability index
    hearth-cli profile list | use <bd> | remove <bd>                        the realms this box knows
    hearth-cli admin status                                                 how long the admin token has left
    hearth-cli 2fa status | enrol | confirm [<code>] | disable              the second factor: the authenticator app
    hearth-cli 2fa mail on | off | send | recovery-codes | confirm-address  the code by mail, a mailed code for this session, new recovery codes
    hearth-cli 2fa browsers | forget <id> | forget --all                    the trusted browsers
    hearth-cli contacts merge-all [--tier sure|likely] [--yes] [--wait]     Merge & fix: every pair of a tier, after a confirm
    hearth-cli contacts ai-consent [--agree|--withdraw]                      the contacts' AI notice: read it, agree, withdraw
    hearth-cli ai consent <use> [--agree|--withdraw]                          one use of the AI (search, calendar, calendar-auto, contacts):
                                                                            its notice read, agreed to after a yes, or withdrawn
    hearth-cli mail headers <uid> [--mailbox <folder>]                     one message's header section, as received (-j: with headers_list)
    hearth-cli admin domains registrars add <name> --type <type> [--user <login> --client-ip <ipv4> [--sandbox] [--username <u>]] [--state-file <path>] [--wait]
                                                                            set up a registrar account: the key is asked for at the prompt
                                                                            (porkbun: the API key, then the secret API key), never an argument
    hearth-cli <group> <command> [<arguments>] [--<field> <value>] [--body <json>] [--body-file <path>] [-o <file>] [--attach <path>]
                                                                            every ability of the realm, from its index (--attach: a local file
                                                                            on an ability that takes one, mail send; the call goes up as multipart)

The groups and commands come from the ability index (hearth_cli/abilities.py) as the account sees it: GET /api/v1
answers a bearer token alone and lists what that account may use -- an administrator's index has the admin
abilities, a plain account's has none -- so the index is fetched right after the sign-in (and by `update`, and by
itself when a day old or fetched by another hearth-cli version) and cached per profile; before a sign-in only login, profile and --help work, and the help
says so. -j prints the server's JSON; it goes before the command, as a global option does. Errors are one line
on stderr in the server's words; the exit status is 1 for an error, 2 for a command line that could not be
understood, 130 when interrupted.

A password or a code is read at the prompt, never from an argument; with no terminal (a script) it is read from
standard input, one line. A field of prose (--text, the notes' --body) takes @file or - for the words. An answer
that is a file is saved (-o <path>, else under the server's name; -o - for standard output) and one line says
so; `drive put` streams local files and folders up as multipart.
"""

import argparse
import functools
import getpass
import json
import os
import re
import shlex
import sys
import time

import argcomplete

from . import __version__, abilities, render, store
from .client import EXPIRY_MARGIN, ApiError, Bytes, Client, MultipartBody, NeedsSecondFactor, RawBody, Session, NotSignedIn

PROG = "hearth-cli"
SLEEP = time.sleep   # the wait between polls for a mailed code's approval (a test hands in its own)
# an upload is sent in requests of at most this many bytes of files (the API takes bodies of 64 MB): a folder of
# any size goes up in several, one file bigger than this goes alone and the server says if it is too big
UPLOAD_BATCH_BYTES = 48 * 1024 * 1024
# a file over this goes up in parts (drive-upload-start, -part, -finish: the API's door for a file over its request cap),
# the server saying the part size; --chunked sends every file that way
CHUNKED_OVER_BYTES = 60 * 1024 * 1024


# ---- prompts ----------------------------------------------------------------------------------------------------------

def read_secret(prompt):
    """A password or a code: from the terminal without echo, or from standard input when there is no terminal (a
    script feeding a file of mode 0600). Empty is refused in words."""
    if sys.stdin.isatty():
        value = getpass.getpass(prompt)
    else:
        line = sys.stdin.readline()
        if not line:
            raise ApiError(1, f"{prompt.strip().rstrip(':')} needed, and standard input is empty")
        value = line.rstrip("\n")
    if not value:
        raise ApiError(1, f"{prompt.strip().rstrip(':')}: nothing was given")
    return value


def read_answer(prompt):
    """A yes-or-no question: from the terminal, or one line of standard input when there is no terminal (a script says y).
    Empty is no."""
    if sys.stdin.isatty():
        try:
            return input(prompt)
        except EOFError:
            return ""
    sys.stdout.write(prompt)
    sys.stdout.flush()
    return sys.stdin.readline().rstrip("\n")


def confirmed(prompt):
    return read_answer(prompt).strip().lower() in ("y", "yes")


def ask_code():
    try:
        return read_secret("authenticator code (or a recovery code; `mail` to have one mailed): ")
    except ApiError:
        return None


def read_code_or_wait(prompt):
    """A code at the prompt, or an empty line to wait for the mail's Approve button instead (a terminal only: a script
    with no terminal gets the line from standard input, empty included)."""
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    return sys.stdin.readline().rstrip("\n")


def ask_mail_code(to):
    return read_code_or_wait(f"the code mailed to {to or 'your recovery address'} (Enter to wait for the mail's Approve button instead): ")


def say_err(text):
    sys.stderr.write(f"{PROG}: {text}\n")


def read_text(value):
    """A field of prose as typed: @file reads the file, - reads standard input to its end, anything else is the words."""
    if value == "-":
        return sys.stdin.read()
    if value.startswith("@") and len(value) > 1:
        try:
            with open(value[1:], encoding="utf-8") as f:
                return f.read()
        except OSError as e:
            raise ApiError(1, f"{value[1:]}: {e.strerror or e}") from None
    return value


# ---- the context of one run ---------------------------------------------------------------------------------------------

class Context:
    def __init__(self, profile, entry, index, as_json):
        self.profile = profile
        self.entry = entry or {}
        self.index = index
        self.json = as_json
        self._session = None

    def offers_step_up(self):
        return any(a.get("path") == "/api/v1/auth/admin-token" for a in (self.index or {}).get("abilities") or [])

    def session(self):
        if self._session is None:
            if not self.profile or not self.entry:
                raise ApiError(1, "no profile is in use: hearth-cli login <email>, or hearth-cli profile use <base domain>")
            self._session = Session(self.profile, self.entry["api"], ca=self.entry.get("ca"), ask_code=ask_code, offers_step_up=self.offers_step_up(), ask_mail_code=ask_mail_code, say=say_err, sleep=SLEEP)
        return self._session

    def emit(self, data, columns=None):
        render.emit(data, self.json, columns=columns)

    def say(self, text, data=None):
        """A sentence for a person; with -j the data instead (never a token)."""
        if self.json:
            render.emit(data if data is not None else {"ok": True, "said": text}, True)
        else:
            print(text)


def fetch_index(session):
    """GET /api/v1 with the session's token: the abilities this account may use (a plain account's index has no admin
    abilities; the server keeps the reference behind the token)."""
    _, body, _ = session.call("GET", "/api/v1")
    if not isinstance(body, dict) or not isinstance(body.get("abilities"), list):
        raise ApiError(0, f"{session.client.api} did not answer an ability index")
    return body


SIGN_IN_FIRST = "sign in first: hearth-cli login <email> (the realm's commands appear once its index is fetched, which needs the token)"


# ---- the built-in commands -------------------------------------------------------------------------------------------------

def cmd_login(args, ctx):
    email = args.email.strip().lower()
    if "@" not in email:
        raise ApiError(2, f"{email} is not an email address")
    profile = args.login_profile or ctx.profile
    api = args.api
    if not profile:
        # the base domain: from an --api at api.<bd>, else the email's domain (a loopback or an odd address says nothing)
        host = api.split("//", 1)[-1].split("/", 1)[0].split(":", 1)[0] if api else ""
        profile = host[4:] if host.startswith("api.") else email.rsplit("@", 1)[1]
    existing = store.profile(profile) or {}
    api = (api or existing.get("api") or f"https://api.{profile}").rstrip("/")
    ca = args.ca or existing.get("ca")
    if ca and not os.path.isfile(ca):
        raise ApiError(1, f"--ca {ca}: no such file")
    password = read_secret(f"password for {email}: ")
    session = Session(profile, api, ca=ca, say=say_err, sleep=SLEEP)
    try:
        body = session.sign_in(email, password, browser=store.load_browser(profile), device=store.device_for(profile))
    except NeedsSecondFactor as need:
        body = second_step(session, email, need, want_mail=args.mail, trust=args.trust)
    except ApiError as e:
        if e.status == 429:
            wait = e.headers.get("Retry-After")
            raise ApiError(429, e.message + (f" (wait {wait} seconds)" if wait else "")) from e
        if e.status == 403 and e.body.get("how") and "second factor" in e.message:
            # the account must have a second factor, the grace has run, it has none: no token at all -- the factor is set up on
            # the account page, in a browser (this tool cannot: it has no token)
            raise ApiError(403, f"{e.message}: open {e.body['how']} in a browser and set one up (the grace to enrol ended {e.body.get('grace_ended_at') or 'already'}); then sign in again") from e
        raise
    store.set_profile(profile, api, email, ca)
    store.device_uuid(profile)      # kept in the profile from now on (the same as the sign-in sent)
    fetched = None
    try:
        store.save_index(profile, fetch_index(session), __version__)
        fetched = len(store.load_index(profile)["abilities"])
    except ApiError as e:
        fetched = e.message
    roles = body.get("roles") or []
    index_words = f"{fetched} abilities in the tree" if isinstance(fetched, int) else f"the ability index could not be fetched ({fetched}): hearth-cli update"
    ctx.say(f"signed in as {email} on {profile} ({api}); roles: {', '.join(roles) or 'user'}; {index_words}. The token lasts a day and is refreshed by itself.",
            {"ok": True, "email": email, "profile": profile, "api": api, "roles": roles, "scope": body.get("scope"), "abilities": fetched if isinstance(fetched, int) else None,
             **({"second_factor": body["second_factor"]} if body.get("second_factor") else {})})
    if body.get("device_error"):
        say_err(f"note: this box was not registered as a device of the account ({body['device_error']}); hearth-cli devices ls, then rm one")
    # the server's word beside the token: the account must have a second factor and has none -- the grace, while it runs
    sf = body.get("second_factor") or {}
    if sf.get("required") and not sf.get("enrolled"):
        left, ends = sf.get("days_left"), sf.get("grace_ends_at")
        when = f" within {left} day{'' if left == 1 else 's'} (by {ends})" if left is not None and ends else ""
        say_err(f"note: your account must have a second factor{when}: hearth-cli 2fa enrol (then 2fa confirm), or the account page's Security block."
                + " After that a sign-in without one may do nothing but set one up.")
    return 0


def second_step(session, email, need, want_mail=False, trust=False):
    """The sign-in's second step (docs/login.md "The second factor"): a code from the authenticator app or a recovery
    code at the prompt; with the mail factor, --mail (or the word `mail` at the prompt, or no app enrolled) has a
    ten-digit code and an approve link mailed to the recovery address -- the code is typed, or an empty line waits for
    the mail's Approve button. trust asks the server for a device token kept for 30 days."""
    methods = need.methods
    code = None
    if "mail" in methods and (want_mail or "totp" not in methods):
        pass
    else:
        hint = "authenticator code, or a recovery code" + ("; `mail` to have one mailed" if "mail" in methods else "")
        code = read_secret(f"{hint}: ").strip()
        if code.lower() != "mail":
            return session.finish_sign_in(need.attempt, email, code=code, trust=trust)
        if "mail" not in methods:
            raise ApiError(1, "the code by mail is not on for this account")
    sent = session.finish_sign_in(need.attempt, email, send=True)
    say_err(f"a code was mailed to {sent.get('to') or need.mail_to or 'your recovery address'}; it works for {int(sent.get('expires_in') or need.expires_in) // 60} minutes")
    code = read_code_or_wait(f"the code from the mail (Enter to wait for the mail's Approve button instead): ").strip()
    if code:
        return session.finish_sign_in(need.attempt, email, code=code, trust=trust)
    say_err("waiting for the mail's Approve button...")
    return session.wait_for_approval(need.attempt, email, trust=trust)


def cmd_logout(args, ctx):
    session = ctx.session()
    was = bool(session.tokens)
    session.sign_out()
    ctx.say(f"signed out of {ctx.profile}" if was else f"{ctx.profile} was not signed in", {"ok": True, "profile": ctx.profile, "signed_out": was})
    return 0


def cmd_whoami(args, ctx):
    _, body, _ = ctx.session().call("GET", "/api/v1/auth/introspect")
    ctx.emit(body)
    return 0


def cmd_update(args, ctx):
    if not ctx.profile or not ctx.entry:
        raise ApiError(1, "no profile is in use: hearth-cli login <email>")
    before = {a["id"] for a in (store.load_index(ctx.profile) or {}).get("abilities") or []}
    index = fetch_index(ctx.session())
    store.save_index(ctx.profile, index, __version__)
    ids = [a["id"] for a in index["abilities"]]
    new = [i for i in ids if i not in before]
    ctx.say(f"the index of {ctx.profile}: {len(ids)} abilities from hearthd {index.get('hearthd', '?')}" + (f", {len(new)} new here: {', '.join(new)}" if new and before else ""),
            {"profile": ctx.profile, "abilities": len(ids), "hearthd": index.get("hearthd"), "new": new})
    return 0


def cmd_profile_list(args, ctx):
    cfg = store.load_config()
    rows = []
    for name in sorted(cfg["profiles"]):
        p = cfg["profiles"][name]
        tokens = store.load_tokens(name)
        s = Session(name, p["api"], ca=p.get("ca"))
        left = s.admin_seconds_left()
        rows.append({"profile": name, "api": p["api"], "email": p.get("email"), "current": name == cfg["current"],
                     "signed_in": bool(tokens), "admin_token": f"{left // 60} min left" if left else None})
    if ctx.json:
        ctx.emit({"items": rows, "current": cfg["current"]})
    elif rows:
        print(render.table(rows), end="")
    else:
        print("no profiles yet: hearth-cli login <email>")
    return 0


def cmd_profile_use(args, ctx):
    try:
        store.use_profile(args.name)
    except KeyError:
        raise ApiError(1, f"no profile {args.name}; the profiles: {', '.join(store.profile_names()) or 'none'}") from None
    ctx.say(f"{args.name} is the profile in use", {"ok": True, "current": args.name})
    return 0


def cmd_profile_remove(args, ctx):
    if not store.profile(args.name):
        raise ApiError(1, f"no profile {args.name}")
    store.remove_profile(args.name)
    ctx.say(f"removed the profile {args.name}, its tokens and its cached index", {"ok": True, "removed": args.name})
    return 0


def cmd_admin_status(args, ctx):
    session = ctx.session()
    if not session.tokens:
        raise NotSignedIn()
    if not ctx.offers_step_up():
        ctx.say("this server has no step-up (no /auth/admin-token in its index): the admin abilities run on the sign-in token and the server decides",
                {"step_up": False, "admin_token": False})
        return 0
    left = session.admin_seconds_left()
    if left:
        ctx.say(f"the admin token has {left // 60} minutes left ({left} seconds); the next step-up asks for the authenticator code again",
                {"step_up": True, "admin_token": True, "seconds_left": left, "expires_at": session.tokens.get("admin_expires_at")})
    else:
        ctx.say("no admin token: the next admin command asks for the authenticator code and holds one for an hour",
                {"step_up": True, "admin_token": False, "seconds_left": 0})
    return 0


def _qr_lines(text):
    """The otpauth URI as a QR code in characters, when python3-qrcode is here; nothing otherwise."""
    try:
        import qrcode
    except ImportError:
        return None
    qr = qrcode.QRCode(border=1)
    qr.add_data(text)
    qr.make(fit=True)
    rows = qr.get_matrix()
    out = []
    for y in range(0, len(rows), 2):
        top = rows[y]
        bottom = rows[y + 1] if y + 1 < len(rows) else [False] * len(top)
        out.append("".join("█" if not t and not b else "▀" if not t and b else "▄" if t and not b else " " for t, b in zip(top, bottom)))
    return out


def cmd_2fa_status(args, ctx):
    _, body, _ = ctx.session().call("GET", "/api/v1/auth/second-factor")
    ctx.emit(body)
    return 0


def cmd_2fa_enrol(args, ctx):
    _, body, _ = ctx.session().call("POST", "/api/v1/auth/second-factor/totp")
    if ctx.json:
        ctx.emit(body)
        return 0
    print("Add this account to your authenticator app, by the QR code or by the key:\n")
    uri = body.get("otpauth") or ""
    for line in _qr_lines(uri) or []:
        print("  " + line)
    if uri:
        print(f"\n  {uri}")
    if body.get("secret"):
        print(f"\n  key: {body['secret']}")
    codes = body.get("recovery_codes") or []
    if codes:
        print("\nRecovery codes, shown once -- keep them somewhere safe; each works one time in place of a code:\n")
        for c in codes:
            print(f"  {c}")
    print(f"\nThen confirm with the code the app shows:  {PROG} 2fa confirm")
    return 0


def cmd_2fa_confirm(args, ctx):
    code = args.code or read_secret("the code your authenticator shows: ")
    _, body, _ = ctx.session().call("POST", "/api/v1/auth/second-factor/totp/confirm", json={"code": code.strip().replace(" ", "")})
    ctx.say("the authenticator is enrolled: the admin abilities will ask for its code", body)
    return 0


def code_body(prompt="a current code (the app's six digits, a mailed code's ten, or a recovery code): "):
    """The body a verb that wants a current code sends: six or ten digits as `code`, anything else as `recovery_code`."""
    code = read_secret(prompt).strip().replace(" ", "")
    return {"code": code} if code.isdigit() else {"recovery_code": code}


def cmd_2fa_disable(args, ctx):
    _, ans, _ = ctx.session().call("DELETE", "/api/v1/auth/second-factor/totp", json=code_body())
    ctx.say("the authenticator app is off" + ("; the code by mail stays your second factor" if ans.get("mail") else ""), ans)
    return 0


def cmd_2fa_mail(args, ctx):
    if args.switch == "on":
        _, ans, _ = ctx.session().call("POST", "/api/v1/auth/second-factor/mail")
        ctx.say(f"the code by mail is on: a ten-digit code mailed to {ans.get('to') or 'your recovery address'} is your second factor", ans)
    else:
        _, ans, _ = ctx.session().call("DELETE", "/api/v1/auth/second-factor/mail", json=code_body())
        ctx.say("the code by mail is off", ans)
    return 0


def cmd_2fa_send(args, ctx):
    _, ans, _ = ctx.session().call("POST", "/api/v1/auth/second-factor/mail/send")
    ctx.say(f"a code was mailed to {ans.get('to') or 'your recovery address'}; it works for {int(ans.get('expires_in') or 600) // 60} minutes as the code of the next 2fa command, or of an admin command's step-up", ans)
    return 0


def cmd_2fa_recovery_codes(args, ctx):
    _, ans, _ = ctx.session().call("POST", "/api/v1/auth/second-factor/recovery-codes", json=code_body())
    if ctx.json:
        ctx.emit(ans)
        return 0
    print("New recovery codes, shown once -- the earlier ones are void; each works one time in place of a code:\n")
    for c in ans.get("recovery_codes") or []:
        print(f"  {c}")
    return 0


def cmd_2fa_confirm_address(args, ctx):
    status, ans, _ = ctx.session().call("POST", "/api/v1/auth/recovery-address/confirm")
    if ans.get("confirmed"):
        ctx.say(f"the recovery address {ans.get('to') or ''} is confirmed already", ans)
    else:
        ctx.say(f"a confirmation mail is on its way to {ans.get('to') or 'your recovery address'}: open its link and press Confirm (it works once, for a day)", ans)
    return 0


def cmd_2fa_browsers(args, ctx):
    _, ans, _ = ctx.session().call("GET", "/api/v1/auth/browsers", params={"browser": store.load_browser(ctx.profile)} if store.load_browser(ctx.profile) else None)
    ctx.emit(ans, columns=("id", "name", "client", "created_at", "last_seen_at", "expires_at", "current"))
    return 0


def cmd_2fa_forget(args, ctx):
    if args.all:
        _, ans, _ = ctx.session().call("DELETE", "/api/v1/auth/browsers")
        store.clear_browser(ctx.profile)
        n = ans.get("forgotten", 0)
        ctx.say(f"forgot {n} trusted browser{'' if n == 1 else 's'}: every device asks for the second factor at its next sign-in", ans)
    elif args.id:
        _, ans, _ = ctx.session().call("DELETE", f"/api/v1/auth/browsers/{args.id}")
        ctx.say(f"the browser {args.id} is forgotten: it asks for the second factor at its next sign-in", ans)
    else:
        raise UsageError("2fa forget: give a browser's id (hearth-cli 2fa browsers), or --all")
    return 0


# ---- the generated commands --------------------------------------------------------------------------------------------------

# ---- Merge & fix's built-ins (the contacts group): a bulk merge behind a confirm, the AI notice read before agreeing ------------
# ---- contacts-merge ----

def cmd_contacts_merge_all(args, ctx):
    tier = args.tier or "sure"
    session = ctx.session()
    if not args.yes:
        _, dups, _ = session.call("GET", "/api/v1/contacts/duplicates", params={"tier": tier})
        pairs = [p for p in (dups.get("items") or []) if p.get("tier") == tier]
        if not pairs:
            ctx.say(f"no {tier} pairs to merge", {"ok": True, "tier": tier, "merged": 0, "skipped": 0, "reasons": [], "pairs": []})
            return 0
        for p in pairs:
            why = p.get("why")
            print(f"  {p.get('drop_name')} -> {p.get('keep_name')} (kept): {'; '.join(why) if isinstance(why, list) else why or ''}")
        if not confirmed(f"Merge these {len(pairs)} {tier} pair{'s' if len(pairs) != 1 else ''}? The card updated most recently is kept in each, the other goes to the trash [y/N] "):
            ctx.say("nothing merged", {"ok": True, "tier": tier, "merged": 0, "skipped": 0, "reasons": [], "pairs": [], "cancelled": True})
            return 0
    status, body, _ = session.call("POST", "/api/v1/contacts/merge/all", json={"tier": tier})
    # many pairs: the server merges them in the background (202 with the run); --wait follows it to the end
    if status == 202 and isinstance(body, dict) and body.get("merge_id") is not None:
        if not getattr(args, "wait", False):
            ctx.say(f"merging {body.get('pairs_found')} {tier} pair{'s' if body.get('pairs_found') != 1 else ''} in the background as run {body.get('merge_id')}; "
                    f"{PROG} contacts merge-status {body.get('merge_id')} follows it (or --wait next time)", body)
            return 0
        where = body.get("status_path") or f"/api/v1/contacts/merges/{body['merge_id']}"
        if not ctx.json:
            print(f"merging in the background as run {body['merge_id']}; waiting ...", file=sys.stderr)
        while isinstance(body, dict) and body.get("state") in ("queued", "running"):
            time.sleep(2)
            _, body, _ = session.call("GET", where)
            p = (body or {}).get("progress") or {}
            if not ctx.json and p.get("total"):
                print(f"  {p.get('done', 0)} of {p['total']} pairs done", file=sys.stderr)
        if isinstance(body, dict) and body.get("state") in ("failed", "cancelled"):
            ctx.say(f"the merge {'failed: ' + (body.get('error') or 'no reason given') if body.get('state') == 'failed' else 'was cancelled'} ({body.get('summary')})", body)
            return 1
    if ctx.json:
        ctx.emit(body)
        return 0
    merged, skipped = body.get("merged", 0), body.get("skipped", 0)
    print(f"merged {merged} pair{'s' if merged != 1 else ''} of the {tier} tier" + (f", skipped {skipped}" if skipped else ""))
    for r in body.get("reasons") or []:
        print(f"  skipped: {r}")
    return 0


def cmd_contacts_ai_consent(args, ctx):
    session = ctx.session()
    if args.withdraw:
        _, body, _ = session.call("DELETE", "/api/v1/contacts/ai-consent")
        ctx.say("the AI is off for you: nothing more of your contacts is sent", body)
        return 0
    _, state, _ = session.call("GET", "/api/v1/contacts/ai-consent")
    if not state.get("available"):
        if ctx.json:
            ctx.emit(state)
            return 0
        raise ApiError(1, "no AI here: this realm has no AI service for the contacts" if state.get("mode") in ("off", "unconfigured") else "the AI is not available right now (the database that keeps your agreement did not answer)")
    if state.get("agreed"):
        if ctx.json:
            ctx.emit(state)
        else:
            print(state.get("notice", "").rstrip("\n"))
            print("\nYou have agreed to these words. hearth-cli contacts dups --tier ai asks the AI; --withdraw takes the agreement back.")
        return 0
    if ctx.json and not args.agree:
        ctx.emit(state)
        return 0
    if not ctx.json:
        print(state.get("notice", "").rstrip("\n"))
        print()
    if not args.agree and not confirmed("Agree to this notice? [y/N] "):
        ctx.say("not agreed: nothing is sent to the AI", {"ok": True, "agreed": False})
        return 0
    _, body, _ = session.call("POST", "/api/v1/contacts/ai-consent", json={"sha": state.get("sha")})
    ctx.say("you agreed to the notice: hearth-cli contacts dups --tier ai asks the AI, contacts merge-suggest <a> <b> for one pair", body)
    return 0

# ---- end contacts-merge ----


# BEGIN pim-contacts-identities: the AI approvals (docs/ai.md "Your AI approvals"): the notice printed and a yes asked before agreeing
def cmd_ai_consent(args, ctx):
    session = ctx.session()
    use = args.use
    if args.withdraw:
        _, body, _ = session.call("DELETE", f"/api/v1/ai/consents/{use}")
        ctx.say(f"withdrawn: nothing more is sent to the AI for {body.get('name') or use}", body)
        return 0
    _, listing, _ = session.call("GET", "/api/v1/ai/consents")
    item = next((i for i in listing.get("items") or [] if i.get("use") == use), None)
    if item is None:
        raise ApiError(1, f"no such use of the AI: {use} (they are {', '.join(i.get('use') for i in listing.get('items') or [])})")
    if not item.get("available"):
        if ctx.json:
            ctx.emit(item)
            return 0
        raise ApiError(1, f"{item.get('name') or use}: not available in this realm (no AI service, or the feature is not set up)")
    if item.get("agreed") or (ctx.json and not args.agree):
        if ctx.json:
            ctx.emit(item)
        else:
            print(item.get("notice", "").rstrip("\n"))
            print(f"\nYou have agreed to these words{' on ' + item['agreed_at'] if item.get('agreed_at') else ''}. --withdraw takes the agreement back.")
        return 0
    if not ctx.json:
        print(item.get("notice", "").rstrip("\n"))
        print()
    if not args.agree and not confirmed(f"Agree to this notice for {item.get('name') or use}? [y/N] "):
        ctx.say("not agreed: nothing is sent to the AI", {"ok": True, "agreed": False})
        return 0
    _, body, _ = session.call("POST", f"/api/v1/ai/consents/{use}", json={"sha": item.get("sha")})
    ctx.say(f"you agreed: {item.get('name') or use} is on for you", body)
    return 0
# END pim-contacts-identities


# ---- the registrar accounts: `admin domains registrars add` asks for the key at the prompt (registrar-add) ----------------------
REGISTRAR_WAIT_SECONDS = 150


def cmd_registrar_add(args, ctx):
    session = ctx.session()
    _, types, _ = session.call("GET", "/api/v1/admin/registrars/types", who="admin")
    spec = next((t for t in (types.get("items") or []) if t.get("type") == args.type), None)
    if spec is None:
        raise UsageError(f"admin domains registrars add: unknown type {args.type} (one of: {', '.join(t.get('type') for t in types.get('items') or [])})")
    takes = {f.get("name") for f in spec.get("fields") or []}
    body = {"name": args.name, "type": args.type}
    for field in ("user", "client_ip", "username", "state_file"):
        value = getattr(args, f"r_{field}", None)
        if value is not None:
            if field not in takes:
                raise UsageError(f"admin domains registrars add: type {args.type} takes no --{field.replace('_', '-')}")
            body[field] = value
    if args.r_sandbox:
        if "sandbox" not in takes:
            raise UsageError(f"admin domains registrars add: type {args.type} takes no --sandbox")
        body["sandbox"] = True
    lines = int(spec.get("secret_lines") or 0)
    if lines == 1:
        body["key"] = read_secret(f"API key for {args.name} (not echoed): ")
    elif lines == 2:
        body["key"] = read_secret(f"API key for {args.name} (line 1 of 2, not echoed): ")
        body["secret"] = read_secret(f"secret API key for {args.name} (line 2 of 2, not echoed): ")
    _, answer, _ = session.call("POST", "/api/v1/admin/registrars", who="admin", json=body)
    body.pop("key", None)
    body.pop("secret", None)
    if not args.wait:
        ctx.say(answer.get("said") or "queued", answer)
        return 0
    rid = answer.get("request_id")
    if not ctx.json:
        print(answer.get("said") or "queued")
    waited = 0
    while True:
        _, st, _ = session.call("GET", f"/api/v1/admin/registrars/requests/{rid}", who="admin")
        if st.get("state") not in ("queued", "running") or waited >= REGISTRAR_WAIT_SECONDS:
            break
        SLEEP(5)
        waited += 5
    if ctx.json:
        ctx.emit(st)
    else:
        for line in st.get("result") or [st.get("said") or st.get("state")]:
            print(line)
    return 0 if st.get("state") == "done" else 1


# the header section of one message as it was received (mail-headers): printed as text, --json the whole answer
# ---- devices and notifications (docs/notifications.md): this profile's own device by itself ---------------------------------

def _own_device(ctx, given=None):
    """The device a command acts for: the uuid given, else this profile's own."""
    return given or store.device_uuid(ctx.profile)


def cmd_devices_register(args, ctx):
    """POST /devices with this profile's device: made or touched, and the token tied to it (a profile signed in before
    devices, or one using a token it was handed)."""
    dev = store.device_for(ctx.profile)
    if args.name:
        dev["name"] = args.name
    _, body, _ = ctx.session().call("POST", "/api/v1/devices", json=dev)
    ctx.say(f"this box is the device {body.get('name')} ({body.get('uuid')}) of the account" + (" (new)" if body.get("new") else ""), body)
    return 0


def _wait_seconds(text):
    """--wait: a whole number of seconds, 0 to 50 (what the server holds a call at most)."""
    try:
        n = int(text)
    except ValueError:
        n = -1
    if not 0 <= n <= 50:
        raise argparse.ArgumentTypeError("0 to 50 seconds")
    return n


def cmd_notifications_check(args, ctx):
    """GET /notifications for a device after a cursor; --wait holds the call until something comes (up to 50 seconds)."""
    params = {"device": _own_device(ctx, args.device)}
    if args.after is not None:
        params["after"] = args.after
    if args.limit is not None:
        params["limit"] = args.limit
    session = ctx.session()
    if args.wait:
        params["wait"] = args.wait
        session.client.timeout = max(session.client.timeout, int(args.wait) + 15)   # the server holds the call that long
    _, body, _ = session.call("GET", "/api/v1/notifications", params=params)
    if ctx.json:
        ctx.emit(body)
        return 0
    items = body.get("items") or []
    if items:
        ctx.emit(items, columns=("seq", "uuid", "kind", "created_at", "summary", "needs_ack", "acked_at"))
    print(f"cursor: {body.get('cursor')}" + ("  (more: check again with --after it)" if body.get("more") else "") + ("" if items else "  (nothing new)"))
    return 0


def cmd_notifications_ack(args, ctx):
    """POST /notifications/<uuid>/ack for a device (this profile's own when none is named)."""
    _, body, _ = ctx.session().call("POST", f"/api/v1/notifications/{args.uuid}/ack", json={"device": _own_device(ctx, args.device)})
    ctx.say(f"acknowledged {body.get('uuid')} at {body.get('acked_at')}", body)
    return 0


def cmd_mail_headers(args, ctx):
    if not str(args.uid).isdigit():
        raise UsageError("mail headers: the uid is a whole number")
    params = {"mailbox": args.mailbox} if args.mailbox else None
    _, body, _ = ctx.session().call("GET", f"/api/v1/mail/messages/{args.uid}/headers", params=params)
    if ctx.json:
        ctx.emit(body)
        return 0
    sys.stdout.write(body.get("headers") or "")
    return 0


class UsageError(ApiError):
    """A command line that could not be understood once parsed (a required option left out): exit 2, like argparse."""

    def __init__(self, message):
        super().__init__(2, message)


def needs_current_password(cmd, body, err):
    """A 400 that asks for the account's current password (current_password), on a command whose record takes it, when the
    body did not carry it: the one refusal worth answering at the prompt."""
    return (err.status == 400 and "(current_password)" in (err.message or "") and "current_password" not in (body or {})
            and any(p.get("name") == "current_password" for p in cmd.secret_optional + cmd.secret_required))


def run_ability(cmd, args, ctx):
    if cmd.one_file:
        return run_one_file(cmd, args, ctx)
    if cmd.multipart:
        return run_upload(cmd, args, ctx)
    if any(p.get("type") == "code" for p in cmd.secret_required) and (cmd.ability.get("who") == "admin"):
        # a fresh code goes in the body (the purchase guard): the step-up, when one is due, is asked for FIRST, so the two
        # prompts come in the order the server checks them -- and the body's code must then be the app's next one
        session = ctx.session()
        if session.offers_step_up and session.admin_seconds_left() <= EXPIRY_MARGIN:
            session.step_up()
    method, path, query, body = abilities.build_call(cmd, args, read_secret, read_text)
    # a required option may come in the raw body instead, so argparse does not insist on it; here it is checked
    missing = abilities.missing_required(cmd, query, body)
    if missing:
        raise UsageError(f"{' '.join(cmd.words)}: the following arguments are required: {', '.join(missing)}")
    if cmd.file_fields and getattr(args, "x_attach", None):
        return run_with_files(cmd, args, ctx, method, path, query, body)
    output = getattr(args, "output", None)
    if cmd.bytes and not output and cmd.stdout_default:
        output = "-"      # contacts export: a text file to pipe on, to standard output unless -o names a file
    # a file ability is asked for the bytes, JSON first so a refusal still comes in the server's words
    def call(body):
        return ctx.session().call(method, path, who=cmd.ability.get("who") or "signed-in", json=body or None, params=query or None,
                                  accept="application/json, */*;q=0.5" if cmd.bytes or output else None)
    try:
        _, data, _ = call(body)
    except ApiError as e:
        # an account without a second factor proves its password for what outlives a sign-in or moves the recovery address
        # (app passwords, personal tokens, set-account's recovery_email): the server says so, the password is asked for at the
        # prompt (never an argument) and the call made once more -- --current-password asks up front
        if not needs_current_password(cmd, body, e):
            raise
        _, data, _ = call(dict(body, current_password=read_secret("current password: ")))
    if isinstance(data, Bytes):
        # a list that answers text when asked for it (admin domains ls --format csv): to standard output, like a table
        return save_bytes(data, output if cmd.bytes else "-", ctx, fallback=_fallback_name(path, query))
    ctx.emit(data, columns=cmd.columns)
    return 0


def run_with_files(cmd, args, ctx, method, path, query, body):
    """A command with --attach (mail send): the fields go up as multipart/form-data -- a list repeated, a boolean as true/false,
    an object as JSON -- and every local file as a part named after the record's file parameter (`file`), streamed from disk."""
    paths = list(args.x_attach)
    for local in paths:
        if not os.path.isfile(local):
            raise ApiError(1, f"{local}: no such file")
    fields = []
    for name, value in body.items():
        if value is None:
            continue
        for v in (value if isinstance(value, list) else [value]):
            fields.append((name, "true" if v is True else "false" if v is False else json.dumps(v) if isinstance(v, (dict, list)) else str(v)))
    part = cmd.file_fields[0]["name"]
    data = MultipartBody(fields, [(part, local, os.path.basename(local)) for local in paths])
    _, answer, _ = ctx.session().call(method, path, who=cmd.ability.get("who") or "signed-in", params=query or None, data=data)
    ctx.emit(answer, columns=cmd.columns)
    return 0


def _fallback_name(path, query):
    """A name for a file the server did not name: the last word of the path asked for, else of the route."""
    for key in ("path", "name"):
        if query.get(key):
            name = os.path.basename(query[key].rstrip("/"))
            if name and name not in (".", ".."):
                return name
    tail = os.path.basename(path.rstrip("/"))
    return tail if tail and tail not in (".", "..") else "download"


def save_bytes(data, output, ctx, fallback="download"):
    """The file answer to where it goes: -o <path> (overwritten), -o - to standard output, else the server's name in
    the current directory (never over a file that is there: say -o). One line says what was saved and how big."""
    if output == "-":
        out = sys.stdout.buffer
        n = 0
        for chunk in data.chunks():
            out.write(chunk)
            n += len(chunk)
        out.flush()
        return 0
    if output and os.path.isdir(output):
        output = os.path.join(output, data.filename or fallback)   # -o <folder>: the server's name, in there
    path = output or data.filename or fallback
    if not output and os.path.exists(path):
        raise ApiError(1, f"{path} is here already: name the copy with -o <path>, or -o - for standard output")
    tmp = path + ".part"
    try:
        n = 0
        with open(tmp, "wb") as f:
            for chunk in data.chunks():
                f.write(chunk)
                n += len(chunk)
        os.replace(tmp, path)
    except OSError as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise ApiError(1, f"could not write {path}: {e.strerror or e}") from None
    ctx.say(f"saved {path} ({render.human_size(n)})", {"saved": path, "bytes": n, "content_type": data.content_type})
    return 0


def run_upload(cmd, args, ctx):
    """drive put: the local files and folders named go up as multipart, a folder with its files under their paths
    (tree=1, as the drive's page sends a dropped folder), in requests of at most UPLOAD_BATCH_BYTES of files. The
    answers are added up: how many files went, how many folders were made, what was skipped and why."""
    fields = []
    for p in cmd.options:
        value = abilities.value_of(p, getattr(args, abilities.dest(p, "o"), None), read_text)
        if value is not None:
            fields.append((p["name"], "1" if value is True else "0" if value is False else str(value)))
    missing = abilities.missing_required(cmd, {}, dict(fields))
    if missing:
        raise UsageError(f"{' '.join(cmd.words)}: the following arguments are required: {', '.join(missing)}")
    given = []
    for p in cmd.positionals:
        value = getattr(args, abilities.dest(p, "a"), None)
        given += value if isinstance(value, list) else [value] if value else []
    if getattr(args, "x_resume", None):
        return run_resume(cmd, args, ctx, given, on_conflict=dict(fields).get("on_conflict"))
    files, folders, tree = [], [], False
    for local in given:
        if os.path.isdir(local):
            tree = True
            top = os.path.basename(os.path.normpath(local))
            for root, dirs, names in os.walk(local):
                rel = os.path.relpath(root, local)
                here = top if rel == "." else f"{top}/{rel.replace(os.sep, '/')}"
                if not names and not dirs:
                    folders.append(here)
                for name in sorted(names):
                    full = os.path.join(root, name)
                    if os.path.isfile(full):
                        files.append((full, f"{here}/{name}"))
        elif os.path.isfile(local):
            files.append((local, os.path.basename(local)))
        else:
            raise ApiError(1, f"{local}: no such file or folder")
    if not files and not folders:
        raise ApiError(1, "nothing to upload")
    # a file over CHUNKED_OVER_BYTES (every file with --chunked) goes up in parts, after the batches -- which make the folders a
    # tree puts it in (its folder is named as an empty one to make); a realm whose API has no upload in parts sends it whole
    chunked_doors = upload_doors(ctx)
    want_chunked = bool(getattr(args, "x_chunked", False))
    if want_chunked and not chunked_doors:
        raise ApiError(1, "this realm's API has no upload in parts (drive-upload-start is not in its index): hearthd before it; drop --chunked")
    big = [(full, name) for full, name in files if chunked_doors and (want_chunked or os.stat(full).st_size > CHUNKED_OVER_BYTES)]
    files = [f for f in files if f not in big]
    for full, name in big:
        if "/" in name and name.rsplit("/", 1)[0] not in folders:
            folders.append(name.rsplit("/", 1)[0])
    if tree:
        fields.append(("tree", "1"))
    batches, batch, size = [], [], 0
    for full, name in files:
        n = os.stat(full).st_size
        if batch and size + n > UPLOAD_BATCH_BYTES:
            batches.append(batch)
            batch, size = [], 0
        batch.append((full, name))
        size += n
    if batch or folders or not big:
        batches.append(batch)
    total = {"ok": True, "uploaded": 0, "folders": 0, "skipped": [], "bytes": sum(os.stat(f).st_size for f, _ in files + big), "requests": len(batches)}
    for i, batch in enumerate(batches):
        body = MultipartBody(fields + ([("folder", f) for f in folders] if i == 0 else []), [("file", full, name) for full, name in batch])
        _, data, _ = ctx.session().call(cmd.ability["method"], cmd.ability["path"], who=cmd.ability.get("who") or "signed-in", data=body)
        if isinstance(data, dict):
            total["uploaded"] += int(data.get("uploaded") or 0)
            total["folders"] += int(data.get("folders") or 0)
            total["skipped"] += list(data.get("skipped") or [])
            for item in data.get("items") or []:
                if isinstance(item, dict) and item.get("renamed") is True:
                    total.setdefault("renamed", []).append(f"{item.get('requested_name')} -> {item.get('name')}")
            if data.get("ok") is False:
                total["ok"] = False
    here = dict(fields)
    base = here.get("dir") or ""
    if here.get("id") and any("/" in name for _, name in big):
        _, folder, _ = ctx.session().call("GET", "/api/v1/drive/item", params={"id": here["id"]})    # the folder's path, for a file under a sub-folder of it
        base = folder.get("path") or ""
    for full, name in big:
        sub, _, leaf = name.rpartition("/")
        where = {"parent_id": int(here["id"])} if here.get("id") and not sub else {"path": "/".join(p for p in (base, sub) if p)}
        row = chunked_put(ctx, chunked_doors, full, leaf, where, say=None if ctx.json else (lambda line: print(line, file=sys.stderr)),
                          on_conflict=here.get("on_conflict"))
        if row.get("renamed") is True:
            total.setdefault("renamed", []).append(f"{row.get('requested_name')} -> {row.get('name')}")
        total["uploaded"] += 1
        total["requests"] += 2 + int(row.get("_parts") or 0)
        total.setdefault("chunked", []).append({k: v for k, v in row.items() if not k.startswith("_")})
    into = dict(fields).get("dir") or "/"
    words = f"uploaded {total['uploaded']} file{'s' if total['uploaded'] != 1 else ''} ({render.human_size(total['bytes'])}) to {into}"
    if total["folders"]:
        words += f", {total['folders']} folder{'s' if total['folders'] != 1 else ''} made"
    if total.get("chunked"):
        words += f"; {len(total['chunked'])} in parts"
    if total.get("renamed"):
        words += "; renamed: " + ", ".join(total["renamed"])
    if total["skipped"]:
        words += "; skipped: " + ", ".join(str(s) for s in total["skipped"])
    ctx.say(words, total)
    return 0 if total["ok"] and not total["skipped"] else 1


def upload_doors(ctx):
    """The upload-in-parts abilities as this account's index has them -- {start, part, finish, cancel, status: path} -- or None on a
    realm whose API lacks them (a hearthd before it). `status` (drive-upload-status, which --resume needs) may be None on a hearthd
    that has the parts but not it."""
    paths = {a["id"]: a["path"] for a in (ctx.index or {}).get("abilities") or [] if a.get("id", "").startswith("drive-upload-")}
    doors = {k: paths.get(f"drive-upload-{k}") for k in ("start", "part", "finish", "cancel")}
    if not all(doors.values()):
        return None
    doors["status"] = paths.get("drive-upload-status")
    return doors


def _resume_hint(uid, local):
    return f"the upload {uid} keeps its parts for a day: send the rest with  hearth-cli drive put --resume {uid} {shlex.quote(local)}"


def _file_sha256(local):
    import hashlib
    sha = hashlib.sha256()
    with open(local, "rb") as f:
        for block in iter(lambda: f.read(1048576), b""):
            sha.update(block)
    return sha.hexdigest()


def send_parts(session, doors, local, name, uid, part_size, parts, missing, say=None):
    """The parts numbered in `missing` of the local file, each a raw PUT of part_size bytes (the last what is left); a part the
    connection dropped goes once more, and a part the server says is still missing is sent again. A part that will not go up, or an
    interruption (Ctrl-C), raises with the words to resume it. Answers how many parts were sent."""
    size = os.stat(local).st_size
    missing = sorted(set(missing))
    # the bytes on the server already (none on a fresh upload; on a resume, every part not in missing), for the progress line
    sent, sent_bytes = 0, size - sum(min(part_size, size - (n - 1) * part_size) for n in missing)
    try:
        while missing:
            n = missing.pop(0)
            offset = (n - 1) * part_size
            body = RawBody(local, offset, min(part_size, size - offset))
            path = doors["part"].replace("{upload_id}", uid).replace("{n}", str(n))
            try:
                _, ans, _ = session.call("PUT", path, data=body)
            except ApiError as e:
                if e.status != 0:
                    raise ApiError(e.status, f"{name}: part {n} of {parts} was refused: {e.message} ({_resume_hint(uid, local)})", e.body, e.headers) from e
                try:
                    _, ans, _ = session.call("PUT", path, data=body)    # the connection broke: once more
                except ApiError as e2:
                    raise ApiError(e2.status, f"{name}: part {n} of {parts} did not go up: {e2.message} ({_resume_hint(uid, local)})", e2.body, e2.headers) from e2
            sent += 1
            sent_bytes += len(body)
            if say:
                say(f"  {name}: part {n}/{parts} sent ({render.human_size(sent_bytes)} of {render.human_size(size)})")
            still = [int(m) for m in (ans.get("missing") or []) if int(m) not in missing and int(m) != n]
            missing = sorted(set(missing) | set(still))
    except KeyboardInterrupt:
        sys.stderr.write(f"\n{name}: stopped; {_resume_hint(uid, local)}\n")
        raise
    return sent


def chunked_put(ctx, doors, local, name, where, say=None, on_conflict=None):
    """One file up in parts: drive-upload-start with the folder (`where`: {"parent_id": n} or {"path": "..."}), the name, the
    size and the file's SHA-256; then every part (send_parts), then drive-upload-finish, which checks the size and the hash
    and answers the file's row. say(line) tells the progress (standard error), the upload's id first. A part that will not go
    up leaves the upload on the server for a day and raises with the --resume line that goes on with it. on_conflict (replace,
    rename, fail) goes to the finish, where the server settles a name already there."""
    size = os.stat(local).st_size
    session = ctx.session()
    _, start, _ = session.call("POST", doors["start"], json={**where, "name": name, "size": size, "sha256": _file_sha256(local), **({"on_conflict": on_conflict} if on_conflict else {})})
    uid, part_size, parts = start["upload_id"], int(start["part_size"]), int(start["parts"])
    if say:
        say(f"{name}: {render.human_size(size)} in {parts} part{'s' if parts != 1 else ''} of {render.human_size(part_size)} (upload {uid}; if it stops: hearth-cli drive put --resume {uid} {shlex.quote(local)})")
    send_parts(session, doors, local, name, uid, part_size, parts, range(1, parts + 1), say=say)
    row = _finish(session, doors, local, name, uid, say, on_conflict)
    row["_parts"] = parts
    return row


def _finish(session, doors, local, name, uid, say, on_conflict=None):
    try:
        _, row, _ = session.call("POST", doors["finish"].replace("{upload_id}", uid), **({"json": {"on_conflict": on_conflict}} if on_conflict else {}))
    except ApiError as e:
        if e.status in (0, 409):      # parts still missing, a sha that does not match, the server away: the upload stays for another go
            raise ApiError(e.status, f"{name}: the finish was refused: {e.message} ({_resume_hint(uid, local)})", e.body, e.headers) from e
        raise
    if say:
        said = f" (renamed {row.get('name')})" if row.get("renamed") is True else ""
        say(f"  {name}: finished{said} as id {row.get('id')} ({render.human_size(int(row.get('size') or 0))}, sha256 {str(row.get('sha256') or '')[:12]}...)")
    return row


def resume_put(ctx, doors, local, uid, say=None, on_conflict=None):
    """drive put --resume <upload_id> <file>: where the upload stands (drive-upload-status), the local file checked against it (the
    size, and the SHA-256 when start was given one), the missing parts sent, the finish. Answers the file's row."""
    if not doors.get("status"):
        raise ApiError(1, "this realm's API cannot say where an upload stands (drive-upload-status is not in its index): hearthd before it; start the upload again without --resume")
    if not re.fullmatch(r"[A-Za-z0-9]{24}", uid):
        raise ApiError(1, f"--resume {uid}: an upload id is the 24 letters and digits drive put printed when the upload started")
    session = ctx.session()
    _, st, _ = session.call("GET", doors["status"].replace("{upload_id}", uid))
    size = os.stat(local).st_size
    name = st.get("name") or os.path.basename(local)
    if int(st.get("size") or -1) != size:
        raise ApiError(1, f"{local} is {size} bytes; the upload {uid} ({name}) is for {st.get('size')}: not the same file")
    if st.get("sha256") and st["sha256"].lower() != _file_sha256(local):
        raise ApiError(1, f"{local} is not the file the upload {uid} ({name}) was started with: its SHA-256 differs")
    part_size, parts = int(st["part_size"]), int(st["parts"])
    missing = [int(m) for m in st.get("missing") or []]
    if say:
        say(f"{name}: upload {uid} has {len(st.get('received') or [])} of {parts} parts; sending {len(missing)}")
    sent = send_parts(session, doors, local, name, uid, part_size, parts, missing, say=say)
    row = _finish(session, doors, local, name, uid, say, on_conflict)
    row["_parts"] = sent
    return row


def run_resume(cmd, args, ctx, given, on_conflict=None):
    """drive put --resume: one local file, the upload named; the answer as drive put's."""
    doors = upload_doors(ctx)
    if not doors:
        raise ApiError(1, "this realm's API has no upload in parts (drive-upload-start is not in its index): hearthd before it")
    if len(given) != 1 or not os.path.isfile(given[0]):
        raise UsageError("drive put --resume <upload_id> takes the one local file the upload was started with")
    row = resume_put(ctx, doors, given[0], args.x_resume, say=None if ctx.json else (lambda line: print(line, file=sys.stderr)), on_conflict=on_conflict)
    total = {"ok": True, "uploaded": 1, "folders": 0, "skipped": [], "bytes": os.stat(given[0]).st_size, "requests": 3 + int(row.get("_parts") or 0),
             "resumed": args.x_resume, "chunked": [{k: v for k, v in row.items() if not k.startswith("_")}]}
    ctx.say(f"uploaded {row.get('path') or row.get('name')} ({render.human_size(total['bytes'])}), resumed: {row.get('_parts')} part{'s' if row.get('_parts') != 1 else ''} sent now", total)
    return 0


# BEGIN calendar import
def _form_fields(cmd, args):
    """The options of a multipart command as form fields (a flag as 1 when given, a value as text), and the usage check."""
    fields = []
    for p in cmd.options:
        raw = getattr(args, abilities.dest(p, "o"), None)
        if p.get("flag"):
            if raw:
                fields.append((p["name"], "1"))
            continue
        value = abilities.value_of(p, raw, read_text)
        if value is not None:
            fields.append((p["name"], "1" if value is True else "0" if value is False else str(value)))
    missing = abilities.missing_required(cmd, {}, dict(fields))
    if missing:
        raise UsageError(f"{' '.join(cmd.words)}: the following arguments are required: {', '.join(missing)}")
    return fields


def status_path(ctx, cmd):
    """Where an import is followed: the path of calendar-import-status in the account's index (its placeholder left to fill)."""
    for a in (ctx.index or {}).get("abilities") or []:
        if a.get("id") == f"{cmd.ability['id']}-status":
            return a["path"]
    return None


def run_one_file(cmd, args, ctx):
    """cal import: one local file streamed up as the multipart part `file`, the options as form fields (`--calendar family`,
    `--replace`). The server imports a small file at once and answers its counts; a big one is queued (202, state queued) and
    imported within the minute -- with --wait the status is polled every two seconds until it is done or failed, and the counts
    are printed then; without it the row is printed as it stands (its import_id for `cal import-status`)."""
    fields = _form_fields(cmd, args)
    given = [getattr(args, abilities.dest(p, "a"), None) for p in cmd.positionals]
    local = given[0] if given else None
    if local and local.startswith("@") and not os.path.isfile(local) and os.path.isfile(local[1:]):
        local = local[1:]      # `contacts import @file.vcf`, as the command took the file's text before it took the file
    if not local or not os.path.isfile(local):
        raise ApiError(1, f"{local or '<file>'}: no such file")
    body = MultipartBody(fields, [("file", local, os.path.basename(local))])
    path = cmd.ability["path"]
    for name in cmd.path_params:      # contacts set-photo <uid> <file>: the uid fills the path
        path = path.replace("{" + name + "}", str(getattr(args, abilities.dest({"name": name}, "a"))))
    status, data, _ = ctx.session().call(cmd.ability["method"], path, who=cmd.ability.get("who") or "signed-in", data=body)
    if not isinstance(data, dict) or "state" not in data:      # an answer that is no import's row (a photo set): printed as it is
        ctx.emit(data, columns=cmd.columns)
        return 0
    wait = getattr(args, "x_wait", False)
    path = status_path(ctx, cmd)
    if wait and data.get("state") in ("queued", "running") and data.get("import_id") is not None and path:
        where = path.replace("{import_id}", str(data["import_id"]))
        if not ctx.json:
            print(f"queued as import {data['import_id']}; waiting ...", file=sys.stderr)
        while data.get("state") in ("queued", "running"):
            time.sleep(2)
            _, data, _ = ctx.session().call("GET", where, who=cmd.ability.get("who") or "signed-in")
            if not isinstance(data, dict):
                break
            p = data.get("progress") or {}
            if not ctx.json and p.get("total"):
                print(f"  {p.get('done', 0)} of {p['total']} " + ("cards done" if "cards_found" in data else "events written"), file=sys.stderr)
    return _say_import(data, ctx, os.path.basename(local))


def _say_import(data, ctx, local=None):
    """One line about an import's row: done with its counts, queued with its id, failed with why; -j prints the row."""
    if "cards_found" in data:
        return _say_contacts_import(data, ctx, local)
    state = data.get("state")
    if state == "done":
        cals = ", ".join(f"\"{c.get('name')}\"" + (" (new)" if c.get("made") else "") for c in data.get("calendars") or [])
        ctx.say(f"imported {data.get('file')}: {data.get('summary') or 'done'}" + (f" into {cals}" if cals else "") + (f"; {len(data.get('errors') or [])} error(s): " + "; ".join(data.get("errors") or []) if data.get("failed") else ""), data)
        return 1 if data.get("failed") else 0
    if state == "failed":
        ctx.say(f"the import of {data.get('file')} failed: {data.get('error') or 'no reason given'}", data)
        return 1
    ctx.say(f"queued {data.get('file')} as import {data.get('import_id')} ({state}): a calendar node imports it within the minute; "
            f"{PROG} cal import-status {data.get('import_id')} follows it (or --wait next time)", data)
    return 0


def _say_contacts_import(data, ctx, local=None):
    """contacts import: the counts of one done at once (200: cards, added, existed) or of a row (202, --wait: added, skipped)."""
    state = data.get("state")
    book = data.get("book") or {}
    into = f" into {book.get('name')}" if isinstance(book, dict) and book.get("name") else ""
    if state == "done":
        added = data.get("added", 0)
        there = data.get("existed", data.get("skipped", 0))
        failed = data.get("failed", 0)
        line = f"imported {data.get('file') or local or 'the file'}{into}: {added} added, {there} already there, {failed} failed"
        errs = [e for e in (data.get("errors") or []) if isinstance(e, dict)]
        if errs:
            line += "; " + "; ".join(f"card {e.get('card')} ({e.get('name')}): {e.get('why')}" for e in errs[:5])
        if data.get("failed_cards_path"):
            line += f"; the failed cards: {PROG} contacts import-failed {data.get('import_id')}"
        ctx.say(line, data)
        return 1 if failed else 0
    if state in ("failed", "cancelled"):
        ctx.say(f"the import of {data.get('file')} {'failed: ' + (data.get('error') or 'no reason given') if state == 'failed' else 'was cancelled'} "
                f"({data.get('added', 0)} added, {data.get('skipped', 0)} already there before it stopped)", data)
        return 1
    ctx.say(f"{data.get('cards_found')} contacts found in {data.get('file')}: importing in the background as import {data.get('import_id')} ({state}); "
            f"{PROG} contacts import-status {data.get('import_id')} follows it (or --wait next time)", data)
    return 0
# END calendar import


def _raw_body(text):
    """--body: JSON, @file, or - for standard input."""
    if text == "-":
        text = sys.stdin.read()
    elif text.startswith("@"):
        text = _slurp(text[1:])
    try:
        data = json.loads(text)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"--body is not JSON: {e}") from None
    if not isinstance(data, dict):
        raise argparse.ArgumentTypeError("--body must be a JSON object")
    return data


def _raw_body_file(path):
    """--body-file <path>: the JSON body from a file."""
    try:
        data = json.loads(_slurp(path))
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"{path} is not JSON: {e}") from None
    if not isinstance(data, dict):
        raise argparse.ArgumentTypeError(f"{path} must hold a JSON object")
    return data


def _slurp(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError as e:
        raise argparse.ArgumentTypeError(f"{path}: {e.strerror or e}") from None


def _field_help(rec):
    text = rec.get("about") or ""
    if rec.get("required"):
        text += " Required."
    if rec.get("list"):
        text += " Several: repeat the option."
    if abilities.is_text(rec):
        text += " @file reads a file, - standard input."
    return text.strip()


def add_ability_parser(parent, cmd):
    a = cmd.ability
    who = {"anyone": "no token needed", "admin": "an administrator, with the admin token"}.get(a.get("who"), f"a signed-in account ({a.get('scope') or 'read'})")
    p = parent.add_parser(cmd.name, help=a["summary"], description=f"{a['title']}: {a['summary']}\n\n{a['method']} {a['path']} -- {who}.",
                          formatter_class=argparse.RawDescriptionHelpFormatter)
    for rec in cmd.path_param_records:
        p.add_argument(abilities.dest(rec, "a"), metavar=f"<{rec['name']}>", help=rec.get("about") or f"the {rec['name']}")
    for rec in cmd.positionals:
        nargs = {"1": None, "?": "?", "+": "+", "*": "*"}[rec["nargs"]]
        help_text = ("the local image (JPEG, PNG, GIF or WebP, 2 MB at most)" if cmd.ability["id"] == "contacts-set-photo" else "the local file (.vcf or a Google CSV, 50 MB at most), streamed up" if cmd.ability["id"] == "contacts-import" else "the local file (.ics, .ical or .zip), streamed up") if cmd.one_file else "local files and folders (a folder goes up whole, with its path)" if cmd.multipart else _field_help(rec)
        p.add_argument(abilities.dest(rec, "a"), metavar=f"<{rec['name']}>", nargs=nargs, help=help_text)
    for rec in cmd.options:
        # a required field is checked after parsing (run_ability), since --body or --body-file may carry it
        if rec.get("flag"):
            p.add_argument(abilities.option_name(rec), dest=abilities.dest(rec, "o"), action="store_true", help=_field_help(rec))
            continue
        p.add_argument(abilities.option_name(rec), dest=abilities.dest(rec, "o"), metavar="<value>", help=_field_help(rec), action="append" if rec.get("list") else "store")
    for extra in cmd.extras:
        name, help_text = extra[0], extra[1]
        if len(extra) > 2:      # an option of hearth-cli's own that takes a value (drive put --resume <upload_id>)
            p.add_argument(f"--{name}", dest=f"x_{name}", metavar=f"<{extra[2]}>", help=help_text)
        else:
            p.add_argument(f"--{name}", dest=f"x_{name}", action="store_true", help=help_text)
    if cmd.file_fields:
        p.add_argument("--attach", dest="x_attach", action="append", metavar="<path>",
                       help=f"a local file to send as the part `{cmd.file_fields[0]['name']}` (the call then goes up as multipart/form-data); repeat for several. " + (cmd.file_fields[0].get("about") or ""))
    for rec in cmd.secret_optional:
        p.add_argument(abilities.option_name(rec), dest=abilities.dest(rec, "s"), action="store_true", help=(rec.get("about") or "") + " (asked for at the prompt)")
    if cmd.takes_body:
        if cmd.raw_body_option:
            p.add_argument("--body", dest="raw_body", type=_raw_body, metavar="<json>", help="a raw JSON body (@file reads one, - standard input); fields given as options are set over it")
        p.add_argument("--body-file", dest="raw_body", type=_raw_body_file, metavar="<path>", help="a raw JSON body from a file; fields given as options are set over it")
    if cmd.bytes:
        p.add_argument("-o", "--output", dest="output", metavar="<file>",
                       help="where to save the file (default: standard output; a folder: the name the server gives, in there)" if cmd.stdout_default
                       else "where to save the file (default: the name the server gives, here; - for standard output)")
    p.set_defaults(func=functools.partial(run_ability, cmd))
    return p


class Parser(argparse.ArgumentParser):
    """argparse with one more word when a command is not known and no index is cached: the tree is not there yet."""
    hint = None

    def error(self, message):
        if self.hint and "invalid choice" in message:
            message = f"{message}. {self.hint}"
        super().error(message)


def build_parser(index=None, profile_names=None):
    """The parser: the built-ins, and the realm's groups and commands from index -- the one cached for the profile after a
    sign-in. None: no index yet (no profile, or not signed in), so only the built-ins, and the help says to sign in."""
    profile_names = profile_names if profile_names is not None else store.profile_names()
    tree = f"The groups and commands come from the realm's ability index as this account sees it (hearthd {index.get('hearthd') or '?'}). " if index else SIGN_IN_FIRST + ". "
    parser = Parser(prog=PROG, description="The command-line client of a Hearth realm's API: every ability of api.<base domain> as a command.",
                    epilog=tree + f"man {PROG} describes every one.")
    parser.hint = None if index else SIGN_IN_FIRST
    parser.add_argument("-j", "--json", action="store_true", help="print the server's JSON answer instead of a table")
    parser.add_argument("-p", "--profile", "--realm", dest="profile", metavar="<bd>", help="the realm to talk to, by its base domain; --realm is the same option (default: the profile in use, or HEARTH_CLI_PROFILE)").completer = \
        argcomplete.completers.ChoicesCompleter(profile_names)
    parser.add_argument("--version", action="version", version=f"{PROG} {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>", required=True)

    p = sub.add_parser("login", help="sign in to a realm: the password is asked for, the profile is made", description="Sign in. The password is asked for (never an argument); the tokens go to ~/.config/hearth-cli/tokens/<bd>.json, mode 0600.")
    p.add_argument("email", help="the account's address")
    p.add_argument("-p", "--profile", "--realm", dest="login_profile", metavar="<bd>", help="the profile's name, the realm's base domain; --realm is the same option (default: from --api at api.<bd>, else the email's domain)")
    p.add_argument("--api", metavar="<url>", help="the API's address when it is not https://api.<base domain>")
    p.add_argument("--ca", metavar="<file>", help="the realm's CA certificate, for a realm that runs its own CA")
    p.add_argument("--mail", action="store_true", help="for the second factor, have a code mailed to the recovery address (the code by mail must be on) instead of typing the app's")
    p.add_argument("--trust", action="store_true", help="trust this device for 30 days: the next sign-ins skip the second factor (the account page lists it under Trusted browsers)")
    p.set_defaults(func=cmd_login)
    sub.add_parser("logout", help="sign out: the session ends and the tokens are dropped").set_defaults(func=cmd_logout)
    sub.add_parser("whoami", help="who the token is: account, kind, scope, until when").set_defaults(func=cmd_whoami)
    sub.add_parser("update", help="fetch the realm's ability index again (it is refreshed by itself when a day old, and after hearth-cli itself changed)").set_defaults(func=cmd_update)

    p = sub.add_parser("profile", help="the realms this box knows: list, use, remove")
    ps = p.add_subparsers(dest="profile_command", metavar="<command>", required=True)
    ps.add_parser("list", help="every profile, the one in use, whether signed in").set_defaults(func=cmd_profile_list)
    q = ps.add_parser("use", help="make one the profile in use")
    q.add_argument("name", metavar="<bd>").completer = argcomplete.completers.ChoicesCompleter(profile_names)
    q.set_defaults(func=cmd_profile_use)
    q = ps.add_parser("remove", help="forget a profile, its tokens and its cached index")
    q.add_argument("name", metavar="<bd>").completer = argcomplete.completers.ChoicesCompleter(profile_names)
    q.set_defaults(func=cmd_profile_remove)

    p = sub.add_parser("2fa", help="the second factor: the authenticator app, the code by mail, recovery codes, trusted browsers")
    ps = p.add_subparsers(dest="twofa_command", metavar="<command>", required=True)
    ps.add_parser("status", help="what is enrolled, the recovery address and its confirmation, recovery codes left, trusted browsers").set_defaults(func=cmd_2fa_status)
    ps.add_parser("enrol", help="enrol an authenticator app: the key, the QR code and the recovery codes, shown once").set_defaults(func=cmd_2fa_enrol)
    q = ps.add_parser("confirm", help="confirm the enrolment with a code the app shows")
    q.add_argument("code", nargs="?", help="the six digits (asked for when left out)")
    q.set_defaults(func=cmd_2fa_confirm)
    ps.add_parser("disable", help="turn the authenticator app off (a current code is asked for); the code by mail, if on, stays").set_defaults(func=cmd_2fa_disable)
    q = ps.add_parser("mail", help="the code by mail: on (the confirmed recovery address becomes a second factor) or off (a current code is asked for)")
    q.add_argument("switch", choices=("on", "off"))
    q.set_defaults(func=cmd_2fa_mail)
    ps.add_parser("send", help="mail a ten-digit code to the recovery address for this session: the code of the next 2fa command or admin step-up").set_defaults(func=cmd_2fa_send)
    ps.add_parser("recovery-codes", help="ten new recovery codes for the authenticator app, shown once (a current code is asked for)").set_defaults(func=cmd_2fa_recovery_codes)
    ps.add_parser("confirm-address", help="mail the recovery address its confirmation link").set_defaults(func=cmd_2fa_confirm_address)
    ps.add_parser("browsers", help="the devices trusted for 30 days: they skip the second factor at sign-in").set_defaults(func=cmd_2fa_browsers)
    q = ps.add_parser("forget", help="forget a trusted browser by its id, or every one with --all")
    q.add_argument("id", nargs="?", help="the browser's id from `2fa browsers`")
    q.add_argument("--all", action="store_true", help="every trusted browser")
    q.set_defaults(func=cmd_2fa_forget)

    # the generated tree, from the cached index of this account; an administrator's has the admin group, a plain account's not
    cmds = abilities.commands(index) if index else []
    # the chat core's module may take over a generated chat group (its `requests` answers on the device and the server)
    owned = getattr(chat_core(), "OWNS", ()) or ()
    cmds = [c for c in cmds if not (len(c.group) >= 2 and c.group[0] == "chat" and c.group[1] in owned)]
    parsers = {(): sub}
    for g in abilities.groups(cmds):
        parent = parsers[g[:-1]]
        p = parent.add_parser(g[-1], help=abilities.group_help(g))
        parsers[g] = p.add_subparsers(dest=f"{'_'.join(g)}_command", metavar="<command>", required=True)
    if ("admin",) in parsers:
        parsers[("admin",)].add_parser("status", help="how long the admin token has left").set_defaults(func=cmd_admin_status)
    # ---- contacts-merge: the built-ins of Merge & fix, where the realm has the abilities (an older hearthd has not)
    ids = {a.get("id") for a in (index or {}).get("abilities") or []}
    if ("contacts",) in parsers and "contacts-merge-all" in ids:
        p = parsers[("contacts",)].add_parser("merge-all", help="merge every pair of a tier (sure by default), after showing them and asking", description="Merge & fix's best effort: every pair of the tier merged in order, the card updated most recently kept each time. The pairs are shown and a yes asked for, unless --yes.")
        p.add_argument("--tier", choices=["sure", "likely"], default="sure", help="sure (the default) or likely; the AI's pairs are never merged in bulk")
        p.add_argument("--yes", action="store_true", help="do not ask")
        p.add_argument("--wait", action="store_true", help="when the server merges in the background (many pairs), follow the run to its end and print the counts")
        p.set_defaults(func=cmd_contacts_merge_all)
    if ("contacts",) in parsers and "contacts-ai-consent" in ids:
        p = parsers[("contacts",)].add_parser("ai-consent", help="the contacts' AI notice: print it and ask to agree; --agree, --withdraw", description="The notice that says what the contacts' AI sends and to whom. Printed, then a yes asked for (--agree skips the question); --withdraw takes the agreement back.")
        g = p.add_mutually_exclusive_group()
        g.add_argument("--agree", action="store_true", help="agree without being asked")
        g.add_argument("--withdraw", action="store_true", help="withdraw the agreement: nothing more is sent")
        p.set_defaults(func=cmd_contacts_ai_consent)
    # ---- end contacts-merge ----
    # BEGIN pim-contacts-identities: ai consent <use>, where the realm has the abilities
    if ("ai",) in parsers and "ai-consent-agree" in ids:
        p = parsers[("ai",)].add_parser("consent", help="one use of the AI: print its notice and ask to agree; --agree, --withdraw",
                                         description="The notice that says what one use of the realm's AI sends and to whom (search, calendar, calendar-auto, contacts). Printed, then a yes asked for (--agree skips the question); --withdraw takes the agreement back.")
        p.add_argument("use", metavar="<use>", help="search, calendar, calendar-auto or contacts")
        g = p.add_mutually_exclusive_group()
        g.add_argument("--agree", action="store_true", help="agree without being asked")
        g.add_argument("--withdraw", action="store_true", help="withdraw the agreement: nothing more is sent")
        p.set_defaults(func=cmd_ai_consent)
    # END pim-contacts-identities
    if ("admin", "domains", "registrars") in parsers and "registrar-add" in ids:
        p = parsers[("admin", "domains", "registrars")].add_parser("add", help="set up a registrar account: the key is asked for at the prompt, never an argument",
                                                                    description="Set up a registrar account (registrar-add): the node that holds the domains vip writes it and checks it. What each type takes: admin domains registrars types. The key is asked for at the prompt (porkbun: the API key, then the secret API key); with no terminal, one line each from standard input.")
        p.add_argument("name", metavar="<name>", help="the account's name in the realm: lower-case letters, digits and dashes")
        p.add_argument("--type", required=True, metavar="<type>", help="namecheap, porkbun or fake")
        p.add_argument("--user", dest="r_user", metavar="<login>", help="namecheap: the login at the registrar")
        p.add_argument("--client-ip", dest="r_client_ip", metavar="<ipv4>", help="namecheap: the IPv4 address the registrar has whitelisted")
        p.add_argument("--sandbox", dest="r_sandbox", action="store_true", help="namecheap: the registrar's sandbox API")
        p.add_argument("--username", dest="r_username", metavar="<user>", help="namecheap: the account's user name where it differs from the login")
        p.add_argument("--state-file", dest="r_state_file", metavar="<path>", help="fake (tests): the JSON file under /var/lib/hearth/")
        p.add_argument("--wait", action="store_true", help="wait (up to two and a half minutes) for the node's words: the account added, the check, what it can do")
        p.set_defaults(func=cmd_registrar_add)
    # the chat's own commands (docs/chat.md "hearth-cli chat"): the extension point for the chat core's binding
    chat_extension(sub, parsers, ids)
    # devices and notifications: this profile's own device unless another is named
    if ("devices",) in parsers and "device-register" in ids:
        p = parsers[("devices",)].add_parser("register", help="make this box (this profile) a device of the account and tie the token to it; hearth-cli login does it by itself",
                                             description="Register this profile's own device (its uuid is derived from a seed this box keeps and the realm's base domain; docs/notifications.md) and tie the token in use to it: removing the device then ends the token.")
        p.add_argument("--name", metavar="<name>", help="a name to suggest for a new device (default: this box's host name); an existing device keeps its name")
        p.set_defaults(func=cmd_devices_register)
    if "notifications-check" in ids:
        if ("notifications",) not in parsers:
            q = sub.add_parser("notifications", help=abilities.group_help(("notifications",)))
            parsers[("notifications",)] = q.add_subparsers(dest="notifications_command", metavar="<command>", required=True)
        p = parsers[("notifications",)].add_parser("check", help="what came for a device after a cursor (this profile's device unless one is named); --wait holds the call until something comes",
                                                   description="The notifications waiting for a device (notifications-check), one line each, and the new cursor: give it back with --after next time. --wait <seconds> (up to 50) holds the call until something comes.")
        p.add_argument("device", nargs="?", metavar="<device-uuid>", help="the device's uuid (default: this profile's own)")
        p.add_argument("--after", metavar="<cursor>", help="the cursor of the last check (default: from the start)")
        p.add_argument("--wait", type=_wait_seconds, metavar="<seconds>", help="hold the call up to this many seconds (0-50) while nothing is there")
        p.add_argument("--limit", type=int, metavar="<n>", help="at most this many (1-500)")
        p.set_defaults(func=cmd_notifications_check)
    if "notification-ack" in ids and ("notifications",) in parsers:
        p = parsers[("notifications",)].add_parser("ack", help="acknowledge a notification for a device (this profile's own unless one is named)")
        p.add_argument("device", nargs="?", metavar="<device-uuid>", help="the device's uuid (default: this profile's own)")
        p.add_argument("uuid", metavar="<uuid>", help="the notification's uuid")
        p.set_defaults(func=cmd_notifications_ack)
    if ("mail",) in parsers and "mail-headers" in ids:
        p = parsers[("mail",)].add_parser("headers", help="print one message's header section as it was received (--json: with headers_list)",
                                           description="The header section of one message, as the mail server stores it: folded lines kept, encoded words as written. Read without marking the message read.")
        p.add_argument("uid", metavar="<uid>", help="the message's UID in the folder")
        p.add_argument("--mailbox", metavar="<value>", help="the folder; INBOX when left out")
        p.set_defaults(func=cmd_mail_headers)
    for c in cmds:
        add_ability_parser(parsers[c.group], c)
    return parser


# ---- main -----------------------------------------------------------------------------------------------------------------------

def pre_scan_profile(argv):
    """-p/--profile before the parser exists: the profile decides which index builds the tree."""
    it = iter(range(len(argv)))
    for i in it:
        a = argv[i]
        if a in ("-p", "--profile") and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith("--profile="):
            return a[len("--profile="):]
        if a.startswith("-p") and len(a) > 2 and not a.startswith("--"):
            return a[2:]
    return os.environ.get("HEARTH_CLI_PROFILE") or store.current_profile()


# ---- hearth-cli chat: the extension point (docs/chat.md "hearth-cli chat") -----------------------------------------------
# The messages are end-to-end encrypted: sending and reading one needs the chat core (hearth-chat-core) on this box, which
# comes as its own package, python3-hearth-chat, with a module hearth_chat_cli. When that module is there, it adds its
# commands to the `chat` group itself:
#
#     hearth_chat_cli.register(chat_subparsers, ids=<the ability ids of this account>, prog="hearth-cli")
#
# each command it adds sets func(args, ctx) like every command here: ctx.session() is the signed-in API session (its
# call() refreshes the token), ctx.profile the realm's base domain; the core keeps its device state under
# ${XDG_DATA_HOME:-~/.local/share}/hearth-chat/<realm>/<account>/ (hearth-chat's). hearth-cli's own commands in the group (settings, lookup, requests, report,
# web-version) are generated from the index as every other. Without the module, the core's commands below are listed
# and each says which package to install.
CHAT_CORE_COMMANDS = (("setup", "make this terminal a chat device (or link it to one of yours)"), ("ls", "your conversations, unread counts"),
                      ("new", "start a conversation with one address or several"), ("send", "send to a conversation"), ("read", "print a conversation's messages"),
                      ("watch", "print messages as they arrive"), ("verify", "a person's safety number"), ("interactive", "the terminal chat"))
CHAT_CORE_PACKAGE = "python3-hearth-chat"


def chat_core():
    """The chat core's module (python3-hearth-chat), or None."""
    try:
        import hearth_chat_cli  # noqa: the chat core's binding, from python3-hearth-chat
    except ImportError:
        return None
    return hearth_chat_cli if hasattr(hearth_chat_cli, "register") else None


def chat_extension(sub, parsers, ids):
    if not any(i.startswith("chat-") for i in ids):
        return None
    if ("chat",) not in parsers:
        p = sub.add_parser("chat", help=abilities.group_help(("chat",)))
        parsers[("chat",)] = p.add_subparsers(dest="chat_command", metavar="<command>", required=True)
    hearth_chat_cli = chat_core()
    if hearth_chat_cli is not None and hasattr(hearth_chat_cli, "register"):
        hearth_chat_cli.register(parsers[("chat",)], ids=set(ids), prog=PROG)
        return hearth_chat_cli
    for name, about in CHAT_CORE_COMMANDS:
        q = parsers[("chat",)].add_parser(name, help=f"{about} (needs the chat core: {CHAT_CORE_PACKAGE})", add_help=False)
        q.add_argument("rest", nargs=argparse.REMAINDER)
        q.set_defaults(func=cmd_chat_core_missing, chat_core_command=name)
    return None


def cmd_chat_core_missing(args, ctx):
    raise UsageError(f"chat {args.chat_core_command}: the messages are end-to-end encrypted and need the chat core on this box: "
                     f"sudo apt install {CHAT_CORE_PACKAGE} (it adds hearth-cli chat setup, ls, new, send, read, watch, verify, interactive)")


def index_for(profile, entry, completing):
    """The profile's cached index -- what the sign-in fetched -- or None before one. A cached index a day old, or one
    another hearth-cli version fetched (a new hearth-cli comes with a new hearthd: its commands show at once), is fetched
    again with the stored token when there is one (never while completing: a tab press must not wait on the network;
    never without a token: the index is the account's own, the server answers it to a bearer alone)."""
    if not profile or not entry:
        return None
    index = store.load_index(profile)
    if index and not completing and store.index_stale(profile, __version__) and store.load_tokens(profile):
        try:
            index = fetch_index(Session(profile, entry["api"], ca=entry.get("ca")))
            store.save_index(profile, index, __version__)
        except ApiError:
            pass
    return index


def emit_error(message, as_json):
    if as_json:
        sys.stderr.write(json.dumps({"error": message}) + "\n")
    else:
        sys.stderr.write(f"{PROG}: {message}\n")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    completing = "_ARGCOMPLETE" in os.environ
    profile = pre_scan_profile(argv)
    entry = store.profile(profile)
    index = index_for(profile, entry, completing)
    parser = build_parser(index, store.profile_names())
    argcomplete.autocomplete(parser)
    args = parser.parse_args(argv)
    ctx = Context(args.profile or profile, store.profile(args.profile) if args.profile else entry, index, args.json)
    try:
        return args.func(args, ctx) or 0
    except KeyboardInterrupt:
        if not args.json:
            sys.stderr.write("\n")
        emit_error("interrupted", args.json)
        return 130
    except ApiError as e:
        message = e.message
        if e.status == 429 and e.headers.get("Retry-After") and "wait" not in message:
            message += f" (wait {e.headers['Retry-After']} seconds)"
        emit_error(message, args.json)
        return 2 if isinstance(e, UsageError) else 1


if __name__ == "__main__":
    sys.exit(main())
