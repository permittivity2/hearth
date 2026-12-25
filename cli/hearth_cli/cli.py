"""hearth-cli: the arguments and the commands.

    hearth-cli [-j] login [--profile <bd>] [--api <url>] [--ca <file>] <email>   sign in (the password is asked for)
    hearth-cli logout | whoami | update                                     sign out; who the token is; refresh the ability index
    hearth-cli profile list | use <bd> | remove <bd>                        the suites this box knows
    hearth-cli admin status                                                 how long the admin token has left
    hearth-cli 2fa status | enrol | confirm [<code>] | disable              the second factor an administrator needs
    hearth-cli <group> <command> [<arguments>] [--<field> <value>] [--body <json>]
                                                                            every ability of the suite, from its index

The groups and commands come from the ability index (hearth_cli/abilities.py) as the account sees it: GET /api/v1
answers a bearer token alone and lists what that account may use -- an administrator's index has the admin
abilities, a plain account's has none -- so the index is fetched right after the sign-in (and by `update`, and by
itself when a day old) and cached per profile; before a sign-in only login, profile and --help work, and the help
says so. -j prints the server's JSON; it goes before the command, as a global option does. Errors are one line
on stderr in the server's words; the exit status is 1 for an error, 2 for a command line that could not be
understood, 130 when interrupted.

A password or a code is read at the prompt, never from an argument; with no terminal (a script) it is read from
standard input, one line.
"""

import argparse
import functools
import getpass
import json
import os
import sys

import argcomplete

from . import __version__, abilities, render, store
from .client import ApiError, Client, Session, NotSignedIn

PROG = "hearth-cli"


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


def ask_code():
    try:
        return read_secret("authenticator code (or a recovery code): ")
    except ApiError:
        return None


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
            self._session = Session(self.profile, self.entry["api"], ca=self.entry.get("ca"), ask_code=ask_code, offers_step_up=self.offers_step_up())
        return self._session

    def emit(self, data):
        render.emit(data, self.json)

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
    if not isinstance(body.get("abilities"), list):
        raise ApiError(0, f"{session.client.api} did not answer an ability index")
    return body


SIGN_IN_FIRST = "sign in first: hearth-cli login <email> (the suite's commands appear once its index is fetched, which needs the token)"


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
    session = Session(profile, api, ca=ca)
    try:
        body = session.sign_in(email, password)
    except ApiError as e:
        if e.status == 429:
            wait = e.headers.get("Retry-After")
            raise ApiError(429, e.message + (f" (wait {wait} seconds)" if wait else "")) from e
        raise
    store.set_profile(profile, api, email, ca)
    fetched = None
    try:
        store.save_index(profile, fetch_index(session))
        fetched = len(store.load_index(profile)["abilities"])
    except ApiError as e:
        fetched = e.message
    roles = body.get("roles") or []
    index_words = f"{fetched} abilities in the tree" if isinstance(fetched, int) else f"the ability index could not be fetched ({fetched}): hearth-cli update"
    ctx.say(f"signed in as {email} on {profile} ({api}); roles: {', '.join(roles) or 'user'}; {index_words}. The token lasts a day and is refreshed by itself.",
            {"ok": True, "email": email, "profile": profile, "api": api, "roles": roles, "scope": body.get("scope"), "abilities": fetched if isinstance(fetched, int) else None})
    return 0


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
    store.save_index(ctx.profile, index)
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


def cmd_2fa_disable(args, ctx):
    code = read_secret("a current authenticator code (or a recovery code): ").strip().replace(" ", "")
    body = {"code": code} if code.isdigit() else {"recovery_code": code}
    _, ans, _ = ctx.session().call("DELETE", "/api/v1/auth/second-factor/totp", json=body)
    ctx.say("the second factor is off", ans)
    return 0


# ---- the generated commands --------------------------------------------------------------------------------------------------

def run_ability(cmd, args, ctx):
    method, path, query, body = abilities.build_call(cmd, args, read_secret)
    _, data, _ = ctx.session().call(method, path, who=cmd.ability.get("who") or "signed-in", json=body or None, params=query or None)
    ctx.emit(data)
    return 0


def _raw_body(text):
    """--body: JSON, @file, or - for standard input."""
    if text == "-":
        text = sys.stdin.read()
    elif text.startswith("@"):
        with open(text[1:]) as f:
            text = f.read()
    try:
        data = json.loads(text)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"--body is not JSON: {e}") from None
    if not isinstance(data, dict):
        raise argparse.ArgumentTypeError("--body must be a JSON object")
    return data


def add_ability_parser(parent, cmd):
    a = cmd.ability
    who = {"anyone": "no token needed", "admin": "an administrator, with the admin token"}.get(a.get("who"), f"a signed-in account ({a.get('scope') or 'read'})")
    p = parent.add_parser(cmd.name, help=a["summary"], description=f"{a['title']}: {a['summary']}\n\n{a['method']} {a['path']} -- {who}.",
                          formatter_class=argparse.RawDescriptionHelpFormatter)
    for rec in cmd.path_param_records:
        p.add_argument(abilities.dest(rec, "a"), metavar=f"<{rec['name']}>", help=rec.get("about") or f"the {rec['name']}")
    for rec in cmd.positionals:
        p.add_argument(abilities.dest(rec, "a"), metavar=f"<{rec['name']}>", help=rec.get("about") or "")
    for rec in cmd.options:
        p.add_argument(abilities.option_name(rec), dest=abilities.dest(rec, "o"), metavar="<value>", help=rec.get("about") or "")
    for rec in cmd.query:
        p.add_argument(abilities.option_name(rec), dest=abilities.dest(rec, "q"), metavar="<value>", help=rec.get("about") or "")
    for rec in cmd.secret_optional:
        p.add_argument(abilities.option_name(rec), dest=abilities.dest(rec, "s"), action="store_true", help=(rec.get("about") or "") + " (asked for at the prompt)")
    if cmd.takes_body:
        p.add_argument("--body", dest="raw_body", type=_raw_body, metavar="<json>", help="a raw JSON body (@file reads one, - standard input); fields given as options are set over it")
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
    """The parser: the built-ins, and the suite's groups and commands from index -- the one cached for the profile after a
    sign-in. None: no index yet (no profile, or not signed in), so only the built-ins, and the help says to sign in."""
    profile_names = profile_names if profile_names is not None else store.profile_names()
    tree = f"The groups and commands come from the suite's ability index as this account sees it (hearthd {index.get('hearthd') or '?'}). " if index else SIGN_IN_FIRST + ". "
    parser = Parser(prog=PROG, description="The command-line client of a Hearth suite's API: every ability of api.<base domain> as a command.",
                    epilog=tree + f"man {PROG} describes every one.")
    parser.hint = None if index else SIGN_IN_FIRST
    parser.add_argument("-j", "--json", action="store_true", help="print the server's JSON answer instead of a table")
    parser.add_argument("-p", "--profile", metavar="<bd>", help="the suite to talk to, by its base domain (default: the profile in use, or HEARTH_CLI_PROFILE)").completer = \
        argcomplete.completers.ChoicesCompleter(profile_names)
    parser.add_argument("--version", action="version", version=f"{PROG} {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>", required=True)

    p = sub.add_parser("login", help="sign in to a suite: the password is asked for, the profile is made", description="Sign in. The password is asked for (never an argument); the tokens go to ~/.config/hearth-cli/tokens/<bd>.json, mode 0600.")
    p.add_argument("email", help="the account's address")
    p.add_argument("-p", "--profile", dest="login_profile", metavar="<bd>", help="the profile's name, the suite's base domain (default: from --api at api.<bd>, else the email's domain)")
    p.add_argument("--api", metavar="<url>", help="the API's address when it is not https://api.<base domain>")
    p.add_argument("--ca", metavar="<file>", help="the suite's CA certificate, for a suite that runs its own CA")
    p.set_defaults(func=cmd_login)
    sub.add_parser("logout", help="sign out: the session ends and the tokens are dropped").set_defaults(func=cmd_logout)
    sub.add_parser("whoami", help="who the token is: account, kind, scope, until when").set_defaults(func=cmd_whoami)
    sub.add_parser("update", help="fetch the suite's ability index again (it is refreshed by itself when a day old)").set_defaults(func=cmd_update)

    p = sub.add_parser("profile", help="the suites this box knows: list, use, remove")
    ps = p.add_subparsers(dest="profile_command", metavar="<command>", required=True)
    ps.add_parser("list", help="every profile, the one in use, whether signed in").set_defaults(func=cmd_profile_list)
    q = ps.add_parser("use", help="make one the profile in use")
    q.add_argument("name", metavar="<bd>").completer = argcomplete.completers.ChoicesCompleter(profile_names)
    q.set_defaults(func=cmd_profile_use)
    q = ps.add_parser("remove", help="forget a profile, its tokens and its cached index")
    q.add_argument("name", metavar="<bd>").completer = argcomplete.completers.ChoicesCompleter(profile_names)
    q.set_defaults(func=cmd_profile_remove)

    p = sub.add_parser("2fa", help="the second factor: status, enrol, confirm, disable")
    ps = p.add_subparsers(dest="twofa_command", metavar="<command>", required=True)
    ps.add_parser("status", help="whether a factor is enrolled, and how many recovery codes are left").set_defaults(func=cmd_2fa_status)
    ps.add_parser("enrol", help="enrol an authenticator app: the key, the QR code and the recovery codes, shown once").set_defaults(func=cmd_2fa_enrol)
    q = ps.add_parser("confirm", help="confirm the enrolment with a code the app shows")
    q.add_argument("code", nargs="?", help="the six digits (asked for when left out)")
    q.set_defaults(func=cmd_2fa_confirm)
    ps.add_parser("disable", help="turn the second factor off (a current code is asked for)").set_defaults(func=cmd_2fa_disable)

    # the generated tree, from the cached index of this account; an administrator's has the admin group, a plain account's not
    cmds = abilities.commands(index) if index else []
    parsers = {(): sub}
    for g in abilities.groups(cmds):
        parent = parsers[g[:-1]]
        p = parent.add_parser(g[-1], help=abilities.group_help(g))
        parsers[g] = p.add_subparsers(dest=f"{'_'.join(g)}_command", metavar="<command>", required=True)
    if ("admin",) in parsers:
        parsers[("admin",)].add_parser("status", help="how long the admin token has left").set_defaults(func=cmd_admin_status)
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


def index_for(profile, entry, completing):
    """The profile's cached index -- what the sign-in fetched -- or None before one. A cached index a day old is fetched
    again with the stored token when there is one (never while completing: a tab press must not wait on the network;
    never without a token: the index is the account's own, the server answers it to a bearer alone)."""
    if not profile or not entry:
        return None
    index = store.load_index(profile)
    age = store.index_age(profile)
    if index and not completing and (age is None or age > store.INDEX_MAX_AGE) and store.load_tokens(profile):
        try:
            index = fetch_index(Session(profile, entry["api"], ca=entry.get("ca")))
            store.save_index(profile, index)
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
        return 1


if __name__ == "__main__":
    sys.exit(main())
