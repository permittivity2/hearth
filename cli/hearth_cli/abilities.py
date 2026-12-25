"""From the ability index to a command tree: the framework.

`GET https://api.<bd>/api/v1` lists every ability of the suite as {id, title, method, path, who, scope, summary,
params}. Each becomes one subcommand here, placed in a group: `hearth-cli blocks add deals@you.example.com` is the
ability `block-address`, `hearth-cli admin fleet show` is `fleet`. NAMES below says where the ids that would read
badly as commands go; an id it does not know is placed by its path (the first word, or the first two under admin)
and named by what is left of the id once the group's word is taken out -- so an ability a newer hearthd adds shows
up here without a change to hearth-cli. That is the point of building the tree from the index.

A path placeholder ({address}) is a positional argument; a required body field is one too (block-address's
`address`); the other body fields and the query parameters are `--name value` options; a field that holds a
password is asked for at the prompt, never taken from the command line. `--body` sends a raw JSON body for a
case the options cannot express.

The index comes from the profile's cache (store.load_index): what the sign-in fetched with the account's token --
GET /api/v1 answers a bearer alone and lists the abilities that account may use, so a plain account's tree has no
admin group and an administrator's has. The copy the package ships (cli/abilities.json in the repo,
/usr/share/hearth-cli/abilities.json installed, kept equal to the server's registry by t/64-cli-abilities.t) is
for the man page, built from it at build time, and for the parameters of a record an older hearthd lists without
them; it never builds the tree at run time, so nobody sees a command their account has not.
"""

import json
import re
from pathlib import Path

INSTALLED_INDEX = Path("/usr/share/hearth-cli/abilities.json")
REPO_INDEX = Path(__file__).resolve().parent.parent / "abilities.json"

# Where an id goes: the group words then the command. None: a built-in command of hearth-cli covers it (login,
# logout, whoami), so it is not generated.
NAMES = {
    "sign-in": None, "refresh-token": None, "sign-out": None, "check-token": None,
    "change-password": ("password", "change"),
    "list-sessions": ("sessions", "list"), "end-session": ("sessions", "end"), "sign-out-other-sessions": ("sessions", "end-others"),
    "list-tokens": ("tokens", "list"), "create-token": ("tokens", "create"), "revoke-token": ("tokens", "revoke"),
    "accept-invitation": ("invitation", "accept"),
    "account": ("account", "show"), "set-account": ("account", "set"), "activity": ("account", "activity"),
    "my-addresses": ("addresses", "list"),
    "blocked-list": ("blocks", "list"), "block-address": ("blocks", "add"), "unblock-address": ("blocks", "remove"),
    "block-link": ("footer", "show"), "set-block-link": ("footer", "set"),
    "list-accounts": ("admin", "accounts", "list"), "show-account": ("admin", "accounts", "show"), "invite": ("admin", "accounts", "invite"),
    "set-status": ("admin", "accounts", "status"), "set-password": ("admin", "accounts", "password"),
    "grant-role": ("admin", "accounts", "grant-role"), "revoke-role": ("admin", "accounts", "revoke-role"),
    "set-limits": ("admin", "accounts", "limits"), "delete-account": ("admin", "accounts", "delete"),
    "fleet": ("admin", "fleet", "show"), "fleet-node": ("admin", "fleet", "node"), "fleet-problems": ("admin", "fleet", "problems"),
    "fleet-features": ("admin", "fleet", "features"), "fleet-certificates": ("admin", "fleet", "certificates"),
    "fleet-backups": ("admin", "fleet", "backups"), "fleet-mail": ("admin", "fleet", "mail"), "fleet-upgrades": ("admin", "fleet", "upgrades"),
    "list-requests": ("admin", "requests", "list"), "add-request": ("admin", "requests", "add"), "cancel-request": ("admin", "requests", "cancel"),
    "admin-activity": ("admin", "activity"),
}

# abilities whose paths start with these are built-ins of their own (2fa ..., the admin step-up): not generated
HIDDEN_PREFIXES = ("/api/v1/auth/second-factor", "/api/v1/auth/admin-token")

GROUP_HELP = {
    ("account",): "your account: show it, change it, its activity",
    ("addresses",): "your own domain and the masked addresses mail has come to",
    ("blocks",): "the addresses of yours that refuse mail",
    ("footer",): "the footer in your incoming mail: the block link and the reply line",
    ("sessions",): "where you are signed in",
    ("tokens",): "your personal API tokens (for a script or an app)",
    ("password",): "your password",
    ("invitation",): "an invitation or reset link",
    ("admin",): "the administrator's abilities (they run on the one-hour admin token)",
    ("admin", "accounts"): "the accounts: find, show, invite, status, password, roles, limits, delete",
    ("admin", "fleet"): "the fleet: the overview, one node, problems, features, certificates, backups, mail, versions",
    ("admin", "requests"): "the requests the admin page's buttons make: list, add, cancel",
}

METHOD_WORD = {"GET": "show", "POST": "add", "PUT": "set", "PATCH": "set", "DELETE": "remove"}
SECRET_PROMPTS = {"password": "password", "current": "current password", "new": "new password"}


def shipped_index():
    """The copy of the index the package carries (installed, else the repo's), {"version", "abilities"}."""
    for path in (INSTALLED_INDEX, REPO_INDEX):
        try:
            with open(path) as f:
                return json.load(f)
        except (OSError, ValueError):
            continue
    return {"version": "v1", "abilities": []}


def with_shipped_params(index):
    """An index from a hearthd before the records carried `params` (0.92 and earlier) gets them from the shipped copy,
    record by record where the id and the path agree: the tree then has its arguments and options against such a
    server too. A record the shipped copy does not know keeps an empty list; its path placeholders are still
    arguments. The index is changed in place and answered."""
    if all("params" in a for a in index.get("abilities") or []):
        return index
    shipped = {(a["id"], a["path"]): a.get("params") or [] for a in shipped_index().get("abilities") or []}
    for a in index.get("abilities") or []:
        if "params" not in a:
            a["params"] = list(shipped.get((a["id"], a["path"]), []))
    return index


def placeholders(path):
    """The names in braces along the path, in order."""
    return re.findall(r"\{([A-Za-z_]\w*)\}", path)


def is_secret(param):
    """A field that holds a password is asked for at the prompt (Hearth's reference keeps the same rule for its examples)."""
    text = f"{param.get('name', '')} {param.get('about') or ''}".lower()
    return "password" in text


def _variants(word):
    out = {word}
    if word.endswith("ies"):
        out.add(word[:-3] + "y")
    if word.endswith("es"):
        out.add(word[:-2])
    if word.endswith("s"):
        out.add(word[:-1])
    else:
        out.add(word + "s")
    return out


def fallback_words(ability):
    """Where an id NAMES does not know goes: the path's first word (the first two under admin) as the group, the id
    minus the group's word as the command, the method's word when nothing is left."""
    segs = [s for s in ability["path"].removeprefix("/api/v1").strip("/").split("/") if s and not s.startswith("{")]
    if not segs:
        segs = ["other"]
    group = segs[:2] if segs[0] == "admin" and len(segs) > 1 else segs[:1]
    drop = set()
    for g in group:
        drop |= _variants(g)
    rest = [w for w in ability["id"].split("-") if w not in drop]
    command = "-".join(rest) if rest else METHOD_WORD.get(ability["method"], "run")
    return tuple(group) + (command,)


class Command:
    """One generated subcommand: its words in the tree and what the call is made of."""

    def __init__(self, words, ability):
        self.words = tuple(words)
        self.ability = ability
        params = ability.get("params") or []
        self.path_params = placeholders(ability["path"])
        by_name = {p["name"]: p for p in params}
        self.path_param_records = [by_name.get(n, {"name": n, "in": "path", "required": True}) for n in self.path_params]
        body = [p for p in params if p.get("in") == "body"]
        self.secret_required = [p for p in body if is_secret(p) and p.get("required")]
        self.secret_optional = [p for p in body if is_secret(p) and not p.get("required")]
        self.positionals = [p for p in body if not is_secret(p) and p.get("required")]
        self.options = [p for p in body if not is_secret(p) and not p.get("required")]
        self.query = [p for p in params if p.get("in") == "query"]
        # --body makes sense where a body can go: any POST, PUT or PATCH, and a DELETE whose record names body fields
        self.takes_body = ability["method"] in ("POST", "PUT", "PATCH") or (ability["method"] == "DELETE" and bool(body))

    @property
    def group(self):
        return self.words[:-1]

    @property
    def name(self):
        return self.words[-1]

    def usage_words(self):
        """The command as the man page and the help show it: words, positionals, options."""
        parts = list(self.words)
        parts += [f"<{n}>" for n in self.path_params]
        parts += [f"<{p['name']}>" for p in self.positionals]
        parts += [f"[{option_name(p)} <value>]" for p in self.options + self.query]
        parts += [f"[{option_name(p)}]" for p in self.secret_optional]
        return " ".join(parts)


def option_name(param):
    return "--" + param["name"].replace("_", "-")


def dest(param, kind):
    """The argparse destination: prefixed, so a field named `json` or `profile` cannot collide with a global option."""
    return f"{kind}_{param['name']}"


def commands(index):
    """The generated commands of an index, in the index's order. Two ids that would land on the same words: the second
    keeps its id as the command, so both stay reachable."""
    out, seen = [], set()
    for ability in with_shipped_params(index).get("abilities") or []:
        if ability["id"] in NAMES and NAMES[ability["id"]] is None:
            continue
        if ability["path"].startswith(HIDDEN_PREFIXES):
            continue
        words = NAMES.get(ability["id"]) or fallback_words(ability)
        if words in seen:
            words = words[:-1] + (ability["id"],)
        seen.add(words)
        out.append(Command(words, ability))
    return out


def groups(cmds):
    """Every group tuple the commands need, parents first, in order of first use."""
    out = []
    for c in cmds:
        for i in range(1, len(c.words)):
            g = c.words[:i]
            if g not in out:
                out.append(g)
    return out


def group_help(words):
    return GROUP_HELP.get(tuple(words)) or f"the {words[-1]} abilities"


def convert(value, param):
    """A value typed on the command line as the JSON the body wants: true/false (and on/off, yes/no where the field is
    said to take true or false) as booleans, null as null, a whole number as a number, anything else as it is."""
    if value is None:
        return None
    low = value.strip().lower()
    about = (param.get("about") or "").lower()
    if low in ("true", "false"):
        return low == "true"
    if low in ("on", "yes", "off", "no") and ("true" in about or "false" in about):
        return low in ("on", "yes")
    if low == "null":
        return None
    if re.fullmatch(r"-?\d+", low):
        return int(low)
    return value


def build_call(cmd, args, read_secret):
    """(method, path, query, body) for a parsed command line. read_secret(prompt) asks for a password field."""
    path = cmd.ability["path"]
    for name in cmd.path_params:
        value = getattr(args, dest({"name": name}, "a"))
        path = path.replace("{" + name + "}", str(value))
    query = {}
    for p in cmd.query:
        value = getattr(args, dest(p, "q"), None)
        if value is not None:
            query[p["name"]] = value
    body = {}
    raw = getattr(args, "raw_body", None)
    if raw:
        body.update(raw)
    for p in cmd.positionals:
        body[p["name"]] = convert(getattr(args, dest(p, "a")), p)
    for p in cmd.options:
        value = getattr(args, dest(p, "o"), None)
        if value is not None:
            body[p["name"]] = convert(value, p)
    for p in cmd.secret_required:
        body[p["name"]] = read_secret(f"{SECRET_PROMPTS.get(p['name'], p['name'])}: ")
    for p in cmd.secret_optional:
        if getattr(args, dest(p, "s"), False):
            body[p["name"]] = read_secret(f"{SECRET_PROMPTS.get(p['name'], p['name'])}: ")
    return cmd.ability["method"], path, query, body
