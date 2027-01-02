#!/usr/bin/python3
"""Writes hearth-cli(1) as roff, from the parser and the copy of the ability index the package ships
(cli/abilities.json), so every group and command of the tree is in the man page the day it is built -- t/64 keeps
that copy equal to the server's. Run from the repo root by debian/rules:

    PYTHONPATH=cli python3 cli/mkman.py --version 0.93.0 > debian/hearth-cli.1

and by the tests, which read the output as text."""

import argparse
import json
import datetime
import sys

from hearth_cli import abilities


def esc(text):
    """Roff: a backslash doubled, a hyphen as a minus sign, a line that would start a request made plain."""
    text = str(text).replace("\\", "\\\\").replace("-", "\\-")
    if text.startswith((".", "'")):
        text = "\\&" + text
    return text


def section(title):
    return f".SH {esc(title)}\n"


def para(text):
    return esc(text) + "\n.PP\n"


def item(term, body):
    return f".TP\n{term}\n{esc(body)}\n"


def bold(text):
    return f"\\fB{esc(text)}\\fR"


def italic(text):
    return f"\\fI{esc(text)}\\fR"


WHO = {"anyone": "no token needed", "admin": "an administrator, with the admin token"}


def command_entry(cmd):
    a = cmd.ability
    words = " ".join(cmd.words)
    args = " ".join([f"<{n}>" for n in cmd.path_params] + [abilities.positional_usage(p) for p in cmd.positionals])
    term = bold(f"hearth-cli {words}") + (" " + italic(args) if args else "")
    opts = [(abilities.option_name(p) + ("" if p.get("flag") else " <value>"), (p.get("about") or "") + (" Required." if p.get("required") and not p.get("flag") else "") + (" Several: repeat the option." if p.get("list") else "")
             + (" @file reads a file, - standard input." if abilities.is_text(p) else "")) for p in cmd.options]
    opts += [(abilities.option_name(p), (p.get("about") or "") + " Asked for at the prompt.") for p in cmd.secret_optional]
    opts += [("--" + x[0] + (f" <{x[2]}>" if len(x) > 2 else ""), x[1]) for x in cmd.extras]
    who = WHO.get(a.get("who"), f"a signed-in account, scope {a.get('scope') or 'read'}")
    text = f".TP\n{term}\n{esc(a['title'])}: {esc(a['summary'])} ({esc(a['method'])} {esc(a['path'])}; {esc(who)}.)\n"
    for p in cmd.path_param_records + cmd.positionals:
        about = p.get("about") or ("the local file (.ics, .ical or .zip), streamed up" if cmd.one_file else "local files and folders; a folder goes up whole, with its path" if cmd.multipart else "")
        if abilities.is_text(p):
            about += " @file reads a file, - standard input."
        if about:
            text += f".RS\n{italic('<' + p['name'] + '>')}: {esc(about.strip())}\n.RE\n"
    for name, about in opts:
        text += f".RS\n{bold(name)}: {esc(about.strip())}\n.RE\n"
    for p in cmd.secret_required:
        text += f".RS\nThe {esc(abilities.SECRET_PROMPTS.get(p['name'], p['name']))} is asked for at the prompt.\n.RE\n"
    if cmd.takes_body:
        if cmd.raw_body_option:
            text += ".RS\n" + bold("--body <json>") + ": a raw JSON body (@file reads one, \\- standard input); fields given as options are set over it.\n.RE\n"
        text += ".RS\n" + bold("--body-file <path>") + ": a raw JSON body from a file; fields given as options are set over it.\n.RE\n"
    if cmd.bytes:
        text += ".RS\n" + bold("-o <file>") + ": where to save the file (default: the name the server gives, in the current directory; \\- for standard output).\n.RE\n"
    return text


def repo_index():
    """The index beside this script (cli/abilities.json): what the man page describes is the hearthd this tree was built from,
    never the hearth-cli a developer's box happens to have installed (abilities.shipped_index() prefers the installed copy)."""
    path = abilities.REPO_INDEX
    if path.is_file():
        with open(path) as f:
            return json.load(f)
    return abilities.shipped_index()


def manpage(version, index=None):
    index = index or repo_index()
    cmds = abilities.commands(index)
    today = datetime.date.today().isoformat()
    out = f'.TH HEARTH\\-CLI 1 "{today}" "hearth\\-cli {esc(version)}" "User Commands"\n'
    out += section("NAME") + "hearth\\-cli \\- the command\\-line client of a Hearth realm's API\n"
    out += section("SYNOPSIS")
    out += ".B hearth\\-cli\n[\\fB\\-j\\fR] [\\fB\\-p\\fR \\fI<bd>\\fR] \\fIcommand\\fR [\\fIarguments\\fR]\n.br\n"
    out += ".B hearth\\-cli login\n[\\fB\\-\\-profile\\fR \\fI<bd>\\fR] [\\fB\\-\\-api\\fR \\fI<url>\\fR] [\\fB\\-\\-ca\\fR \\fI<file>\\fR] \\fI<email>\\fR\n.br\n"
    out += ".B hearth\\-cli\n\\fBlogout\\fR | \\fBwhoami\\fR | \\fBupdate\\fR | \\fBprofile\\fR \\fIlist\\fR|\\fIuse\\fR|\\fIremove\\fR | \\fBadmin status\\fR | \\fB2fa\\fR \\fIstatus\\fR|\\fIenrol\\fR|\\fIconfirm\\fR|\\fIdisable\\fR | \\fBcontacts merge-all\\fR | \\fBcontacts ai-consent\\fR | \\fBdevices register\\fR | \\fBnotifications\\fR \\fIcheck\\fR|\\fIack\\fR\n.br\n"
    out += ".B hearth\\-cli\n\\fI<group>\\fR \\fI<command>\\fR [\\fI<arguments>\\fR] [\\fB\\-\\-\\fR\\fI<field>\\fR \\fI<value>\\fR ...] [\\fB\\-\\-body\\fR \\fI<json>\\fR] [\\fB\\-\\-body\\-file\\fR \\fI<path>\\fR] [\\fB\\-o\\fR \\fI<file>\\fR]\n"
    out += section("DESCRIPTION")
    out += para("hearth-cli talks to the API of a Hearth realm, https://api.<base domain>/api/v1: what a script or a person at a terminal does instead of a browser page. "
                "Sign in once; from then on every ability the realm offers is a command, grouped by what it is about (account, blocks, sessions, drive, notes, mail, "
                "admin fleet ...), with a table by default and the server's JSON with -j.")
    out += para("The command tree is not written by hand. The realm's index, GET /api/v1, lists every ability the signed-in account may use with its "
                "method, path, who may call it and its parameters -- an administrator's index has the admin abilities, a plain account's has none, and the "
                "server answers it to a token alone; hearth-cli fetches it right after the sign-in (and on hearth-cli update, and by itself when a day old), "
                "caches it per profile and turns each ability into a subcommand: a placeholder in the path ({address}) is an argument, a required body field "
                "is one too, the other fields and the query parameters are --name value options, a password is asked for at the prompt. So an ability a newer "
                "hearthd adds appears without a new hearth-cli, and before a sign-in only login, profile and --help are there. The sections below list every "
                "ability the hearthd this package was built from has; an account's own tree holds the ones it may use.")
    out += para("Files and prose. An ability whose answer is a file -- a download from the drive (drive get), a zip of several items (drive zip), an "
                "attachment of a message (mail attachment), the export of the notes -- is saved to a file: -o <path> says where, else the name the server "
                "gives goes in the current directory (never over a file that is there), and -o - writes the bytes to standard output for a pipe; one line "
                "says what was saved and how big it is. drive put <file or folder>... streams local files up as multipart, a folder whole with its files "
                "under their paths, in requests of at most 48 MB of files. A field of prose (mail send --text, notes new --body) takes @file for a "
                "file's contents or - for standard input in place of the words. A field that takes several values is repeated (mail send --to a@example.com "
                "--to b@example.com) or, as an argument, listed (drive mv <paths>... <to>). --body <json> sends a raw JSON body where the options cannot "
                "say it (@file reads one, - standard input), --body-file <path> reads one from a file; a field given as an option is set over it.")
    out += section("OPTIONS")
    out += item(bold("-j") + ", " + bold("--json"), "Print the answer as the server sent it, JSON, pretty, nothing else: for jq or another program. A global option: it goes before the command.")
    out += item(bold("-p") + ", " + bold("--profile") + ", " + bold("--realm") + " " + italic("<bd>"), "The realm to talk to, by its base domain (--realm and --profile are one option). Default: the profile in use (hearth-cli profile use), or HEARTH_CLI_PROFILE.")
    out += item(bold("--version"), "Which hearth-cli this is.")
    out += section("PROFILES")
    out += para("A profile is one realm, named after its base domain (example.com), and holds the API's address, the account's email and, for a realm that runs "
                "its own CA, the CA file given at login. hearth-cli login makes the profile and makes it the one in use; several realms or several accounts of "
                "one realm are several profiles, switched with hearth-cli profile use, or for one command with -p. Nothing is guessed: with no profile in use "
                "a command says so.")
    out += section("LOGIN AND TOKENS")
    out += para("hearth-cli login <email> asks for the password (never an argument: a command line is visible to every process and kept by the shell's history; "
                "with no terminal the password is read from standard input, one line, so a script feeds it from a file of mode 0600) and sends it as HTTP Basic to "
                "POST /api/v1/auth/login. The answer, a sign-in token good for a day and a refresh token good for the session, goes to "
                "~/.config/hearth-cli/tokens/<bd>.json, mode 0600, and is never printed. When a call answers 401 the token is refreshed once, through "
                "POST /api/v1/auth/refresh, and the call sent again; a refresh token that is dead ends with 'signed out: hearth-cli login'. "
                "hearth-cli logout ends the session on the server and drops the tokens; hearth-cli whoami shows what the token is.")
    out += section("THE SECOND FACTOR")
    out += para("An account with a second factor -- an authenticator app, or a code mailed to its confirmed recovery address -- is asked for it at sign-in, "
                "before any token is handed out, unless this device was trusted: hearth-cli login asks 'authenticator code' (a recovery code works too; the "
                "word mail has a ten-digit code and an approve link mailed to the recovery address, as --mail does from the start), and the mailed code is typed, "
                "or an empty line waits for the mail's Approve button. --trust asks the server to trust this device for 30 days: the token comes back once, is "
                "kept in ~/.config/hearth-cli/tokens/<bd>.browser.json (mode 0600, left alone by logout) and sent with the next sign-ins, which then skip the factor; "
                "the account page lists the device under Trusted browsers, and hearth-cli 2fa browsers and 2fa forget do the same.")
    out += section("THE ADMIN STEP-UP")
    out += para("The administrator's abilities (the admin group) run on an admin token that lives one hour: POST /api/v1/auth/admin-token with the sign-in token "
                "and a code from the authenticator app (or a recovery code, or a mailed code). When an admin command finds no admin token, or one past its hour, it asks "
                "'authenticator code:' and steps up, then runs; the word mail has a code mailed to the recovery address instead (the code is typed, or an empty line "
                "waits for the mail's Approve button). The admin token is kept beside the others and used until it runs out; a trusted device never skips the step-up. "
                "hearth-cli admin status says how long it has left. An administrator without a second factor is told to enrol one: hearth-cli 2fa enrol prints the key and the QR code "
                "(with python3-qrcode) and the ten recovery codes, shown once; hearth-cli 2fa confirm <code> turns it on; hearth-cli 2fa mail on turns the code by mail on "
                "once the recovery address is confirmed (2fa confirm-address mails the link). "
                "Against a server whose index has no /auth/admin-token (a hearthd before the second factor), an admin command is sent with the sign-in token "
                "and the server's answer is relayed as it is.")
    out += section("COMMANDS")
    out += item(bold("hearth-cli login") + " [" + bold("--profile") + " " + italic("<bd>") + "] [" + bold("--api") + " " + italic("<url>") + "] [" + bold("--ca") + " " + italic("<file>") + "] [" + bold("--mail") + "] [" + bold("--trust") + "] " + italic("<email>"),
                "Sign in. --profile (or --realm) names the profile (the realm's base domain; else it is taken from an --api at api.<bd>, else from the email's domain); --api when the API is not at https://api.<base domain>; --ca the realm's CA certificate when it runs its own CA; --mail has the second factor's code mailed to the recovery address; --trust keeps this device trusted for 30 days.")
    out += item(bold("hearth-cli logout"), "Sign out: the session ends, this box's tokens go.")
    out += item(bold("hearth-cli whoami"), "Who the token is: account, kind, scope, until when (GET /api/v1/auth/introspect).")
    out += item(bold("hearth-cli update"), "Fetch the realm's ability index again. It is fetched by itself when the cached one is a day old.")
    out += item(bold("hearth-cli profile list"), "Every profile: API, email, the one in use, whether signed in, the admin token's minutes.")
    out += item(bold("hearth-cli profile use") + " " + italic("<bd>"), "Make a profile the one in use.")
    out += item(bold("hearth-cli profile remove") + " " + italic("<bd>"), "Forget a profile, its tokens and its cached index.")
    out += item(bold("hearth-cli admin status"), "How long the admin token has left, or that the next admin command will ask for a code.")
    out += item(bold("hearth-cli 2fa status"), "Whether a second factor is enrolled and how many recovery codes are left.")
    out += item(bold("hearth-cli 2fa enrol"), "Enrol an authenticator app: the key, the otpauth URI, a QR code when python3-qrcode is installed, the recovery codes (shown once).")
    out += item(bold("hearth-cli 2fa confirm") + " [" + italic("<code>") + "]", "Confirm the enrolment with a code the app shows (asked for when left out).")
    out += item(bold("hearth-cli 2fa disable"), "Turn the authenticator app off; a current code is asked for. The code by mail, if on, stays.")
    out += item(bold("hearth-cli 2fa mail") + " " + italic("on") + "|" + italic("off"), "The code by mail: on makes a code mailed to the confirmed recovery address (outside the realm) a second factor, alone or beside the app; off takes a current code.")
    out += item(bold("hearth-cli 2fa send"), "Mail a ten-digit code to the recovery address for this session: it is the current code of the next 2fa command or admin step-up for ten minutes. Three an hour.")
    out += item(bold("hearth-cli 2fa recovery-codes"), "Ten new recovery codes for the authenticator app, shown once; the earlier ones are void. A current code is asked for.")
    out += item(bold("hearth-cli 2fa confirm-address"), "Mail the recovery address its confirmation link (it works once, for a day).")
    out += item(bold("hearth-cli 2fa browsers"), "The devices trusted for 30 days, this one marked: they skip the second factor at sign-in, never the admin step-up.")
    out += item(bold("hearth-cli 2fa forget") + " " + italic("<id>") + " | " + bold("--all"), "Forget one trusted browser (its id from 2fa browsers), or every one.")
    # ---- contacts-merge ----
    out += item(bold("hearth-cli contacts merge-all") + " [" + bold("--tier") + " " + italic("sure|likely") + "] [" + bold("--yes") + "]", "Merge & fix's best effort: every pair of the tier (sure by default) merged in order, the older card kept each time; the pairs are shown and a yes asked for unless --yes. The AI's pairs are never merged in bulk.")
    out += item(bold("hearth-cli contacts ai-consent") + " [" + bold("--agree") + "|" + bold("--withdraw") + "]", "The contacts' AI notice (what Merge & fix's Ask the AI sends, and to whom): printed, then a yes asked for; --agree skips the question, --withdraw takes the agreement back.")
    # ---- end contacts-merge ----
    # devices and notifications (docs/notifications.md): this profile's own device by itself
    out += item(bold("hearth-cli devices register") + " [" + bold("--name") + " " + italic("<name>") + "]", "Make this box (this profile) a device of the account and tie the token in use to it; hearth-cli login does it by itself. The device's uuid is HMAC-SHA256 of a random seed kept in ~/.config/hearth-cli/device-seed (mode 0600) with the realm's base domain, kept in the profile: two realms see unrelated uuids.")
    out += item(bold("hearth-cli notifications check") + " [" + italic("<device-uuid>") + "] [" + bold("--after") + " " + italic("<cursor>") + "] [" + bold("--wait") + " " + italic("<seconds>") + "]", "The notifications waiting for a device (this profile's own when none is named), one line each, and the new cursor to give back with --after next time; --wait (up to 50) holds the call until something comes.")
    out += item(bold("hearth-cli notifications ack") + " [" + italic("<device-uuid>") + "] " + italic("<uuid>"), "Acknowledge a notification for a device (this profile's own when none is named).")
    # the chat core's commands (python3-hearth-chat), when its module is beside this one
    try:
        import hearth_chat_cli
        chat = hearth_chat_cli.man_entries()
    except ImportError:
        chat = []
    if chat:
        out += section("CHAT")
        out += para(hearth_chat_cli.ALPHA_NOTICE + " The chat commands come with the package python3-hearth-chat and drive hearth-chat(1) (package "
                    "hearth-chat), where all of the crypto is: messages are end-to-end encrypted, the realm's server only ever holds ciphertext, and this "
                    "terminal keeps them in a store under ${XDG_DATA_HOME:-~/.local/share}/hearth-chat/<realm>/<account>/ that is locked by a device key, "
                    "made by setup and kept in the desktop keyring (secret-tool) or, on a machine without one, in a 0600 file beside the store "
                    "(which protects against little beyond file permissions; hearth-chat says so once). Nothing is typed to set chat up or to open it, and there "
                    "is no lock. The API token reaches hearth-chat over a pipe; hearth-cli never sees the device key. If the realm resets chat, or the store here is "
                    "from the alpha, the chats here are erased and you run setup again; if this terminal's key is gone (another home directory, a cleared keyring) "
                    "and you have no other device, start-again erases the chats here. message text is an argument of send only "
                    "when you type it so, and goes to hearth-chat on standard input. "
                    "HEARTH_CHAT_NO_ALPHA_NOTICE=1 silences the one-line notice.")
        for usage, about in chat:
            out += item(bold(usage), about)
    # the abilities that are a command of their own at the top of the tree (search)
    for c in cmds:
        if c.group == ():
            out += command_entry(c)
    for g in abilities.groups(cmds):
        here = [c for c in cmds if c.group == g]
        if not here:
            continue
        out += section(" ".join(g).upper())
        out += para(abilities.group_help(g)[0].upper() + abilities.group_help(g)[1:] + ".")
        for c in here:
            out += command_entry(c)
    out += section("OUTPUT")
    out += para("A list comes as a table, one row per item, the envelope's other numbers (total ...) underneath -- a list of messages shows uid, date, from "
                "and subject, a list of files name, size and kind (-j has every field); a single thing as its facts, one per line, nested ones as "
                "limits.mail.limit_mb, a text of several lines (a note's body, a message's text) last as a block; yes and no for true and false, - for null, "
                "a size as 1.2 MB. A file answer is saved and one line says 'saved <name> (<size>)'. -j prints the JSON answer as it came (for a saved "
                "file: {\"saved\", \"bytes\", \"content_type\"}). An error is one line on standard error in the server's words (with -j, {\"error\": ...}).")
    out += section("FILES")
    out += item(italic("~/.config/hearth-cli/config.yml"), "The profile in use and one entry per realm: api, email, ca. Mode 0600.")
    out += item(italic("~/.config/hearth-cli/tokens/<bd>.json"), "The profile's tokens: token, refresh_token, expires_at, admin_token, admin_expires_at. Mode 0600.")
    out += item(italic("~/.config/hearth-cli/tokens/<bd>.browser.json"), "The trusted-device token a sign-in with --trust answered, and until when. Mode 0600; logout leaves it, 2fa forget --all and profile remove drop it.")
    out += item(italic("~/.cache/hearth-cli/<bd>.json"), "The realm's ability index and when it was fetched.")
    out += item(italic("/usr/share/hearth-cli/abilities.json"), "The copy of the server's full index this package was built from: this page is generated from it, and a record an older hearthd lists without its parameters takes them from here. It never builds the tree: that is the account's own index.")
    out += item(italic("/usr/share/bash-completion/completions/hearth-cli"), "Tab completion of profiles, groups, commands and options (argcomplete).")
    out += section("ENVIRONMENT")
    out += item(bold("HEARTH_CLI_PROFILE"), "The profile to use when -p is not given.")
    out += item(bold("HEARTH_CLI_CONFIG"), "Another configuration directory in place of ~/.config/hearth-cli.")
    out += item(bold("XDG_CACHE_HOME"), "Where the cache lives, as for every program (default ~/.cache).")
    out += section("EXIT STATUS")
    out += item("0", "Done.")
    out += item("1", "An error: the server refused, could not be reached, or something here was wrong; the line on standard error says what. An upload that skipped a file ends with 1 too, after the line that says which.")
    out += item("2", "The command line could not be understood.")
    out += item("130", "Interrupted.")
    out += section("EXAMPLES")
    out += ".nf\n"
    for line in ("hearth-cli login you@example.com", "hearth-cli whoami", "hearth-cli account show", "hearth-cli blocks add deals@you.example.com",
                 "hearth-cli blocks remove deals@you.example.com", "hearth-cli -j sessions list | jq -r '.items[] | .client'", "hearth-cli tokens create \"laptop script\" --scope read --expires-days 90",
                 "hearth-cli drive ls Photos", "hearth-cli drive put --dir Photos ./a.jpg ./b.jpg", "hearth-cli drive put ./Trip", "hearth-cli drive get Photos/a.jpg -o /tmp/a.jpg",
                 "hearth-cli drive zip Photos Documents/plan.md -o bundle.zip", "hearth-cli drive mv Photos/a.jpg Photos/b.jpg Archive",
                 "hearth-cli notes new \"Shopping\" --body @list.md", "hearth-cli notes ls --notebook Home", "hearth-cli notes export -o - | jq length",
                 "hearth-cli search garden plans", "hearth-cli mail ls", "hearth-cli mail read 4123", "hearth-cli mail attachment 4123 1",
                 "hearth-cli mail send --to ann@example.com --subject \"The plan\" --text @plan.txt",
                 "hearth-cli admin accounts list --q ann", "hearth-cli admin fleet show", "hearth-cli admin requests add backup.run --node node-a",
                 "hearth-cli login --api https://api.example.com --ca /etc/hearth/ca/ca.crt you@example.com", "hearth-cli -p other.example.com account show"):
        out += esc(line) + "\n"
    out += ".fi\n"
    out += section("SEE ALSO")
    out += para("hearth(8). The realm's own reference of every ability, with a cURL and a Perl example each, is served behind the login at https://api.<base domain>/ "
                "and on the account page's API section.")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="write hearth-cli(1) as roff on standard output")
    ap.add_argument("--version", default="0.0.0")
    args = ap.parse_args(argv)
    sys.stdout.write(manpage(args.version))
    return 0


if __name__ == "__main__":
    sys.exit(main())
