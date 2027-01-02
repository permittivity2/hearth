"""From the ability index to a command tree: the framework.

`GET https://api.<bd>/api/v1` lists every ability of the realm as {id, title, method, path, who, scope, summary,
params}. Each becomes one subcommand here, placed in a group: `hearth-cli blocks add deals@you.example.com` is the
ability `block-address`, `hearth-cli admin fleet show` is `fleet`, `hearth-cli drive put --dir Photos a.jpg` is
`drive-upload`. NAMES below says where the ids that would read badly as commands go; an id it does not know is
placed by its path (the first word, or the first two under admin) and named by what is left of the id once the
group's word is taken out -- so an ability a newer hearthd adds shows up here without a change to hearth-cli. That
is the point of building the tree from the index.

A path placeholder ({address}) is a positional argument; a required body field is one too (block-address's
`address`); the other body fields and the query parameters are `--name value` options; a field that holds a
password is asked for at the prompt, never taken from the command line; a body parameter the record types `file`
(mail-send's attachments) is `--attach <path>`, repeatable, and sends the call as multipart/form-data. ARGUMENTS below overrides that rule for the
few commands where it would read badly (`search <words>`, `drive mv [<paths>...] <to>`, `mail send --to a --to b`).
A field named text, body or content takes `@file` (the file's contents) or `-` (standard input) in place of the
words. `--body` sends a raw JSON body for a case the options cannot express, `--body-file <path>` reads one.

An ability whose answer is a file (a download, a zip, an attachment, the notes export) is saved to a file: `-o
<path>`, else the name the server gives in Content-Disposition; `-o -` writes the bytes to standard output. An
upload (drive-upload) takes local files and folders and streams them as multipart.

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
# logout, whoami), so it is not generated. A one-word tuple is a command at the top of the tree (search).
NAMES = {
    # chat (docs/chat.md): the relay of the end-to-end encrypted chat; hearth-cli chat comes with the core's Python binding
    # (python3-hearth-chat, stage M1 of the chat plan) -- a raw call would only move ciphertext about, so no command is generated
    "chat-devices": None, "chat-device-add": None, "chat-device-remove": None, "chat-keypackages-upload": None, "chat-keypackages-count": None, "chat-keypackages-claim": None, "chat-conversations": None, "chat-conversation": None, "chat-conversation-create": None, "chat-commit": None, "chat-send": None, "chat-changes": None, "chat-wait": None, "chat-ack": None,
    "chat-identity-set": None, "chat-identity": None, "chat-proposal": None,
    # ...the account's side of chat is plain JSON and gets commands (stage M1): settings, lookup, requests, reports, the web client's files
    "chat-settings": ("chat", "settings", "show"), "chat-settings-set": ("chat", "settings", "set"), "chat-lookup": ("chat", "lookup"),
    "chat-requests": ("chat", "requests", "ls"), "chat-request-accept": ("chat", "requests", "accept"), "chat-request-decline": ("chat", "requests", "decline"), "chat-request-block": ("chat", "requests", "block"),
    "chat-report": ("chat", "report"), "chat-web-version": ("chat", "web-version"),
    "admin-chat-status": ("admin", "chat", "status"), "admin-chat-reports": ("admin", "chat", "reports"), "admin-chat-report": ("admin", "chat", "resolve"),
    "sign-in": None, "refresh-token": None, "sign-out": None, "check-token": None, "sign-in-second-factor": None,
    "change-password": ("password", "change"),
    "list-sessions": ("sessions", "list"), "end-session": ("sessions", "end"), "sign-out-other-sessions": ("sessions", "end-others"),
    "list-tokens": ("tokens", "list"), "create-token": ("tokens", "create"), "revoke-token": ("tokens", "revoke"),
    # the apps and AI clients allowed in through OAuth (the account page's Connected apps), and the administrator's view of the clients
    "list-apps": ("apps", "ls"), "revoke-app": ("apps", "revoke"),
    "oauth-clients": ("admin", "oauth-clients"), "delete-oauth-client": ("admin", "revoke-oauth-client"),
    "accept-invitation": ("invitation", "accept"),
    # the lock (docs/login.md "Locking an account"): lock your own account; a notice mail's link; the ways back for a locked one
    "lock-account": ("lock",), "lock-by-link": ("unlock", "lock-link"),
    "unlock-send-code": ("unlock", "code"), "unlock-with-code": ("unlock", "with-code"), "unlock-request": ("unlock", "request"),
    "admin-lock-account": ("admin", "accounts", "lock"), "admin-unlock-account": ("admin", "accounts", "unlock"),
    "admin-unlock-requests": ("admin", "accounts", "unlock-requests"), "admin-unlock-request-answer": ("admin", "accounts", "unlock-request"),
    "account": ("account", "show"), "set-account": ("account", "set"), "activity": ("account", "activity"),
    "my-addresses": ("addresses", "list"),
    "blocked-list": ("blocks", "list"), "block-address": ("blocks", "add"), "unblock-address": ("blocks", "remove"),
    "block-link": ("footer", "show"), "set-block-link": ("footer", "set"),
    # invites and standing (docs/invites.md): the invites, sending and withdrawing one, taking one, the account's standing and score
    "invites": ("invites", "list"), "invite-send": ("invites", "send"), "invite-revoke": ("invites", "revoke"), "invite-accept": ("invitation", "join"),
    "standing": ("account", "standing"),
    # the drive: files and folders, the trash, shares by link and with a person
    "drive-list": ("drive", "ls"), "drive-tree": ("drive", "tree"), "drive-item": ("drive", "show"), "drive-find": ("drive", "find"),
    "drive-download": ("drive", "get"), "drive-upload": ("drive", "put"), "drive-mkdir": ("drive", "mkdir"), "drive-move": ("drive", "mv"), "drive-copy": ("drive", "cp"),
    # an upload in parts: `drive put` does it by itself for a big file (--chunked for any), so the four are no commands of their own
    "drive-upload-start": None, "drive-upload-part": None, "drive-upload-finish": None, "drive-upload-cancel": None,
    # ... and `drive put --resume <upload_id> <file>` asks where one stands by itself
    "drive-upload-status": None,
    "drive-rename": ("drive", "rename"), "drive-delete": ("drive", "rm"), "drive-trash": ("drive", "trash"), "drive-restore": ("drive", "restore"),
    "drive-destroy": ("drive", "destroy"), "drive-empty-trash": ("drive", "empty-trash"), "drive-shares": ("drive", "shares"),
    "drive-share": ("drive", "share"), "drive-unshare": ("drive", "unshare"), "drive-grant": ("drive", "grant"),
    "drive-revoke-grant": ("drive", "revoke-grant"), "drive-shared": ("drive", "shared"), "drive-zip": ("drive", "zip"),
    # the notes
    "notes-list": ("notes", "ls"), "notes-create": ("notes", "new"), "notes-get": ("notes", "show"), "notes-update": ("notes", "edit"),
    "notes-delete": ("notes", "rm"), "notes-restore": ("notes", "restore"), "notes-versions": ("notes", "versions"),
    "notebooks": ("notes", "notebooks"), "notes-export": ("notes", "export"),
    # the calendar (cal): calendars, events in a range, one event, add, change, delete, the settings, the AI's suggestions
    "calendars": ("cal", "ls"), "calendar-create": ("cal", "mkcal"), "calendar-events": ("cal", "events"), "calendar-event": ("cal", "show"),
    "calendar-add": ("cal", "new"), "calendar-update": ("cal", "edit"), "calendar-delete": ("cal", "rm"),
    "calendar-settings": ("cal", "settings"), "set-calendar-settings": ("cal", "set"),
    "calendar-suggestions": ("cal", "suggestions"), "save-suggestion": ("cal", "save-suggestion"), "dismiss-suggestion": ("cal", "dismiss-suggestion"),
    # a calendar renamed, recoloured, deleted; guests and invitations (docs/calendar.md "Guests and invitations")
    "calendar-change": ("cal", "setcal"), "calendar-remove": ("cal", "rmcal"), "calendar-invite-resend": ("cal", "invite"),
    "calendar-set-attendee-status": ("cal", "rsvp"), "calendar-invitations": ("cal", "invitations"), "calendar-invitation-answer": ("cal", "answer"),
    # BEGIN calendar import: a file (or a zip of them) into the calendars, the imports so far, one import's status
    "calendar-import": ("cal", "import"), "calendar-imports": ("cal", "imports"), "calendar-import-status": ("cal", "import-status"),
    # END calendar import
    # the contacts: the address books, the list, one card, add, change, trash and restore, labels, favorites, the .vcf, an import
    "address-books": ("contacts", "books"), "contacts-list": ("contacts", "ls"), "contacts-get": ("contacts", "show"), "contacts-create": ("contacts", "new"),
    "contacts-update": ("contacts", "edit"), "contacts-delete": ("contacts", "rm"), "contacts-trash": ("contacts", "trash"), "contacts-restore": ("contacts", "restore"),
    "contacts-labels": ("contacts", "labels"), "contacts-label": ("contacts", "label"), "contacts-unlabel": ("contacts", "unlabel"),
    "contacts-star": ("contacts", "star"), "contacts-unstar": ("contacts", "unstar"), "contacts-vcard": ("contacts", "vcard"), "contacts-import": ("contacts", "import"),
    # BEGIN contacts import: the imports so far, one import's status, a cancel, the cards that failed
    "contacts-imports": ("contacts", "imports"), "contacts-import-status": ("contacts", "import-status"), "contacts-import-cancel": ("contacts", "import-cancel"),
    "contacts-import-failed": ("contacts", "import-failed"),
    # END contacts import
    # the address book as one file: vCard, CSV or a Markdown table (to standard output unless -o)
    "contacts-export": ("contacts", "export"),
    # ---- contacts-merge: Merge & fix (docs/contacts.md); merge-all and ai-consent are built-ins (cli.py: a confirm, the notice read first) ----
    "contacts-duplicates": ("contacts", "dups"), "contacts-merge": ("contacts", "merge"), "contacts-not-duplicates": ("contacts", "not-dups"),
    "contacts-merge-suggestion": ("contacts", "merge-suggest"),
    "contacts-merges": ("contacts", "merges"), "contacts-merge-status": ("contacts", "merge-status"), "contacts-merge-cancel": ("contacts", "merge-cancel"),
    "contacts-merge-all": None, "contacts-ai-consent": None, "contacts-ai-agree": None, "contacts-ai-withdraw": None,
    # ---- end contacts-merge ----
    # BEGIN pim-contacts-identities: the trash for good, the photo; the identities (the webmail's From lines); the AI approvals
    "contacts-empty-trash": ("contacts", "empty-trash"), "contacts-destroy": ("contacts", "destroy"),
    "contacts-photo": ("contacts", "photo"), "contacts-set-photo": ("contacts", "set-photo"), "contacts-remove-photo": ("contacts", "rm-photo"),
    "mail-identity-list": ("identities", "ls"), "mail-identity": ("identities", "show"), "mail-identity-create": ("identities", "new"),
    "mail-identity-update": ("identities", "edit"), "mail-identity-delete": ("identities", "rm"),
    "ai-consents": ("ai", "consents"), "ai-consent-agree": None, "ai-consent-withdraw": None,
    # END pim-contacts-identities
    # the search: one command at the top of the tree
    "search": ("search",),
    # mail, as the person: IMAP and SMTP behind the API
    "mailboxes": ("mail", "boxes"), "mail-list": ("mail", "ls"), "mail-changes": ("mail", "changes"), "mail-read": ("mail", "read"), "mail-attachment": ("mail", "attachment"),
    # the whole message: as stored (an .eml), one MIME part by its id; `mail headers` is a built-in (prints the header section)
    "mail-raw": ("mail", "raw"), "mail-part": ("mail", "part"), "mail-headers": None,
    "mail-send": ("mail", "send"), "mail-move": ("mail", "mv"), "mail-flag": ("mail", "flag"), "mail-delete": ("mail", "rm"), "mail-usage": ("mail", "usage"),
    # the drafts: the Drafts folder over IMAP; `mail send --draft <uid>` sends one
    "mail-identities": ("mail", "identities"), "mail-recipients": ("mail", "recipients"), "mail-drafts": ("mail", "drafts"), "mail-draft-save": ("mail", "draft-save"), "mail-draft-delete": ("mail", "draft-rm"),
    # the administrator's
    "list-accounts": ("admin", "accounts", "list"), "show-account": ("admin", "accounts", "show"), "invite": ("admin", "accounts", "invite"),
    "set-status": ("admin", "accounts", "status"), "set-password": ("admin", "accounts", "password"),
    "grant-role": ("admin", "accounts", "grant-role"), "revoke-role": ("admin", "accounts", "revoke-role"),
    "set-limits": ("admin", "accounts", "limits"), "delete-account": ("admin", "accounts", "delete"),
    "set-standing": ("admin", "accounts", "standing"), "standing-history": ("admin", "accounts", "history"), "set-invite-allowance": ("admin", "accounts", "invites"),
    "invite-settings": ("admin", "invites", "show"), "set-invite-settings": ("admin", "invites", "set"),
    "send-limit-settings": ("admin", "send-limit", "show"), "set-send-limit-settings": ("admin", "send-limit", "set"),
    "send-limit": ("admin", "accounts", "send-limit"), "set-send-limit": ("admin", "accounts", "set-send-limit"),
    "fleet": ("admin", "fleet", "show"), "fleet-node": ("admin", "fleet", "node"), "fleet-problems": ("admin", "fleet", "problems"),
    "fleet-features": ("admin", "fleet", "features"), "fleet-certificates": ("admin", "fleet", "certificates"),
    "fleet-backups": ("admin", "fleet", "backups"), "fleet-mail": ("admin", "fleet", "mail"), "fleet-upgrades": ("admin", "fleet", "upgrades"),
    "list-requests": ("admin", "requests", "list"), "add-request": ("admin", "requests", "add"), "cancel-request": ("admin", "requests", "cancel"),
    "admin-activity": ("admin", "activity"),
    "second-factor-lifetime": ("admin", "2fa-lifetime", "show"), "set-second-factor-lifetime": ("admin", "2fa-lifetime", "set"),
    "domains-buy-settings": ("admin", "domains", "buy-settings", "show"), "set-domains-buy-settings": ("admin", "domains", "buy-settings", "set"),
    "security-settings": ("admin", "security", "show"), "set-security-settings": ("admin", "security", "set"),
    # the mail domains' counts and DKIM (admin domains mail; admin domain <d>) and the realm's domains (docs/domains.md)
    "list-domains": ("admin", "domains", "mail"), "show-domain": ("admin", "domain"),
    "domains-list": ("admin", "domains", "ls"), "domain-status": ("admin", "domains", "status"), "my-domains": ("account", "domains"),
    # the registrar accounts (docs/domains.md "Registrar accounts"): `registrars add` is a built-in (the key at the prompt)
    "registrar-types": ("admin", "domains", "registrars", "types"), "registrars": ("admin", "domains", "registrars", "ls"), "registrar": ("admin", "domains", "registrars", "show"),
    "registrar-add": None, "registrar-verify": ("admin", "domains", "registrars", "verify"), "registrar-request": ("admin", "domains", "registrars", "status"),
    "set-registrar-default": ("admin", "domains", "registrars", "default"), "set-registrar-cap": ("admin", "domains", "registrars", "cap"),
    "set-registrar-allow": ("admin", "domains", "registrars", "allow"), "set-registrar-deny": ("admin", "domains", "registrars", "deny"),
    "domain-add": ("admin", "domains", "add"), "domain-assign": ("admin", "domains", "assign"), "domain-set-glue": ("admin", "domains", "set-glue"), "domain-remove": ("admin", "domains", "remove"), "domain-restore": ("admin", "domains", "restore"), "domains-buy": ("admin", "domains", "buy"), "domains-buy-status": ("admin", "domains", "buy-status"),
    # leasing domains (docs/domains.md "Leasing domains"): lease, renew, remove, give (an offer of the lease), offers, requests; the administrator's side
    "domains-mine": ("domains", "list"), "domains-search": ("domains", "search"), "domains-offers": ("domains", "offers"), "domains-requests": ("domains", "requests"),
    "domains-check": ("domains", "check"), "domains-check-status": ("domains", "check-status"), "domains-status": ("domains", "status"), "domains-lease": ("domains", "lease"), "domains-renew": ("domains", "renew"),
    "domains-remove": ("domains", "remove"), "domains-give": ("domains", "give"),
    "domains-offer-withdraw": ("domains", "offer", "withdraw"), "domains-offer-accept": ("domains", "offer", "accept"), "domains-offer-decline": ("domains", "offer", "decline"),
    "domains-request": ("domains", "request", "ask"), "domains-request-withdraw": ("domains", "request", "withdraw"),
    "domains-request-approve": ("domains", "request", "approve"), "domains-request-decline": ("domains", "request", "decline"),
    "admin-domain-offers": ("admin", "domains", "offers"), "admin-domain-requests": ("admin", "domains", "requests"), "admin-domain-give": ("admin", "domains", "give"),
    "admin-domain-revoke": ("admin", "domains", "revoke"), "admin-domain-request-answer": ("admin", "domains", "answer-request"),
    "domains-account-settings": ("admin", "domains", "account-settings", "show"), "set-domains-account-settings": ("admin", "domains", "account-settings", "set"),
    "domains-lease-settings": ("admin", "domains", "lease-settings", "show"), "set-domains-lease-settings": ("admin", "domains", "lease-settings", "set"),
    # billing (docs/billing.md): `billing buy` prints a link, never a charge
    "billing": ("billing", "show"), "invoices": ("billing", "invoices"), "billing-checkout": ("billing", "buy"), "billing-customers": ("admin", "billing", "customers"),
    # devices and notifications (docs/notifications.md): `devices register`, `notifications check` and `notifications ack` are
    # built-ins (they send this profile's own device by themselves; check holds the call open with --wait)
    "devices": ("devices", "ls"), "device": ("devices", "show"), "device-rename": ("devices", "rename"), "device-remove": ("devices", "rm"), "device-register": None,
    "notifications-check": None, "notification-get": ("notifications", "get"), "notification-ack": None,
    "admin-devices": ("admin", "accounts", "devices"), "admin-notifications-send": ("admin", "accounts", "notify"),
    # app passwords (docs/login.md "App passwords"): create prints the password once; --code asks for a fresh code at the prompt
    "app-passwords": ("app-passwords", "ls"), "app-password-create": ("app-passwords", "create"), "app-password-rename": ("app-passwords", "rename"),
    "app-password-revoke": ("app-passwords", "revoke"), "app-passwords-require": ("app-passwords", "require"),
    "admin-app-passwords": ("admin", "accounts", "app-passwords"), "admin-app-password-revoke": ("admin", "accounts", "app-password-revoke"),
    # the Vault's availability (docs/vault.md): your own status, and the administrator's grants
    "vault-status": ("vault", "status"), "vault-list": ("admin", "vault", "ls"), "vault-grant": ("admin", "vault", "grant"), "vault-revoke": ("admin", "vault", "revoke"),
}

# abilities whose paths start with these are built-ins of their own (2fa ..., the admin step-up): not generated
HIDDEN_PREFIXES = ("/api/v1/auth/second-factor", "/api/v1/auth/admin-token", "/api/v1/auth/browsers", "/api/v1/auth/recovery-address")

GROUP_HELP = {
    ("account",): "your account: show it, change it, its activity",
    ("addresses",): "your own domain and the masked addresses mail has come to",
    ("blocks",): "the addresses of yours that refuse mail",
    ("invites",): "your invites: how many are left, send one, withdraw one",
    ("footer",): "the footer in your incoming mail: the block link and the reply line",
    ("sessions",): "where you are signed in",
    ("tokens",): "your personal API tokens (for a script or an app)",
    ("apps",): "the apps and AI clients you allowed into your account through OAuth: list them, disconnect one",
    ("password",): "your password",
    ("invitation",): "an invitation or reset link",
    ("unlock",): "a locked account's way back: code (a code to its confirmed recovery address), with-code (unlock with it), request (ask the administrators); lock-link (what a notice mail's Lock link does)",
    ("drive",): "your drive: list, get and put files, folders, move and copy, the trash, shares by link or with a person, a zip of several",
    ("notes",): "your notes: list, new, show, edit, trash and restore, versions, notebooks, an export",
    ("mail",): "your mail, as you: mailboxes, messages, what came since (a poll), one message and its attachments, the whole message (raw, an .eml), one part, the headers, send, move, flag, trash, usage, drafts",
    ("cal",): "your calendar: the calendars (make, rename, recolour, delete), the events of a range of days, one event, new, edit, rm (a series or one occurrence), guests and reminders, invitations sent and received, the settings, the AI's suggestions, an import of an .ics or a zip of them",
    ("contacts",): "your contacts: the address books, the list, one card, new, edit, rm and restore, labels, favorites, the .vcf of one, an import; Merge & fix (dups, merge, merge-all, not-dups, merge-suggest, ai-consent)",
    ("identities",): "your identities, the webmail's From lines: list, show, new, edit (name, reply-to, Bcc, signature, the default), rm",
    ("ai",): "your AI approvals: what each use of the realm's AI sends, whether you agreed; ai consent <use> --agree or --withdraw",
    ("admin",): "the administrator's abilities (they run on the one-hour admin token)",
    ("admin", "accounts"): "the accounts: find, show, invite, status, password, roles, limits, delete, standing (limit, ban, reinstate) and its history, invites (how many it has left), lock and unlock, unlock-requests and the answer to one (unlock-request)",
    ("admin", "fleet"): "the fleet: the overview, one node, problems, features, certificates, backups, mail, versions",
    ("admin", "requests"): "the requests the admin page's buttons make: list, add, cancel",
    ("billing",): "your plan: show it (subscriptions, what they give, the prices), invoices, buy (prints a link to Stripe's page, where you confirm; nothing is charged here)",
    ("admin", "billing"): "billing: the realm's Stripe customers",
    ("admin", "domains", "registrars"): "the registrar accounts: ls, show <name>, types (what each driver takes and can do), add <name> --type <type> (the key at the prompt), verify <name>, status <request_id>, default <name>|none, cap <name> --max-usd --days, allow and deny <name> all|none|default|<who>... (a change asks for a fresh code)",
    ("admin", "domains"): "the realm's domains: ls (owner, registrar, state, glue, expiry, TEST for no registrar, the id), status <domain> [--fresh], add, assign, set-glue and remove (--confirm <domain> --id <uuid>; remove is a tombstone, config domains too), restore; buy (a dry run gives a quote; buy-status shows it; the order sends --confirm, --cost and --quote-id), buy-settings (a change asks for a fresh code); registrars (the registrar accounts: their caps, who may buy, the default); mail (the mail domains' counts and DKIM keys); the accounts' leases: offers, requests, give (a lease of a domain leased to nobody), revoke (end a lease), answer-request, account-settings (the pool, the limits), lease-settings (the longest term, the grace, the reminder)",
    ("domains",): "the domains you lease from the realm (it registers them and stays the registrant; you lease their mail for a term): list (your personal <local>.<base domain> first), status, search <regex> (the realm's pool and yours), lease [--years N], renew [--years N], remove (end a lease), give <domain> <account> (offer your lease on), offers, offer accept|decline|withdraw, requests, request ask|approve|decline|withdraw; check <name> [tlds] (can the realm register a name for you)",
    ("domains", "offer"): "an offer of a lease: accept or decline one made to you, withdraw one you made",
    ("domains", "request"): "a request for a lease: ask for one, withdraw yours, approve or decline one for a lease you hold",
    ("admin", "domains", "account-settings"): "the settings of leases for accounts: the pool (none | unassigned), max_leases, max_open_requests, max_new_per_day, offer_days, request_days",
    ("admin", "domains", "lease-settings"): "the lease terms: lease_max_years (10), lease_grace_days (14), lease_reminder_days (30; 0 = none)",
    ("chat",): "the end-to-end encrypted chat: settings (who may start a chat with you, blocks), lookup, message requests, reports; the messages themselves are the chat core's commands (package python3-hearth-chat)",
    ("chat", "settings"): "who may start a chat with you, message requests, blocks, your chat contacts",
    ("chat", "requests"): "conversations from people you have not chatted with: ls, accept, decline, block",
    ("admin", "chat"): "the realm's chat in numbers, and the abuse reports",
    ("devices",): "the phones, terminals and browsers your account signed in from: ls, show, rename, rm (its sessions and tokens end), register (this profile's own device)",
    ("app-passwords",): "passwords for mail programs, calendar and contact apps and file managers, one per program: ls (and the rule on your main password there), create <name> [--scopes mail|calendar|contacts|files]...  [--device <uuid>] [--code] (printed once), rename <id> <name>, revoke <id>, require true|false [--code] (your own choice, at once; the realm requires them of nobody by default)",
    ("vault",): "your Vault: status (may you turn it on, until when, did you); the realm's name for it is in the account answer",
    ("admin", "vault"): "who may turn a Vault on: ls [--account <address>] (the grants and the history), grant <account> --for <1y|6mo|30d|90|0> [--note ...] (0 = no end), revoke <account> (nothing locked is touched; an administrator sees only enrolled yes or no)",
    ("notifications",): "the notifications waiting for a device: check [<device>] [--after <cursor>] [--wait <seconds>], get <uuid>, ack [<device>] <uuid>; this profile's device when none is named",
}

# How a few commands take their arguments, where the record's rule (a required body field is a positional, the
# rest are options) would read badly on a command line: the parameters named here are the positionals, in this
# order -- "1" one value, "?" one that may be left out, "+" several, "*" several or none (a list field gets them as a
# list, a plain field as the words joined; "*" is for a list the command can also take by id: `drive mv --ids 57 Albums`)
# -- and every other parameter of the record is an option, required when the record says
# so. An empty list: options only (mail send --to a@b --to c@d --subject ... --text @file). A name the record does
# not carry is still a positional (drive put's local files are no parameter of the API).
ARGUMENTS = {
    "search": [("q", "+")],
    "chat-lookup": [("address", "1")], "chat-report": [],
    "invite-send": [("address", "1")], "set-standing": [("standing", "1")], "set-invite-allowance": [("left", "?")], "set-second-factor-lifetime": [("minutes", "?")],
    "set-send-limit-settings": [("per_day", "?")], "set-send-limit": [("per_day", "?")],
    "drive-list": [("path", "?")], "drive-tree": [("dir", "?")], "drive-find": [("q", "1")], "drive-item": [("path", "?")],
    "drive-download": [("path", "?")], "drive-upload": [("file", "+")], "drive-mkdir": [("name", "1")],
    "drive-move": [("paths", "*"), ("to", "1")], "drive-copy": [("paths", "*"), ("to", "1")], "drive-zip": [("paths", "*")], "drive-delete": [("path", "?")], "drive-restore": [("name", "?")],
    "drive-share": [("path", "?")], "drive-grant": [("path", "?"), ("email", "1")], "drive-rename": [("path", "?"), ("name", "1")],
    "notes-create": [("title", "1")], "notes-update": [],
    "mail-list": [("mailbox", "?")], "mail-move": [("to", "1")], "mail-send": [],
    "calendar-add": [("title", "1")], "calendar-update": [], "calendar-create": [("name", "1")],
    "calendar-import": [("file", "1")],      # BEGIN/END calendar import: the one local file, streamed as the multipart part `file`
    "contacts-create": [], "contacts-update": [], "contacts-label": [("labels", "+")], "contacts-import": [("file", "1")],      # the one local file, streamed as the multipart part `file` (contacts import --wait)
    # ---- contacts-merge ----
    "contacts-merge": [("keep", "1"), ("drop", "1")], "contacts-not-duplicates": [("a", "1"), ("b", "1")], "contacts-merge-suggestion": [("a", "1"), ("b", "1")],
    # ---- end contacts-merge ----
    # BEGIN pim-contacts-identities
    "contacts-empty-trash": [], "contacts-set-photo": [("file", "1")], "mail-identity-create": [("email", "1")], "mail-identity-update": [],
    # END pim-contacts-identities
    # a change to a domain that cannot be taken back is confirmed with its name AND its id: --confirm <domain> --id <uuid>
    "domain-set-glue": [("to", "1")], "domain-remove": [],
    "set-registrar-default": [("name", "1")], "set-registrar-allow": [("who", "+")], "set-registrar-deny": [("who", "+")],
    # domains of your own: the name to give to, the pattern, the name to check and its endings, the asker (when several ask)
    "domains-search": [("q", "1")], "domains-check": [("name", "1"), ("tlds", "*")], "domains-give": [("to", "1")], "domains-remove": [],
    "domains-request-approve": [("account", "?")], "domains-request-decline": [("account", "?")],
    "admin-domain-give": [("to", "1")], "admin-domain-revoke": [], "admin-domain-request-answer": [("answer", "1")],
}
# fields that take several values: a list in the body (a positional "+" gives them as one, an option is repeated)
LIST_FIELDS = {("drive-move", "paths"), ("drive-zip", "paths"), ("drive-move", "ids"), ("drive-zip", "ids"), ("drive-copy", "paths"), ("drive-copy", "ids"), ("mail-send", "to"), ("mail-send", "cc"), ("mail-send", "bcc"),
               ("mail-draft-save", "to"), ("mail-draft-save", "cc"), ("mail-draft-save", "bcc"),
               ("contacts-create", "emails"), ("contacts-create", "tels"), ("contacts-create", "urls"), ("contacts-create", "labels"),
               ("contacts-update", "emails"), ("contacts-update", "tels"), ("contacts-update", "urls"), ("contacts-update", "labels"), ("contacts-label", "labels"),
               ("set-registrar-allow", "who"), ("set-registrar-deny", "who"),
               ("chat-settings-set", "block"), ("chat-settings-set", "unblock"), ("chat-settings-set", "contacts_add"), ("chat-settings-set", "contacts_remove"),
               ("domains-check", "tlds")}
# a field that holds prose: `@file` sends the file's contents, `-` standard input, anything else the words themselves
TEXT_FIELDS = ("text", "body", "content")
# abilities whose answer is a file: they take -o <path> (the bytes are saved either way, under the server's name)
BYTES = {"drive-download", "drive-zip", "mail-attachment", "mail-raw", "mail-part", "notes-export", "contacts-vcard", "contacts-photo", "contacts-import-failed", "contacts-export"}
# file abilities whose answer goes to standard output when no -o is given (a text file one pipes on), not under the server's name
STDOUT_BYTES = {"contacts-export"}
# abilities that take files: the positionals are local paths, streamed as multipart; the other fields are form fields
MULTIPART = {"drive-upload", "calendar-import", "contacts-set-photo", "contacts-import"}
# BEGIN calendar import
# a body field that is a switch on the command line: `--replace` with no value sends true; left out, nothing is sent
FLAGS = {("calendar-import", "replace"), ("set-invite-allowance", "default"), ("set-second-factor-lifetime", "default"),
         ("set-send-limit-settings", "default"), ("set-send-limit", "default"), ("set-send-limit", "unlimited"),
         ("search", "ai"), ("domain-status", "fresh"), ("domain-add", "dry_run"), ("domain-remove", "force"), ("domain-remove", "restore_registrar_dns"), ("contacts-empty-trash", "confirm"), ("contacts-destroy", "confirm"), ("mail-identity-create", "default"), ("mail-identity-update", "default"),
         ("mail-list", "unseen"), ("billing-checkout", "monthly"), ("change-password", "revoke_all"),
         ("domains-offers", "all"), ("domains-requests", "all")}
# options of hearth-cli's own on a command, no field of the record's: (name, help) for a switch, (name, help, metavar) for one that
# takes a value; `--wait` polls calendar-import-status until done, `--resume <upload_id>` goes on with an upload in parts that stopped
EXTRA_OPTIONS = {"calendar-import": [("wait", "wait for the import to finish and print the counts (an import queued for the background is polled every two seconds)")],
                 "contacts-import": [("wait", "wait for the import to finish and print the counts (an import queued for the background is polled every two seconds)")],
                 "drive-upload": [("chunked", "send every file in parts of part_size through drive-upload-start, -part and -finish (a file over 60 MB goes that way by itself)"),
                                  ("resume", "go on with an upload in parts that stopped midway (its id was printed when it started): the one local file named, only the parts the server does not have yet, then the finish", "upload_id")]}
# a field the record leaves optional because another stands in for it, which the command line still insists on: (field, instead)
REQUIRED_UNLESS = {"mail-send": [("to", "draft_uid")]}
# an option whose name on the command line is not the field's: (ability, field) -> the option's word (mail send --draft <uid>)
OPTION_NAMES = {("mail-send", "draft_uid"): "draft"}
# a multipart command that takes ONE local file as the part `file` (drive-upload takes many, and folders): the abilities named here
ONE_FILE = {"calendar-import", "contacts-set-photo", "contacts-import"}
# END calendar import
# the columns of a list's table, where the whole record would be too wide for a terminal (-j has every field)
TABLE_COLUMNS = {
    "mail-list": ("uid", "date", "from", "subject"), "mail-identities": ("address", "kind", "default", "identity"), "mail-recipients": ("name", "address", "source", "last_used"), "mail-drafts": ("uid", "date", "to", "subject"),
    "drive-list": ("id", "name", "kind", "size", "modified"), "drive-find": ("id", "name", "size", "kind"), "drive-trash": ("id", "name", "size", "kind", "deleted_at"),
    "notes-list": ("note_id", "title", "notebook", "folder", "pinned", "updated_at"),
    "calendars": ("slug", "name", "color"), "calendar-events": ("start", "end", "title", "calendar", "location", "occurrence_key"),
    "calendar-invitations": ("invitation_id", "state", "start", "title", "address"),
    "calendar-suggestions": ("token", "when", "title", "where", "sender"),
    "calendar-imports": ("import_id", "state", "file", "added", "skipped", "failed", "asked_at"),
    "contacts-imports": ("import_id", "state", "file", "cards_found", "added", "skipped", "failed", "asked_at"),
    "contacts-list": ("uid", "name", "email", "tel", "org", "starred", "labels"), "contacts-trash": ("uid", "name", "email", "tel", "trashed"),
    "contacts-labels": ("name", "count"),
    "mail-identity-list": ("id", "email", "name", "default", "made_by"), "ai-consents": ("use", "name", "agreed", "available"),
    # ---- contacts-merge ----
    "contacts-duplicates": ("keep", "keep_name", "drop", "drop_name", "tier", "why"),
    # ---- end contacts-merge ----
    "list-domains": ("domain", "accounts", "aliases", "blocked", "dkim_selector", "mail_host", "dmarc_policy"),
    "domains-list": ("domain", "owner", "registrar", "badge", "state", "level", "headline", "uuid"), "my-domains": ("domain", "state", "level", "headline"),
    "domains-mine": ("domain", "kind", "lease_state", "level", "headline"), "domains-search": ("domain", "available", "yours"),
    "domains-offers": ("offer_id", "domain", "from", "to", "state", "expires_at", "direction"), "domains-requests": ("request_id", "domain", "from", "to", "state", "expires_at", "direction"),
    "admin-domain-offers": ("offer_id", "domain", "from", "to", "state", "expires_at"), "admin-domain-requests": ("request_id", "domain", "from", "to", "state", "expires_at"),
    "domains-check-status": ("name", "available", "premium", "price", "error"),
    "list-apps": ("client_id", "name", "scope", "granted_at", "last_used_at", "tokens"),
    "invoices": ("number", "status", "total", "currency", "period_start", "period_end", "paid"),
    "billing-customers": ("account", "stripe_customer_id", "created_at", "live_subscriptions", "invoices", "paid_cents"),
    "oauth-clients": ("client_id", "name", "accounts", "tokens", "registered_by", "created_at", "last_used_at"),
    "app-passwords": ("id", "name", "scopes", "created_at", "last_used_at", "last_used_addr", "last_used_service"), "admin-app-passwords": ("id", "name", "scopes", "created_at", "last_used_at", "revoked_at"),
    "devices": ("uuid", "kind", "name", "last_seen_at", "last_seen_addr", "current"), "admin-devices": ("uuid", "kind", "name", "last_seen_at", "last_seen_addr", "revoked_at"),
    "vault-list": ("id", "email", "source", "starts_at", "ends_at", "granted_by", "active"),
}

METHOD_WORD = {"GET": "show", "POST": "add", "PUT": "set", "PATCH": "set", "DELETE": "remove"}
SECRET_PROMPTS = {"password": "password", "current": "current password", "new": "new password", "code": "a fresh authenticator code (the app's next one; or a recovery code)"}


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
    """A field that holds a password -- or a fresh second-factor code, a field the record types `code` (the purchase guard's
    set-domains-buy-settings) -- is asked for at the prompt, never taken from the command line (Hearth's reference keeps
    the same rule for its examples)."""
    if param.get("type") in ("code", "secret"):
        return True
    text = f"{param.get('name', '')} {param.get('about') or ''}".lower()
    return "password" in text


def is_list(ability_id, param):
    """A field that takes several values: named in LIST_FIELDS, or one whose record says so."""
    if (ability_id, param["name"]) in LIST_FIELDS:
        return True
    return bool(re.search(r"\b(?:a list of|one or more|repeatable)\b", (param.get("about") or "").lower()))


def is_text(param):
    return param.get("in") == "body" and param["name"] in TEXT_FIELDS


def is_flag(ability_id, param):
    """A body field that is a switch on the command line (FLAGS): true when given, nothing sent otherwise."""
    return (ability_id, param["name"]) in FLAGS


def is_file(param):
    """A body parameter the record types `file`: a multipart part carrying a file (an attachment, an upload). On a command
    that is not MULTIPART it is `--attach <path>`, repeatable, and the call goes up as multipart/form-data."""
    return param.get("type") == "file"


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
    """One generated subcommand: its words in the tree and what the call is made of.

    positionals and options are parameter records with two more keys: `nargs` ("1", "?", "+" or "*") and `list` (the
    value is a list). A positional may be a query parameter (search's q) -- build_call routes it by `in`."""

    def __init__(self, words, ability):
        self.words = tuple(words)
        self.ability = ability
        ability_id = ability["id"]
        params = ability.get("params") or []
        self.path_params = placeholders(ability["path"])
        by_name = {p["name"]: p for p in params}
        self.path_param_records = [by_name.get(n, {"name": n, "in": "path", "required": True}) for n in self.path_params]
        fields = [p for p in params if p.get("in") in ("body", "query") and p["name"] not in self.path_params and not is_file(p)]
        self.secret_required = [p for p in fields if is_secret(p) and p.get("required")]
        self.secret_optional = [p for p in fields if is_secret(p) and not p.get("required")]
        plain = [dict(p, list=is_list(ability_id, p), flag=is_flag(ability_id, p), **({"option": OPTION_NAMES[(ability_id, p["name"])]} if (ability_id, p["name"]) in OPTION_NAMES else {}))
                 for p in fields if not is_secret(p)]
        spec = ARGUMENTS.get(ability_id)
        if spec is None:
            self.positionals = [dict(p, nargs="+" if p["list"] else "1") for p in plain if p.get("in") == "body" and p.get("required")]
            self.options = [dict(p, required=False) for p in plain if not (p.get("in") == "body" and p.get("required"))]
        else:
            names = {name for name, _ in spec}
            known = {p["name"]: p for p in plain}
            self.positionals = [dict(known.get(name, {"name": name, "in": "body", "required": nargs not in ("?", "*"), "about": "", "list": nargs in ("+", "*")}), nargs=nargs)
                                for name, nargs in spec]
            rest = [dict(p, required=bool(p.get("required"))) for p in plain if p["name"] not in names]
            self.options = [p for p in rest if p["required"]] + [p for p in rest if not p["required"]]
        self.multipart = ability_id in MULTIPART
        self.one_file = ability_id in ONE_FILE
        # a file part on a command that is not an upload (mail-send's `file`): --attach <path>, repeatable
        self.file_fields = [] if self.multipart else [p for p in params if is_file(p)]
        self.extras = list(EXTRA_OPTIONS.get(ability_id, []))
        self.bytes = ability_id in BYTES
        self.stdout_default = ability_id in STDOUT_BYTES
        self.columns = TABLE_COLUMNS.get(ability_id)
        # --body makes sense where a body can go: any POST, PUT or PATCH, and a DELETE whose record names body fields;
        # a field named body (the notes') takes the plain --body, and the raw JSON body is --body-file alone there
        body = [p for p in fields if p.get("in") == "body"]
        self.takes_body = (ability["method"] in ("POST", "PUT", "PATCH") or (ability["method"] == "DELETE" and bool(body))) and not self.multipart
        self.raw_body_option = self.takes_body and "body" not in {p["name"] for p in self.options}

    @property
    def query(self):
        """The options that travel as query parameters."""
        return [p for p in self.options if p.get("in") == "query"]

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
        parts += [positional_usage(p) for p in self.positionals]
        parts += [f"[{option_name(p)}]" if p.get("flag") else f"{option_name(p)} <value>" if p.get("required") else f"[{option_name(p)} <value>]" for p in self.options]
        parts += ["[--attach <path>]" for _ in self.file_fields]
        parts += [f"[{option_name(p)}]" for p in self.secret_optional]
        parts += [f"[--{x[0]} <{x[2]}>]" if len(x) > 2 else f"[--{x[0]}]" for x in self.extras]
        if self.bytes:
            parts.append("[-o <file>]")
        return " ".join(parts)


def positional_usage(p):
    word = f"<{p['name']}>"
    if p["nargs"] == "+":
        return f"{word}..."
    if p["nargs"] == "*":
        return f"[{word}...]"
    if p["nargs"] == "?":
        return f"[{word}]"
    return word


def option_name(param):
    return "--" + (param.get("option") or param["name"].replace("_", "-"))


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


def value_of(p, raw, read_text):
    """The field's value from what argparse parsed: a list for a list field (each converted), the words joined for a
    plain "+" positional, the file or standard input for a text field given as @file or -, else converted."""
    if raw is None:
        return None
    if isinstance(raw, list):
        if p.get("list"):
            return [convert(v, p) for v in raw]
        raw = " ".join(raw)
    if is_text(p):
        return read_text(raw)
    return convert(raw, p)


def build_call(cmd, args, read_secret, read_text=lambda s: s):
    """(method, path, query, body) for a parsed command line. read_secret(prompt) asks for a password field;
    read_text(value) turns @file and - into the text they stand for."""
    path = cmd.ability["path"]
    for name in cmd.path_params:
        value = getattr(args, dest({"name": name}, "a"))
        path = path.replace("{" + name + "}", str(value))
    query, body = {}, {}
    raw = getattr(args, "raw_body", None)
    if raw:
        body.update(raw)
    # a field given as null is sent as null (account set --recovery-email null clears it); one not given is left out
    for p in cmd.positionals:
        raw = getattr(args, dest(p, "a"), None)
        if p["nargs"] == "?" and raw is None:
            continue
        if p["nargs"] == "*" and not raw:      # none given (the items came by --ids): the field is left out
            continue
        (query if p.get("in") == "query" else body)[p["name"]] = value_of(p, raw, read_text)
    for p in cmd.options:
        raw = getattr(args, dest(p, "o"), None)
        if p.get("flag"):
            if raw:
                (query if p.get("in") == "query" else body)[p["name"]] = True
            continue
        if raw is not None:
            (query if p.get("in") == "query" else body)[p["name"]] = value_of(p, raw, read_text)
    for p in cmd.secret_required:
        body[p["name"]] = read_secret(f"{SECRET_PROMPTS.get(p['name'], p['name'])}: ")
    for p in cmd.secret_optional:
        if getattr(args, dest(p, "s"), False):
            body[p["name"]] = read_secret(f"{SECRET_PROMPTS.get(p['name'], p['name'])}: ")
    # a query value is text on the wire: a number or a boolean the conversion made goes back to words; a list is the
    # parameter repeated (in=notes&in=files)
    query = {k: ([_query_text(x) for x in v if x is not None] if isinstance(v, list) else _query_text(v)) for k, v in query.items() if v is not None}
    return cmd.ability["method"], path, query, body


def _query_text(v):
    return "1" if v is True else "0" if v is False else str(v)


def missing_required(cmd, query, body):
    """The required options a command line left out (the raw body may have carried them): their option names -- and a field
    REQUIRED_UNLESS names, when neither it nor the field that stands in for it was given (mail send: --to, or --draft)."""
    out = [option_name(p) for p in cmd.options if p.get("required") and not p.get("flag") and p["name"] not in (query if p.get("in") == "query" else body)]
    by_name = {p["name"]: p for p in cmd.options}
    for field, instead in REQUIRED_UNLESS.get(cmd.ability["id"], []):
        if field in by_name and instead in by_name and field not in body and instead not in body:
            out.append(f"{option_name(by_name[field])} (or {option_name(by_name[instead])})")
    return out


def usage_lines(index=None):
    """{id: usage} for every generated command of an index (the shipped copy by default): the command as the help shows
    it, `hearth-cli blocks add <address>`. The API's reference prints the same lines from its own copy of this mapping
    (Hearth::API::CLI); t/63-api-reference.t compares the two over every ability, so a change here reaches the pages."""
    return {c.ability["id"]: "hearth-cli " + c.usage_words() for c in commands(index or shipped_index())}
