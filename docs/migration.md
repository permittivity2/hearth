# Moving to Hearth from another system

Hearth takes a domain's people and their things in through plain formats, one verb per kind, so an
older system needs only an exporter that writes them. Nobody resets a password; nothing is copied
twice (every importer leaves what already exists alone, so a run can be repeated).

| what | verb | takes |
|---|---|---|
| accounts, roles, status, password hashes, aliases, blocked addresses | `hearth account import [--dry-run] < accounts.jsonl` | one JSON object per line (`docs/identity.md`, "Importing accounts"); hashes in sha512-crypt, sha256-crypt, bcrypt, yescrypt or argon2 form stay as they are. The old system's per-user masking domains need no rows: every Hearth account owns `<local>.<domain>` by rule (`docs/mail.md`); one whose old label differs from the local part comes in as a catch-all alias, and the blocked addresses under them as paused aliases |
| the DKIM key a domain signs with | `hearth mail dkim import <domain> <selector> [--sign] < key.pem` | the PEM private key; the record DNS already publishes keeps matching (`docs/mail.md`) |
| files | `hearth drive import <email> <dir>` | a directory tree, copied into the account's folder (`docs/drive.md`) |
| notes | `hearth notes import <email> < notes.jsonl` | one JSON object per line: title, body, notebook, pinned, created_at, updated_at (`docs/notes.md`) |
| calendars and address books | `hearth calendar import <email> <file.ics|.vcf> [--name <n>]` | iCalendar / vCard files, one collection each (`docs/calendar.md`) |
| mailboxes | none needed | Maildir to Maildir: `doveadm sync` or rsync into `/var/mail/vhosts/<domain>/<user>/`, then a last delta at the flip |

## Order for one domain

1. Export accounts, import them on the Hearth node (`--dry-run` first), so every later import finds its account.
2. Import the DKIM key the domain signs with (`hearth mail dkim import ... --sign` once mail is about to move; until then it waits as the next key).
3. Files, notes, calendars per account.
4. Mailboxes: a full copy ahead of time, a short freeze, the delta, then the DNS/edge change that sends mail here.
5. `hearth doctor`, a sign-in with an **imported** password, a mail in and out.

## The exporter

The exporter knows the old system; Hearth does not. For the `homelab-*` fleet Hearth replaces, `contrib/homelab-export.pl`
in the repository (not shipped in the package) reads that fleet's database and writes the formats above: `accounts
--domain`, `notes --email`, `calendar --email --out`, `drive --email --out` (the folder tree, from the flat store),
`dkim --domain --kek-config` (decrypts the signer's key with its key-encryption key), `domains`. Run it on a node of the
old fleet, read-only, and pipe or copy the output to the Hearth node. Another system gets another exporter; the
formats are the contract.
