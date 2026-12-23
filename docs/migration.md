# Moving to Hearth from another system

Hearth takes a domain's people and their things in through plain formats, one verb per kind, so an
older system needs only an exporter that writes them. Nobody resets a password; nothing is copied
twice (every importer leaves what already exists alone, so a run can be repeated).

| what | verb | takes |
|---|---|---|
| accounts, roles, status, password hashes, aliases, blocked addresses | `hearth account import [--dry-run] < accounts.jsonl` | one JSON object per line (`docs/identity.md`, "Importing accounts"); hashes in sha512-crypt, sha256-crypt, bcrypt, yescrypt or argon2 form stay as they are. The old system's per-user masking domains need no rows: every Hearth account owns `<local>.<domain>` by rule (`docs/mail.md`); one whose old label differs from the local part comes in as a catch-all alias, and the blocked addresses under them as paused aliases. A line without `password_hash` is aliases only, for an account that is here already (a catch-all domain routed into a mailbox of another domain, and the blocks under it) |
| the DKIM key a domain signs with | `hearth mail dkim import <domain> <selector> [--sign] < key.pem` | the PEM private key; the record DNS already publishes keeps matching (`docs/mail.md`) |
| files | `hearth drive import <email> <dir>` | a directory tree, copied into the account's folder (`docs/drive.md`) |
| notes | `hearth notes import <email> [--replace] < notes.jsonl` | one JSON object per line: title, body, format, notebook, folder, pinned, created_at, updated_at; `--replace` overwrites a note of the same title and notebook (`docs/notes.md`) |
| calendars and address books | `hearth calendar import <email> <file.ics|.vcf> [--name <n>]` | iCalendar / vCard files, one collection each (`docs/calendar.md`) |
| mailboxes | none needed | Maildir to Maildir: `doveadm sync` or `rsync -a --exclude='.dovecot.s*'` into `/var/mail/vhosts/<domain>/<user>/`, then a last delta at the flip. The exclude leaves the old system's `.dovecot.sieve` link and `.dovecot.svbin` behind: a dot entry that is no folder in a mailbox root breaks Dovecot's maildir++ (`docs/mail.md`, "Dot entries in a mailbox root"; the mail doctor names any that came along) |

## Order for one domain

1. Export accounts, import them on the Hearth node (`--dry-run` first), so every later import finds its account. **The
   accounts' home domain first:** a domain with no accounts of its own exports only alias-only lines, which need the
   owning accounts to be there.
2. Import the DKIM key the domain signs with (`hearth mail dkim import ... --sign` once mail is about to move; until then it waits as the next key).
3. Files, notes, calendars per account.
4. Mailboxes: a full copy ahead of time, a short freeze, the delta, then the DNS/edge change that sends mail here.
5. `hearth doctor`, a sign-in with an **imported** password, a mail in and out.

## Joining nodes to the suite

A suite is several Hearth nodes sharing one database, one CA and one `fleet` block; Hearth never uses ssh
between them (`docs/fleet.md`). To bring a node in:

1. On the node you administer from (the **master**): `sudo hearth fleet key` -- made once, prints its public line.
2. `ssh master 'sudo hearth export' | ssh node 'sudo hearth import'` -- base_domain, the database, the secrets,
   the CA, the DKIM keys, `fleet.nodes`, the skin (`/etc/hearth/theme/` and the `theme:` block, `docs/theme.md`),
   and the trust: the master's line (and every master the exporting node answers to) is allowed on the node as
   `hearth fleet allow` would. Add the node to `fleet.nodes` on the master.
   A node that already serves another suite (features enabled under another base_domain) refuses the bundle;
   `hearth import --move` takes it over on purpose.
3. On the node: `sudo hearth enable fleet` (with the features it is for). From the master: `sudo hearth fleet
   status` lists it.

Without `export | import` (a node that is not joining the database, or a master added later such as an edge or
the metrics server): `sudo hearth fleet key` on the master, `sudo hearth fleet allow "<that line>" --from <the
master's fleet address>` on each node it asks, by hand.

**The edge, and any node without the dns feature, on a Let's Encrypt suite:** set `fleet.dns: <a dns node's fleet
address>` (or a list of them, tried in order) beside `features.certificates.manager: letsencrypt` (`export | import` carries `fleet.dns` when the
master has it). Its certificate's DNS-01 proofs then go through that dns node's listener, signed with the
node's own master key -- so the dns node allows that key (`hearth fleet allow` there; an edge is usually allowed
already, it asks the nodes for their sites). `docs/fleet.md`, "DNS-01 through the listener". The ssh days left `fleet.user` in some configs and an
`id_ed25519` under `/etc/hearth/fleet/`: delete the config lines, `hearth apply` removes the key, and the
`hearth-fleet@<host>` lines in people's `~/.ssh/authorized_keys` on the nodes are theirs to remove.

## The exporter

The exporter knows the old system; Hearth does not. For the `homelab-*` fleet Hearth replaces, `contrib/homelab-export.pl`
in the repository (not shipped in the package) reads that fleet's database and writes the formats above: `accounts
--domain` (the domain's accounts with their aliases and blocks -- and, as alias-only lines after them, what sits under the
domain but belongs to an account of another domain: that fleet keeps every account at one domain and routes its other
domains into them by a catch-all `@other.example -> ann@home.example`, with the blocked recipients under them owned by
the same account; a domain with no accounts of its own exports only such lines, so import the accounts' home domain
first. A forward to an address that is no account is attached to `--forward-owner`, an account of any domain, else
reported), `notes --email`, `calendar --email --out`, `drive --email --out` (the folder tree, from the flat store),
`dkim --domain --kek-config` (decrypts the signer's key with its key-encryption key), `domains`, `zone --domain
[--base-domain] [--json]` (the domain's records as that fleet's PowerDNS holds them -- its own `powerdns` database -- in
`features.dns.records` form: the mirror a Hearth dns node serves before a nameserver moves, and what the diff against it
is read with. The SOA is left out, Hearth derives it; so are, with `--base-domain`, the apex NS rows that name the
suite's own nameservers (`ns1.<base>`, `ns2.<base>`), which Hearth derives too -- every other NS row stays, with its glue
A/AAAA rows: an apex that names other nameservers (pasted, it displaces the derived apex NS) and a delegation inside the
zone; without `--base-domain` every NS row stays and the header comment says so. The old zone's `LUA` `ifportup` records
come out as comments -- they are what `features.dns.health_aware: true` derives, `docs/dns.md`) and `roundcube-contacts --email` (the account's Roundcube address book as one vCard 3.0 file, its groups
as labels, for `hearth contacts import`, which puts it in the suite's address book). Run it on a node of the
old fleet, read-only, and pipe or copy the output to the Hearth node. Another system gets another exporter; the
formats are the contract.
