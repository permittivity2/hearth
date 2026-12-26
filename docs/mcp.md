# mcp -- all of hearthd for Claude, over the Model Context Protocol

Hearth has **two MCP servers**, for two different people:

| | the operator's: `hearth mcp` | the account's: `https://api.<base_domain>/mcp` |
|---|---|---|
| for whom | the person who runs the suite, and their Claude | any account of the suite, and their own Claude |
| transport | stdio, started by the client over ssh (`ssh <node> sudo hearth mcp`) | Streamable HTTP, behind nginx on the API nodes |
| authorisation | being allowed to `sudo` on the node | OAuth 2.1 with the suite's login as the consent screen (or any API token) |
| the tools | every verb of every enabled feature on that node (`drive_grants`, `mail_queue`, `hearth_doctor`) | every ability of the API the token may use, run as the account (`notes-list`, `calendar-events`, `mail-send`) |
| scope | the whole node; writes behind `mcp.writes` / `mcp.allow` | one account's own things, within the scopes the person allowed; never the administrator's abilities without the one-hour admin token |
| where it is described | this page | `docs/api.md` "Apps and AI clients", the page `https://api.<bd>/apps-and-ai-clients` behind the suite login, and every ability's reference page (`https://api.<bd>/reference/<id>`), whose MCP tab shows the tool and a `tools/call` body |

The rest of this page is the operator's server. The account's is part of the `api` feature (`Hearth::API::MCP`): one
`claude mcp add --transport http hearth https://api.<bd>/mcp` connects a Claude to a person's own mail, files, notes,
calendar and contacts after they sign in and allow it; the account page lists it under "Connected apps" and
disconnects it. The two share nothing but the protocol: the operator's tools come from the CLI's verbs, the
account's from the API's abilities, and an admin's API token carries the administrator's *abilities* (accounts,
the fleet's state, the requests), not the operator's verbs -- a node is run from a node, as before.

`hearth mcp` is a [Model Context Protocol](https://modelcontextprotocol.io/) server on **stdin and stdout**: an
MCP client -- Claude Code on a workstation, Claude Desktop, anything that speaks the protocol -- starts it
and gets **every verb of every enabled feature as a tool**, plus the top-level reads (`status`, `doctor`,
`config`, `logs`, ...), the manuals as resources, and the effective configuration with its secrets masked.
Claude can then look after a node by calling tools instead of guessing at command lines over ssh.

Nothing listens on a port and no daemon runs: the client starts `hearth mcp` when it needs it (over ssh, for a
node elsewhere) and the process ends when the client closes its end. Being allowed to run it *is* the
authorisation: it runs as root through `sudo`, like the verbs it offers. It is not a feature -- there is
nothing to enable -- so it exists on every node that has hearthd.

## Connecting

Claude Code, on any machine that can `ssh <node>` as a user with passwordless sudo:

```sh
claude mcp add hearth-<node> -- ssh <node> sudo hearth mcp
```

Other clients take the same command in their configuration file:

```json
{ "mcpServers": { "hearth-node1": { "command": "ssh", "args": ["node1", "sudo", "hearth", "mcp"] } } }
```

One server per node (`hearth-node1`, `hearth-node2`): a tool acts on the node it runs on, and the fleet
reads (`hearth_fleet_status`, `hearth_fleet_doctor`) on the node that has `fleet.nodes` reach the rest.

`hearth mcp --list` prints the tools the server would offer here, for a person; `--all` adds the ones held
back and the reason for each.

## The tools

The table is **generated from what the CLI already declares** -- the `verbs` of each feature module, the same
list `hearth <feature> help` prints -- so a verb added to Hearth is a tool the next time a client asks, and the
tool does exactly what the command does, no second implementation.

**Names.** `<feature>_<verb>` runs `hearth <feature> <verb>`: `drive_grants`, `mail_queue`, `dns_records`,
`certificates_status`. The word is the one on the command line, so identity's verbs are `account_list`,
`account_show`, `account_audit`, and certificates' are `cert_status`, `cert_ca`. A verb whose arguments fix a word gets it in the name: `mail_dkim_rotate`
(`hearth mail dkim rotate`), `account_alias_list`, `registrar_glue_set`, `badips_exempt_add`. The top-level
commands are `hearth_status`, `hearth_doctor`, `hearth_features`, `hearth_config`, `hearth_version`,
`hearth_logs`, `hearth_security_facts` (the node's security facts, docs/security.md -- hashes, fingerprints and
counts, never a secret), and `hearth_fleet_status` / `hearth_fleet_doctor` / `hearth_fleet_security` when
`fleet.nodes` is set.

**Parameters.** The verb's argument string becomes the tool's input schema: `<email>` a required string,
`[<email>]` an optional one, `<node>...` a list, `[--into <subfolder>]` an optional string option, `[--replace]`
a boolean, `grant|revoke` an enum (parameter `grant_or_revoke`), `[<size>|default]` a string that may be the
word `default`, `--hours N` an integer. The description of every tool carries the exact command line it runs,
and the summary `hearth <feature> help` shows.

**`--json`.** A verb that takes `--json` is run with it; the tool hands the parsed data back as the result's
`structuredContent` and the JSON text as its text, so Claude gets fields, not a table to read. Verbs without
it return the text they print, stderr after a `-- stderr --` line, and a non-zero exit status noted at the
end (`hearth status` exiting 1 is an answer, not an error). A verb that dies -- a usage error, "not enabled",
"needs root" -- is a tool error (`isError: true`) with the message; the server itself never goes down for a verb.

**Read-only by default.** Every verb is marked `read => 1` or not in its module (`docs/modules.md`): status,
doctor, list, show, accounts, shares, grants, sites, theme, url, zones, records, the `test` probes
(`nginx -t`, `nft -c`, a GTUBE scan) are reads; anything that writes files, the database, units or the
registrar is a write, and when in doubt it is a write. **Reads are always offered. Writes are not, until the
`mcp:` block of `/etc/hearth/hearth.conf` opens them:**

```yaml
mcp:
  writes: true                       # every write verb (except the never list), or:
  allow: [drive.ungrant, account.invite, hearth.apply]   # these alone, as <feature>.<verb> (tool names work too)
```

The server's `initialize` answer tells the client which it is ("This server is read-only: ..." or "Writes are
enabled"), and a write that is not offered is an unknown tool to the client, with the setting that would
offer it in the error message. A top-level block, like `theme:`, not a feature.

**Never**, whatever the config says (`hearth mcp --list --all` shows each with its reason):

| verb | why |
|---|---|
| `account add`, `account passwd`, `account import`, `notes import`, `antispam learn`, `mail dkim import`, `backupserver add`, `registrar provider add` | they read stdin, which is the protocol channel (`account invite` and `account reset-link` do the same jobs without it) |
| `db psql` | an interactive session would take over the channel |
| `registrar buy`, `registrar ns set`, `registrar ns default`, `registrar glue set`, `registrar glue delete`, `registrar contacts set` | a wrong nameserver or glue record takes a domain offline for everyone; buying costs money |
| `backup extract` | a restore writes an archive's files onto the machine |
| `hearth disable`, `hearth forget`, `hearth fleet upgrade`, `hearth fleet apply` | taking features off, changing every node |
| `hearth export`, `hearth import` | the bundle carries the suite's secrets; import reads stdin |

`cert ca` is offered without its `export`/`import` words (the export prints the CA's private key).

## Resources

| uri | what | type |
|---|---|---|
| `hearth://docs/<name>` | the manuals -- `hearth://docs/drive`, `hearth://docs/mcp`, every `docs/*.md`, plus `README` and `DESIGN` | text/markdown |
| `hearth://config` | the effective configuration, merged, **secrets masked** | application/json |
| `hearth://status` | what `hearth status` prints | text/plain |

The manuals are read from `/usr/share/doc/hearthd/` (where the package puts them), or from a checkout's `docs/`
when hearth runs from one.

## Secrets

Anything named like a secret -- `password`, `passwd`, `secret`, `token`, `passphrase`, `api_key`,
`private_key`, `key` -- is replaced by `***` in the config resource, in `hearth_config`, in `hearth config`
itself, and in the audit line's arguments. Keys ending in `_file`, `_path` or `_dir` are left alone: they name
the file a secret lives in, which is how Hearth keeps secrets out of the config to begin with. Verbs that read
a secret on stdin are never tools (above), and `hearth export` is not one because the bundle is nothing but
secrets.

## The audit

Every `tools/call` is one line in the journal, under the syslog identifier `hearth-mcp`: the client, the tool,
its arguments (masked), `ok` or the error, the time it took, and the exit status when it was not 0:

```
hearth-mcp[26612]: client=claude-code_2.0.60 tools/call drive_grants {"email":"ann@example.com"} ok 412ms
hearth-mcp[26612]: client=claude-code_2.0.60 tools/call mail_quota {"email":"ann@example.com","size":"2G"} error "mail: no account ann@example.com" 35ms
```

`hearth logs` shows these lines with everything else; `hearth logs mcp` shows them alone. (An ssh session has no
systemd unit, so the lines are found by their identifier rather than a unit name; `hearth logs` asks journalctl
for both.)

## Protocol

Two generations of MCP are spoken on the same stdin/stdout, and the server answers whichever the client
opens with. The revisions up to **2025-11-25** start with an `initialize` handshake: the server answers with
the client's protocol version when it knows it (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`) and with
`2025-11-25` otherwise, then `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/read`. The
**2026-07-28** revision did away with the handshake: every request names its version in `_meta`
(`io.modelcontextprotocol/protocolVersion`), `server/discover` replaces `initialize`, results carry
`resultType: complete` and the server's identity, list results a cache lifetime; a version the server does not
speak gets the `UnsupportedProtocolVersion` error (-32022) with the one it does. Stdout carries nothing but
protocol messages: a verb's output -- its own, and that of any process it runs -- is caught at the file
descriptor level while it runs; the server's own notes go to stderr, which MCP clients keep for their logs.

## The account's server

The second cut, once "what comes next" here, is built and lives with the API (`docs/api.md`, "Apps and AI clients"):
**Streamable HTTP at `https://api.<base_domain>/mcp`** on the API nodes (no daemon of its own: the API's), **OAuth
2.1** with the suite's login as the authorisation server (PKCE, self-registration of public clients, a consent page
"Allow Claude?", refresh tokens with the API's grace window, a "Connected apps" block on the account page), and
**one tool per ability** the token may use, run in-process as the account -- notes, drive, calendar, contacts, mail,
search, the account's addresses and blocks; the administrator's abilities with the one-hour admin token. It speaks
Streamable HTTP (the 2025-06-18 and 2025-03-26 revisions, stateless JSON answers, the Origin checked), answers a
request without a token with `401` and `WWW-Authenticate: Bearer resource_metadata="https://api.<bd>/.well-known/oauth-protected-resource"`
so a client starts the OAuth flow by itself, leaves out the abilities that carry bytes (a file download or upload has
no tool; the reference says so under each), serves the reference's pages as its resources, and audits every call
(`mcp.call`). The tool names are the ability ids (`drive-list`, `calendar-add`); the reference page of each ability
shows the exact call under its MCP tab, and `https://api.<bd>/llms.txt` lists every ability with its tool. What was
planned and dropped: an admin's token carrying the operator's verbs over the account's server. The verbs stay on
the node, behind `sudo`; the two servers do not cross.
