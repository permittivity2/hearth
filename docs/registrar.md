# registrar -- your domains at their registrars

`hearth enable registrar` turns on a pure-CLI feature (no daemon, no packages): list the domains you
own, read and set their nameservers, create glue records for your own nameservers, read and replace
WHOIS contacts, check availability. One provider interface with two registrars: **Namecheap** and **Porkbun**
(and `fake`, the test driver). At Porkbun a domain can also be **bought**, behind a guard (`hearth domains buy`,
docs/domains.md "Buying a domain").

## Setting up an account

### Namecheap

Enable the API on the Namecheap account (Profile → Tools → API Access), whitelist the public IPv4
address the calls will come from, then:

```sh
sudo hearth enable registrar
sudo hearth registrar provider add main --type namecheap --user <login> --client-ip <whitelisted ipv4>
#   API key for main (not echoed): ...           <- typed at the prompt, or piped: `... < keyfile`
sudo hearth registrar provider check main          # one cheap API call proves the credentials
```

That writes `features.registrar.providers.main` to `/etc/hearth/config.d/registrar.yml` and the key to
`/etc/hearth/secrets/registrar-main.key` (root, 0600). The key is never on a command line and never
printed. Add `--sandbox` for Namecheap's sandbox API (api.sandbox.namecheap.com), and `--key-file
<path>` to point at a key file you already have instead of typing it.

### Porkbun

At porkbun.com/account/api: create an API key with the scopes it needs (`read` and `domains` for the reads and the
nameserver/glue writes, `purchase` for `hearth domains buy`; or `full`), put the realm's public addresses on the
key's IP allowlist (the calls leave from the edges' addresses), and set a spend limit you are happy with. For the
`/dns/*` and renew calls a domain's own "API access" switch must be on too (Hearth uses neither yet). An order also
needs the account's phone number and email address verified (`VERIFICATION_REQUIRED` otherwise). Then:

```sh
sudo hearth registrar provider add pb --type porkbun < /path/to/two-line-file    # line 1: pk1_..., line 2: sk1_...
#   or typed: API key for pb (line 1 of 2) / secret API key for pb (line 2 of 2), neither echoed
sudo hearth registrar provider check pb            # ping, then the list: "pb: ok (N domains)"
```

No `--user`, no `--client-ip`, no `--sandbox` (Porkbun has none of them; giving one is a usage error). The two lines
go into the one key file `/etc/hearth/secrets/registrar-pb.key` (root, 0600); `provider add` refuses lines that are
not a `pk1_` and an `sk1_` key and writes nothing. The file travels to the other domains nodes with `hearth export |
hearth import` like any key file (both lines). In config form: `pb: { type: porkbun, api_key_file: ... }`, plus an
optional `default_nameservers: [...]` (what `ns <domain> default` sets; Porkbun's own four by default).

### The fake driver

`sudo hearth registrar provider add test --type fake --state-file /var/lib/hearth/registrar-fake.json` (no key). The
state file must be a JSON file right under `/var/lib/hearth/` (root writes it at the account's first write), whether the
account is added here or through registrar-add; `--user` and `--username` are letters, digits and `. _ @ + -`, 1 to 128.

The same in config form:

```yaml
features:
  registrar:
    enabled: true
    providers:
      main:
        type: namecheap
        api_user: mylogin
        api_key_file: /etc/hearth/secrets/registrar-main.key
        client_ip: 203.0.113.5
    domains:                 # pins; only needed with several accounts
      example.org: main
```

From the API and hearth-cli, an administrator sets an account up without a shell on the domains nodes
(`hearth-cli admin domains registrars add <name> --type <type>`: the key asked for at the prompt, sealed in the fleet
request, written by the domains vip holder) and decides its spend cap, who may buy there and the default for buying:
docs/domains.md "Registrar accounts: caps and who may buy". `sudo hearth domains registrars ...` is the same as root.

## Verbs

```
hearth registrar providers                        the configured accounts (reads config only)
hearth registrar provider add|remove|check ...
hearth registrar domains [--provider <name>]      every domain at every account, live
hearth registrar domain map <domain> <provider>   pin a domain to an account; unmap removes the pin
hearth registrar info <domain>                    registration details and nameservers
hearth registrar ns <domain>                      the nameservers the registry hands out
hearth registrar ns <domain> set <ns1> <ns2> [..] use these nameservers (at least two)
hearth registrar ns <domain> default              back to the registrar's own DNS
hearth registrar glue <domain> <host>             a glue record (nameserver host under the domain; ns1 = ns1.<domain>)
hearth registrar glue <domain> <host> set <ip>    create or update it (Namecheap: IPv4 only)
hearth registrar glue <domain> <host> delete
hearth registrar contacts <domain> [--yaml]       registrant, admin, tech and billing contacts
hearth registrar contacts <domain> set <file.yml> replace all four from a file
hearth registrar search <name> [<name>...]        availability
hearth registrar buy <domain>                     points at `hearth domains buy` (the guarded purchase)
```

`--json` gives machine-readable output everywhere; `--dry-run` shows what a writing verb would do.
All verbs but `providers` need root (they read the key file). Exit 0 ok, 1 the registrar said no or an
account failed, 2 usage.

Which account a domain belongs to: `--provider`, else the pin under `domains`, else the only account
there is, else whichever account lists the domain.

## Running your own nameservers

For `example.org` served by `ns1.example.org` and `ns2.example.org`:

```sh
sudo hearth registrar glue example.org ns1.example.org set 203.0.113.53
sudo hearth registrar glue example.org ns2.example.org set 203.0.113.54
sudo hearth registrar ns example.org set ns1.example.org ns2.example.org
```

Namecheap registers **IPv4 glue only** (its API answers "Parameter IP is TooLong" for an IPv6 address);
resolvers learn the AAAA from the zone after their first IPv4 contact, so nothing is lost. Porkbun takes IPv4 or
IPv6 (`domain/createGlue|updateGlue/<domain>/<host>` with a list of addresses; Hearth sets one).

## Contacts

`hearth registrar contacts example.org --yaml > c.yml`, edit, then `sudo hearth registrar contacts
example.org set c.yml`. All four roles (registrant, admin, tech, billing) must be present, each with
first_name, last_name, address1, city, state, postal_code, country, phone (`+1.5555550100` form) and
email. Known fields (Namecheap): organization, first_name, last_name, job_title, address1, address2, city, state,
state_choice, postal_code, country, phone, phone_ext, fax, email. Porkbun: organization, first_name, last_name,
address1, address2, city, state, postal_code, country, phone, email (its field names are from the documentation, not
yet seen live).

## The standing of a domain

`standing($domain)` -- every driver has it from the base class, built on `info` (and on the account's list entry when
the caller has it, where Namecheap keeps the lock and auto-renew flags) -- is what the domains feature records
(docs/domains.md): `ok` (registered, not expired, an ordinary status -- Ok, Active, Locked -- and owned by the
account), `problems` in words, `status`, `expires` and `days_left`, `locked` (the transfer lock: reported, never a
fault), `auto_renew`, `whois_privacy`, the `nameservers` the registrar holds.

## Adding a registrar

The registrar feature talks to one interface, `Hearth::Registrar::Provider` (its header lists the methods). A new
registrar is a class `Hearth::Registrar::Provider::<Name>` that

1. says its `type`, checks its config entry in `validate_cfg($class, $name, $cfg)` (a list of problems in words) and
   says in `add_spec($class)` what `provider add --type <type>` takes: how many secret lines on stdin (0, 1 or 2),
   the options it refuses, and how the options become its settings;
2. implements what the registrar's API can do -- `domains`, `info`, `nameservers` for reading (the domains checks need
   these three), `set_nameservers` and `set_default_nameservers` (the domains feature's one write per domain: Add, Set
   glue, Remove with restore_registrar_dns -- docs/domains.md), `glue`, `glue_set`, `glue_delete`, `contacts`,
   `set_contacts`, `check_available`, `verify`, and `buy` only where the registrar registers by API; a method it leaves
   out dies "not supported by <type> accounts";
3. never takes a secret from the command line (a key file read at call time) and never puts one in an error;
4. is named in `%TYPES` in `Hearth::Registrar::Provider`.

Renewing, transferring and topping up have no method, by design. `buy` (Porkbun and the fake driver) is never called
but through `Hearth::Domains::Buy`'s guard (docs/domains.md "Buying a domain"); Namecheap keeps "not supported".

`type: fake` (`Hearth::Registrar::Provider::Fake`) is the test driver: its domains live in a JSON file
(`state_file`), every write is recorded in the file's `writes` instead of going anywhere, and a domain with `fail`
makes every call about it die with those words. It is how the domains checks are proven on a sandbox:

```yaml
features:
  registrar:
    providers:
      test:
        type: fake
        state_file: /var/lib/hearth/registrar-fake.json
```

## Namecheap notes

- Every call is an HTTPS POST to `https://api.namecheap.com/xml.response` with `ApiUser`, `UserName`,
  `ApiKey`, `ClientIp` and `Command`; the answer is `<ApiResponse Status="OK|ERROR">`. Errors come back as
  `<Error Number="...">text</Error>` and hearth reports them as `namecheap (<account>): <command> failed:
  <number> <text>`.
- `ClientIp` must be the whitelisted address, and the call must actually come from it.
- SLD/TLD split at the first dot (`example.co.uk` → `example` + `co.uk`).
- Dates are converted from Namecheap's `MM/DD/YYYY` to ISO.

## Porkbun notes

- Every call is an HTTPS POST of JSON to `https://api.porkbun.com/api/json/v3/<path>` with `apikey` and
  `secretapikey` in the body (never in a URL, never in a log line); the answer has `status` SUCCESS or ERROR, a stable
  `code`, a `message` and a `requestId`. Hearth reports an error as `porkbun (<account>): <path>: <a sentence>
  (request <id>)`: `IP_NOT_ALLOWED` (the address is not on the key's allowlist), `API_ACCESS_DISABLED` (the domain's
  switch), `INSUFFICIENT_SCOPE` (names the scope), `DOMAIN_NOT_FOUND`, `VERIFICATION_REQUIRED` (verify the account's
  phone and email at porkbun.com/account), `TLD_NOT_API_REGISTERABLE` (".us can only be registered on the registrar's
  website"), `INVALID_INPUT`, `COST_MISMATCH`, `INSUFFICIENT_FUNDS`, ...; another code as
  the registrar wrote it.
- Calls used: `ping` (verify; `credentialsValid`, `scopes`), `domain/listAll` (1000 a page, `start`),
  `domain/get/<d>`, `domain/getNs|updateNs/<d>` (a `dryRun` first, then the write), `domain/getGlue|createGlue|
  updateGlue|deleteGlue`, `domain/getContacts|updateContacts`, `domain/checkDomain/<d>` (at most 10 in any 10 seconds:
  the driver waits), `domain/getRegistrationRequirements/<tld>` (asked before every order: a TLD with
  `apiRegisterable: false` -- .us, seen live -- is refused in a sentence before anything else; `requiresValidatedAddress`,
  `whoisPrivacySupported` and the term are shown in the dry run), `domain/create/<d>` (buy; one year, the term).
- **Idempotency-Key on every write**: a v4 UUID made once per logical operation and sent again, unchanged, on that
  operation's retries (no answer, a 5xx, a 429, `IDEMPOTENCY_KEY_IN_USE` -- after `Retry-After`, at most a minute, three
  tries), never for another request: the registrar replays the first answer to a key for 24 hours.
  `IDEMPOTENCY_KEY_MISMATCH` (one key, two bodies) is a fault in Hearth and dies at once. Reads and dry runs carry no
  key. For `buy` the key is written to the database before the order leaves (docs/domains.md "Buying a domain").
- Prices: `checkDomain` gives dollars as strings (`"4.43"`); they become pennies by integer arithmetic (443), and
  `create`'s `cost` is sent as that integer (a string or a float is refused: `INVALID_INPUT`).
- Dates (`2027-01-02 10:11:12`) are kept as ISO dates.
- The answers' shapes are in `t/fixtures/porkbun/` with a README saying which were seen live and which come from the
  documentation only (list, get, getNs, glue, contacts, a successful create): the first live domain replaces those.
