# registrar -- your domains at their registrars

`hearth enable registrar` turns on a pure-CLI feature (no daemon, no packages): list the domains you
own, read and set their nameservers, create glue records for your own nameservers, read and replace
WHOIS contacts, check availability. One provider interface; **Namecheap** is the first implementation.

## Setting up an account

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
hearth registrar glue <domain> <host> set <ipv4>  create or update it
hearth registrar glue <domain> <host> delete
hearth registrar contacts <domain> [--yaml]       registrant, admin, tech and billing contacts
hearth registrar contacts <domain> set <file.yml> replace all four from a file
hearth registrar search <name> [<name>...]        availability
hearth registrar buy <domain>                     not implemented yet (a deliberate manual step)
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
resolvers learn the AAAA from the zone after their first IPv4 contact, so nothing is lost.

## Contacts

`hearth registrar contacts example.org --yaml > c.yml`, edit, then `sudo hearth registrar contacts
example.org set c.yml`. All four roles (registrant, admin, tech, billing) must be present, each with
first_name, last_name, address1, city, state, postal_code, country, phone (`+1.5555550100` form) and
email. Known fields: organization, first_name, last_name, job_title, address1, address2, city, state,
state_choice, postal_code, country, phone, phone_ext, fax, email.

## The standing of a domain

`standing($domain)` -- every driver has it from the base class, built on `info` (and on the account's list entry when
the caller has it, where Namecheap keeps the lock and auto-renew flags) -- is what the domains feature records
(docs/domains.md): `ok` (registered, not expired, an ordinary status -- Ok, Active, Locked -- and owned by the
account), `problems` in words, `status`, `expires` and `days_left`, `locked` (the transfer lock: reported, never a
fault), `auto_renew`, `whois_privacy`, the `nameservers` the registrar holds.

## Adding a registrar

The registrar feature talks to one interface, `Hearth::Registrar::Provider` (its header lists the methods). A new
registrar is a class `Hearth::Registrar::Provider::<Name>` that

1. says its `type` and checks its config entry in `validate_cfg($class, $name, $cfg)` (a list of problems in words);
2. implements what the registrar's API can do -- `domains`, `info`, `nameservers` for reading (the domains checks need
   these three), `set_nameservers` and `set_default_nameservers` (the domains feature's one write per domain: Add, Set
   glue, Remove with restore_registrar_dns -- docs/domains.md), `glue`, `glue_set`, `glue_delete`, `contacts`,
   `set_contacts`, `check_available`, `verify`; a method it leaves out dies "not supported by <type> accounts";
3. never takes a secret from the command line (a key file read at call time) and never puts one in an error;
4. is named in `%TYPES` in `Hearth::Registrar::Provider`.

There is no method for buying, renewing or paying, by design: a purchase stays a step at the registrar's own site.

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
