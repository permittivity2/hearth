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

## Namecheap notes

- Every call is an HTTPS POST to `https://api.namecheap.com/xml.response` with `ApiUser`, `UserName`,
  `ApiKey`, `ClientIp` and `Command`; the answer is `<ApiResponse Status="OK|ERROR">`. Errors come back as
  `<Error Number="...">text</Error>` and hearth reports them as `namecheap (<account>): <command> failed:
  <number> <text>`.
- `ClientIp` must be the whitelisted address, and the call must actually come from it.
- SLD/TLD split at the first dot (`example.co.uk` → `example` + `co.uk`).
- Dates are converted from Namecheap's `MM/DD/YYYY` to ISO.
