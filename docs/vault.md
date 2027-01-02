# vault -- the realm's name, the Entry Code's settings, and who may turn a Vault on

The words are the glossary's (`docs/glossary.md`, "Signing in, the Entry Code and the Vault"). This page is what the server
of this release (0.148.0) does: the **realm name**, the **realm settings** the phone apps read, **Vault availability** (who
*may* enrol, for how long), and the second chat reset. **Enrolling in a Vault, the four words, the recovery sheet and
turning a Vault off are not built yet**: what they will do is written here as the plan so that the settings and the
contract already say the same thing.

## What a Vault is, and what "available" means

A **Vault** is the optional, stronger protection an account may turn on: what the realm's servers store for the account is
locked with a key only the person can make (from their **four words**), so the operator cannot read it. It is called
`<realm name> Vault` on screen ("MailMasker Vault"). First version: **chat history** and a **Vault folder** of the drive;
later mail; never contacts and calendars.

Chat itself is private for everyone, with or without a Vault: that is the device key's job, not this page's.

**Available** is not **enrolled**. *Available* means the realm lets the account turn its Vault on, for a term: an
administrator granted it (days, weeks, or no end), or the realm makes it available to everyone, or (later) a payment did.
*Enrolled* means the person did it: second factor, recovery codes, four words, recovery sheet. This release records
availability only; `enrolled` is `false` for everyone until the enrolment step exists, and **an administrator can see
that an account is enrolled, yes or no, and nothing else about it.**

## The realm's name

`realm_name` is a top-level setting (beside `base_domain`), set by an administrator:

```yaml
realm_name: MailMasker
```

What the realm calls itself to people: page titles, the logo text, mail footers, "MailMasker Vault". It is **not** the base
domain, which is the realm's technical name. Resolution, in one function (`Hearth::Realm::name`):

1. `realm_name`, else
2. `theme.product` (what the theme's product has always been), else
3. the base domain (`mailmasker.org`).

So an install that sets nothing looks exactly as before. The theme's `product` (page titles, logo alt text, footers)
resolves through it. `hearth status` prints it (`realm mailmasker.org (MailMasker)`, and `realm_name` in `--json`), and the
account answer carries it (`realm_name`, a string). It is up to 60 characters, no line breaks or `<>`; the doctor (the login
feature's check) names one that is not. It is carried by `hearth export | hearth import` like the theme block, so a joining node has the same name.

## Durations: minutes, or units

Every length of time a person or an administrator types for these settings is read by one parser
(`Hearth::Duration::parse_minutes`):

| Typed | Means |
|---|---|
| `90` | 90 minutes (a plain number is minutes) |
| `15m`, `12h`, `30d`, `4w`, `6mo`, `1y` | units: `y` year (365 days), `mo` month (30 days), `w` weeks, `d` days, `h` hours, `m` **minutes** |
| `2d4h5m`, `1w2d`, `2D 4H` | combined, any case, spaces allowed; largest unit first (`y mo w d h m`), each once; `mo` is read before `m`, so `1mo` is a month and `1m` a minute |
| `0` | zero: where the setting allows it, "no end" / "none" |
| `28d` | 40320 minutes |

A month is always 30 days and a year 365 (these are terms, not calendar dates): `90d`, `6mo` and `1y` work in the verbs, the admin form, the API's `for` and the entry-timeout settings. A mistake is answered in words ("the
duration '1y' is not a length of time: minutes (90) or units y mo w d h m (1y, 6mo, 2d4h5m, 1w; m is minutes, mo is months)"; "longer than the longest allowed, 4
weeks"), never a guess.

## The realm settings

All optional; these are the defaults.

```yaml
features:
  login:
    app:
      entry_code:                 # the phone app's Entry Code (docs/glossary.md)
        default_timeout: 15m      #   asked again after this long away (what a person starts with)
        max_timeout: 28d          #   the longest a person may choose
vault:
  available_to_all: false         # true: every account may enrol (no grants needed)
  grace: 30d                      # after a term ends, how long the Vault keeps working (0 = none)
```

- `default_timeout` must not be longer than `max_timeout`: if it is, phones use the maximum and **the doctor says so** (a
  note, not a problem). A value that is not a duration is a doctor problem and the default is used.
- The two entry-code values reach the apps through the account answer as **whole minutes** (below): 15 and 40320 by default.
- `vault.available_to_all` is the realm-wide default; it lives in the config, not on the admin page. Individual grants
  are for an account that should have it when the realm default is off.
- `vault.grace` is read by the end-of-term behaviour below (not built yet); it is validated and carried now.

## What the apps read

`GET /api/v1/account` (ability `account`) gained three additive fields. No existing field changed type.

```json
"realm_name": "MailMasker",
"app": { "connect_url": "...", "android_url": null, "github_url": "...",
         "entry_code": { "default_timeout_minutes": 15, "max_timeout_minutes": 40320 } },
"vault": { "available": false, "available_until": null, "enrolled": false }
```

- `realm_name` is always a string. `app` is absent when the realm turned the phone app off (`features.login.app.enabled:
  false`); the other two are always there. An app that does not find `entry_code` uses 15 and 40320.
- `vault.available` is a boolean: a grant of this account is running now, **or** the realm makes the Vault available to
  everyone. `available_until` is an ISO 8601 time, or `null`: **`null` with `available: true` means no end**. `enrolled` is a
  boolean, always `false` for now.
- The same three fields alone: ability `vault-status` (`GET /api/v1/vault`).

## Granting availability

A **grant** says: this account may enrol from `starts_at` to `ends_at` (no `ends_at` = no end). Grants add up: the Vault
is available while any one of them is running; revoking ends every running one; the rows stay as the history. **To change a term, revoke and grant again.**

Who: an administrator, on the account's page, over the API, or an operator on a node.

**The length** is the duration syntax above, or `0` for no end:

```
sudo hearth account vault grant ann@example.com --for 30d --note "alpha friend"
sudo hearth account vault grant ann@example.com --for 2w
sudo hearth account vault grant ann@example.com --for 1y         # or 6mo, 90d, 365d
sudo hearth account vault grant ann@example.com --for 0           # no end
sudo hearth account vault revoke ann@example.com
sudo hearth account vault status ann@example.com                  # available until ...; enrolled: no
sudo hearth account vault list [ann@example.com] [--json]         # every grant, newest first, with the history
```

(`--for` is a global option of `hearth`, so that `--for` is not taken as an abbreviation of `--force`.) The longest grant is
100 years; longer is `0`.

**The admin page**: an account's page (`login.<base_domain>/admin/accounts/show?email=...`) has a **`<realm name>
Vault`** block: "The Vault is available until ..." or "not available", "Enrolled: yes/no", a **Make available for** box (the
duration syntax, `0` = no end) with an optional note, **Revoke** (when a grant is running), and the last five grants. It is
audited as `vault.granted` / `vault.revoked` ("the Vault was made available until 2027-01-31T12:00:00Z (30 days) by
root@example.com -- alpha friend").

**The API** (`docs/api.md` "The Vault"):

| Ability | Call | Who |
|---|---|---|
| `vault-status` | `GET /api/v1/vault` | any signed-in account (read) |
| `vault-list` | `GET /api/v1/admin/vault?account=&active=&limit=&offset=` | administrators |
| `vault-grant` | `POST /api/v1/admin/accounts/<id>/vault {for, note}` -> 201 | administrators |
| `vault-revoke` | `DELETE /api/v1/admin/accounts/<id>/vault` | administrators |

The administrator abilities need the second factor like every admin ability (the one-hour admin token). hearth-cli makes
the commands from the index: `hearth-cli vault status`, `hearth-cli admin vault ls [--account ...]`, `hearth-cli admin vault
grant <account> --for 30d [--note ...]`, `hearth-cli admin vault revoke <account>`.

The tables (schema `identity/034`): `identity.vault_grants` (source `admin`, `stripe` or `realm-default`; `starts_at`,
`ends_at`, `granted_by`, `note`, `created_at`, `revoked_at`), `identity.vault_enrollment` (one row per enrolled account;
nothing writes it yet) and the SQL function `identity.vault_available(account, at, realm_default)`. The realm's default is a
parameter because it is a config setting, not a row. **Stripe** will write a grant with source `stripe` when a payment
clears: that is the hook, nothing else changes.

**Not done yet:** no mail goes to the account when a grant starts or is revoked (TODO: a notice like the security notices,
`docs/notifications.md`).

## When a term ends (the rule; enrolment is not built yet)

This is the behaviour the settings are for, written down so that the end of a term, the realm's grace and an administrator
taking a Vault away all mean the same thing:

- **Reminders** 30 days before the end and at the end.
- **Grace:** for `vault.grace` (30 days) after the end the Vault keeps working as it did, and the person can get it renewed
  or turn it off.
- **After the grace:** nothing is stranded and nothing is stripped without the person. What is locked stays locked and opens
  with the four words. What ends is *new* locking (new files and mail are stored the ordinary way) and new enrolments.
- **An administrator revoking availability does the same.** An administrator cannot turn a person's Vault off: only the
  person can unlock it.
- **Turning it off** (Settings, or `hearth-cli vault off`) is the person's, any time, for any reason; nothing is lost; it may
  take minutes to hours (a background job that converts in place). Re-enrolling later means new words.

## The second chat reset (epoch 2)

Release 1's chat stores are locked with the four words; from now on a device keeps its chat store under its own device key and
the words belong to the Vault. The two kinds of store cannot be told apart, so schema `chat/005` does what `chat/004` did:
it removes every account's chat setup (`docs/chat.md` "The reset at upgrade": what goes, what stays) and records **reset epoch
2** beside epoch 1. The relay tells clients `reset_epoch: 2`; a client that set up under epoch 1 is refused `409
chat_reset_required` and must wipe and set up again; `hearth chat reset-status` shows it. A realm with no chat data records
epoch 2 with zeros.

**Release order.** The migration runs at the first `hearth apply` after the upgrade. Clients that set up under epoch 2 (the
device-key chat) must be out first; upgrade the realm last, or the people in the alpha set chat up twice.

## What is planned

- Enrolment (second factor, recovery codes, four words, recovery sheet, proof of the words), the Vault's locked key bundle
  and chat history, adding a device with the words; turning the Vault off as a resumable job; the Vault folder of the drive;
  mail in a Vault; a payment (Stripe) that makes the Vault available for a term.
- The end-of-term reminders and the grace above.
- A notice mail when a grant starts or ends.
