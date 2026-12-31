# Glossary

The words Hearth's pages, commands, messages and documents use, and what each one means. Two of them used to
be mixed up and are now kept apart on purpose: a **domain** is always a DNS domain name, a
**realm** is always one whole Hearth installation.

## realm
One Hearth installation: every node that shares one database, one login and one set of accounts. A realm is
identified by its **base domain**, so "the realm example.com" is the installation whose base domain is
`example.com`. Two installations (say a test one and a production one) are two realms; they never share
accounts, and a node of one trusts a node of the other only when vouched for by hand (`hearth fleet trust`).

In the config a realm is named by `realm:` or, the older spelling, `base_domain:` (both are read and mean the
same; set one). The API answers that carry `base_domain` also carry `realm` with the same value. Older text,
code and the configuration keys sometimes say **suite** for a realm: they are the same thing.

## domain
A DNS domain name: `example.com`, `example.org`, `my-family.net`. A realm serves many domains -- its own base
domain and every domain it hosts mail, web sites or DNS for. "The domains" on the admin page, `hearth domains`
and the API's domain abilities are always these DNS names, never realms.

## base domain
The realm's own domain: the one its sites hang under (`login.<base domain>`, `mail.<base domain>`,
`drive.<base domain>`) and the one that names the realm. Every account's address is under it
(`ann@example.com`), and every account owns `<local>.<base domain>` for its masked addresses.

## registrant
Whoever a domain is registered to at its registrar. **The realm (its operator) is always the registrant** of every domain
it registers -- for a term of a year up to ten, at its own registrar account -- and a domain is never registered in an end
user's name. Hearth says **register** for what the realm does at a registrar; it never says an account buys, owns or
purchases a domain.

## lease
What an account has of a domain the realm registered: a part of what the domain does -- its mail, its catch-all, every
address and masked address at it -- for a term of whole years (`hearth-cli domains lease|renew`), free for now. A lease
carries no registrar action, no DNS of the account's own, no transfer and no nameserver or glue control. The account
holding a lease is the domain's **holder**; when the lease ends (removed, expired after its grace, revoked) the domain goes
back to the realm and mail to it is refused. Not to be confused with an account's **personal domain**
(`<local>.<base domain>`), which is every account's for as long as the account is (docs/domains.md "Leasing domains").

## node
One machine (a container or a virtual machine) running `hearthd`. A node belongs to one realm.

## fleet
The nodes of a realm seen together: `fleet.nodes` in the config, `hearth fleet status|doctor|upgrade|apply`,
the fleet screen on the admin page. Nodes talk to each other only through the fleet listener (HTTPS on 8470,
requests signed with the asker's key), never over ssh.

## master
A node whose key the other nodes allow (`hearth fleet allow`), so it may ask them for status, an apply or an
upgrade. A realm may have several.

## feature
One thing Hearth can run on a node -- `mail`, `drive`, `dns`, `login`, ... -- off until `hearth enable
<feature>`. `hearth features` lists them; each has its own page under `docs/`.

## pool
The nodes that run the same feature in one realm. A single node is a pool of one; from the second member a
pool may share a floating address (a **vip**, `features.<feature>.vip`) and shared storage.

## edge
A node in front of the realm that passes the internet's connections (web, mail, DNS) to the nodes that serve
them (`docs/edge.md`).

## account
A person (or a service) that signs in to the realm, with an address under the base domain. An **admin** is an
account with the admin role; admin actions need a second factor.

## app password
A password Hearth makes for one mail program, calendar or contacts app or file manager (IMAP, SMTP submission, CalDAV,
CardDAV, WebDAV), shown once, revocable on its own, good only for the services it was made for and never for a sign-in,
the account page or the API. An account may require them: its **main password** (the account password) is then refused
by those programs -- at once when its owner chose it, after a grace when the realm requires it (off by default;
docs/login.md "App passwords").

## lock
What an account (or its owner, from a security notice mail, in one click) does when someone else may be in: a **locked**
account cannot sign in anywhere and sends nothing, everything that was signed in is signed out -- but mail TO it still
arrives. Its owner unlocks it with a code mailed to the confirmed recovery address or by asking the administrators; a
locked administrator's account is unlocked by another administrator or with `sudo hearth account unlock` on an operator
node (docs/login.md "Locking an account").

## suspend
An administrator's harsh stop (status `disabled`, the admin page's Suspend, `hearth account disable`): no sign-in AND no
mail in or out, until unsuspended. Not the same as a **lock**, which keeps the mailbox taking mail and which the owner can
undo. **Archive** is a suspension meant to stay, out of the day-to-day lists.

## message request

A chat conversation started by someone the account has not chatted with (stage M1 of the chat plan, `docs/chat.md` "Who
may chat with whom"): it waits in the account's Requests until the account accepts it (or replies), declines it or
blocks the one who started it -- who is told nothing either way. Not to be confused with a **request** of the admin page
(`fleet.requests`, a button press waiting for a node).

## chat device

One phone, browser or terminal that chats as an account: its own MLS member in every conversation of the account
(`chat.devices`). Today a list of its own beside the account's devices (`docs/notifications.md` "Relation to the chat's
devices").

## ability
One thing the API can do, at `api.<base domain>/api/v1/...`; the reference lists the abilities the signed-in
account may use (`docs/api.md`). hearth-cli turns each ability into a command and keeps one profile per realm.

## test suite
The tests in `t/` (and `cli/tests/`): the Perl and Python tests of Hearth itself, nothing to do with a realm.
