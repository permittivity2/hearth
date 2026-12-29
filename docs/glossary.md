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

## ability
One thing the API can do, at `api.<base domain>/api/v1/...`; the reference lists the abilities the signed-in
account may use (`docs/api.md`). hearth-cli turns each ability into a command and keeps one profile per realm.

## test suite
The tests in `t/` (and `cli/tests/`): the Perl and Python tests of Hearth itself, nothing to do with a realm.
