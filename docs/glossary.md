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

## lock (an account)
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

# Signing in, and the keys of chat

How a person gets in, and what protects chat. Some of what follows is planned, not built yet; each entry says which.
Words a person reads on a screen are the ones in **bold** below; older code and documents say other words for some of
them (noted in each entry).

## password
The account's password. The realm's server checks it when the person signs in. It is never used to decrypt chat: the
**four words** are a different secret, and the server never sees them. (When an account also has **app passwords**, its
password is the **main password**.)

## sign-in
Proving to the realm that you are the account: the **password**, then the **second factor** when the account has one. It
gives a browser, phone or terminal a session with the realm's server. It has nothing to do with the keys of chat.

## second factor
A code from an authenticator app, a code mailed to a confirmed recovery address, or a **recovery code**, asked at sign-in
from a device the account does not trust yet. Required for administrators. Not the same as the **four words**.

## recovery codes
A short list of one-time codes made when the second factor is enrolled, for when the authenticator is lost. They open the
account's sign-in. They are not the four words and do not decrypt chat.

## four words
Four random words Hearth generates for a person when chat is set up (shown as **your four words**). They are the only key to
the person's chats: Hearth cannot reset them and the realm's server never has them. Older code and documents call them the
**passcode** (or the root key); pages people read say **words**. The same words are typed to add a device when none of the
person's other devices can approve it, and after everything is lost. About 51 bits, stretched with a slow memory-hungry
function (Argon2id, 256 MiB), which is what keeps them safe without a server-side secret. (`docs/chat.md` "Strict setup".)

## root key
The key the **four words** derive: it protects a person's chat keys on a device and in the person's backups. It belongs to
**chat only** today; nothing else in Hearth is encrypted with it. Not shown to people: they see "your four words".

## recovery sheet
The printed page (or a PDF to print) with the **four words** and the same words as a QR code, made when chat is set up.
Planned: it can also carry the **recovery codes** of the second factor, so one sheet holds what an account needs.

## device key
A key a phone keeps in its secure hardware (the Android Keystore, the iPhone's Keychain) and a computer keeps in its keyring,
so that a device can open chat again without anyone typing the **four words** every time. Phones use one today for the
cached unlock; the terminal's keyring use is planned. Only this device can use it; it is never sent anywhere.

## chat unlock
Making one device's chat data readable for a while: after the person unlocks, chat opens without asking again until the
**unlock window** ends, the computer restarts, or the person locks chat. It applies to **chat only**: mail, drive and
calendars are held by the server and are not locked this way. Not to be confused with unlocking a **lock**ed account,
and not the same as the **app lock**.

## unlock window
How long a **chat unlock** lasts. Today a choice of presets (every time the app opens, daily, weekly). Planned: any length,
typed as minutes or with units (`90`, `2d4h5m`; `w`, `d`, `h`, `m`); each realm sets a **default** (1 week) and a
**maximum** (28 days); and for the first two days after chat is set up the window is a day, so the person types the words
again while they still remember them, then it follows the setting. A restart always needs the words.

## app lock
The lock on the whole Hearth app on a phone: Face ID, a fingerprint or the phone's own lock, asked when the app opens.
It keeps someone who picks up an unlocked phone out of mail, drive and chat alike. It is not the **chat unlock**: the
chat unlock is the chat's own encryption layer and works inside it. (Today the Android app has an app lock; the iPhone's
is off by default.)

## set up chat, add a device, start again
**Set up chat**: the first time, with new **four words**. **Add a device**: one more phone, browser or terminal of the same
person, with the same chats (planned: approved from a device already set up by scanning a QR code; until then, by typing
the four words). **Start again**: erase this device's chats and make new words; earlier chats cannot be read afterwards.

## reset
The one-time wipe of every chat setup made during the alpha, done by the upgrade to hearthd 0.147.0 (`hearth chat
reset-status` says when). Every device shows "Chat has been reset. Set it up again." and starts fresh.

## chat identity
The key pair that makes a person's chats theirs: other people's devices trust it. One per account; each of the account's
**chat devices** is a member of every conversation under it.

## operator
The person who runs a realm: the one who installs and upgrades Hearth and holds the administrator role. The operator
cannot read chats: the server holds only scrambled copies and never has the **four words**. One caveat: in a browser the
chat's code is the page the realm serves, so a browser has to trust its operator; the phone apps and the terminal client
do not.
