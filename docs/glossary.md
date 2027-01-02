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

# Signing in, the Entry Code and the Vault

How a person gets in, what opens the phone app, and what the optional Vault protects. Some of it is planned, not built
yet; each entry says which. Words a person reads on a screen are the ones in **bold**; older code and documents say other
words for some of them (noted in each entry).

## password
The account's password. The realm's server checks it when the person signs in. It is never used to decrypt chat or
anything in a Vault: the **four words** are a different secret, and the server never sees them. (When an account also has
**app passwords**, its password is the **main password**.)

## sign-in
Proving to the realm that you are the account: the **password**, then the **second factor** when the account has one. It
gives a browser, phone or terminal a session with the realm's server. It has nothing to do with the keys of chat.

## second factor
A code from an authenticator app, a code mailed to a confirmed recovery address, or a **recovery code**, asked at sign-in
from a device the account does not trust yet. Required for administrators and for enrolling in a **Vault**.

## recovery codes
A short list of one-time codes made when the second factor is enrolled, for when the authenticator is lost. They open the
account's sign-in. They are not the four words and do not open a Vault.

## realm name
What a realm calls itself to people: `MailMasker` for the realm mailmasker.org. Pages, apps and messages use it (the page
titles, the logo text, "MailMasker Vault"). An administrator sets it (`realm_name` in the config; planned, and the existing
`theme.product` is its fallback, and the base domain the last fallback). Not the same as the **base domain**, which is the
realm's technical name.

## Vault
The optional, stronger protection an account may turn on. On screen it is called **`<realm name>` Vault** ("MailMasker
Vault"), never "Hearth Vault". In a Vault, what is stored on the realm's servers is locked with a key only the person can
make, the **root key**, from their **four words**: the **operator** cannot read it, and no one can get it back for the
person. What a Vault covers: **chat** (its history survives losing every device) and **files** in a Vault folder (first
version); **mail** comes later and cannot be read by ordinary mail programs without a bridge; contacts and calendars cannot be
locked this way (the server must read them). A Vault protects what is stored, not mail on its way in: incoming mail reaches
the realm as readable text and is locked the moment it lands. Planned. (Older documents call this "full security at rest".)
Chat itself does not need a Vault: chat is end-to-end private for every account (see **device key**).

## vault availability
Whether an account **may** turn its Vault on: the realm makes it **available** to the account for a term, given by an
administrator (days, months, years, or `0` for no end) or, later, by a payment. Available is not the same as **enrolled**:
availability only allows the person to enrol. Say "available until", never "bought" or "owned" (a realm makes things
available; it is the same wording as a **lease**). When the term ends the person's locked data stays readable with the four
words; what ends is enrolling and new locking (docs/vault.md, planned). A realm may make the Vault available to everyone.

## enrolled (in a Vault)
The account has turned its Vault on: it has a second factor and recovery codes, and has made, saved and proved it has its
**four words**. Only the person decides to enrol. Planned.

## turn off the Vault
What an enrolled person can do at any time, for any reason (for example, the term ended and they cannot pay): the Vault's
locked data is converted back to the realm's ordinary storage **without losing any of it**. It asks for the second factor and
the four words, and can take from a few minutes to several hours, which the person does not have to wait for: it is a
background job that carries on if a node restarts. Chats stay private on the person's devices; the server's locked copy of
the chat history goes only after the turning-off device has downloaded all of it. Afterwards the old four words mean nothing
and the person may enrol again with new ones. An administrator cannot do this for a person, because only the person can
unlock what is locked. At the end of a **vault availability** term the Vault keeps working for a grace period; after it,
what is locked stays locked and readable with the four words, and only new locking stops. Planned.

## four words
Four random words Hearth generates for a person **when they enrol in a Vault** (shown as **your four words**). They are the
only key to the Vault: the realm cannot reset them and its server never has them. Older code and documents call them the
**passcode**; pages people read say **words**. They are typed rarely: to add a device that no other device of the person can
approve, and after everything is lost. About 51 bits, stretched with a slow memory-hungry function (Argon2id, 256 MiB), which
is what keeps them safe without a server-side secret. (Built today for chat: docs/chat.md "Strict setup". Planned: moved to
the Vault enrolment.)

## root key
The key the **four words** derive. It locks what a **Vault** holds on the servers and the person's backups. It is never shown
to people (they see "your four words") and never sent to the server.

## recovery sheet
The printed page (or a PDF to print) with the **four words** and the same words as a QR code, made when a Vault is enrolled.
It can also carry the second factor's **recovery codes**, so one sheet holds what the account needs.

## device key
A key a device keeps in its secure hardware (the Android Keystore, the iPhone's Keychain), a browser keeps as a key the page
cannot read out (WebCrypto), and a computer keeps in its keyring. It locks the chat data stored on that one device, so chat
is private and unreadable to anyone who copies the device's files, **without the person typing anything**. It is never sent
anywhere. Losing the device loses its copy of chat unless the account is in a **Vault** (which keeps a locked copy of the
history) or another of the person's devices can approve a new one.

## Entry Code
The code that opens the **phone app**, the whole app (mail, drive, chat): **nothing else opens it**, not even the phone's Face
ID or fingerprint. Phones only; a browser and the terminal do not have one. It is a **gate**, not encryption: what protects
the data on the phone is the **device key**. The person chooses one of: 4 to 32 characters; 4 to 10 pictures picked in order
from a grid of animals, of cars or of food; the grids are 24 pictures each and every picture has a spoken name for screen
readers. Forgetting it loses nothing: signing in again with the password (and second factor) lets the person choose a new one.
It is asked again after a time away (`entry timeout`), after the phone restarts, and after a **hidden lock**. Planned.
(Today's app lock: Face ID or the phone's lock, chosen in Settings.)

## entry timeout
How long the phone app stays open after the person leaves it before the **Entry Code** is asked again. Typed in minutes or
with units (`90`, `2d4h5m`; `w`, `d`, `h`, `m`). The realm sets a **default** (15 minutes) and a **maximum** (28 days); the
person may choose any length up to the maximum in Settings. Planned.

## wrong-code wait
What a wrong **Entry Code** costs: three wrong tries in a row wait 10 minutes; each further wrong try waits longer -- 1
hour, 12 hours, 1 day, 1 week, 1 month, 1 year, 10 years, 100 years. A right code starts the count again. It keeps a
curious friend out; it is not the protection of the data. Anyone who knows the password can choose a new code at once.

## hidden lock
A spot in the phone app, never labelled, where a long press locks the app at once (the keys leave memory and the next
opening asks for the **Entry Code**): for when a phone has to be handed over. Settings say where it is. The app's
picture in the phone's recent-apps list is blank while locked, and a notification shows no message text while locked.

## set up chat, add a device, start again
**Set up chat**: the first time; nothing to type, the device key is made by the device. **Add a device**: one more phone,
browser or terminal of the same person, with the same chats (planned: approved from a device already set up by scanning a QR
code; in a Vault also by typing the four words). **Start again**: erase this device's chats and make a new identity; earlier
chats cannot be read afterwards.

## reset
The one-time wipe of every chat setup made during the alpha, done by the upgrade to hearthd 0.147.0 (`hearth chat
reset-status` says when). Every device shows "Chat has been reset. Set it up again." and starts fresh. (One more is planned
for the move to device keys; only the two test accounts have chat.)

## chat identity
The key pair that makes a person's chats theirs: other people's devices trust it. One per account; each of the account's
**chat devices** is a member of every conversation under it.

## operator
The person who runs a realm: the one who installs and upgrades Hearth and holds the administrator role. The operator
cannot read chats: the server holds only scrambled copies and never has a device's key or the **four words**. One caveat:
in a browser the chat's code is the page the realm serves, so a browser has to trust its operator; the phone apps and the
terminal client do not.
