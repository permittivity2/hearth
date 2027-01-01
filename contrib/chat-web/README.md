# Hearth Chat in the browser (the web client, stage M1)

The page `chat.<base_domain>/` runs once the chat daemon finds these files in `features.chat.web_dir`
(`/usr/share/hearth/chat-web`, where the hearthd package installs them: `debian/rules` runs `build.sh`). Plain ES
modules and one stylesheet, no framework, no third-party code but hearth-chat-core's own WebAssembly, nothing from
another site. `docs/chat.md` ("The web client's files") is the server's side.

| File | What |
|---|---|
| `src/app.js` | the page: screens, routes (ids only in the URL), the alpha notice, the footer line, "Verify this page" |
| `src/worker.js` | the dedicated Worker that holds the chat: the WASM, the store, the MLS state, the live connection |
| `src/live.js` | the live connection: WebSocket, the long-poll fallback, the watchdog and wake-ups (below) |
| `src/engine.js` | the engine around the core (`ChatClient`, `ChatStore`): first use, the lock, sync, sending, groups, safety numbers, settings; no DOM (the Node tests drive it) |
| `src/idb.js` | the IndexedDB bridge of the encrypted store, and the non-extractable device key |
| `src/passcode.js` | the strict passcode kinds (four words made by the core, or exactly ten animals), the animals in the core's order, the grid's shuffle |
| `src/words.js` | the copy deck of the strict setup (setup-copy.md section 9, keys exactly) and a few extra lines: the only place the setup's words live |
| `src/animals.js` | the 24 animals as inline SVG, each on its own ground colour; the look-alikes carry an object of their own |
| `src/qr.js` | a small QR encoder (byte mode, level M, versions 1-10) for the safety number |
| `src/alpha.js` | the alpha notice's words, in one constant (the phone apps take them verbatim) |
| `src/ui.js` | DOM helpers: text only as text, no inline style |
| `core/` | hearth-chat-core's browser build, unmodified, with `CORE` (commit, CI run, sha256 of each file) and the licences |
| `import-core.sh` | takes a new core build from its CI run (both runners' SHA256SUMS must agree); `--local DIR COMMIT VERSION` for a release candidate built by hand (CORE then says `ci_run local-build`) |
| `build.sh DEST` | lays the files out with `VERSION` and the manifest `chat-web.sha256` |

## What the page never does

- Puts message text (or a conversation's name) anywhere but the page's own DOM: not in a URL, the title, a
  notification ("New message" only), the console, localStorage (two non-secret preferences only: notifications on/off;
  the alpha notice, the browser-session id and the cached unlock's session secret live in sessionStorage; IndexedDB also holds the chat reset epoch this browser set up under, a number), or IndexedDB in clear.
- Uses an HTML sink (`innerHTML` and friends), `eval`, inline script or inline style. `t/96-chat-web-client.t` greps
  for all of these.
- Keeps anything readable on the device: every value (MLS state, messages, names, previews, reactions, verified marks,
  the search index, the cursor) is in the core's encrypted store (XChaCha20-Poly1305; the data key wrapped by
  Argon2id(passcode) mixed with a non-extractable WebCrypto HMAC key of this browser). IndexedDB holds the store's
  records (blinded names, ciphertext) and the CryptoKey object, which the browser will not export.

## The passcode and the lock (chat release 1, strict)

The passcode is **four words Hearth makes** (the core's generator, 7,772-word list, about 51.7 bits; the page never invents
one), or, as the optional alternative behind *More options*, **exactly ten animals** of the 24-animal grid. There is no PIN
and no free-form passphrase. First use is three screens (`docs/chat.md` "Strict setup"): the four words (Show / Hide, Save to
password manager, Print recovery sheet, "I saved them"), type them once, "Chat is ready". Typed words are normalised by the
core (any case, spaces, commas or hyphens; a scanned sheet's `hearth-words:v1:` text too).

*Save to password manager* is a hidden form (username = the address, password = the four words, `autocomplete=new-password`)
submitted without leaving the page, plus a Credential Management `PasswordCredential` where the browser has one; whether
the browser offers to save is the browser's choice, so the screen also says to print the sheet. *Print recovery sheet*
renders the core's `recovery_sheet` (title, words, QR of `hearth-words:v1:w-w-w-w`, warning, "Made on <date> for <address>") in
a print-only element the print style sheet shows alone.

The animal grid is shuffled every time it is shown and again when the page comes back from the background; it is hidden
(blurred, then not drawn) while the page is not visible or has lost focus. Ask for the words every open, once a day or once a
week; **always after the browser was closed**: the core's "boot session" is, in a browser, an id in `sessionStorage` that
a new tab asks the open tabs for (BroadcastChannel) and makes anew when none answers. Since core 0.1.2 a reload inside the
window resumes only with the cached unlock's **session secret**, which the page keeps in `sessionStorage` (never in
IndexedDB) and hands back at start; "Lock now" and a closed browser lose it. Known limit: a browser that restores a session on
start ("continue where you left off") restores sessionStorage too. From the fifth wrong try each attempt waits longer (30 s,
1 min, 5 min ...); optionally the store erases itself after 5/10/20. "Lock now" forgets the cached unlock (the core's `lock_hard`),
so even a reload asks again. The lock setting changes in place (`set_policy`); *Change my four words* makes new words
(the same three screens' first two) and re-wraps the data key with the core's three-step change. Verified marks live in the
core's trust store (`set_verified`), which drops one when the person's identity key changes. One tab holds the store at a time
(Web Locks); another tab says so and can take over. The lock counters are keyed by the device key (`set_counter_key`, core 0.1.2).

## The reset (hearthd 0.147.0)

`reset_epoch` is recorded in IndexedDB (`keys` store, key `epoch`) when a device is set up, read **before** the store is made
(`GET /api/devices`) and sent as `setup_epoch` with the device registration. The page wipes the local chat store (the core's
`wipe_local_chat_store`, plus the device key and the epoch, which the core cannot reach) and shows "Chat has been reset. Set it
up again." / "Set up chat" when any answer carries a greater `reset_epoch`, the relay answers 409 `chat_reset_required`, the
relay has no identity for an account the device thinks is set up, or the store was made by the alpha build (no epoch recorded,
or a PIN / passphrase kind). Tested in `tests/strict.test.mjs` and `tests/e2e/strict.mjs`. A conversation Welcome that would
replace a live copy is *offered*, not applied (core 0.1.2): a banner with "Use the offered copy" / "Keep mine".

## Dropped connections (the rule; the apps and hearth-cli follow the same one)

`src/live.js`, tested with a fake clock in `tests/live.test.mjs`:
- **Watchdog.** The daemon sends a frame at least every 25 s (a `heartbeat` when nothing else). When **no frame of
  any kind** has arrived for **60 s**, the client closes the socket itself and reconnects **at once** (backoff reset to
  1 s), resuming from its cursor: a half-open connection (after a sleep, a NAT that forgot it) is not waited out.
- **Wake.** On the `online` event and when the page becomes visible again after being hidden: one plain poll
  (`chat-changes`) first so the screen is current, and the socket reopened at once without the backoff (a socket that
  spoke in the last 30 s is kept). In the long-poll fallback the held `/wait` is aborted and re-issued at once.
- **Otherwise** a drop waits 1, 2, 4 ... 60 s with jitter; two sockets that never open switch to the long poll for five
  minutes, then the socket is tried again.
- **The indicator** says `Live` (socket), `Connected` (long poll), `Reconnecting...` (in a gap: a drop, the watchdog,
  a wake) or `Offline` (locked).
- Nothing about the connection is logged, and no frame's content leaves the engine.

## The headers the chat site sends (the server's shell route and every file)

```
Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self';
  connect-src 'self' wss://chat.<bd>; img-src 'self' blob: data:; media-src 'self' blob:; style-src 'self';
  font-src 'self'; manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://login.<bd>;
  require-trusted-types-for 'script'; trusted-types hearth-chat
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin
Cache-Control: no-cache            (the files: revalidated each load; /app/version and the JSON: no-store)
Content-Type: application/wasm     (hearth_chat_wasm_bg.wasm; text/javascript for .js, text/css for .css)
```

The two Trusted Types directives are in the daemon's `csp()` since chat-m1 64a0a20. The page creates exactly one policy, `hearth-chat`, which allows only the Worker's own URL; with them every HTML sink is
refused by the browser (Firefox 162 and Chromium enforce them; the theme's `shell.js` uses no sink). The browser tests
run under them. The shell loads `/app/app.js` (and `/app/app.css`) with the manifest's integrity hashes.

## Tests

```
node --test contrib/chat-web/tests/*.test.mjs      # Node 22: the QR encoder, the strict passcode rules, the alpha words, the copy deck, the live connection's rule (fake clock), the engine with the real WASM through the relay stub, the strict setup and the reset (strict.test.mjs)
node contrib/chat-web/tests/e2e/strict.mjs [DIR]   # the strict setup, the recovery sheet, the unlock and the reset in headless Firefox
node contrib/chat-web/tests/e2e/run.mjs [DIR]      # headless Firefox (WebDriver BiDi, no dependency) through tests/harness/server.mjs; screenshots into DIR
prove -l t/96-chat-web-client.t                    # the build, the manifest, the static rules
```

`tests/relay-stub/relay.mjs` is a copy of the core's relay model (its header names the core commit) with the server's reset model added (`reset_epoch`, `setup_epoch`, `chat_reset_required`, `relay.reset()`).
`tests/e2e/real.mjs` runs a browser against a real realm's chat site (the sandbox proof); `tests/e2e/combined.mjs`
runs one beside two terminal accounts (hearth-cli chat) on the same relay (docs/chat.md).
