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
| `src/engine.js` | the engine around the core (`ChatClient`, `ChatStore`): first use, opening with the device key, sync, sending, groups, safety numbers, settings; no DOM (the Node tests drive it) |
| `src/idb.js` | the IndexedDB bridge of the encrypted store, and the wrapped device key (a non-extractable AES-GCM key and the core's 32-byte device key wrapped by it) |
| `src/vault-enrolment.js` | **the Vault's pieces, not in chat's flow** (V2b): the four words the core makes, Save to password manager, Print recovery sheet, typing them once, the ten-animal grid; kept and tested, shown only on the preview route |
| `src/passcode.js` | the Vault's animal rule (exactly ten), the animals in the core's order, the grid's shuffle |
| `src/words.js` | the copy deck (setup-copy.md: section 10 = chat's own lines, section 9 = the Vault enrolment, keys exactly) and a few extra lines: the only place the page's setup words live |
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
  the alpha notice lives in sessionStorage; IndexedDB also holds the chat reset epoch this browser set up under, a number), or IndexedDB in clear.
- Uses an HTML sink (`innerHTML` and friends), `eval`, inline script or inline style. `t/96-chat-web-client.t` greps
  for all of these.
- Keeps anything readable on the device: every value (MLS state, messages, names, previews, reactions, verified marks,
  the search index, the cursor) is in the core's encrypted store (XChaCha20-Poly1305; the data key wrapped by the
  device key, 32 random bytes from the core). IndexedDB holds the store's records (blinded names, ciphertext), the
  device key wrapped by a non-extractable AES-GCM CryptoKey (an object the browser will not export) and the reset epoch.

## Setting up and opening (the Vault model, step V1a)

There is no passcode, no words and no lock. First use is the title **Private chat**, one sentence ("Only the people in a chat
can read it. Not even <realm name>.") and one button, **Set up chat**. The Worker asks the core for a device key
(`generate_device_key`), wraps it with a non-extractable AES-GCM `CryptoKey` of this browser (kept in IndexedDB), opens the
core's store with it (`create_with_device_key`), and registers the device; the key bytes exist in memory only while the
store is opened and are then zeroed. Opening later is the same wrap in reverse (`open_with_device_key`), with nothing typed.
The realm name is the chat shell's `data-realm-name` when it has one, else the theme's logo name, else the base domain.
Anything that can run code in this origin can ask the browser to unwrap the key: it stops a copied profile and a server,
not a hostile script (hence "Verify this page"). One tab holds the store at a time (Web Locks); another tab says so and can
take over. Verified marks live in the core's trust store (`set_verified`), which drops one when the person's identity key
changes. **Settings** shows the browser's name in the device list (changing it comes later) and **Forget chat on this
browser**.

The four words, the recovery sheet ("Print recovery sheet", its QR), "Save to password manager" and the ten-animal grid are
the **Vault's** (V2b) and live in `src/vault-enrolment.js`; the page shows them only on `#/vault-preview` and only when the
host page sets `data-vault-preview="1"` on `#chat-app` (the test harness does, the realm's chat site never does).

## The reset (hearthd 0.147.0)

`reset_epoch` is recorded in IndexedDB (`keys` store, key `epoch`) when a device is set up, read **before** the store is made
(`GET /api/devices`) and sent as `setup_epoch` with the device registration. The page wipes the local chat store (the core's
`wipe_local_chat_store`, plus the wrapped device key and the epoch, which the core cannot reach) and shows "Chat has been reset. Set it
up again." / "Set up chat" when any answer carries a greater `reset_epoch`, the relay answers 409 `chat_reset_required`, the
relay has no identity for an account the device thinks is set up, the store is in an old format (the core's `format()` says `old`: every store of the words-locked alpha), no epoch is recorded with it, or the wrapped device key is missing or does not open it. Tested in `tests/strict.test.mjs` and `tests/e2e/strict.mjs`. A conversation Welcome that would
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
node --test contrib/chat-web/tests/*.test.mjs      # Node 22: the QR encoder, the animal rule, the alpha words, the copy deck, the live connection's rule (fake clock), the engine with the real WASM through the relay stub, the one-click setup, the device key and the reset (strict.test.mjs)
node contrib/chat-web/tests/e2e/setup.mjs [DIR]    # the one button, the wrapped device key, the reset, and the Vault's pieces on the preview route, in headless Firefox
node contrib/chat-web/tests/e2e/run.mjs [DIR]      # headless Firefox (WebDriver BiDi, no dependency) through tests/harness/server.mjs; screenshots into DIR
prove -l t/96-chat-web-client.t                    # the build, the manifest, the static rules
```

`tests/relay-stub/relay.mjs` is a copy of the core's relay model (its header names the core commit) with the server's reset model added (`reset_epoch`, `setup_epoch`, `chat_reset_required`, `relay.reset()`).
`tests/e2e/real.mjs` runs a browser against a real realm's chat site (the sandbox proof); `tests/e2e/combined.mjs`
runs one beside two terminal accounts (hearth-cli chat) on the same relay (docs/chat.md).
