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
| `src/passcode.js` | the passcode kinds, the browser's minimums (`Rules::web()`), the strength estimate (a port of the store's) |
| `src/animals.js` | the 24 animals as inline SVG, each on its own ground colour; the look-alikes carry an object of their own |
| `src/qr.js` | a small QR encoder (byte mode, level M, versions 1-10) for the safety number |
| `src/alpha.js` | the alpha notice's words, in one constant (the phone apps take them verbatim) |
| `src/ui.js` | DOM helpers: text only as text, no inline style |
| `core/` | hearth-chat-core's browser build, unmodified, with `CORE` (commit, CI run, sha256 of each file) and the licences |
| `import-core.sh` | takes a new core build from its CI run (both runners' SHA256SUMS must agree) |
| `build.sh DEST` | lays the files out with `VERSION` and the manifest `chat-web.sha256` |

## What the page never does

- Puts message text (or a conversation's name) anywhere but the page's own DOM: not in a URL, the title, a
  notification ("New message" only), the console, localStorage (two non-secret preferences only: notifications on/off;
  the alpha notice and the browser-session id live in sessionStorage), or IndexedDB in clear.
- Uses an HTML sink (`innerHTML` and friends), `eval`, inline script or inline style. `t/96-chat-web-client.t` greps
  for all of these.
- Keeps anything readable on the device: every value (MLS state, messages, names, previews, reactions, verified marks,
  the search index, the cursor) is in the core's encrypted store (XChaCha20-Poly1305; the data key wrapped by
  Argon2id(passcode) mixed with a non-extractable WebCrypto HMAC key of this browser). IndexedDB holds the store's
  records (blinded names, ciphertext) and the CryptoKey object, which the browser will not export.

## The lock

The passcode is a PIN (6+ digits), a passphrase (12+ characters) or the animal grid (9 or 10 of the 24 animals, in
order, no repeats: the browser asks more than the apps' 7). The grid is shuffled every time it is shown and again
when the page comes back from the background; it is hidden (blurred, then not drawn) while the page is not visible or
has lost focus. Ask for it every open, once a day or once a week; **always after the browser was closed**: the core's
"boot session" is, in a browser, an id in `sessionStorage` that a new tab asks the open tabs for (BroadcastChannel)
and makes anew when none answers. Known limit: a browser that restores a session on start ("continue where you left
off") restores sessionStorage too. From the fifth wrong passcode each attempt waits longer (30 s, 1 min, 5 min ...);
optionally the store erases itself after 5/10/20. "Lock now" forgets the cached unlock (the core's `lock_hard`), so even a reload asks again. The lock setting changes in place (`set_policy`) and so does the passcode (the core's three-step change: the old passcode checked, the data key re-wrapped, nothing rebuilt). Verified marks live in the core's trust store (`set_verified`), which drops one when the person's identity key changes. One tab holds the store at a time (Web Locks); another tab says so
and can take over.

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
node --test contrib/chat-web/tests/*.test.mjs      # Node 22: the QR encoder, the passcode rules, the alpha words, the live connection's rule (fake clock), the engine with the real WASM through the relay stub
node contrib/chat-web/tests/e2e/run.mjs [DIR]      # headless Firefox (WebDriver BiDi, no dependency) through tests/harness/server.mjs; screenshots into DIR
prove -l t/96-chat-web-client.t                    # the build, the manifest, the static rules
```

`tests/relay-stub/relay.mjs` is a copy of the core's relay model (its header names the core commit).
`tests/e2e/real.mjs` runs a browser against a real realm's chat site (the sandbox proof); `tests/e2e/combined.mjs`
runs one beside two terminal accounts (hearth-cli chat) on the same relay (docs/chat.md).
