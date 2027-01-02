# python3-hearth-chat: hearth-cli's chat commands

Hearth Chat is alpha software. Use it at your own risk: messages can be lost, and it can change or break without notice.

This module adds `hearth-cli chat setup|status|words|wipe-local|start-again|ls|requests|accept|decline|block|
new|send|read|watch|verify|members|add|remove|leave|name|devices|start-again|interactive` (hearth-cli's extension point, docs/chat.md
"hearth-cli chat"). Every command drives `hearth-chat` (package hearth-chat, hearth-chat-core's Rust program): all the
crypto and the device's encrypted store (locked by a device key) are there; this module hands it the profile and the token and shows
what comes back. Standard library only (curses for `interactive`, a QR encoder for `verify`, a WebSocket client for the
live connection).

- The API token goes to hearth-chat over a pipe (`--token-fd`), never on a command line, in the environment or in a file.
- There is no passcode and no lock (hearth-chat 0.3.0): `setup` asks nothing; the device key is kept by hearth-chat in the keyring (`secret-tool`) or, without one, in a 0600 file. `unlock`, `lock`, `lock-settings` and `passcode change` still exist as notes that exit 0 (so a script does not break); the old `--passcode-*`, `--window` and `--wipe-after` options are accepted and ignored. This module never makes, asks for or sees a key or a word.
- If the realm says chat was reset (409 `chat_reset_required`), the chats on this terminal are erased (`hearth-chat wipe-local`) and the person is led back to `setup` (exit 5, as hearth-chat says it). A store from the alpha (words-locked) is the same. A missing chat key is exit 3 and is never erased for the person: `start-again` asks first.
- Message text goes to hearth-chat on standard input; it is shown on the terminal only, never logged.

Tests: `cd cli && python3 -m pytest -q tests/test_chat_core.py` (a fake hearth-chat; `interactive` driven through a pty).
