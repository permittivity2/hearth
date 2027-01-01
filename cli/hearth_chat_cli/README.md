# python3-hearth-chat: hearth-cli's chat commands

Hearth Chat is alpha software. Use it at your own risk: messages can be lost, and it can change or break without notice.

This module adds `hearth-cli chat setup|status|unlock|lock|lock-settings|passcode change|ls|requests|accept|decline|block|
new|send|read|watch|verify|members|add|remove|leave|name|devices|start-again|interactive` (hearth-cli's extension point, docs/chat.md
"hearth-cli chat"). Every command drives `hearth-chat` (package hearth-chat, hearth-chat-core's Rust program): all the
crypto, the device's encrypted store and the app lock are there; this module hands it the profile and the token and shows
what comes back. Standard library only (curses for `interactive`, a QR encoder for `verify`, a WebSocket client for the
live connection).

- The API token goes to hearth-chat over a pipe (`--token-fd`), never on a command line, in the environment or in a file.
- The four words (the passcode) are made, shown and checked by hearth-chat itself, and asked at the terminal, or read from `--passcode-fd N` / a 0600 `--passcode-file`. This module never makes or sees a word.
- If the realm says chat was reset (409 `chat_reset_required`), the chats on this terminal are erased (`hearth-chat wipe-local`) and the person is led back to `setup`.
- Message text goes to hearth-chat on standard input; it is shown on the terminal only, never logged.

Tests: `cd cli && python3 -m pytest -q tests/test_chat_core.py` (a fake hearth-chat; `interactive` driven through a pty).
