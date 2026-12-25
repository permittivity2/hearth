# hearth-cli

The command-line client of a Hearth suite's API (`docs/api.md`, "hearth-cli"): sign in once, then every ability of
`https://api.<base_domain>/api/v1` is a command, with a table by default and `-j` for the JSON. The one part of
Hearth that is Python, on purpose: a Linux user can read it, change it or take it apart for a tool of their own;
nothing here is a privileged client, it calls the same API anyone may.

```sh
hearth-cli login you@example.com            # the password is asked for; the profile example.com is made
hearth-cli whoami
hearth-cli account show
hearth-cli blocks add deals@you.example.com
hearth-cli -j sessions list | jq '.items[].client'
hearth-cli admin fleet show                 # an administrator: the authenticator code is asked for, once an hour
```

The command tree is built from the suite's ability index at run time (`hearth_cli/abilities.py`), so an ability a
newer hearthd adds appears without a change here; `abilities.json` is the copy the package ships for the man page
and for tab completion before the first sign-in, kept equal to the server's by `t/64-cli-abilities.t`.

Tests: `cd cli && python3 -m pytest -q` (a fake API runs in-process). The Debian package is built with hearthd from
the repo root: `dpkg-buildpackage -us -uc -b` makes `hearthd_*.deb` and `hearth-cli_*.deb`.
