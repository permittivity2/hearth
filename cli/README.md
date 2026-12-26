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
hearth-cli drive ls Photos                  # files: name, size, kind
hearth-cli drive put --dir Photos a.jpg b.jpg    # streamed up as multipart; a folder goes up whole
hearth-cli drive get Photos/a.jpg -o a.jpg  # a file answer is saved (-o - for standard output)
hearth-cli notes new "Shopping" --body @list.md
hearth-cli search garden plans
hearth-cli mail ls                          # uid, date, from, subject
hearth-cli mail send --to ann@example.com --subject "The plan" --text @plan.txt
hearth-cli admin fleet show                 # an administrator: the authenticator code is asked for, once an hour
```

The command tree is built from the suite's ability index at run time (`hearth_cli/abilities.py`), so an ability a
newer hearthd adds appears without a change here; `abilities.json` is the copy the package ships for the man page
and for tab completion before the first sign-in, kept equal to the server's by `t/64-cli-abilities.t`. The few
commands whose arguments the record's rule would spell badly are listed in `ARGUMENTS` there (`search <words>`,
`drive mv [<paths>...] <to>`, `mail send --to ... --text ...`); an answer that is a file (a download, a zip, an
attachment, the notes export) is saved, `drive put` streams files and folders up, `--body-file <path>` sends a raw
JSON body from a file, a field of prose takes `@file` or `-`.

Tests: `cd cli && python3 -m pytest -q` (a fake API runs in-process, the drive, notes, search and mail included, with
a multipart parser for the uploads). The Debian package is built with hearthd from the repo root:
`dpkg-buildpackage -us -uc -b` makes `hearthd_*.deb` and `hearth-cli_*.deb`.
