# Feature modules

A **feature** is a manifest in `/usr/share/hearth/features/<name>.yml`: packages to install,
systemd units to gate, ports, a RAM/disk footprint, certified daemon versions. The reconcile step
(`hearth apply`) handles all of that generically. A feature that also needs **commands of its own**
names a Perl class in its manifest:

```yaml
name: registrar
summary: Domain registrar API -- domains, nameservers, glue records, contacts
module: Hearth::Registrar
```

Then `hearth registrar <verb> ...` dispatches to that class. `hearth <feature> help` lists the verbs.
A `command:` key puts the verbs under another word (`identity` answers to `hearth account ...`).

## The class

```perl
package Hearth::Registrar;
use parent 'Hearth::Module';

sub verbs ($self) {
    return (
        { name => 'domains', args => '[--provider <name>]', summary => 'every domain, live', code => 'cmd_domains', root => 1 },
        ...
    );
}
sub check ($self)       { return { problems => [...], notes => [...] } }   # for `hearth status`
sub reconcile ($self)   { ...; return ('created the role') }                # after enable/apply, once units run (not at boot)
sub status_text ($self) { return '2 accounts, 1 domain pinned' }           # UNITS column when there are no units
sub cmd_domains ($self, @args) {
    my $o = $self->getopts(\@args, 'provider=s');       # the verb's own options
    die "usage: hearth registrar domains [--provider <name>]\n" if @args;   # usage error -> exit 2
    ...
    if ($self->opt('json')) { $self->json($data); return 0 }               # global --json
    $self->say(table([...], @rows));
    return 0;
}
```

What the base class gives you: `$self->config` (the `Hearth::Config`), `$self->fcfg` (the hash under
`features.<name>` in the effective config), `$self->opt('json'|'dry-run'|'verbose'|...)`, `say`,
`say_err`, `json`, `getopts`, `dry_run`. The CLI (`$self->cli`) has `need_root` and `ensure_enabled`.

Rules the dispatcher enforces:

- A verb runs only when the feature is **enabled** (`hearth enable <feature>`); `help` always works.
- `root => 1` verbs need root (exit 3 otherwise), like `enable`/`disable`.
- `die "usage: ..."` is exit 2; any other `die "...\n"` is exit 1. Carp suffixes are stripped.
- Options: the global parser (`--json`, `--dry-run`, `--verbose`, `--quiet`, `--force`) takes its own and
  **passes unknown options through** to the module, which parses them with `getopts`. Built-in commands
  reject leftovers.
- `check()` runs inside `hearth status` for enabled module features: every *problem* is printed and makes
  status exit 1; a *note* is only printed. Keep `check()` cheap and offline (no API calls).

## Config ownership

A module's settings live under `features.<name>` like everyone else's. When a verb has to **write**
config, it edits the feature's drop-in `/etc/hearth/config.d/<name>.yml` through
`$self->config->update_feature($name, sub ($f) { ... })`, which read-modify-writes the hash under
`features.<name>` in that file and leaves the user's other keys alone. Never write `hearth.conf`.

## Secrets

A secret (API key, password) lives in its **own file** under `/etc/hearth/secrets/` (directory 0700, file
0600, root), named in the config as `<something>_file`. It is read when the call is made
(`Hearth::Util::read_secret`), never printed, never put in an error message, never taken as a command-line
argument: a verb that needs one reads it from **stdin** (`hearth registrar provider add` does) and writes
the file with `Hearth::Util::write_secret`. Tests set `HEARTH_SECRETS_DIR`.

## Testing a module

Everything injectable: `Hearth::Module->new(cli => ..., config => ..., fcfg => ...)` plus whatever your
module takes in `init` (the registrar takes `http`, a code ref, so the tests feed canned API answers and
record every request). `t/04-modules.t` is the dispatcher test with an in-line demo module;
`t/05-registrar.t` is a full example.
