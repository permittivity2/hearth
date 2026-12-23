package Hearth::Module;
use v5.36;
use Carp qw(croak);
use Getopt::Long qw(GetOptionsFromArray);
use JSON::PP ();
use File::Path qw(remove_tree);

# A feature module is the Perl code behind `hearth <feature> <verb> ...`. The
# feature's manifest names the class (module: Hearth::Registrar); the CLI loads
# it when the first word on the command line is that feature.
#
# A subclass provides:
#   verbs()  -> list of { name, args, summary, code => 'method', root => 0|1 }
#               (`help` is built in; `root` verbs need root, like enable/disable)
#   check()  -> { problems => [...], notes => [...] }  config trouble for `hearth status`
#               (a problem makes status exit 1; a note is just printed)
#   status_text() -> one short string shown in the UNITS column when the feature
#               has no units of its own (optional)
#   vip_track() -> what keepalived tracks for the feature's vip (default: its first unit runs; see below)
#   vip_hosts() -> the site names reached at the feature's vip, which the edge sends there (default below)
# and, all optional, idempotent and dry-run aware, the lifecycle hooks the apply
# step calls (each returns the list of things it changed):
#   pre_install(@missing) before the packages go on (debconf seeds, a role file)
#   prepare()     packages present, units not yet started: accounts, config files
#   reconcile()   units running: roles, schemas, reloads (never at --boot)
#   disabled()    the feature is off: undo what only the module knows (a table, a file)
#   forget()      `hearth forget`: the config the module wrote on the host goes; the
#                 packages are still installed at this point, the units stopped
#   data()        what forget keeps unless --data: { what => 'the mailboxes', path => '/var/mail/vhosts' },
#                 or { what => 'the mail schema', db => 1 } for things in the suite's database
#   forget_data() `hearth forget --data`: the default below removes every path entry of
#                 data() (a file, or a whole directory). db entries are the database's:
#                 `hearth forget db --data` drops it, a node sharing the database never does.
# and, for the admin page (docs/fleet.md "Admin requests and facts"), all optional:
#   admin_facts()     a small JSON-able hash of what the admin page shows for this feature on this
#                     node (certificates and their days left, the last backup, the mail queue); written
#                     every minute by `hearth fleet requests run` into fleet.facts, replaced each time
#   admin_requests()  the kinds this feature can run for the page: ( '<feature>.<verb-ish>' => { summary,
#                     code => 'method' }, ... ); the method gets ($self, $args_hashref) and returns its result
#                     lines (a list); it dies on failure, and the message is the result the page shows
#   serves_requests() 1 when THIS node runs the kinds above (default: the feature is enabled here). A
#                     feature that runs them on some nodes only says so (certificates: where it orders the
#                     suite's bundles; fleet: a master) -- a request of its kind is left for such a node
# and the verb methods, which get the remaining command-line words. Options a
# verb takes are parsed with $self->getopts(\@args, spec...). Output goes through
# $self->say / $self->json; errors are plain `die "...\n"` (exit 1), or
# `die "usage: ...\n"` for a usage error (exit 2).

sub new ($class, %o) {
    my $self = bless {
        cli     => $o{cli},
        name    => $o{name},
        command => $o{command} // $o{name},     # the word on the command line
        config => $o{config},
        fcfg   => (ref $o{fcfg} eq 'HASH' ? $o{fcfg} : {}),
    }, $class;
    $self->init(%o) if $self->can('init');
    return $self;
}

sub name    ($self) { $self->{name} }
sub command ($self) { $self->{command} }
sub cli    ($self) { $self->{cli} }
sub config ($self) { $self->{config} }
sub fcfg   ($self) { $self->{fcfg} }
sub opt    ($self, $k) { $self->{cli} ? $self->{cli}{opt}{$k} : undef }
sub dry_run ($self) { $self->opt('dry-run') ? 1 : 0 }

sub say     ($self, @l) { $self->{cli}->say(@l) }
sub say_err ($self, @l) { $self->{cli}->say_err(@l) }
sub json    ($self, $data) { print { $self->{cli}{out} } JSON::PP->new->canonical->pretty->encode($data); 1 }

sub verbs ($self) { return () }
sub check ($self) { return { problems => [], notes => [] } }
sub status_text ($self) { return undef }

# The health check behind the feature's floating address (docs/redundancy.md): what keepalived tracks
# when features.<name>.vip is set. The default asks systemd about the feature's first unit, and a
# failing check puts the instance in FAULT (weight 0): the address leaves this node. A module whose
# health is more than "the unit runs" returns its own { script, interval, fall, rise, weight, preempt }
# -- the database leader: { script => '/usr/bin/curl -sf -o /dev/null http://127.0.0.1:8008/leader',
# weight => 50, preempt => 1 }, so the leader outranks every base priority and takes the address back.
# Exactly those keys; the script is one line without quotes, an absolute path first.
sub vip_track ($self) {
    require Hearth::VIP;
    my ($units) = $self->cli ? eval { $self->cli->features->units_for($self->name, $self->fcfg, $self) } : undef;
    return Hearth::VIP::default_track($units // []);
}
# The host names that belong to the feature's floating address: `hearth --json status` reports them under
# `vips[].hosts`, and the edge sends those sites to the vip instead of pooling them over the nodes
# (docs/edge.md) -- for a service that is one writer at a time behind its vip (calendar: Radicale). The
# default is the names the module puts on the certificate (tls_names), else the hosts of its http_sites
# made whole with base_domain, else none. A module whose sites are multi-active returns none (web).
sub vip_hosts ($self) {
    return map { lc } $self->tls_names if $self->can('tls_names');
    return () unless $self->can('http_sites');
    my $bd = lc(eval { $self->config->load->{base_domain} } // '');
    return map { /\./ ? lc : lc($_) . ".$bd" } map { ref $_->{host} eq 'ARRAY' ? @{ $_->{host} } : ($_->{host} // ()) } eval { $self->http_sites };
}
sub forget ($self) { return () }
sub data ($self) { return () }
sub forget_data ($self) {
    my @changed;
    for my $e (grep { defined $_->{path} } $self->data) {
        my $p = $e->{path};
        next unless -e $p || -l $p;
        unless ($self->dry_run) {
            if (-d $p && !-l $p) { remove_tree($p); die "cannot remove $p\n" if -d $p }
            else { unlink $p or die "cannot remove $p: $!\n" }
        }
        push @changed, "removed $e->{what} ($p)";
    }
    return @changed;
}

sub usage_text ($self) {
    my $n = $self->command;
    my @v = $self->verbs;
    my $w = 0;
    for (@v) { my $l = length(_vhead($_)); $w = $l if $l > $w && $l <= 44 }   # longer heads wrap
    return join "\n", "usage: hearth $n <verb> [args]  (hearth $n help)", '',
        (map { my $h = _vhead($_);
               length($h) > $w ? ("  $h", sprintf("  %-${w}s  %s", '', $_->{summary})) : sprintf("  %-${w}s  %s", $h, $_->{summary}) } @v), '';
}
sub _vhead ($v) { return $v->{args} ? "$v->{name} $v->{args}" : $v->{name} }

sub run ($self, $verb = undef, @args) {
    $verb //= 'help';
    if ($verb eq 'help' || $verb eq '--help' || $verb eq '-h') { $self->say($self->usage_text); return 0 }
    my ($v) = grep { $_->{name} eq $verb } $self->verbs;
    die "usage: hearth " . $self->command . ": unknown verb '$verb'\n" . $self->usage_text unless $v;
    $self->{cli}->ensure_enabled($self->name);
    $self->{cli}->need_root($self->name . " $verb") if $v->{root};
    my $m = $v->{code} // "cmd_$verb";
    return $self->$m(@args) // 0;
}

# A secret from standard input: a hidden prompt on a terminal, one line from a
# pipe otherwise. Never an argument -- arguments show up in `ps` and shell
# histories.
sub read_secret_stdin ($self, $what) {
    my $tty = -t STDIN;
    my $err = $self->{cli}{err};
    if ($tty) { print {$err} "$what (not echoed): "; system('stty', '-echo') }
    my $line = <STDIN>;
    if ($tty) { system('stty', 'echo'); print {$err} "\n" }
    die "no $what was given on stdin (pipe it in, or type it at the prompt)\n" unless defined $line;
    $line =~ s/^\s+|\s+$//g;
    die "the $what is empty\n" unless length $line;
    return $line;
}

# Parse a verb's own options out of its argument list (the global ones were
# taken by the CLI already). Dies with a usage error on an unknown option.
sub getopts ($self, $args, @spec) {
    my %o;
    local $SIG{__WARN__} = sub { die "usage: hearth " . $self->command . ": $_[0]" };
    GetOptionsFromArray($args, \%o, @spec);
    if (my ($bad) = grep { /^--?[^-]/ } @$args) { die "usage: hearth " . $self->command . ": unknown option '$bad'\n" }
    # the CLI parses --force (-f) before the verb sees its arguments (hearth enable's RAM check); a verb that
    # takes --force of its own gets it from there, wherever on the line it was typed
    $o{force} //= 1 if $self->opt('force') && grep { /^force(?:\||=|!|$)/ } @spec;
    return \%o;
}

1;
