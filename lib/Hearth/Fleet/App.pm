package Hearth::Fleet::App;
use Mojo::Base 'Mojolicious', -signatures;
use Mojo::IOLoop;
use JSON::PP ();
use POSIX ();
use Time::HiRes ();
use File::Path qw(make_path);
use Hearth;
use Hearth::Apply ();
use Hearth::Config;
use Hearth::Fleet::Sign ();
use Hearth::DNS::Records ();
use Hearth::Util qw(run_cmd slurp spew_atomic errmsg random_token);

# The fleet listener: what a Hearth node answers to the fleet's masters, over HTTPS on
# its fleet address (hearth-fleet.service, the one Hearth daemon that runs as root --
# it runs `hearth status --json` as root and starts systemd jobs). Who may ask is
# fleet.masters in the config; how a request proves itself is Hearth::Fleet::Sign.
# An allow-list of routes and nothing else -- no shell, a fixed argv for each:
#
#   GET  /healthz          unsigned: { ok, hearthd, node }
#   GET  /status           signed: `hearth --json status`, the JSON as hearth printed it
#   GET  /doctor           signed: `hearth --json doctor`
#   GET  /features         signed: `hearth --json features`
#                          (hearth's exit code rides in X-Hearth-Exit: 1 is still JSON; the answer is kept for
#                          features.fleet.cache_seconds, default 30, and served to every asker in that window
#                          with its age in X-Hearth-Age -- nine masters asking a minute cost one run, not nine;
#                          a job ending here or a `hearth apply` run here (the stamp /run/hearth/applied) empties it)
#   GET  /security         signed: `hearth --json security facts` (Hearth::Security, docs/security.md) run OUTSIDE this unit's
#                          sandbox -- through run_verb, as a transient unit, the way a remote verb is: ProtectHome=yes would hide
#                          every authorized_keys file from a child of this process -- under a 300 s clock; the document is kept
#                          60 s whatever cache_seconds says (a cold run takes a node tens of seconds); the audit line as the verbs'
#   POST /verb             signed, { argv: [...], timeout }: `hearth <argv...>` run here as root, no stdin, answered whole as
#                          { rc, out, err } -- a verb of a feature this node runs, for a node that does not (docs/fleet.md "One
#                          hearth"); refused (403) for enable disable forget apply import export mcp fleet help and any option
#   POST /jobs/apply       signed: start `hearth apply` as a transient systemd unit, answer { job } at once
#   POST /jobs/upgrade     signed: the same for the apt upgrade of hearthd
#   GET  /jobs/<id>        signed: { job, what, state: running|done|failed, rc, started, finished, log }
#   GET  /dns/challenge    signed: does this node publish DNS-01 proofs? { ok, base_domain, zones } -- 501 when the
#                          dns feature is not enabled here (the asking node's doctor tells the two apart)
#   POST /dns/challenge    signed, { name, value }: `hearth dns challenge set <name> <value>` -- the TXT record
#                          _acme-challenge.<name> for a node of the realm that runs no dns feature (fleet.dns there,
#                          docs/fleet.md "DNS-01 through the listener"); the name must be under a zone this node
#                          serves: base_domain or one of features.dns.zones (a site or mail domain of another zone)
#   POST /dns/challenge/clear  signed, { name }: `hearth dns challenge clear <name>`
#   GET  /cert/bundles     signed: the realm's certificate bundles this node holds (scope suite; docs/certificates.md):
#                          { bundles: [ { name, names, fingerprint, not_before, not_after, issued_by, issued_at } ] }
#   GET  /cert/bundle/<name>  signed: one bundle with its certificate chain AND private key (PEM) -- for a node of this realm
#                          that pulls it; the key never goes into the audit line, and travels only inside this listener's TLS
#   POST /cert/refresh     signed: an issuer says a bundle changed -- `hearth cert pull` runs here at once (a transient unit, the
#                          listener restarts with the new certificate); 202, or 200 { ignored } where scope is not suite
#
# A job is a unit of its own (systemd-run), not a child of this process: an upgrade of
# hearthd restarts this listener, and the job must outlive it. One apply or upgrade runs
# at a time (409 while one does). Job logs live under /var/lib/hearth/fleet/jobs and go
# after a day. Every signed call and every refusal is one syslog line, identifier
# hearth-fleet (`journalctl -t hearth-fleet`, `hearth logs fleet`): the master's label,
# the peer address, the verb, the result, the milliseconds.
#
# Every response carries X-Hearth-Node, this node's name <hostname>.<base_domain> -- the
# name the certificates feature puts into the node certificate for the listener; a
# caller checks that name against the certificate it was shown and pins it.

use constant IDENT     => 'hearth-fleet';
use constant JOB_KEEP  => 86400;     # seconds a finished job's log is kept
use constant LOG_MAX   => 262144;    # bytes of a job's log returned (the tail)
use constant VERB_MAX_OUT     => 1048576;   # bytes of a remote verb's stdout, and of its stderr, returned
use constant VERB_TIMEOUT     => 60;        # seconds a remote verb may run unless the request says otherwise
use constant VERB_TIMEOUT_MAX => 600;
# the first words a remote verb is refused for: apply and the upgrade have jobs, fleet would recurse, export prints the
# secrets, import and enable/disable/forget change what this node is (or read stdin), mcp and help are interactive
use constant VERB_REFUSED => qw(enable disable forget apply import export mcp fleet help);
use constant SECURITY_ARGV    => qw(--json security facts);   # GET /security runs exactly this, and nothing a master sends
use constant SECURITY_TIMEOUT => 300;    # seconds hearth security facts may take (cold: dpkg -V and two finds; 15 s on a quiet node, minutes under load on shared storage)
use constant SECURITY_CACHE   => 60;     # seconds its document is served to every asker

has hearth_bin => sub { $ENV{HEARTH_BIN} // '/usr/bin/hearth' };
has jobs_dir   => sub { $ENV{HEARTH_FLEET_JOBS} // '/var/lib/hearth/fleet/jobs' };
has seen_file  => sub { $ENV{HEARTH_FLEET_SEEN} // '/var/lib/hearth/fleet/seen.json' };
has tls_dir    => sub { $ENV{HEARTH_TLS_DIR} // '/etc/hearth/tls' };           # where the certificates feature keeps bundles/<name>/
has runner     => sub { \&run_cmd };                       # every external command: hearth, systemd-run, systemctl
# the blocking work of a request (hearth --json status, a remote verb) runs in a child of the event loop, so one slow answer
# never holds up the node's other askers -- the listener had been one process answering one thing at a time, and a master's
# status ask computing for 3 s stalled an operator's routed verb queued behind it. The same ask at the same moment (two
# masters' /status) is one run: the later askers wait for the first's answer. inline: run in this process (tests, whose
# fakes record what ran); HEARTH_FLEET_INLINE=1 does the same.
has inline     => sub { $ENV{HEARTH_FLEET_INLINE} ? 1 : 0 };
has pending    => sub { {} };                              # key -> [ callbacks waiting for one run ]
has nonces     => sub { Hearth::Fleet::Sign::Nonces->new };
has now        => sub { sub { time } };
has 'audit_to';                                            # a code ref in tests; else syslog (or the HEARTH_FLEET_AUDIT file)
# the upgrade, then a full `hearth apply`: the postinst applies without installing (apt holds the lock while it runs), so a
# feature whose package list grew would stay without them until someone applied by hand; dpkg is done when apt-get returns
has upgrade_command => sub ($self) { [ '/bin/sh', '-c', 'apt-get -q update >/dev/null && apt-get -q -y -o APT::Keep-Downloaded-Packages=false install hearthd && ' . $self->hearth_bin . ' apply' ] };

# ---- the config: re-read when it changes on disk (hearth fleet allow writes it; no restart) ------------

sub hearth ($self, @set) {
    if (@set) { $self->{hearth} = $set[0]; $self->{hearth_pinned} = 1; return $self }
    return $self->{hearth} if $self->{hearth_pinned};
    my $stamp = $self->_config_stamp;
    if (!$self->{hearth} || ($self->{hearth_stamp} // '') ne $stamp) {
        my $cfg = eval { Hearth::Config->new->load };
        if ($cfg) { $self->{hearth} = $cfg; $self->{hearth_stamp} = $stamp }
        else { $self->log->error('config error: ' . errmsg($@)); $self->{hearth} //= { base_domain => 'example.com', features => {} } }
    }
    return $self->{hearth};
}
sub _config_stamp ($self) {
    my $c = Hearth::Config->new;
    my @f = ($c->conf_path, $c->conf_d, glob($c->conf_d . '/*.yml'));
    return join ',', map { my @s = Time::HiRes::stat($_); @s ? "$_=$s[1]:$s[7]:$s[9]" : () } @f;   # inode (spew_atomic renames a new file in), size, mtime to the microsecond: two writes within one second are both seen
}
sub base_domain ($self) { return lc($self->hearth->{base_domain} // 'example.com') }
# the zones the dns feature serves here: base_domain and features.dns.zones, as Hearth::DNS reads them
# ... and the domains table's zones (Hearth::Domains::Source; read at most once a minute, the last list kept when the
# database does not answer): a domain added through the domains API takes its DNS-01 proofs here like a config zone
sub zones ($self) {
    my $f = $self->hearth->{features};
    my $z = (ref $f eq 'HASH' && ref $f->{dns} eq 'HASH') ? $f->{dns}{zones} : undef;
    my @all = Hearth::DNS::Records::zones($self->base_domain, [ (ref $z eq 'ARRAY' ? @$z : defined $z ? ($z) : ()), $self->table_zones ]);
    return Hearth::Domains::Source::subtract(\@all, $self->{table_zones_memo}{gone} // [], $self->base_domain);     # less the tombstones (identity 023)
}
sub table_zones ($self) {
    return @{ $self->{table_zones} } if ref $self->{table_zones} eq 'ARRAY' && $self->{table_zones_pinned};
    my $m = $self->{table_zones_memo};
    return @{ $m->{zones} } if $m && time - $m->{at} < 60;
    require Hearth::Domains::Source;
    my @rows = eval { Hearth::Domains::Source::rows(cfg => $self->hearth) };
    my @z = Hearth::Domains::Source::dns(@rows);
    $self->{table_zones_memo} = { at => time, zones => \@z, gone => [ Hearth::Domains::Source::out_of_dns(@rows) ] };
    return @z;
}

# this node's name: the first label of the hostname under base_domain
sub node_name ($self, @set) {
    if (@set) { $self->{node_name} = $set[0]; return $self }
    return $self->{node_name} //= Hearth::Util::node_label(eval { slurp(($ENV{HEARTH_PROC} // '/proc') . '/sys/kernel/hostname') } // '') . '.' . $self->base_domain;
}

# the trusted masters: fleet.masters, each { key: "<public line>", from: [addr, ...] }, parsed to
# { key => <base64>, label, from => [...] }; entries that are not a line are left out (doctor says so)
sub masters ($self) { my ($good) = Hearth::Fleet::Sign::parse_masters($self->hearth->{fleet}); return $good }

# ---- startup ------------------------------------------------------------------------------------------

sub startup ($self) {
    $self->secrets([ random_token(32, 'alnum') ]);       # Mojolicious wants one; no cookie is ever set here
    $self->mode('production') unless $ENV{MOJO_MODE};
    $self->hook(before_dispatch => sub ($c) { $c->stash(t0 => [Time::HiRes::gettimeofday()]) });
    $self->hook(after_dispatch => sub ($c) { $c->res->headers->header('X-Hearth-Node' => $self->node_name); $c->res->headers->cache_control('no-store') });
    $self->hook(before_server_start => sub ($server, $app) { require Hearth::Util; Hearth::Util::close_listeners_on_exec($server) });   # the listening sockets close on exec
    my $r = $self->routes;
    $r->add_type(job => qr/[0-9]{8}-[0-9]{6}-[0-9a-f]{6}/);
    $r->add_type(bundle => qr/suite|domains-[1-9][0-9]*/);
    $r->get('/healthz')->to('main#healthz');
    my $signed = $r->under('/')->to('main#signed');
    $signed->get('/status')->to('main#verb', verb => 'status');
    $signed->get('/doctor')->to('main#verb', verb => 'doctor');
    $signed->get('/features')->to('main#verb', verb => 'features');
    $signed->get('/security')->to('main#security');
    $signed->post('/verb')->to('main#remote_verb');
    $signed->post('/jobs/apply')->to('main#start_job', what => 'apply');
    $signed->post('/jobs/upgrade')->to('main#start_job', what => 'upgrade');
    $signed->get('/jobs/<id:job>')->to('main#job');
    $signed->get('/dns/challenge')->to('main#dns_answers');
    $signed->post('/dns/challenge')->to('main#dns_challenge', what => 'set');
    $signed->post('/dns/challenge/clear')->to('main#dns_challenge', what => 'clear');
    $signed->get('/cert/bundles')->to('main#cert_bundles');
    $signed->get('/cert/bundle/<name:bundle>')->to('main#cert_bundle');
    $signed->post('/cert/refresh')->to('main#cert_refresh');
    $signed->any('/*whatever' => { whatever => '' })->to('main#unknown');
    eval { $self->prune_jobs; 1 } or $self->log->warn('cannot prune old jobs: ' . errmsg($@));
}

# ---- the audit line -----------------------------------------------------------------------------------

sub audit ($self, $line) {
    if (my $cb = $self->audit_to) { $cb->($line); return 1 }
    if (defined $ENV{HEARTH_FLEET_AUDIT}) {
        open my $fh, '>>', $ENV{HEARTH_FLEET_AUDIT} or return 0;
        print {$fh} "$line\n";
        close $fh;
        return 1;
    }
    require Sys::Syslog;
    unless ($self->{syslog}++) { Sys::Syslog::openlog(IDENT, 'ndelay,pid', 'daemon') }
    Sys::Syslog::syslog('info', '%s', $line);
    return 1;
}

# a master was heard from: remembered (at most once a minute per key) for `hearth fleet allow` and the doctor
sub note_seen ($self, $entry, $peer) {
    my $f = $self->seen_file;
    my $seen = -f $f ? (eval { JSON::PP->new->decode(slurp($f)) } // {}) : {};
    $seen = {} unless ref $seen eq 'HASH';
    my $now = $self->now->();
    my $s = $seen->{ $entry->{key} };
    return if ref $s eq 'HASH' && ($s->{at} // 0) > $now - 60 && ($s->{from} // '') eq $peer;
    $seen->{ $entry->{key} } = { label => $entry->{label}, from => $peer, at => $now };
    my $dir = $f =~ s{/[^/]+$}{}r;
    make_path($dir) unless -d $dir;
    spew_atomic($f, JSON::PP->new->canonical->encode($seen), 0600);
}

# ---- running hearth -------------------------------------------------------------------------------------

# `hearth --json <verb>`: ($rc, $json_text) or ($rc, undef, $error)
# $work (a sub returning a list) in a subprocess, $then->($died, @result) in this process when it is done; one run per key
# at a time, every asker of that key given the same result
sub run_async ($self, $key, $work, $then) {
    if ($self->inline) {
        my @r = eval { $work->() };
        return $then->($@ ? errmsg($@) : undef, @r);
    }
    if (my $waiting = $self->pending->{$key}) { push @$waiting, $then; return }
    $self->pending->{$key} = [$then];
    Mojo::IOLoop->subprocess->run_p($work)
        ->then(sub (@r) { my $w = delete $self->pending->{$key} // []; $_->(undef, @r) for @$w })
        ->catch(sub ($err) { my $w = delete $self->pending->{$key} // []; $_->(errmsg($err)) for @$w });
    return;
}

sub run_hearth ($self, $verb) {
    local $ENV{HEARTH_FLEET_INSIDE} = 1;        # the fleet feature's own check must not probe the listener that is running it
    my ($rc, $out, $err) = $self->runner->($self->hearth_bin, '--json', $verb);
    return ($rc, undef, "hearth $verb exited $rc: " . errmsg($err || $out || 'no output')) unless $rc == 0 || $rc == 1;   # 1: something is wrong on the box, still JSON
    return ($rc, undef, "no JSON from hearth $verb: " . errmsg($err || $out || 'no output')) unless ($out // '') =~ /^\s*[\{\[]/ && eval { JSON::PP->new->decode($out); 1 };
    return ($rc, $out);
}

# `hearth <argv...>` for a master: ($why) when the argv is refused, else nothing. A list of non-empty strings, none with a NUL or
# a newline; the first word is no option and none of VERB_REFUSED.
sub verb_refusal ($self, $argv) {
    return 'argv must be a non-empty list of strings' unless ref $argv eq 'ARRAY' && @$argv && !grep { !defined || ref || !length || /[\0\r\n]/ } @$argv;
    my $first = $argv->[0];
    return "'$first' is an option: the first word of argv must be a feature or command" if $first =~ /^-/;
    return "'$first' is not run through the listener" . ($first =~ /^(?:apply|fleet)$/ ? ' (hearth fleet run <node> apply is the job)' : '') if grep { $_ eq $first } VERB_REFUSED;
    return;
}
# a verb of a feature this node does not run, said as such (409) rather than run into "mail is not enabled (sudo hearth
# enable mail)": the asker's map of the fleet was stale, and it looks for another node. The first word is a feature's
# command (features/*.yml `command:`, else its name); a built-in word (status, doctor, ...) is anyone's.
sub verb_not_here ($self, $argv) {
    my $first = ref $argv eq 'ARRAY' ? $argv->[0] : undef;
    return undef unless defined $first && !ref $first;
    my $feature = eval { require Hearth::Features; Hearth::Features->new->by_command($first) } or return undef;
    my $f = $self->hearth->{features};
    return undef if ref $f eq 'HASH' && ref $f->{$feature} eq 'HASH' && Hearth::Util::bool($f->{$feature}{enabled});
    return "$feature is not enabled on " . $self->node_name;
}
# Run it as root outside the listener's own sandbox (hearth-fleet.service has /etc and /usr read-only; a verb may write config):
# as a transient unit, systemd-run --wait --pipe, which is how the jobs leave it too, under timeout(1) so that rc 124 is the clock.
# stdin is empty, stdout and stderr are kept up to VERB_MAX_OUT each. ($rc, $out, $err)
sub run_verb ($self, $argv, $timeout) {
    my $unit = 'hearth-verb-' . random_token(8, 'hex');
    my $opt = { stdin => '', max => VERB_MAX_OUT, timeout => $timeout + 30 };      # the opt hash is read back: timed_out, truncated
    my ($rc, $out, $err) = $self->runner->('systemd-run', '--quiet', '--wait', '--pipe', '--collect', '--unit', $unit,
        '-p', 'RuntimeMaxSec=' . ($timeout + 15), '-E', 'HEARTH_FLEET_INSIDE=1', '--',
        'timeout', '-k', '5', $timeout, $self->hearth_bin, @$argv, $opt);
    if ($rc == 124 || $opt->{timed_out}) { $rc = 124; $err = "timed out after $timeout s\n" }
    elsif ($opt->{truncated}) { $err .= "\n[output cut at " . VERB_MAX_OUT . " bytes]\n" }
    return ($rc, $out // '', $err // '');
}

# `hearth --json security facts` as root outside this unit's sandbox: run_verb (systemd-run --wait --pipe), never run_hearth --
# hearth-fleet.service has ProtectHome=yes and ProtectSystem=full, and a child of this process would see no home directory,
# so no authorized_keys file, and could not write the daily cache. ($rc, $json_text) or ($rc, undef, $error)
sub run_security ($self) {
    my ($rc, $out, $err) = $self->run_verb([SECURITY_ARGV], SECURITY_TIMEOUT);
    return ($rc, undef, "hearth security facts exited $rc: " . errmsg($err || $out || 'no output')) unless $rc == 0 || $rc == 1;
    return ($rc, undef, "no JSON from hearth security facts: " . errmsg($err || $out || 'no output')) unless ($out // '') =~ /^\s*\{/ && eval { JSON::PP->new->decode($out); 1 };
    return ($rc, $out);
}

# ---- the answers kept: N masters asking within the window cost one run of hearth ------------------------

has applied_stamp => sub { Hearth::Apply::applied_stamp() };   # /run/hearth/applied, touched by every hearth apply here
has cache => sub { {} };                                   # path?query -> { at, applied, rc, json } (the verbs' answers)
use constant CACHE_DEFAULT => 30;

# features.fleet.cache_seconds: how long a verb's answer is served to every asker (default 30; 0: every ask runs
# hearth). Pinned in tests; a value that is not a whole number counts as the default (the doctor says so).
sub cache_seconds ($self, @set) {
    if (@set) { $self->{cache_pinned} = $set[0]; return $self }
    return $self->{cache_pinned} if defined $self->{cache_pinned};
    my $f = $self->hearth->{features};
    my $v = ref $f eq 'HASH' && ref $f->{fleet} eq 'HASH' ? $f->{fleet}{cache_seconds} : undef;
    return defined $v && !ref $v && $v =~ /^\d+$/ ? $v + 0 : CACHE_DEFAULT;
}
# when hearth apply last ran here (the stamp's mtime, to the microsecond), or 0 without one
sub applied_at ($self) { my @s = Time::HiRes::stat($self->applied_stamp); return @s ? $s[9] : 0 }
# a kept answer for this request, still good: { rc, json, age }; undef when there is none, it is too old, a
# hearth apply ran here since, or the cache is off
sub cached ($self, $key, $ttl = undef) {
    $ttl //= $self->cache_seconds;
    return undef unless $ttl;
    my $e = $self->cache->{$key} or return undef;
    my $age = $self->now->() - $e->{at};
    if ($age < 0 || $age >= $ttl || $e->{applied} != $self->applied_at) { delete $self->cache->{$key}; return undef }
    return { rc => $e->{rc}, json => $e->{json}, age => $age };
}
sub keep ($self, $key, $rc, $json, %o) {
    return unless $o{always} || $self->cache_seconds;     # always: a window of its own (GET /security), whatever cache_seconds says
    $self->cache->{$key} = { at => $self->now->(), applied => $self->applied_at, rc => $rc, json => $json };
}
sub forget_cached ($self) { %{ $self->cache } = (); return 1 }   # a job started or ended here: the next ask runs hearth

# ---- DNS-01 proofs for a node without the dns feature ------------------------------------------------------

# the dns feature is enabled on this node (the config as the listener reads it)
sub dns_enabled ($self) { my $f = $self->hearth->{features}; return (ref $f eq 'HASH' && ref $f->{dns} eq 'HASH' && Hearth::Util::bool($f->{dns}{enabled})) ? 1 : 0 }
use constant NO_DNS_HERE => 'this node runs no dns feature: fleet.dns must name one that does';

# a challenge name as the request sent it: lower-cased, one trailing dot allowed, a DNS name under a zone this node
# serves -- base_domain or one of features.dns.zones (a master may not plant records in a zone that is not the
# realm's); ($name) or (undef, $why)
sub challenge_name ($self, $name) {
    return (undef, 'name is missing') unless defined $name && !ref $name && length $name;
    $name = lc($name =~ s/\.$//r);
    return (undef, "'$name' is not a DNS name") unless Hearth::Util::valid_hostname($name);
    my @zones = $self->zones;
    return (undef, "'$name' is not under a zone this node serves (" . join(', ', @zones) . ')') unless Hearth::DNS::Records::zone_for($name, @zones);
    return ($name);
}
# the validation string Let's Encrypt wants in the TXT record: base64url, 43 characters in practice
sub challenge_value ($self, $value) {
    return (undef, 'value is missing') unless defined $value && !ref $value && length $value;
    return (undef, 'value must be 1 to 128 characters of A-Z a-z 0-9 - _') unless $value =~ /^[A-Za-z0-9_-]{1,128}$/;
    return ($value);
}
# `hearth dns challenge set <name> <value>` / `clear <name>` here, a fixed argv: ($ok, $text)
sub run_challenge ($self, $what, $name, $value = undef) {
    local $ENV{HEARTH_FLEET_INSIDE} = 1;
    my ($rc, $out, $err) = $self->runner->($self->hearth_bin, 'dns', 'challenge', $what, $name, ($what eq 'set' ? ($value) : ()));
    return (0, "hearth dns challenge $what exited $rc: " . errmsg($err || $out || 'no output')) unless $rc == 0;
    return (1, $out // '');
}

# ---- the realm's certificate bundles (docs/certificates.md "Bundles for the whole realm") ----------------------------------

# the certificates feature runs scope suite here: features.certificates enabled, letsencrypt, scope suite
sub cert_suite ($self) {
    my $f = $self->hearth->{features};
    my $c = ref $f eq 'HASH' && ref $f->{certificates} eq 'HASH' ? $f->{certificates} : {};
    return (Hearth::Util::bool($c->{enabled}) && ($c->{manager} // 'internal') eq 'letsencrypt' && lc($c->{scope} // 'node') eq 'suite') ? 1 : 0;
}
# an installed bundle's meta (names, fingerprint, dates, who ordered it), or undef: the certificates feature writes
# <tls_dir>/bundles/<name>/meta.json when it installs one
sub bundle_meta ($self, $name) {
    my $f = $self->tls_dir . "/bundles/$name/meta.json";
    return undef unless -f $f && -f $self->tls_dir . "/bundles/$name/key";
    my $m = eval { JSON::PP->new->decode(slurp($f)) };
    return ref $m eq 'HASH' ? $m : undef;
}
sub bundles_held ($self) {
    opendir my $dh, $self->tls_dir . '/bundles' or return ();
    my @n = sort { ($a eq 'suite' ? 0 : 1) <=> ($b eq 'suite' ? 0 : 1) || $a cmp $b } grep { /^(?:suite|domains-[1-9][0-9]*)$/ } readdir $dh;
    closedir $dh;
    return grep { $_ } map { $self->bundle_meta($_) } @n;
}
# the pull as a transient unit of its own: it ends by restarting this listener (the node certificate may be new), which a
# child of this process would not survive. A second refresh while one runs makes a second unit; the pull holds a lock.
sub start_pull ($self) {
    my $unit = 'hearth-cert-pull-' . random_token(6, 'hex');
    my ($rc, $out, $err) = $self->runner->('systemd-run', '--quiet', '--unit', $unit, '--description', 'Hearth: pull the realm\'s certificate bundles', '--no-block', '--collect',
        '--service-type', 'exec', '--', $self->hearth_bin, 'cert', 'pull');
    die 'systemd-run failed: ' . errmsg($err || $out || "exit $rc") . "\n" if $rc != 0;
    return $unit;
}

# ---- jobs ----------------------------------------------------------------------------------------------

sub job_meta_file ($self, $id) { return $self->jobs_dir . "/$id.json" }
sub job_log_file  ($self, $id) { return $self->jobs_dir . "/$id.log" }
sub job_unit      ($self, $id) { return "hearth-job-$id.service" }
sub read_meta ($self, $id) {
    my $f = $self->job_meta_file($id);
    return undef unless -f $f;
    my $m = eval { JSON::PP->new->decode(slurp($f)) };
    return ref $m eq 'HASH' ? $m : undef;
}
sub write_meta ($self, $m) { spew_atomic($self->job_meta_file($m->{job}), JSON::PP->new->canonical->pretty->encode($m), 0600) }

# the job running now (apply or upgrade), or undef
sub running_job ($self) {
    for my $f (sort glob($self->jobs_dir . '/*.json')) {
        my ($id) = $f =~ m{/([^/]+)\.json$};
        my $st = $self->job_state($id) or next;
        return $st if $st->{state} eq 'running';
    }
    return undef;
}

# start `hearth apply` or the upgrade as a transient unit; returns the job's record
sub start_job ($self, $what) {
    my $dir = $self->jobs_dir;
    make_path($dir, { mode => 0700 }) unless -d $dir;
    my $now = $self->now->();
    my $id = POSIX::strftime('%Y%m%d-%H%M%S', gmtime $now) . '-' . random_token(6, 'hex');
    my $log = $self->job_log_file($id);
    spew_atomic($log, '', 0600);
    my @cmd = $what eq 'apply' ? ($self->hearth_bin, 'apply') : @{ $self->upgrade_command };
    my ($rc, $out, $err) = $self->runner->('systemd-run', '--quiet', '--unit', $self->job_unit($id) =~ s/\.service$//r, '--description', "Hearth fleet job: $what",
        '--no-block', '--service-type', 'exec', '-p', 'RemainAfterExit=yes', '-p', "StandardOutput=append:$log", '-p', 'StandardError=inherit',
        ($what eq 'upgrade' ? ('-p', 'Environment=DEBIAN_FRONTEND=noninteractive') : ()), '--', @cmd);
    die 'systemd-run failed: ' . errmsg($err || $out || "exit $rc") . "\n" if $rc != 0;
    my $m = { job => $id, what => $what, started => $now, unit => $self->job_unit($id), state => 'running' };
    $self->write_meta($m);
    $self->forget_cached;      # apply or the upgrade is changing the node: the kept status is not it any more
    return $m;
}

# where a job is: its record with state running|done|failed, rc once it ended, and the log's tail.
# The unit is asked while the job runs; once it has ended the result is kept in the record and the
# unit is let go (stopped or reset-failed), so a reboot later does not lose the outcome.
sub job_state ($self, $id) {
    my $m = $self->read_meta($id) or return undef;
    unless ($m->{finished}) {
        my $u = $m->{unit} // $self->job_unit($id);
        my ($rc, $out) = $self->runner->('systemctl', '--no-ask-password', 'show', '-p', 'LoadState,ActiveState,SubState,Result,ExecMainStatus', '--', $u);
        my %p = map { /^([^=]+)=(.*)$/ ? ($1, $2) : () } split /\n/, $out // '';
        my ($load, $active, $sub) = map { $p{$_} // '' } qw(LoadState ActiveState SubState);
        my $now = $self->now->();
        if ($rc != 0 || !%p) {
            # systemd did not answer (it was reloading: the hearthd upgrade the job runs installs units; or the bus was
            # busy): nothing is known, the job is taken as still running and asked again next time -- never as gone
            $m->{state} = 'running';
            $m->{note} = 'systemd did not answer when asked; asked again next time';
        }
        elsif ($load eq 'not-found') {
            # the unit is gone before we saw it end: the node rebooted, or someone cleaned it up
            @$m{qw(state rc finished note)} = ('failed', undef, $now, 'the job\'s unit is gone before its end was seen (rebooted?)');
        }
        elsif ($active eq 'active' && $sub eq 'exited') {
            @$m{qw(state rc finished)} = ('done', 0, $now);
            $self->runner->('systemctl', '--no-ask-password', 'stop', '--', $u);
        }
        elsif ($active eq 'failed' || $active eq 'inactive') {
            my $code = ($p{ExecMainStatus} // '') =~ /^\d+$/ ? $p{ExecMainStatus} + 0 : undef;
            @$m{qw(state rc finished)} = ('failed', $code, $now);
            $m->{note} = "systemd result: $p{Result}" if ($p{Result} // 'success') ne 'success' && ($p{Result} // '') ne 'exit-code';
            $self->runner->('systemctl', '--no-ask-password', 'reset-failed', '--', $u) if $active eq 'failed';
        }
        else { $m->{state} = 'running' }   # activating, active/running, deactivating
        if ($m->{finished}) { $self->write_meta($m); $self->forget_cached }
    }
    my $log = -f $self->job_log_file($id) ? slurp($self->job_log_file($id)) : '';
    $log = substr($log, -LOG_MAX) if length $log > LOG_MAX;
    return { %$m, log => $log };
}

# finished jobs older than a day go, log and record
sub prune_jobs ($self) {
    my $now = $self->now->();
    my $n = 0;
    for my $f (glob($self->jobs_dir . '/*.json')) {
        my ($id) = $f =~ m{/([^/]+)\.json$};
        my $m = $self->read_meta($id);
        my $ended = $m ? $m->{finished} : (stat $f)[9];
        next unless defined $ended && $now - $ended > JOB_KEEP;
        unlink $f, $self->job_log_file($id);
        $n++;
    }
    return $n;
}

# ---- the controller --------------------------------------------------------------------------------

package Hearth::Fleet::App::Controller::Main;
use Mojo::Base 'Mojolicious::Controller', -signatures;
use JSON::PP ();
use Time::HiRes ();
use Hearth;
use Hearth::Fleet::Sign ();
use Hearth::Util qw(errmsg);

sub _ms ($c) { my $t0 = $c->stash('t0'); return $t0 ? int(Time::HiRes::tv_interval($t0) * 1000) : 0 }
sub _peer ($c) { return $c->tx->remote_address // '?' }
sub _what ($c) { return $c->req->method . ' ' . $c->req->url->path->to_string }

sub healthz ($c) {
    return $c->render(json => { ok => \1, hearthd => $Hearth::VERSION, node => $c->app->node_name });
}

# under('/'): the signature, or a 401 with the reason (and a log line either way)
sub signed ($c) {
    my $app = $c->app;
    my $req = $c->req;
    my %h = map { $_ => $req->headers->header($_) } grep { defined $req->headers->header($_) } qw(X-Hearth-Key X-Hearth-Time X-Hearth-Nonce X-Hearth-Signature);
    my ($ok, $why) = Hearth::Fleet::Sign::verify($app->masters, \%h, $req->method, $req->url->path->to_string, $req->body, $c->_peer, $app->now->(), $app->nonces);
    unless ($ok) {
        $app->audit(sprintf 'from=%s %s refused "%s" %dms', $c->_peer, $c->_what, $why, $c->_ms);
        $c->render(json => { error => "refused: $why" }, status => 401);
        return undef;
    }
    $c->stash(master => $why);
    eval { $app->note_seen($why, $c->_peer); 1 } or $app->log->warn('cannot record the master: ' . errmsg($@));
    return 1;
}

sub _done ($c, $result, %more) {
    $c->app->audit(sprintf 'key=%s from=%s %s %s %dms%s', $c->stash('master')->{label}, $c->_peer, $c->_what, $result, $c->_ms, join('', map { " $_=$more{$_}" } sort keys %more));
}

# the verbs: hearth's answer, from the cache when one asker just had it (the same body and exit code; X-Hearth-Age
# says how old), else run and kept. The key is the request's path and query, so a variant never gets another's answer.
sub verb ($c) {
    my $app = $c->app;
    my $key = $c->req->url->path->to_string . '?' . ($c->req->url->query->to_string // '');
    if (my $hit = $app->cached($key)) {
        $c->res->headers->header('X-Hearth-Exit' => $hit->{rc});
        $c->res->headers->header('X-Hearth-Age' => $hit->{age});
        $c->_done("ok exit=$hit->{rc}", age => $hit->{age});
        return $c->render(data => $hit->{json}, format => 'json');
    }
    my $verb = $c->stash('verb');
    $c->render_later;
    $c->inactivity_timeout(300);
    $app->run_async($key, sub { $app->run_hearth($verb) }, sub ($died, $rc = undef, $json = undef, $err = undef) {
        $err //= "hearth $verb could not be run: $died" if defined $died;
        if (defined $err) {
            $c->_done('error', status => 500);
            return $c->render(json => { error => $err }, status => 500);
        }
        $app->keep($key, $rc, $json) unless $app->cached($key);     # the first of the askers sharing this run keeps it
        $c->res->headers->header('X-Hearth-Exit' => $rc);
        $c->res->headers->header('X-Hearth-Age' => 0);
        $c->_done("ok exit=$rc");
        return $c->render(data => $json, format => 'json');
    });
    return;
}

# GET /security: the node's security facts, kept SECURITY_CACHE seconds for every asker; run outside the sandbox (run_security)
sub security ($c) {
    my $app = $c->app;
    my $key = '/security';
    if (my $hit = $app->cached($key, Hearth::Fleet::App::SECURITY_CACHE)) {
        $c->res->headers->header('X-Hearth-Exit' => $hit->{rc});
        $c->res->headers->header('X-Hearth-Age' => $hit->{age});
        $c->_done("ok exit=$hit->{rc}", age => $hit->{age});
        return $c->render(data => $hit->{json}, format => 'json');
    }
    $c->render_later;
    $c->inactivity_timeout(Hearth::Fleet::App::SECURITY_TIMEOUT + 60);
    $app->run_async($key, sub { $app->run_security }, sub ($died, $rc = undef, $json = undef, $err = undef) {
        $err //= "hearth security facts could not be run: $died" if defined $died;
        if (defined $err) {
            $c->_done('error', status => 500);
            return $c->render(json => { error => $err }, status => 500);
        }
        $app->keep($key, $rc, $json, always => 1) unless $app->cached($key, Hearth::Fleet::App::SECURITY_CACHE);
        $c->res->headers->header('X-Hearth-Exit' => $rc);
        $c->res->headers->header('X-Hearth-Age' => 0);
        $c->_done("ok exit=$rc");
        return $c->render(data => $json, format => 'json');
    });
    return;
}

sub start_job ($c) {
    my $app = $c->app;
    if (my $running = $app->running_job) {
        $c->_done('busy', job => $running->{job});
        return $c->render(json => { error => "a $running->{what} job is already running: $running->{job}", job => $running->{job} }, status => 409);
    }
    my $m = eval { $app->start_job($c->stash('what')) };
    unless ($m) {
        my $e = errmsg($@);
        $c->_done('error', status => 500);
        return $c->render(json => { error => "cannot start the job: $e" }, status => 500);
    }
    eval { $app->prune_jobs; 1 };
    $c->_done('ok', job => $m->{job});
    return $c->render(json => { job => $m->{job}, what => $m->{what}, unit => $m->{unit}, state => 'running' }, status => 202);
}

sub job ($c) {
    my $st = $c->app->job_state($c->stash('id'));
    unless ($st) {
        $c->_done('no such job');
        return $c->render(json => { error => 'no such job' }, status => 404);
    }
    $c->_done("ok state=$st->{state}");
    return $c->render(json => { map { $_ => $st->{$_} } grep { defined $st->{$_} } qw(job what unit state rc started finished note log) });
}

# GET /dns/challenge: whether this node can publish a DNS-01 proof for the caller (and for which zone)
sub dns_answers ($c) {
    my $app = $c->app;
    unless ($app->dns_enabled) {
        $c->_done('no dns here', status => 501);
        return $c->render(json => { error => Hearth::Fleet::App::NO_DNS_HERE, dns => JSON::PP::false }, status => 501);
    }
    $c->_done('ok');
    return $c->render(json => { ok => JSON::PP::true, dns => JSON::PP::true, base_domain => $app->base_domain, realm => $app->base_domain, zones => [ $app->zones ], node => $app->node_name });
}

# POST /dns/challenge { name, value } and POST /dns/challenge/clear { name }: the proof published or removed here
sub dns_challenge ($c) {
    my $app = $c->app;
    my $what = $c->stash('what');
    my $body = $c->req->json;
    unless (ref $body eq 'HASH') {
        $c->_done('bad request', status => 400);
        return $c->render(json => { error => 'the body must be a JSON object { name, value }' }, status => 400);
    }
    my ($name, $why) = $app->challenge_name($body->{name});
    my $value;
    ($value, $why) = $app->challenge_value($body->{value}) if $name && $what eq 'set';
    if (defined $why) {
        $c->_done('bad request', status => 400, (defined $body->{name} && !ref $body->{name} ? (name => $body->{name} =~ s/[^\x21-\x7e]/?/gr) : ()));
        return $c->render(json => { error => $why }, status => 400);
    }
    unless ($app->dns_enabled) {
        $c->_done('no dns here', status => 501, name => $name);
        return $c->render(json => { error => Hearth::Fleet::App::NO_DNS_HERE }, status => 501);
    }
    my ($ok, $text) = $app->run_challenge($what, $name, $value);
    unless ($ok) {
        $c->_done('error', status => 500, name => $name);
        return $c->render(json => { error => $text }, status => 500);
    }
    $c->_done('ok', name => $name, ($what eq 'set' ? (value => $value) : ()));     # the value is not a secret: it is published in DNS
    return $c->render(json => { ok => JSON::PP::true, what => $what, name => $name, record => "_acme-challenge.$name", ($what eq 'set' ? (value => $value) : ()),
                                node => $app->node_name, output => [ grep { length } split /\n/, $text ] });
}

# GET /cert/bundles: what this node holds -- a puller compares the fingerprints with its own
sub cert_bundles ($c) {
    my $app = $c->app;
    my @b = map { my $m = $_; +{ map { $_ => $m->{$_} } grep { exists $m->{$_} } qw(name names fingerprint not_before not_after issued_by issued_at) } } $app->bundles_held;
    $c->_done('ok', bundles => scalar @b);
    return $c->render(json => { ok => JSON::PP::true, node => $app->node_name, scope => ($app->cert_suite ? 'suite' : 'node'), bundles => \@b });
}

# GET /cert/bundle/<name>: the certificate chain and the private key of one bundle -- the audit line names the bundle, never
# the key. A node of this realm asks (signed with a key fleet.masters allows from its own address).
sub cert_bundle ($c) {
    my $app = $c->app;
    my $name = $c->stash('name');
    my $m = $app->bundle_meta($name);
    unless ($m) {
        $c->_done('no such bundle', status => 404, bundle => $name);
        return $c->render(json => { error => "this node holds no bundle $name" }, status => 404);
    }
    my $d = $app->tls_dir . "/bundles/$name";
    my ($chain, $key) = eval { (Hearth::Util::slurp("$d/fullchain.crt"), Hearth::Util::slurp("$d/key")) };
    unless (defined $chain && defined $key) {
        $c->_done('error', status => 500, bundle => $name);
        return $c->render(json => { error => "bundle $name cannot be read here" }, status => 500);
    }
    $c->_done('ok', bundle => $name);
    return $c->render(json => { ok => JSON::PP::true, node => $app->node_name, name => $name, fullchain => $chain, key => $key,
                                map { $_ => $m->{$_} } grep { exists $m->{$_} } qw(names fingerprint not_before not_after issued_by issued_at) });
}

# POST /cert/refresh: an issuer ordered a bundle -- pull now
sub cert_refresh ($c) {
    my $app = $c->app;
    unless ($app->cert_suite) {
        $c->_done('ignored', note => 'scope-not-suite');
        return $c->render(json => { ok => JSON::PP::true, ignored => 'this node does not run the certificates feature with scope suite', node => $app->node_name });
    }
    my $unit = eval { $app->start_pull };
    unless ($unit) {
        my $e = errmsg($@);
        $c->_done('error', status => 500);
        return $c->render(json => { error => "cannot start the pull: $e" }, status => 500);
    }
    $c->_done('ok', unit => $unit);
    return $c->render(json => { ok => JSON::PP::true, unit => $unit, node => $app->node_name }, status => 202);
}

# POST /verb { argv, timeout }: a verb run here for a master, answered whole -- { rc, out, err }; the audit line carries the argv
# (a verb that reads a secret reads it from stdin, which is not forwarded: the line never holds one)
sub remote_verb ($c) {
    my $app = $c->app;
    my $body = $c->req->json;
    unless (ref $body eq 'HASH') {
        $c->_done('bad request', status => 400);
        return $c->render(json => { error => 'the body must be a JSON object { argv: [...], timeout }' }, status => 400);
    }
    my $argv = $body->{argv};
    my $line = ref $argv eq 'ARRAY' ? join(' ', map { defined && !ref ? s/[^\x20-\x7e]/?/gr : '?' } @$argv) : '';
    if (my $why = $app->verb_refusal($argv)) {
        $c->_done('refused', status => 403, argv => '"' . $line . '"');
        return $c->render(json => { error => "refused: $why" }, status => 403);
    }
    if (my $why = $app->verb_not_here($argv)) {
        $c->_done('not here', status => 409, argv => '"' . $line . '"');
        return $c->render(json => { error => $why }, status => 409);
    }
    my $t = $body->{timeout};
    $t = Hearth::Fleet::App::VERB_TIMEOUT unless defined $t;
    unless (!ref $t && $t =~ /^[0-9]+$/ && $t > 0) {
        $c->_done('bad request', status => 400);
        return $c->render(json => { error => 'timeout must be a whole number of seconds (1 to ' . Hearth::Fleet::App::VERB_TIMEOUT_MAX . ')' }, status => 400);
    }
    $t = Hearth::Fleet::App::VERB_TIMEOUT_MAX if $t > Hearth::Fleet::App::VERB_TIMEOUT_MAX;
    $c->render_later;
    $c->inactivity_timeout($t + 60);
    # its own key: two identical verbs are two runs (a verb may change the node; only status-like asks are shared)
    $app->run_async('verb:' . Hearth::Util::random_token(8, 'hex'), sub { $app->run_verb($argv, $t + 0) }, sub ($died, $rc = undef, $out = undef, $err = undef) {
        unless (defined $rc) {
            $c->_done('error', status => 500, argv => "\"$line\"");
            return $c->render(json => { error => 'cannot run the verb: ' . ($died // 'no result') }, status => 500);
        }
        $app->forget_cached;      # a verb may have changed the node: the next status is a fresh one
        $c->_done('ok', argv => "\"$line\"", rc => $rc);
        return $c->render(json => { rc => $rc + 0, out => $out, err => $err });
    });
    return;
}

sub unknown ($c) {
    $c->_done('no such path');
    return $c->render(json => { error => 'no such path' }, status => 404);
}

1;
