package Hearth::AI;
use v5.36;
use parent 'Hearth::Daemon';
use File::Path qw(make_path);
use JSON::PP ();
use Hearth;
use Hearth::AI::Client;
use Hearth::AI::Store;
use Hearth::DB::Client ();
use Hearth::DB::Schema ();
use Hearth::Fleet::Client ();
use Hearth::Util qw(table read_secret write_secret random_token valid_ipv4 node_label);

# Feature module `ai` (docs/ai.md): the suite's one Anthropic client, hearth-ai.service --
# Hearth::AI::App behind /usr/bin/hearth-ai. Other features (search's Ask mode, the calendar's
# proposals) never hold an API key: they send the Messages API request they would have sent to
# Anthropic to this daemon, with the suite's token, and get Anthropic's answer back untouched
# (Hearth::AI::Client is what they call). The daemon adds the key, holds each client to a daily
# budget and records every call in ai.requests.
#
# Like the fleet listener it listens on the node's fleet address, not the loopback, over HTTPS with
# the node certificate (port 8475), has no nginx site and is reached by the other nodes: the
# firewall opens 8475 to features.firewall.trusted_nets only. Unlike it, it runs as an ordinary
# user (hearth-ai, group hearth); the certificate's private key comes through systemd's
# LoadCredential.
#
#   features:
#     ai:
#       enabled: true
#       address: 203.0.113.9        # where to listen (default: the fleet address, as the fleet listener's)
#       port: 8475
#       upstream: https://api.anthropic.com/v1/messages   # a test fake goes here
#       budget:
#         requests: 2000            # per client per day (every call counts, a refused one too)
#         web_searches: 200         # per client per day; a request with a web_search tool is held to it
#       timeout: 180                # seconds towards Anthropic: inactivity and the whole request
#       max_body_mb: 4
#   fleet:
#     ai: [203.0.113.9, 203.0.113.10]   # the nodes that run it, tried in order (every node that calls it)
#
# Two suite secrets under /etc/hearth/secrets/ (0640 root:hearth), carried by `hearth export | hearth import`:
# ai.anthropic.key (hearth ai key, from stdin) and ai.token (made on the first apply; what callers
# present). Neither is ever printed -- except by `hearth ai token --show`, on purpose.
#
#   hearth ai status | usage [--days N] [--json] | key | token [--show] | ping

sub init ($self, %o) { $self->SUPER::init(%o); $self->{connect} = $o{connect}; $self->{migrate} = $o{migrate}; $self->{probe} = $o{probe}; $self->{upstream_probe} = $o{upstream_probe}; $self->{node_ips} = $o{node_ips}; $self->{client} = $o{client} }

sub daemon       ($self) { return 'ai' }
sub default_port ($self) { return 8475 }
sub http_sites   ($self) { return () }        # no site: the other nodes speak to the daemon itself

sub key_file    ($self) { return Hearth::Daemon::secrets_dir() . '/ai.anthropic.key' }
sub token_file  ($self) { return Hearth::Daemon::secrets_dir() . '/ai.token' }
sub tls_dir     { return $ENV{HEARTH_TLS_DIR} // '/etc/hearth/tls' }
sub cert_file   ($self) { return tls_dir() . '/node-fullchain.crt' }
sub key_tls_file ($self) { return tls_dir() . '/node.key' }

# ---- where it listens ------------------------------------------------------------------------------

# the address is the client's rule (features.ai.address, else the fleet address): one definition, here and there
sub client ($self) {
    return $self->{client} //= Hearth::AI::Client->new(cfg => $self->_cfg, ($self->{node_ips} ? (node_ips => $self->{node_ips}) : ()));
}
sub _cfg ($self) {
    my $cfg = $self->config->load;
    my %c = %$cfg; $c{features} = { %{ $cfg->{features} // {} }, ai => { %{ $cfg->{features}{ai} // {} }, %{ $self->fcfg // {} } } };
    return \%c;
}
sub address ($self) { return $self->fcfg->{address} // $self->client->local_address }
sub port    ($self) { return $self->fcfg->{port} // $self->default_port }
sub listen  ($self) { return 'https://' . $self->address . ':' . $self->port }
# what hearth-ai daemon binds; the key from the unit's credential when it gives one
sub listen_url ($self, $key = undef) { return $self->listen . '?cert=' . $self->cert_file . '&key=' . ($key // $self->key_tls_file) }
sub url ($self) { return $self->listen }

sub node_name ($self) {
    my $cli = $self->cli;
    return node_label($cli ? $cli->node->hostname : '') . '.' . lc($self->config->load->{base_domain});
}
sub tls_names ($self) { return ($self->node_name) }
# a new certificate: the daemon reads its files at start (the key through the credential, taken at start too)
sub tls_changed ($self) {
    return ('would restart hearth-ai (new certificate)') if $self->dry_run;
    $self->_run('systemctl', '--no-ask-password', 'restart', '--', $self->unit);
    return ('restarted hearth-ai (new certificate)');
}

# the firewall feature: 8475 only from features.firewall.trusted_nets, never from everyone; none set, no hole
sub trusted_nets ($self) {
    my $f = $self->config->load->{features};
    my $n = ref $f eq 'HASH' && ref $f->{firewall} eq 'HASH' ? $f->{firewall}{trusted_nets} : undef;
    my %seen;
    return grep { !$seen{$_}++ } map { m{/} ? lc : lc . '/32' } grep { defined && !ref && length } (ref $n eq 'ARRAY' ? @$n : ($n));
}
sub firewall_ports ($self) {
    my @from = $self->trusted_nets;
    return @from ? ({ port => $self->port, proto => 'tcp', from => \@from }) : ();
}

# ---- the schema --------------------------------------------------------------------------------------

sub dbh ($self) {
    return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load);
}
sub store ($self) { return $self->{store} //= Hearth::AI::Store->new(dbh => $self->dbh) }

sub migrate ($self) {
    return $self->{migrate}->($self) if $self->{migrate};
    my $schema = Hearth::DB::Schema->new(dbh => $self->dbh, cfg => $self->config->load);
    if ($self->dry_run) {
        my @p = $schema->pending('ai');
        return @p ? ('would migrate ai to ' . sprintf('%03d', $p[-1]{version})) : ();
    }
    $schema->ensure;
    my @d = $schema->apply('ai');
    return @d ? ('migrated ai to ' . sprintf('%03d', $d[-1]{version})) : ();
}

# ---- lifecycle ---------------------------------------------------------------------------------------

# the token (made once, carried by hearth export | import), the secrets readable by the hearth group, the schema
sub prepare ($self) {
    my @changed = $self->SUPER::prepare;
    my $f = $self->token_file;
    unless (-f $f) {
        write_secret($f, random_token(48, 'alnum')) unless $self->dry_run;
        push @changed, "made the AI token ($f; hearth export carries it to the nodes that call the service)";
    }
    my $gid = (getgrnam('hearth'))[2];
    if (defined $gid) {                       # the daemon runs as hearth-ai in group hearth; so do the apps that call it (the token)
        for my $s ($f, $self->key_file) {
            next unless -f $s;
            my @st = stat $s;
            next if ($st[2] & 07777) == 0640 && $st[5] == $gid;
            unless ($self->dry_run) { chown 0, $gid, $s; chmod 0640, $s }
            push @changed, 'made ' . ($s =~ s{.*/}{}r) . ' readable by the hearth group (0640 root:hearth)';
        }
    }
    my @m = eval { $self->migrate };          # no database yet: reconcile tries again, after the units
    $self->{migrated} = 1 unless $@;
    push @changed, @m;
    return @changed;
}

# the unit waits for the node certificate: without one there is nothing to wait for either
sub reconcile ($self) {
    my @changed = (delete $self->{migrated} ? () : $self->migrate);
    return (@changed, 'hearth-ai waits for the node certificate (hearth enable certificates; hearth apply)') unless -f $self->cert_file && -f $self->key_tls_file;
    return (@changed, $self->SUPER::reconcile);
}

# the daemon's health: an unsigned /healthz over TLS without verifying the chain (check() judges the certificate)
sub health ($self) {
    return $self->{probe}->($self) if $self->{probe};
    my $h = Hearth::Fleet::Client->probe($self->address, port => $self->port, timeout => 3);
    return $h;
}

sub forget ($self) { return () }
# the accounting is the database's; the token and the key are suite secrets that other nodes hold too
sub data ($self) { return ({ what => 'the AI accounting (schema ai)', db => 1 }, { what => 'the AI token', path => $self->token_file }, { what => 'the Anthropic API key', path => $self->key_file }) }

# ---- the doctor ----------------------------------------------------------------------------------------

sub check ($self) {
    my (@problems, @notes);
    my $cfg = eval { $self->config->load };
    push @notes, 'ai needs the database (hearth enable db)' unless $cfg && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    push @problems, "address must be an IPv4 address (got '" . $self->address . "')" unless valid_ipv4($self->address);
    push @problems, "port must be a number (got '" . $self->port . "')" unless $self->port =~ /^\d+$/;
    my $b = $self->fcfg->{budget};
    for my $k (qw(requests web_searches)) {
        push @problems, "budget.$k must be a whole number (got '" . ($b->{$k} // '') . "')" if ref $b eq 'HASH' && defined $b->{$k} && (ref $b->{$k} || $b->{$k} !~ /^\d+$/);
    }
    for my $k (qw(timeout max_body_mb)) {
        push @problems, "$k must be a whole number (got '$self->{fcfg}{$k}')" if defined $self->fcfg->{$k} && (ref $self->fcfg->{$k} || $self->fcfg->{$k} !~ /^\d+$/);
    }
    push @problems, 'no Anthropic API key (printf "%s\n" <key> | sudo hearth ai key, or read it from a file: sudo hearth ai key < <file>)' unless -s $self->key_file;
    push @problems, 'no AI token yet (hearth apply makes one)' unless -s $self->token_file;
    if (!-f $self->cert_file || !-f $self->key_tls_file) { push @problems, 'no node certificate yet (hearth enable certificates; hearth apply): hearth-ai cannot listen without one' }
    else {
        my $h = $self->health;
        push @problems, 'hearth-ai is not answering on ' . $self->listen . " ($h->{error}; journalctl -u " . $self->unit . ')' unless $h->{answers};
        push @problems, 'hearth-ai answers but its database is ' . ($h->{db} // 'down') . ' (hearth apply restarts it)' if $h->{answers} && !$h->{up};
    }
    push @notes, 'no trusted_nets in the firewall feature: port ' . $self->port . ' is open to nobody, the other nodes cannot call this service' if $self->config->is_enabled('firewall') && !$self->trusted_nets;
    my ($n) = eval { $self->store->refused_today };
    push @notes, "the budget refused $n request" . ($n == 1 ? '' : 's') . " today (features.ai.budget; hearth ai usage)" if $n;
    return { problems => \@problems, notes => \@notes };
}

# a node that calls the service without running it, or runs neither: the doctor's note (Hearth::CLI::doctor_data)
sub config_warnings ($cfg) {
    my $f = ref $cfg eq 'HASH' ? $cfg->{features} : undef;
    my $on = ref $f eq 'HASH' && ref $f->{ai} eq 'HASH' && Hearth::Util::bool($f->{ai}{enabled});
    my @n = Hearth::AI::Client->new(cfg => $cfg)->fleet_nodes;
    return () if $on || @n;
    return ('no AI service: fleet.ai names no node and the ai feature is off here -- the AI features (search\'s Ask mode, the calendar\'s proposals) stay off (docs/ai.md)');
}

sub status_text ($self) {
    my $h = $self->health;
    return $h->{up} ? 'answering on ' . $self->listen =~ s{^https://}{}r : 'not answering';
}

# ---- the verbs ------------------------------------------------------------------------------------------

sub verbs ($self) {
    return (
        { name => 'status', summary => 'is the service answering, is the upstream reachable, is the key set, today\'s counts', code => 'cmd_status', root => 1, read => 1 },
        { name => 'usage', args => '[--days N] [--json]', summary => 'requests, tokens, cache reads, searches and refusals per client per day (default 7 days)', code => 'cmd_usage', root => 1, read => 1 },
        { name => 'key', summary => 'set the Anthropic API key (read from stdin, never an argument; never printed)', code => 'cmd_key', root => 1 },
        { name => 'token', args => '[--show]', summary => 'the suite\'s AI token for a client outside Hearth: printed only with --show', code => 'cmd_token', root => 1 },
        { name => 'ping', summary => 'ask the service from here, through fleet.ai (and this node), as a client would', code => 'cmd_ping', root => 1, read => 1 },
    );
}

# `hearth ai ping` answers on a node that only calls the service (fleet.ai), not just where it runs
sub run ($self, $verb = undef, @args) {
    if (($verb // '') eq 'ping' && !$self->config->is_enabled('ai')) {
        $self->{cli}->need_root('ai ping');
        return $self->cmd_ping(@args) // 0;
    }
    return $self->SUPER::run($verb, @args);
}

# a TCP connect to the upstream's host and port: reachable or not, nothing sent (no key, no request)
sub upstream_url ($self) { my $u = $self->fcfg->{upstream}; return (defined $u && !ref $u && length $u) ? $u : 'https://api.anthropic.com/v1/messages' }
sub upstream_reachable ($self) {
    return $self->{upstream_probe}->($self->upstream_url) if $self->{upstream_probe};
    my ($scheme, $host, $port) = $self->upstream_url =~ m{^(https?)://(\[[^\]]+\]|[^/:]+)(?::(\d+))?}i or return (0, 'upstream is not a URL');
    $port //= lc($scheme) eq 'https' ? 443 : 80;
    require IO::Socket::INET;
    my $s = IO::Socket::INET->new(PeerAddr => $host, PeerPort => $port, Timeout => 5, Proto => 'tcp');
    return $s ? (1, undef) : (0, ($@ || $!) =~ s/^IO::Socket::INET: //r =~ s/\s+$//r);
}

sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth ai status [--json]\n" if @args;
    my $h = $self->health;
    my ($reach, $why) = $self->upstream_reachable;
    my $key = -s $self->key_file ? 1 : 0;
    my $tok = -s $self->token_file ? 1 : 0;
    my $today = eval { $self->store->totals(1) } // [];
    my $err = $@ ? ($@ =~ s/\s+$//r) : undef;
    my %b = %{ { requests => 2000, web_searches => 200, %{ ref $self->fcfg->{budget} eq 'HASH' ? $self->fcfg->{budget} : {} } } };
    my $out = { listening => ($h->{answers} ? \1 : \0), up => ($h->{up} ? \1 : \0), listen => $self->listen, hearthd => $h->{hearthd}, upstream => $self->upstream_url,
                upstream_reachable => ($reach ? \1 : \0), key_set => ($key ? \1 : \0), token_set => ($tok ? \1 : \0), budget => \%b, today => $today };
    $out->{error} = $h->{error} if $h->{error};
    if ($self->opt('json')) { $self->json($out); return ($h->{up} && $key && $reach) ? 0 : 1 }
    $self->say('hearth-ai: ' . ($h->{up} ? 'answering on ' . $self->listen . " (hearthd $h->{hearthd})" : 'not answering on ' . $self->listen . ($h->{error} ? " ($h->{error})" : '')));
    $self->say('  upstream: ' . $self->upstream_url . ($reach ? ' (reachable)' : " (NOT reachable: $why)"));
    $self->say('  api key:  ' . ($key ? 'set' : 'NOT set (sudo hearth ai key)') . '; token: ' . ($tok ? 'set' : 'NOT set (hearth apply)'));
    $self->say("  budget:   $b{requests} requests, $b{web_searches} web searches per client per day");
    if ($err) { $self->say("  today:    unknown ($err)") }
    elsif (!@$today) { $self->say('  today:    nothing asked yet') }
    else { $self->say('  today:    ' . join('; ', map { "$_->{client} $_->{requests} requests ($_->{ok} ok" . ($_->{refused} ? ", $_->{refused} refused" : '') . ($_->{web_searches} ? ", $_->{web_searches} searches" : '') . ')' } @$today)) }
    return ($h->{up} && $key && $reach) ? 0 : 1;
}

sub cmd_usage ($self, @args) {
    my $o = $self->getopts(\@args, 'days=i');
    die "usage: hearth ai usage [--days N] [--json]\n" if @args;
    my $days = $o->{days} // 7;
    die "usage: hearth ai usage [--days N]: N is 1 to 365\n" unless $days >= 1 && $days <= 365;
    my $rows = $self->store->usage($days);
    if ($self->opt('json')) { $self->json({ days => $days, rows => $rows, totals => $self->store->totals($days) }); return 0 }
    unless (@$rows) { $self->say("nothing asked of the AI service in the last $days day" . ($days == 1 ? '' : 's')); return 0 }
    $self->say(table([ 'DAY', 'CLIENT', 'REQUESTS', 'OK', 'REFUSED', 'IN TOKENS', 'OUT TOKENS', 'CACHE READ', 'CACHE WRITE', 'SEARCHES', 'AVG MS' ],
        map { [ $_->{day}, $_->{client}, @$_{qw(requests ok refused input_tokens output_tokens cache_read_tokens cache_write_tokens web_searches avg_latency_ms)} ] } @$rows));
    return 0;
}

# the key: stdin only; written 0640 root:hearth (the daemon reads it as hearth-ai, group hearth) and never shown
sub cmd_key ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth ai key   (the key is read from standard input: sudo hearth ai key < <file>)\n" if @args;
    my $k = $self->read_secret_stdin('Anthropic API key');
    die "that does not look like an API key (printable characters, no spaces, at least 6)\n" unless $k =~ /\A[\x21-\x7e]{6,}\z/;
    if ($self->dry_run) { $self->say('would set the Anthropic API key'); return 0 }
    write_secret($self->key_file, $k);
    my $gid = (getgrnam('hearth'))[2];
    if (defined $gid) { chown 0, $gid, $self->key_file; chmod 0640, $self->key_file }
    $self->say('the Anthropic API key is set (' . $self->key_file . '); the daemon reads it when it changes, no restart needed. hearth export | hearth import carries it to the other nodes.');
    return 0;
}

sub cmd_token ($self, @args) {
    my $o = $self->getopts(\@args, 'show');
    die "usage: hearth ai token [--show]\n" if @args;
    my $f = $self->token_file;
    die "no AI token yet (sudo hearth apply makes one)\n" unless -s $f;
    if ($o->{show}) { $self->say(read_secret($f)); return 0 }
    $self->say("the AI token is set ($f); hearth ai token --show prints it, for a client outside Hearth. Features of the suite read it themselves.");
    return 0;
}

sub cmd_ping ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth ai ping [--json]\n" if @args;
    my $c = $self->client;
    die "no AI service to ask: fleet.ai names no node and the ai feature is off here (docs/ai.md)\n" unless @{ [ $c->nodes ] };
    die "no AI token on this node (hearth export | hearth import from a node that has it)\n" unless defined $c->token;
    my $r = $c->ping(client => 'cli');
    if ($self->opt('json')) { $self->json($r); return 0 }
    $self->say("ok: the AI service answered at $r->{url}" . ($r->{node} ? " ($r->{node})" : '') . ' -- the token is accepted');
    return 0;
}

1;
