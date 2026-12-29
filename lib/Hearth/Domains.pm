package Hearth::Domains;
use v5.36;
use parent 'Hearth::Module';
use JSON::PP ();
use POSIX ();
use Hearth::Util qw(table valid_domain errmsg bool spew_atomic);
use Hearth::DB::Client;
use Hearth::Domains::Store;
use Hearth::Domains::Check;
use Hearth::Exporters ();

# Feature module `domains` (docs/domains.md): the suite's domains in one table (identity.domains) -- who owns each, at
# which registrar account, where it is in its life -- and the checks that keep it honest: the delegation as two public
# resolvers see it (8.8.8.8 and 1.1.1.1 by default) every 5 minutes while a domain waits for it and hourly once it is
# live, the registration's standing at the registrar at most hourly. `hearth-domains-check.timer` runs `hearth domains
# check` every 5 minutes on every node with the feature; a database advisory lock makes one of them do the run, so a
# pool of them checks once. The registrar half runs only where features.registrar.providers names the domain's account
# (its key file is root's): elsewhere it is left to such a node. Nothing here writes to a registrar (stage 1).
#
#   features:
#     domains:
#       enabled: true
#       resolvers: [8.8.8.8, 1.1.1.1]     # the public resolvers asked
#       pending_minutes: 5                # glue rechecked this often while a domain waits for its delegation
#       active_minutes: 60                # ... and this often once it is live
#       registrar_minutes: 60             # the registrar asked at most this often per domain
#       nameservers: [ns1, ns2]           # optional: what the delegation should be, when the dns feature's own facts are
#       public_ip: [203.0.113.5]          #   not what to compare with (default: the dns feature's, from its facts)

use constant LOCK => 'hearth.domains.check';

sub init ($self, %o) {
    $self->{connect}   = $o{connect};      # tests: sub ($cfg) -> dbh
    $self->{probe}     = $o{probe};        # tests: the resolver
    $self->{providers} = $o{providers};    # tests: sub ($name) -> a Hearth::Registrar::Provider (undef: none here)
    $self->{facts}     = $o{facts};        # tests: [ fleet facts rows ]
    $self->{now}       = $o{now};
}

sub verbs ($self) {
    return (
        { name => 'list', summary => 'every domain of the suite: owner, registrar, state, glue per resolver, expiry (the table; nothing asked)', code => 'cmd_list', root => 1, read => 1 },
        { name => 'status', args => '<domain> [--fresh]', summary => 'one domain in words; --fresh asks the resolvers (and the registrar, where its account is configured here) now and records the answers', code => 'cmd_status', root => 1, read => 1 },
        { name => 'check', args => '[--all] [--domain <domain>]', summary => 'the periodic run (hearth-domains-check.timer, every 5 minutes): the glue of the domains due, the registrar at most hourly; once per suite whichever node takes the lock', code => 'cmd_check', root => 1 },
        { name => 'import', args => '[<domain>...] [--registrar <name>]', summary => 'make the rows for the domains the suite serves (base_domain, the mail domains, the dns zones, the mail and dns nodes\' facts, and any named): owner from the catch-all, then a first check -- idempotent', code => 'cmd_import', root => 1 },
    );
}

# ---- settings -------------------------------------------------------------------------------------------------------

sub base_domain ($self) { return lc($self->config->load->{base_domain} // '') }
sub resolvers ($self) { my $r = $self->fcfg->{resolvers}; return ref $r eq 'ARRAY' && @$r ? @$r : (Hearth::Domains::Check::RESOLVERS) }
sub minutes ($self, $k, $default) { my $v = $self->fcfg->{"${k}_minutes"}; return defined $v && $v =~ /^\d+$/ && $v > 0 ? $v + 0 : $default }
sub now ($self) { return $self->{now} // time }

sub dbh ($self) { return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load) }
sub store ($self) { return $self->{store} //= Hearth::Domains::Store->new(dbh => $self->dbh) }
sub ready ($self) {
    my $s = $self->store;
    die "domains: the domains table is not in the database yet (identity 021): sudo hearth apply on an identity node\n" unless $s->table_ok;
    return $s;
}

# the fleet's facts (the dns nodes' nameservers and addresses, the mail nodes' domains), or none without the table
sub facts ($self) {
    return $self->{facts} if $self->{facts};
    return $self->{facts} = eval { require Hearth::Fleet::Requests; my $rq = Hearth::Fleet::Requests->new(dbh => $self->dbh); $rq->table_ok ? [ $rq->facts ] : [] } // [];
}
sub expected ($self) { return $self->{expected} //= Hearth::Domains::Check::expected_for(cfg => $self->config->load, facts => $self->facts) }

# the registrar account a domain is at, as a provider object -- only where features.registrar.providers names it (the
# key file is read when a call is made); undef: not here
sub provider ($self, $name) {
    return undef unless defined $name && length $name;
    return $self->{providers}->($name) if $self->{providers};
    my $reg = $self->{registrar} //= ($self->cli ? $self->cli->module_if_any('registrar') : undef) or return undef;
    return undef unless $reg->providers_cfg->{$name};
    return eval { $reg->provider($name) };
}
sub provider_names ($self) {
    return @{ $self->{provider_names} } if $self->{provider_names};
    my $reg = $self->cli ? $self->cli->module_if_any('registrar') : undef;
    return $reg ? $reg->provider_names : ();
}

# ---- the checks -----------------------------------------------------------------------------------------------------

# the glue of one row now: asked, recorded, the state stepped; answers the result
sub check_glue ($self, $row) {
    my $exp = $self->expected;
    my $g = Hearth::Domains::Check::glue($row->{domain}, $exp, probe => $self->{probe}, resolvers => [ $self->resolvers ], now => $self->now);
    my $to = Hearth::Domains::Check::record_glue($self->store, $row, $g, $exp);
    return { %$g, state => $to, was => $row->{state} };
}

# the registrar's word on the rows given (grouped by account: one list call each, for the lock and auto-renew flags, then
# one info call per domain); a domain whose account is not configured here is skipped (left to a node where it is)
sub check_registrar ($self, @rows) {
    my (%by, @out);
    push @{ $by{ $_->{registrar} } }, $_ for grep { length($_->{registrar} // '') } @rows;
    for my $name (sort keys %by) {
        my $p = $self->provider($name);
        unless ($p) { push @out, map { { domain => $_->{domain}, skipped => "the registrar account $name is not configured on this node" } } @{ $by{$name} }; next }
        my %listed = eval { map { $_->{name} => $_ } $p->domains };
        my $list_err = $@ ? errmsg($@) : undef;
        for my $row (@{ $by{$name} }) {
            my $s = eval { $p->standing($row->{domain}, listed => $listed{ $row->{domain} }, now => $self->now) };
            if (!$s) {
                my $e = errmsg($@) || $list_err || 'no answer';
                $self->store->save_registrar($row->{domain}, { error => $e });
                push @out, { domain => $row->{domain}, error => $e };
                next;
            }
            push @{ $s->{problems} }, "the account $name does not list it" if !$list_err && !$listed{ $row->{domain} } && !grep { /does not own/ } @{ $s->{problems} };
            $s->{ok} = @{ $s->{problems} } ? 0 : 1;
            $self->store->save_registrar($row->{domain}, $s);
            push @out, { domain => $row->{domain}, %$s };
        }
    }
    return @out;
}

# one run: the lock, the due rows (or every row, or one), the glue, the registrar, the metrics. Answers what it did.
sub run_check ($self, %o) {
    my $store = $self->ready;
    my $dbh = $self->dbh;
    my ($got) = $dbh->selectrow_array('SELECT pg_try_advisory_lock(hashtext(?))', undef, LOCK);
    return { skipped => 'another node is running the check' } unless $got;
    my %r = (glue => [], registrar => [], moved => []);
    my $ok = eval {
        my ($glue, $reg);
        if (defined $o{domain}) {
            my $row = $store->get($o{domain}) or die "domains: $o{domain} is not one of the suite's domains (hearth domains list)\n";
            ($glue, $reg) = ([ $row->{domain} ], [ length $row->{registrar} ? $row->{domain} : () ]);
        }
        else {
            my $due = $store->due(glue_pending_minutes => $self->minutes('pending', 5), glue_active_minutes => $self->minutes('active', 60), registrar_minutes => $self->minutes('registrar', 60), all => $o{all});
            ($glue, $reg) = @$due{qw(glue registrar)};
        }
        for my $d (@$glue) {
            my $row = $store->get($d) or next;
            my $g = $self->check_glue($row);
            push @{ $r{glue} }, { domain => $d, ok => $g->{ok}, state => $g->{state}, problems => $g->{problems} };
            push @{ $r{moved} }, "$d: $row->{state} -> $g->{state}" if $g->{state} ne $row->{state};
        }
        $r{registrar} = [ $self->check_registrar(grep { defined } map { $store->get($_) } @$reg) ] if @$reg;
        1;
    };
    my $err = $@;
    $dbh->selectrow_array('SELECT pg_advisory_unlock(hashtext(?))', undef, LOCK);
    die $err unless $ok;
    $self->write_metrics;
    return \%r;
}

# ---- the import -----------------------------------------------------------------------------------------------------

# the domains the suite serves, from what this node can see: base_domain, its config's mail domains and dns zones, the
# facts of the mail nodes (the domains they sign for) and the dns nodes (their zones), and the names given
sub served_domains ($self, @more) {
    my $cfg = $self->config->load;
    my $f = ref $cfg->{features} eq 'HASH' ? $cfg->{features} : {};
    my @d = ($self->base_domain);
    my $m = ref $f->{mail} eq 'HASH' ? $f->{mail}{domains} : undef;
    push @d, ref $m eq 'ARRAY' ? @$m : defined $m ? ($m) : ();
    my $z = ref $f->{dns} eq 'HASH' ? $f->{dns}{zones} : undef;
    push @d, map { ref $_ eq 'HASH' ? $_->{name} : $_ } (ref $z eq 'ARRAY' ? @$z : defined $z ? ($z) : ());
    for my $row (@{ $self->facts }) {
        my $fx = $row->{facts} // {};
        push @d, map { $_->{domain} } grep { ref $_ eq 'HASH' } @{ $fx->{dkim} // [] } if ($row->{feature} // '') eq 'mail';
        push @d, @{ $fx->{zones} // [] } if ($row->{feature} // '') eq 'dns' && ref $fx->{zones} eq 'ARRAY';
    }
    push @d, @more;
    my %seen;
    return grep { length && !$seen{$_}++ } map { lc(($_ // '') =~ s/^\s+|\s+$|\.$//gr) } @d;
}

# the account a domain's catch-all (@<domain>, enabled, delivered) goes to, or undef
sub catchall_owner ($self, $domain) {
    my ($id) = $self->dbh->selectrow_array("SELECT account_id FROM identity.aliases WHERE lower(address) = ? AND forward_to IS NULL AND enabled ORDER BY alias_id LIMIT 1", undef, '@' . lc $domain);
    return $id;
}

# the registrar account of a domain on import: --registrar, the pin under features.registrar.domains, the only account
# configured, the account that lists it (asked once per account), else none
sub registrar_for ($self, $domain, $explicit = undef) {
    return $explicit if defined $explicit && length $explicit;
    my $reg = $self->cli ? $self->cli->module_if_any('registrar') : undef;
    my @names = $self->provider_names;
    return '' unless @names;
    if ($reg && (my $pin = $reg->domain_map->{$domain})) { return $pin }
    return $names[0] if @names == 1;
    for my $n (@names) {
        my $have = $self->{listed}{$n} //= do { my $p = $self->provider($n); +{ map { $_->{name} => 1 } ($p ? eval { $p->domains } : ()) } };
        return $n if $have->{$domain};
    }
    return '';
}

sub import_domains ($self, %o) {
    my $store = $self->ready;
    my @d = $self->served_domains(@{ $o{domains} // [] });
    my $bd = $self->base_domain;
    my (@added, @filled, @same);
    for my $d (@d) {
        die "domains: '$d' is not a domain name\n" unless valid_domain($d);
        my $owner = $d eq $bd ? undef : $self->catchall_owner($d);
        my $reg = $self->registrar_for($d, $o{registrar});
        if ($store->get($d)) {
            my @set = $o{dry_run} ? () : $store->fill_import($d, registrar => $reg, account_id => $owner, base => ($d eq $bd));
            if (@set) { push @filled, "$d (" . join(', ', @set) . ')' } else { push @same, $d }
            next;
        }
        push @added, $d;
        next if $o{dry_run};
        $store->add(domain => $d, registrar => $reg, account_id => $owner, base => ($d eq $bd), added_by => $o{by} // 'import', state => 'added');
    }
    my @checked;
    if (!$o{dry_run} && !$o{no_check} && @added) {
        for my $d (@added) { my $row = $store->get($d) or next; my $g = $self->check_glue($row); push @checked, { domain => $d, ok => $g->{ok}, state => $g->{state} } }
        $self->write_metrics;
    }
    return { added => \@added, filled => \@filled, unchanged => \@same, checked => \@checked };
}

# ---- the admin page's request: Check now (docs/fleet.md "Admin requests") ----------------------------------------------

sub admin_requests ($self) { return ('domains.check' => { summary => 'check one domain now: its glue at the public resolvers and its standing at the registrar (where the account is configured on the node)', code => 'request_check' }) }
sub request_check ($self, $args = {}) {
    my $d = lc($args->{domain} // '');
    die "domains.check: which domain?\n" unless valid_domain($d);
    my $store = $self->ready;
    my $row = $store->get($d) or die "domains.check: $d is not one of the suite's domains\n";
    my $g = $self->check_glue($row);
    my @r = $self->check_registrar($store->get($d));
    $self->write_metrics;
    my @l = ("$d: glue " . ($g->{ok} ? 'ok' : 'NOT ok') . ($g->{state} ne $row->{state} ? " ($row->{state} -> $g->{state})" : ''), map { "  $_" } @{ $g->{problems} });
    for my $x (@r) { push @l, $x->{skipped} ? "$d: registrar not asked -- $x->{skipped}" : $x->{error} ? "$d: registrar could not be asked -- $x->{error}" : "$d: registrar " . ($x->{ok} ? 'ok' : 'NOT ok: ' . join('; ', @{ $x->{problems} })) . (defined $x->{expires} ? ", expires $x->{expires}" : '') }
    return @l;
}

# ---- the doctor and the metrics -------------------------------------------------------------------------------------

sub check ($self) {
    my (@problems, @notes);
    my $cfg = eval { $self->config->load } // {};
    unless ($self->{connect} || (ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} })) { return { problems => [], notes => [ 'domains needs the suite\'s database (a database: block, or the db feature)' ] } }
    return { problems => [], notes => [] } unless $self->{connect} || Hearth::DB::Client::secret_readable($cfg);
    my $store = eval { $self->store } or return { problems => [ 'domains: cannot reach the database: ' . errmsg($@) ], notes => [] };
    return { problems => [], notes => [ 'domains: the domains table is not in the database yet (identity 021): sudo hearth apply on an identity node' ] } unless $store->table_ok;
    my @rows = eval { $store->list };
    return { problems => [ 'domains: cannot read the domains table: ' . errmsg($@) ], notes => [] } if $@;
    push @notes, 'domains: no domains recorded yet: sudo hearth domains import' unless @rows;
    for my $r (@rows) { my ($p, $n) = Hearth::Domains::Check::problems($r, now => $self->now); push @problems, @$p; push @notes, @$n }
    return { problems => \@problems, notes => \@notes };
}

sub status_text ($self) {
    my $cfg = eval { $self->config->load } or return undef;
    return undef unless ref $cfg->{database} eq 'HASH' && Hearth::DB::Client::secret_readable($cfg);
    my $c = eval { $self->store->counts } or return undef;
    my $n = 0; $n += $_ for values %$c;
    return sprintf('%d domain%s (%s)', $n, $n == 1 ? '' : 's', join(', ', map { "$c->{$_} $_" } grep { $c->{$_} } Hearth::Domains::Store::STATES) || 'none');
}

# domains.prom for the node exporter's textfile collector (docs/metrics-exposed.md): per domain, whether the glue is the
# suite's, whether the registrar says it is in good standing, the days the registration has left, its state; the alerts
# (share/metrics/rules/hearth.yml) take the max over the nodes that write it
sub metrics_file ($self) { return Hearth::Exporters::textfile_dir() . '/domains.prom' }
sub metrics_text ($self, @rows) {
    my $q = sub ($v) { return ($v // '') =~ s/(["\\])/\\$1/gr };
    my @l = ('# HELP hearth_domain_glue_ok 1 when both public resolvers send the domain to the suite\'s nameservers at its addresses (absent: never checked).', '# TYPE hearth_domain_glue_ok gauge');
    push @l, map { sprintf 'hearth_domain_glue_ok{domain="%s",state="%s"} %d', $q->($_->{domain}), $q->($_->{state}), $_->{glue_ok} } grep { defined $_->{glue_ok} } @rows;
    push @l, '# HELP hearth_domain_registrar_ok 1 when the registrar says the registration is in good standing (absent: not asked).', '# TYPE hearth_domain_registrar_ok gauge';
    push @l, map { sprintf 'hearth_domain_registrar_ok{domain="%s"} %d', $q->($_->{domain}), $_->{reg_ok} } grep { defined $_->{reg_ok} } @rows;
    push @l, '# HELP hearth_domain_expiry_days Days the registration has left, as the registrar last said.', '# TYPE hearth_domain_expiry_days gauge';
    push @l, map { sprintf 'hearth_domain_expiry_days{domain="%s"} %d', $q->($_->{domain}), $_->{reg_days_left} } grep { defined $_->{reg_days_left} } @rows;
    push @l, '# HELP hearth_domain_pending_seconds Seconds a domain has waited for its delegation (glue-pending; 0 otherwise).', '# TYPE hearth_domain_pending_seconds gauge';
    push @l, map { sprintf 'hearth_domain_pending_seconds{domain="%s"} %d', $q->($_->{domain}), ($_->{state} eq 'glue-pending' && defined $_->{state_epoch} ? $self->now - $_->{state_epoch} : 0) } @rows;
    push @l, '# HELP hearth_domains_written_timestamp_seconds When this file was written.', '# TYPE hearth_domains_written_timestamp_seconds gauge', 'hearth_domains_written_timestamp_seconds ' . $self->now;
    return join("\n", @l) . "\n";
}
sub write_metrics ($self) {
    return 0 unless -d Hearth::Exporters::textfile_dir();
    my @rows = eval { $self->store->list } or return 0;
    return eval { spew_atomic($self->metrics_file, $self->metrics_text(@rows), 0644); 1 } ? 1 : 0;
}

# ---- verbs -----------------------------------------------------------------------------------------------------------

sub _when ($t) { return defined $t ? POSIX::strftime('%Y-%m-%d %H:%M', localtime $t) : '-' }
sub _yn ($v) { return defined $v ? ($v ? 'yes' : 'no') : '-' }

# one row as the API and --json give it (Hearth::Domains::Check::item)
sub item ($self, $r) { return Hearth::Domains::Check::item($r, now => $self->now) }

sub cmd_list ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth domains list [--json]\n" if @args;
    my @rows = $self->ready->list;
    if ($self->opt('json')) { $self->json({ items => [ map { $self->item($_) } @rows ], total => scalar @rows }); return 0 }
    unless (@rows) { $self->say('no domains recorded yet: sudo hearth domains import'); return 0 }
    my @res = $self->resolvers;
    $self->say(table([ 'DOMAIN', 'OWNER', 'REGISTRAR', 'STATE', 'EXPIRES', (map { "GLUE $_" } @res), 'CHECKED', 'SAYS' ],
        map { my $r = $_; my $w = Hearth::Domains::Check::words($r, now => $self->now);
              [ $r->{domain}, ($r->{base} ? '(the suite)' : $r->{owner} // 'no user'), (length $r->{registrar} ? $r->{registrar} : '-'), $r->{state},
                (defined $r->{reg_expires} ? $r->{reg_expires} . (defined $r->{reg_days_left} ? " ($r->{reg_days_left}d)" : '') : '-'),
                (map { my $x = ref $r->{glue} eq 'HASH' ? $r->{glue}{resolvers}{$_} : undef; $x ? ($x->{ok} ? 'ok' : 'NO') : '-' } @res),
                Hearth::Domains::Check::ago($r->{glue_checked_epoch}, $self->now), $w->{headline} ] } @rows));
    return (grep { Hearth::Domains::Check::words($_, now => $self->now)->{level} eq 'problem' } @rows) ? 1 : 0;
}

sub cmd_status ($self, @args) {
    my $o = $self->getopts(\@args, 'fresh');
    my ($d) = @args;
    die "usage: hearth domains status <domain> [--fresh] [--json]\n" unless defined $d && @args == 1;
    $d = lc $d;
    my $store = $self->ready;
    my $row = $store->get($d) or die "domains: $d is not one of the suite's domains (hearth domains list; sudo hearth domains import)\n";
    my @reg;
    if ($o->{fresh}) {
        $self->check_glue($row);
        @reg = $self->check_registrar($store->get($d));
        $self->write_metrics;
        $row = $store->get($d);
    }
    my $item = $self->item($row);
    if ($self->opt('json')) { $self->json($item); return $item->{level} eq 'problem' ? 1 : 0 }
    $self->say("$d: $item->{headline}", map { "  $_" } @{ $item->{words} });
    $self->say("  (the registrar was not asked here: $_->{skipped})") for grep { $_->{skipped} } @reg;
    return $item->{level} eq 'problem' ? 1 : 0;
}

sub cmd_check ($self, @args) {
    my $o = $self->getopts(\@args, 'all', 'domain=s');
    die "usage: hearth domains check [--all] [--domain <domain>]\n" if @args;
    if ($self->dry_run) {
        my $due = $self->ready->due(glue_pending_minutes => $self->minutes('pending', 5), glue_active_minutes => $self->minutes('active', 60), registrar_minutes => $self->minutes('registrar', 60), all => $o->{all});
        $self->say('would check the glue of: ' . (join(', ', @{ $due->{glue} }) || 'none'), 'would ask the registrar about: ' . (join(', ', @{ $due->{registrar} }) || 'none'));
        return 0;
    }
    my $r = $self->run_check(all => $o->{all}, domain => $o->{domain});
    if ($self->opt('json')) { $self->json($r); return 0 }
    if ($r->{skipped}) { $self->say("domains: $r->{skipped}") unless $self->opt('quiet'); return 0 }
    my @l;
    push @l, map { "$_->{domain}: glue " . ($_->{ok} ? 'ok' : 'NOT ok') . " ($_->{state})" } @{ $r->{glue} };
    push @l, map { $_->{skipped} ? "$_->{domain}: registrar left to another node ($_->{skipped})" : $_->{error} ? "$_->{domain}: registrar could not be asked -- $_->{error}" : "$_->{domain}: registrar " . ($_->{ok} ? 'ok' : 'NOT ok: ' . join('; ', @{ $_->{problems} })) } @{ $r->{registrar} };
    push @l, map { "moved: $_" } @{ $r->{moved} };
    $self->say(@l ? @l : 'domains: nothing due') unless $self->opt('quiet') && !@{ $r->{moved} };
    return 0;
}

sub cmd_import ($self, @args) {
    my $o = $self->getopts(\@args, 'registrar=s', 'no-check');
    die "usage: hearth domains import [<domain>...] [--registrar <name>] [--no-check] [--dry-run]\n" if grep { /^-/ } @args;
    die "domains: '$_' is not a domain name\n" for grep { !valid_domain(lc $_) } @args;
    die "domains: no registrar account named '$o->{registrar}' (hearth registrar providers)\n" if defined $o->{registrar} && !grep { $_ eq $o->{registrar} } $self->provider_names;
    my $r = $self->import_domains(domains => [ map { lc } @args ], registrar => $o->{registrar}, dry_run => $self->dry_run, no_check => $o->{'no-check'}, by => 'import');
    if ($self->opt('json')) { $self->json($r); return 0 }
    my $w = $self->dry_run ? 'would add' : 'added';
    $self->say("domains: $w " . scalar(@{ $r->{added} }) . ': ' . (join(', ', @{ $r->{added} }) || 'none'));
    $self->say('domains: filled in ' . join(', ', @{ $r->{filled} })) if @{ $r->{filled} };
    $self->say('domains: already there ' . scalar(@{ $r->{unchanged} })) if @{ $r->{unchanged} };
    $self->say(map { "  $_->{domain}: glue " . ($_->{ok} ? 'ok -> active' : "not the suite's yet -> $_->{state}") } @{ $r->{checked} });
    return 0;
}

1;
