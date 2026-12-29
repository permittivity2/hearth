package Hearth::Certificates::Suite;
use v5.36;
use File::Path qw(make_path);
use File::Temp ();
use Fcntl qw(:flock);
use JSON::PP ();
use Time::Piece ();
use POSIX ();
use Hearth::Util qw(slurp spew_atomic errmsg valid_hostname);
use Hearth::DNS::Records ();
use Hearth::Certificates::Store;
use Hearth::Domains::Source ();

# Suite scope of the certificates feature (features.certificates.scope: suite; docs/certificates.md "Suite scope:
# bundles"): one certificate set for the whole realm instead of one per node. The set is a handful of BUNDLES of
# wildcard pairs:
#
#   suite       <base_domain> and *.<base_domain> -- every app name, every node's own name, mail./imap./smtp.
#   domains-N   the other domains the realm serves (the dns zones, the mail domains, the sites' hosts), each as the
#               apex and *.<domain>, at most features.certificates.bundle_domains (40) domains -- 80 names -- a bundle
#
# A domain keeps its bundle for life (certificates.bundle_domains in the realm's database); a new one fills the
# emptiest bundle, the 41st opens the next; additions are batched (one reissue per bundle per batch_minutes) and
# a removed domain falls off at the bundle's next renewal. An order fails if ONE name fails validation, so the
# issuer pre-flights every domain first -- the zone is served by this realm's dns, the TLD's delegation names our
# nameservers -- and sets aside the ones that fail (named in the doctor, retried every run).
#
# The ISSUERS are the dns nodes (they hold the zones, the fleet trusts their keys, every node's key is allowed
# on them): a node claims a bundle in the database (certificates.bundles, FOR UPDATE SKIP LOCKED), orders it with
# certbot (manual DNS-01 hooks, the proofs in the database so any dns node's zone refresh keeps them) and publishes
# the certificate; one ACME account per realm travels by `hearth export | import`. Everyone else PULLS over the
# fleet listener (GET /cert/bundles, GET /cert/bundle/<name>; the issuer pushes POST /cert/refresh to every fleet
# node after an order, and the 30-minute timer is the safety net) and installs under
# /etc/hearth/tls/bundles/<name>/ -- fullchain.crt, cert.crt, key, postfix.pem (key then chain, the one file
# Postfix's SNI map wants), meta.json. node.crt, node-fullchain.crt and node.key become symlinks to the `suite`
# bundle, so every consumer that knows nothing of bundles (the fleet listener, the AI daemon, nginx's default
# server) works unchanged; web (per site) and mail (SNI) look up the bundle that holds a host: files_for().
#
# This class holds no state of its own beyond caches for the run; the feature module (Hearth::Certificates) owns
# the config, the runner, the clock and the consumers, and hands itself in.

use constant NAME_RE     => qr/^(?:suite|domains-[1-9][0-9]*)$/;
use constant CLAIM_STALE => 5400;       # a claim older than this (90 minutes) is a node that died ordering: another may take over
use constant RETRY_AFTER => 10800;      # after a failed order the next try waits this long (Let's Encrypt allows five failures an hour per name)
use constant OLD_AFTER   => 7200;       # an installed bundle this long behind the realm's newest is a problem for the doctor

sub new ($class, %o) { return bless { certs => $o{certs} }, $class }
sub certs ($self) { $self->{certs} }

# ---- config ------------------------------------------------------------------------------------

sub size  ($self) { my $n = $self->certs->fcfg->{bundle_domains}; return defined $n && !ref $n && $n =~ /^[1-9]\d*$/ ? $n + 0 : 40 }
sub batch ($self) { my $n = $self->certs->fcfg->{batch_minutes}; return (defined $n && !ref $n && $n =~ /^\d+$/ ? $n + 0 : 60) * 60 }
sub now   ($self) { return $self->certs->now }
sub bd    ($self) { return $self->certs->base_domain }
sub tls_dir ($self) { return $self->certs->tls_dir }
sub bundles_dir ($self) { return $self->tls_dir . '/bundles' }
sub bundle_dir ($self, $name) { return $self->bundles_dir . "/$name" }
sub bundle_names_ok ($self, $name) { return defined $name && !ref $name && $name =~ NAME_RE ? 1 : 0 }
# the certbot lineage of a bundle (certificate-per-node scope keeps `hearth`)
sub lineage ($self, $name) { return "hearth-$name" }
sub live_dir ($self, $name) { return $self->certs->le_dir . '/live/' . $self->lineage($name) }
sub node_label ($self) { my $h = eval { $self->certs->cli->node->hostname }; return defined $h && length $h ? $h : 'this node' }

# are we an issuer: the dns feature here and certbot's way of working
sub issuer ($self) { my $c = $self->certs; return ($c->manager eq 'letsencrypt' && $c->dns_here) ? 1 : 0 }

# the other dns nodes: fleet.dns without this node's own addresses (a dns node lists itself there too, as the other nodes do)
sub own_addrs ($self) {
    my $c = $self->certs;
    return @{ $c->{node_ips} } if $c->{node_ips};
    return () unless $c->cli;
    my @a = eval { $c->cli->node->ipv4_addresses };
    return @a;
}
sub pull_nodes ($self) {
    my %own = map { $_ => 1 } $self->own_addrs;
    return grep { !$own{ s/^[^@]+@//r } } $self->certs->fleet_dns_nodes;
}
# every other node of the fleet, for the refresh push
sub fleet_nodes ($self) {
    my %own = map { $_ => 1 } $self->own_addrs;
    my $f = $self->certs->config->load->{fleet};
    my $n = ref $f eq 'HASH' ? $f->{nodes} : undef;
    my %seen;
    return grep { !$own{$_} && !$seen{$_}++ } map { s/^[^@]+@//r } grep { defined && !ref && length } (ref $n eq 'ARRAY' ? @$n : ($n));
}
sub client ($self) {
    my $c = $self->certs;
    return $c->{fleet_client} //= do { require Hearth::Fleet::Client; Hearth::Fleet::Client->for_cli($c->cli) };
}

# ---- the database --------------------------------------------------------------------------------

# the store, or undef when this node has no database block or the schema is not migrated yet (hearth apply)
sub store ($self) {
    my $c = $self->certs;
    return $self->{store_obj} if exists $self->{store_obj};
    my $st = exists $c->{store} ? $c->{store} : eval { Hearth::Certificates::Store->for_config($c->config->load) };
    $self->{store_why} = $st ? undef : (exists $c->{store} ? 'no database' : errmsg($@ || 'this node has no database block'));
    if ($st && !$st->table_ok) { $self->{store_why} = 'the certificates schema is not in the realm\'s database yet (sudo hearth apply, or hearth db migrate certificates)'; $st = undef }
    return $self->{store_obj} = $st;
}
sub store_why ($self) { $self->store; return $self->{store_why} }
sub need_store ($self) { return $self->store // die 'certificates: scope suite needs the realm\'s database here: ' . ($self->store_why // 'no database') . "\n" }

sub migrate ($self) {
    my $c = $self->certs;
    return $c->{migrate}->($self) if $c->{migrate};
    require Hearth::DB::Schema; require Hearth::DB::Client;
    my $cfg = $c->config->load;
    my $schema = Hearth::DB::Schema->new(dbh => Hearth::DB::Client->connect($cfg), cfg => $cfg);
    if ($c->dry_run) { my @p = $schema->pending('certificates'); return @p ? ('would migrate certificates to ' . sprintf('%03d', $p[-1]{version})) : () }
    $schema->ensure;
    my @d = $schema->apply('certificates');
    # an issuer's own proofs go through the dns schema (the hook runs `hearth dns challenge` in a process of its own, which uses
    # the table only when it is there): migrated before the first order, not at the dns feature's turn of the same apply
    my @n = $self->issuer ? $schema->apply('dns') : ();
    delete $self->{store_obj} if @d;
    return ((@d ? ('migrated certificates to ' . sprintf('%03d', $d[-1]{version})) : ()), (@n ? ('migrated dns to ' . sprintf('%03d', $n[-1]{version})) : ()));
}

# ---- what is wanted -------------------------------------------------------------------------------

sub zones ($self) { my $c = $self->certs; return () unless $c->dns_here; my @z = eval { $c->cli->module('dns')->zones }; return @z }
# the mail domains: features.mail.domains, and the domains table's mail rows (Hearth::Domains::Source)
sub mail_domains ($self) {
    my $f = $self->certs->config->load->{features};
    my $m = ref $f eq 'HASH' && ref $f->{mail} eq 'HASH' ? $f->{mail}{domains} : undef;
    my @l = ((map { lc } grep { defined && !ref && length } (ref $m eq 'ARRAY' ? @$m : ($m))), Hearth::Domains::Source::mail($self->table_rows));
    return Hearth::Domains::Source::subtract(\@l, [ Hearth::Domains::Source::out_of_mail($self->table_rows) ], $self->bd);
}
sub table_rows ($self) { return @{ $self->{table_rows} //= [ Hearth::Domains::Source::for_module($self->certs) ] } }
# the domains of the table that go into no bundle (docs/domains.md "Certificates"): one being removed or removed (served by
# the dns until the delegation has gone, but its name leaves the certificate at the bundle's next renewal), and one not
# active yet or handed back to the registrar -- Let's Encrypt cannot validate a name whose delegation is not the realm's,
# and one such name fails the whole bundle's order. A config domain with no row is the config's, as before.
sub leaving ($self) { return Hearth::Domains::Source::not_in_bundle($self->table_rows) }
# the wildcard of *.<base_domain> reaches one label deeper, no further
sub _labels ($n) { return scalar(() = $n =~ /[^.]+/g) }
sub under_bd ($self, $n) { my $bd = $self->bd; return $n =~ /\.\Q$bd\E$/ ? 1 : 0 }
sub wildcard_covers ($self, $n) { my $bd = $self->bd; return ($self->under_bd($n) && _labels($n) == _labels($bd) + 1) ? 1 : 0 }

# { domains => [ the other domains, sorted ], suite_extra => [ hosts under base_domain the wildcard does not reach ], notes => [...] }
# from the config of the moment: the dns zones here, the mail domains, the hosts the features say they serve here
# (Hearth::Certificates::names), the config's extra names -- a list nobody maintains
sub wanted ($self) {
    my $c = $self->certs;
    my $bd = $self->bd;
    my @zones = $self->zones;
    my (%domain, %extra, %note);
    my $domain_of = sub ($n, $is_domain) {      # a candidate that is no name of ours: its domain, or a note
        return $n if $is_domain && !@zones;
        my $z = @zones ? Hearth::DNS::Records::zone_for($n, @zones) : undef;
        return $z if defined $z;
        return $n if $is_domain;
        $note{"$n is under no zone this dns node serves: no bundle covers it"} = 1;
        return undef;
    };
    my $take = sub ($n, $is_domain) {
        $n = lc $n;
        return if $n eq $bd;
        if ($self->under_bd($n)) {
            return if $self->wildcard_covers($n);
            if ($is_domain) { $domain{$n} = 1 } else { $extra{$n} = 1 }
            return;
        }
        my $d = $domain_of->($n, $is_domain);
        $domain{$d} = 1 if defined $d && $d ne $bd;
    };
    $take->($_, 1) for @zones, $self->mail_domains;
    $take->($_, 0) for grep { valid_hostname($_) } ($c->names);
    delete $domain{$_} for $self->leaving;
    return { domains => [ sort keys %domain ], suite_extra => [ sort keys %extra ], notes => [ sort keys %note ] };
}
sub suite_names ($self, $extra = []) { my $bd = $self->bd; return ($bd, "*.$bd", @$extra) }
sub domain_names ($d) { return ($d, "*.$d") }

# ---- packing: which bundle a new domain goes to ----------------------------------------------------------
#
# Pure: the rows as the database has them ({ domain, bundle } -- dropped ones count until they fall off), the new
# domains, the size. A new domain fills the emptiest bundle that has room (the lowest number among equals); when
# every bundle is full, the next number opens. Returns { domain => bundle } for the new ones only: a domain that has a
# bundle keeps it for life.
sub pack_domains ($rows, $new, $size) {
    my %count;
    my %have;
    for my $r (@$rows) { next unless ($r->{bundle} // '') =~ /^domains-([1-9][0-9]*)$/; $count{ $r->{bundle} }++; $have{ $r->{domain} } = 1 }
    my $max = 0;
    for my $b (keys %count) { my ($n) = $b =~ /(\d+)$/; $max = $n if $n > $max }
    my %out;
    for my $d (sort grep { !$have{$_} } @$new) {
        my ($pick) = sort { $count{$a} <=> $count{$b} || _num($a) <=> _num($b) } grep { $count{$_} < $size } map { "domains-$_" } 1 .. $max;
        unless ($pick) { $pick = 'domains-' . ++$max; $count{$pick} = 0 }
        $count{$pick}++;
        $out{$d} = $pick;
    }
    return \%out;
}
sub _num ($b) { my ($n) = $b =~ /(\d+)$/; return $n }

# the database brought up to the wanted set: new domains assigned, domains no longer wanted dropped (they stay in the
# certificate until it is next reissued), a dropped one wanted again taken back. Returns the lines of what changed.
sub sync_domains ($self, $wanted) {
    my $st = $self->need_store;
    my $now = $self->now;
    my $dry = $self->certs->dry_run;
    my @rows = $st->domains;
    my %row = map { $_->{domain} => $_ } @rows;
    my %want = map { $_ => 1 } @{ $wanted->{domains} };
    my @c;
    $st->ensure_bundle('suite') unless $dry;
    my $new = pack_domains(\@rows, [ grep { !$row{$_} } @{ $wanted->{domains} } ], $self->size);
    for my $d (sort keys %$new) {
        $st->assign($d, $new->{$d}, $now) unless $dry;
        push @c, ($dry ? 'would add' : 'added') . " $d to bundle $new->{$d}";
    }
    for my $d (sort keys %row) {
        if ($want{$d} && $row{$d}{dropped_at}) { $st->assign($d, $row{$d}{bundle}, $now) unless $dry; push @c, "$d is wanted again: kept in bundle $row{$d}{bundle}" }
        elsif (!$want{$d} && !$row{$d}{dropped_at}) { $st->drop($d, $now) unless $dry; push @c, "$d is no longer wanted: it leaves bundle $row{$d}{bundle} at the bundle's next renewal" }
    }
    return @c;
}

# ---- the pre-flight: will Let's Encrypt be able to validate this domain ----------------------------------------
#
# An order for 80 names fails whole if one of them does. A domain passes when this realm's dns serves its zone and
# the delegation the TLD gives names our nameservers -- every one of them: a foreign nameserver in the set would be
# asked by Let's Encrypt and have no proof. ($ok, $why). The delegation is asked of Net::DNS (libnet-dns-perl)
# through certs->{resolver} when a test supplies one: sub ($domain) -> { ns => [names] } or { error }.
sub preflight ($self, $domain) {
    my $c = $self->certs;
    my @zones = $self->zones;
    return (0, "this realm's dns does not serve $domain (features.dns.zones)") unless grep { $_ eq $domain } @zones;
    my $dns = eval { $c->cli->module('dns') };
    my %ours = map { $_ => 1 } ($dns ? $dns->nameservers : ());
    my $r = $c->{resolver} ? $c->{resolver}->($domain) : delegation($domain);
    return (0, "cannot look up its delegation: $r->{error}") if $r->{error};
    my @ns = map { s/\.$//r } map { lc } @{ $r->{ns} // [] };
    return (0, 'the registry gives it no nameservers') unless @ns;
    my @foreign = grep { !$ours{$_} } @ns;
    return (0, 'delegated to ' . join(', ', @foreign) . ', not to ' . join(', ', sort keys %ours)) if @foreign;
    return (1, undef);
}

# the NS set the parent zone gives for $domain, asked of the parent's own servers (a referral, not what a resolver has
# cached): { ns => [...] } or { error }
sub delegation ($domain) {
    my $ok = eval { require Net::DNS; 1 };
    return { error => 'Net::DNS is not installed (apt install libnet-dns-perl)' } unless $ok;
    my @l = split /\./, $domain;
    # defnames/dnsrch off and the names sent with a trailing dot: the resolver would otherwise append the box's search
    # domain to a bare TLD ("com" -> "com.<search>", NXDOMAIN) and every domain would be set aside -- seen on the first
    # production run, where the template had left a search line in resolv.conf
    my $res = Net::DNS::Resolver->new(recurse => 1, udp_timeout => 5, tcp_timeout => 5, retry => 2, defnames => 0, dnsrch => 0);
    for my $i (1 .. $#l) {
        my $parent = join('.', @l[$i .. $#l]) . '.';
        my $q = $res->query($parent, 'NS') or next;
        my @servers = map { $_->nsdname } grep { $_->type eq 'NS' } $q->answer;
        next unless @servers;
        my @ips;
        for my $s (@servers) { my $a = $res->query("$s.", 'A'); push @ips, map { $_->address } grep { $_->type eq 'A' } $a->answer if $a; last if @ips >= 3 }
        next unless @ips;
        my $direct = Net::DNS::Resolver->new(nameservers => \@ips, recurse => 0, udp_timeout => 5, tcp_timeout => 5, retry => 2, defnames => 0, dnsrch => 0);
        my $p = $direct->send("$domain.", 'NS') or next;
        my @ns = map { $_->nsdname } grep { $_->type eq 'NS' } ($p->authority, $p->answer);
        return { ns => \@ns } if @ns;
        return { ns => [] } if $p->header->rcode eq 'NOERROR' || $p->header->rcode eq 'NXDOMAIN';
    }
    return { error => "no nameserver of its parent zone answered ($domain)" };
}

# ---- what the issuer decides: one bundle, one reason ------------------------------------------------------
#
# { name, kind, names (what an order would ask for), have (what the certificate covers), missing, members, aside,
#   dropped, reason (why to order now) or undef, wait (why not yet) }
sub plan_bundle ($self, $name, $row, $mrows, %o) {
    my $now = $self->now;
    my @live = grep { !$_->{dropped_at} } @$mrows;
    my @aside = grep { defined $_->{set_aside_reason} } @live;
    my @ok = grep { !defined $_->{set_aside_reason} } @live;
    my @names = $name eq 'suite' ? $self->suite_names($o{suite_extra} // []) : map { domain_names($_->{domain}) } @ok;
    my %have = map { $_ => 1 } @{ $row->{names} // [] };
    my @missing = grep { !$have{$_} } @names;
    my %p = (name => $name, kind => $name eq 'suite' ? 'suite' : 'domains', names => \@names, have => $row->{names} // [], missing => \@missing,
             members => [ map { $_->{domain} } @ok ], aside => [ map { { domain => $_->{domain}, reason => $_->{set_aside_reason} } } @aside ],
             dropped => [ map { $_->{domain} } grep { $_->{dropped_at} } @$mrows ]);
    return { %p, wait => 'nothing to order: no domain of it is wanted and valid' } unless @names;
    my $why;
    my $due = $self->certs->renew_days * 86400;
    if (!$row->{cert_pem} || !$row->{not_after}) { $why = 'no certificate yet' }
    elsif ($row->{not_after} <= $now) { $why = 'it has expired' }
    elsif ($row->{not_after} - $now < $due) { $why = sprintf('it expires in %d day%s', ($row->{not_after} - $now) / 86400, int(($row->{not_after} - $now) / 86400) == 1 ? '' : 's') }
    elsif ($o{force}) { $why = 'asked to' }
    elsif (@missing) {
        # additions are batched: one reissue per bundle per batch_minutes, and a new domain waits that long for company
        my %m = map { $_ => 1 } @missing;
        my @added = map { $_->{added_at} // 0 } grep { my $d = $_->{domain}; grep { $m{$_} } domain_names($d) } @ok;
        my $oldest = @added ? (sort { $a <=> $b } @added)[0] : 0;
        my $ready = (($oldest > ($row->{issued_at} // 0)) ? $oldest : ($row->{issued_at} // 0)) + $self->batch;
        if ($now >= $ready) { $why = scalar(@missing) . ' new name' . (@missing == 1 ? '' : 's') . ': ' . join(', ', @missing[0 .. ($#missing > 3 ? 3 : $#missing)]) . (@missing > 4 ? ', ...' : '') }
        else { $p{wait} = scalar(@missing) . ' new name' . (@missing == 1 ? '' : 's') . ' wait for company: reissued in ' . _in($ready - $now) }
    }
    $p{force} = $o{force} ? 1 : 0;
    if ($why && !$o{force} && $row->{last_error} && $row->{last_attempt} && $now - $row->{last_attempt} < RETRY_AFTER) {
        return { %p, wait => "$why, but the last order failed " . _ago_text($now - $row->{last_attempt}) . ' ago; the next try is in ' . _in(RETRY_AFTER - ($now - $row->{last_attempt})) . ' (hearth cert renew --force tries now)', reason_blocked => $why };
    }
    return { %p, reason => $why };
}
sub _in ($s) { return $s >= 5400 ? sprintf('%d h', ($s + 1800) / 3600) : $s >= 90 ? sprintf('%d min', ($s + 30) / 60) : "$s s" }
sub _ago_text ($s) { return _in($s) }

# every bundle's plan from the database as it is now (after sync_domains and the pre-flight)
sub plan ($self, %o) {
    my $st = $self->need_store;
    my $w = $o{wanted} // $self->wanted;
    my %rows = map { $_->{name} => $_ } $st->bundles;
    my %members;
    push @{ $members{ $_->{bundle} } }, $_ for $st->domains;
    my @names = ('suite', sort { _num($a) <=> _num($b) } grep { $_ ne 'suite' } keys %members);
    my %seen = map { $_ => 1 } @names;
    push @names, grep { !$seen{$_} } sort keys %rows;
    return map { $self->plan_bundle($_, $rows{$_} // { names => [] }, $members{$_} // [], %o, force => ($o{force} && (!defined $o{bundle} || $o{bundle} eq $_) ? 1 : 0), suite_extra => $w->{suite_extra}) } @names;
}

# domains that are set aside, or not in their bundle's certificate yet, pre-flighted: the failing ones set aside (with the
# reason), the passing ones cleared. Returns lines for what changed.
#
# When EVERY candidate (two or more) fails because its delegation could not be looked up, the fault is the lookup --
# this node's resolver -- and not the domains: the first production run set 25 domains aside in one go because the
# box's resolv.conf search domain was appended to the TLD query. Then nothing is set aside, no customer bundle is
# ordered this round (preflight_blocked; renew says so and fails the round), and the doctor names the cause until a
# round gets an answer. A lone domain whose lookup fails is set aside as before: one failure is no verdict on the resolver.
sub run_preflight ($self, %o) {
    my $st = $self->need_store;
    my $now = $self->now;
    my $dry = $self->certs->dry_run;
    my %rows = map { $_->{name} => $_ } $st->bundles;
    my (@c, @results);
    for my $m ($st->domains) {
        next if $m->{dropped_at} || (defined $o{bundle} && $m->{bundle} ne $o{bundle});
        my %have = map { $_ => 1 } @{ ($rows{ $m->{bundle} } // {})->{names} // [] };
        next unless $o{all} || defined $m->{set_aside_reason} || grep { !$have{$_} } domain_names($m->{domain});
        my ($ok, $why) = $self->preflight($m->{domain});
        push @results, { m => $m, ok => $ok, why => $why };
    }
    my @lookup = grep { !$_->{ok} && ($_->{why} // '') =~ /^cannot look up its delegation: (.*)/s } @results;
    if (@results >= 2 && @lookup == @results) {
        my %why; $why{ ($_->{why} =~ /^cannot look up its delegation: (.*)/s)[0] }++ for @lookup;
        my ($why) = sort { $why{$b} <=> $why{$a} || $a cmp $b } keys %why;
        $self->{preflight_blocked} = $why;
        $self->note_blocked({ at => $now, why => $why, domains => scalar @results }) unless $dry;
        return ('the pre-flight could not look up the delegation of any of ' . scalar(@results) . " domains ($why): the resolver on this node is the problem, not the domains -- nothing set aside, no customer bundle ordered this round");
    }
    for my $r (@results) {
        my ($m, $ok, $why) = @$r{qw(m ok why)};
        if ($ok && defined $m->{set_aside_reason}) { $st->clear_aside($m->{domain}) unless $dry; push @c, "$m->{domain} passes the pre-flight now: back in bundle $m->{bundle}" }
        elsif (!$ok && ($m->{set_aside_reason} // '') ne $why) { $st->set_aside($m->{domain}, $why, $now) unless $dry; push @c, "set aside $m->{domain}: $why" }
    }
    $self->note_blocked(undef) if @results && !$dry;       # a round that got answers: the lookup works again
    return @c;
}
# the last wholesale lookup failure, for the doctor: { at, why, domains } in bundles/.preflight-blocked.json, or undef
sub blocked_file ($self) { return $self->bundles_dir . '/.preflight-blocked.json' }
sub preflight_blocked ($self) {
    my $f = $self->blocked_file;
    return undef unless -f $f;
    my $b = eval { JSON::PP->new->decode(slurp($f)) };
    return ref $b eq 'HASH' ? $b : undef;
}
sub note_blocked ($self, $b) {
    my $f = $self->blocked_file;
    if (!$b) { unlink $f if -f $f; return }
    make_path($self->bundles_dir) unless -d $self->bundles_dir;
    spew_atomic($f, JSON::PP->new->canonical->encode($b), 0644);
    return;
}

# ---- ordering ------------------------------------------------------------------------------------------

# `certbot certonly` for the bundle's names (the manual DNS-01 hooks, the proofs in the database), the claim held
sub certbot_order ($self, $name, @names) {
    my $c = $self->certs;
    my $hook = $c->hook_path;
    local $ENV{HEARTH_CHALLENGE_SETTLE_LAST} = 1;     # the hook waits for the proofs to settle after the last one only: 80 names are not 80 waits
    my ($rc, $out, $err) = $c->runner->('certbot', 'certonly', '--non-interactive', '--agree-tos', '--email', $c->email, '--cert-name', $self->lineage($name),
        '--manual', '--preferred-challenges', 'dns', '--manual-auth-hook', "$hook auth", '--manual-cleanup-hook', "$hook cleanup",
        '--key-type', 'ecdsa', '--force-renewal', ($c->staging ? ('--staging') : ()), (map { ('-d', $_) } @names));
    die 'certbot failed: ' . errmsg($err || $out) . "\n" if $rc != 0;
    return 1;
}

# what a certificate file says: names, dates, fingerprint, issuer, subject
sub facts ($self, $file) {
    return undef unless -f $file;
    my ($rc, $out) = $self->certs->runner->('openssl', 'x509', '-in', $file, '-noout', '-subject', '-issuer', '-startdate', '-enddate', '-fingerprint', '-sha256', '-ext', 'subjectAltName');
    return undef if $rc != 0;
    my %f = (names => [ map { lc } $out =~ /DNS:([^\s,]+)/g ]);
    ($f{subject}) = $out =~ /^subject=\s*(.*)$/m;
    ($f{issuer})  = $out =~ /^issuer=\s*(.*)$/m;
    ($f{fingerprint}) = $out =~ /Fingerprint=([0-9A-Fa-f:]+)/;
    $f{fingerprint} = lc($f{fingerprint} =~ s/://gr) if defined $f{fingerprint};
    for my $k (qw(notBefore notAfter)) {
        my ($t) = $out =~ /^$k=(.*)$/m or next;
        $t =~ s/\s+/ /g; $t =~ s/ GMT$//;
        my $tp = eval { Time::Piece->strptime($t, '%b %d %H:%M:%S %Y') };
        $f{ $k eq 'notBefore' ? 'not_before' : 'not_after' } = $tp ? $tp->epoch : undef;
    }
    return \%f;
}

# ---- installed bundles --------------------------------------------------------------------------------

sub meta ($self, $name) {
    my $f = $self->bundle_dir($name) . '/meta.json';
    return undef unless -f $f;
    my $m = eval { JSON::PP->new->decode(slurp($f)) };
    return ref $m eq 'HASH' ? $m : undef;
}
# every installed bundle's meta, `suite` first
sub installed ($self) {
    return @{ $self->{installed_cache} } if $self->{installed_cache};
    my $dir = $self->bundles_dir;
    opendir my $dh, $dir or return ();
    my @n = sort { ($a eq 'suite' ? 0 : 1) <=> ($b eq 'suite' ? 0 : 1) || _num($a) <=> _num($b) } grep { /@{[ NAME_RE ]}/ && -f "$dir/$_/meta.json" } readdir $dh;
    closedir $dh;
    my @m = grep { $_ } map { $self->meta($_) } @n;
    $self->{installed_cache} = \@m;
    return @m;
}
sub forget_cache ($self) { delete $self->{installed_cache}; return }
sub covers ($names, $host) { return Hearth::Util::cert_covers($names, $host) }
# the bundle holding a host, { bundle, crt (the chain, what nginx and Dovecot serve), key, postfix, cert, names, not_after }, or undef
sub files_for ($self, $host) {
    for my $m ($self->installed) {
        next unless covers($m->{names} // [], $host);
        my $d = $self->bundle_dir($m->{name});
        return { bundle => $m->{name}, crt => "$d/fullchain.crt", key => "$d/key", postfix => "$d/postfix.pem", cert => "$d/cert.crt", not_after => $m->{not_after}, names => $m->{names} };
    }
    return undef;
}

# a bundle's certificate and key put in place (checked first: the key belongs to the certificate, the names are the ones
# said, it has not expired); 1 when the files changed, 0 when this is the certificate already installed
sub install ($self, $name, %b) {
    die "certificates: '$name' is not a bundle name\n" unless $self->bundle_names_ok($name);
    my ($chain, $key) = @b{qw(fullchain key)};
    my ($leaf) = ($chain // '') =~ /(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)/s or die "bundle $name: the chain holds no certificate\n";
    ($key) = ($key // '') =~ /(-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z]+ )?PRIVATE KEY-----)/s or die "bundle $name: no private key in it\n";
    $chain =~ s/\s+$//; $chain .= "\n";
    my $c = $self->certs;
    my $tmp = File::Temp->newdir;
    spew_atomic("$tmp/cert.crt", "$leaf\n", 0600);
    spew_atomic("$tmp/key", "$key\n", 0600);
    my $facts = $self->facts("$tmp/cert.crt") or die "bundle $name: the certificate cannot be read\n";
    my ($rc1, $pub_c) = $c->runner->('openssl', 'x509', '-in', "$tmp/cert.crt", '-noout', '-pubkey');
    my ($rc2, $pub_k) = $c->runner->('openssl', 'pkey', '-in', "$tmp/key", '-pubout');
    die "bundle $name: the key does not belong to the certificate\n" unless $rc1 == 0 && $rc2 == 0 && $pub_c eq $pub_k;
    die "bundle $name: the certificate has expired\n" if defined $facts->{not_after} && $facts->{not_after} <= $self->now;
    if ($b{names}) { my %got = map { $_ => 1 } @{ $facts->{names} }; my @lack = grep { !$got{ lc $_ } } @{ $b{names} }; die "bundle $name: the certificate lacks " . join(', ', @lack) . "\n" if @lack }
    my $old = $self->meta($name);
    return 0 if $old && ($old->{fingerprint} // '') eq $facts->{fingerprint} && -f $self->bundle_dir($name) . '/key' && slurp($self->bundle_dir($name) . '/key') eq "$key\n";
    my $d = $self->bundle_dir($name);
    make_path($d) unless -d $d;
    chmod 0755, $self->bundles_dir, $d;
    spew_atomic("$d/key", "$key\n", 0600);
    spew_atomic("$d/cert.crt", "$leaf\n", 0644);
    spew_atomic("$d/fullchain.crt", $chain, 0644);
    spew_atomic("$d/postfix.pem", "$key\n$chain", 0600);          # Postfix's SNI map: the key first, then the chain, in one file
    my %meta = (name => $name, names => $facts->{names}, fingerprint => $facts->{fingerprint}, not_before => $facts->{not_before}, not_after => $facts->{not_after},
                issuer => $facts->{issuer}, issued_by => $b{issued_by}, issued_at => $b{issued_at} // $self->now, installed_at => $self->now);
    spew_atomic("$d/meta.json", JSON::PP->new->canonical->pretty->encode(\%meta), 0644);
    $self->forget_cache;
    return 1;
}

# node.crt, node-fullchain.crt and node.key as symlinks to the realm bundle, suite (relative, so a copy of the tree still works);
# 1 when something was re-pointed
sub link_node_files ($self) {
    my $dir = $self->tls_dir;
    return 0 unless -f "$dir/bundles/suite/fullchain.crt" && -f "$dir/bundles/suite/key";
    my $changed = 0;
    for my $p ([ 'node.crt' => 'cert.crt' ], [ 'node-fullchain.crt' => 'fullchain.crt' ], [ 'node.key' => 'key' ]) {
        my ($link, $to) = ($p->[0], "bundles/suite/$p->[1]");
        next if -l "$dir/$link" && readlink("$dir/$link") eq $to;
        unlink "$dir/$link.new";
        symlink $to, "$dir/$link.new" or die "cannot link $dir/$link: $!\n";
        rename "$dir/$link.new", "$dir/$link" or die "cannot put $dir/$link in place: $!\n";
        $changed++;
    }
    return $changed;
}

# ---- the issuer's work: renew -------------------------------------------------------------------------------

# the bundles in the order they matter: reasons, claims, orders. %o: force, bundle (one only). Returns the lines of what
# happened; sets $self->{dirty} when a certificate changed (the caller tells the consumers once).
sub renew ($self, %o) {
    my $c = $self->certs;
    die "certificates: this node does not issue (the dns feature is not enabled here): hearth cert pull fetches the realm's certificates\n" unless $self->issuer;
    my $st = $c->dry_run ? $self->store : $self->need_store;
    return ('would migrate the certificates schema, then order the realm bundle (suite) and the customer bundles (nothing is ordered before the schema is there)') unless $st;
    die "certificates: no bundle '$o{bundle}' (suite, domains-1, ...)\n" if defined $o{bundle} && !$self->bundle_names_ok($o{bundle});
    my $dry = $c->dry_run;
    my @c;
    my $wanted = $self->wanted;
    $st->ensure_bundle('suite') unless $dry;
    push @c, $self->sync_domains($wanted);
    push @c, $self->run_preflight;
    my @errors;
    for my $p ($self->plan(wanted => $wanted, force => $o{force}, bundle => $o{bundle})) {
        next if defined $o{bundle} && $o{bundle} ne $p->{name};
        if (!$p->{reason}) { push @c, "bundle $p->{name}: $p->{wait}" if $p->{wait} && defined $o{bundle}; next }
        my @names = @{ $p->{names} };
        if ($dry) { push @c, "would order bundle $p->{name} (" . scalar(@names) . " names; $p->{reason})"; next }
        # every member pre-flighted again before the order: one failing name fails the whole of it -- and a pre-flight that
        # could not look anything up (the resolver) orders nothing: the names are not known to be good
        if ($p->{kind} eq 'domains') {
            push @c, $self->run_preflight(all => 1, bundle => $p->{name}) unless $self->{preflight_blocked};
            if (my $blocked = $self->{preflight_blocked}) {
                push @c, "bundle $p->{name}: not ordered -- the pre-flight could not look up any delegation ($blocked); fix the resolver on this node, the next round orders";
                push @errors, "the pre-flight could not look up any delegation ($blocked): the resolver on this node; no customer bundle ordered" unless grep { /^the pre-flight could not/ } @errors;
                next;
            }
            my ($again) = grep { $_->{name} eq $p->{name} } $self->plan(wanted => $wanted, force => $o{force}, bundle => $o{bundle});
            $p = $again if $again;
            @names = @{ $p->{names} };
            unless (@names) { push @c, "bundle $p->{name}: every domain of it failed the pre-flight; nothing to order"; next }
        }
        my $by = $self->node_label;
        unless ($st->claim($p->{name}, $by, $self->now, CLAIM_STALE)) {
            my ($row) = grep { $_->{name} eq $p->{name} } $st->bundles;
            push @c, "bundle $p->{name}: " . ($row && $row->{renewing_by} ? "$row->{renewing_by} is ordering it" : 'another node is ordering it') . ' -- left to it';
            next;
        }
        my $ok = eval {
            $self->certbot_order($p->{name}, @names);
            my $live = $self->live_dir($p->{name});
            die "certbot made no certificate at $live\n" unless -f "$live/fullchain.pem" && -f "$live/privkey.pem";
            $self->install($p->{name}, fullchain => slurp("$live/fullchain.pem"), key => slurp("$live/privkey.pem"), names => \@names, issued_by => $by, issued_at => $self->now);
            my $info = $self->meta($p->{name}) or die "bundle $p->{name} was not installed\n";
            my $pem = slurp($self->bundle_dir($p->{name}) . '/cert.crt');
            my $chain = slurp($self->bundle_dir($p->{name}) . '/fullchain.crt');
            $st->publish($p->{name}, names => $info->{names}, cert_pem => $pem, chain_pem => $chain, fingerprint => $info->{fingerprint},
                         not_before => $info->{not_before}, not_after => $info->{not_after}, issued_by => $by, issued_at => $self->now);
            $st->remove_domains(@{ $p->{dropped} }) if @{ $p->{dropped} };
            push @c, "ordered bundle $p->{name}: " . scalar(@names) . ' names (' . $p->{reason} . ')' . ($c->staging ? ' (' . Hearth::Certificates::STAGING_WORDS() . ')' : '')
                   . (@{ $p->{dropped} } ? '; left off: ' . join(', ', @{ $p->{dropped} }) : '');
            $self->{dirty} = 1; $self->{ordered}++;
            1;
        };
        unless ($ok) {
            my $e = errmsg($@);
            eval { $st->fail($p->{name}, $e, $self->now) };
            push @errors, "bundle $p->{name}: $e";
            push @c, "bundle $p->{name}: the order failed: $e";
        }
    }
    $self->{errors} = \@errors;
    return @c;
}

# tell every other node of the fleet that a certificate changed: they pull now (the timer would, within the half hour)
sub push_refresh ($self) {
    my $c = $self->certs;
    my @c;
    for my $node ($self->fleet_nodes) {
        my $r = eval { $self->client->cert_refresh($node) } // { error => errmsg($@) };
        push @c, "could not tell $node: $r->{error} (its timer pulls within the half hour)" if $r->{error};
    }
    return @c;
}

# ---- everyone's work: pull ---------------------------------------------------------------------------------

# which bundles this node wants: `suite` always; the customer bundles where something serves their names -- the web
# sites, the mail SNI, the zones (a dns node holds them all to serve them to the others)
sub wants_domain_bundles ($self) {
    my $cfg = $self->certs->config;
    return scalar grep { $cfg->is_enabled($_) } qw(web mail dns webmail);
}

# the listings of the dns nodes, the first that answers: ($node, \@bundles) or (undef, $error)
sub list_remote ($self, @nodes) {
    my @err;
    for my $node (@nodes) {
        my $r = $self->client->cert_bundles($node);
        return ($node, $r->{bundles}) unless $r->{error};
        push @err, $r->{error};
    }
    return (undef, @err > 1 ? join('; ', @err) : $err[0] // 'fleet.dns names no node');
}

sub pull ($self, %o) {
    my $c = $self->certs;
    my @nodes = $self->pull_nodes;
    return ($self->issuer ? () : ('nothing to pull from: fleet.dns names no dns node')) unless @nodes;
    my ($from, $list) = $self->list_remote(@nodes);
    die "certificates: cannot ask the dns nodes for the bundles: $list\n" unless $from;
    eval { Hearth::Certificates::Metrics::remember_newest($c, $list) };
    my $lock = $self->_lock;
    my @c;
    for my $b (@$list) {
        next unless $self->bundle_names_ok($b->{name});
        next unless $b->{name} eq 'suite' || $self->wants_domain_bundles || $o{all};
        my $have = $self->meta($b->{name});
        next if $have && ($have->{fingerprint} // '') eq ($b->{fingerprint} // '');
        # what is here is newer than what the node lists (the certificates' own notBefore, then when they were issued): kept,
        # force or not -- an issuer's `renew --force` once pulled a peer's older copy over the certificate it had just ordered
        if ($have && _newer_here($have, $b)) { push @c, "bundle $b->{name}: $from lists an older certificate (issued " . _when($b->{not_before} // $b->{issued_at}) . ") than the one here (" . _when($have->{not_before} // $have->{issued_at}) . '): kept ours'; next }
        # a node that sees the realm's database takes its word for what the newest is: a peer listing another certificate
        # than the row names is behind (or ahead of a row not written yet) and is not followed; the peers only say where to fetch
        if (my $st = eval { $self->store }) {
            my $row = eval { $st->bundle($b->{name}) };
            if ($row && length($row->{fingerprint} // '') && $row->{fingerprint} ne ($b->{fingerprint} // '')) { push @c, "bundle $b->{name}: $from lists a certificate that is not the one the realm's database names as newest: not installed from it"; next }
        }
        if ($c->dry_run) { push @c, "would install bundle $b->{name} from $from"; next }
        # from the node that listed it first, then the others
        my ($got, @err);
        for my $node ($from, grep { $_ ne $from } @nodes) {
            my $r = $self->client->cert_bundle($node, $b->{name});
            if ($r->{error}) { push @err, $r->{error}; next }
            $got = { %$r, node => $node };
            last;
        }
        unless ($got) { push @c, "bundle $b->{name}: cannot fetch it: " . join('; ', @err); push @{ $self->{errors} }, "bundle $b->{name}: " . join('; ', @err); next }
        my $changed = eval { $self->install($b->{name}, fullchain => $got->{fullchain}, key => $got->{key}, names => $got->{names}, issued_by => $got->{issued_by}, issued_at => $got->{issued_at}) };
        if (!defined $changed) { my $e = errmsg($@); push @c, "bundle $b->{name}: not installed: $e"; push @{ $self->{errors} }, "bundle $b->{name}: $e"; next }
        next unless $changed;
        my $m = $self->meta($b->{name});
        push @c, "installed bundle $b->{name} from $got->{node} (" . scalar(@{ $m->{names} }) . ' names, expires ' . _date($m->{not_after}) . ')';
        $self->{dirty} = 1;
    }
    return @c;
}
sub _date ($t) { return defined $t ? POSIX::strftime('%Y-%m-%d', gmtime $t) : '?' }
sub _when ($t) { return defined $t ? POSIX::strftime('%Y-%m-%d %H:%M', gmtime $t) : '?' }
# is the installed bundle ($have, its meta) newer than the listed one ($b)? By the certificates' notBefore when both are
# known and differ, else by when they were issued; equal or unknown: no
sub _newer_here ($have, $b) {
    for my $k (qw(not_before issued_at)) {
        next unless defined $have->{$k} && defined $b->{$k} && $have->{$k} != $b->{$k};
        return $have->{$k} > $b->{$k} ? 1 : 0;
    }
    return 0;
}
# one pull at a time: a refresh arriving while the timer pulls waits for it and then finds nothing to do
sub _lock ($self) {
    my $dir = $self->bundles_dir;
    make_path($dir) unless -d $dir;
    open my $fh, '>>', "$dir/.pull.lock" or return undef;
    flock($fh, LOCK_EX);
    return $fh;
}

# ---- the whole round: what apply, the timer and `hearth cert renew|pull` do ---------------------------------------

# an issuer orders what is due, then everyone pulls what the other dns nodes hold; the node files linked to the realm
# bundle; the consumers told once when anything changed; the other nodes told after an order. Lines for what changed.
sub sync ($self, %o) {
    my $c = $self->certs;
    my @c;
    $self->{dirty} = 0; $self->{ordered} = 0; $self->{errors} = [];
    my @pre = $self->certs->dry_run ? () : ($self->store ? () : eval { $self->migrate });
    push @c, @pre;
    if ($self->issuer && !$o{pull_only}) { push @c, $self->renew(%o) }
    push @c, eval { $self->pull(%o) };
    if ($@) { my $e = errmsg($@); push @c, "pull: $e"; push @{ $self->{errors} }, $e unless $self->issuer }
    unless ($c->dry_run) {
        my $linked = $self->link_node_files;       # idempotent: a node switching scope has the files linked at its first round
        push @c, 'the node certificate is the realm bundle (suite) now (' . $self->tls_dir . '/node.crt -> bundles/suite)' if $linked;
        push @c, $c->notify if $self->{dirty} || $linked;
        push @c, $self->push_refresh if $self->{ordered};
        $c->write_metrics;
    }
    return @c;
}

1;
