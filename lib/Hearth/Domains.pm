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

# Feature module `domains` (docs/domains.md): the realm's domains in one table (identity.domains) -- who owns each, at
# which registrar account, where it is in its life -- and the checks that keep it honest: the delegation as two public
# resolvers see it (8.8.8.8 and 1.1.1.1 by default) every 5 minutes while a domain waits for it and hourly once it is
# live, the registration's standing at the registrar at most hourly. `hearth-domains-check.timer` runs `hearth domains
# check` every 5 minutes on every node with the feature; a database advisory lock makes one of them do the run, so a
# pool of them checks once. The registrar half runs only where features.registrar.providers names the domain's account
# (its key file is root's): elsewhere it is left to such a node. The one registrar write per domain (its nameservers to the realm or back, docs/domains.md "Adding a domain") is made only here,
# on the node that holds the account, never by the API or the page; the changes themselves are Hearth::Domains::Manage's.
#
#   features:
#     domains:
#       enabled: true
#       resolvers: [8.8.8.8, 1.1.1.1]     # the public resolvers asked
#       pending_minutes: 5                # glue rechecked this often while a domain waits for its delegation
#       active_minutes: 60                # ... and this often once it is live
#       registrar_minutes: 60             # the registrar asked at most this often per domain
#       keep_days: 14                     # a removal can be restored this long (its tombstone); then purged once no config names it
#       nameservers: [ns1, ns2]           # optional: what the delegation should be, when the dns feature's own facts are
#       public_ip: [203.0.113.5]          #   not what to compare with (default: the dns feature's, from its facts)
#       buy:                              # hearth domains buy (docs/domains.md "Buying a domain")
#         max_usd: 0                      #   the older ceiling, per day at the default registrar; 0 = buying is off; not set (the
#                                         #   default): the registrar accounts' caps hold ($100 in any 7 days unless set)
#         per_day: 1                      #   at most this many orders in any 24 hours
#       vip: 198.51.100.243               # a pool of domains nodes (docs/redundancy.md): only the holder runs the once-per-pool
#                                         #   work -- the 5-minute check, the registrar's reads and writes, the admin page's
#                                         #   requests; the others stand by with the same registrar accounts (hearth export | import)
#
# A pool: every member needs the registrar accounts the holder has (features.registrar.providers and the key files): they
# travel with `hearth export | hearth import` from a member that has them, and the doctor names a member that lacks one
# another member has (the fleet's facts). A pool of one (no vip) holds everything, as before.

use constant LOCK => 'hearth.domains.check';
use Hearth::VIP ();

# the once-per-pool work runs here: no vip (a pool of one), or this node holds features.domains.vip
sub holder ($self) { return $self->{holder} // (Hearth::VIP::held($self) ? 1 : 0) }
sub holder_why ($self) { return 'the domains vip ' . (Hearth::VIP::of($self) // '?') . ' is held by another node: it runs the check (hearth domains check from a master runs there)' }

sub init ($self, %o) {
    $self->{connect}   = $o{connect};      # tests: sub ($cfg) -> dbh
    $self->{probe}     = $o{probe};        # tests: the resolver
    $self->{providers} = $o{providers};    # tests: sub ($name) -> a Hearth::Registrar::Provider (undef: none here)
    $self->{facts}     = $o{facts};        # tests: [ fleet facts rows ]
    $self->{now}       = $o{now};
    $self->{mailer}    = $o{mailer};       # tests: the mail to the administrators
    $self->{holder}    = $o{holder};       # tests: 1|0 in place of Hearth::VIP::held
}

sub verbs ($self) {
    return (
        { name => 'list', summary => 'every domain of the realm: owner, registrar, state, glue per resolver, expiry (the table; nothing asked)', code => 'cmd_list', root => 1, read => 1 },
        { name => 'status', args => '<domain> [--fresh]', summary => 'one domain in words; --fresh asks the resolvers (and the registrar, where its account is configured here) now and records the answers', code => 'cmd_status', root => 1, read => 1 },
        { name => 'check', args => '[--all] [--domain <domain>]', summary => 'the periodic run (hearth-domains-check.timer, every 5 minutes): the glue of the domains due, the registrar at most hourly; once per realm whichever node takes the lock', code => 'cmd_check', root => 1 },
        { name => 'import', args => '[<domain>...] [--registrar <name>] [--undo-remove]', summary => 'make the rows for the domains the realm serves (base_domain, the mail domains, the dns zones, the mail and dns nodes\' facts, and any named): owner from the catch-all, what the realm does for each, then a first check -- idempotent; a removed domain (its tombstone) is never added again, --undo-remove restores the ones named', code => 'cmd_import', root => 1 },
        { name => 'add', args => '<domain> [--registrar <name>|none] [--owner <email>] [--dry-run]', summary => 'bring a domain the registrar account holds into the realm: the zone, its mail and DKIM key, its certificate, then the one registrar write (the nameservers to the realm) once the realm answers for it; --dry-run shows every step and writes nothing', code => 'cmd_add', root => 1 },
        { name => 'assign', args => '<domain> <email>|--none', summary => 'give the domain to an account (its catch-all goes there) or to nobody (mail to it is refused at RCPT, in a sentence of its own)', code => 'cmd_assign', root => 1 },
        { name => 'set-glue', args => '<domain> suite|registrar --confirm <domain> --id <uuid>', summary => 'point the domain\'s nameservers at the realm (setCustom) or back at the registrar\'s own DNS (setDefault): the write is made by the node that holds the registrar account', code => 'cmd_set_glue', root => 1 },
        { name => 'remove', args => '<domain> --confirm <domain> --id <uuid> [--force] [--restore-registrar-dns]', summary => 'take a domain out of the realm -- a config domain too (a tombstone overrules the config): mail refused at once, DKIM keys archived, out of its certificate bundle at the next renewal, the zone dropped once the registrar no longer sends the world here (--force: now); restorable for keep_days (14); mailboxes stay; no registrar call unless --restore-registrar-dns', code => 'cmd_remove', root => 1 },
        { name => 'buy', args => '<domain> [--registrar <name>] [--years 1] [--confirm <domain> --cost <usd> --quote <quote_id>] [--mark-failed]', summary => 'buy a domain at a registrar account that registers by API: a dry run (it gives a quote: the price, good for 15 minutes and one order) unless --confirm, --cost (the registrar\'s own price, typed again) and --quote (the dry run\'s) are given; the registrar account\'s cap must allow it (not set: $100 in any 7 days; at the default registrar features.domains.buy.max_usd, where set, as before: 0 = off); one order at a time on the domains vip holder; its Idempotency-Key is in the database before the order leaves, so a re-run never orders twice; audited', code => 'cmd_buy', root => 1 },
        { name => 'buy-settings', summary => 'the purchase guard\'s two numbers: the ceiling of one order in dollars (0 = buying is off) and orders in any 24 hours -- the realm\'s settings where an administrator set them, else this node\'s features.domains.buy', code => 'cmd_buy_settings', root => 1, read => 1 },
        { name => 'buy-settings', args => '[--max-usd <usd>|default] [--per-day <N>|default]', mcp_words => 'set', summary => 'set the realm\'s purchase guard (identity.settings, read by the node that buys in preference to its config file): --max-usd the ceiling of one order (0 = off), --per-day orders in any 24 hours; default = the config file\'s again; audited', code => 'cmd_buy_settings', root => 1 },
        { name => 'registrars', args => 'ls', summary => 'the registrar accounts (this node\'s and the other domains nodes\' from their facts): type, nodes, capabilities, the cap and what it spent, allow and deny, the default for buying, the last check -- never a key', code => 'cmd_registrars', root => 1, read => 1 },
        { name => 'registrars', args => 'types', summary => 'the registrar types this hearthd has (namecheap, porkbun, fake), what adding one takes and what each can do', code => 'cmd_registrars', root => 1, read => 1 },
        { name => 'registrars', args => 'show <name>', summary => 'one registrar account in full: settings (no key), capabilities, cap and spend, allow, deny, the last check', code => 'cmd_registrars', root => 1, read => 1 },
        { name => 'registrars', args => 'add <name> --type namecheap|porkbun|fake [--user <login> --client-ip <ipv4> [--sandbox]] [--state-file <path>] < key', summary => 'set up a registrar account here (what hearth registrar provider add does: the key from stdin, never the command line), then check it; the other domains nodes take it with hearth export | hearth import', code => 'cmd_registrars', root => 1 },
        { name => 'registrars', args => 'verify <name>', summary => 'prove the account\'s credentials with one cheap call and say what it can do; recorded for the API and the page', code => 'cmd_registrars', root => 1 },
        { name => 'registrars', args => 'default [<name>|none]', summary => 'the default registrar account for buying (none: the only account that buys by API, if there is one); audited', code => 'cmd_registrars', root => 1 },
        { name => 'registrars', args => 'cap <name> [--max-usd <usd>|default] [--days <N>|default]', summary => 'what may be spent at the account in any N days (0 = no limit; default: $0.01 a day, off -- the default registrar\'s default is the older guard, buy-settings); audited, no code asked of root', code => 'cmd_registrars', root => 1 },
        { name => 'registrars', args => 'allow <name> all|none|default|<address-or-id>...', summary => 'who besides the administrators may buy at the account (default: none); audited', code => 'cmd_registrars', root => 1 },
        { name => 'registrars', args => 'deny <name> all|none|default|<address-or-id>...', summary => 'who may not buy at the account, whatever allow says (default: all); audited', code => 'cmd_registrars', root => 1 },
        { name => 'restore', args => '<domain>', summary => 'undo a removal within keep_days: the state it had, its mail, its zone, its DKIM keys and the addresses at it come back', code => 'cmd_restore', root => 1 },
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

# ---- the registrar writes (stage 2; docs/domains.md "Adding a domain", "Set glue") --------------------------------------
#
# A row's `pending` is the one registrar write it waits for ({ action: set-glue, to: suite|registrar }). The node that
# holds the row's registrar account makes it -- from the fleet request domains.set-glue, from the minute's follow
# (follow_domains, hearth-fleet-requests.timer) and from the 5-minute check -- one node at a time (a database lock), and
# only when it is safe:
#   to suite:     the realm's nameservers answer for the zone first (SOA at each one's public address: the resolvers must
#                 never be sent to a lame delegation); then a read: the account holds the domain, it has not expired, it
#                 may be changed; then setCustom with the realm's nameservers -- not at all when the registrar names them
#                 already. State added -> glue-pending.
#   to registrar: a read, then setDefault -- not at all when the registrar uses its own DNS already.
# A domain with no registrar account recorded ('' -- by hand) gets no call: once the realm answers, it is glue-pending and
# the words say to move the nameservers at the registrar. A refusal (not the account's, expired, the registrar's error)
# stops the pending write with its reason (no retry every minute against a registrar); set glue again to retry.
use constant WRITE_LOCK => 'hearth.domains.write';

sub can_advance ($self, $row) {
    my $p = $row->{pending} or return 0;
    return 0 if $p->{stopped};
    return 1 unless length($row->{registrar} // '');
    return $self->provider($row->{registrar}) ? 1 : 0;
}

# SOA for the domain at each of the realm's nameservers (their public addresses): () when every one answers, else the words
sub zone_answers ($self, $domain) {
    my $exp = $self->expected;
    my $probe = $self->{probe} // Hearth::Domains::Check::default_probe();
    my @p;
    for my $ns (@{ $exp->{nameservers} // [] }) {
        my @at = @{ $exp->{addresses}{$ns} // [] };
        @at = ($ns) unless @at;           # a nameserver outside base_domain: asked by its name
        for my $ip (@at) {
            my $a = eval { $probe->($ip, $domain, 'SOA') };
            if (!$a) { push @p, "$ns ($ip) does not answer: " . errmsg($@); next }
            if (($a->{rcode} // '') ne 'NOERROR') { push @p, "$ns ($ip) answers $a->{rcode} for $domain"; next }
            push @p, "$ns ($ip) has no SOA for $domain yet" unless grep { ($_->{type} // '') eq 'SOA' && lc(($_->{name} // '') =~ s/\.$//r) eq $domain } @{ $a->{answers} // [] };
            push @p, "$ns ($ip) answers for $domain but not as its authority" if defined $a->{aa} && !$a->{aa};
        }
    }
    return @p;
}

sub _audit ($self, $event, %d) { eval { require Hearth::Identity::Store; Hearth::Identity::Store->new(dbh => $self->dbh)->_audit(undef, $event, { %d, by => $self->node_label, via => 'domains' }); 1 } }
sub node_label ($self) { my $h = eval { $self->cli->node->hostname }; return 'the domains feature on ' . ($h // 'this node') }

# make the row's pending write if it can be made here and now: { said } done, { waiting } not yet, { error } refused (stopped)
sub advance ($self, $row, %o) {
    my $p = $row->{pending} or return { said => 'nothing waits' };
    my $store = $self->store;
    my $dbh = $self->dbh;
    my $d = $row->{domain};
    unless ($o{locked}) {
        my ($got) = $dbh->selectrow_array('SELECT pg_try_advisory_lock(hashtext(?))', undef, WRITE_LOCK);
        return { waiting => 'another node is making a registrar write' } unless $got;
        my $r = eval { $self->advance($store->get($d) // $row, locked => 1) } // { error => errmsg($@) };
        $dbh->selectrow_array('SELECT pg_advisory_unlock(hashtext(?))', undef, WRITE_LOCK);
        return $r;
    }
    my $to = $p->{to} // 'suite';
    my $reg = $row->{registrar} // '';
    my $prov = length $reg ? $self->provider($reg) : undef;
    return { waiting => "the registrar account $reg is not configured on this node" } if length $reg && !$prov;
    my $stop = sub ($why) {
        $store->set_pending($d, { %$p, error => $why, stopped => JSON::PP::true, tried_at => _iso() });
        $self->_audit('domain.glue-refused', domain => $d, to => $to, registrar => $reg, why => $why);
        return { error => $why };
    };
    my @ns = @{ $self->expected->{nameservers} // [] };
    if ($to eq 'suite') {
        my @miss = $self->zone_answers($d);
        if (@miss) {
            my $w = "waiting for the realm's nameservers to answer for $d: $miss[0]";
            $store->set_pending($d, { %$p, waiting => $w, tried_at => _iso() }) if ($p->{waiting} // '') ne $w;
            return { waiting => $w };
        }
        my $wrote = 0;
        if ($prov) {
            my $s = eval { $prov->standing($d, now => $self->now) };
            return $stop->("the registrar could not be asked: " . errmsg($@)) unless $s;
            $store->save_registrar($d, $s);
            return $stop->("the registrar account $reg cannot be used for $d: " . join('; ', @{ $s->{problems} })) unless $s->{ok};
            return $stop->("the registrar account $reg may not change $d (its nameservers are locked there)") if defined $s->{can_modify} && !$s->{can_modify};
            my %have = map { lc($_) => 1 } @{ $s->{nameservers} // [] };
            unless (@ns == keys %have && !grep { !$have{$_} } @ns) {
                eval { $prov->set_nameservers($d, @ns); 1 } or return $stop->("the registrar refused the nameservers: " . errmsg($@));
                $wrote = 1;
            }
        }
        $store->set_pending($d, undef);
        $store->set_delegate($d, 'suite');
        $store->set_state($d, 'glue-pending') if $row->{state} eq 'added' || ($row->{state} eq 'active' && !$row->{glue_ok});
        $self->_audit('domain.glue-set', domain => $d, to => 'suite', registrar => $reg, nameservers => \@ns, wrote => ($wrote ? 1 : 0));
        my $said = !$prov ? "the realm answers for $d; set its nameservers to " . join(', ', @ns) . ' at the registrar by hand'
                 : $wrote ? "the registrar account $reg now names " . join(', ', @ns) . " for $d"
                 : "the registrar account $reg names " . join(', ', @ns) . " for $d already: nothing written";
        return { said => "$said; waiting for the public resolvers (checked every 5 minutes)" };
    }
    # back to the registrar's own DNS
    return $stop->("no registrar account is recorded for $d: change its nameservers at the registrar by hand") unless $prov;
    my $s = eval { $prov->standing($d, now => $self->now) };
    return $stop->("the registrar could not be asked: " . errmsg($@)) unless $s;
    $store->save_registrar($d, $s);
    my $wrote = 0;
    if (@{ $s->{nameservers} // [] } || !($s->{our_dns} // 0)) {
        # never for a domain out of good standing (expired, held): the registrar takes no change to it, and an expired one
        # sits on its parking nameservers already -- the removal goes on without it
        return $stop->("the registrar account $reg cannot be used for $d: " . join('; ', @{ $s->{problems} }) . ($row->{state} =~ /^remov/ ? ' -- the removal goes on without the registrar' : '')) unless $s->{ok};
        eval { $prov->set_default_nameservers($d); 1 } or return $stop->("the registrar refused: " . errmsg($@));
        $wrote = 1;
    }
    $store->set_pending($d, undef);
    $self->_audit('domain.glue-set', domain => $d, to => 'registrar', registrar => $reg, wrote => ($wrote ? 1 : 0));
    return { said => $wrote ? "the registrar account $reg uses its own DNS for $d again" : "the registrar account $reg uses its own DNS for $d already: nothing written" };
}
sub _iso () { return POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime) }

# every minute (Hearth::Fleet requests_run, hearth-fleet-requests.timer): the pending writes this node can make
sub follow_domains ($self) {
    return () unless $self->holder;          # a pool: the vip holder makes the registrar writes (and runs the leases' clock)
    return ($self->follow_leases, $self->follow_glue);
}
# the leases' clock (docs/domains.md "Leasing domains"): the reminder before a lease runs out, the end of one whose grace is
# over -- once a minute from `hearth fleet requests run` here, one node at a time (an advisory lock); every API call that
# reads or changes a lease runs the same sweep first, so a realm without this feature still ends them when next asked
use constant LEASE_LOCK => 'hearth.domains.leases';
sub follow_leases ($self) {
    require Hearth::Domains::Account;
    my $store = eval { $self->store } or return ();
    return () unless $store->table_ok && Hearth::Domains::Account::tables_ok($store->dbh);
    my $dbh = $self->dbh;
    my ($got) = $dbh->selectrow_array('SELECT pg_try_advisory_lock(hashtext(?))', undef, LEASE_LOCK);
    return () unless $got;
    my @l = eval {
        require Hearth::Identity::Store; require Hearth::Mailer;
        my $cfg = $self->config->load;
        Hearth::Domains::Account::sweep({ store => $store, identity => Hearth::Identity::Store->new(dbh => $dbh), cfg => $cfg, by => 'the lease clock', via => 'timer',
                                          mailer => $self->{mailer} // Hearth::Mailer->for_suite($cfg) });
    };
    my $e = $@;
    $dbh->selectrow_array('SELECT pg_advisory_unlock(hashtext(?))', undef, LEASE_LOCK);
    return $e ? ('leases: ' . errmsg($e)) : map { "leases: $_" } @l;
}
sub follow_glue ($self) {
    my $store = eval { $self->store } or return ();
    return () unless $store->table_ok && $store->has_022;
    my @rows = grep { $self->can_advance($_) } $store->pending_rows or return ();
    my $dbh = $self->dbh;
    my ($got) = $dbh->selectrow_array('SELECT pg_try_advisory_lock(hashtext(?))', undef, WRITE_LOCK);
    return () unless $got;
    my @l;
    for my $row (@rows) {
        my $now = $store->get($row->{domain}) or next;
        my $r = eval { $self->advance($now, locked => 1) } // { error => errmsg($@) };
        push @l, "$row->{domain}: " . ($r->{said} // ($r->{error} ? "refused: $r->{error}" : undef)) if $r->{said} || $r->{error};
    }
    $dbh->selectrow_array('SELECT pg_advisory_unlock(hashtext(?))', undef, WRITE_LOCK);
    return @l;
}

# ---- removals (stage 3; docs/domains.md "Removing") -------------------------------------------------------------------------
# A domain being removed stays a zone of the realm until the public resolvers no longer send the world here -- every resolver
# answers with nameservers none of which is the realm's, or does not know the domain at all (NXDOMAIN) -- or the
# administrator forced it; a write to the registrar that still waits (restore_registrar_dns) is waited for. Then the row
# goes (the audit keeps domain.removed): the dns nodes drop the zone at their next refresh, nothing else serves it.
sub delegation_gone ($self, $row) {
    my $g = Hearth::Domains::Check::glue($row->{domain}, $self->expected, probe => $self->{probe}, resolvers => [ $self->resolvers ], now => $self->now);
    my %ours = map { $_ => 1 } @{ $self->expected->{nameservers} // [] };
    for my $r (values %{ $g->{resolvers} }) {
        next if defined $r->{error} && $r->{error} =~ /NXDOMAIN/;
        return (0, $g) if defined $r->{error};
        return (0, $g) if !@{ $r->{ns} } || grep { $ours{$_} } @{ $r->{ns} };
    }
    return (1, $g);
}
sub finalize_removals ($self) {
    my $store = $self->store;
    my @done;
    for my $row ($store->removing_rows) {
        my $rm = $row->{removal} // {};
        my $force = $rm->{force} ? 1 : 0;
        next if $row->{pending} && !$row->{pending}{stopped} && !$force;      # the registrar write first
        my ($gone, $g) = $force ? (1, undef) : $self->delegation_gone($row);
        $store->save_glue($row->{domain}, ok => 0, glue => $g, expected => $self->expected) if $g;
        next unless $gone;
        # the tombstone (identity 023): the row stays, state removed -- every list leaves the domain out, the config's too, and
        # restore brings it back until keep_until; a database before 023 has no such state: the row goes, as before
        if ($store->has_023) { $store->tombstone($row->{domain}) } else { $store->delete($row->{domain}) }
        $self->_audit('domain.removed', domain => $row->{domain}, forced => $force, owner => $row->{owner}, registrar => $row->{registrar}, tombstone => ($store->has_023 ? 1 : 0));
        push @done, "$row->{domain}: removed" . ($force ? ' (forced)' : ': the public resolvers no longer send it here') . '; the dns nodes drop its zone at their next refresh';
    }
    push @done, $self->purge_removed;
    return @done;
}
# the domains the realm's configs still name (this node's, and the mail and dns nodes' facts): { domain => [ 'node (feature)' ] }
sub config_named ($self) {
    require Hearth::Domains::Manage;
    my $x = { cfg => $self->config->load, facts => $self->facts };
    my $n = Hearth::Domains::Manage::config_named($x);
    my $here = eval { $self->cli->node->hostname } // 'this node';
    my $f = $x->{cfg}{features} // {};
    my %mine = map { lc($_) => 1 } (ref $f->{mail} eq 'HASH' && ref $f->{mail}{domains} eq 'ARRAY' ? @{ $f->{mail}{domains} } : ()), map { ref $_ eq 'HASH' ? $_->{name} // '' : $_ } (ref $f->{dns} eq 'HASH' && ref $f->{dns}{zones} eq 'ARRAY' ? @{ $f->{dns}{zones} } : ());
    return { map { my $d = $_; ($d => [ ($mine{$d} ? ("$here (this node)") : ()), Hearth::Domains::Manage::config_nodes($x, $d) ]) } keys %$n };
}
# a tombstone whose time is over (keep_until) goes -- unless a node's config still names the domain: the config would bring
# it back the moment the row went, so the tombstone stays and the doctor says where to take it out
sub purge_removed ($self) {
    my $store = $self->store;
    my @due = $store->purge_due($self->now) or return ();
    my $named = $self->config_named;
    my @l;
    for my $row (@due) {
        if (@{ $named->{ $row->{domain} } // [] }) { next }
        $store->delete($row->{domain});
        $self->_audit('domain.purged', domain => $row->{domain}, removed_at => ($row->{removal} // {})->{at});
        push @l, "$row->{domain}: its time to be restored is over: the row is purged (the audit keeps domain.removing, domain.removed, domain.purged)";
    }
    return @l;
}

# a mail to every administrator when a domain arrives (glue-pending -> active)
sub mail_admins_active ($self, $d) {
    my $to = eval { $self->dbh->selectcol_arrayref(q{SELECT a.email FROM identity.accounts a JOIN identity.account_roles r USING (account_id) WHERE r.role = 'admin' AND a.status = 'active' ORDER BY a.email}) } // [];
    return 0 unless @$to;
    require Hearth::Mailer;
    my $m = $self->{mailer} // Hearth::Mailer->for_suite($self->config->load);
    my $row = $self->store->get($d) // {};
    my $n = 0;
    for my $a (@$to) {
        $n++ if eval { $m->send(to => $a, subject => "$d is live in the realm", body => "$d is live: both public resolvers (" . join(' and ', $self->resolvers) . ") send it to the realm's nameservers.\n\n"
                                   . 'It belongs to ' . ($row->{owner} // 'no user') . ".\nIts status: https://login." . $self->base_domain . "/admin/domains/show?domain=$d\n\n-- the domains feature on " . (eval { $self->cli->node->hostname } // 'a node') . "\n"); 1 };
    }
    return $n;
}

# one run: the lock, the due rows (or every row, or one), the glue, the registrar, the metrics. Answers what it did.
sub run_check ($self, %o) {
    my $store = $self->ready;
    # a pool with a vip: the timer's run is the holder's alone; by hand (--domain, --all) a member may still read -- the glue
    # and the registrar's word -- but the writes (advance, removals) wait for the holder
    my $holder = $self->holder;
    return { skipped => $self->holder_why } unless $holder || defined $o{domain} || $o{all};
    my $dbh = $self->dbh;
    my ($got) = $dbh->selectrow_array('SELECT pg_try_advisory_lock(hashtext(?))', undef, LOCK);
    return { skipped => 'another node is running the check' } unless $got;
    my %r = (glue => [], registrar => [], moved => [], advanced => [], removed => []);
    my $ok = eval {
        my ($glue, $reg);
        if (defined $o{domain}) {
            my $row = $store->get($o{domain}) or die "domains: $o{domain} is not one of the realm's domains (hearth domains list)\n";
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
            $self->mail_admins_active($d) if $g->{state} eq 'active' && $row->{state} ne 'active';
        }
        $r{registrar} = [ $self->check_registrar(grep { defined } map { $store->get($_) } @$reg) ] if @$reg;
        unless (defined $o{domain} || !$holder) {
            push @{ $r{advanced} }, map { { domain => $_->{domain}, %{ $self->advance($_) } } } grep { $self->can_advance($_) } $store->pending_rows;
            push @{ $r{removed} }, $self->finalize_removals;
        }
        1;
    };
    my $err = $@;
    $dbh->selectrow_array('SELECT pg_advisory_unlock(hashtext(?))', undef, LOCK);
    die $err unless $ok;
    $self->write_metrics;
    return \%r;
}

# ---- the import -----------------------------------------------------------------------------------------------------

# the domains the realm serves, from what this node can see: base_domain, its config's mail domains and dns zones, the
# facts of the mail nodes (the domains they sign for) and the dns nodes (their zones), and the names given
sub served_domains ($self, @more) { my $m = $self->served_map(@more); return @{ $m->{order} } }
# ... and what the realm does for each today: { order => [domains], serves => { domain => [ 'mail', 'dns' ] } } -- mail when
# it is a mail domain (the config's, or a domain a mail node signs for), dns when it is a zone (the config's, or one a dns
# node serves). The import records exactly that in `serves` (identity 022), so the readers of the table (Hearth::Domains::
# Source) find the lists they had from the config: turning the table on changes nothing.
sub served_map ($self, @more) {
    my $cfg = $self->config->load;
    my $f = ref $cfg->{features} eq 'HASH' ? $cfg->{features} : {};
    my $norm = sub ($x) { return lc(($x // '') =~ s/^\s+|\s+$|\.$//gr) };
    my (@d, %serve);
    my $put = sub ($what, @l) { for my $x (map { $norm->($_) } @l) { next unless length $x; push @d, $x; $serve{$x}{$what} = 1 if defined $what } };
    my $bd = $self->base_domain;
    $put->($_, $bd) for qw(mail dns);
    my $m = ref $f->{mail} eq 'HASH' ? $f->{mail}{domains} : undef;
    $put->('mail', ref $m eq 'ARRAY' ? @$m : defined $m ? ($m) : ());
    my $z = ref $f->{dns} eq 'HASH' ? $f->{dns}{zones} : undef;
    $put->('dns', map { ref $_ eq 'HASH' ? $_->{name} : $_ } (ref $z eq 'ARRAY' ? @$z : defined $z ? ($z) : ()));
    for my $row (@{ $self->facts }) {
        my $fx = $row->{facts} // {};
        $put->('mail', map { $_->{domain} } grep { ref $_ eq 'HASH' } @{ $fx->{dkim} // [] }) if ($row->{feature} // '') eq 'mail';
        $put->('dns', @{ $fx->{zones} // [] }) if ($row->{feature} // '') eq 'dns' && ref $fx->{zones} eq 'ARRAY';
    }
    $put->(undef, @more);
    my %seen;
    my @order = grep { !$seen{$_}++ } @d;
    return { order => \@order, serves => { map { my $x = $_; ($x => [ grep { $serve{$x}{$_} } qw(mail dns) ]) } @order } };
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
    my $map = $self->served_map(@{ $o{domains} // [] });
    my @d = @{ $map->{order} };
    my $bd = $self->base_domain;
    my (@added, @filled, @same, @removed, @restored);
    my %named = map { $_ => 1 } @{ $o{domains} // [] };
    for my $d (@d) {
        die "domains: '$d' is not a domain name\n" unless valid_domain($d);
        # a tombstone (identity 023): the removal stands -- a config that still names the domain does not bring it back;
        # --undo-remove with the domain named restores it (Hearth::Domains::Manage::restore)
        if (my $old = $store->get($d)) {
            if (Hearth::Domains::Store::gone_state($old->{state})) {
                if ($o{undo_remove} && $named{$d} && !$o{dry_run}) { require Hearth::Domains::Manage; my $r = Hearth::Domains::Manage::restore($self->manage_ctx, $d, now => $self->now, late => 1); push @restored, $r->{said} }
                else { push @removed, $d }
                next;
            }
        }
        my $owner = $d eq $bd ? undef : $self->catchall_owner($d);
        my $reg = $self->registrar_for($d, $o{registrar});
        if ($store->get($d)) {
            my @set = $o{dry_run} ? () : $store->fill_import($d, registrar => $reg, account_id => $owner, base => ($d eq $bd), serves => $map->{serves}{$d});
            if (@set) { push @filled, "$d (" . join(', ', @set) . ')' } else { push @same, $d }
            next;
        }
        push @added, $d;
        next if $o{dry_run};
        $store->add(domain => $d, registrar => $reg, account_id => $owner, base => ($d eq $bd), added_by => $o{by} // 'import', state => 'added', serves => $map->{serves}{$d});
    }
    my @checked;
    if (!$o{dry_run} && !$o{no_check} && @added) {
        for my $d (@added) { my $row = $store->get($d) or next; my $g = $self->check_glue($row); push @checked, { domain => $d, ok => $g->{ok}, state => $g->{state} } }
        $self->write_metrics;
    }
    return { added => \@added, filled => \@filled, unchanged => \@same, checked => \@checked, removed => \@removed, restored => \@restored };
}

# ---- the admin page's requests: Check now, Set glue (docs/fleet.md "Admin requests") --------------------------------------

sub admin_requests ($self) {
    return ('domains.buy' => { summary => 'buy a domain (the admin ability domains-buy): a dry run unless confirm and cost are given -- on the domains vip holder that holds the registrar account, behind every guard of hearth domains buy', code => 'request_buy', serves => 'holds_registrar' },
            'domains.available' => { summary => 'whether the realm could register names for a lease: the registrar\'s word on whether they are free and at what price (the account ability domains-check) -- a read at the registrar account, never a registration -- on a node that holds the registrar account', code => 'request_available', serves => 'holds_registrar' },
            'domains.check' => { summary => 'check one domain now: its glue at the public resolvers and its standing at the registrar (where the account is configured on the node)', code => 'request_check' },
            'domains.set-glue' => { summary => 'the registrar write a domain waits for: its nameservers to the realm (setCustom, once the realm answers for it) or back to the registrar (setDefault) -- on a node that holds the registrar account', code => 'request_set_glue', serves => 'holds_registrar' },
            'domains.registrar-add' => { summary => 'set up a registrar account (the admin ability registrar-add): its settings into features.registrar.providers and its key, sealed in the request, into a root-only file -- on the domains vip holder; then a first check', code => 'request_registrar_add', serves => 'holder' },
            'domains.registrar-verify' => { summary => 'check a registrar account\'s credentials with one cheap call and say what it can do (the admin ability registrar-verify) -- on the node that holds the account', code => 'request_registrar_verify', serves => 'holds_registrar' });
}
# a pool with a vip: only the holder takes the page's requests (the others leave them queued for it)
sub serves_requests ($self) { return $self->holder }
sub holds_registrar ($self) { return $self->holder && scalar($self->provider_names) ? 1 : 0 }
# what the admin page and the API know of this node: the registrar accounts it holds (names and types; never a key)
sub admin_facts ($self) {
    my $reg = eval { $self->_registrar_module };
    my $p = $reg ? $reg->providers_cfg : {};
    require Hearth::Domains::Buy;
    my $buy = Hearth::Domains::Buy::config_values(eval { $self->config->load } // {});
    eval { $self->scrub_sealed_keys; 1 };     # a sealed key left in a request that ran, failed or expired: gone within the minute
    return { registrars => [ map { my $n = $_; { name => $n, type => (ref $p->{$n} eq 'HASH' ? $p->{$n}{type} // '' : ''), can_buy => ($self->provider_can_buy($n) ? JSON::PP::true : JSON::PP::false),
                                                 $self->registrar_facts($n, $p->{$n}) } } $self->provider_names ],
             # the config file's buy guard here (the realm's settings, where set, come first: Hearth::Domains::Buy::settings)
             buy => { max_usd => Hearth::Domains::Buy::usd($buy->{max_cents}), max_set => ($buy->{max_set} ? JSON::PP::true : JSON::PP::false), per_day => $buy->{per_day} },
             (defined Hearth::VIP::of($self) ? (vip => Hearth::VIP::of($self), holder => ($self->holder ? JSON::PP::true : JSON::PP::false)) : ()) };
}
# what the admin page and the API may know of one account here beside its name and type (docs/domains.md "Registrar
# accounts"): the settings that are no secret, whether its key file is there, the config's problems, what the type can
# do. Never the key, never the key file's content.
use constant PUBLIC_SETTINGS => qw(api_user client_ip sandbox username state_file endpoint);
sub registrar_facts ($self, $name, $c) {
    $c = {} unless ref $c eq 'HASH';
    require Hearth::Registrar::Provider;
    my $caps = Hearth::Registrar::Provider->capabilities($c->{type} // '');
    my $kf = $c->{api_key_file};
    return (settings => { map { ($_ => (JSON::PP::is_bool($c->{$_}) ? ($c->{$_} ? JSON::PP::true : JSON::PP::false) : "$c->{$_}")) } grep { defined $c->{$_} && (!ref $c->{$_} || JSON::PP::is_bool($c->{$_})) } PUBLIC_SETTINGS },
            key_file => (defined $kf && !ref $kf ? (-f $kf ? JSON::PP::true : JSON::PP::false) : undef),
            problems => [ eval { Hearth::Registrar::Provider->validate($name, $c) } ],
            capabilities => ($caps ? { map { ($_ => ($caps->{$_} ? JSON::PP::true : JSON::PP::false)) } keys %$caps } : undef));
}

# ---- registrar accounts set up and checked through the fleet requests (the API holds no key; docs/domains.md) ----------
# A request domains.registrar-add carries the account's settings and its key SEALED (Hearth::Registrar::Seal: under the
# realm's login secret, bound to the account's name and the request's key_ref). The holder of the domains vip opens it,
# writes the key file and the config (Hearth::Registrar::plan_account/write_account, as `hearth registrar provider add`),
# checks the account once and records the check; the sealed copy is then removed from every request that is not queued.
sub scrub_sealed_keys ($self) {
    my $n = $self->dbh->do(q{UPDATE fleet.requests SET args = args - 'sealed_key' WHERE kind = 'domains.registrar-add' AND (args -> 'sealed_key') IS NOT NULL AND state <> 'queued'});
    return $n && $n ne '0E0' ? $n + 0 : 0;
}
sub _registrar_module ($self) {
    my $reg = $self->cli ? $self->cli->module_if_any('registrar') : undef;
    die "the registrar module is not here\n" unless $reg;
    return $reg;
}
sub _host ($self) { return eval { $self->cli->node->hostname } // 'this node' }
sub request_registrar_add ($self, $args = {}) {
    my $name = $args->{name} // '';
    my @l;
    my $ok = eval {
        my $reg = $self->_registrar_module;
        die "the registrar feature is not enabled on " . $self->_host . ": sudo hearth enable registrar there (then ask again)\n" unless eval { $self->config->is_enabled('registrar') };
        my %o = map { defined $args->{$_} && !ref $args->{$_} ? ($_ => $args->{$_}) : () } qw(type user client-ip username state-file);
        $o{sandbox} = 1 if $args->{sandbox};
        my $plan = $reg->plan_account($name, \%o);
        my $key;
        if ($plan->{lines}) {
            die "registrar: the request carries no key for $name (it was asked without one, or the key was removed from it already): ask again\n" unless defined $args->{sealed_key} && length $args->{sealed_key};
            require Hearth::Registrar::Seal;
            $key = Hearth::Registrar::Seal::open_sealed($args->{sealed_key}, Hearth::Registrar::Seal::login_secret(), $name, $args->{key_ref});
        }
        my $w = $reg->write_account($name, $plan, $key);
        undef $key;
        push @l, "$name: registrar account added on " . $self->_host . " ($plan->{desc})" . (defined $plan->{key_file} ? "; its key in $plan->{key_file} (root, 0600)" : '') . "; config $w->{path}";
        push @l, $self->verify_account($name, $reg);
        # this node's facts at once (the worker writes them before it takes the requests): the API knows the account now
        eval { require Hearth::Fleet::Requests; Hearth::Fleet::Requests->new(dbh => $self->dbh)->set_facts(feature => 'domains', node => $self->_host, facts => $self->admin_facts); 1 };
        push @l, "$name: the other domains nodes take it with: sudo hearth export (here) | sudo hearth import (there) -- a pool member without it could not use it while holding the vip" if defined Hearth::VIP::of($self);
        1;
    };
    my $err = $@;
    eval { $self->scrub_sealed_keys; 1 };
    die $err unless $ok;
    $self->_audit('registrar.added', registrar => $name, type => $args->{type}, asked_by => $args->{asked_by});
    return @l;
}
# the check of one account here: one cheap call, recorded (identity 027) with what it can do; answers the lines
sub verify_account ($self, $name, $reg = undef) {
    require Hearth::Registrar::Provider; require Hearth::Domains::Policy;
    $reg //= $self->_registrar_module;
    my $c = $reg->providers_cfg->{$name} or die "registrar: no account named '$name' on " . $self->_host . " (hearth registrar providers)\n";
    my @p = Hearth::Registrar::Provider->validate($name, $c);
    my ($ok, $words);
    if (@p) { ($ok, $words) = (0, join('; ', @p)) }
    else {
        my $r = eval { $reg->provider($name)->verify };
        ($ok, $words) = $r ? (1, "ok ($r->{domains} domain" . ($r->{domains} == 1 ? '' : 's') . ')') : (0, errmsg($@));
    }
    eval { Hearth::Domains::Policy::record_verify($self->dbh, $name, ok => $ok, words => $words, node => $self->_host) };
    my $caps = Hearth::Registrar::Provider->capabilities($c->{type} // '') // {};
    my @can = grep { $caps->{$_} } Hearth::Registrar::Provider->capability_names;
    my @cannot = grep { !$caps->{$_} } Hearth::Registrar::Provider->capability_names;
    return ("$name: " . ($ok ? $words : "FAILED -- $words"), "$name can: " . (join(', ', @can) || 'nothing'), "$name cannot: " . (join(', ', @cannot) || 'nothing'));
}
sub request_registrar_verify ($self, $args = {}) {
    my $name = $args->{name} // '';
    die "registrar: '$name' is not an account name\n" unless $name =~ /^[a-z][a-z0-9-]*$/;
    my @l = $self->verify_account($name);
    die join("\n", @l) . "\n" if $l[0] =~ /^\Q$name\E: FAILED/;
    return @l;
}

sub request_set_glue ($self, $args = {}) {
    my $d = lc($args->{domain} // '');
    die "domains.set-glue: which domain?\n" unless valid_domain($d);
    my $store = $self->ready;
    my $row = $store->get($d) or die "domains.set-glue: $d is not one of the realm's domains\n";
    return ("$d: nothing waits for the registrar (done already, or set again since)") unless $row->{pending};
    my $r = $self->advance($row);
    die "$d: $r->{error}\n" if $r->{error};
    return ("$d: $r->{said}");
}
# the admin ability domains-buy, carried out here (the vip holder with the registrar account): the same guard as the verb;
# a request older than BUY_FRESH seconds is refused (a purchase is never made long after it was asked for)
use constant BUY_FRESH => 15 * 60;
sub request_buy ($self, $args = {}) {
    my $d = lc($args->{domain} // '');
    die "domains.buy: which domain?\n" unless valid_domain($d);
    my $real = defined $args->{confirm} && defined $args->{cost};
    die "domains.buy: the request was asked for " . int(($self->now - $args->{asked_at}) / 60) . " minutes ago: a purchase is made only within 15 minutes of the ask -- ask again\n"
        if $real && (!defined $args->{asked_at} || $args->{asked_at} !~ /^\d+$/ || $self->now - $args->{asked_at} > BUY_FRESH);
    die "domains.buy: the order names no quote (it was asked by a page or an API node older than identity 025) -- ask again: a dry run first gives the quote\n" if $real && !defined $args->{quote};
    my $x = $self->buy_ctx($args->{registrar}, by => $args->{asked_by} // 'the admin page');
    # the account that asked is the buyer: Hearth::Domains::Buy asks Hearth::Domains::Policy::may_purchase for it (an
    # administrator always may -- domains-buy is the administrator's ability -- so the rules hold the day another path asks)
    $x->{buyer} = $args->{asked_by} if defined $args->{asked_by} && !ref $args->{asked_by} && $args->{asked_by} =~ /\@/;
    if (!$real) {
        my $q = Hearth::Domains::Buy::quote($x, $d, years => $args->{years} // 1);
        # the last line, when nothing stands in the way, is the one the admin page reads for its second step (Buy <d> for $X)
        return ("$d: a dry run -- nothing bought", @{ $q->{words} }, (map { "cannot be bought: $_" } @{ $q->{problems} }),
                (@{ $q->{problems} } ? () : ("ready to buy: $d for \$$q->{price} at $q->{registrar}" . (defined $q->{quote_id} ? " (quote $q->{quote_id})" : ''))));
    }
    my $r = Hearth::Domains::Buy::buy($x, $d, confirm => $args->{confirm}, cost => $args->{cost}, quote => $args->{quote}, years => $args->{years} // 1);
    return ($r->{said});
}
# the account ability domains-check, carried out here: the registrar's availability answer for at most AVAILABLE_MAX names,
# one line each -- "<name>: available, $9.73" / "<name>: available, PREMIUM $120.00" / "<name>: not available" /
# "<name>: could not be asked: <words>" (Hearth::API::AccountDomains::check_lines reads them back). A read, never an order.
use constant AVAILABLE_MAX => 10;
sub request_available ($self, $args = {}) {
    my @names = grep { defined && !ref && valid_domain(lc $_) && /\./ } @{ ref $args->{names} eq 'ARRAY' ? $args->{names} : [] };
    die "domains.available: which names?\n" unless @names;
    die 'domains.available: at most ' . AVAILABLE_MAX . " names at a time\n" if @names > AVAILABLE_MAX;
    my @mine = $self->provider_names;
    my $name = $args->{registrar};
    if (!defined $name || !length $name) {
        my @buy = grep { $self->provider_can_buy($_) } @mine;
        $name = @buy ? $buy[0] : @mine ? $mine[0] : undef;
    }
    die "domains.available: no registrar account is configured on this node\n" unless defined $name;
    my $p = $self->provider($name) or die "domains.available: the registrar account $name is not configured on this node\n";
    my @a = eval { $p->check_available(map { lc } @names) };
    if (my $e = $@) { return map { lc($_) . ': could not be asked: ' . errmsg($e) } @names }
    my %by = map { (lc($_->{domain} // '') => $_) } grep { ref $_ eq 'HASH' } @a;
    my @lines = ("registrar: $name");
    for my $n (map { lc } @names) {
        my $x = $by{$n};
        if (!$x) { push @lines, "$n: could not be asked: the registrar did not answer for it"; next }
        if (defined $x->{error} && length $x->{error}) { push @lines, "$n: could not be asked: $x->{error}"; next }
        my $price = defined $x->{price_cents} ? sprintf('$%d.%02d', int($x->{price_cents} / 100), $x->{price_cents} % 100) : defined $x->{price} && $x->{price} =~ /^\d+(?:\.\d+)?$/ ? sprintf('$%.2f', $x->{price}) : undef;
        push @lines, $x->{available} ? "$n: available" . ($x->{premium} ? ', PREMIUM' : '') . (defined $price ? ", $price" : '') : "$n: not available";
    }
    return @lines;
}
# whether a registrar account here registers domains by its API (Porkbun, the fake; Namecheap has no buy)
sub provider_can_buy ($self, $name) {
    my $p = eval { $self->provider($name) } or return 0;
    require Hearth::Registrar::Provider;
    return $p->can('buy') && $p->can('buy') != Hearth::Registrar::Provider->can('buy') ? 1 : 0;
}
# the context of a purchase here: the registrar account (named, or the only one), its provider, the audit
sub buy_ctx ($self, $name = undef, %o) {
    require Hearth::Domains::Buy;
    require Hearth::Domains::Policy;
    my @names = $self->provider_names;
    my @buyers = grep { $self->provider_can_buy($_) } @names;
    # no --registrar: the realm's default registrar for buying (where this node holds it), else the only account here
    if (!defined $name) {
        my ($def) = eval { Hearth::Domains::Policy::default_registrar($self->dbh, candidates => \@buyers) };
        $name = $def if defined $def && grep { $_ eq $def } @names;
    }
    $name //= @names == 1 ? $names[0] : die "domains: which registrar account? " . (@names ? 'this node holds ' . join(', ', @names) . ': --registrar <name> (or set the default: hearth domains registrars default <name>)' : 'none is configured here (hearth registrar provider add)') . "\n";
    my $p = $self->provider($name) or die "domains: the registrar account $name is not configured on this node (hearth registrar providers)\n";
    my $host = eval { $self->cli->node->hostname } // 'a node';
    return { dbh => $self->dbh, provider => $p, registrar => $name, cfg => $self->config->load, by => $o{by} // "root on $host", node => $host, now => $self->{now},
             registrars => \@buyers, audit => sub ($event, %d) { $self->_audit($event, %d) } };
}

sub request_check ($self, $args = {}) {
    my $d = lc($args->{domain} // '');
    die "domains.check: which domain?\n" unless valid_domain($d);
    my $store = $self->ready;
    my $row = $store->get($d) or die "domains.check: $d is not one of the realm's domains\n";
    my $g = $self->check_glue($row);
    $self->mail_admins_active($d) if $g->{state} eq 'active' && $row->{state} ne 'active';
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
    unless ($self->{connect} || (ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} })) { return { problems => [], notes => [ 'domains needs the realm\'s database (a database: block, or the db feature)' ] } }
    return { problems => [], notes => [] } unless $self->{connect} || Hearth::DB::Client::secret_readable($cfg);
    my $store = eval { $self->store } or return { problems => [ 'domains: cannot reach the database: ' . errmsg($@) ], notes => [] };
    return { problems => [], notes => [ 'domains: the domains table is not in the database yet (identity 021): sudo hearth apply on an identity node' ] } unless $store->table_ok;
    my @rows = eval { $store->list };
    return { problems => [ 'domains: cannot read the domains table: ' . errmsg($@) ], notes => [] } if $@;
    push @notes, 'domains: no domains recorded yet: sudo hearth domains import' unless @rows;
    my $named = (grep { $_->{state} eq 'removed' } @rows) ? (eval { $self->config_named } // {}) : {};
    for my $r (@rows) { my ($p, $n) = Hearth::Domains::Check::problems($r, now => $self->now, config_named => $named); push @problems, @$p; push @notes, @$n }
    push @notes, $self->pool_notes;
    return { problems => \@problems, notes => \@notes };
}

# a pool with a vip: a member without a registrar account another member holds could not make that account's reads and
# writes once it holds the vip -- named, with the way to carry it (from the fleet's facts, fresh in the last day)
sub pool_notes ($self) {
    return () unless defined Hearth::VIP::of($self);
    my $me = lc(eval { $self->cli->node->hostname } // $self->{hostname} // '');
    my @rows = grep { ($_->{feature} // '') eq 'domains' && ref $_->{facts} eq 'HASH' && ($_->{at} // 0) > time - 86400 } @{ $self->facts };
    my %mine = map { $_ => 1 } $self->provider_names;
    my %other;
    for my $r (grep { lc($_->{node} // '') ne $me } @rows) {
        for my $g (@{ ref $r->{facts}{registrars} eq 'ARRAY' ? $r->{facts}{registrars} : [] }) { my $n = ref $g eq 'HASH' ? $g->{name} : undef; push @{ $other{$n} }, $r->{node} if defined $n && !$mine{$n} }
    }
    return map { "domains: the registrar account $_ is on " . join(', ', sort @{ $other{$_} }) . ' but not here: holding the domains vip, this node could not use it -- sudo hearth export on '
                 . (sort @{ $other{$_} })[0] . ' | sudo hearth import here (it carries features.registrar.providers and the key)' } sort keys %other;
}

sub status_text ($self) {
    my $cfg = eval { $self->config->load } or return undef;
    return undef unless ref $cfg->{database} eq 'HASH' && Hearth::DB::Client::secret_readable($cfg);
    my $c = eval { $self->store->counts } or return undef;
    my $n = 0; $n += $_ for values %$c;
    my $vip = Hearth::VIP::of($self);
    return sprintf('%d domain%s (%s)', $n, $n == 1 ? '' : 's', join(', ', map { "$c->{$_} $_" } grep { $c->{$_} } Hearth::Domains::Store::STATES) || 'none')
         . (defined $vip ? ($self->holder ? "; vip $vip held here: the checks and registrar writes run here" : "; vip $vip held elsewhere: standing by") : '');
}

# domains.prom for the node exporter's textfile collector (docs/metrics-exposed.md): per domain, whether the glue is the
# realm's, whether the registrar says it is in good standing, the days the registration has left, its state; the alerts
# (share/metrics/rules/hearth.yml) take the max over the nodes that write it
sub metrics_file ($self) { return Hearth::Exporters::textfile_dir() . '/domains.prom' }
sub metrics_text ($self, @rows) {
    my $q = sub ($v) { return ($v // '') =~ s/(["\\])/\\$1/gr };
    my @l = ('# HELP hearth_domain_glue_ok 1 when both public resolvers send the domain to the realm\'s nameservers at its addresses (absent: never checked).', '# TYPE hearth_domain_glue_ok gauge');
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
    $self->say(table([ 'DOMAIN', 'OWNER', 'REGISTRAR', 'STATE', 'EXPIRES', (map { "GLUE $_" } @res), 'CHECKED', 'ID', 'SAYS' ],
        map { my $r = $_; my $w = Hearth::Domains::Check::words($r, now => $self->now);
              [ $r->{domain}, ($r->{base} ? '(the realm)' : $r->{owner} // 'no user'), ($r->{no_registrar} ? 'TEST (no registrar)' : length $r->{registrar} ? $r->{registrar} : '-'), $r->{state},
                (defined $r->{reg_expires} ? $r->{reg_expires} . (defined $r->{reg_days_left} ? " ($r->{reg_days_left}d)" : '') : '-'),
                (map { my $x = ref $r->{glue} eq 'HASH' ? $r->{glue}{resolvers}{$_} : undef; $x ? ($x->{ok} ? 'ok' : 'NO') : '-' } @res),
                Hearth::Domains::Check::ago($r->{glue_checked_epoch}, $self->now), $r->{uuid} // '-', $w->{headline} ] } @rows));
    return (grep { Hearth::Domains::Check::words($_, now => $self->now)->{level} eq 'problem' } @rows) ? 1 : 0;
}

sub cmd_status ($self, @args) {
    my $o = $self->getopts(\@args, 'fresh');
    my ($d) = @args;
    die "usage: hearth domains status <domain> [--fresh] [--json]\n" unless defined $d && @args == 1;
    $d = lc $d;
    my $store = $self->ready;
    my $row = $store->get($d) or die "domains: $d is not one of the realm's domains (hearth domains list; sudo hearth domains import)\n";
    my @reg;
    if ($o->{fresh}) {
        $self->check_glue($row);
        @reg = $self->check_registrar($store->get($d));
        $self->write_metrics;
        $row = $store->get($d);
    }
    my $item = $self->item($row);
    if ($self->opt('json')) { $self->json($item); return $item->{level} eq 'problem' ? 1 : 0 }
    $self->say("$d: " . (defined $item->{badge} ? "[$item->{badge}] " : '') . $item->{headline}, map { "  $_" } @{ $item->{words} });
    $self->say("  id: $item->{uuid} (a change that cannot be taken back -- set-glue, remove -- is confirmed with --confirm $d --id $item->{uuid})") if defined $item->{uuid};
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
    push @l, map { "$_->{domain}: " . ($_->{said} // $_->{waiting} // "registrar write refused: $_->{error}") } @{ $r->{advanced} // [] };
    push @l, @{ $r->{removed} // [] };
    $self->say(@l ? @l : 'domains: nothing due') unless $self->opt('quiet') && !@{ $r->{moved} } && !@{ $r->{removed} // [] } && !grep { $_->{said} } @{ $r->{advanced} // [] };
    return 0;
}

# the context Hearth::Domains::Manage works in, for a verb on this node (as root: the audit says 'root on <host>')
sub manage_ctx ($self) {
    require Hearth::Domains::Manage; require Hearth::Identity::Store;
    my $rq = eval { require Hearth::Fleet::Requests; my $q = Hearth::Fleet::Requests->new(dbh => $self->dbh); $q->table_ok ? $q : undef };
    return { store => $self->ready, identity => Hearth::Identity::Store->new(dbh => $self->dbh), requests => $rq, cfg => $self->config->load, facts => $self->facts,
             by => 'root on ' . (eval { $self->cli->node->hostname } // 'a node'), by_id => undef, via => 'cli', registrars => [ $self->provider_names ],
             registrar_types => { map { my $c = $self->_registrar_cfg($_); ($_ => $c->{type}) } grep { $self->_registrar_cfg($_) } $self->provider_names } };
}

sub _registrar_cfg ($self, $name) { my $reg = $self->cli ? $self->cli->module_if_any('registrar') : undef; my $c = $reg ? $reg->providers_cfg->{$name} : undef; return ref $c eq 'HASH' ? $c : undef }

sub cmd_add ($self, @args) {
    my $o = $self->getopts(\@args, 'registrar=s', 'owner=s');
    die "usage: hearth domains add <domain> [--registrar <name>|none] [--owner <email>] [--dry-run]\n" unless @args == 1;
    my $x = $self->manage_ctx;
    my $plan = Hearth::Domains::Manage::plan_add($x, domain => $args[0], registrar => $o->{registrar}, owner => $o->{owner});
    # the registrar's read, here and now, where its account is configured: the account holds it, it has not expired
    my $prov = !@{ $plan->{problems} } && length($plan->{registrar} // '') ? $self->provider($plan->{registrar}) : undef;
    my $s;
    if ($prov) {
        $s = eval { $prov->standing($plan->{domain}, now => $self->now) };
        push @{ $plan->{problems} }, 'the registrar account ' . $plan->{registrar} . ' could not be asked: ' . errmsg($@) unless $s;
        push @{ $plan->{problems} }, "the registrar account $plan->{registrar} cannot be used for $plan->{domain}: " . join('; ', @{ $s->{problems} }) if $s && !$s->{ok};
    }
    if ($self->dry_run || @{ $plan->{problems} }) {
        if ($self->opt('json')) { $self->json({ %$plan, dry_run => JSON::PP::true, registration => $s }); return @{ $plan->{problems} } ? 1 : 0 }
        $self->say("domains: $plan->{domain} cannot be added: $_") for @{ $plan->{problems} };
        return 1 if @{ $plan->{problems} };
        $self->say("domains: adding $plan->{domain} would:", map { "  $_" } @{ $plan->{steps} });
        $self->say('  (the registrar says: ' . ($s->{ok} ? 'good standing' : 'NOT in good standing') . (defined $s->{expires} ? ", expires $s->{expires}" : '') . '; nameservers ' . (join(', ', @{ $s->{nameservers} // [] }) || 'its own DNS') . ')') if $s;
        return 0;
    }
    $x->{no_request} = 1 if $prov;        # the write is made from here (below, and by this node's minute): no request for another node
    my $r = Hearth::Domains::Manage::add($x, domain => $plan->{domain}, registrar => (length($plan->{registrar} // '') ? $plan->{registrar} : 'none'), owner => $o->{owner});
    $self->save_registrar_now($plan->{domain}, $s) if $s;
    # the registrar's account here: no need to wait for the request -- the write is tried now (the zone answers within a minute)
    my $a = $prov ? $self->advance($self->store->get($plan->{domain})) : undef;
    if ($self->opt('json')) { $self->json({ %$r, advance => $a }); return 0 }
    $self->say("domains: $r->{said}");
    $self->say('domains: ' . ($a->{said} // $a->{waiting} // "refused: $a->{error}")) if $a;
    return 0;
}
sub save_registrar_now ($self, $d, $s) { eval { $self->store->save_registrar($d, $s) } }

sub cmd_assign ($self, @args) {
    my $o = $self->getopts(\@args, 'none');
    die "usage: hearth domains assign <domain> <email>|--none\n" unless (@args == 2 && !$o->{none}) || (@args == 1 && $o->{none});
    my $x = $self->manage_ctx;
    if ($self->dry_run) { my $row = $x->{store}->get(lc $args[0]) or die "domains: $args[0] is not one of the realm's domains\n"; $self->say("would give $row->{domain} to " . ($o->{none} ? 'no user (its catch-all removed; mail to it refused)' : $args[1]) . ' (it belongs to ' . ($row->{owner} // 'no user') . ' now)'); return 0 }
    my $r = Hearth::Domains::Manage::assign($x, $args[0], $o->{none} ? undef : $args[1]);
    if ($self->opt('json')) { $self->json($r); return 0 }
    $self->say("domains: $r->{said}");
    return 0;
}

sub cmd_set_glue ($self, @args) {
    my $o = $self->getopts(\@args, 'confirm=s', 'id=s');
    die "usage: hearth domains set-glue <domain> suite|registrar --confirm <domain> --id <uuid>\n" unless @args == 2 && $args[1] =~ /^(?:suite|registrar)$/;
    my $x = $self->manage_ctx;
    if ($self->dry_run) { $self->say("would ask the registrar to " . ($args[1] eq 'suite' ? "name the realm's nameservers (" . join(', ', Hearth::Domains::Manage::nameservers($x)) . ')' : 'use its own DNS') . " for $args[0]"); return 0 }
    my $before = $x->{store}->get(lc $args[0]);
    $x->{no_request} = 1 if $before && length($before->{registrar} // '') && $self->provider($before->{registrar});
    my $r = Hearth::Domains::Manage::set_glue($x, $args[0], $args[1], confirm => $o->{confirm}, id => $o->{id});
    my $row = $self->store->get($r->{domain});
    my $a = $row && $self->can_advance($row) ? $self->advance($row) : undef;
    if ($self->opt('json')) { $self->json({ %$r, advance => $a }); return 0 }
    $self->say("domains: $r->{said}");
    $self->say('domains: ' . ($a->{said} // $a->{waiting} // "refused: $a->{error}")) if $a;
    return $a && $a->{error} ? 1 : 0;
}

sub cmd_remove ($self, @args) {
    my $o = $self->getopts(\@args, 'confirm=s', 'id=s', 'force', 'restore-registrar-dns');
    die "usage: hearth domains remove <domain> --confirm <domain> --id <uuid> [--force] [--restore-registrar-dns]\n" unless @args == 1;
    my $x = $self->manage_ctx;
    if ($self->dry_run) {
        my $p = Hearth::Domains::Manage::plan_remove($x, $args[0]);
        if ($self->opt('json')) { $self->json({ domain => $p->{domain}, uuid => $p->{uuid}, accounts => $p->{accounts}, aliases => $p->{aliases}, config => $p->{config}, words => $p->{words} }); return @{ $p->{accounts} } ? 1 : 0 }
        $self->say("domains: removing $p->{domain} would" . (@{ $p->{accounts} } ? ' be refused:' : ':'), map { "  $_" } @{ $p->{words} });
        return @{ $p->{accounts} } ? 1 : 0;
    }
    my $before = $x->{store}->get(lc $args[0]);
    $x->{no_request} = 1 if $before && length($before->{registrar} // '') && $self->provider($before->{registrar});
    my $r = Hearth::Domains::Manage::remove($x, $args[0], confirm => $o->{confirm}, id => $o->{id}, force => $o->{force}, restore_registrar_dns => $o->{'restore-registrar-dns'});
    my $row = $self->store->get($r->{domain});
    my $a = $row && $self->can_advance($row) ? $self->advance($row) : undef;
    if ($self->opt('json')) { $self->json({ %$r, advance => $a }); return 0 }
    $self->say("domains: $r->{said}");
    $self->say('domains: ' . ($a->{said} // $a->{waiting} // "refused: $a->{error}")) if $a;
    return 0;
}

sub cmd_buy ($self, @args) {
    my $o = $self->getopts(\@args, 'registrar=s', 'years=i', 'confirm=s', 'cost=s', 'quote=s', 'mark-failed');
    die "usage: hearth domains buy <domain> [--registrar <name>] [--years 1] [--confirm <domain> --cost <usd> --quote <quote_id>] [--mark-failed] [--dry-run]\n" unless @args == 1;
    die "usage: hearth domains buy: --confirm and --cost go together (the domain and the price typed again), with --quote (the dry run's)\n" if defined($o->{confirm}) xor defined($o->{cost});
    # one place makes the purchases: the vip holder (a pool of one holds everything)
    die 'domains: ' . $self->holder_why =~ s/it runs the check.*/it makes the purchases: run this there/r . "\n" unless $self->holder;
    $self->ready;
    my $x = $self->buy_ctx($o->{registrar});
    if ($o->{'mark-failed'}) {
        my $r = Hearth::Domains::Buy::resolve($x, $args[0]);
        if ($self->opt('json')) { $self->json($r); return 0 }
        $self->say("domains: $r->{said}");
        return 0;
    }
    if ($self->dry_run || !defined $o->{confirm}) {
        my $q = Hearth::Domains::Buy::quote($x, $args[0], years => $o->{years} // 1);
        if ($self->opt('json')) { $self->json($q); return @{ $q->{problems} } ? 1 : 0 }
        $self->say("domains: a dry run -- nothing is bought:", map { "  $_" } @{ $q->{words} });
        $self->say_err("domains: cannot be bought: $_") for @{ $q->{problems} };
        return @{ $q->{problems} } ? 1 : 0;
    }
    my $r = Hearth::Domains::Buy::buy($x, $args[0], confirm => $o->{confirm}, cost => $o->{cost}, quote => $o->{quote}, years => $o->{years} // 1);
    if ($self->opt('json')) { $self->json($r); return 0 }
    $self->say("domains: $r->{said}");
    return 0;
}

# the purchase guard's numbers (docs/domains.md "Buying a domain"): the realm's settings over this node's config file
sub cmd_buy_settings ($self, @args) {
    my $o = $self->getopts(\@args, 'max-usd=s', 'per-day=s');
    die "usage: hearth domains buy-settings [--max-usd <usd>|default] [--per-day <N>|default]\n" if @args;
    require Hearth::Domains::Buy;
    my $dbh = $self->dbh;
    my $cfg = $self->config->load;
    if (defined $o->{'max-usd'} || defined $o->{'per-day'}) {
        my %set = ((defined $o->{'max-usd'} ? (max_usd => $o->{'max-usd'}) : ()), (defined $o->{'per-day'} ? (per_day => $o->{'per-day'}) : ()));
        if ($self->dry_run) {
            Hearth::Domains::Buy::parse_max_usd($set{max_usd}) if exists $set{max_usd};
            Hearth::Domains::Buy::parse_per_day($set{per_day}) if exists $set{per_day};
            $self->say('domains: would set the purchase guard: ' . join(', ', map { "$_ $set{$_}" } sort keys %set));
            return 0;
        }
        my $who = $ENV{SUDO_USER} // getpwuid($<) // 'root';
        require Hearth::Identity::Store;
        my $ids = Hearth::Identity::Store->new(dbh => $dbh);
        Hearth::Domains::Buy::set_realm($dbh, $cfg, %set, by => { email => "$who (hearth domains)" }, via => 'cli', audit => sub ($id, $event, $d) { $ids->_audit($id, $event, $d) }, candidates => [ grep { $self->provider_can_buy($_) } $self->provider_names ]);
    }
    my $v = Hearth::Domains::Buy::settings_view($dbh, $cfg, candidates => [ grep { $self->provider_can_buy($_) } $self->provider_names ]);
    if ($self->opt('json')) { $self->json($v); return 0 }
    my $own = ($v->{cap_from} // '') eq 'registrar';
    $self->say('domains: buying is ' . ($v->{on} ? ($own ? ($v->{unlimited} ? "on with no limit at $v->{registrar}" : "on: at most \$$v->{max_usd} in any " . ($v->{days} == 1 ? 'day' : "$v->{days} days") . " at $v->{registrar}") : "on: at most \$$v->{max_usd} an order") : 'OFF (the ceiling is 0)')
               . ($own ? ' (its own cap: hearth domains registrars cap)' : $v->{from}{max_usd} eq 'realm' ? ' (the realm\'s setting)' : ' (this node\'s config file)')
               . "; at most $v->{per_day} order" . ($v->{per_day} == 1 ? '' : 's') . ' in any 24 hours' . ($v->{from}{per_day} eq 'realm' ? ' (the realm\'s setting)' : ' (the config file)'));
    $self->say("  the config file here: max_usd $v->{config}{max_usd}, per_day $v->{config}{per_day}" . ($v->{custom} && defined $v->{updated_by} ? "; the realm's setting by $v->{updated_by}" . (defined $v->{updated_at} ? " at $v->{updated_at}" : '') : ''));
    $self->say('  to set the realm\'s numbers the database needs identity 019: sudo hearth apply on an identity node') unless $v->{stored};
    return 0;
}

# ---- the registrar accounts (docs/domains.md "Registrar accounts"): the same as the API's registrars abilities, as root --
use constant REGISTRARS_USAGE => "usage: hearth domains registrars ls | types | show <name> | add <name> --type <type> [...] < key | verify <name> | default [<name>|none] | cap <name> [--max-usd <usd>|default] [--days <N>|default] | allow <name> all|none|default|<who>... | deny <name> all|none|default|<who>... [--json]\n";
# the facts with this node's own accounts as they are NOW (the worker writes them once a minute)
sub registrar_facts_now ($self) {
    my $host = $self->_host;
    my $mine = { feature => 'domains', node => $host, facts => eval { $self->admin_facts } // { registrars => [] } };
    return [ (grep { !(($_->{feature} // '') eq 'domains' && lc($_->{node} // '') eq lc $host) } @{ $self->facts }), $mine ];
}
sub _who_by ($self) { my $who = $ENV{SUDO_USER} // getpwuid($<) // 'root'; return { email => "$who (hearth domains)" } }
sub _ids_audit ($self) { require Hearth::Identity::Store; my $ids = Hearth::Identity::Store->new(dbh => $self->dbh); return sub ($id, $event, $d) { $ids->_audit($id, $event, $d) } }
sub cmd_registrars ($self, @args) {
    my $what = @args && $args[0] !~ /^-/ ? shift @args : 'ls';
    if ($what eq 'add') {
        # what `hearth registrar provider add` does (the key from stdin), then the check recorded
        my ($name) = grep { !/^-/ } @args;
        die REGISTRARS_USAGE unless defined $name;
        my $reg = $self->_registrar_module;
        my $rc = $reg->cmd_provider('add', @args);
        return $rc if $rc || $self->dry_run;
        $reg->{fcfg} = $self->config->feature('registrar');
        $self->say($self->verify_account($name, $reg));
        $self->say("domains: the other domains nodes take it with: sudo hearth export (here) | sudo hearth import (there)") if defined Hearth::VIP::of($self);
        return 0;
    }
    my $o = $self->getopts(\@args, 'max-usd=s', 'days=s');
    require Hearth::Domains::Registrars; require Hearth::Domains::Policy;
    my $dbh = $self->dbh;
    my $cfg = $self->config->load;
    if ($what eq 'types') {
        die REGISTRARS_USAGE if @args;
        my $t = Hearth::Domains::Registrars::types();
        if ($self->opt('json')) { $self->json({ items => $t }); return 0 }
        for my $x (@$t) {
            $self->say("$x->{type}: " . ($x->{secret_lines} ? "the key on stdin, $x->{secret_lines} line" . ($x->{secret_lines} == 1 ? '' : 's') . " ($x->{secret_what})" : 'no key'),
                       '  takes: ' . (join(', ', map { "--$_->{option}" } @{ $x->{fields} }) || 'nothing more'),
                       '  can: ' . join(', ', grep { $x->{capabilities}{$_} } sort keys %{ $x->{capabilities} }));
        }
        return 0;
    }
    my $view = sub { Hearth::Domains::Registrars::view($dbh, $cfg, facts => $self->registrar_facts_now) };
    if ($what eq 'ls') {
        die REGISTRARS_USAGE if @args;
        my $v = $view->();
        if ($self->opt('json')) { $self->json($v); return 0 }
        unless (@{ $v->{items} }) { $self->say('no registrar accounts in the realm yet: sudo hearth domains registrars add <name> --type <type> (the key on stdin)'); return 0 }
        $self->say(table([ 'ACCOUNT', 'TYPE', 'NODES', 'BUYS', 'CAP', 'SPENT', 'ALLOW', 'DENY', 'CHECKED' ],
            map { [ $_->{name} . ($_->{default} ? ' (default)' : ''), $_->{type} // '-', join(',', @{ $_->{nodes} }) || '-', ($_->{can_buy} ? 'yes' : 'no'), $_->{cap}{words},
                    "\$$_->{cap}{spent_usd}", Hearth::Domains::Policy::who_words($_->{allow}), Hearth::Domains::Policy::who_words($_->{deny}),
                    ($_->{verified} ? ($_->{verified}{ok} ? 'ok ' : 'FAILED ') . $_->{verified}{at} : '-') ] } @{ $v->{items} }));
        $self->say('the default registrar for buying: ' . ($v->{default} // 'none (several accounts buy by API: hearth domains registrars default <name>)') . (($v->{default_from} // '') eq 'only' ? ' (the only account that buys by API)' : ''));
        return 0;
    }
    my $name = shift @args;
    die REGISTRARS_USAGE unless defined $name || $what eq 'default';
    die "domains: '$name' is not a registrar account's name (lower-case letters, digits and dashes)\n" if defined $name && !($what eq 'default' && $name =~ /^(?:none|default)$/) && !Hearth::Domains::Policy::valid_name($name);
    my $show = sub ($n) {
        my ($i) = grep { $_->{name} eq $n } @{ $view->()->{items} };
        $i //= Hearth::Domains::Registrars::item($dbh, $cfg, $n, undef);
        if ($self->opt('json')) { $self->json($i); return 0 }
        $self->say(Hearth::Domains::Registrars::lines($i));
        return 0;
    };
    if ($what eq 'show') { die REGISTRARS_USAGE if @args; return $show->($name) }
    if ($what eq 'verify') {
        die REGISTRARS_USAGE if @args;
        my @l = $self->verify_account($name);
        if ($self->opt('json')) { $self->json({ name => $name, ok => ($l[0] =~ /: FAILED/ ? JSON::PP::false : JSON::PP::true), said => \@l }); }
        else { $self->say(@l) }
        return $l[0] =~ /: FAILED/ ? 1 : 0;
    }
    my %audit = (by => $self->_who_by, via => 'cli', audit => $self->_ids_audit);
    my $acc = Hearth::Domains::Registrars::accounts($self->registrar_facts_now);
    my $cand = Hearth::Domains::Registrars::candidates($acc);
    if ($what eq 'default') {
        die REGISTRARS_USAGE if @args;
        if (defined $name) {
            die "domains: no domains node holds a registrar account named '$name' (hearth domains registrars ls)\n" if $name !~ /^(?:none|default)$/ && !$acc->{$name};
            if ($self->dry_run) { $self->say("domains: would make $name the default registrar for buying"); return 0 }
            Hearth::Domains::Policy::set_default($dbh, $name, candidates => $cand, %audit);
        }
        my ($d, $from) = Hearth::Domains::Policy::default_registrar($dbh, candidates => $cand);
        if ($self->opt('json')) { $self->json({ default => $d, from => $from }); return 0 }
        $self->say('domains: the default registrar for buying: ' . ($d // 'none') . (($from // '') eq 'only' ? ' (the only account that buys by API)' : ($from // '') eq 'realm' ? ' (the realm\'s choice)' : ''));
        return 0;
    }
    if ($what eq 'cap') {
        die REGISTRARS_USAGE if @args;
        if (defined $o->{'max-usd'} || defined $o->{days}) {
            my %set = ((defined $o->{'max-usd'} ? (max_usd => $o->{'max-usd'}) : ()), (defined $o->{days} ? (days => $o->{days}) : ()));
            if ($self->dry_run) { Hearth::Domains::Policy::parse_cap(%set); $self->say("domains: would set the cap of $name: " . join(', ', map { "$_ $set{$_}" } sort keys %set)); return 0 }
            Hearth::Domains::Policy::set_cap($dbh, $cfg, $name, %set, candidates => $cand, %audit);
        }
        my $v = Hearth::Domains::Policy::cap_view($dbh, $cfg, $name, candidates => $cand);
        if ($self->opt('json')) { $self->json($v); return 0 }
        $self->say("domains: the cap of $name: $v->{words}" . ($v->{from} =~ /^(?:realm|config)$/ ? " (the default registrar's older guard: the $v->{from}'s max_usd, a day)" : '') . "; spent \$$v->{spent_usd} in the window" . (defined $v->{left_usd} ? ", \$$v->{left_usd} left" : ''));
        return 0;
    }
    if ($what eq 'allow' || $what eq 'deny') {
        if (@args) {
            my $who = @args == 1 ? $args[0] : [ @args ];
            if ($self->dry_run) { my $w = Hearth::Domains::Policy::parse_who($who); $self->say("domains: would set $what of $name to " . (defined $w ? Hearth::Domains::Policy::who_words($w) : 'its default')); return 0 }
            Hearth::Domains::Policy::set_rule($dbh, $name, $what, $who, %audit);
        }
        my $r = Hearth::Domains::Policy::rules_view($dbh, $name);
        if ($self->opt('json')) { $self->json($r); return 0 }
        $self->say("domains: $name allow " . Hearth::Domains::Policy::who_words($r->{allow}) . ($r->{from}{allow} eq 'default' ? ' (the default)' : '')
                   . '; deny ' . Hearth::Domains::Policy::who_words($r->{deny}) . ($r->{from}{deny} eq 'default' ? ' (the default)' : '') . ' -- administrators always may, deny wins over allow');
        return 0;
    }
    die REGISTRARS_USAGE;
}

sub cmd_restore ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth domains restore <domain>\n" unless @args == 1;
    my $x = $self->manage_ctx;
    if ($self->dry_run) {
        my $row = $x->{store}->get(lc $args[0]) or die "domains: $args[0] is not one of the realm's domains\n";
        die "domains: $row->{domain} is not removed (its state: $row->{state}): nothing to restore\n" unless Hearth::Domains::Store::gone_state($row->{state});
        $self->say("would restore $row->{domain}: back to " . (($row->{removal} // {})->{prev_state} // 'active') . ', with ' . scalar(@{ ($row->{removal} // {})->{alias_rows} // [] }) . ' address(es) at it made again');
        return 0;
    }
    my $r = Hearth::Domains::Manage::restore($x, $args[0], now => $self->now);
    if ($self->opt('json')) { $self->json($r); return 0 }
    $self->say("domains: $r->{said}");
    return 0;
}

sub cmd_import ($self, @args) {
    my $o = $self->getopts(\@args, 'registrar=s', 'no-check', 'undo-remove');
    die "usage: hearth domains import [<domain>...] [--registrar <name>] [--no-check] [--undo-remove] [--dry-run]\n" if grep { /^-/ } @args;
    die "domains: '$_' is not a domain name\n" for grep { !valid_domain(lc $_) } @args;
    die "domains: no registrar account named '$o->{registrar}' (hearth registrar providers)\n" if defined $o->{registrar} && !grep { $_ eq $o->{registrar} } $self->provider_names;
    die "usage: hearth domains import <domain>... --undo-remove (name the removed domains to bring back)\n" if $o->{'undo-remove'} && !@args;
    my $r = $self->import_domains(domains => [ map { lc } @args ], registrar => $o->{registrar}, dry_run => $self->dry_run, no_check => $o->{'no-check'}, by => 'import', undo_remove => $o->{'undo-remove'});
    if ($self->opt('json')) { $self->json($r); return 0 }
    $self->say('domains: removed, not added again: ' . join(', ', @{ $r->{removed} }) . ' (hearth domains restore <domain>, or import <domain> --undo-remove, brings one back)') if @{ $r->{removed} // [] };
    $self->say(map { "domains: $_" } @{ $r->{restored} // [] });
    my $w = $self->dry_run ? 'would add' : 'added';
    $self->say("domains: $w " . scalar(@{ $r->{added} }) . ': ' . (join(', ', @{ $r->{added} }) || 'none'));
    $self->say('domains: filled in ' . join(', ', @{ $r->{filled} })) if @{ $r->{filled} };
    $self->say('domains: already there ' . scalar(@{ $r->{unchanged} })) if @{ $r->{unchanged} };
    $self->say(map { "  $_->{domain}: glue " . ($_->{ok} ? 'ok -> active' : "not the realm's yet -> $_->{state}") } @{ $r->{checked} });
    return 0;
}

1;
