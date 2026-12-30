package Hearth::API::AccountDomains;
use v5.36;
use JSON::PP ();
use Hearth::Util ();
use Hearth::Domains::Account ();

# The API's half of "Leasing domains" (docs/domains.md; Hearth::Domains::Account does the work): the domains an account
# leases from the realm -- list, status, search, lease, renew, remove, give (an offer of the lease), the offers, requests
# to a holder -- and the administrator's view of every offer and request, revoke, offer a domain leased to nobody, answer
# a request for one, and the settings. The realm registers its domains and is always their registrant: an account never
# buys or holds a registration, it leases mail at the domain for a term. The records are Hearth::API::Abilities' (the domains-* abilities of the account group, the
# admin-domain-* ones of the admin group); the handlers are installed under the names Hearth::API::Account and
# Hearth::API::Admin register (install(), below), so the one rule -- the handler is the sub named after the id in the
# module that registers it -- still holds.
#
# A change that moves a lease away from the account (remove, give, approving a request) asks for a current code when
# the account has a second factor enrolled -- the same rule as changing the recovery address (set-account) -- and is never
# an app's token (Hearth::API::Abilities::not_for_apps: refused before the handler, factor or not).

use constant ACCOUNT_HANDLERS => qw(domains_mine domains_search domains_offers domains_requests domains_check domains_check_status domains_status
                                    domains_lease domains_renew domains_remove domains_give domains_offer_withdraw domains_offer_accept domains_offer_decline
                                    domains_request domains_request_withdraw domains_request_approve domains_request_decline);
use constant ADMIN_HANDLERS => qw(admin_domain_offers admin_domain_requests admin_domain_revoke admin_domain_give admin_domain_request_answer
                                  domains_account_settings set_domains_account_settings domains_lease_settings set_domains_lease_settings);

sub install ($class) {
    no strict 'refs';
    for my $n (ACCOUNT_HANDLERS) { *{"Hearth::API::Account::$n"} = \&{"Hearth::API::AccountDomains::$n"} unless defined &{"Hearth::API::Account::$n"} }
    for my $n (ADMIN_HANDLERS)   { *{"Hearth::API::Admin::$n"}   = \&{"Hearth::API::AccountDomains::$n"} unless defined &{"Hearth::API::Admin::$n"} }
    return 1;
}

use constant NO_DOMAINS => 'the domains table is not in the realm\'s database yet (identity 021: hearthd with the domains release on an identity node, then hearth apply)';

sub _store ($c) { return Hearth::API::Account::domains_store($c->app) }
sub _mailer ($app) { require Hearth::API::Admin; return Hearth::API::Admin::mailer($app) }
sub ctx ($c, $st) {
    my $app = $c->app; my $me = $c->api_current;
    require Hearth::Domains::Account;
    return { store => $st, identity => $app->identity, cfg => $app->hearth, by => $me->{email}, by_id => $me->{account_id}, via => 'api',
             mailer => _mailer($app), mail_domains => Hearth::API::Account::mail_domains($app) };
}
# the account as the token says it, with its roles (Hearth::Domains::Policy reads them)
sub me ($c) { my $m = $c->api_current; return { %$m, roles => [ Hearth::API::App::roles_of($m) ] } }

# a refusal of Hearth::Domains::Account ("409 domains: words"), of Manage ("domains: words") or anything else
sub refused ($c, $e) {
    my $m = Hearth::Util::errmsg($e);
    return $c->api_error($1 + 0, $2) if $m =~ /^([45]\d\d) domains: (.*)$/s;
    $m =~ s/^domains: //;
    return $c->api_error(400, $m);
}
# run one call of Hearth::Domains::Account and render its answer (status 200 unless given)
sub _run ($c, $code, $status = 200) {
    my $st = _store($c) or return $c->api_error(503, NO_DOMAINS);
    my $x = ctx($c, $st);
    my $r = eval { $code->($x) };
    return if !$r && !$@ && $c->res->code;        # a refusal rendered already (the code check)
    return refused($c, $@) unless $r;
    return $c->render(status => $status, json => $r);
}
sub _body ($c) { return Hearth::API::Account::body($c) }
sub _s ($v) { return defined $v && !ref $v ? "$v" : undef }
sub _flag ($v) { return (defined $v && !ref $v && $v =~ /^(?:1|true|yes|on)$/i) || (ref $v && JSON::PP::is_bool($v) && $v) ? 1 : 0 }

# with a second factor enrolled, a change that moves a domain away needs a current code (`code` or `recovery_code`);
# answers 1 when the call may go on, 0 when a refusal was rendered
sub _code_ok ($c, $b, $what) {
    my $me = $c->api_current;
    return 1 if ($me->{kind} // '') eq 'admin' || !Hearth::API::Auth::has_factor($c, $me);
    return 0 if Hearth::API::Auth::code_throttled($c, $me);
    my ($how, $why) = Hearth::API::Auth::check_code($c, $me, $b);
    if (defined $why) { $c->api_error(400, "$what needs a current code: $why"); return 0 }
    unless ($how) { Hearth::API::Auth::code_wrong($c, $me); return 0 }
    return 1;
}

# ---- the account's ------------------------------------------------------------------------------------------------------
sub domains_mine ($c) { return _run($c, sub ($x) { Hearth::Domains::Account::list($x, me($c)) }) }
sub domains_status ($c) { return _run($c, sub ($x) { Hearth::Domains::Account::status($x, me($c), $c->param('domain')) }) }
sub domains_search ($c) { return _run($c, sub ($x) { Hearth::Domains::Account::search($x, me($c), $c->param('q')) }) }
sub domains_offers ($c) { my $all = _flag($c->param('all')); return _run($c, sub ($x) { Hearth::Domains::Account::offers($x, me($c), all => $all) }) }
sub domains_requests ($c) { my $all = _flag($c->param('all')); return _run($c, sub ($x) { Hearth::Domains::Account::requests($x, me($c), all => $all) }) }
sub domains_lease ($c) {
    my $b = _body($c) // return;
    return _run($c, sub ($x) { Hearth::Domains::Account::lease($x, me($c), $c->param('domain'), years => _s($b->{years})) }, 201);
}
sub domains_renew ($c) {
    my $b = _body($c) // return;
    return _run($c, sub ($x) { Hearth::Domains::Account::renew($x, me($c), $c->param('domain'), years => _s($b->{years})) });
}
sub domains_remove ($c) {
    my $b = _body($c) // return;
    return _run($c, sub ($x) {
        # the name typed again first: a typo must not spend a code
        my $d = lc($c->param('domain') // ''); my $t = lc(_s($b->{confirm}) // ''); $t =~ s/^\s+|\s+$//g;
        die "400 domains: type the domain's name, $d, in confirm to end the lease\n" unless $t eq $d;
        _code_ok($c, $b, "ending the lease of $d") or return undef;
        Hearth::Domains::Account::remove($x, me($c), $d, confirm => $t);
    });
}
sub domains_give ($c) {
    my $b = _body($c) // return;
    my $to = _s($b->{to});
    return $c->api_error(400, 'to is the address of the account to offer the lease to') unless defined $to && length $to;
    return _run($c, sub ($x) { _code_ok($c, $b, 'handing a lease on') or return undef; Hearth::Domains::Account::give($x, me($c), $c->param('domain'), $to, note => _s($b->{note})) }, 201);
}
sub domains_offer_withdraw ($c) { return _run($c, sub ($x) { Hearth::Domains::Account::offer_withdraw($x, me($c), $c->param('domain')) }) }
sub domains_offer_accept ($c) { return _run($c, sub ($x) { Hearth::Domains::Account::offer_answer($x, me($c), $c->param('domain'), 'accept') }) }
sub domains_offer_decline ($c) { return _run($c, sub ($x) { Hearth::Domains::Account::offer_answer($x, me($c), $c->param('domain'), 'decline') }) }
sub domains_request ($c) {
    my $b = _body($c) // return;
    return _run($c, sub ($x) { Hearth::Domains::Account::request($x, me($c), $c->param('domain'), message => _s($b->{message}), years => _s($b->{years})) }, 201);
}
sub domains_request_withdraw ($c) { return _run($c, sub ($x) { Hearth::Domains::Account::request_withdraw($x, me($c), $c->param('domain')) }) }
sub domains_request_approve ($c) {
    my $b = _body($c) // return;
    return _run($c, sub ($x) { _code_ok($c, $b, 'handing a lease on') or return undef; Hearth::Domains::Account::request_answer($x, me($c), $c->param('domain'), 'approve', account => _s($b->{account})) });
}
sub domains_request_decline ($c) {
    my $b = _body($c) // return;
    return _run($c, sub ($x) { Hearth::Domains::Account::request_answer($x, me($c), $c->param('domain'), 'decline', account => _s($b->{account})) });
}

# ---- whether the realm could register a name for the account: the registrar's word on whether it is free (for accounts
# Hearth::Domains::Policy lets ask the realm to register through a registrar account) --------------------------------------
use constant CHECK_MAX => 10;
sub _names ($b) {
    my $name = lc(_s($b->{name}) // ''); $name =~ s/^\s+|\s+$//g; $name =~ s/\.$//;
    die "400 domains: name is a domain (example.org) or a name to try under tlds (example)\n" unless length $name && $name =~ /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;
    my @tlds = map { my $t = lc $_; $t =~ s/^\s*\.?|\s+$//g; $t } grep { defined && !ref } (ref $b->{tlds} eq 'ARRAY' ? @{ $b->{tlds} } : defined $b->{tlds} && !ref $b->{tlds} ? split(/[\s,]+/, $b->{tlds}) : ());
    @tlds = grep { length } @tlds;
    die "400 domains: a tld is letters (and dots: co.uk)\n" if grep { !/^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)*$/ } @tlds;
    my @names = @tlds ? (map { "$name.$_" } @tlds) : ($name);
    die "400 domains: '$names[0]' is not a domain name: give tlds, or the whole name\n" unless $names[0] =~ /\./;
    die "400 domains: '$_' is not a domain name\n" for grep { !Hearth::Util::valid_domain($_) } @names;
    my %s; @names = grep { !$s{$_}++ } @names;
    die '400 domains: at most ' . CHECK_MAX . " names at a time\n" if @names > CHECK_MAX;
    return @names;
}
sub domains_check ($c) {
    my $b = _body($c) // return;
    my $app = $c->app;
    my $st = _store($c) or return $c->api_error(503, NO_DOMAINS);
    my $me = me($c);
    my $reg = _s($b->{registrar}); $reg = undef unless defined $reg && length $reg;
    require Hearth::Domains::Policy; require Hearth::API::Admin;
    # no registrar named: the default registrar (the realm's choice, else the one account on the domains nodes that registers by API)
    my $cand = defined $reg ? [] : eval { Hearth::API::Admin::reg_context($app)->{candidates} } // [];
    my ($may, $why, $used) = Hearth::Domains::Policy::may_register($st, $me, $reg, candidates => $cand);
    $reg //= $used;
    return $c->api_error(403, 'asking whether the realm can register a name for you is for accounts the realm lets ask through a registrar' . (defined $why && length $why ? " ($why)" : '')) unless $may;
    my @names = eval { _names($b) } or return refused($c, $@);
    my $rq = Hearth::API::Account::requests($app) or return $c->api_error(503, 'the realm has no request queue (fleet.requests): the registrar can be asked only by a node that holds its account');
    my $rid = eval { $rq->add(kind => 'domains.available', args => { names => \@names, (defined $reg ? (registrar => $reg) : ()), asked_by => $me->{email} }, target => undef, asked_by => $me->{email}) };
    return $c->api_error(503, 'the request could not be queued: ' . Hearth::Util::errmsg($@)) unless defined $rid;
    $c->audit('domain.check-asked', names => \@names, request_id => $rid + 0, registrar => $reg);
    return $c->render(status => 202, json => { request_id => $rid + 0, names => \@names, registrar => $reg, state => 'queued',
        said => 'The registrar is asked by the node that holds the realm\'s registrar account (request ' . $rid . '): domains-check-status answers within a minute. Nothing is registered.' });
}
# the node's lines, read back: "<name>: available[, PREMIUM][, $9.73]" / "<name>: not available" / "<name>: could not be asked: <words>"
sub check_lines (@lines) {
    my (@items, $reg);
    for my $l (@lines) {
        if ($l =~ /^registrar: (\S+)/) { $reg = $1; next }
        my ($n, $rest) = $l =~ /^([a-z0-9.-]+): (.*)$/ or next;
        if ($rest =~ /^available(, PREMIUM)?(?:, \$(\d+\.\d\d))?$/) { push @items, { name => $n, available => JSON::PP::true, premium => ($1 ? JSON::PP::true : JSON::PP::false), price => $2, error => undef } }
        elsif ($rest eq 'not available') { push @items, { name => $n, available => JSON::PP::false, premium => JSON::PP::false, price => undef, error => undef } }
        elsif ($rest =~ /^could not be asked: (.*)$/) { push @items, { name => $n, available => undef, premium => undef, price => undef, error => $1 } }
    }
    return ($reg, \@items);
}
sub domains_check_status ($c) {
    my $rq = Hearth::API::Account::requests($c->app) or return $c->api_error(503, 'the realm has no request queue (fleet.requests)');
    my $me = $c->api_current;
    my $id = $c->param('request_id') // '';
    my $r = $id =~ /^\d{1,12}$/ ? eval { $rq->get($id) } : undef;
    return $c->api_error(404, 'no such check of yours') unless $r && $r->{kind} eq 'domains.available' && lc($r->{asked_by} // '') eq lc $me->{email};
    my @lines = grep { length } split /\n/, $r->{result} // '';
    my ($reg, $items) = check_lines(@lines);
    my $said = $r->{state} =~ /^(?:queued|running)$/ ? "The node that holds the registrar account has not answered yet ($r->{state}): ask again in a minute."
             : $r->{state} eq 'done' ? 'The registrar answered: nothing was registered.' : "The check is $r->{state}" . (@lines ? ": $lines[-1]" : '') . '.';
    return $c->render(json => { request_id => $r->{request_id} + 0, state => $r->{state}, registrar => $reg // (ref $r->{args} eq 'HASH' ? $r->{args}{registrar} : undef),
                                names => (ref $r->{args} eq 'HASH' && ref $r->{args}{names} eq 'ARRAY' ? $r->{args}{names} : []), items => $items, said => $said });
}

# ---- the administrator's ------------------------------------------------------------------------------------------------------
sub admin_domain_offers ($c) { my %f = (state => scalar $c->param('state'), domain => scalar $c->param('domain')); return _run($c, sub ($x) { Hearth::Domains::Account::admin_offers($x, %f) }) }
sub admin_domain_requests ($c) { my %f = (state => scalar $c->param('state'), domain => scalar $c->param('domain')); return _run($c, sub ($x) { Hearth::Domains::Account::admin_requests($x, %f) }) }
sub admin_domain_revoke ($c) {
    my $b = _body($c) // return;
    return _run($c, sub ($x) { Hearth::Domains::Account::admin_revoke($x, $c->param('domain'), confirm => _s($b->{confirm}), reason => _s($b->{reason})) });
}
sub admin_domain_give ($c) {
    my $b = _body($c) // return;
    my $to = _s($b->{to});
    return $c->api_error(400, 'to is the address of the account to offer the lease to') unless defined $to && length $to;
    return _run($c, sub ($x) { Hearth::Domains::Account::admin_give($x, $c->param('domain'), $to, note => _s($b->{note}), years => _s($b->{years})) }, 201);
}
sub admin_domain_request_answer ($c) {
    my $b = _body($c) // return;
    my $a = lc(_s($b->{answer}) // '');
    return _run($c, sub ($x) { Hearth::Domains::Account::admin_request_answer($x, $c->param('request_id'), $a) });
}
# the two settings abilities: account-settings (the pool, the limits, the offers' and requests' days) and lease-settings
# (the longest term, the grace after the end, the reminder before it)
sub _settings_get ($c, @names) {
    require Hearth::Domains::Account;
    my $st = _store($c) or return $c->api_error(503, NO_DOMAINS);
    return $c->render(json => Hearth::Domains::Account::settings_view(Hearth::Domains::Account::settings($st->dbh, $c->app->hearth), @names));
}
sub _settings_set ($c, $event, @names) {
    require Hearth::Domains::Account;
    my $st = _store($c) or return $c->api_error(503, NO_DOMAINS);
    my $b = _body($c) // return;
    my $me = $c->api_current;
    my @unknown = grep { my $k = $_; !grep { $_ eq $k } @names } sort keys %$b;
    return $c->api_error(400, 'not a setting here: ' . join(', ', @unknown) . ' (the settings: ' . join(', ', @names) . ')') if @unknown;
    my %v = map { ($_ => (JSON::PP::is_bool($b->{$_}) ? undef : $b->{$_})) } grep { exists $b->{$_} } @names;
    my $set = eval { Hearth::Domains::Account::set_settings($st->dbh, \%v, by => $me->{email}, names => \@names) } or return refused($c, $@);
    $c->audit($event, map { ($_ => $set->{$_}) } sort keys %$set);
    my $s = Hearth::Domains::Account::settings($st->dbh, $c->app->hearth);
    return $c->render(json => { %{ Hearth::Domains::Account::settings_view($s, @names) }, said => 'Set: ' . join(', ', map { "$_ " . ($set->{$_} // 'default') } sort keys %$set) . '.' });
}
sub domains_account_settings ($c) { return _settings_get($c, Hearth::Domains::Account::ACCOUNT_SETTINGS()) }
sub set_domains_account_settings ($c) { return _settings_set($c, 'domains.account-settings', Hearth::Domains::Account::ACCOUNT_SETTINGS()) }
sub domains_lease_settings ($c) { return _settings_get($c, Hearth::Domains::Account::LEASE_SETTINGS()) }
sub set_domains_lease_settings ($c) { return _settings_set($c, 'domains.lease-settings', Hearth::Domains::Account::LEASE_SETTINGS()) }

1;
