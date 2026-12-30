package Hearth::Domains::Account;
use v5.36;
use POSIX ();
use Time::HiRes ();
use JSON::PP ();
use Hearth::Util ();
use Hearth::Domains::Store ();

# Leasing domains (docs/domains.md "Leasing domains"; schema identity 028): what an ordinary account does with the
# realm's domains -- the API's domains-* abilities for accounts (Hearth::API::AccountDomains) and the administrator's
# offers/requests/revoke/settings come here, so a page later answers the same.
#
# Words. The realm (its operator) REGISTERS each domain at a registrar for a term and is always the registrant: a domain
# is never in an account's name. An account LEASES from the realm a part of what the domain does -- its mail, its
# catch-all, the masked addresses at it -- for a term of whole years; no registrar action, no free-form DNS, no transfer,
# no nameservers. The account that holds a lease is the domain's HOLDER (identity.domains.account_id, moved only by
# Hearth::Domains::Manage::assign, which moves the catch-all with it); the tables of identity 028 record the lease
# (domain_leases: how, since when, the term, when it runs out) and what waits for an answer (domain_offers,
# domain_requests). An offer or an approved request hands the lease on with what is left of its term.
#
# A context ($x), as Manage's, plus:
#   { store, identity, cfg, by, by_id, via, mailer => Hearth::Mailer | undef, mail_domains => [ the realm's mail domains ] }
#
#   settings($dbh, $cfg)  set_settings($dbh, \%values, by => , names => [...])
#   list($x, $me)  status($x, $me, $domain)  search($x, $me, $regex)
#   lease($x, $me, $domain, years => N)    renew($x, $me, $domain, years => N)    remove($x, $me, $domain, confirm =>)
#   give($x, $me, $domain, $to, note =>)   offer_answer($x, $me, $domain, 'accept'|'decline')   offer_withdraw($x, $me, $domain)
#   request($x, $me, $domain, message =>, years =>)   request_withdraw   request_answer($x, $me, $domain, 'approve'|'decline', account =>)
#   offers($x, $me, all =>)  requests($x, $me, all =>)
#   (administrators) admin_give($x, $domain, $to, note =>, years =>)  admin_revoke($x, $domain, confirm =>, reason =>)
#                    admin_offers  admin_requests  admin_request_answer($x, $request_id, $answer)
#   sweep($x)   the leases' clock: the reminder mail before a lease runs out (once), the domain back to the pool once
#               the grace after it is over. Every call above runs it first; Hearth::Domains::follow_leases runs it once
#               a minute from `hearth fleet requests run` on the domains vip holder (no timer of its own).
#
# A lease's state: active (no end, or before expires_at), grace (after expires_at, before expires_at + lease_grace_days:
# still the holder's, renew brings it back), expired (the grace is over: the next sweep ends it -- the domain back to the
# realm with no holder, mail to it refused, exactly as remove).
#
# Every change that moves a domain runs in ONE transaction that first locks the domain's row (SELECT ... FOR UPDATE), then
# checks again what it found: two accepts of one offer, an accept racing a withdrawal, two leases of one pool domain --
# the second finds the row changed and is refused in words. The mails go after the commit. Every refusal dies
# "<status> domains: <words>" (Hearth::API::AccountDomains::refused reads the status).

use constant POOLS  => qw(none unassigned);
# name => [ default, min, max ] (pool: one of POOLS)
# max_new_per_day: the requests and offers one account may make in any 24 hours (each mails someone: the holder, the
# administrators, the account offered to), so no account turns them into a stream of mail
use constant NUMBERS => { offer_days => [ 14, 1, 365 ], request_days => [ 14, 1, 365 ], max_open_requests => [ 5, 0, 100 ], max_leases => [ 3, 0, 1000 ], max_new_per_day => [ 10, 0, 1000 ],
                          lease_max_years => [ 10, 1, 10 ], lease_grace_days => [ 14, 0, 365 ], lease_reminder_days => [ 30, 0, 365 ] };
use constant ACCOUNT_SETTINGS => qw(pool max_leases max_open_requests max_new_per_day offer_days request_days);
# the administrators are mailed about one account's requests for domains leased to nobody at most this often a day (the
# requests beyond it are still made: admin-domain-requests lists them)
use constant ADMIN_MAILS_PER_DAY => 3;
use constant LEASE_SETTINGS => qw(lease_max_years lease_grace_days lease_reminder_days);
use constant SETTING_NAMES => (ACCOUNT_SETTINGS, LEASE_SETTINGS);
use constant DEFAULT_POOL => 'none';
use constant MAX_TERM => 10;              # what a registrar registers for at most: no lease runs further ahead

# the regex a search takes: short, a small grammar, few quantifiers (see search_regex)
use constant REGEX_MAX => 64;
use constant REGEX_QUANTIFIERS => 4;
use constant SEARCH_BUDGET => 0.5;       # seconds of matching at most; then the answer says it stopped
use constant SEARCH_MAX => 500;          # items at most

sub _x ($code, $words) { die "$code domains: $words\n" }

sub tables_ok ($dbh) {
    my ($n) = eval { $dbh->selectrow_array(q{SELECT count(*) FROM information_schema.tables WHERE table_schema = 'identity' AND table_name IN ('domain_leases', 'domain_offers', 'domain_requests')}) };
    return ($n // 0) == 3 ? 1 : 0;
}
sub need_tables ($x) {
    _x(503, 'the tables of identity 028 are not in the realm\'s database yet: sudo hearth apply on an identity node after the upgrade') unless tables_ok($x->{store}->dbh);
    return 1;
}

# ---- settings ---------------------------------------------------------------------------------------------------------

sub _cfg_domains ($cfg) { my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' && ref $cfg->{features}{domains} eq 'HASH' ? $cfg->{features}{domains} : {}; return ref $f->{accounts} eq 'HASH' ? $f->{accounts} : {} }
sub _num_ok ($k, $v) { my $r = NUMBERS->{$k}; return defined $v && !ref $v && "$v" =~ /^\d{1,6}$/ && $v >= $r->[1] && $v <= $r->[2] ? 1 : 0 }

# the realm's values (identity.settings, domains.<name>) over the config (features.domains.accounts.<name>) over the defaults
sub settings ($dbh, $cfg = {}) {
    my $c = _cfg_domains($cfg);
    my %db;
    my $rows = eval { $dbh->selectall_arrayref(q{SELECT name, value, updated_by, to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at FROM identity.settings WHERE name LIKE 'domains.%'}, { Slice => {} }) } // [];
    $db{ $_->{name} =~ s/^domains\.//r } = $_ for @$rows;
    my (%v, %custom, %at);
    for my $k (SETTING_NAMES) {
        my $d = $db{$k};
        my $ok = $k eq 'pool' ? sub ($v) { defined $v && grep { $_ eq $v } POOLS } : sub ($v) { _num_ok($k, $v) };
        if ($d && $ok->($d->{value})) { $v{$k} = $d->{value}; $custom{$k} = 1; $at{$k} = [ $d->{updated_at}, $d->{updated_by} ] }
        elsif ($ok->($c->{$k})) { $v{$k} = $c->{$k} }
        else { $v{$k} = $k eq 'pool' ? DEFAULT_POOL : NUMBERS->{$k}[0] }
        $v{$k} += 0 unless $k eq 'pool';
    }
    return { %v, custom => \%custom, set_at => \%at };
}
# the view of some of them (the admin's account-settings or lease-settings): the values, which are custom, the last change
sub settings_view ($s, @names) {
    my ($at, $by);
    for my $k (@names) { my $x = $s->{set_at}{$k} or next; ($at, $by) = @$x if !defined $at || $x->[0] gt $at }
    return { (map { ($_ => $s->{$_}) } @names), custom => [ grep { $s->{custom}{$_} } @names ], updated_at => $at, updated_by => (defined $by && length $by ? $by : undef) };
}

# set some of them: a number in range, `pool` none|unassigned, or 'default' (or undef) to clear the realm's value;
# names => [...] limits what may be set (the ability's own group)
sub set_settings ($dbh, $vals, %o) {
    my @allowed = @{ $o{names} // [ SETTING_NAMES ] };
    my (%set, @bad);
    for my $k (sort keys %$vals) {
        push(@bad, "$k is not a setting here (" . join(', ', @allowed) . ')'), next unless grep { $_ eq $k } @allowed;
        my $v = $vals->{$k};
        if (!defined $v || (!ref $v && lc $v eq 'default')) { $set{$k} = undef; next }
        if ($k eq 'pool') { (!ref $v && grep { $_ eq lc $v } POOLS) ? ($set{$k} = lc $v) : push @bad, 'pool is ' . join(' or ', POOLS) . ' (or default)'; next }
        my $r = NUMBERS->{$k};
        _num_ok($k, $v) ? ($set{$k} = $v + 0) : push @bad, "$k is a whole number from $r->[1] to $r->[2] (or default)";
    }
    die '400 domains: ' . join('; ', @bad) . "\n" if @bad;
    die "400 domains: nothing to change: give one of " . join(', ', @allowed) . "\n" unless %set;
    my $who = $o{by} // '';
    for my $k (sort keys %set) {
        if (defined $set{$k}) { $dbh->do('INSERT INTO identity.settings (name, value, updated_at, updated_by) VALUES (?, ?, now(), ?) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by', undef, "domains.$k", "$set{$k}", $who) }
        else { $dbh->do('DELETE FROM identity.settings WHERE name = ?', undef, "domains.$k") }
    }
    return \%set;
}

# ---- small things -----------------------------------------------------------------------------------------------------

sub _dbh ($x) { return $x->{store}->dbh }
sub _settings ($x) { return $x->{settings} //= settings(_dbh($x), $x->{cfg}) }
sub _bd ($x) { return lc($x->{cfg}{base_domain} // '') }
sub _iso ($v) { return Hearth::Util::iso_time($v) }
sub _norm ($d) { my $t = lc($d // ''); $t =~ s/^\s+|\s+$//g; $t =~ s/\.$//; return $t }

# the account's personal domain <local>.<domain> (every address at it is the account's): the realm's mail domains decide
sub personal_domain ($x, $me) {
    require Hearth::Identity::Account;
    my @d = @{ $x->{mail_domains} // [ _bd($x) ] };
    return Hearth::Identity::Account::own_domain($me->{email}, \@d) // (lc($me->{email} // '') =~ /\@\Q${\ _bd($x)}\E$/ ? Hearth::Util::own_domain($me->{email}) : undef);
}

sub _audit ($x, $id, $event, %d) { eval { $x->{identity}->_audit($id, $event, { %d, by => $x->{by}, via => $x->{via} // 'api' }); 1 } }
sub _account ($x, $text) {
    my $t = _norm($text);
    _x(400, 'name the account by its address') unless length $t;
    my $a = $t =~ /^\d+$/ ? $x->{identity}->find_by_id($t) : $x->{identity}->find($t);
    _x(404, "no such account: $t") unless $a && ($a->{status} // '') ne 'deleted';
    return $a;
}
sub _email_of ($x, $id) { return undef unless defined $id; my ($e) = _dbh($x)->selectrow_array('SELECT email FROM identity.accounts WHERE account_id = ?', undef, $id); return $e }
sub _admins ($x) { my $r = eval { _dbh($x)->selectcol_arrayref(q{SELECT a.email FROM identity.accounts a JOIN identity.account_roles r USING (account_id) WHERE r.role = 'admin' AND a.status = 'active' ORDER BY a.email}) }; return $r ? @$r : () }

# a term asked for: whole years from 1 to lease_max_years (1 when nothing is asked)
sub _years ($x, $v) {
    my $max = _settings($x)->{lease_max_years};
    return 1 if !defined $v || (!ref $v && $v eq '');
    _x(400, "years is a whole number from 1 to $max (the realm's lease_max_years)") unless !ref $v && "$v" =~ /^\d{1,2}$/ && $v >= 1 && $v <= $max;
    return $v + 0;
}

# the open offers and requests whose time is up become expired, then the leases' clock (sweep): every call does this first
sub expire ($x) {
    my $dbh = _dbh($x);
    $dbh->do(q{UPDATE identity.domain_offers SET state = 'expired', ended_at = now(), ended_by = 'expiry' WHERE state = 'open' AND expires_at <= now()});
    $dbh->do(q{UPDATE identity.domain_requests SET state = 'expired', ended_at = now(), ended_by = 'expiry' WHERE state = 'open' AND expires_at <= now()});
    sweep($x);
    return 1;
}

# a transaction on the domains store's handle; the code gets the domain's row locked (undef when there is none)
sub _locked ($x, $d, $code) {
    my $dbh = _dbh($x);
    my $begun = $dbh->{AutoCommit} ? $dbh->begin_work : 0;
    my @r = eval {
        $dbh->selectrow_array('SELECT 1 FROM identity.domains WHERE domain = ? FOR UPDATE', undef, $d);
        my $row = $x->{store}->get($d);
        my @out = $code->($row);
        $dbh->commit if $begun;
        @out;
    };
    if (my $e = $@) { eval { $dbh->rollback } if $begun; die $e }
    return wantarray ? @r : $r[0];
}

sub _gone ($row) { return Hearth::Domains::Store::gone_state($row->{state}) }
sub in_pool ($x, $row) {
    return 0 unless $row && !$row->{base} && !defined $row->{account_id} && !_gone($row);
    return _settings($x)->{pool} eq 'unassigned' ? 1 : 0;
}
sub _mine ($me, $row) { return $row && defined $row->{account_id} && $row->{account_id} == $me->{account_id} ? 1 : 0 }

# the open lease of a domain, with its clock: state (active | grace | expired), grace_until, days_left (epochs beside)
my $LEASE_COLS = q{l.*, floor(extract(epoch FROM l.expires_at))::bigint AS expires_epoch, floor(extract(epoch FROM now()))::bigint AS now_epoch};
sub _open_lease ($x, $d) { return _clock($x, _dbh($x)->selectrow_hashref(qq{SELECT $LEASE_COLS FROM identity.domain_leases l WHERE l.domain = ? AND l.ended_at IS NULL}, undef, $d)) }
sub _clock ($x, $l) {
    return undef unless $l;
    my $g = _settings($x)->{lease_grace_days} * 86400;
    my ($exp, $now) = ($l->{expires_epoch}, $l->{now_epoch} // time);
    $l->{lease_state} = !defined $exp || $now < $exp ? 'active' : $now < $exp + $g ? 'grace' : 'expired';
    $l->{grace_until_epoch} = defined $exp ? $exp + $g : undef;
    $l->{days_left} = defined $exp ? int(($exp - $now) / 86400) : undef;
    return $l;
}
sub _open_offer ($x, $d) { return _dbh($x)->selectrow_hashref(q{SELECT * FROM identity.domain_offers WHERE domain = ? AND state = 'open' AND expires_at > now()}, undef, $d) }

# what is in the way of a domain changing hands: an account whose own address is at it (its mail would follow the domain)
sub _accounts_at_refusal ($x, $d) {
    my @a = $x->{store}->accounts_at($d);
    _x(409, "$d cannot change hands: " . join(', ', @a) . ' ' . (@a == 1 ? 'has its address' : 'have their addresses') . ' at it (an administrator moves or removes ' . (@a == 1 ? 'that account' : 'those accounts') . ' first)') if @a;
    return 1;
}

# ---- the one move of a domain from a holder (or none) to another (or none) ----------------------------------------------
# inside the caller's transaction, the row locked: the old holder's alias rows at the domain go (they were its addresses),
# Manage::assign moves the holder and the catch-all (and audits domain.assigned), the lease ends and a new one begins --
#   term => N        a new lease of N years from now (a lease from the pool, a request the administrators approve)
#   carry => 1       the lease handed on as it stands: the same expires_at and term (an offer, an approved request);
#                    a domain an administrator assigned with no lease goes on with no end
# -- open offers void; an open request of the new holder is approved by this; the others now go to the new holder
sub _move ($x, $row, $to, %o) {
    require Hearth::Domains::Manage;
    my $d = $row->{domain};
    my $dbh = _dbh($x);
    my $from_id = $row->{account_id};
    _accounts_at_refusal($x, $d);
    my $old = $dbh->selectrow_hashref(q{SELECT * FROM identity.domain_leases WHERE domain = ? AND ended_at IS NULL}, undef, $d);
    my $aliases = 0;
    $aliases = $dbh->do(q{DELETE FROM identity.aliases WHERE account_id = ? AND lower(address) LIKE '%@' || ? AND lower(address) <> '@' || ?}, undef, $from_id, $d, $d) + 0 if defined $from_id;
    my $r = Hearth::Domains::Manage::assign($x, $d, $to ? $to->{email} : undef);
    $dbh->do(q{UPDATE identity.domain_leases SET ended_at = now(), ended_why = ? WHERE domain = ? AND ended_at IS NULL}, undef, $o{ended_why} // 'reassigned', $d);
    if ($to) {
        if ($o{carry}) {
            $dbh->do(q{INSERT INTO identity.domain_leases (domain, domain_uuid, account_id, how, by_who, term_years, expires_at) VALUES (?, ?::uuid, ?, ?, ?, ?, ?)},
                     undef, $d, $row->{uuid}, $to->{account_id}, $o{how} // 'offer', $x->{by} // '', ($old ? $old->{term_years} : undef), ($old ? $old->{expires_at} : undef));    # the reminder is the new holder's to get
        } else {
            my $years = $o{term} // 1;
            $dbh->do(q{INSERT INTO identity.domain_leases (domain, domain_uuid, account_id, how, by_who, term_years, expires_at) VALUES (?, ?::uuid, ?, ?, ?, ?, now() + make_interval(years => ?::int))},
                     undef, $d, $row->{uuid}, $to->{account_id}, $o{how} // 'lease', $x->{by} // '', $years, $years);
        }
    }
    $dbh->do(q{UPDATE identity.domain_offers SET state = 'void', ended_at = now(), ended_by = ? WHERE domain = ? AND state = 'open'}, undef, 'the holder changed', $d);
    $dbh->do(q{UPDATE identity.domain_requests SET state = 'approved', ended_at = now(), ended_by = ? WHERE domain = ? AND state = 'open' AND account_id = ?}, undef, $x->{by} // '', $d, $to->{account_id}) if $to;
    $dbh->do(q{UPDATE identity.domain_requests SET holder_id = ? WHERE domain = ? AND state = 'open'}, undef, ($to ? $to->{account_id} : undef), $d);
    return { from => $r->{from}, to => $r->{to}, aliases_removed => $aliases };
}

# ---- mail ---------------------------------------------------------------------------------------------------------------
sub _mail ($x, $to, $subject, $body) {
    return () unless defined $to && length $to;
    my $m = $x->{mailer} or return ();
    my $ok = eval { $m->send(to => $to, subject => $subject, body => $body . "\n\n-- " . _bd($x) . "\n"); 1 };
    return $ok ? ($to) : ();
}
sub _cli_hint () { return 'hearth-cli domains' }
sub _date ($epoch) { return defined $epoch ? POSIX::strftime('%Y-%m-%d', gmtime $epoch) : undef }
sub _what_a_lease_is ($d) { return "The realm registers $d and stays its registrant; your lease is its mail: the catch-all and every address at it." }

# ---- the leases' clock ---------------------------------------------------------------------------------------------------
# the reminder (once, lease_reminder_days before the end; 0 = none) and the end of a lease whose grace is over: the domain
# back to the realm with no holder (mail refused), mailed. Answers lines for the runner's journal.
sub sweep ($x) {
    my $dbh = _dbh($x);
    my $s = _settings($x);
    my @l;
    if ($s->{lease_reminder_days} > 0) {
        my $due = $dbh->selectall_arrayref(q{SELECT l.lease_id, l.domain, a.email, extract(epoch FROM l.expires_at)::bigint AS exp FROM identity.domain_leases l JOIN identity.accounts a USING (account_id)
                                              WHERE l.ended_at IS NULL AND l.reminded_at IS NULL AND l.expires_at IS NOT NULL AND l.expires_at > now()
                                                AND l.expires_at <= now() + make_interval(days => ?::int)}, { Slice => {} }, $s->{lease_reminder_days});
        for my $r (@$due) {
            next unless $dbh->do(q{UPDATE identity.domain_leases SET reminded_at = now() WHERE lease_id = ? AND reminded_at IS NULL}, undef, $r->{lease_id}) > 0;    # once, whichever runs first
            _mail($x, $r->{email}, "Your lease of $r->{domain} runs out on " . _date($r->{exp}),
                  "Your lease of $r->{domain} runs out on " . _date($r->{exp}) . ". To keep it: " . _cli_hint() . " renew $r->{domain} [years]\n"
                  . ($s->{lease_grace_days} ? "After that day it is held for you $s->{lease_grace_days} more days; then it goes back to the realm and mail to it is refused." : 'After that day it goes back to the realm and mail to it is refused.'));
            push @l, "reminded $r->{email} that $r->{domain} runs out on " . _date($r->{exp});
        }
    }
    my $over = $dbh->selectcol_arrayref(q{SELECT domain FROM identity.domain_leases WHERE ended_at IS NULL AND expires_at IS NOT NULL AND expires_at + make_interval(days => ?::int) <= now()}, undef, $s->{lease_grace_days});
    for my $d (@$over) {
        my $r = eval { _locked($x, $d, sub ($row) {
            my $l = _open_lease($x, $d);
            return undef unless $l && $l->{lease_state} eq 'expired' && $row && defined $row->{account_id} && $row->{account_id} == $l->{account_id} && !_gone($row);
            return { email => $row->{owner}, m => _move({ %$x, by => 'the lease ran out', by_id => undef }, $row, undef, ended_why => 'expired') };
        }) };
        if (!$r) { push @l, "$d: the lease is over but could not be ended: " . Hearth::Util::errmsg($@) if $@; next }
        _audit($x, undef, 'domain.lease-expired', domain => $d, from => $r->{email});
        _mail($x, $r->{email}, "Your lease of $d has ended", "Your lease of $d ran out and its grace is over: it went back to the realm, and mail to addresses at it is refused from now on.");
        push @l, "$d: the lease of $r->{email} ran out: back to the realm";
    }
    return @l;
}

# ---- items ----------------------------------------------------------------------------------------------------------------
sub lease_item ($l) {
    return undef unless $l;
    return { how => $l->{how}, leased_at => _iso($l->{leased_at}), term_years => (defined $l->{term_years} ? $l->{term_years} + 0 : undef), expires_at => _iso($l->{expires_at}),
             state => $l->{lease_state}, grace_until => _iso($l->{grace_until_epoch}), days_left => $l->{days_left}, renewed_at => _iso($l->{renewed_at}), price_cents => ($l->{price_cents} // 0) + 0 };
}
# what an offer hands on: the lease as it stands (the realm's own offer: a new term of term_years)
sub offer_item ($x, $o, $me = undef) {
    my %e = map { $_ => _email_of($x, $o->{$_}) } qw(from_account to_account);
    my $dir = !$me ? undef : (defined $o->{to_account} && $o->{to_account} == $me->{account_id}) ? 'incoming' : 'outgoing';
    my $l = defined $o->{from_account} ? _open_lease($x, $o->{domain}) : undef;
    return { offer_id => $o->{offer_id} + 0, domain => $o->{domain}, from => $e{from_account}, from_realm => (defined $o->{from_account} ? JSON::PP::false : JSON::PP::true), to => $e{to_account},
             state => $o->{state}, note => $o->{note} // '', created_at => _iso($o->{created_at}), expires_at => _iso($o->{expires_at}), ended_at => _iso($o->{ended_at}),
             lease => (defined $o->{from_account} ? { carried => JSON::PP::true, expires_at => ($l ? _iso($l->{expires_at}) : undef), days_left => ($l ? $l->{days_left} : undef), term_years => ($l && defined $l->{term_years} ? $l->{term_years} + 0 : undef) }
                                                  : { carried => JSON::PP::false, term_years => ($o->{term_years} // 1) + 0 }),
             (defined $dir ? (direction => $dir) : ()) };
}
# a request as the asker sees it names no holder (the holder's address is the holder's); the holder and an administrator see it all
sub request_item ($x, $r, $me = undef) {
    my $mine = $me && $r->{account_id} == $me->{account_id} ? 1 : 0;
    my $holder = _email_of($x, $r->{holder_id});
    my $dir = !$me ? undef : $mine ? 'outgoing' : 'incoming';
    my $l = defined $r->{holder_id} ? _open_lease($x, $r->{domain}) : undef;
    return { request_id => $r->{request_id} + 0, domain => $r->{domain}, from => _email_of($x, $r->{account_id}),
             to => (defined $r->{holder_id} ? ($mine ? 'the holder' : $holder) : 'the administrators'),
             state => $r->{state}, message => $r->{message} // '', created_at => _iso($r->{created_at}), expires_at => _iso($r->{expires_at}), ended_at => _iso($r->{ended_at}),
             lease => (defined $r->{holder_id} ? { carried => JSON::PP::true, expires_at => ($l ? _iso($l->{expires_at}) : undef), days_left => ($l ? $l->{days_left} : undef) }
                                              : { carried => JSON::PP::false, term_years => ($r->{term_years} // 1) + 0 }),
             (defined $dir ? (direction => $dir) : ()) };
}
sub domain_item ($x, $row, $me) {
    require Hearth::Domains::Check;
    my $i = Hearth::Domains::Check::item($row);
    my $o = _open_offer($x, $row->{domain});
    my $n = scalar(@{ _dbh($x)->selectcol_arrayref(q{SELECT request_id FROM identity.domain_requests WHERE domain = ? AND state = 'open' AND expires_at > now()}, undef, $row->{domain}) });
    my $l = _open_lease($x, $row->{domain});
    return { domain => $row->{domain}, kind => 'leased', removable => JSON::PP::true, uuid => $row->{uuid}, state => $row->{state}, level => $i->{level}, headline => $i->{headline},
             glue => { ok => $i->{glue}{ok} }, lease => lease_item($l), lease_state => ($l ? $l->{lease_state} : 'active'),
             offer => ($o ? offer_item($x, $o, $me) : undef), open_requests => $n + 0 };
}
sub personal_item ($x, $me) {
    my $p = personal_domain($x, $me);
    return undef unless defined $p;
    return { domain => $p, kind => 'personal', removable => JSON::PP::false, uuid => undef, state => 'active', level => 'ok', headline => 'your personal domain: every address at it is yours, for as long as the account is',
             glue => undef, lease => undef, lease_state => 'active', offer => undef, open_requests => 0 };
}

# ---- what an account sees ----------------------------------------------------------------------------------------------
sub list ($x, $me) {
    need_tables($x); expire($x);
    my @rows = grep { !_gone($_) } $x->{store}->list(account_id => $me->{account_id});
    my $p = personal_item($x, $me);
    my @items = ((defined $p ? ($p) : ()), map { domain_item($x, $_, $me) } @rows);
    return { personal_domain => (defined $p ? $p->{domain} : undef), items => \@items, total => scalar @items };
}

sub status ($x, $me, $domain) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    my $p = personal_domain($x, $me);
    return personal_item($x, $me) if defined $p && $d eq $p;
    my $row = Hearth::Util::valid_domain($d) ? $x->{store}->get($d) : undef;
    _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
    _x(404, "$d is the realm's base domain: it is leased to no account") if $row->{base};
    if (_mine($me, $row)) {
        my $i = domain_item($x, $row, $me);
        my $l = $i->{lease};
        my $said = !$l || !defined $l->{expires_at} ? "You lease $d with no end (an administrator assigned it)."
                 : $l->{state} eq 'grace' ? "Your lease of $d ran out on " . substr($l->{expires_at}, 0, 10) . ": it is held for you until " . substr($l->{grace_until}, 0, 10) . ' -- ' . _cli_hint() . " renew $d keeps it."
                 : "You lease $d until " . substr($l->{expires_at}, 0, 10) . " ($l->{days_left} days).";
        return { %$i, yours => JSON::PP::true, available => JSON::PP::false, said => $said };
    }
    my ($asked) = _dbh($x)->selectrow_array(q{SELECT request_id FROM identity.domain_requests WHERE domain = ? AND account_id = ? AND state = 'open' AND expires_at > now()}, undef, $d, $me->{account_id});
    my $o = _open_offer($x, $d);
    my $offered = $o && $o->{to_account} == $me->{account_id} ? offer_item($x, $o, $me) : undef;
    my $pool = in_pool($x, $row);
    my $said = $pool ? "$d is free to lease: " . _cli_hint() . " lease $d [--years N]."
             : defined $row->{account_id} ? "$d is leased to another account: " . _cli_hint() . " request ask $d asks its holder for the lease."
             : "$d is leased to nobody and is not in the realm's pool: " . _cli_hint() . " request ask $d asks the administrators for a lease.";
    $said = "$d is offered to you: " . _cli_hint() . " offer accept $d takes the lease." if $offered;
    return { domain => $d, kind => 'leased', yours => JSON::PP::false, available => ($pool ? JSON::PP::true : JSON::PP::false), held => (defined $row->{account_id} ? JSON::PP::true : JSON::PP::false),
             state => $row->{state}, requested => ($asked ? JSON::PP::true : JSON::PP::false), offer => $offered, said => $said };
}

# ---- the search: a limited regex over the pool and the account's leases ---------------------------------------------------------
# The grammar is a small, safe part of a regex: literal letters, digits and '-', '\.' '\-' '\d', '.', classes [a-z0-9.-]
# (with ^ and ranges), groups ( | ) with no quantifier after them, anchors ^ $, and the quantifiers ? * + {n} {n,} {n,m}
# (m <= 63) after one character or class -- at most REGEX_QUANTIFIERS of them. No backreferences, no (?...) of any kind,
# no lazy or possessive forms, no group under a quantifier: what makes a regex take exponential time cannot be written,
# and the matching itself stops after SEARCH_BUDGET seconds (Perl delivers an alarm only between ops, never inside one
# match, so the bound is the grammar and the clock between names, not a signal).
sub search_regex ($text) {
    my $re = lc($text // '');
    $re =~ s/^\s+|\s+$//g;
    _x(400, 'give a pattern to search for (a regex: letters, digits, . - ^ $ | ( ) [ ] ? * + {n,m})') unless length $re;
    _x(400, 'the pattern is at most ' . REGEX_MAX . ' characters') if length $re > REGEX_MAX;
    my ($q, $depth, $prev) = (0, 0, '');     # prev: what the last token was (atom | group | quant | open | alt | anchor | '')
    my $i = 0; my $n = length $re;
    my $bad = sub ($w) { _x(400, "the pattern cannot be used: $w") };
    while ($i < $n) {
        my $ch = substr($re, $i, 1);
        if ($ch =~ /[a-z0-9\-]/) { $prev = 'atom'; $i++; next }
        if ($ch eq '.') { $prev = 'atom'; $i++; next }
        if ($ch eq '\\') {
            my $nx = substr($re, $i + 1, 1);
            $bad->('a backslash goes only before . - or d (\. \- \d)') unless length $nx && $nx =~ /^[.\-d]$/;
            $prev = 'atom'; $i += 2; next;
        }
        if ($ch eq '[') {
            my $j = $i + 1;
            $j++ if substr($re, $j, 1) eq '^';
            my $start = $j;
            while ($j < $n && substr($re, $j, 1) ne ']') { $bad->('a class holds letters, digits, . and - (and ranges a-z)') unless substr($re, $j, 1) =~ /[a-z0-9.\-]/; $j++ }
            $bad->('a [ is not closed') if $j >= $n;
            $bad->('an empty class []') if $j == $start;
            $prev = 'atom'; $i = $j + 1; next;
        }
        if ($ch eq '(') { $bad->('(? constructs are not allowed') if substr($re, $i + 1, 1) eq '?'; $depth++; $bad->('groups nest at most 3 deep') if $depth > 3; $prev = 'open'; $i++; next }
        if ($ch eq ')') { $bad->('a ) with no (') unless $depth; $depth--; $prev = 'group'; $i++; next }
        if ($ch eq '|') { $prev = 'alt'; $i++; next }
        if ($ch eq '^' || $ch eq '$') { $prev = 'anchor'; $i++; next }
        if ($ch =~ /[?*+{]/) {
            $bad->('a quantifier after a group is not allowed (it is what makes a pattern slow): repeat a character or a class') if $prev eq 'group';
            $bad->('a quantifier goes after a character or a class (no lazy, possessive or doubled quantifiers)') unless $prev eq 'atom';
            if ($ch eq '{') {
                my ($m) = substr($re, $i) =~ /^(\{(\d{1,2})(?:,(\d{0,2}))?\})/ or $bad->('a {n}, {n,} or {n,m} with numbers up to 63');
                my ($a, $b) = substr($re, $i) =~ /^\{(\d+)(?:,(\d*))?\}/;
                $bad->('a {n}, {n,} or {n,m} with numbers up to 63, n <= m') if $a > 63 || (defined $b && length $b && ($b > 63 || $b < $a));
                $i += length $m;
            } else { $i++ }
            $q++;
            $bad->('at most ' . REGEX_QUANTIFIERS . ' quantifiers (? * + {n,m})') if $q > REGEX_QUANTIFIERS;
            $prev = 'quant'; next;
        }
        $bad->("'$ch' is not part of the patterns a search takes (letters, digits, . - ^ \$ | ( ) [ ] ? * + {n,m})");
    }
    $bad->('a ( is not closed') if $depth;
    my $qr = eval { qr/$re/ } or $bad->(Hearth::Util::errmsg($@));
    return ($qr, $re);
}

sub search ($x, $me, $text) {
    need_tables($x);
    my ($qr, $re) = search_regex($text);
    my $pool_on = _settings($x)->{pool} eq 'unassigned';
    my @cand;
    my $p = personal_domain($x, $me);
    push @cand, { domain => $p, yours => 1, available => 0, kind => 'personal' } if defined $p;
    for my $r ($x->{store}->list) {
        next if _gone($r) || $r->{base};
        if (_mine($me, $r)) { push @cand, { domain => $r->{domain}, yours => 1, available => 0, kind => 'leased' } }
        elsif ($pool_on && !defined $r->{account_id}) { push @cand, { domain => $r->{domain}, yours => 0, available => 1, kind => 'pool' } }
    }
    my $t0 = Time::HiRes::time();
    my (@hit, $stopped);
    for my $c (@cand) {
        if (Time::HiRes::time() - $t0 > SEARCH_BUDGET) { $stopped = 1; last }
        next unless $c->{domain} =~ $qr;
        push @hit, { domain => $c->{domain}, kind => $c->{kind}, yours => ($c->{yours} ? JSON::PP::true : JSON::PP::false), available => ($c->{available} ? JSON::PP::true : JSON::PP::false) };
        if (@hit >= SEARCH_MAX) { $stopped = 1; last }
    }
    return { pattern => $re, pool => ($pool_on ? 'unassigned' : 'none'), items => \@hit, total => scalar @hit, truncated => ($stopped ? JSON::PP::true : JSON::PP::false) };
}

# ---- lease, renew, remove ----------------------------------------------------------------------------------------------------

sub _standing_refusal ($x, $me) {
    my $a = $x->{identity}->find($me->{email}) // {};
    _x(403, 'the account is not in good standing: it cannot lease domains now') if defined $a->{standing} && $a->{standing} ne 'good';
    return 1;
}
sub _personal_refusal ($x, $me, $d) {
    my $p = personal_domain($x, $me);
    _x(409, "$d is your personal domain: it is yours for as long as the account is, and cannot be removed, given, renewed or requested") if defined $p && $d eq $p;
    return 1;
}

sub lease ($x, $me, $domain, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    _x(400, "'$d' is not a domain name") unless Hearth::Util::valid_domain($d) && $d =~ /\./;
    _personal_refusal($x, $me, $d);
    my $years = _years($x, $o{years});
    _standing_refusal($x, $me);
    my $s = _settings($x);
    my $r = _locked($x, $d, sub ($row) {
        if (!$row || _gone($row)) {
            require Hearth::Domains::Policy;
            my ($may) = Hearth::Domains::Policy::may_register($x->{store}, $me, undef, candidates => $x->{candidates});
            _x(409, "$d is not one of the realm's domains: the realm registering a new domain for a lease is not built yet (domains check says whether it could)") if $may;
            _x(404, "$d is not one of the realm's domains");
        }
        _x(409, "$d is the realm's base domain: it is leased to no account") if $row->{base};
        _x(409, "you lease $d already (domains renew extends it)") if _mine($me, $row);
        _x(409, "$d is leased to another account: " . _cli_hint() . " request ask $d asks its holder for the lease") if defined $row->{account_id};
        _x(403, "the realm leases no domains from its pool (the pool is off): " . _cli_hint() . " request ask $d asks the administrators for a lease") unless $s->{pool} eq 'unassigned';
        my ($held) = _dbh($x)->selectrow_array(q{SELECT count(*) FROM identity.domains WHERE account_id = ? AND state NOT IN ('removing', 'removed')}, undef, $me->{account_id});
        _x(409, "you lease $held domain" . ($held == 1 ? '' : 's') . " already: the realm lets an account lease at most $s->{max_leases}") if $held >= $s->{max_leases};
        my $o = _open_offer($x, $d);
        _x(409, "$d is offered to another account right now: it cannot be leased until that offer ends") if $o && $o->{to_account} != $me->{account_id};
        return _move($x, $row, $me, how => 'lease', term => $years, ended_why => 'reassigned');
    });
    my $l = _open_lease($x, $d);
    _audit($x, $me->{account_id}, 'domain.leased', domain => $d, years => $years);
    my $until = _date($l->{expires_epoch});
    my @mailed = _mail($x, $me->{email}, "You lease $d until $until", "You lease $d for $years year" . ($years == 1 ? '' : 's') . ", until $until. Mail to any address at it now comes to $me->{email} (its catch-all).\n"
                       . _what_a_lease_is($d) . "\nIt is free for now. To extend it: " . _cli_hint() . " renew $d [years]. To let it go: " . _cli_hint() . " remove $d --confirm $d");
    return { domain => $d, holder => $me->{email}, lease => lease_item($l), said => "You lease $d until $until: mail to any address at it comes to you.", mailed => \@mailed, aliases_removed => $r->{aliases_removed} };
}

# extend the lease from where it ends (free for now): at most lease_max_years ahead of today, and never past MAX_TERM
sub renew ($x, $me, $domain, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    _personal_refusal($x, $me, $d);
    my $years = _years($x, $o{years});
    my $max = _settings($x)->{lease_max_years};
    my $l = _locked($x, $d, sub ($row) {
        _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
        _x(403, "you do not lease $d") unless _mine($me, $row);
        my $l = _open_lease($x, $d);
        _x(409, "you lease $d with no end (an administrator assigned it): there is nothing to renew") unless $l && defined $l->{expires_at};
        my ($ok) = _dbh($x)->selectrow_array(q{SELECT (expires_at + make_interval(years => ?::int)) <= now() + make_interval(years => ?::int) FROM identity.domain_leases WHERE lease_id = ?}, undef, $years, $max, $l->{lease_id});
        _x(409, "a lease runs at most $max year" . ($max == 1 ? '' : 's') . " ahead of today: $d runs until " . _date($l->{expires_epoch}) . ", so $years more would be too far") unless $ok;
        _dbh($x)->do(q{UPDATE identity.domain_leases SET expires_at = expires_at + make_interval(years => ?::int), term_years = coalesce(term_years, 0) + ?, renewed_at = now(), reminded_at = NULL WHERE lease_id = ?}, undef, $years, $years, $l->{lease_id});
        return _open_lease($x, $d);
    });
    my $until = _date($l->{expires_epoch});
    _audit($x, $me->{account_id}, 'domain.renewed', domain => $d, years => $years, until => $until);
    my @mailed = _mail($x, $me->{email}, "Your lease of $d runs until $until", "You renewed your lease of $d by $years year" . ($years == 1 ? '' : 's') . ": it runs until $until. Free for now.");
    return { domain => $d, holder => $me->{email}, lease => lease_item($l), said => "Your lease of $d runs until $until now.", mailed => \@mailed };
}

sub remove ($x, $me, $domain, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    _personal_refusal($x, $me, $d);
    my $typed = _norm($o{confirm});
    _x(400, "type the domain's name, $d, in confirm to end the lease") unless length $typed && $typed eq $d;
    my $r = _locked($x, $d, sub ($row) {
        _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
        _x(403, "you do not lease $d") unless _mine($me, $row);
        return _move($x, $row, undef, ended_why => 'removed');
    });
    _audit($x, $me->{account_id}, 'domain.released', domain => $d, aliases_removed => $r->{aliases_removed});
    my @mailed = _mail($x, $me->{email}, "Your lease of $d has ended", "You ended your lease of $d. Mail to addresses at it is refused from now on (\"Nobody receives mail at $d here\").");
    return { domain => $d, said => "Your lease of $d has ended: it went back to the realm, and mail to addresses at it is refused from now on.", aliases_removed => $r->{aliases_removed}, mailed => \@mailed };
}

# ---- offers: a lease handed on ---------------------------------------------------------------------------------------------

sub _note ($t) { my $n = $t // ''; $n =~ s/[\r\n\t]+/ /g; $n =~ s/^\s+|\s+$//g; _x(400, 'the note is at most 500 characters') if length $n > 500; return $n }

# F1 (the 2026-12-30 review): a request or an offer mails someone, so an account makes at most max_new_per_day of them in
# any 24 hours (both kinds together), and asks again for a domain -- or offers it again to the same account -- only once
# request_days / offer_days have passed since its last one was withdrawn or declined
sub _new_today ($x, $me) {
    my ($n) = _dbh($x)->selectrow_array(q{SELECT (SELECT count(*) FROM identity.domain_requests WHERE account_id = ? AND created_at > now() - interval '1 day')
                                               + (SELECT count(*) FROM identity.domain_offers WHERE from_account = ? AND created_at > now() - interval '1 day')}, undef, $me->{account_id}, $me->{account_id});
    return $n + 0;
}
sub _daily_refusal ($x, $me) {
    my $max = _settings($x)->{max_new_per_day};
    my $n = _new_today($x, $me);
    _x(429, "you made $n requests and offers of leases in the last day: the realm allows $max a day (try again tomorrow)") if $n >= $max;
    return 1;
}
sub _again_refusal ($x, $what, $d, $sql, @bind) {
    my ($until) = _dbh($x)->selectrow_array($sql, undef, @bind);
    _x(429, "your last $what for $d was withdrawn or declined: it may be made again from " . _iso($until)) if defined $until;
    return 1;
}

sub _offer ($x, $row, $from, $to, %o) {
    my $d = $row->{domain};
    my $s = _settings($x);
    _x(409, "an offer of $d is open already (to " . (_email_of($x, $_->{to_account}) // '?') . "): withdraw it first") for grep { $_ } _open_offer($x, $d);
    my ($id) = _dbh($x)->selectrow_array(q{INSERT INTO identity.domain_offers (domain, from_account, to_account, note, by_who, term_years, expires_at) VALUES (?, ?, ?, ?, ?, ?, now() + make_interval(days => ?::int)) RETURNING offer_id},
                                          undef, $d, ($from ? $from->{account_id} : undef), $to->{account_id}, $o{note} // '', $x->{by} // '', $o{term_years}, $s->{offer_days});
    return _dbh($x)->selectrow_hashref('SELECT * FROM identity.domain_offers WHERE offer_id = ?', undef, $id);
}

sub give ($x, $me, $domain, $to_text, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    _personal_refusal($x, $me, $d);
    my $note = _note($o{note});
    # an unknown address and an account that is not active answer alike: the answer never says which addresses are accounts
    my $to = eval { _account($x, $to_text) };
    _x(400, 'name the account by its address') unless length _norm($to_text);
    _x(400, 'you cannot offer a lease to yourself') if $to && $to->{account_id} == $me->{account_id};
    _x(400, 'the lease cannot be offered to that address') unless $to && ($to->{status} // '') eq 'active';
    my $s = _settings($x);
    my $offer = _locked($x, $d, sub ($row) {
        _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
        _x(403, "you do not lease $d") unless _mine($me, $row);
        _accounts_at_refusal($x, $d);
        _daily_refusal($x, $me);
        _again_refusal($x, 'offer of it to that account', $d, q{SELECT ended_at + make_interval(days => ?::int) FROM identity.domain_offers WHERE domain = ? AND from_account = ? AND to_account = ? AND state IN ('withdrawn', 'declined')
                                                                  AND ended_at > now() - make_interval(days => ?::int) ORDER BY ended_at DESC LIMIT 1}, $s->{offer_days}, $d, $me->{account_id}, $to->{account_id}, $s->{offer_days});
        return _offer($x, $row, $me, $to, note => $note);
    });
    _audit($x, $me->{account_id}, 'domain.offered', domain => $d, to => $to->{email}, offer_id => $offer->{offer_id} + 0);
    my $until = _iso($offer->{expires_at});
    my $l = _open_lease($x, $d);
    my $runs = $l && defined $l->{expires_epoch} ? 'until ' . _date($l->{expires_epoch}) : 'with no end';
    my @mailed = (_mail($x, $to->{email}, "$me->{email} offers you the lease of $d", "$me->{email} offers you their lease of $d (it runs $runs)." . (length $note ? "\nTheir note: $note" : '') . "\n" . _what_a_lease_is($d)
                        . "\n\nIt stays theirs until you accept. The offer runs until $until.\nAccept: " . _cli_hint() . " offer accept $d\nDecline: " . _cli_hint() . " offer decline $d"),
                  _mail($x, $me->{email}, "You offered the lease of $d to $to->{email}", "You offered your lease of $d to $to->{email}. It stays yours until they accept (the offer runs until $until).\nWithdraw it: " . _cli_hint() . " offer withdraw $d"));
    return { %{ offer_item($x, $offer, $me) }, said => "The lease of $d is offered to $to->{email} until $until: it stays yours until they accept.", mailed => \@mailed };
}

sub offer_answer ($x, $me, $domain, $answer) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    _x(400, 'the answer is accept or decline') unless ($answer // '') =~ /^(?:accept|decline)$/;
    my ($offer, $moved, $void) = _locked($x, $d, sub ($row) {
        my $o = _open_offer($x, $d);
        _x(404, "no open offer of $d to you") unless $o && $o->{to_account} == $me->{account_id};
        if ($answer eq 'decline') {
            _dbh($x)->do(q{UPDATE identity.domain_offers SET state = 'declined', ended_at = now(), ended_by = ? WHERE offer_id = ?}, undef, $me->{email}, $o->{offer_id});
            return ($o, undef);
        }
        _x(404, "$d is not one of the realm's domains any more") unless $row && !_gone($row);
        my $holder_now = $row->{account_id};
        if ((defined $o->{from_account} ? $o->{from_account} : -1) != (defined $holder_now ? $holder_now : -1)) {
            # the offer is void (committed: the step itself does nothing else), then refused
            _dbh($x)->do(q{UPDATE identity.domain_offers SET state = 'void', ended_at = now(), ended_by = 'the holder changed' WHERE offer_id = ?}, undef, $o->{offer_id});
            return ($o, undef, 1);
        }
        _standing_refusal($x, $me);
        my $m = defined $o->{from_account} ? _move($x, $row, $me, how => 'offer', carry => 1, ended_why => 'given')
                                           : _move($x, $row, $me, how => 'admin', term => ($o->{term_years} // 1), ended_why => 'given');
        _dbh($x)->do(q{UPDATE identity.domain_offers SET state = 'accepted', ended_at = now(), ended_by = ? WHERE offer_id = ?}, undef, $me->{email}, $o->{offer_id});
        return ($o, $m);
    });
    _x(409, "the offer no longer holds: the lease of $d changed hands since it was made") if $void;
    my $from = _email_of($x, $offer->{from_account});
    my @mailed;
    if ($answer eq 'accept') {
        my $l = _open_lease($x, $d);
        my $runs = $l && defined $l->{expires_epoch} ? 'until ' . _date($l->{expires_epoch}) : 'with no end';
        _audit($x, $me->{account_id}, 'domain.offer-accepted', domain => $d, from => $from, offer_id => $offer->{offer_id} + 0);
        push @mailed, _mail($x, $me->{email}, "You lease $d", "You accepted the lease of $d" . (defined $from ? " from $from" : '') . "; it runs $runs. Mail to any address at it now comes to you.");
        push @mailed, defined $from ? _mail($x, $from, "$me->{email} accepted the lease of $d", "$me->{email} accepted your offer: they lease $d now, and mail to addresses at it goes to them.") : ();
        return { domain => $d, state => 'accepted', holder => $me->{email}, lease => lease_item($l), said => "You lease $d now ($runs): mail to any address at it comes to you.", mailed => \@mailed };
    }
    _audit($x, $me->{account_id}, 'domain.offer-declined', domain => $d, from => $from, offer_id => $offer->{offer_id} + 0);
    push @mailed, defined $from ? _mail($x, $from, "$me->{email} declined the lease of $d", "$me->{email} declined your offer of $d: you still lease it.") : map { _mail($x, $_, "$me->{email} declined $d", "$me->{email} declined the realm's offer of a lease of $d: it stays with no holder.") } _admins($x);
    return { domain => $d, state => 'declined', said => "You declined the lease of $d.", mailed => \@mailed };
}

sub offer_withdraw ($x, $me, $domain) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    my $o = _locked($x, $d, sub ($row) {
        my $o = _open_offer($x, $d);
        _x(404, "no open offer of $d from you") unless $o && defined $o->{from_account} && $o->{from_account} == $me->{account_id};
        _dbh($x)->do(q{UPDATE identity.domain_offers SET state = 'withdrawn', ended_at = now(), ended_by = ? WHERE offer_id = ?}, undef, $me->{email}, $o->{offer_id});
        return $o;
    });
    my $to = _email_of($x, $o->{to_account});
    _audit($x, $me->{account_id}, 'domain.offer-withdrawn', domain => $d, to => $to, offer_id => $o->{offer_id} + 0);
    my @mailed = _mail($x, $to, "The offer of $d was withdrawn", "$me->{email} withdrew the offer of the lease of $d.");
    return { domain => $d, state => 'withdrawn', said => "The offer of $d to $to is withdrawn: you still lease $d.", mailed => \@mailed };
}

sub offers ($x, $me, %o) {
    need_tables($x); expire($x);
    my $rows = _dbh($x)->selectall_arrayref(q{SELECT * FROM identity.domain_offers WHERE (to_account = ? OR from_account = ?)} . ($o{all} ? '' : q{ AND state = 'open'}) . q{ ORDER BY created_at DESC, offer_id DESC LIMIT 500},
                                            { Slice => {} }, $me->{account_id}, $me->{account_id});
    my @items = map { offer_item($x, $_, $me) } @$rows;
    return { items => \@items, total => scalar @items };
}

# ---- requests ----------------------------------------------------------------------------------------------------------------

sub request ($x, $me, $domain, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    _personal_refusal($x, $me, $d);
    my $msg = _note($o{message});
    my $years = _years($x, $o{years});
    _standing_refusal($x, $me);
    my $s = _settings($x);
    my $req = _locked($x, $d, sub ($row) {
        _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
        _x(409, "$d is the realm's base domain: it is leased to no account") if $row->{base};
        _x(409, "you lease $d already") if _mine($me, $row);
        _x(409, "$d is free to lease: " . _cli_hint() . " lease $d") if in_pool($x, $row);
        my ($open) = _dbh($x)->selectrow_array(q{SELECT count(*) FROM identity.domain_requests WHERE account_id = ? AND state = 'open'}, undef, $me->{account_id});
        _x(409, "you have $open open request" . ($open == 1 ? '' : 's') . ": the realm allows $s->{max_open_requests} at a time (withdraw one, or wait for an answer)") if $open >= $s->{max_open_requests};
        my ($dup) = _dbh($x)->selectrow_array(q{SELECT request_id FROM identity.domain_requests WHERE account_id = ? AND domain = ? AND state = 'open'}, undef, $me->{account_id}, $d);
        _x(409, "you asked for $d already (request $dup): wait for the answer") if $dup;
        _daily_refusal($x, $me);
        _again_refusal($x, 'request', $d, q{SELECT ended_at + make_interval(days => ?::int) FROM identity.domain_requests WHERE domain = ? AND account_id = ? AND state IN ('withdrawn', 'declined')
                                             AND ended_at > now() - make_interval(days => ?::int) ORDER BY ended_at DESC LIMIT 1}, $s->{request_days}, $d, $me->{account_id}, $s->{request_days});
        my ($id) = _dbh($x)->selectrow_array(q{INSERT INTO identity.domain_requests (domain, account_id, holder_id, message, term_years, expires_at) VALUES (?, ?, ?, ?, ?, now() + make_interval(days => ?::int)) RETURNING request_id},
                                              undef, $d, $me->{account_id}, $row->{account_id}, $msg, $years, $s->{request_days});
        return _dbh($x)->selectrow_hashref('SELECT * FROM identity.domain_requests WHERE request_id = ?', undef, $id);
    });
    _audit($x, $me->{account_id}, 'domain.requested', domain => $d, request_id => $req->{request_id} + 0);
    my $until = _iso($req->{expires_at});
    my $holder = _email_of($x, $req->{holder_id});
    my $body = "$me->{email} asks for the lease of $d." . (length $msg ? "\nTheir message: $msg" : '') . "\n\nThe request runs until $until.";
    # the administrators hear of one account's requests at most ADMIN_MAILS_PER_DAY times a day (this one counted)
    my ($to_admins) = defined $holder ? (0) : _dbh($x)->selectrow_array(q{SELECT count(*) FROM identity.domain_requests WHERE account_id = ? AND holder_id IS NULL AND created_at > now() - interval '1 day'}, undef, $me->{account_id});
    my @told = defined $holder
        ? _mail($x, $holder, "$me->{email} asks for your lease of $d", "$body\nApprove (the lease goes to them at once, with what is left of its term): " . _cli_hint() . " request approve $d $me->{email}\nDecline: " . _cli_hint() . " request decline $d $me->{email}")
        : map { _mail($x, $_, "$me->{email} asks for a lease of $d", "$body\n$d is leased to nobody (asked for $years year" . ($years == 1 ? '' : 's') . "). Answer with: hearth-cli admin domains answer-request $req->{request_id} approve|decline") } ($to_admins <= ADMIN_MAILS_PER_DAY ? _admins($x) : ());
    my @mine = _mail($x, $me->{email}, "You asked for the lease of $d", "Your request for $d went to " . (defined $holder ? 'its holder' : 'the administrators') . ". It runs until $until.\nWithdraw it: " . _cli_hint() . " request withdraw $d");
    # the asker is never told the holder's address: `mailed` names the asker's own, `notified` whether the holder (or the administrators) got theirs
    return { %{ request_item($x, $req, $me) }, said => "Your request for $d went to " . (defined $holder ? 'its holder' : 'the realm\'s administrators') . "; it runs until $until.", mailed => \@mine, notified => (@told ? JSON::PP::true : JSON::PP::false) };
}

sub request_withdraw ($x, $me, $domain) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    my $r = _dbh($x)->selectrow_hashref(q{UPDATE identity.domain_requests SET state = 'withdrawn', ended_at = now(), ended_by = ? WHERE domain = ? AND account_id = ? AND state = 'open' RETURNING *}, undef, $me->{email}, $d, $me->{account_id});
    _x(404, "no open request of yours for $d") unless $r;
    _audit($x, $me->{account_id}, 'domain.request-withdrawn', domain => $d, request_id => $r->{request_id} + 0);
    return { domain => $d, state => 'withdrawn', said => "Your request for $d is withdrawn.", mailed => [] };
}

# the holder answers: approve hands the lease to the asker at once, with what is left of its term (asking was the asker's consent)
sub request_answer ($x, $me, $domain, $answer, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    _x(400, 'the answer is approve or decline') unless ($answer // '') =~ /^(?:approve|decline)$/;
    my ($req, $m) = _locked($x, $d, sub ($row) {
        _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
        _x(403, "you do not lease $d") unless _mine($me, $row);
        my $open = _dbh($x)->selectall_arrayref(q{SELECT r.*, a.email FROM identity.domain_requests r JOIN identity.accounts a USING (account_id) WHERE r.domain = ? AND r.state = 'open' ORDER BY r.created_at}, { Slice => {} }, $d);
        my $who = _norm($o{account});
        my @pick = length $who ? grep { lc $_->{email} eq $who || "$_->{account_id}" eq $who } @$open : @$open;
        _x(404, length $who ? "no open request from $who for $d" : "no open request for $d") unless @pick;
        _x(400, "several accounts ask for $d (" . join(', ', map { $_->{email} } @pick) . '): name the one') if @pick > 1;
        my $r = $pick[0];
        if ($answer eq 'decline') {
            _dbh($x)->do(q{UPDATE identity.domain_requests SET state = 'declined', ended_at = now(), ended_by = ? WHERE request_id = ?}, undef, $me->{email}, $r->{request_id});
            return ($r, undef);
        }
        my $to = $x->{identity}->find($r->{email});
        _x(409, "$r->{email} is not active: it cannot take a lease") unless $to && ($to->{status} // '') eq 'active';
        return ($r, _move($x, $row, $to, how => 'request', carry => 1, ended_why => 'given'));
    });
    my $asker = $req->{email};
    if ($answer eq 'approve') {
        _audit($x, $me->{account_id}, 'domain.request-approved', domain => $d, to => $asker, request_id => $req->{request_id} + 0);
        my $l = _open_lease($x, $d);
        my $runs = $l && defined $l->{expires_epoch} ? 'until ' . _date($l->{expires_epoch}) : 'with no end';
        my @mailed = (_mail($x, $asker, "You lease $d", "Your request was approved: you lease $d now ($runs), and mail to any address at it comes to you."),
                      _mail($x, $me->{email}, "You handed the lease of $d to $asker", "You approved the request of $asker: they lease $d now."));
        return { domain => $d, state => 'approved', holder => $asker, lease => lease_item($l), said => "$asker leases $d now ($runs).", mailed => \@mailed };
    }
    _audit($x, $me->{account_id}, 'domain.request-declined', domain => $d, from => $asker, request_id => $req->{request_id} + 0);
    my @mailed = _mail($x, $asker, "Your request for $d was declined", "The holder of the lease of $d declined your request.");
    return { domain => $d, state => 'declined', said => "You declined the request of $asker for $d.", mailed => \@mailed };
}

sub requests ($x, $me, %o) {
    need_tables($x); expire($x);
    my $rows = _dbh($x)->selectall_arrayref(q{SELECT r.* FROM identity.domain_requests r LEFT JOIN identity.domains d ON d.domain = r.domain
                                               WHERE (r.account_id = ? OR (d.account_id = ? AND r.state = 'open') OR r.holder_id = ?)} . ($o{all} ? '' : q{ AND r.state = 'open'})
                                            . q{ ORDER BY r.created_at DESC, r.request_id DESC LIMIT 500}, { Slice => {} }, ($me->{account_id}) x 3);
    my @items = map { request_item($x, $_, $me) } @$rows;
    return { items => \@items, total => scalar @items };
}

# ---- administrators ---------------------------------------------------------------------------------------------------------

sub admin_give ($x, $domain, $to_text, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    my $note = _note($o{note});
    my $years = _years($x, $o{years});
    my $to = _account($x, $to_text);
    _x(409, "$to->{email} is not active: it cannot take a lease") unless ($to->{status} // '') eq 'active';
    my $offer = _locked($x, $d, sub ($row) {
        _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
        _x(409, "$d is the realm's base domain: it is leased to no account") if $row->{base};
        _x(409, "$d is leased to " . ($row->{owner} // 'an account') . ': only its holder offers the lease on (domain-assign or domains revoke move it without asking)') if defined $row->{account_id};
        _accounts_at_refusal($x, $d);
        return _offer($x, $row, undef, $to, note => $note, term_years => $years);
    });
    _audit($x, $x->{by_id}, 'domain.offered', domain => $d, to => $to->{email}, offer_id => $offer->{offer_id} + 0, from => 'the realm', years => $years);
    my $until = _iso($offer->{expires_at});
    my @mailed = _mail($x, $to->{email}, "You are offered a lease of $d", "The realm's administrators offer you a lease of $d for $years year" . ($years == 1 ? '' : 's') . '.' . (length $note ? "\nTheir note: $note" : '') . "\n" . _what_a_lease_is($d)
                       . "\n\nThe offer runs until $until.\nAccept: " . _cli_hint() . " offer accept $d\nDecline: " . _cli_hint() . " offer decline $d");
    return { %{ offer_item($x, $offer) }, said => "A lease of $d for $years year" . ($years == 1 ? '' : 's') . " is offered to $to->{email} until $until.", mailed => \@mailed };
}

sub admin_revoke ($x, $domain, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    my $typed = _norm($o{confirm});
    _x(400, "type the domain's name, $d, in confirm to end its lease") unless length $typed && $typed eq $d;
    my ($from, $m) = _locked($x, $d, sub ($row) {
        _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
        _x(409, "$d is the realm's base domain: it is leased to no account") if $row->{base};
        if (!defined $row->{account_id}) {          # no holder: what can be revoked is an open offer of the realm's
            my $n = _dbh($x)->do(q{UPDATE identity.domain_offers SET state = 'withdrawn', ended_at = now(), ended_by = ? WHERE domain = ? AND state = 'open'}, undef, $x->{by} // '', $d) + 0;
            _x(409, "$d is leased to nobody and has no open offer: nothing to revoke") unless $n;
            return (undef, undef);
        }
        return ($row->{owner}, _move($x, $row, undef, ended_why => 'revoked'));
    });
    if (!defined $from) {
        _audit($x, $x->{by_id}, 'domain.offer-withdrawn', domain => $d, by_admin => 1);
        return { domain => $d, from => undef, said => "The realm's open offer of $d is withdrawn.", aliases_removed => 0, mailed => [] };
    }
    _audit($x, $x->{by_id}, 'domain.revoked', domain => $d, from => $from, aliases_removed => $m->{aliases_removed});
    my @mailed = _mail($x, $from, "Your lease of $d was ended", "The realm's administrators ended your lease of $d. Mail to addresses at it no longer comes to you" . (defined $o{reason} && length $o{reason} ? ".\nTheir reason: " . _note($o{reason}) : '.'));
    return { domain => $d, from => $from, said => "$from no longer leases $d: it has no holder now, and mail to addresses at it is refused.", aliases_removed => $m->{aliases_removed}, mailed => \@mailed };
}

sub _filters (%o) {
    my (@w, @b);
    if (defined $o{state} && length $o{state}) { push @w, 'x.state = ?'; push @b, $o{state} }
    if (defined $o{domain} && length $o{domain}) { push @w, 'x.domain = ?'; push @b, _norm($o{domain}) }
    return (@w ? ' WHERE ' . join(' AND ', @w) : '', @b);
}
sub admin_offers ($x, %o) {
    need_tables($x); expire($x);
    _x(400, 'state is one of open, accepted, declined, withdrawn, expired, void') if defined $o{state} && length $o{state} && $o{state} !~ /^(?:open|accepted|declined|withdrawn|expired|void)$/;
    my ($w, @b) = _filters(%o);
    my $rows = _dbh($x)->selectall_arrayref("SELECT x.* FROM identity.domain_offers x$w ORDER BY x.created_at DESC, x.offer_id DESC LIMIT 1000", { Slice => {} }, @b);
    my @items = map { offer_item($x, $_) } @$rows;
    return { items => \@items, total => scalar @items };
}
sub admin_requests ($x, %o) {
    need_tables($x); expire($x);
    _x(400, 'state is one of open, approved, declined, withdrawn, expired, void') if defined $o{state} && length $o{state} && $o{state} !~ /^(?:open|approved|declined|withdrawn|expired|void)$/;
    my ($w, @b) = _filters(%o);
    my $rows = _dbh($x)->selectall_arrayref("SELECT x.* FROM identity.domain_requests x$w ORDER BY x.created_at DESC, x.request_id DESC LIMIT 1000", { Slice => {} }, @b);
    my @items = map { request_item($x, $_) } @$rows;
    return { items => \@items, total => scalar @items };
}
# an administrator answers a request for a domain leased to nobody (one with a holder is the holder's to answer): approved,
# a new lease of the term the asker asked for
sub admin_request_answer ($x, $id, $answer) {
    need_tables($x); expire($x);
    _x(400, 'the answer is approve or decline') unless ($answer // '') =~ /^(?:approve|decline)$/;
    _x(404, 'no such request') unless defined $id && "$id" =~ /^\d{1,18}$/;
    my $req0 = _dbh($x)->selectrow_hashref('SELECT r.*, a.email FROM identity.domain_requests r JOIN identity.accounts a USING (account_id) WHERE r.request_id = ?', undef, $id) or _x(404, 'no such request');
    my $d = $req0->{domain};
    my ($req) = _locked($x, $d, sub ($row) {
        my $r = _dbh($x)->selectrow_hashref('SELECT r.*, a.email FROM identity.domain_requests r JOIN identity.accounts a USING (account_id) WHERE r.request_id = ?', undef, $id);
        _x(409, "request $id is $r->{state}: nothing to answer") unless $r->{state} eq 'open';
        _x(404, "$d is not one of the realm's domains any more") unless $row && !_gone($row);
        _x(409, "$d is leased to " . ($row->{owner} // 'an account') . ': its holder answers the request (domains revoke ends that lease first)') if defined $row->{account_id};
        if ($answer eq 'decline') {
            _dbh($x)->do(q{UPDATE identity.domain_requests SET state = 'declined', ended_at = now(), ended_by = ? WHERE request_id = ?}, undef, $x->{by} // '', $id);
            return $r;
        }
        my $to = $x->{identity}->find($r->{email});
        _x(409, "$r->{email} is not active: it cannot take a lease") unless $to && ($to->{status} // '') eq 'active';
        _move($x, $row, $to, how => 'admin', term => ($r->{term_years} // 1), ended_why => 'given');
        return $r;
    });
    _audit($x, $x->{by_id}, $answer eq 'approve' ? 'domain.request-approved' : 'domain.request-declined', domain => $d, to => $req->{email}, request_id => $id + 0, by_admin => 1);
    my $l = $answer eq 'approve' ? _open_lease($x, $d) : undef;
    my @mailed = $answer eq 'approve' ? _mail($x, $req->{email}, "You lease $d", "The realm's administrators approved your request: you lease $d until " . _date($l->{expires_epoch}) . ", and mail to any address at it comes to you.\n" . _what_a_lease_is($d))
                                      : _mail($x, $req->{email}, "Your request for $d was declined", "The realm's administrators declined your request for a lease of $d.");
    return { request_id => $id + 0, domain => $d, state => ($answer eq 'approve' ? 'approved' : 'declined'), holder => ($answer eq 'approve' ? $req->{email} : undef), lease => lease_item($l),
             said => ($answer eq 'approve' ? "$req->{email} leases $d now, until " . _date($l->{expires_epoch}) . '.' : "The request of $req->{email} for $d is declined."), mailed => \@mailed };
}

1;
