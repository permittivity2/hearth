package Hearth::Domains::Account;
use v5.36;
use POSIX ();
use Time::HiRes ();
use Hearth::Util ();
use Hearth::Domains::Store ();

# Domains of an account's own (docs/domains.md "Domains of your own"; schema identity 028): what an ordinary account does
# with the realm's domains -- the API's domains-* abilities for accounts (Hearth::API::AccountDomains) and the
# administrator's offers/requests/revoke come here, so a page later answers the same. The owner of a domain is where it
# always was (identity.domains.account_id) and moves only through Hearth::Domains::Manage::assign, which moves the
# catch-all with it; the tables of identity 028 record how an account came to hold a domain (domain_leases) and what
# waits for an answer (domain_offers, domain_requests).
#
# A context ($x), as Manage's, plus:
#   { store, identity, cfg, by, by_id, via, mailer => Hearth::Mailer | undef, mail_domains => [ the realm's mail domains ],
#     now => epoch (tests) }
#
#   settings($dbh, $cfg)                  { offer_days, request_days, max_open_requests, max_leases, pool, custom => {...} }
#   set_settings($dbh, \%values, by =>)   writes identity.settings (domains.*); `default` for a value clears it
#   list($x, $me)                          { own_domain, items => [...] }   the account's own <local>.<bd> first, then its domains
#   status($x, $me, $domain)               one domain as this account may see it
#   search($x, $me, $regex)                { items, total, truncated }   the pool and the account's own, by a limited regex
#   lease($x, $me, $domain)                the pool's domain becomes the account's (free for now)
#   remove($x, $me, $domain, confirm =>)   the account lets it go: back to the pool, mail to it refused
#   give($x, $me, $domain, $to, note =>)   an offer to another account (the domain stays until accepted)
#   offer_answer($x, $me, $domain, 'accept'|'decline')   offer_withdraw($x, $me, $domain)
#   request($x, $me, $domain, message =>)  request_withdraw($x, $me, $domain)
#   request_answer($x, $me, $domain, 'approve'|'decline', account => $asker)
#   offers($x, $me, all => 0|1)  requests($x, $me, all => 0|1)
#   (administrators) admin_give($x, $domain, $to, note =>)  admin_revoke($x, $domain, confirm =>)
#                    admin_offers($x, %filter)  admin_requests($x, %filter)  admin_request_answer($x, $request_id, $answer)
#
# Every change that moves a domain runs in ONE transaction that first locks the domain's row (SELECT ... FOR UPDATE), then
# checks again what it found: two accepts of one offer, an accept racing a withdrawal, two leases of one pool domain --
# the second finds the row changed and is refused in words. The mails go after the commit (a mail that could not go is
# named in the answer's `mailed`, never undoes the change). Every refusal dies "domains: <words>" with an HTTP status
# hint in front for the API: "409 domains: ..." (Hearth::API::AccountDomains::refused reads it).

use constant TABLES => qw(domain_leases domain_offers domain_requests);
use constant POOLS  => qw(none unassigned);
# name => [ default, min, max ] (pool: one of POOLS)
use constant NUMBERS => { offer_days => [ 14, 1, 365 ], request_days => [ 14, 1, 365 ], max_open_requests => [ 5, 0, 100 ], max_leases => [ 3, 0, 1000 ] };
use constant SETTING_NAMES => qw(offer_days request_days max_open_requests max_leases pool);
use constant DEFAULT_POOL => 'none';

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
    my (%v, %custom, $at, $by);
    for my $k (SETTING_NAMES) {
        my $d = $db{$k};
        my $ok = $k eq 'pool' ? sub ($v) { defined $v && grep { $_ eq $v } POOLS } : sub ($v) { _num_ok($k, $v) };
        if ($d && $ok->($d->{value})) { $v{$k} = $d->{value}; $custom{$k} = 1; ($at, $by) = ($d->{updated_at}, $d->{updated_by}) if !defined $at || $d->{updated_at} gt $at }
        elsif ($ok->($c->{$k})) { $v{$k} = $c->{$k} }
        else { $v{$k} = $k eq 'pool' ? DEFAULT_POOL : NUMBERS->{$k}[0] }
        $v{$k} += 0 unless $k eq 'pool';
    }
    return { %v, custom => \%custom, updated_at => $at, updated_by => $by };
}

# set some of them: a number in range, `pool` none|unassigned, or 'default' (or undef) to clear the realm's value
sub set_settings ($dbh, $vals, %o) {
    my (%set, @bad);
    for my $k (sort keys %$vals) {
        push(@bad, "$k is not a setting (" . join(', ', SETTING_NAMES) . ')'), next unless grep { $_ eq $k } SETTING_NAMES;
        my $v = $vals->{$k};
        if (!defined $v || (!ref $v && lc $v eq 'default')) { $set{$k} = undef; next }
        if ($k eq 'pool') { (!ref $v && grep { $_ eq lc $v } POOLS) ? ($set{$k} = lc $v) : push @bad, 'pool is ' . join(' or ', POOLS) . ' (or default)'; next }
        my $r = NUMBERS->{$k};
        _num_ok($k, $v) ? ($set{$k} = $v + 0) : push @bad, "$k is a whole number from $r->[1] to $r->[2] (or default)";
    }
    die '400 domains: ' . join('; ', @bad) . "\n" if @bad;
    die "400 domains: nothing to change: give one of " . join(', ', SETTING_NAMES) . "\n" unless %set;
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

# the account's own <local>.<domain> (every address at it is the account's): the realm's mail domains decide
sub own_domain ($x, $me) {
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

# the open offers and requests whose time is up become expired (every call does this first: no timer needed)
sub expire ($x) {
    my $dbh = _dbh($x);
    my $n = 0;
    $n += $dbh->do(q{UPDATE identity.domain_offers SET state = 'expired', ended_at = now(), ended_by = 'expiry' WHERE state = 'open' AND expires_at <= now()}) + 0;
    $n += $dbh->do(q{UPDATE identity.domain_requests SET state = 'expired', ended_at = now(), ended_by = 'expiry' WHERE state = 'open' AND expires_at <= now()}) + 0;
    return $n;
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

sub _open_lease ($x, $d) { return _dbh($x)->selectrow_hashref(q{SELECT * FROM identity.domain_leases WHERE domain = ? AND ended_at IS NULL}, undef, $d) }
sub _open_offer ($x, $d) { return _dbh($x)->selectrow_hashref(q{SELECT * FROM identity.domain_offers WHERE domain = ? AND state = 'open' AND expires_at > now()}, undef, $d) }

# what is in the way of a domain changing hands: an account whose own address is at it (its mail would follow the domain)
sub _accounts_at_refusal ($x, $d) {
    my @a = $x->{store}->accounts_at($d);
    _x(409, "$d cannot change hands: " . join(', ', @a) . ' ' . (@a == 1 ? 'has its address' : 'have their addresses') . ' at it (an administrator moves or removes ' . (@a == 1 ? 'that account' : 'those accounts') . ' first)') if @a;
    return 1;
}

# ---- the one move of a domain from an account (or none) to another (or none) ----------------------------------------
# inside the caller's transaction, the row locked: the old holder's alias rows at the domain go (they were its addresses),
# Manage::assign moves the owner and the catch-all (and audits domain.assigned), the holdings are recorded, open offers
# void; an open request of the new owner is approved by this
sub _move ($x, $row, $to, %o) {
    require Hearth::Domains::Manage;
    my $d = $row->{domain};
    my $dbh = _dbh($x);
    my $from_id = $row->{account_id};
    _accounts_at_refusal($x, $d);
    my $aliases = 0;
    $aliases = $dbh->do(q{DELETE FROM identity.aliases WHERE account_id = ? AND lower(address) LIKE '%@' || ? AND lower(address) <> '@' || ?}, undef, $from_id, $d, $d) + 0 if defined $from_id;
    my $r = Hearth::Domains::Manage::assign($x, $d, $to ? $to->{email} : undef);
    $dbh->do(q{UPDATE identity.domain_leases SET ended_at = now(), ended_why = ? WHERE domain = ? AND ended_at IS NULL}, undef, $o{ended_why} // 'reassigned', $d);
    $dbh->do(q{INSERT INTO identity.domain_leases (domain, domain_uuid, account_id, how, by_who) VALUES (?, ?::uuid, ?, ?, ?)}, undef, $d, $row->{uuid}, $to->{account_id}, $o{how} // 'lease', $x->{by} // '') if $to;
    $dbh->do(q{UPDATE identity.domain_offers SET state = 'void', ended_at = now(), ended_by = ? WHERE domain = ? AND state = 'open'}, undef, 'the owner changed', $d);
    $dbh->do(q{UPDATE identity.domain_requests SET state = 'approved', ended_at = now(), ended_by = ? WHERE domain = ? AND state = 'open' AND account_id = ?}, undef, $x->{by} // '', $d, $to->{account_id}) if $to;
    # the open requests of others now go to the new owner (or the administrators)
    $dbh->do(q{UPDATE identity.domain_requests SET owner_id = ? WHERE domain = ? AND state = 'open'}, undef, ($to ? $to->{account_id} : undef), $d);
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

# ---- items ----------------------------------------------------------------------------------------------------------------
sub _lease_item ($l) {
    return undef unless $l;
    return { how => $l->{how}, leased_at => _iso($l->{leased_at}), expires_at => _iso($l->{expires_at}), price_cents => ($l->{price_cents} // 0) + 0 };
}
sub offer_item ($x, $o, $me = undef) {
    my %e = map { $_ => _email_of($x, $o->{$_}) } qw(from_account to_account);
    my $dir = !$me ? undef : (defined $o->{to_account} && $o->{to_account} == $me->{account_id}) ? 'incoming' : 'outgoing';
    return { offer_id => $o->{offer_id} + 0, domain => $o->{domain}, from => $e{from_account}, from_realm => (defined $o->{from_account} ? JSON::PP::false : JSON::PP::true), to => $e{to_account},
             state => $o->{state}, note => $o->{note} // '', created_at => _iso($o->{created_at}), expires_at => _iso($o->{expires_at}), ended_at => _iso($o->{ended_at}),
             (defined $dir ? (direction => $dir) : ()) };
}
# a request as the asker sees it names no owner (the owner's address is the owner's); the owner and an administrator see it all
sub request_item ($x, $r, $me = undef) {
    my $mine = $me && $r->{account_id} == $me->{account_id} ? 1 : 0;
    my $owner = _email_of($x, $r->{owner_id});
    my $dir = !$me ? undef : $mine ? 'outgoing' : 'incoming';
    return { request_id => $r->{request_id} + 0, domain => $r->{domain}, from => _email_of($x, $r->{account_id}),
             to => (defined $r->{owner_id} ? ($mine ? 'the owner' : $owner) : 'the administrators'),
             state => $r->{state}, message => $r->{message} // '', created_at => _iso($r->{created_at}), expires_at => _iso($r->{expires_at}), ended_at => _iso($r->{ended_at}),
             (defined $dir ? (direction => $dir) : ()) };
}
sub domain_item ($x, $row, $me) {
    require Hearth::Domains::Check;
    my $i = Hearth::Domains::Check::item($row);
    my $o = _open_offer($x, $row->{domain});
    my $n = scalar(@{ _dbh($x)->selectcol_arrayref(q{SELECT request_id FROM identity.domain_requests WHERE domain = ? AND state = 'open' AND expires_at > now()}, undef, $row->{domain}) });
    return { domain => $row->{domain}, kind => 'domain', removable => JSON::PP::true, uuid => $row->{uuid}, state => $row->{state}, level => $i->{level}, headline => $i->{headline},
             glue => { ok => $i->{glue}{ok} }, registration => { expires => $i->{registration}{expires}, days_left => $i->{registration}{days_left} },
             lease => _lease_item(_open_lease($x, $row->{domain})), offer => ($o ? offer_item($x, $o, $me) : undef), open_requests => $n + 0 };
}
sub own_item ($x, $me) {
    my $own = own_domain($x, $me);
    return undef unless defined $own;
    return { domain => $own, kind => 'own', removable => JSON::PP::false, uuid => undef, state => 'active', level => 'ok', headline => 'your own domain: every address at it is yours',
             glue => undef, registration => undef, lease => undef, offer => undef, open_requests => 0 };
}

# ---- what an account sees ----------------------------------------------------------------------------------------------
sub list ($x, $me) {
    need_tables($x); expire($x);
    my @rows = grep { !_gone($_) } $x->{store}->list(account_id => $me->{account_id});
    my $own = own_item($x, $me);
    my @items = ((defined $own ? ($own) : ()), map { domain_item($x, $_, $me) } @rows);
    return { own_domain => (defined $own ? $own->{domain} : undef), items => \@items, total => scalar @items };
}

sub status ($x, $me, $domain) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    my $own = own_domain($x, $me);
    return own_item($x, $me) if defined $own && $d eq $own;
    my $row = Hearth::Util::valid_domain($d) ? $x->{store}->get($d) : undef;
    _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
    _x(404, "$d is the realm's own domain: it belongs to no account") if $row->{base};
    return { %{ domain_item($x, $row, $me) }, yours => JSON::PP::true, available => JSON::PP::false } if _mine($me, $row);
    my ($asked) = _dbh($x)->selectrow_array(q{SELECT request_id FROM identity.domain_requests WHERE domain = ? AND account_id = ? AND state = 'open' AND expires_at > now()}, undef, $d, $me->{account_id});
    my $o = _open_offer($x, $d);
    my $offered = $o && $o->{to_account} == $me->{account_id} ? offer_item($x, $o, $me) : undef;
    my $pool = in_pool($x, $row);
    my $said = $pool ? "$d is free to lease: " . _cli_hint() . " lease $d."
             : defined $row->{account_id} ? "$d belongs to another account: " . _cli_hint() . " request ask $d asks its owner for it."
             : "$d has no owner and is not in the realm's pool: " . _cli_hint() . " request ask $d asks the administrators for it.";
    $said = "$d is offered to you: " . _cli_hint() . " offer accept $d takes it." if $offered;
    return { domain => $d, kind => 'domain', yours => JSON::PP::false, available => ($pool ? JSON::PP::true : JSON::PP::false), owned => (defined $row->{account_id} ? JSON::PP::true : JSON::PP::false),
             state => $row->{state}, requested => ($asked ? JSON::PP::true : JSON::PP::false), offer => $offered, said => $said };
}

# ---- the search: a limited regex over the pool and the account's own ---------------------------------------------------------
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
    my $own = own_domain($x, $me);
    push @cand, { domain => $own, yours => 1, available => 0, kind => 'own' } if defined $own;
    for my $r ($x->{store}->list) {
        next if _gone($r) || $r->{base};
        if (_mine($me, $r)) { push @cand, { domain => $r->{domain}, yours => 1, available => 0, kind => 'domain' } }
        elsif ($pool_on && !defined $r->{account_id}) { push @cand, { domain => $r->{domain}, yours => 0, available => 1, kind => 'domain' } }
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

# ---- lease and remove ------------------------------------------------------------------------------------------------------

sub _standing_refusal ($x, $me) {
    my $a = $x->{identity}->find($me->{email}) // {};
    _x(403, 'the account is not in good standing: it cannot take domains now') if defined $a->{standing} && $a->{standing} ne 'good';
    return 1;
}

sub lease ($x, $me, $domain) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    _x(400, "'$d' is not a domain name") unless Hearth::Util::valid_domain($d) && $d =~ /\./;
    my $own = own_domain($x, $me);
    _x(409, "$d is your own domain already: it was never anyone else's") if defined $own && $d eq $own;
    _standing_refusal($x, $me);
    my $s = _settings($x);
    my $r = _locked($x, $d, sub ($row) {
        if (!$row || _gone($row)) {
            require Hearth::Domains::Policy;
            my ($may) = Hearth::Domains::Policy::may_purchase($x->{store}, $me, undef);
            _x(409, "$d is not one of the realm's domains: buying one for an account is not built yet (domains check says whether a registrar has it free)") if $may;
            _x(404, "$d is not one of the realm's domains");
        }
        _x(409, "$d is the realm's own domain: it belongs to no account") if $row->{base};
        _x(409, "$d is yours already") if _mine($me, $row);
        _x(409, "$d belongs to another account: " . _cli_hint() . " request ask $d asks its owner for it") if defined $row->{account_id};
        _x(403, "the realm leases no domains to accounts (its pool is off): " . _cli_hint() . " request ask $d asks the administrators for it") unless $s->{pool} eq 'unassigned';
        my ($held) = _dbh($x)->selectrow_array(q{SELECT count(*) FROM identity.domains WHERE account_id = ? AND state NOT IN ('removing', 'removed')}, undef, $me->{account_id});
        _x(409, "you hold $held domain" . ($held == 1 ? '' : 's') . " already: the realm lets an account lease at most $s->{max_leases}") if $held >= $s->{max_leases};
        my $o = _open_offer($x, $d);
        _x(409, "$d is offered to another account right now: it cannot be leased until that offer ends") if $o && $o->{to_account} != $me->{account_id};
        return _move($x, $row, $me, how => 'lease', ended_why => 'reassigned');
    });
    _audit($x, $me->{account_id}, 'domain.leased', domain => $d);
    my @mailed = _mail($x, $me->{email}, "$d is yours", "You leased $d. Mail to any address at it now comes to $me->{email} (its catch-all).\nIt is free for now. To let it go: " . _cli_hint() . " remove $d --confirm $d");
    return { domain => $d, owner => $me->{email}, said => "$d is yours now: mail to any address at it comes to you.", mailed => \@mailed, aliases_removed => $r->{aliases_removed} };
}

sub remove ($x, $me, $domain, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    my $own = own_domain($x, $me);
    _x(409, "$d is your own domain: it cannot be removed, given or requested") if defined $own && $d eq $own;
    my $typed = _norm($o{confirm});
    _x(400, "type the domain's name, $d, in confirm to let it go") unless length $typed && $typed eq $d;
    my $r = _locked($x, $d, sub ($row) {
        _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
        _x(403, "$d is not yours") unless _mine($me, $row);
        return _move($x, $row, undef, ended_why => 'removed');
    });
    _audit($x, $me->{account_id}, 'domain.released', domain => $d, aliases_removed => $r->{aliases_removed});
    my @mailed = _mail($x, $me->{email}, "$d is no longer yours", "You let $d go. Mail to addresses at it is refused from now on (\"Nobody receives mail at $d here\").");
    return { domain => $d, said => "$d is no longer yours: it went back to the realm, and mail to addresses at it is refused from now on.", aliases_removed => $r->{aliases_removed}, mailed => \@mailed };
}

# ---- offers ---------------------------------------------------------------------------------------------------------------

sub _note ($t) { my $n = $t // ''; $n =~ s/[\r\n\t]+/ /g; $n =~ s/^\s+|\s+$//g; _x(400, 'the note is at most 500 characters') if length $n > 500; return $n }

sub _offer ($x, $row, $from, $to, %o) {
    my $d = $row->{domain};
    my $s = _settings($x);
    _x(409, "an offer of $d is open already (to " . (_email_of($x, $_->{to_account}) // '?') . "): withdraw it first") for grep { $_ } _open_offer($x, $d);
    my ($id) = _dbh($x)->selectrow_array(q{INSERT INTO identity.domain_offers (domain, from_account, to_account, note, by_who, expires_at) VALUES (?, ?, ?, ?, ?, now() + make_interval(days => ?::int)) RETURNING offer_id},
                                          undef, $d, ($from ? $from->{account_id} : undef), $to->{account_id}, $o{note} // '', $x->{by} // '', $s->{offer_days});
    return _dbh($x)->selectrow_hashref('SELECT * FROM identity.domain_offers WHERE offer_id = ?', undef, $id);
}

sub give ($x, $me, $domain, $to_text, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    my $own = own_domain($x, $me);
    _x(409, "$d is your own domain: it cannot be removed, given or requested") if defined $own && $d eq $own;
    my $note = _note($o{note});
    my $to = _account($x, $to_text);
    _x(400, 'you cannot give a domain to yourself') if $to->{account_id} == $me->{account_id};
    _x(409, "$to->{email} is not active: it cannot take a domain") unless ($to->{status} // '') eq 'active';
    my $offer = _locked($x, $d, sub ($row) {
        _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
        _x(403, "$d is not yours") unless _mine($me, $row);
        _accounts_at_refusal($x, $d);
        return _offer($x, $row, $me, $to, note => $note);
    });
    _audit($x, $me->{account_id}, 'domain.offered', domain => $d, to => $to->{email}, offer_id => $offer->{offer_id} + 0);
    my $until = _iso($offer->{expires_at});
    my @mailed = (_mail($x, $to->{email}, "$me->{email} offers you $d", "$me->{email} offers you the domain $d." . (length $note ? "\nTheir note: $note" : '') . "\n\nIt stays theirs until you accept. The offer runs until $until.\nAccept: " . _cli_hint() . " offer accept $d\nDecline: " . _cli_hint() . " offer decline $d"),
                  _mail($x, $me->{email}, "You offered $d to $to->{email}", "You offered $d to $to->{email}. It stays yours until they accept (the offer runs until $until).\nWithdraw it: " . _cli_hint() . " offer withdraw $d"));
    return { %{ offer_item($x, $offer, $me) }, said => "$d is offered to $to->{email} until $until: it stays yours until they accept.", mailed => \@mailed };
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
            _dbh($x)->do(q{UPDATE identity.domain_offers SET state = 'void', ended_at = now(), ended_by = 'the owner changed' WHERE offer_id = ?}, undef, $o->{offer_id});
            return ($o, undef, 1);
        }
        _standing_refusal($x, $me);
        my $m = _move($x, $row, $me, how => (defined $o->{from_account} ? 'offer' : 'admin'), ended_why => 'given');
        _dbh($x)->do(q{UPDATE identity.domain_offers SET state = 'accepted', ended_at = now(), ended_by = ? WHERE offer_id = ?}, undef, $me->{email}, $o->{offer_id});
        return ($o, $m);
    });
    _x(409, "the offer no longer holds: $d changed hands since it was made") if $void;
    my $from = _email_of($x, $offer->{from_account});
    my @mailed;
    if ($answer eq 'accept') {
        _audit($x, $me->{account_id}, 'domain.offer-accepted', domain => $d, from => $from, offer_id => $offer->{offer_id} + 0);
        push @mailed, _mail($x, $me->{email}, "$d is yours", "You accepted $d" . (defined $from ? " from $from" : '') . ". Mail to any address at it now comes to you.");
        push @mailed, defined $from ? _mail($x, $from, "$me->{email} accepted $d", "$me->{email} accepted your offer: $d is theirs now, and mail to addresses at it goes to them.") : ();
        return { domain => $d, state => 'accepted', owner => $me->{email}, said => "$d is yours now: mail to any address at it comes to you.", mailed => \@mailed };
    }
    _audit($x, $me->{account_id}, 'domain.offer-declined', domain => $d, from => $from, offer_id => $offer->{offer_id} + 0);
    push @mailed, defined $from ? _mail($x, $from, "$me->{email} declined $d", "$me->{email} declined your offer of $d: it stays yours.") : map { _mail($x, $_, "$me->{email} declined $d", "$me->{email} declined the realm's offer of $d: it stays with no owner.") } _admins($x);
    return { domain => $d, state => 'declined', said => "You declined $d.", mailed => \@mailed };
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
    my @mailed = _mail($x, $to, "The offer of $d was withdrawn", "$me->{email} withdrew the offer of $d: it stays theirs.");
    return { domain => $d, state => 'withdrawn', said => "The offer of $d to $to is withdrawn: $d stays yours.", mailed => \@mailed };
}

sub offers ($x, $me, %o) {
    need_tables($x); expire($x);
    my $rows = _dbh($x)->selectall_arrayref(q{SELECT * FROM identity.domain_offers WHERE (to_account = ? OR from_account = ?)} . ($o{all} ? '' : q{ AND state = 'open'}) . q{ ORDER BY created_at DESC, offer_id DESC LIMIT 500},
                                            { Slice => {} }, $me->{account_id}, $me->{account_id});
    my @items = map { offer_item($x, $_, $me) } @$rows;
    return { items => \@items, total => scalar @items };
}

# ---- requests -------------------------------------------------------------------------------------------------------------

sub request ($x, $me, $domain, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    my $own = own_domain($x, $me);
    _x(409, "$d is your own domain: it cannot be removed, given or requested") if defined $own && $d eq $own;
    my $msg = _note($o{message});
    _standing_refusal($x, $me);
    my $s = _settings($x);
    my $req = _locked($x, $d, sub ($row) {
        _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
        _x(409, "$d is the realm's own domain: it belongs to no account") if $row->{base};
        _x(409, "$d is yours already") if _mine($me, $row);
        _x(409, "$d is free to lease: " . _cli_hint() . " lease $d") if in_pool($x, $row);
        my ($open) = _dbh($x)->selectrow_array(q{SELECT count(*) FROM identity.domain_requests WHERE account_id = ? AND state = 'open'}, undef, $me->{account_id});
        _x(409, "you have $open open request" . ($open == 1 ? '' : 's') . ": the realm allows $s->{max_open_requests} at a time (withdraw one, or wait for an answer)") if $open >= $s->{max_open_requests};
        my ($dup) = _dbh($x)->selectrow_array(q{SELECT request_id FROM identity.domain_requests WHERE account_id = ? AND domain = ? AND state = 'open'}, undef, $me->{account_id}, $d);
        _x(409, "you asked for $d already (request $dup): wait for the answer") if $dup;
        my ($id) = _dbh($x)->selectrow_array(q{INSERT INTO identity.domain_requests (domain, account_id, owner_id, message, expires_at) VALUES (?, ?, ?, ?, now() + make_interval(days => ?::int)) RETURNING request_id},
                                              undef, $d, $me->{account_id}, $row->{account_id}, $msg, $s->{request_days});
        return _dbh($x)->selectrow_hashref('SELECT * FROM identity.domain_requests WHERE request_id = ?', undef, $id);
    });
    _audit($x, $me->{account_id}, 'domain.requested', domain => $d, request_id => $req->{request_id} + 0);
    my $until = _iso($req->{expires_at});
    my $owner = _email_of($x, $req->{owner_id});
    my $body = "$me->{email} asks for the domain $d." . (length $msg ? "\nTheir message: $msg" : '') . "\n\nThe request runs until $until.";
    my @mailed = defined $owner
        ? _mail($x, $owner, "$me->{email} asks for $d", "$body\nApprove (it moves to them at once): " . _cli_hint() . " request approve $d $me->{email}\nDecline: " . _cli_hint() . " request decline $d $me->{email}")
        : map { _mail($x, $_, "$me->{email} asks for $d", "$body\n$d has no owner. Answer with: hearth-cli admin domains answer-request $req->{request_id} approve|decline") } _admins($x);
    my $told = @mailed ? 1 : 0;
    my @mine = _mail($x, $me->{email}, "You asked for $d", "Your request for $d went to " . (defined $owner ? 'its owner' : 'the administrators') . ". It runs until $until.\nWithdraw it: " . _cli_hint() . " request withdraw $d");
    # the asker is never told the owner's address: `mailed` names the asker's own, `notified` whether the owner (or the administrators) got theirs
    return { %{ request_item($x, $req, $me) }, said => "Your request for $d went to " . (defined $owner ? 'its owner' : 'the realm\'s administrators') . "; it runs until $until.", mailed => \@mine, notified => ($told ? JSON::PP::true : JSON::PP::false) };
}

sub request_withdraw ($x, $me, $domain) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    my $r = _dbh($x)->selectrow_hashref(q{UPDATE identity.domain_requests SET state = 'withdrawn', ended_at = now(), ended_by = ? WHERE domain = ? AND account_id = ? AND state = 'open' RETURNING *}, undef, $me->{email}, $d, $me->{account_id});
    _x(404, "no open request of yours for $d") unless $r;
    _audit($x, $me->{account_id}, 'domain.request-withdrawn', domain => $d, request_id => $r->{request_id} + 0);
    return { domain => $d, state => 'withdrawn', said => "Your request for $d is withdrawn.", mailed => [] };
}

# the owner answers: approve moves the domain to the asker at once (asking was the asker's consent)
sub request_answer ($x, $me, $domain, $answer, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    _x(400, 'the answer is approve or decline') unless ($answer // '') =~ /^(?:approve|decline)$/;
    my ($req, $m) = _locked($x, $d, sub ($row) {
        _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
        _x(403, "$d is not yours") unless _mine($me, $row);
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
        _x(409, "$r->{email} is not active: it cannot take a domain") unless $to && ($to->{status} // '') eq 'active';
        my $mv = _move($x, $row, $to, how => 'request', ended_why => 'given');
        return ($r, $mv);
    });
    my $asker = $req->{email};
    if ($answer eq 'approve') {
        _audit($x, $me->{account_id}, 'domain.request-approved', domain => $d, to => $asker, request_id => $req->{request_id} + 0);
        my @mailed = (_mail($x, $asker, "$d is yours", "$me->{email} approved your request: $d is yours now, and mail to any address at it comes to you."),
                      _mail($x, $me->{email}, "You gave $d to $asker", "You approved the request of $asker: $d is theirs now."));
        return { domain => $d, state => 'approved', owner => $asker, said => "$d belongs to $asker now.", mailed => \@mailed };
    }
    _audit($x, $me->{account_id}, 'domain.request-declined', domain => $d, from => $asker, request_id => $req->{request_id} + 0);
    my @mailed = _mail($x, $asker, "Your request for $d was declined", "The owner of $d declined your request.");
    return { domain => $d, state => 'declined', said => "You declined the request of $asker for $d.", mailed => \@mailed };
}

sub requests ($x, $me, %o) {
    need_tables($x); expire($x);
    my $rows = _dbh($x)->selectall_arrayref(q{SELECT r.* FROM identity.domain_requests r LEFT JOIN identity.domains d ON d.domain = r.domain
                                               WHERE (r.account_id = ? OR (d.account_id = ? AND r.state = 'open') OR r.owner_id = ?)} . ($o{all} ? '' : q{ AND r.state = 'open'})
                                            . q{ ORDER BY r.created_at DESC, r.request_id DESC LIMIT 500}, { Slice => {} }, ($me->{account_id}) x 3);
    my @items = map { request_item($x, $_, $me) } @$rows;
    return { items => \@items, total => scalar @items };
}

# ---- administrators ---------------------------------------------------------------------------------------------------------

sub admin_give ($x, $domain, $to_text, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    my $note = _note($o{note});
    my $to = _account($x, $to_text);
    _x(409, "$to->{email} is not active: it cannot take a domain") unless ($to->{status} // '') eq 'active';
    my $offer = _locked($x, $d, sub ($row) {
        _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
        _x(409, "$d is the realm's own domain: it belongs to no account") if $row->{base};
        _x(409, "$d belongs to " . ($row->{owner} // 'an account') . ': only its owner offers it (domain-assign or domains revoke move it without asking)') if defined $row->{account_id};
        _accounts_at_refusal($x, $d);
        return _offer($x, $row, undef, $to, note => $note);
    });
    _audit($x, $x->{by_id}, 'domain.offered', domain => $d, to => $to->{email}, offer_id => $offer->{offer_id} + 0, from => 'the realm');
    my $until = _iso($offer->{expires_at});
    my @mailed = _mail($x, $to->{email}, "You are offered $d", "The realm's administrators offer you the domain $d." . (length $note ? "\nTheir note: $note" : '') . "\n\nThe offer runs until $until.\nAccept: " . _cli_hint() . " offer accept $d\nDecline: " . _cli_hint() . " offer decline $d");
    return { %{ offer_item($x, $offer) }, said => "$d is offered to $to->{email} until $until.", mailed => \@mailed };
}

sub admin_revoke ($x, $domain, %o) {
    need_tables($x); expire($x);
    my $d = _norm($domain);
    my $typed = _norm($o{confirm});
    _x(400, "type the domain's name, $d, in confirm to take it from its owner") unless length $typed && $typed eq $d;
    my ($from, $m) = _locked($x, $d, sub ($row) {
        _x(404, "$d is not one of the realm's domains") unless $row && !_gone($row);
        _x(409, "$d is the realm's own domain: it belongs to no account") if $row->{base};
        if (!defined $row->{account_id}) {          # no owner: what can be revoked is an open offer of the realm's
            my $n = _dbh($x)->do(q{UPDATE identity.domain_offers SET state = 'withdrawn', ended_at = now(), ended_by = ? WHERE domain = ? AND state = 'open'}, undef, $x->{by} // '', $d) + 0;
            _x(409, "$d has no owner and no open offer: nothing to revoke") unless $n;
            return (undef, undef);
        }
        return ($row->{owner}, _move($x, $row, undef, ended_why => 'revoked'));
    });
    if (!defined $from) {
        _audit($x, $x->{by_id}, 'domain.offer-withdrawn', domain => $d, by_admin => 1);
        return { domain => $d, from => undef, said => "The realm's open offer of $d is withdrawn.", aliases_removed => 0, mailed => [] };
    }
    _audit($x, $x->{by_id}, 'domain.revoked', domain => $d, from => $from, aliases_removed => $m->{aliases_removed});
    my @mailed = _mail($x, $from, "$d was taken back", "The realm's administrators took $d back from your account. Mail to addresses at it is no longer yours" . (defined $o{reason} && length $o{reason} ? ".\nTheir reason: " . _note($o{reason}) : '.'));
    return { domain => $d, from => $from, said => "$d no longer belongs to $from: it has no owner now, and mail to addresses at it is refused.", aliases_removed => $m->{aliases_removed}, mailed => \@mailed };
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
# an administrator answers a request for a domain with no owner (one with an owner is the owner's to answer)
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
        _x(409, "$d belongs to " . ($row->{owner} // 'an account') . ': its owner answers the request (domains revoke takes it back first)') if defined $row->{account_id};
        if ($answer eq 'decline') {
            _dbh($x)->do(q{UPDATE identity.domain_requests SET state = 'declined', ended_at = now(), ended_by = ? WHERE request_id = ?}, undef, $x->{by} // '', $id);
            return $r;
        }
        my $to = $x->{identity}->find($r->{email});
        _x(409, "$r->{email} is not active: it cannot take a domain") unless $to && ($to->{status} // '') eq 'active';
        _move($x, $row, $to, how => 'admin', ended_why => 'given');
        return $r;
    });
    _audit($x, $x->{by_id}, $answer eq 'approve' ? 'domain.request-approved' : 'domain.request-declined', domain => $d, to => $req->{email}, request_id => $id + 0, by_admin => 1);
    my @mailed = $answer eq 'approve' ? _mail($x, $req->{email}, "$d is yours", "The realm's administrators approved your request: $d is yours now, and mail to any address at it comes to you.")
                                      : _mail($x, $req->{email}, "Your request for $d was declined", "The realm's administrators declined your request for $d.");
    return { request_id => $id + 0, domain => $d, state => ($answer eq 'approve' ? 'approved' : 'declined'), owner => ($answer eq 'approve' ? $req->{email} : undef),
             said => ($answer eq 'approve' ? "$d belongs to $req->{email} now." : "The request of $req->{email} for $d is declined."), mailed => \@mailed };
}

1;
