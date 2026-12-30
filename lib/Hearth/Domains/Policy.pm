package Hearth::Domains::Policy;
use v5.36;
use JSON::PP ();

# The rules an administrator sets for each registrar account (docs/domains.md "Registrar accounts: caps and who may buy";
# schema identity 027, identity.registrar_policies): how much may be spent there in any window of days, who besides the
# administrators may buy there, which account is the default for buying -- and the one question every purchase asks:
#
#   may_purchase($store, $account, $registrar_account)  -> (1) or (0, $reason)
#       $store    the identity store (anything with ->dbh), or a DBI handle
#       $account  an account: a hash with account_id (and email, roles, status when the caller has them), an id, or an address
#       $registrar_account  the account's name under features.registrar.providers
#     An administrator may always buy. Anyone else: refused when the deny rule names them (deny wins), allowed when the
#     allow rule does, refused otherwise. A rule is "all", "none" or a list of addresses and ids; the defaults are allow
#     "none" and deny "all" -- ordinary accounts buy nowhere until an administrator says so (both rules). Before identity 027
#     the defaults hold. The reason is a sentence for a person.
#
# The spend cap of an account (cap(), cap_refusal()): max_cents in any window_days days, counting the orders the purchases
# table holds at that account (sent or ordered) in the window. 0 = no limit. Not set: the DEFAULT cap, $100 in any 7 days --
# a catch for a runaway, not the gate (the gate is who may buy: allow/deny, every ordinary account refused by default, and
# the purchase's own steps) -- except for the default registrar while the realm's older guard is SET, so a realm that set
# one goes on as it was: identity.settings domains_buy_max_usd (the admin page's Settings, set-domains-buy-settings), else
# features.domains.buy.max_usd in the config file -- a number above 0 is its cap per day, 0 means off. The older guard
# not set anywhere: the default cap holds at the default registrar too. (Before 0.135 the default cap was $0.01 a day, off.)
#
# The default registrar: identity.settings domains_default_registrar where an administrator set it, else the only
# account that registers by API (the candidates the caller knows: the domains nodes' facts, or the node's own accounts).
#
# Every change here is audited by the caller's audit sub as settings.changed { name, from, to, registrar }.

use constant DEFAULT_CAP_CENTS => 10000;       # $100 ...
use constant DEFAULT_CAP_DAYS  => 7;           # ... in any 7 days: a runaway's catch, never the gate
use constant DEFAULT_DAYS      => 1;           # the window of a cap set without days
use constant MAX_DAYS          => 3650;
use constant MAX_USD_MAX       => 100000;      # a cap above this is a typo
use constant SETTING_DEFAULT   => 'domains_default_registrar';
use constant SETTING_LEGACY    => 'domains_buy_max_usd';      # Hearth::Domains::Buy::SETTING_MAX: the older guard
use constant ALLOW_DEFAULT     => 'none';
use constant DENY_DEFAULT      => 'all';
use constant LIST_MAX          => 500;

use Scalar::Util ();
sub _dbh ($h) { return undef unless $h; return (Scalar::Util::blessed($h) && !$h->isa('DBI::db') && $h->can('dbh')) ? $h->dbh : $h }

sub valid_name ($n) { return defined $n && !ref $n && $n =~ /^[a-z][a-z0-9-]{0,62}$/ ? 1 : 0 }
sub table_ok ($dbh) { $dbh = _dbh($dbh) or return 0; my ($ok) = eval { $dbh->selectrow_array("SELECT to_regclass('identity.registrar_policies') IS NOT NULL") }; return $ok ? 1 : 0 }
sub settings_ok ($dbh) { $dbh = _dbh($dbh) or return 0; my ($ok) = eval { $dbh->selectrow_array("SELECT to_regclass('identity.settings') IS NOT NULL") }; return $ok ? 1 : 0 }
sub need_table ($dbh) { die "the registrar rules are not in the database yet (identity 027): sudo hearth apply on an identity node after the upgrade\n" unless table_ok($dbh); return 1 }

my $JSON = JSON::PP->new->canonical->allow_nonref;
sub _who_in ($text) {
    return undef unless defined $text;
    my $v = eval { $JSON->decode($text) };
    return undef unless defined $v;
    return $v if !ref $v && ($v eq 'all' || $v eq 'none');
    return ref $v eq 'ARRAY' ? [ grep { defined && !ref } @$v ] : undef;
}
my $COLS = q{registrar, max_cents, window_days, allow::text AS allow, deny::text AS deny, verified_ok, verified_words, verified_node,
             to_char(verified_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS verified_at,
             to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at, updated_by};
sub _row ($r) {
    return undef unless $r;
    $r->{allow} = _who_in($r->{allow}); $r->{deny} = _who_in($r->{deny});
    $r->{max_cents} += 0 if defined $r->{max_cents}; $r->{window_days} += 0 if defined $r->{window_days};
    $r->{verified_ok} = $r->{verified_ok} ? 1 : 0 if defined $r->{verified_ok};
    return $r;
}
# one account's row, or undef (not set, or before identity 027)
sub row ($dbh, $name) {
    $dbh = _dbh($dbh);
    return undef unless valid_name($name) && table_ok($dbh);
    return _row($dbh->selectrow_hashref("SELECT $COLS FROM identity.registrar_policies WHERE registrar = ?", undef, $name));
}
# every row, by name
sub rows ($dbh) {
    $dbh = _dbh($dbh);
    return {} unless table_ok($dbh);
    return { map { $_->{registrar} => _row($_) } @{ $dbh->selectall_arrayref("SELECT $COLS FROM identity.registrar_policies ORDER BY registrar", { Slice => {} }) } };
}

# ---- who: "all", "none", or a list of addresses and ids -------------------------------------------------------------
my $ADDRESS = qr/^[^\s@,]+@[^\s@,]+\.[^\s@,]+$/;
# what was typed -> "all" | "none" | [ sorted unique entries ] | undef ('default' or null: the rule's default again);
# dies with the sentence. A list may come as an array or as words split on commas and spaces; an empty list is "none".
sub parse_who ($v) {
    return undef unless defined $v;
    die "who is all, none, default, or addresses and account ids\n" if JSON::PP::is_bool($v) || (ref $v && ref $v ne 'ARRAY');
    my @w = ref $v ? @$v : split /[\s,]+/, $v;
    die "who is all, none, default, or addresses and account ids\n" if grep { !defined || ref } @w;
    @w = grep { length } map { s/^\s+|\s+$//gr } @w;
    if (@w == 1 && $w[0] =~ /^(?:all|none|default)$/i) { my $k = lc $w[0]; return $k eq 'default' ? undef : $k }
    return 'none' unless @w;
    my %seen; my @out;
    for my $e (@w) {
        die "'$e': all, none and default stand alone, never in a list\n" if $e =~ /^(?:all|none|default)$/i;
        die "'$e' is neither an address nor an account id\n" unless $e =~ /^\d{1,18}$/ || $e =~ $ADDRESS;
        my $k = $e =~ /^\d+$/ ? $e + 0 : lc $e;
        push @out, $k unless $seen{$k}++;
    }
    die 'a list holds at most ' . LIST_MAX . " entries\n" if @out > LIST_MAX;
    return [ sort { "$a" cmp "$b" } @out ];
}
# the rule in words: all, none, or the entries joined
sub who_words ($w) { return ref $w eq 'ARRAY' ? join(', ', @$w) : $w // '?' }
# does the rule name the account { account_id, email }
sub names ($w, $a) {
    return 1 if ($w // '') eq 'all';
    return 0 unless ref $w eq 'ARRAY' && ref $a eq 'HASH';
    for my $e (@$w) {
        return 1 if $e =~ /^\d+$/ && defined $a->{account_id} && $e == $a->{account_id};
        return 1 if $e !~ /^\d+$/ && defined $a->{email} && lc $e eq lc $a->{email};
    }
    return 0;
}
# the two rules of an account as they hold: { allow, deny, from => { allow => set|default, deny => ... } }
sub rules ($dbh, $name) {
    my $r = row($dbh, $name) // {};
    return { allow => $r->{allow} // ALLOW_DEFAULT, deny => $r->{deny} // DENY_DEFAULT,
             from => { allow => (defined $r->{allow} ? 'set' : 'default'), deny => (defined $r->{deny} ? 'set' : 'default') } };
}

# ---- may this account buy at this registrar account -------------------------------------------------------------------
sub _account ($dbh, $a) {
    my $row;
    if (ref $a eq 'HASH') {
        return $a if defined $a->{account_id} && defined $a->{email} && defined $a->{status} && exists $a->{roles};
        $row = defined $a->{account_id} ? _account($dbh, $a->{account_id}) : defined $a->{email} ? _account($dbh, $a->{email}) : undef;
        return undef unless $row;
        return { %$row, (exists $a->{roles} ? (roles => $a->{roles}) : ()) };
    }
    return undef unless defined $a && !ref $a && length $a;
    my $sql = 'SELECT account_id, email, status FROM identity.accounts WHERE ' . ($a =~ /^\d+$/ ? 'account_id = ?' : 'lower(email) = lower(?)');
    $row = eval { $dbh->selectrow_hashref($sql, undef, $a) } or return undef;
    $row->{account_id} += 0;
    return $row;
}
sub _roles ($dbh, $a) {
    my $r = $a->{roles};
    return @$r if ref $r eq 'ARRAY';
    return grep { length } split /,/, $r if defined $r && !ref $r;
    my $rows = eval { $dbh->selectall_arrayref('SELECT role FROM identity.account_roles WHERE account_id = ?', undef, $a->{account_id}) } // [];
    return map { $_->[0] } @$rows;
}
sub may_purchase ($store, $account, $registrar_account) {
    my $dbh = _dbh($store) or return (0, 'the realm\'s database is not at hand: no purchase can be allowed');
    return (0, 'which registrar account? (a name like porkbun)') unless valid_name($registrar_account);
    my $a = _account($dbh, $account) or return (0, 'no such account');
    my $who = $a->{email} // "account $a->{account_id}";
    return (0, "$who is not an active account") unless ($a->{status} // '') eq 'active';
    return (1) if grep { $_ eq 'admin' } _roles($dbh, $a);
    my $r = rules($dbh, $registrar_account);
    if (names($r->{deny}, $a)) {
        return (0, $r->{deny} eq 'all'
            ? "$who may not buy at the registrar account $registrar_account: its deny rule is \"all\"" . ($r->{from}{deny} eq 'default' ? ' (the default: no ordinary account buys there until an administrator allows it -- deny none or a list, and allow the account)' : '')
            : "$who may not buy at the registrar account $registrar_account: the account is on its deny list");
    }
    return (1) if names($r->{allow}, $a);
    return (0, "$who may not buy at the registrar account $registrar_account: the account is not on its allow list ("
             . ($r->{allow} eq 'none' ? 'it allows nobody but the administrators' . ($r->{from}{allow} eq 'default' ? ', the default' : '') : who_words($r->{allow})) . ')');
}

# may this account ask the realm to register a name through a registrar account (domains check, a lease of a name the
# realm does not hold): -> ($may, $why, $registrar). No registrar named: the default registrar (candidates => [...] as
# default_registrar takes them). An administrator always may, even when the realm has no registrar account to name.
sub may_register ($store, $account, $registrar = undef, %o) {
    my $dbh = _dbh($store) or return (0, 'the realm\'s database is not at hand', $registrar);
    ($registrar) = default_registrar($dbh, candidates => $o{candidates}) unless defined $registrar && length $registrar;
    my $a = _account($dbh, $account) or return (0, 'no such account', $registrar);
    return (1, undef, $registrar) if ($a->{status} // '') eq 'active' && grep { $_ eq 'admin' } _roles($dbh, $a);
    return (0, 'the realm has no default registrar account to ask through', undef) unless defined $registrar;
    my ($ok, $why) = may_purchase($dbh, $a, $registrar);
    return ($ok, $why, $registrar);
}

# ---- the default registrar --------------------------------------------------------------------------------------------
sub _setting ($dbh, $name) {
    return undef unless settings_ok($dbh);
    my ($v) = eval { $dbh->selectrow_array('SELECT value FROM identity.settings WHERE name = ?', undef, $name) };
    return $v;
}
# ($name, $from): from 'realm' (an administrator chose it) or 'only' (the one account that registers by API among the
# candidates); (undef, undef) when neither. candidates => [ names that register by API ]; a chosen name that is not among
# non-empty candidates still answers (the caller says whether it is there).
sub default_registrar ($dbh, %o) {
    $dbh = _dbh($dbh);
    my $set = $dbh ? _setting($dbh, SETTING_DEFAULT) : undef;
    return ($set, 'realm') if valid_name($set);
    my @c = @{ $o{candidates} // [] };
    return ($c[0], 'only') if @c == 1;
    return (undef, undef);
}
sub set_default ($dbh, $name, %o) {
    $dbh = _dbh($dbh);
    die "the realm's settings are not in the database yet (identity 019): sudo hearth apply on an identity node\n" unless settings_ok($dbh);
    $name = undef if defined $name && !ref $name && $name =~ /^\s*(?:|none|default)\s*$/i;
    die "'$name' is not a registrar account's name (lower-case letters, digits and dashes)\n" if defined $name && !valid_name($name);
    my ($was) = default_registrar($dbh, candidates => $o{candidates});
    my $by = ref $o{by} eq 'HASH' ? $o{by} : {};
    if (defined $name) { $dbh->do('INSERT INTO identity.settings (name, value, updated_at, updated_by) VALUES (?, ?, now(), ?) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by', undef, SETTING_DEFAULT, $name, $by->{email} // $o{via} // '') }
    else { $dbh->do('DELETE FROM identity.settings WHERE name = ?', undef, SETTING_DEFAULT) }
    my ($now, $from) = default_registrar($dbh, candidates => $o{candidates});
    $o{audit}->($by->{account_id}, 'settings.changed', { name => SETTING_DEFAULT, from => $was, to => $now, ($from && $from ne 'realm' ? (default => JSON::PP::true) : ()), _via(%o) }) if $o{audit};
    return ($now, $from);
}
sub _via (%o) { my $by = ref $o{by} eq 'HASH' ? $o{by} : {}; return (($o{via} ? (via => $o{via}) : ()), (defined $by->{email} ? (by => $by->{email}) : ())) }

# ---- the cap ----------------------------------------------------------------------------------------------------------
sub usd_to_cents ($v) {
    return undef unless defined $v && !ref $v && $v =~ /^\s*\$?(\d+)(?:\.(\d{1,2}))?\s*$/;
    return $1 * 100 + (defined $2 ? ($2 . ('0' x (2 - length $2))) + 0 : 0);
}
sub usd ($cents) { return defined $cents ? sprintf('%d.%02d', int($cents / 100), $cents % 100) : '?' }
# the realm's older guard (Hearth::Domains::Buy's ceiling): (cents, 'realm'|'config', set); config => { max_cents, max_set } when
# the caller read the config from the domains nodes' facts, else cfg's features.domains.buy.max_usd. set: whether it was SET --
# the realm's row, or the key in the config file (a domains node before 0.135 does not say: there a number above 0 counts as
# set, 0 as not) -- an unset guard gives way to the default cap
sub legacy_cents ($dbh, $cfg, %o) {
    my $v = $dbh ? _setting($dbh, SETTING_LEGACY) : undef;
    my $c = defined $v ? usd_to_cents($v) : undef;
    return ($c, 'realm', 1) if defined $c;
    if (ref $o{config} eq 'HASH' && defined $o{config}{max_cents}) { my $n = $o{config}{max_cents} + 0; return ($n, 'config', (exists $o{config}{max_set} ? ($o{config}{max_set} ? 1 : 0) : ($n > 0 ? 1 : 0))) }
    my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' && ref $cfg->{features}{domains} eq 'HASH' && ref $cfg->{features}{domains}{buy} eq 'HASH' ? $cfg->{features}{domains}{buy} : {};
    return (usd_to_cents($f->{max_usd}) // 0, 'config', (defined $f->{max_usd} ? 1 : 0));
}
# the cap that holds at an account: { registrar, max_cents, days, unlimited, off, from => registrar|realm|config|default,
# is_default, default => (the default registrar's name) }. candidates => [...] (for the default registrar); config => {...}
sub cap ($dbh, $cfg, $registrar, %o) {
    $dbh = _dbh($dbh);
    my ($def) = $o{default} // default_registrar($dbh, candidates => $o{candidates});
    my $is_default = defined $def && defined $registrar && $def eq $registrar ? 1 : 0;
    my $r = $dbh ? row($dbh, $registrar) : undef;
    my %c = (registrar => $registrar, is_default => $is_default, default => $def);
    if ($r && defined $r->{max_cents}) {
        return { %c, max_cents => $r->{max_cents}, days => $r->{window_days} // DEFAULT_DAYS, unlimited => ($r->{max_cents} == 0 ? 1 : 0), off => 0, from => 'registrar',
                 updated_at => $r->{updated_at}, updated_by => $r->{updated_by} };
    }
    if ($is_default) {
        my ($cents, $from, $set) = legacy_cents($dbh, $cfg, config => $o{config});
        return { %c, max_cents => $cents, days => DEFAULT_DAYS, unlimited => 0, off => 0, from => $from } if $cents > 0;
        # the older guard set to 0: off, as it always meant
        return { %c, max_cents => 0, days => DEFAULT_DAYS, unlimited => 0, off => 1, from => $from, legacy => $from } if $set;
    }
    return { %c, max_cents => DEFAULT_CAP_CENTS, days => DEFAULT_CAP_DAYS, unlimited => 0, off => 0, from => 'default' };
}
# what the orders at the account cost in the last $days days (sent or ordered; except => a domain left out: its own order
# sent again is no new spend)
sub spent_cents ($dbh, $registrar, $days, %o) {
    $dbh = _dbh($dbh);
    my ($ok) = eval { $dbh->selectrow_array("SELECT to_regclass('identity.domain_purchases') IS NOT NULL") };
    return 0 unless $ok;
    my ($n) = $dbh->selectrow_array(q{SELECT coalesce(sum(cost_cents), 0) FROM identity.domain_purchases WHERE registrar = ? AND state IN ('sent', 'ordered') AND sent_at > now() - make_interval(days => ?)}
                                    . (defined $o{except} ? ' AND domain <> ?' : ''), undef, $registrar, $days + 0, (defined $o{except} ? (lc $o{except}) : ()));
    return $n + 0;
}
sub days_words ($d) { return $d == 1 ? 'a day' : "$d days" }
sub cap_words ($c) {
    return 'no cap (no limit)' if $c->{unlimited};
    return 'off: the older guard (max_usd) is 0' if $c->{off};
    return '$' . usd($c->{max_cents}) . ' in any ' . ($c->{days} == 1 ? 'day' : "$c->{days} days") . ($c->{from} eq 'default' ? ' (the default cap)' : '');
}
# the cap's verdict on spending $price at the account now: undef (fine) or the sentence. The default registrar's older
# guard keeps the words it always had (features.domains.buy.max_usd, "the ceiling").
sub cap_refusal ($dbh, $cfg, $registrar, $price, %o) {
    my $c = $o{cap} // cap($dbh, $cfg, $registrar, %o);
    if ($c->{off}) {
        my $what = ($c->{from} // '') eq 'realm' ? "the realm's setting (the admin page's Settings)" : 'features.domains.buy.max_usd';
        return "buying is switched off: $what is 0 (set the ceiling on the admin page\'s Settings, or e.g. 25 in a config drop-in on the domains nodes; "
             . "or a cap of the registrar account's own: hearth domains registrars cap $registrar --max-usd 25 --days 1)";
    }
    return undef if $c->{unlimited} || !defined $price;
    my $spent = spent_cents($dbh, $registrar, $c->{days}, except => $o{except});
    return undef if $spent + $price <= $c->{max_cents};
    if ($c->{from} eq 'realm' || $c->{from} eq 'config') {
        my $what = $c->{from} eq 'realm' ? "the realm's setting" : 'features.domains.buy.max_usd';
        return ($o{typed} ? "\$" . usd($price) . " is over the ceiling $what" : "the price, \$" . usd($price) . ", is over the ceiling $what") . ' ($' . usd($c->{max_cents}) . ')' unless $spent;
        return "the price, \$" . usd($price) . ", with \$" . usd($spent) . " spent at $registrar in the last day, is over the ceiling $what (\$" . usd($c->{max_cents}) . ' a day)';
    }
    return "the price, \$" . usd($price) . ($spent ? ", with \$" . usd($spent) . " spent at $registrar in the last " . ($c->{days} == 1 ? 'day' : "$c->{days} days") : '')
         . ', is over the ' . ($c->{from} eq 'default' ? 'default ' : '') . "cap of the registrar account $registrar (\$" . usd($c->{max_cents}) . ' in any ' . ($c->{days} == 1 ? 'day' : "$c->{days} days") . ')'
         . ($c->{from} eq 'default' ? " -- an administrator sets one of its own: hearth-cli admin domains registrars cap $registrar --max-usd <dollars> --days <days>" : '');
}

sub _upsert ($dbh, $name, $who, %set) {
    my @k = sort keys %set;
    my $cols = join(', ', @k);
    my $ph = join(', ', map { /^(?:allow|deny)$/ ? '?::jsonb' : '?' } @k);
    my $upd = join(', ', map { "$_ = EXCLUDED.$_" } @k);
    $dbh->do("INSERT INTO identity.registrar_policies (registrar, $cols, updated_at, updated_by) VALUES (?, $ph, now(), ?) ON CONFLICT (registrar) DO UPDATE SET $upd, updated_at = now(), updated_by = EXCLUDED.updated_by",
             undef, $name, (map { $set{$_} } @k), $who // '');
}
# max_usd => dollars (0 = no limit) | 'default'/undef (not set again), days => 1..MAX_DAYS | 'default'; dies with the sentence
sub parse_cap (%o) {
    my %to;
    if (exists $o{max_usd}) {
        my $v = $o{max_usd}; $v = '' if !defined $v || JSON::PP::is_bool($v); $v =~ s/^\s+|\s+$//g;
        die "max_usd is a single value\n" if ref $v;
        if (!length $v || lc $v eq 'default') { $to{max_cents} = undef }
        else {
            my $c = usd_to_cents($v);
            die 'the cap is dollars, 0 to ' . MAX_USD_MAX . " (e.g. 25 or 12.50; 0 = no limit), or default (\$" . usd(DEFAULT_CAP_CENTS) . ' in any ' . DEFAULT_CAP_DAYS . " days)\n" unless defined $c && $c <= MAX_USD_MAX * 100;
            $to{max_cents} = $c;
        }
    }
    if (exists $o{days}) {
        my $v = $o{days}; $v = '' if !defined $v || JSON::PP::is_bool($v); $v =~ s/^\s+|\s+$//g;
        die "days is a single value\n" if ref $v;
        if (!length $v || lc $v eq 'default') { $to{window_days} = undef }
        else { die 'days is a whole number, 1 to ' . MAX_DAYS . ", or default (1)\n" unless $v =~ /^\d{1,4}$/ && $v >= 1 && $v <= MAX_DAYS; $to{window_days} = $v + 0 }
    }
    die "nothing to set: max_usd and/or days\n" unless %to;
    return \%to;
}
# set the cap of an account (max_usd, days as parse_cap takes them); audited settings.changed { name => registrar_cap, ... }
sub set_cap ($dbh, $cfg, $name, %o) {
    $dbh = _dbh($dbh);
    need_table($dbh);
    die "'" . ($name // '') . "' is not a registrar account's name (lower-case letters, digits and dashes)\n" unless valid_name($name);
    my $to = parse_cap(map { exists $o{$_} ? ($_ => $o{$_}) : () } qw(max_usd days));
    my $before = cap($dbh, $cfg, $name, candidates => $o{candidates}, config => $o{config});
    my $by = ref $o{by} eq 'HASH' ? $o{by} : {};
    _upsert($dbh, $name, $by->{email} // $o{via}, %$to);
    my $after = cap($dbh, $cfg, $name, candidates => $o{candidates}, config => $o{config});
    $o{audit}->($by->{account_id}, 'settings.changed', { name => 'registrar_cap', registrar => $name, from => cap_words($before), to => cap_words($after), _via(%o) }) if $o{audit};
    return $after;
}
# set who may (allow) or may not (deny) buy at an account: $which allow|deny, $who as parse_who takes it
sub set_rule ($dbh, $name, $which, $who, %o) {
    $dbh = _dbh($dbh);
    need_table($dbh);
    die "'" . ($name // '') . "' is not a registrar account's name (lower-case letters, digits and dashes)\n" unless valid_name($name);
    die "the rule is allow or deny\n" unless ($which // '') =~ /^(?:allow|deny)$/;
    my $w = parse_who($who);
    my $before = rules($dbh, $name);
    my $by = ref $o{by} eq 'HASH' ? $o{by} : {};
    _upsert($dbh, $name, $by->{email} // $o{via}, $which => (defined $w ? $JSON->encode($w) : undef));
    my $after = rules($dbh, $name);
    $o{audit}->($by->{account_id}, 'settings.changed', { name => "registrar_$which", registrar => $name, from => who_words($before->{$which}), to => who_words($after->{$which}),
                                                          ($after->{from}{$which} eq 'default' ? (default => JSON::PP::true) : ()), _via(%o) }) if $o{audit};
    return $after;
}
# the last check of an account's credentials (the node that holds it writes it)
sub record_verify ($dbh, $name, %o) {
    $dbh = _dbh($dbh);
    return 0 unless table_ok($dbh) && valid_name($name);
    $dbh->do(q{INSERT INTO identity.registrar_policies (registrar, verified_at, verified_ok, verified_words, verified_node) VALUES (?, now(), ?, ?, ?)
               ON CONFLICT (registrar) DO UPDATE SET verified_at = now(), verified_ok = EXCLUDED.verified_ok, verified_words = EXCLUDED.verified_words, verified_node = EXCLUDED.verified_node},
             undef, $name, ($o{ok} ? 1 : 0), $o{words} // '', $o{node} // '');
    return 1;
}

# the cap with what was spent in its window and what is left, for the API and the CLI: { max_usd, days, unlimited, on,
# from, spent_usd, left_usd, words }
sub cap_view ($dbh, $cfg, $name, %o) {
    my $c = cap($dbh, $cfg, $name, %o);
    my $spent = spent_cents($dbh, $name, $c->{days});
    my $left = $c->{unlimited} ? undef : $c->{max_cents} - $spent;
    $left = 0 if defined $left && $left < 0;
    return { max_usd => usd($c->{unlimited} ? 0 : $c->{max_cents}), days => $c->{days} + 0, unlimited => ($c->{unlimited} ? JSON::PP::true : JSON::PP::false), on => ($c->{off} ? JSON::PP::false : JSON::PP::true),
             from => $c->{from}, spent_usd => usd($spent), left_usd => (defined $left ? usd($left) : undef), words => cap_words($c),
             updated_at => $c->{updated_at}, updated_by => (length($c->{updated_by} // '') ? $c->{updated_by} : undef) };
}
# the rules for the API and the CLI: { allow, deny (each "all", "none" or a list), from {allow, deny} }
sub rules_view ($dbh, $name) { my $r = rules($dbh, $name); return { allow => $r->{allow}, deny => $r->{deny}, from => $r->{from} } }

1;
