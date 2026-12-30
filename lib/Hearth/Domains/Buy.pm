package Hearth::Domains::Buy;
use v5.36;
use JSON::PP ();
use POSIX ();
use Hearth::Util ();
use Hearth::Domains::Policy ();

# Buying a domain (docs/domains.md "Buying a domain"): the one place Hearth spends money at a registrar, so every step is
# guarded. `hearth domains buy` and the fleet request domains.buy (the admin ability domains-buy) both come here, on the
# node that holds the domains vip and the registrar account -- never from a timer of its own, never by the checker.
#
#   quote($x, $domain, years => 1)    a DRY RUN: the registrar's availability answer (available, not premium, its price),
#                                     then the registrar's own dry run of the order (nothing bought, no row written);
#                                     { domain, registrar, years, available, premium, price_cents, price, ceiling_cents,
#                                       dry_run => 1, words => [...], problems => [...], open => the unresolved row or undef }
#                                     a dry run with nothing in the way also mints a QUOTE (identity 025: quote_id, the
#                                     price, good for QUOTE_MINUTES and one order): { ..., quote_id, quote_expires_at }
#   buy($x, $domain, confirm => $typed, cost => '9.73', quote => $quote_id, years => 1)
#                                     the real order, refused unless every guard holds:
#     1. the registrar account's cap (Hearth::Domains::Policy, identity 027): what it may spend in any window of days -- the
#        price with the window's orders at that account at or under it. Not set: the default cap, $100 in any 7 days (a
#        runaway's catch; before 0.135 $0.01 a day, off), but for the default registrar while the realm's older guard is
#        SET (identity.settings domains_buy_max_usd, else features.domains.buy.max_usd: a number above 0 is its cap per day,
#        0 means off); the buyer
#        (x->{buyer}, an account) may buy there (Policy::may_purchase: an administrator always);
#     2. the domain typed again (confirm), the dry run's quote (quote: for this domain, at this registrar account, not used,
#        not expired -- it is spent by the order, never twice) and the price typed in dollars (cost) EQUAL to the quote's
#        and to the registrar's own price now (from its availability answer, never a caller's number alone; the registrar
#        refuses a wrong one too: COST_MISMATCH);
#     3. available and not premium; the registrar's dry run passes;
#     4. at most features.domains.buy.per_day orders (1) in any 24 hours, one at a time (a database lock);
#     5. the Idempotency-Key is WRITTEN DOWN (identity.domain_purchases, state sent) before the order leaves: a crash, a
#        failover or a re-run within 24 hours sends the same key, so the registrar answers the first order again -- never a
#        second one. An order the registrar took is never sent again (ordered: its answer is given back).
#     Every step is audited (domain.buy-sent, domain.bought, domain.buy-failed, domain.buy-unknown) with the key and the
#     registrar's requestId, never a secret. Answers { domain, registrar, order_id, cost_cents, price, replayed, said, ... }.
#   resolve($x, $domain, failed => 1)  an order whose answer was lost more than 24 hours ago (the registrar no longer replays
#                                     its key): marked failed by hand after the administrator looked in the account
#
# A context ($x): { dbh, provider (a Hearth::Registrar::Provider with buy), registrar (its name), cfg (the hearth config),
# by (who asks), node (this host), audit => sub ($event, %details) (optional), now (tests), registrars (optional: the
# accounts here that register by API -- the candidates for the default registrar; without it the account named is taken
# as the default unless the realm chose another), buyer (optional: the account the order is for, checked by may_purchase) }

use constant LOCK => 'hearth.domains.buy';
use constant REPLAY_SECONDS => 24 * 3600;     # the registrar replays an Idempotency-Key's answer this long
use constant QUOTE_MINUTES => 15;              # a dry run's quote is good this long (identity 025), and for one order

# The guard's two numbers: the realm's settings (identity.settings, the admin page's Settings, the API's
# domains-buy-settings, `hearth domains buy-settings`) where an administrator set them, else the config file's
# features.domains.buy (max_usd 0 = off, per_day 1). { max_cents, per_day, from => { max_usd => realm|config, per_day => ... } }
use constant MAX_USD_MAX => 100000;      # a ceiling above this is a typo
use constant PER_DAY_MAX => 1000;
use constant SETTING_MAX => 'domains_buy_max_usd';
use constant SETTING_PER_DAY => 'domains_buy_per_day';
sub config_values ($cfg) {
    my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' && ref $cfg->{features}{domains} eq 'HASH' && ref $cfg->{features}{domains}{buy} eq 'HASH' ? $cfg->{features}{domains}{buy} : {};
    my $max = $f->{max_usd};
    my $cents = defined $max && !ref $max && $max =~ /^\s*(\d+)(?:\.(\d{1,2}))?\s*$/ ? $1 * 100 + (defined $2 ? ($2 . ('0' x (2 - length $2))) + 0 : 0) : 0;
    my $pd = $f->{per_day};
    # max_set: whether the config file names max_usd at all (Hearth::Domains::Policy: an unset older guard gives way to the default cap)
    return { max_cents => $cents, max_set => (defined $max ? 1 : 0), per_day => (defined $pd && !ref $pd && $pd =~ /^\d+$/ ? $pd + 0 : 1) };
}
# the realm's own values (identity.settings), each undef when not set (or before identity 019); updated_at/_by beside them
sub realm_values ($dbh) {
    my %v = (max_cents => undef, per_day => undef);
    return \%v unless $dbh;
    my $rows = eval { $dbh->selectall_arrayref(q{SELECT name, value, updated_by, to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at FROM identity.settings WHERE name IN (?, ?)}, { Slice => {} }, SETTING_MAX, SETTING_PER_DAY) } // [];
    for my $r (@$rows) {
        if ($r->{name} eq SETTING_MAX) { my $c = usd_to_cents($r->{value}); next unless defined $c; $v{max_cents} = $c }
        else { next unless ($r->{value} // '') =~ /^\d{1,4}$/; $v{per_day} = $r->{value} + 0 }
        $v{updated_at} = $r->{updated_at} if !defined $v{updated_at} || $r->{updated_at} gt $v{updated_at};
        $v{updated_by} = $r->{updated_by} if length($r->{updated_by} // '');
    }
    return \%v;
}
sub settings ($cfg, $dbh = undef) {
    my $c = config_values($cfg);
    my $r = realm_values($dbh);
    return { max_cents => $r->{max_cents} // $c->{max_cents}, per_day => $r->{per_day} // $c->{per_day},
             from => { max_usd => (defined $r->{max_cents} ? 'realm' : 'config'), per_day => (defined $r->{per_day} ? 'realm' : 'config') } };
}
# a value as typed: max_usd dollars (0 to 100000, two decimals at most), per_day 0 to 1000; '' / 'default' / undef = the
# config's again (answers undef); dies with the sentence
sub parse_max_usd ($v) {
    $v = '' unless defined $v; $v =~ s/^\s+|\s+$//g;
    return undef if !length $v || lc $v eq 'default';
    my $c = usd_to_cents($v);
    die 'the ceiling is dollars, 0 to ' . MAX_USD_MAX . " (e.g. 25 or 12.50; 0 = buying is off), or default for the config file's\n" unless defined $c && $c <= MAX_USD_MAX * 100;
    return $c;
}
sub parse_per_day ($v) {
    $v = '' unless defined $v; $v =~ s/^\s+|\s+$//g;
    return undef if !length $v || lc $v eq 'default';
    die 'orders a day is a whole number, 0 to ' . PER_DAY_MAX . " (0 = none), or default for the config file's\n" unless $v =~ /^\d{1,4}$/ && $v <= PER_DAY_MAX;
    return $v + 0;
}
# the config file's numbers as the domains nodes report them (their facts' `buy`: the vip holder's first -- it is the node
# that buys), else the asking node's own config; for a login or API node that has no domains block of its own
sub config_from_facts ($facts, $cfg = {}) {
    my @rows = grep { ($_->{feature} // '') eq 'domains' && ref $_->{facts} eq 'HASH' && ref $_->{facts}{buy} eq 'HASH' } @{ $facts // [] };
    my ($r) = ((grep { $_->{facts}{holder} } @rows), @rows);
    return config_values($cfg) unless $r;
    my $b = $r->{facts}{buy};
    my $cents = usd_to_cents($b->{max_usd}) // 0;
    return { max_cents => $cents, (exists $b->{max_set} ? (max_set => ($b->{max_set} ? 1 : 0)) : ()), per_day => (($b->{per_day} // '') =~ /^\d+$/ ? $b->{per_day} + 0 : 1) };
}
# the registrar accounts that register by API, from the domains nodes' facts (can_buy; a node before it said so: by type)
sub buy_registrars ($facts) {
    my %n;
    for my $row (grep { ($_->{feature} // '') eq 'domains' } @{ $facts // [] }) {
        for my $r (grep { ref $_ eq 'HASH' && defined $_->{name} } @{ (ref $row->{facts} eq 'HASH' ? $row->{facts}{registrars} : undef) // [] }) {
            my $ok = exists $r->{can_buy} ? ($r->{can_buy} ? 1 : 0) : (($r->{type} // '') =~ /^(?:porkbun|fake)$/ ? 1 : 0);
            $n{ $r->{name} } = 1 if $ok;
        }
    }
    return sort keys %n;
}
# the fleet request domains.buy's arguments from what an administrator typed (the API's domains-buy and the admin page's
# Buy a domain); dies with the sentence. A real order needs confirm (the domain again), cost (the dry run's price) and
# quote (the dry run's quote_id): all three, or none for a dry run.
sub request_args (%o) {
    my $d = lc(($o{domain} // '') =~ s/^\s+|\s+$|\.$//gr);
    die "'$d' is not a domain name\n" unless Hearth::Util::valid_domain($d) && $d =~ /\./;
    my ($confirm, $cost, $quote) = map { defined $_ && !ref $_ && length($_ =~ s/^\s+|\s+$//gr) ? $_ : undef } @o{qw(confirm cost quote)};
    my $n = grep { defined } $confirm, $cost, $quote;
    die "confirm, cost and quote_id go together: the domain typed again, the registrar's price and the dry run's quote (leave all three out for a dry run)\n" if $n && $n < 3;
    my $real = $n ? 1 : 0;
    if ($real) {
        die "type the domain's name, $d, to confirm the purchase\n" unless lc($confirm =~ s/^\s+|\s+$//gr) eq $d;
        die "cost is the price in dollars as the dry run said it (e.g. 9.73)\n" unless defined usd_to_cents($cost);
        die "quote_id is the id the dry run gave (a uuid): run the dry run again for one\n" unless defined norm_quote($quote);
    }
    return { domain => $d, years => 1, asked_by => $o{by}, asked_at => $o{now} // time, (defined $o{registrar} && length $o{registrar} ? (registrar => "$o{registrar}") : ()),
             ($real ? (confirm => "$confirm", cost => usd(usd_to_cents($cost)), quote => norm_quote($quote)) : ()) };
}
# a quote id as typed: a uuid, any case; undef for anything else
sub norm_quote ($v) { my $t = lc($v // ''); $t =~ s/^\s+|\s+$//g; return $t =~ /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/ ? $t : undef }
# the result of a domains.buy dry run, read back: the line request_buy ends with when nothing stands in the way --
# "ready to buy: <d> for $<p> at <registrar> (quote <uuid>)" (a node before identity 025 writes no quote)
sub ready_line ($result) {
    return undef unless defined $result;
    my ($d, $p, $r, $q) = $result =~ /^ready to buy: (\S+) for \$(\d+\.\d\d) at (\S+?)(?: \(quote ([0-9a-f-]{36})\))?$/m or return undef;
    return { domain => $d, price => $p, registrar => $r, quote_id => $q };
}
sub settings_table_ok ($dbh) { my ($ok) = eval { $dbh->selectrow_array("SELECT to_regclass('identity.settings') IS NOT NULL") }; return $ok ? 1 : 0 }
# Set the realm's values: max_usd => / per_day => (a key left out stays as it is; undef, '' or 'default' = the config
# file's again). by => { account_id, email }, via => page|api|cli, audit => sub ($account_id, $event, \%details) (the
# identity store's). Each change is audited settings.changed { name, from, to }. Answers settings_view after it.
sub set_realm ($dbh, $cfg, %o) {
    die "the realm's settings are not in the database yet (identity 019): sudo hearth apply on an identity node\n" unless settings_table_ok($dbh);
    my %to;
    $to{max} = parse_max_usd($o{max_usd}) if exists $o{max_usd};
    $to{pd} = parse_per_day($o{per_day}) if exists $o{per_day};
    die "nothing to set: max_usd and/or per_day\n" unless %to;
    my $before = settings($cfg, $dbh);
    my $by = ref $o{by} eq 'HASH' ? $o{by} : {};
    my $who = $by->{email} // $o{via} // '';
    for my $k (sort keys %to) {
        my ($name, $val) = $k eq 'max' ? (SETTING_MAX, defined $to{max} ? usd($to{max}) : undef) : (SETTING_PER_DAY, $to{pd});
        if (defined $val) { $dbh->do('INSERT INTO identity.settings (name, value, updated_at, updated_by) VALUES (?, ?, now(), ?) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by', undef, $name, $val, $who) }
        else { $dbh->do('DELETE FROM identity.settings WHERE name = ?', undef, $name) }
    }
    # the shipped guard sets the DEFAULT registrar's cap (identity 027): a cap of its own that account had gives way to this one
    if (exists $to{max} && Hearth::Domains::Policy::table_ok($dbh)) {
        my ($def) = Hearth::Domains::Policy::default_registrar($dbh, candidates => $o{candidates});
        my $row = defined $def ? Hearth::Domains::Policy::row($dbh, $def) : undef;
        if ($row && defined $row->{max_cents}) {
            my $was = Hearth::Domains::Policy::cap_words(Hearth::Domains::Policy::cap($dbh, $cfg, $def, default => $def));
            $dbh->do('UPDATE identity.registrar_policies SET max_cents = NULL, window_days = NULL, updated_at = now(), updated_by = ? WHERE registrar = ?', undef, $who, $def);
            $o{audit}->($by->{account_id}, 'settings.changed', { name => 'registrar_cap', registrar => $def, from => $was, to => Hearth::Domains::Policy::cap_words(Hearth::Domains::Policy::cap($dbh, $cfg, $def, default => $def)), ($o{via} ? (via => $o{via}) : ()), (defined $by->{email} ? (by => $by->{email}) : ()) }) if $o{audit};
        }
    }
    my $after = settings($cfg, $dbh);
    if ($o{audit}) {
        for my $k (sort keys %to) {
            my ($name, $from, $now, $src) = $k eq 'max' ? (SETTING_MAX, usd($before->{max_cents}), usd($after->{max_cents}), $after->{from}{max_usd}) : (SETTING_PER_DAY, $before->{per_day}, $after->{per_day}, $after->{from}{per_day});
            $o{audit}->($by->{account_id}, 'settings.changed', { name => $name, from => $from, to => $now, ($src eq 'config' ? (default => JSON::PP::true) : ()), ($o{via} ? (via => $o{via}) : ()), (defined $by->{email} ? (by => $by->{email}) : ()) });
        }
    }
    return settings_view($dbh, $cfg, candidates => $o{candidates});
}
# the two numbers for the page, the API and the CLI: { max_usd ("25.00"), per_day, on, from {..}, config {max_usd, per_day},
# custom, updated_at, updated_by, stored }. cfg is the asking node's config: on a login or API node the config's fallback is
# the domains nodes' (their facts, config => {...} given by the caller) -- the purchase reads its own node's.
# Since identity 027 the ceiling is the DEFAULT registrar's cap (Hearth::Domains::Policy): where that account has a cap of
# its own, max_usd and on say it ("0.00" with on true and unlimited true: no limit), from.max_usd is realm; beside the
# fields as they were: registrar (the default registrar, or null), registrar_from (realm|only), days, unlimited, cap_from
# (registrar|realm|config|default). candidates => [ the accounts that buy by API ] names the default when none is chosen.
sub settings_view ($dbh, $cfg, %o) {
    my $c = $o{config} // config_values($cfg);
    my $r = $dbh ? realm_values($dbh) : { };
    my $max = $r->{max_cents} // $c->{max_cents};
    my ($def, $def_from) = $dbh ? Hearth::Domains::Policy::default_registrar($dbh, candidates => $o{candidates}) : (undef, undef);
    my $cap = defined $def ? Hearth::Domains::Policy::cap($dbh, $cfg, $def, default => $def, config => $c) : undef;
    my $own = $cap && $cap->{from} eq 'registrar' ? 1 : 0;
    $max = $cap->{unlimited} ? 0 : $cap->{max_cents} if $own;
    # the older guard not set: the default cap holds at the default registrar ($100 in any 7 days)
    my $dflt = ($cap && !$own && $cap->{from} eq 'default' && !$cap->{off}) ? 1 : 0;
    $max = $cap->{max_cents} if $dflt;
    my $on = ($own || $dflt) ? 1 : $max > 0 ? 1 : 0;
    return { max_usd => usd($max), per_day => $r->{per_day} // $c->{per_day}, on => ($on ? JSON::PP::true : JSON::PP::false),
             registrar => $def, registrar_from => $def_from, days => (($own || $dflt) ? $cap->{days} : 1), unlimited => (($own && $cap->{unlimited}) ? JSON::PP::true : JSON::PP::false),
             cap_from => ($cap ? $cap->{from} : ($max > 0 ? (defined $r->{max_cents} ? 'realm' : 'config') : 'default')),
             from => { max_usd => (($own || defined $r->{max_cents}) ? 'realm' : 'config'), per_day => (defined $r->{per_day} ? 'realm' : 'config') },
             config => { max_usd => usd($c->{max_cents}), per_day => $c->{per_day} },
             custom => ((defined $r->{max_cents} || defined $r->{per_day}) ? JSON::PP::true : JSON::PP::false), updated_at => $r->{updated_at}, updated_by => $r->{updated_by},
             stored => ($dbh && settings_table_ok($dbh) ? JSON::PP::true : JSON::PP::false), max_usd_max => MAX_USD_MAX, per_day_max => PER_DAY_MAX };
}

sub table_ok ($dbh) { my ($ok) = eval { $dbh->selectrow_array("SELECT to_regclass('identity.domain_purchases') IS NOT NULL") }; return $ok ? 1 : 0 }
sub need_table ($dbh) { die "domains: the purchases table is not in the database yet (identity 024): sudo hearth apply on an identity node after the upgrade\n" unless table_ok($dbh); return 1 }
sub quotes_ok ($dbh) { my ($ok) = eval { $dbh->selectrow_array("SELECT to_regclass('identity.domain_quotes') IS NOT NULL") }; return $ok ? 1 : 0 }
sub need_quotes ($dbh) { die "domains: the quotes table is not in the database yet (identity 025): sudo hearth apply on an identity node after the upgrade\n" unless quotes_ok($dbh); return 1 }

# ---- quotes (identity 025): a dry run's price, for one domain at one registrar account, good for QUOTE_MINUTES and one order
sub mint_quote ($x, $d, $cents, $years) {
    return undef unless quotes_ok($x->{dbh});
    return $x->{dbh}->selectrow_hashref(q{INSERT INTO identity.domain_quotes (domain, registrar, years, cost_cents, by_who, node, expires_at) VALUES (?, ?, ?, ?, ?, ?, now() + make_interval(mins => ?))
                                          RETURNING quote_id::text AS quote_id, to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at},
                                        undef, $d, $x->{registrar}, $years, $cents, $x->{by} // '', $x->{node} // '', QUOTE_MINUTES);
}
sub quote_row ($dbh, $qid) {
    return undef unless defined $qid && quotes_ok($dbh);
    return $dbh->selectrow_hashref(q{SELECT quote_id::text AS quote_id, domain, registrar, years, cost_cents, purchase_id, used_at::text AS used_at, expires_at::text AS expires_at,
                                            (used_at IS NOT NULL) AS used, (expires_at <= now()) AS expired FROM identity.domain_quotes WHERE quote_id = ?::uuid}, undef, $qid);
}
# what is wrong with the quote for this order (empty: fine) -- every refusal says to run the dry run again
sub quote_refusals ($x, $q, $qid, $d, $years) {
    return ("no such quote ($qid): run the dry run again for one") unless $q;
    my @p;
    push @p, "that quote is for $q->{domain}, not $d" if $q->{domain} ne $d;
    push @p, "that quote is at the registrar account $q->{registrar}, not $x->{registrar}" if $q->{registrar} ne $x->{registrar};
    push @p, "that quote is for $q->{years} year" . ($q->{years} == 1 ? '' : 's') . ", not $years" if $q->{years} != $years;
    push @p, "that quote was used already (on $q->{used_at}): a quote is good for one order" if $q->{used};
    push @p, "that quote expired ($q->{expires_at}): a quote is good for " . QUOTE_MINUTES . ' minutes' if !$q->{used} && $q->{expired};
    return map { "$_ -- run the dry run again for a new quote" } @p;
}

# '9.73', '$9.73', '9' -> cents; undef for anything else
sub usd_to_cents ($v) {
    return undef unless defined $v && !ref $v && $v =~ /^\s*\$?(\d+)(?:\.(\d{1,2}))?\s*$/;
    return $1 * 100 + (defined $2 ? ($2 . ('0' x (2 - length $2))) + 0 : 0);
}
sub usd ($cents) { return defined $cents ? sprintf('%d.%02d', int($cents / 100), $cents % 100) : '?' }

sub _now ($x) { return $x->{now} // time }
sub _audit ($x, $event, %d) { return unless $x->{audit}; eval { $x->{audit}->($event, %d, registrar => $x->{registrar}, by => $x->{by}, node => $x->{node}); 1 } }

my $COLS = q{purchase_id, domain, registrar, years, cost_cents, idem_key, state, order_id, request_id, error, by_who, node,
             sent_at::text AS sent_at, extract(epoch FROM sent_at)::bigint AS sent_epoch, ended_at::text AS ended_at, answer::text AS answer};
sub _row ($r) { return undef unless $r; $r->{answer} = defined $r->{answer} ? eval { JSON::PP->new->decode($r->{answer}) } : undef; $r->{$_} += 0 for grep { defined $r->{$_} } qw(purchase_id years cost_cents sent_epoch); return $r }
sub rows ($dbh, $domain = undef, %o) {
    return () unless table_ok($dbh);
    my $sql = "SELECT $COLS FROM identity.domain_purchases" . (defined $domain ? ' WHERE domain = ?' : '') . ' ORDER BY sent_at DESC, purchase_id DESC LIMIT ?';
    return map { _row($_) } @{ $dbh->selectall_arrayref($sql, { Slice => {} }, (defined $domain ? (lc $domain) : ()), $o{limit} // 20) };
}
sub open_row ($dbh, $domain) { return _row($dbh->selectrow_hashref("SELECT $COLS FROM identity.domain_purchases WHERE domain = ? AND state = 'sent'", undef, lc $domain)) }
sub ordered_row ($dbh, $domain) { return _row($dbh->selectrow_hashref("SELECT $COLS FROM identity.domain_purchases WHERE domain = ? AND state = 'ordered' ORDER BY sent_at DESC LIMIT 1", undef, lc $domain)) }
# an item for the API and --json: the row without the key's secrecy concerns (the key is no secret; it is shown so a person
# can match it with the registrar's record)
sub item ($r) {
    return undef unless $r;
    return { purchase_id => $r->{purchase_id}, domain => $r->{domain}, registrar => $r->{registrar}, years => $r->{years}, cost_cents => $r->{cost_cents}, price => usd($r->{cost_cents}),
             state => $r->{state}, order_id => $r->{order_id}, request_id => $r->{request_id}, error => $r->{error}, idempotency_key => $r->{idem_key}, by => $r->{by_who}, node => $r->{node},
             sent_at => $r->{sent_at}, ended_at => $r->{ended_at} };
}

sub _check_domain ($domain) {
    my $d = lc(($domain // '') =~ s/^\s+|\s+$|\.$//gr);
    die "domains: '$d' is not a domain name\n" unless Hearth::Util::valid_domain($d) && $d =~ /\./;
    return $d;
}
sub _need_buy ($x) {
    my $p = $x->{provider} or die "domains: no registrar account to buy from (hearth registrar providers; --registrar <name>)\n";
    die "domains: the registrar account $x->{registrar} (type " . $p->type . ") cannot register domains through its API: buy it at the registrar's site, then hearth domains import\n"
        unless $p->can('buy') && $p->can('buy') != Hearth::Registrar::Provider->can('buy');
    return $p;
}

# the registrar's word on one name: { available, premium, price_cents, price, error }
sub availability ($p, $d) {
    my ($a) = grep { ($_->{domain} // '') eq $d } $p->check_available($d);
    die "domains: the registrar did not answer for $d\n" unless $a;
    die "domains: the registrar could not say whether $d is available: $a->{error}\n" if defined $a->{error} && length $a->{error};
    my $cents = $a->{price_cents} // usd_to_cents($a->{price});
    return { %$a, price_cents => $cents };
}

# the TLD's registration requirements where the driver can ask (undef where it cannot); `refused` set, in words, when the
# registrar does not register the TLD through its API
sub requirements ($p, $d) {
    return undef unless $p->can('registration_requirements');
    my $tld = (split /\./, $d, 2)[1];
    my $r = $p->registration_requirements($tld);
    $r->{refused} = ".$r->{tld} can only be registered on the registrar's website, not through its API: buy $d there (then hearth domains add $d)"
        if defined $r->{api_registerable} && !$r->{api_registerable};
    return $r;
}
sub requirement_words ($r) {
    my @l;
    push @l, 'the registrant\'s address must be validated' if $r->{requires_validated_address};
    push @l, 'WHOIS privacy ' . ($r->{whois_privacy_supported} ? 'is supported' : 'is NOT supported: the registrant\'s details are public') if defined $r->{whois_privacy_supported};
    push @l, "registered for $r->{years} year" . ($r->{years} == 1 ? '' : 's') if defined $r->{years} && $r->{years} =~ /^\d+$/;
    return @l ? (".$r->{tld}: " . join('; ', @l) . '.') : ();
}

# the registrar account's cap (Hearth::Domains::Policy): the options that say which account is the default registrar --
# the candidates the context names, else the realm's choice, else the account named here (a context from before the
# registrar rules, a test, a pool of one)
sub cap_opts ($x) {
    return (candidates => $x->{registrars}) if ref $x->{registrars} eq 'ARRAY';
    my ($def) = Hearth::Domains::Policy::default_registrar($x->{dbh});
    return (default => $def // $x->{registrar});
}
sub cap_of ($x) { return Hearth::Domains::Policy::cap($x->{dbh}, $x->{cfg}, $x->{registrar}, cap_opts($x)) }
# the cap's verdict on $cents for $d (undef: fine); typed => 1 for the price as typed (the older words)
sub cap_refusal ($x, $cents, $d, %o) {
    return Hearth::Domains::Policy::cap_refusal($x->{dbh}, $x->{cfg}, $x->{registrar}, $cents, cap_opts($x), except => $d, %o);
}
# the buyer may buy at this account (Hearth::Domains::Policy::may_purchase); () when no buyer is named (root, a test)
sub buyer_refusal ($x) {
    return () unless defined $x->{buyer} && length $x->{buyer};
    my ($ok, $why) = Hearth::Domains::Policy::may_purchase($x->{dbh}, $x->{buyer}, $x->{registrar});
    return $ok ? () : ($why);
}

# what is wrong with buying $d at the registrar's word $a (empty: fine)
sub refusals ($x, $d, $a) {
    my @p;
    push @p, "$d is not available at the registrar" unless $a->{available};
    push @p, "$d is a premium name: the registrar's API does not register those (buy it at the registrar's site if at all)" if $a->{premium};
    push @p, "the registrar gave no price for $d" unless defined $a->{price_cents} && $a->{price_cents} > 0;
    my $why = cap_refusal($x, $a->{price_cents}, $d);
    push @p, $why if defined $why;
    push @p, buyer_refusal($x);
    return @p;
}

sub _count_today ($x, $d) {
    my ($n) = $x->{dbh}->selectrow_array(q{SELECT count(*) FROM identity.domain_purchases WHERE state IN ('sent', 'ordered') AND domain <> ? AND sent_at > now() - interval '24 hours'}, undef, $d);
    return $n + 0;
}

sub quote ($x, $domain, %o) {
    my $d = _check_domain($domain);
    my $p = _need_buy($x);
    my $years = $o{years} // 1;
    my $s = settings($x->{cfg}, $x->{dbh});
    my $open = table_ok($x->{dbh}) ? (open_row($x->{dbh}, $d) // ordered_row($x->{dbh}, $d)) : undef;
    my $req = requirements($p, $d);
    die "domains: $req->{refused}\n" if $req && $req->{refused};
    my $a = availability($p, $d);
    my @p = refusals($x, $d, $a);
    my $dry;
    if (!grep { !/^buying is switched off|over the ceiling|over the cap/ } @p) {      # the registrar's own dry run, whenever the name itself may be bought
        $dry = eval { $p->buy($d, cost_cents => $a->{price_cents}, years => $years, dry_run => 1) };
        push @p, 'the registrar\'s dry run refused it: ' . (Hearth::Util::errmsg($@) =~ s/^\S+ \([^)]*\): //r) unless $dry;
    }
    my @w = ("$d at the registrar account $x->{registrar}: " . ($a->{available} ? 'available' : 'NOT available') . ($a->{premium} ? ', a PREMIUM name' : '')
             . (defined $a->{price_cents} ? ", \$" . usd($a->{price_cents}) . " for $years year" . ($years == 1 ? '' : 's') : '') . (defined $a->{renewal_price} ? " (renews at \$$a->{renewal_price})" : '') . '.');
    if ($dry) {
        my $ans = ref $dry->{answer} eq 'HASH' ? $dry->{answer} : {};
        push @w, 'The registrar\'s dry run: nothing bought' . (defined $dry->{balance} ? "; the account's credit: \$$dry->{balance}" : '')
               . (join('', map { defined $ans->{$_} && !ref $ans->{$_} ? "; $_: $ans->{$_}" : '' } qw(payWith paymentMethod message)) ) . (defined $dry->{request_id} ? " (request $dry->{request_id})" : '') . '.';
    }
    push @w, requirement_words($req) if $req;
    my $cap = cap_of($x);
    push @w, "Cap at $x->{registrar}: " . ($cap->{off} ? 'buying is off (the older guard, ' . ($cap->{from} eq 'realm' ? 'the realm\'s setting' : 'features.domains.buy.max_usd') . ', is 0; or give the account a cap of its own)'
                                          : Hearth::Domains::Policy::cap_words($cap) . ($cap->{from} eq 'realm' ? ' (the realm\'s setting)' : $cap->{from} eq 'config' ? ' (features.domains.buy.max_usd)' : ''))
           . "; at most $s->{per_day} order" . ($s->{per_day} == 1 ? '' : 's') . ' in any 24 hours.';
    push @w, "An earlier order of $d is " . ($open->{state} eq 'ordered' ? "done: order $open->{order_id} on $open->{sent_at}" : "unresolved since $open->{sent_at}: running the order again sends the same key and gets its first answer") . '.' if $open;
    my $qt = @p ? undef : mint_quote($x, $d, $a->{price_cents}, $years);
    if ($qt) {
        push @w, "Quote $qt->{quote_id}: \$" . usd($a->{price_cents}) . " for $d, good until $qt->{expires_at} and for one order.";
        push @w, "To buy it: sudo hearth domains buy $d --registrar $x->{registrar} --confirm $d --cost " . usd($a->{price_cents}) . " --quote $qt->{quote_id}";
    }
    elsif (!@p) { push @w, 'No quote could be made: the quotes table is not in the database yet (identity 025): sudo hearth apply on an identity node after the upgrade.' }
    return { quote_id => ($qt ? $qt->{quote_id} : undef), quote_expires_at => ($qt ? $qt->{expires_at} : undef), domain => $d, registrar => $x->{registrar}, years => $years, available => ($a->{available} ? 1 : 0), premium => ($a->{premium} ? 1 : 0), price_cents => $a->{price_cents}, price => usd($a->{price_cents}),
             renewal_price => $a->{renewal_price}, requirements => ($req ? { map { ($_ => $req->{$_}) } qw(tld api_registerable requires_validated_address whois_privacy_supported years) } : undef), ceiling_cents => (($cap->{off} || $cap->{unlimited}) ? 0 : $cap->{max_cents}), per_day => $s->{per_day},
             cap => { max_usd => usd($cap->{unlimited} ? 0 : $cap->{max_cents}), days => $cap->{days}, unlimited => ($cap->{unlimited} ? 1 : 0), off => ($cap->{off} ? 1 : 0), from => $cap->{from} }, dry_run => 1, registrar_dry_run => ($dry ? { balance => $dry->{balance}, request_id => $dry->{request_id} } : undef),
             words => \@w, problems => \@p, open => item($open) };
}

sub buy ($x, $domain, %o) {
    my $d = _check_domain($domain);
    my $dbh = $x->{dbh};
    need_table($dbh);
    my $p = _need_buy($x);
    my $years = $o{years} // 1;
    die "domains: type the domain's name, $d, to confirm the purchase (--confirm $d)\n" unless lc(($o{confirm} // '') =~ s/^\s+|\s+$//gr) eq $d;
    my $typed = usd_to_cents($o{cost}) // die "domains: --cost is the price in dollars as the dry run said it (e.g. 9.73)\n";
    my $s = settings($x->{cfg}, $x->{dbh});
    my $why = cap_refusal($x, $typed, $d, typed => 1);
    die "domains: $why\n" if defined $why;
    my ($no) = buyer_refusal($x);
    die "domains: $no\n" if defined $no;
    need_quotes($dbh);
    my $qid = norm_quote($o{quote}) // die "domains: --quote is the quote id the dry run gave (sudo hearth domains buy $d without --confirm): a purchase names the quote it was priced by\n";
    my ($got) = $dbh->selectrow_array('SELECT pg_try_advisory_lock(hashtext(?))', undef, LOCK);
    die "domains: another purchase is being made right now (one at a time): try again in a minute\n" unless $got;
    my $r = eval { _buy_locked($x, $p, $d, $typed, $years, $s, $qid) };
    my $err = $@;
    $dbh->selectrow_array('SELECT pg_advisory_unlock(hashtext(?))', undef, LOCK);
    die $err unless $r;
    return $r;
}

sub _buy_locked ($x, $p, $d, $typed, $years, $s, $qid) {
    my $dbh = $x->{dbh};
    # an order the registrar took is never sent again
    if (my $done = ordered_row($dbh, $d)) {
        return { %{ item($done) }, replayed => 1, sent => 0, said => "$d was bought already: order $done->{order_id}, \$" . usd($done->{cost_cents}) . " on $done->{sent_at} (no second order is sent)" };
    }
    my $row = open_row($dbh, $d);
    if ($row) {
        # an order whose answer was lost: the SAME key again (the registrar replays the first answer), never a new one
        die "domains: an order of $d for \$" . usd($row->{cost_cents}) . " ($row->{years} year" . ($row->{years} == 1 ? '' : 's') . ") at $row->{registrar} is unresolved since $row->{sent_at}: run it again with exactly that account and price (--cost " . usd($row->{cost_cents}) . ") -- a different order would need another key and could buy twice\n"
            if $row->{registrar} ne $x->{registrar} || $row->{cost_cents} != $typed || $row->{years} != $years;
        die "domains: the order of $d sent $row->{sent_at} (key $row->{idem_key}) never got an answer, and the registrar replays a key for 24 hours only: look in the account (sudo hearth registrar domains --provider $row->{registrar}); "
          . "if $d is not there, sudo hearth domains buy $d --mark-failed, then buy again\n"
            if _now($x) - $row->{sent_epoch} > REPLAY_SECONDS;
        # the order that was sent named its quote: running it again names the same one (an order from before identity 025 had none)
        my ($was) = $dbh->selectrow_array('SELECT quote_id::text FROM identity.domain_quotes WHERE purchase_id = ?', undef, $row->{purchase_id});
        die "domains: the unresolved order of $d was made with the quote $was: run it again with --quote $was (the same order, the same key)\n" if defined $was && $was ne $qid;
        _audit($x, 'domain.buy-resent', domain => $d, idempotency_key => $row->{idem_key}, cost_cents => $row->{cost_cents}, purchase_id => $row->{purchase_id});
        return _send($x, $p, $row, resent => 1);
    }
    # the dry run's quote: this domain, this account, unused, within its time (the price is compared below, after the registrar's)
    my $q = quote_row($dbh, $qid);
    my @qp = quote_refusals($x, $q, $qid, $d, $years);
    die "domains: $qp[0]\n" if @qp;
    my $n = _count_today($x, $d);
    die "domains: $n order" . ($n == 1 ? '' : 's') . " in the last 24 hours already (" . ($s->{from}{per_day} eq 'realm' ? 'the realm\'s setting' : 'features.domains.buy.per_day') . " is $s->{per_day})\n" if $n >= $s->{per_day};
    # the TLD first: one the registrar registers only on its website is refused before anything else
    my $req = requirements($p, $d);
    die "domains: $req->{refused}\n" if $req && $req->{refused};
    # the registrar's own price now: what was typed must be exactly it
    my $a = availability($p, $d);
    my @no = refusals($x, $d, $a);
    die "domains: $d cannot be bought: " . join('; ', @no) . "\n" if @no;
    die "domains: the registrar's price for $d is \$" . usd($a->{price_cents}) . " now, not \$" . usd($typed) . ": nothing was bought (run the dry run again and confirm its price)\n" unless $a->{price_cents} == $typed;
    die "domains: the quote $qid priced $d at \$" . usd($q->{cost_cents}) . ", not \$" . usd($typed) . ": nothing was bought (run the dry run again for a new quote)\n" unless $q->{cost_cents} == $typed;
    my $dry = eval { $p->buy($d, cost_cents => $typed, years => $years, dry_run => 1) };
    die "domains: the registrar's dry run refused the order: " . (Hearth::Util::errmsg($@) =~ s/^\S+ \([^)]*\): //r) . " -- nothing was bought\n" unless $dry;
    # the quote is spent first (one statement: two orders naming one quote cannot both pass), then the key goes into the
    # database BEFORE the order leaves (committed: a crash after this still knows it); a quote spent by an order that then
    # failed stays spent -- a new attempt runs the dry run again
    my $spent = $dbh->do(q{UPDATE identity.domain_quotes SET used_at = now() WHERE quote_id = ?::uuid AND used_at IS NULL AND expires_at > now()}, undef, $qid);
    die "domains: the quote $qid was used or ran out just now: nothing was bought (run the dry run again for a new quote)\n" unless $spent && $spent ne '0E0';
    my $key = $p->can('new_key') ? $p->new_key : _uuid();
    $dbh->do(q{INSERT INTO identity.domain_purchases (domain, registrar, years, cost_cents, idem_key, state, by_who, node) VALUES (?, ?, ?, ?, ?, 'sent', ?, ?)}, undef,
             $d, $x->{registrar}, $years, $typed, $key, $x->{by} // '', $x->{node} // '');
    $row = open_row($dbh, $d);
    $dbh->do('UPDATE identity.domain_quotes SET purchase_id = ? WHERE quote_id = ?::uuid', undef, $row->{purchase_id}, $qid);
    _audit($x, 'domain.buy-sent', domain => $d, idempotency_key => $key, cost_cents => $typed, purchase_id => $row->{purchase_id}, quote_id => $qid);
    return _send($x, $p, $row);
}

sub _send ($x, $p, $row, %o) {
    my $dbh = $x->{dbh};
    my $d = $row->{domain};
    my $r = eval { $p->buy($d, cost_cents => $row->{cost_cents}, years => $row->{years}, idem_key => $row->{idem_key}) };
    my $err = $@;
    my $last = $p->can('last_call') ? $p->last_call : {};
    if ($r) {
        my $ans = JSON::PP->new->canonical->encode(ref $r->{answer} eq 'HASH' ? $r->{answer} : { order_id => $r->{order_id} });
        $dbh->do(q{UPDATE identity.domain_purchases SET state = 'ordered', order_id = ?, request_id = ?, answer = ?::jsonb, error = NULL, ended_at = now() WHERE purchase_id = ?}, undef,
                 $r->{order_id}, $r->{request_id} // $last->{request_id}, $ans, $row->{purchase_id});
        _audit($x, 'domain.bought', domain => $d, order_id => $r->{order_id}, cost_cents => $row->{cost_cents}, idempotency_key => $row->{idem_key}, request_id => $r->{request_id}, purchase_id => $row->{purchase_id}, resent => ($o{resent} ? 1 : 0));
        my $done = _row($dbh->selectrow_hashref("SELECT $COLS FROM identity.domain_purchases WHERE purchase_id = ?", undef, $row->{purchase_id}));
        return { %{ item($done) }, replayed => ($o{resent} ? 1 : 0), sent => 1, balance => $r->{balance},
                 said => "$d is bought: order " . ($r->{order_id} // '?') . ", \$" . usd($row->{cost_cents}) . " at $x->{registrar}" . ($o{resent} ? ' (the earlier order\'s key, sent again: the registrar\'s answer to it)' : '')
                       . ". Next, when it is to be served: sudo hearth domains add $d --registrar $x->{registrar} (its zone, mail, certificate, then its nameservers at the registrar)." };
    }
    my $words = Hearth::Util::errmsg($err) =~ s/^\S+ \([^)]*\): //r;
    my $definitive = exists $last->{definitive} ? $last->{definitive} : 1;
    if ($definitive) {
        $dbh->do(q{UPDATE identity.domain_purchases SET state = 'failed', error = ?, request_id = ?, ended_at = now() WHERE purchase_id = ?}, undef, $words, $last->{request_id}, $row->{purchase_id});
        _audit($x, 'domain.buy-failed', domain => $d, error => $words, idempotency_key => $row->{idem_key}, request_id => $last->{request_id}, purchase_id => $row->{purchase_id});
        die "domains: the registrar refused the order of $d: $words -- nothing was bought\n";
    }
    $dbh->do(q{UPDATE identity.domain_purchases SET error = ?, request_id = coalesce(?, request_id) WHERE purchase_id = ?}, undef, $words, $last->{request_id}, $row->{purchase_id});
    _audit($x, 'domain.buy-unknown', domain => $d, error => $words, idempotency_key => $row->{idem_key}, purchase_id => $row->{purchase_id});
    die "domains: no answer to the order of $d ($words). The order's key is kept: run the same command again within 24 hours -- it sends the same key and the registrar answers the first order, never a second one\n";
}

# an unresolved order the administrator found was never made (after looking in the account): failed by hand
sub resolve ($x, $domain, %o) {
    my $d = _check_domain($domain);
    need_table($x->{dbh});
    my $row = open_row($x->{dbh}, $d) or die "domains: no unresolved order of $d\n";
    die "domains: the order of $d was sent $row->{sent_at}: within 24 hours running it again resolves it (the registrar replays the first answer) -- --mark-failed is for an order older than that\n"
        if _now($x) - $row->{sent_epoch} <= REPLAY_SECONDS && !$o{force};
    $x->{dbh}->do(q{UPDATE identity.domain_purchases SET state = 'failed', error = coalesce(error || '; ', '') || ?, ended_at = now() WHERE purchase_id = ?}, undef, 'marked failed by ' . ($x->{by} // 'hand'), $row->{purchase_id});
    _audit($x, 'domain.buy-failed', domain => $d, error => 'marked failed by hand', idempotency_key => $row->{idem_key}, purchase_id => $row->{purchase_id});
    return { domain => $d, said => "the order of $d sent $row->{sent_at} is marked failed: a new attempt gets a new key" };
}

sub _uuid () {
    open my $fh, '<:raw', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read($fh, my $b, 16) == 16 or die "cannot read /dev/urandom: $!\n";
    my @b = unpack 'C16', $b; $b[6] = ($b[6] & 0x0f) | 0x40; $b[8] = ($b[8] & 0x3f) | 0x80;
    return sprintf '%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x', @b;
}

1;
