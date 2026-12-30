package Hearth::Domains::Buy;
use v5.36;
use JSON::PP ();
use POSIX ();
use Hearth::Util ();

# Buying a domain (docs/domains.md "Buying a domain"): the one place Hearth spends money at a registrar, so every step is
# guarded. `hearth domains buy` and the fleet request domains.buy (the admin ability domains-buy) both come here, on the
# node that holds the domains vip and the registrar account -- never from a timer of its own, never by the checker.
#
#   quote($x, $domain, years => 1)    a DRY RUN: the registrar's availability answer (available, not premium, its price),
#                                     then the registrar's own dry run of the order (nothing bought, no row written);
#                                     { domain, registrar, years, available, premium, price_cents, price, ceiling_cents,
#                                       dry_run => 1, words => [...], problems => [...], open => the unresolved row or undef }
#   buy($x, $domain, confirm => $typed, cost => '9.73', years => 1)
#                                     the real order, refused unless every guard holds:
#     1. features.domains.buy.max_usd above 0 (0, the default: buying is off) and the price at or under it;
#     2. the domain typed again (confirm) and the price typed in dollars (cost) EQUAL to the registrar's own price now
#        (from its availability answer, never a caller's number alone; the registrar refuses a wrong one too: COST_MISMATCH);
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
# by (who asks), node (this host), audit => sub ($event, %details) (optional), now (tests) }

use constant LOCK => 'hearth.domains.buy';
use constant REPLAY_SECONDS => 24 * 3600;     # the registrar replays an Idempotency-Key's answer this long

sub settings ($cfg) {
    my $f = ref $cfg->{features} eq 'HASH' && ref $cfg->{features}{domains} eq 'HASH' && ref $cfg->{features}{domains}{buy} eq 'HASH' ? $cfg->{features}{domains}{buy} : {};
    my $max = $f->{max_usd};
    my $cents = defined $max && !ref $max && $max =~ /^\s*(\d+)(?:\.(\d{1,2}))?\s*$/ ? $1 * 100 + (defined $2 ? ($2 . ('0' x (2 - length $2))) + 0 : 0) : 0;
    my $pd = $f->{per_day};
    return { max_cents => $cents, per_day => (defined $pd && !ref $pd && $pd =~ /^\d+$/ ? $pd + 0 : 1) };
}

sub table_ok ($dbh) { my ($ok) = eval { $dbh->selectrow_array("SELECT to_regclass('identity.domain_purchases') IS NOT NULL") }; return $ok ? 1 : 0 }
sub need_table ($dbh) { die "domains: the purchases table is not in the database yet (identity 024): sudo hearth apply on an identity node after the upgrade\n" unless table_ok($dbh); return 1 }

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

# what is wrong with buying $d at the registrar's word $a (empty: fine)
sub refusals ($x, $d, $a) {
    my $s = settings($x->{cfg});
    my @p;
    push @p, "$d is not available at the registrar" unless $a->{available};
    push @p, "$d is a premium name: the registrar's API does not register those (buy it at the registrar's site if at all)" if $a->{premium};
    push @p, "the registrar gave no price for $d" unless defined $a->{price_cents} && $a->{price_cents} > 0;
    push @p, 'buying is switched off: features.domains.buy.max_usd is 0 (set it, e.g. 25, in a config drop-in on the domains nodes)' unless $s->{max_cents} > 0;
    push @p, "the price, \$" . usd($a->{price_cents}) . ", is over the ceiling features.domains.buy.max_usd (\$" . usd($s->{max_cents}) . ')'
        if $s->{max_cents} > 0 && defined $a->{price_cents} && $a->{price_cents} > $s->{max_cents};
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
    my $s = settings($x->{cfg});
    my $open = table_ok($x->{dbh}) ? (open_row($x->{dbh}, $d) // ordered_row($x->{dbh}, $d)) : undef;
    my $req = requirements($p, $d);
    die "domains: $req->{refused}\n" if $req && $req->{refused};
    my $a = availability($p, $d);
    my @p = refusals($x, $d, $a);
    my $dry;
    if (!grep { !/^buying is switched off|over the ceiling/ } @p) {      # the registrar's own dry run, whenever the name itself may be bought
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
    push @w, 'Ceiling: ' . ($s->{max_cents} ? "\$" . usd($s->{max_cents}) . ' an order' : 'none set -- buying is off (features.domains.buy.max_usd)') . "; at most $s->{per_day} order" . ($s->{per_day} == 1 ? '' : 's') . ' in any 24 hours.';
    push @w, "An earlier order of $d is " . ($open->{state} eq 'ordered' ? "done: order $open->{order_id} on $open->{sent_at}" : "unresolved since $open->{sent_at}: running the order again sends the same key and gets its first answer") . '.' if $open;
    push @w, "To buy it: sudo hearth domains buy $d --registrar $x->{registrar} --confirm $d --cost " . usd($a->{price_cents}) unless @p;
    return { domain => $d, registrar => $x->{registrar}, years => $years, available => ($a->{available} ? 1 : 0), premium => ($a->{premium} ? 1 : 0), price_cents => $a->{price_cents}, price => usd($a->{price_cents}),
             renewal_price => $a->{renewal_price}, requirements => ($req ? { map { ($_ => $req->{$_}) } qw(tld api_registerable requires_validated_address whois_privacy_supported years) } : undef), ceiling_cents => $s->{max_cents}, per_day => $s->{per_day}, dry_run => 1, registrar_dry_run => ($dry ? { balance => $dry->{balance}, request_id => $dry->{request_id} } : undef),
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
    my $s = settings($x->{cfg});
    die "domains: buying is switched off: features.domains.buy.max_usd is 0 (set it, e.g. 25, in a config drop-in on the domains nodes)\n" unless $s->{max_cents} > 0;
    die "domains: \$" . usd($typed) . " is over the ceiling features.domains.buy.max_usd (\$" . usd($s->{max_cents}) . ")\n" if $typed > $s->{max_cents};
    my ($got) = $dbh->selectrow_array('SELECT pg_try_advisory_lock(hashtext(?))', undef, LOCK);
    die "domains: another purchase is being made right now (one at a time): try again in a minute\n" unless $got;
    my $r = eval { _buy_locked($x, $p, $d, $typed, $years, $s) };
    my $err = $@;
    $dbh->selectrow_array('SELECT pg_advisory_unlock(hashtext(?))', undef, LOCK);
    die $err unless $r;
    return $r;
}

sub _buy_locked ($x, $p, $d, $typed, $years, $s) {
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
        _audit($x, 'domain.buy-resent', domain => $d, idempotency_key => $row->{idem_key}, cost_cents => $row->{cost_cents}, purchase_id => $row->{purchase_id});
        return _send($x, $p, $row, resent => 1);
    }
    my $n = _count_today($x, $d);
    die "domains: $n order" . ($n == 1 ? '' : 's') . " in the last 24 hours already (features.domains.buy.per_day is $s->{per_day})\n" if $n >= $s->{per_day};
    # the TLD first: one the registrar registers only on its website is refused before anything else
    my $req = requirements($p, $d);
    die "domains: $req->{refused}\n" if $req && $req->{refused};
    # the registrar's own price now: what was typed must be exactly it
    my $a = availability($p, $d);
    my @no = refusals($x, $d, $a);
    die "domains: $d cannot be bought: " . join('; ', @no) . "\n" if @no;
    die "domains: the registrar's price for $d is \$" . usd($a->{price_cents}) . " now, not \$" . usd($typed) . ": nothing was bought (run the dry run again and confirm its price)\n" unless $a->{price_cents} == $typed;
    my $dry = eval { $p->buy($d, cost_cents => $typed, years => $years, dry_run => 1) };
    die "domains: the registrar's dry run refused the order: " . (Hearth::Util::errmsg($@) =~ s/^\S+ \([^)]*\): //r) . " -- nothing was bought\n" unless $dry;
    # the key goes into the database BEFORE the order leaves (committed: a crash after this line still knows it)
    my $key = $p->can('new_key') ? $p->new_key : _uuid();
    $dbh->do(q{INSERT INTO identity.domain_purchases (domain, registrar, years, cost_cents, idem_key, state, by_who, node) VALUES (?, ?, ?, ?, ?, 'sent', ?, ?)}, undef,
             $d, $x->{registrar}, $years, $typed, $key, $x->{by} // '', $x->{node} // '');
    $row = open_row($dbh, $d);
    _audit($x, 'domain.buy-sent', domain => $d, idempotency_key => $key, cost_cents => $typed, purchase_id => $row->{purchase_id});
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
