package Hearth::Identity::Account;
use v5.36;
use Hearth::Util ();

# What the account page (login.<base_domain>/account) and the API (api.<base_domain>, /api/v1/account and
# /addresses) say of an account's addresses and its footer switch: the rules in one place, over the identity
# store and the block links' store, which the caller hands in (a fake in tests) -- nothing here opens a database.
#
#   my $own     = Hearth::Identity::Account::own_domain($email, \@mail_domains);          # 'ann.example.com', or undef
#   my @rows    = Hearth::Identity::Account::masked_addresses($store, $id, own_domain => $own, blocklinks => $bl);
#   my @blocked = Hearth::Identity::Account::blocked_rows(@rows);
#   my @domains = Hearth::Identity::Account::domains_of($store, $id, $own);
#   my $on      = Hearth::Identity::Account::footer_link($bl, $id);                # 1 | 0, undef without the opt-out table
#   Hearth::Identity::Account::set_footer_link($store, $bl, $id, $on, via => 'api');   # the opt-out row and the audit event

# the account's own domain (ann@example.com: ann.example.com, Hearth::Util::own_domain), or undef when its address is not
# under one of the mail domains given (base_domain and features.mail.domains): no domain is served for it then
sub own_domain ($email, $domains) {
    my ($domain) = lc($email // '') =~ /@(.+)$/;
    return (grep { $_ eq ($domain // '') } @{ $domains // [] }) ? Hearth::Util::own_domain($email) : undef;
}

# The account's masked addresses as the page lists them: its exact alias rows (a blocked address is a paused row; an
# administrator's alias, forward or catch-all is a row too) and the addresses the block links saw mail come to -- at its
# own domain, or through a catch-all -- that have no row. Each: address, state (delivering | blocked), kind (domain |
# alias | forward | catchall), forward_to, row (1 when it is an alias row), when mail last came (last_seen, messages),
# and for a blocked one when and through what it was blocked (blocked_at, blocked_via, blocked_link: identity 008).
# Blocked ones first, then by when they were last seen, newest first, then by name. `own_domain` is own_domain()'s
# answer; `blocklinks` the Hearth::Mail::BlockLink::Store (undef, or without its table: the rows alone).
sub masked_addresses ($store, $id, %o) {
    my $own = $o{own_domain} // '';
    my (%by);
    for my $a (eval { $store->aliases_of($id) }) {
        my $addr = lc $a->{address};
        my ($domain) = $addr =~ /@(.+)$/;
        my $kind = $addr =~ /^@/ ? 'catchall' : $a->{forward_to} ? 'forward' : (length $own && $domain eq $own) ? 'domain' : 'alias';
        $by{$addr} = { address => $addr, state => (($a->{enabled} // 1) ? 'delivering' : 'blocked'), kind => $kind, forward_to => $a->{forward_to}, row => 1,
                       blocked_at => $a->{blocked_at}, blocked_via => $a->{blocked_via}, blocked_link => $a->{blocked_link} };
    }
    my $bl = $o{blocklinks};
    for my $r ($bl && eval { $bl->table_ok } ? eval { $bl->seen($id) } : ()) {
        my $addr = lc $r->{address};
        if (my $have = $by{$addr}) { $have->{last_seen} //= $r->{last_seen}; $have->{messages} //= $r->{messages}; next }
        next if $r->{kind} eq 'alias';                               # an alias that is a row no more: an administrator removed it
        $by{$addr} = { address => $addr, state => 'delivering', kind => $r->{kind}, last_seen => $r->{last_seen}, messages => $r->{messages} };
    }
    return sort { ($b->{state} eq 'blocked') <=> ($a->{state} eq 'blocked') || ($b->{last_seen} // '') cmp ($a->{last_seen} // '') || $a->{address} cmp $b->{address} } values %by;
}

# the blocked ones among the masked addresses, for the block list every page shares (the partial blocklist): the
# newest block first (identity 008's blocked_at; the rows that do not say when last), then by when mail last came, then by name
sub blocked_rows (@masked) {
    return sort { ($b->{blocked_at} // '') cmp ($a->{blocked_at} // '') || ($b->{last_seen} // '') cmp ($a->{last_seen} // '') || $a->{address} cmp $b->{address} }
           grep { $_->{state} eq 'blocked' } @masked;
}

# the domains whose mail reaches the account, as a whole: its own domain (when its address is under a mail domain)
# and the catch-alls an administrator pointed at it (a paused one is in the block list too): [ { domain, what, own |
# paused } ]
sub domains_of ($store, $id, $own) {
    my @out = $own ? ({ domain => $own, what => 'your own domain: every address at it is yours and lands in your mailbox', own => 1 }) : ();
    for my $a (grep { $_->{address} =~ /^@/ } eval { $store->aliases_of($id) }) {
        my $d = lc substr($a->{address}, 1);
        next if $own && $d eq $own;
        push @out, { domain => $d, what => ($a->{enabled} // 1) ? 'everything at this domain reaches you: a catch-all set up by an administrator' : 'its catch-all is paused: nothing at it reaches you until it is unblocked', paused => (($a->{enabled} // 1) ? 0 : 1) };
    }
    return @out;
}

# the footer in the account's incoming mail (the block link and the reply line, docs/mail.md "The click-to-block link"):
# 1 on (the default), 0 off (a row in mail.block_link_optout), undef when the suite has no such table (no mail feature,
# or one before its schema 003)
sub footer_link ($bl, $id) {
    return undef unless $bl && eval { $bl->optout_table_ok };
    return $bl->opted_out($id) ? 0 : 1;
}
# ...and the switch: on or off, with the audit event the Activity pages read (blocklink.on | blocklink.off; via => 'api' and
# token => a personal token's name ride along when given). Dies in
# plain words when the suite has no table.
sub set_footer_link ($store, $bl, $id, $on, %o) {
    die "The block link is not set up in this suite.\n" unless $bl && eval { $bl->optout_table_ok };
    my $want = $on ? 1 : 0;
    $bl->set_optout($id, $want ? 0 : 1);
    eval { $store->_audit($id, $want ? 'blocklink.on' : 'blocklink.off', { (defined $o{via} ? (via => $o{via}) : ()), (defined $o{token} ? (token => $o{token}) : ()) }) };
    return $want;
}

1;
