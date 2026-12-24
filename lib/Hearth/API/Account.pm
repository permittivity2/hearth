package Hearth::API::Account;
use v5.36;
use JSON::PP ();
use Hearth::Util ();
use Hearth::Identity::Account ();
use Hearth::Identity::Admin ();
use Hearth::Mail::BlockLink::Store ();
use Hearth::Quotas ();
use Hearth::Fleet::Requests ();
use Hearth::Fleet::Store ();

# The account's own half of the API (docs/api.md): what the account page at login.<base_domain>/account shows and
# does, as JSON for a script or an app holding a token. register($app) adds the abilities with $app->ability(...)
# (Hearth::API::App's one way to add a route); every one is for a signed-in account, GETs take a read token, writes a
# write token. The logic is the account page's: Hearth::Identity::Account (the own domain, the masked addresses, the
# footer switch) and Hearth::Identity::Store (the blocks, the audit), so the page and the API never disagree.
#
#   GET    /api/v1/account                  account: who the token is -- address, name, roles, status, since, the recovery address,
#                                           the own domain, the mailbox and drive limits and what they hold (Hearth::Quotas), the token
#   PATCH  /api/v1/account                  set-account: {display_name, recovery_email} -- a key given is set, one left out is kept,
#                                           null or "" clears
#   GET    /api/v1/account/activity         activity: the account's audit rows in words, newest first (?limit=, ?before=<id>)
#   GET    /api/v1/addresses                my-addresses: the own domain and every masked address known, with blocked
#   GET    /api/v1/blocks                   blocked-list: the blocked ones
#   POST   /api/v1/blocks                   block-address: {address} -> 201; mail to it is refused from then on
#   DELETE /api/v1/blocks/<address>         unblock-address
#   GET    /api/v1/settings/block-link      block-link: {enabled} -- the footer (the block link and the reply line) in incoming mail
#   PUT    /api/v1/settings/block-link      set-block-link: {enabled}
#
# The reply identity (a reply to mail that came to a masked address goes out from it) has no switch of its own: it is
# on for the whole suite (features.mail.reply_identity, docs/mail.md "Reply from the alias"), and the footer switch above
# turns its line in the footer off with the block link -- so there is no /settings/reply-identity here.
#
# Shared by Hearth::API::Admin: the stores on the app's one database handle (Hearth::App::store_for -- a fake in tests),
# the JSON body as a hash, the mail domains, a time as ISO 8601.

# ---- what both halves use ---------------------------------------------------------------------------------------------

# the block links' store, the quotas, the admin requests (undef without the fleet.requests table) and the fleet overview's
# store, each on the app's database handle (undef when it cannot be made -- scalar, so a failed eval never widens an argument list);
# a test sets a fake with $app->store_for('<key>', '<class>', $fake)
sub blocklinks ($app) { return scalar eval { $app->store_for('blocklinks', 'Hearth::Mail::BlockLink::Store') } }
sub quotas     ($app) { return scalar eval { $app->store_for('quotas', 'Hearth::Quotas') } }
sub requests   ($app) { my $rq = scalar eval { $app->store_for('requests', 'Hearth::Fleet::Requests') }; return $rq && eval { $rq->table_ok } ? $rq : undef }
sub fleet_store ($app) { return scalar eval { $app->store_for('fleet', 'Hearth::Fleet::Store') } }
# the mail domains: base_domain and features.mail.domains -- an account under one owns <local>.<domain>
sub mail_domains ($app) {
    my $m = $app->feature('mail');
    my %seen;
    return [ grep { !$seen{$_}++ } map { lc } ($app->base_domain, (ref $m->{domains} eq 'ARRAY' ? @{ $m->{domains} } : ())) ];
}
# the request's JSON body as a hash: {} for none, undef (a 400 rendered) when it is not a JSON object
sub body ($c) {
    my $raw = $c->req->body // '';
    return {} unless length $raw =~ s/^\s+|\s+$//gr;
    my $j = $c->req->json;
    return $j if ref $j eq 'HASH';
    return $c->api_error(400, 'the body must be a JSON object');
}
sub iso ($t) { return Hearth::Util::iso_time($t) }
sub jbool ($v) { return $v ? JSON::PP::true : JSON::PP::false }
# a query parameter that is a count: the default, at most the cap
sub limit_param ($c, $default, $cap) { my $n = $c->param('limit') // ''; $n = $n =~ /^\d+$/ ? $n + 0 : $default; $n = $cap if $n > $cap; $n = 1 if $n < 1; return $n }

# ---- the answers' shapes ---------------------------------------------------------------------------------------------

# the limits and the use of an account as /account and the admin's show-account say them: { limits => { mail => { limit_mb,
# own_limit, over }, drive }, usage => { mail => { bytes, messages, counted_ago }, drive => { bytes, files, counted_ago } } }
# -- a feature without tables is absent from limits, one never counted absent from usage
sub limits_and_usage ($app, $id) {
    my $l = Hearth::Identity::Admin::account_limits(quotas($app), $id);
    my (%limits, %usage);
    for my $f (sort keys %$l) {
        my $r = $l->{$f};
        $limits{$f} = { limit_mb => $r->{limit_mb}, own_limit => jbool(defined $r->{quota_mb}), over => jbool($r->{over}) };
        $usage{$f} = { bytes => $r->{bytes}, Hearth::Quotas::items_word($f) => $r->{items}, counted_ago => $r->{counted_ago} } if defined $r->{bytes};
    }
    return (limits => \%limits, usage => \%usage);
}
# one masked address for the list: address, kind, blocked, when and through what it was blocked, when mail last came
sub address_item ($m) {
    return { address => $m->{address}, kind => $m->{kind}, blocked => jbool($m->{state} eq 'blocked'),
             (defined $m->{forward_to} ? (forward_to => $m->{forward_to}) : ()),
             blocked_at => iso($m->{blocked_at}), blocked_via => $m->{blocked_via}, last_seen => iso($m->{last_seen}), messages => (defined $m->{messages} ? $m->{messages} + 0 : undef) };
}
# one audit row for the activity lists: id, at, event, the words, who, the client, the details
sub activity_item ($r) {
    my $a = Hearth::Identity::Admin::audit_row($r);
    return { id => $a->{audit_id} + 0, at => iso($a->{at}), event => $a->{event}, words => $a->{words}, who => $a->{who}, client => $a->{client}, details => $a->{detail} };
}
# the account's addresses, as the page lists them
sub masked ($c, $me) {
    my $app = $c->app;
    return Hearth::Identity::Account::masked_addresses($app->identity, $me->{account_id}, own_domain => Hearth::Identity::Account::own_domain($me->{email}, mail_domains($app)), blocklinks => blocklinks($app));
}
my $ADDRESS = qr/^[^\s@]+@[^\s@]+\.[^\s@]+$/;

sub register ($class, $app) {
    $app->ability(
        id => 'account', title => 'Show my account', method => 'GET', path => '/account', who => 'signed-in', scope => 'read',
        summary => 'Who the token is: the account, its roles, limits and use.',
        description => 'The account the token belongs to, as the account page shows it: address, display name, roles, status, since when, the recovery address, the own domain (every address at it is the account\'s), the mailbox and drive limits and what each holds (absent for a feature the suite does not run, or one that has not counted yet), and the token itself (kind, scope, name, expiry).',
        response => '{"account_id": 12, "email": "you@example.com", "display_name": "You", "roles": ["user"], "status": "active", "created_at": "2026-12-01T09:00:00Z", "recovery_email": null, "domain": "you.example.com", "limits": {"mail": {"limit_mb": 1048576, "own_limit": false, "over": false}}, "usage": {"mail": {"bytes": 3145728, "messages": 12, "counted_ago": 60}}, "token": {"kind": "session", "scope": "write", "name": null, "expires_at": "2026-12-25T09:00:00Z"}}',
        handler => sub ($c) {
            my $me = $c->api_current;
            my $app = $c->app;
            my $a = eval { $app->identity->find($me->{email}) } // {};
            return $c->render(json => {
                account_id => $me->{account_id} + 0, email => $me->{email}, display_name => $a->{display_name} // $me->{display_name}, roles => [ Hearth::API::App::roles_of($me) ],
                status => $a->{status} // $me->{status}, created_at => iso($a->{created_at}), recovery_email => $a->{recovery_email},
                domain => Hearth::Identity::Account::own_domain($me->{email}, mail_domains($app)),
                limits_and_usage($app, $me->{account_id}),
                token => { kind => $me->{kind}, scope => $me->{scope}, name => $me->{name}, expires_at => iso($me->{expires_at}) },
            });
        });
    $app->ability(
        id => 'set-account', title => 'Change my account', method => 'PATCH', path => '/account', who => 'signed-in', scope => 'write',
        summary => 'Set the display name or the recovery address.',
        description => 'A key given is set, one left out is kept; null or an empty string clears it. The recovery address is another address of yours that a forgotten-password link may go to instead of the mailbox you may be locked out of; it cannot be the account\'s own address.',
        params => [ { name => 'display_name', in => 'body', about => 'The name shown beside the address, up to 100 characters.', example => 'You' },
                    { name => 'recovery_email', in => 'body', about => 'Another address of yours, or null to clear it.', example => 'me@example.com' } ],
        response => '{"account_id": 12, "email": "you@example.com", "display_name": "You", "recovery_email": "me@example.com", "changed": ["display_name", "recovery_email"]}',
        handler => sub ($c) {
            my $me = $c->api_current;
            my $b = body($c) // return;
            my $store = $c->app->identity;
            my @changed;
            if (exists $b->{display_name}) {
                my $name = $b->{display_name}; $name = '' unless defined $name && !ref $name; $name =~ s/^\s+|\s+$//g;
                return $c->api_error(400, 'the display name is up to 100 characters') if length $name > 100;
                eval { $store->set_display_name($me->{account_id}, $name); 1 } or return $c->api_error(500, 'the display name could not be set: ' . Hearth::Util::errmsg($@));
                $c->audit('account.renamed', display_name => (length $name ? $name : undef));
                push @changed, 'display_name';
            }
            if (exists $b->{recovery_email}) {
                my $r = $b->{recovery_email}; $r = '' unless defined $r && !ref $r; $r = lc $r =~ s/^\s+|\s+$//gr;
                return $c->api_error(400, 'the recovery address is not an email address') if length $r && $r !~ $ADDRESS;
                return $c->api_error(400, 'the recovery address cannot be the account\'s own address') if length $r && $r eq lc $me->{email};
                eval { $store->set_recovery_email($me->{account_id}, length $r ? $r : undef); 1 } or return $c->api_error(400, ucfirst Hearth::Util::errmsg($@));     # the store audits (recovery.set | recovery.cleared)
                push @changed, 'recovery_email';
            }
            return $c->api_error(400, 'nothing to change: give display_name or recovery_email') unless @changed;
            my $a = eval { $store->find($me->{email}) } // {};
            return $c->render(json => { account_id => $me->{account_id} + 0, email => $me->{email}, display_name => $a->{display_name}, recovery_email => $a->{recovery_email}, changed => \@changed });
        });
    $app->ability(
        id => 'activity', title => 'Show my activity', method => 'GET', path => '/account/activity', who => 'signed-in', scope => 'read',
        summary => 'The account\'s audit log in words, newest first.',
        description => 'Sign-ins and failures, password and status changes, addresses blocked and unblocked, the footer switch -- what the account page and the admin\'s Activity show for this account. Pages by id: pass the last item\'s id as `before` for the older ones.',
        params => [ { name => 'limit', in => 'query', about => 'How many, 50 by default, 500 at most.', example => '50' },
                    { name => 'before', in => 'query', about => 'Only rows older than this id (the last id of the previous page).', example => '1200' } ],
        response => '{"items": [{"id": 1201, "at": "2026-12-23T10:40:12Z", "event": "login.ok", "words": "signed in", "who": "you@example.com", "client": "203.0.113.9", "details": {"client": "203.0.113.9"}}], "total": 1, "next": null}',
        handler => sub ($c) {
            my $me = $c->api_current;
            my $limit = limit_param($c, 50, 500);
            my $before = ($c->param('before') // '') =~ /^\d+$/ ? $c->param('before') + 0 : undef;
            my $store = $c->app->identity;
            my @rows = eval { $store->audit_rows(email => $me->{email}, limit => $limit, (defined $before ? (before => $before) : ())) };
            my $total = eval { $store->audit_count(email => $me->{email}) } // scalar @rows;
            my @items = map { activity_item($_) } @rows;
            return $c->render(json => { items => \@items, total => $total + 0, next => (@items == $limit ? $items[-1]{id} : undef) });
        });
    $app->ability(
        id => 'my-addresses', title => 'List my addresses', method => 'GET', path => '/addresses', who => 'signed-in', scope => 'read',
        summary => 'The own domain and every masked address known, with whether each is blocked.',
        description => 'Every account owns <local>.<base_domain> (you@example.com owns everything at you.example.com): the addresses listed are the ones mail has come to, as the block links recorded them, plus the alias rows an administrator made and the catch-alls pointed at you. Each says its kind (domain, alias, forward, catchall), whether it is blocked and since when, and when mail last came.',
        response => '{"domain": "you.example.com", "items": [{"address": "shop@you.example.com", "kind": "domain", "blocked": false, "blocked_at": null, "blocked_via": null, "last_seen": "2026-12-20T10:00:00Z", "messages": 3}], "total": 1}',
        handler => sub ($c) {
            my $me = $c->api_current;
            my @items = map { address_item($_) } masked($c, $me);
            return $c->render(json => { domain => Hearth::Identity::Account::own_domain($me->{email}, mail_domains($c->app)), items => \@items, total => scalar @items });
        });
    $app->ability(
        id => 'blocked-list', title => 'List my blocked addresses', method => 'GET', path => '/blocks', who => 'signed-in', scope => 'read',
        summary => 'The addresses of yours that refuse mail, newest block first.',
        description => 'The block list every page shares: a blocked masked address is refused at the mail server\'s door. Each says when and through what it was blocked (page, block_link, cli, api).',
        response => '{"items": [{"address": "deals@you.example.com", "kind": "domain", "blocked": true, "blocked_at": "2026-12-10T09:30:00Z", "blocked_via": "api", "last_seen": null, "messages": null}], "total": 1}',
        handler => sub ($c) {
            my $me = $c->api_current;
            my @items = map { address_item($_) } Hearth::Identity::Account::blocked_rows(masked($c, $me));
            return $c->render(json => { items => \@items, total => scalar @items });
        });
    $app->ability(
        id => 'block-address', title => 'Block an address', method => 'POST', path => '/blocks', who => 'signed-in', scope => 'write', status => 201,
        summary => 'Block one of your masked addresses: mail to it is refused from now on.',
        description => 'An address at your own domain, one your catch-all takes, or an alias of yours. Your own address cannot be blocked (400); an address that is not yours answers 404; one blocked already answers 200 and changes nothing.',
        params => [ { name => 'address', in => 'body', required => 1, about => 'The masked address.', example => 'deals@you.example.com' } ],
        response => '{"address": "deals@you.example.com", "blocked": true, "how": "added"}',
        notes => [ '`how` is `added` for an address that had no row (the own domain, a catch-all hit), `paused` for an alias row, `already` when it was blocked before.' ],
        handler => sub ($c) {
            my $me = $c->api_current;
            my $b = body($c) // return;
            my $address = lc(ref $b->{address} ? '' : $b->{address} // ''); $address =~ s/^\s+|\s+$//g;
            my $app = $c->app; my $store = $app->identity; my $domains = mail_domains($app);
            my $own = Hearth::Identity::Account::own_domain($me->{email}, $domains);
            return $c->api_error(400, 'an address looks like ' . (defined $own ? "shop\@$own" : 'name@domain')) unless $address =~ $ADDRESS;
            my $k = eval { $store->address_kind($me->{account_id}, $address, $domains) };
            return $c->api_error(400, "$address is your own address; it cannot be blocked") if $k && $k->{kind} eq 'primary';
            return $c->api_error(404, "$address is not one of your addresses" . (defined $own ? " (yours are anything\@$own)" : '')) unless $k;
            return $c->render(json => { address => $address, blocked => JSON::PP::true, how => 'already' }, status => 200) if $k->{alias} && $k->{kind} eq 'alias' && !($k->{alias}{enabled} // 1);
            my $how = eval { $store->block_alias($me->{account_id}, $address, via => 'api', domains => $domains) } or return $c->api_error(500, "$address could not be blocked: " . Hearth::Util::errmsg($@));
            return $c->render(json => { address => $address, blocked => JSON::PP::true, how => $how }, status => 201);
        });
    $app->ability(
        id => 'unblock-address', title => 'Unblock an address', method => 'DELETE', path => '/blocks/#address', who => 'signed-in', scope => 'write',
        summary => 'Let mail through to a blocked address of yours again.',
        description => 'The paused row of yours is resumed. An address that is not blocked, or not yours, answers 404.',
        params => [ { name => 'address', in => 'path', required => 1, about => 'The blocked address.', example => 'deals@you.example.com' } ],
        response => '{"address": "deals@you.example.com", "blocked": false}',
        handler => sub ($c) {
            my $me = $c->api_current;
            my $address = lc($c->param('address') // ''); $address =~ s/^\s+|\s+$//g;
            my $n = eval { $c->app->identity->unblock_alias($me->{account_id}, $address, via => 'api') };
            return $c->api_error(404, "$address is not a blocked address of yours") unless $n;
            return $c->render(json => { address => $address, blocked => JSON::PP::false });
        });
    $app->ability(
        id => 'block-link', title => 'Show the footer switch', method => 'GET', path => '/settings/block-link', who => 'signed-in', scope => 'read',
        summary => 'Whether your incoming mail carries the footer: the block link and the reply line.',
        description => 'On by default. A message to one of your masked addresses gets a short footer -- a link that blocks that address in one step, and the line saying a reply goes out from the address the message came to. Off, the footer is gone and new masked addresses are no longer recorded for the addresses list. A suite without the mail feature\'s tables answers 404.',
        response => '{"enabled": true}',
        handler => sub ($c) {
            my $me = $c->api_current;
            my $on = Hearth::Identity::Account::footer_link(blocklinks($c->app), $me->{account_id});
            return $c->api_error(404, 'the block link is not set up in this suite') unless defined $on;
            return $c->render(json => { enabled => jbool($on) });
        });
    $app->ability(
        id => 'set-block-link', title => 'Set the footer switch', method => 'PUT', path => '/settings/block-link', who => 'signed-in', scope => 'write',
        summary => 'Turn the footer in your incoming mail on or off.',
        description => 'The same switch as the account page\'s; the change is audited. Addresses can still be blocked here with the footer off.',
        params => [ { name => 'enabled', in => 'body', required => 1, about => 'true or false.', example => 'false' } ],
        response => '{"enabled": false}',
        handler => sub ($c) {
            my $me = $c->api_current;
            my $b = body($c) // return;
            return $c->api_error(400, 'enabled must be true or false') unless exists $b->{enabled};
            my $want = Hearth::Util::bool($b->{enabled});
            my $on = eval { Hearth::Identity::Account::set_footer_link($c->app->identity, blocklinks($c->app), $me->{account_id}, $want, via => 'api', (($me->{kind} // '') eq 'personal' && defined $me->{name} ? (token => $me->{name}) : ())) };
            return $c->api_error(404, lcfirst(Hearth::Util::errmsg($@) =~ s/\.$//r)) unless defined $on;
            return $c->render(json => { enabled => jbool($on) });
        });
    return 1;
}

1;
