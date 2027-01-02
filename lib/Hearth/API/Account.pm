package Hearth::API::Account;
use v5.36;
use Hearth::API::Abilities ();
use JSON::PP ();
use Hearth::Util ();
use Hearth::Identity::Account ();
use Hearth::Identity::Admin ();
use Hearth::API::Auth ();
use Hearth::Mail::BlockLink::Store ();
use Hearth::Quotas ();
use Hearth::Fleet::Requests ();
use Hearth::Fleet::Store ();
use Hearth::Login::Connect ();
use Hearth::Realm ();
use Hearth::API::Vault ();
use Hearth::Identity::Standing ();
use Hearth::Identity::Password ();

# The account's own half of the API (docs/api.md): what the account page at login.<base_domain>/account shows and
# does, as JSON for a script or an app holding a token. The records are Hearth::API::Abilities' (account(): the
# contract, and the reference); register($app) adds each with $app->ability(...) (Hearth::API::App's one way to add a
# route) bound to the handler here named after its id (block-address -> block_address). Every one is for a signed-in
# account, GETs take a read token, writes a write token. The logic is the account page's: Hearth::Identity::Account
# (the own domain, the masked addresses, the footer switch) and Hearth::Identity::Store (the blocks, the audit), so
# the page and the API never disagree.
#
#   GET    /api/v1/account                  account: who the token is -- address, name, roles, status, since, the recovery address,
#                                           the own domain, the mailbox and drive limits and what they hold (Hearth::Quotas; `space`
#                                           says both as the account page's "Your space" does: used, limit, percent, counted_at), the phone
#                                           app's connect link and where to get the app (`app`; Hearth::Login::Connect), the token
#   PATCH  /api/v1/account                  set-account: {display_name, recovery_email} -- a key given is set, one left out is kept,
#                                           null or "" clears
#   GET    /api/v1/account/activity         activity: the account's audit rows in words, newest first (?limit=, ?before=<id>)
#   GET    /api/v1/addresses                my-addresses: the own domain and every masked address known, with blocked
#   GET    /api/v1/blocks                   blocked-list: the blocked ones
#   POST   /api/v1/blocks                   block-address: {address} -> 201; mail to it is refused from then on
#   DELETE /api/v1/blocks/<address>         unblock-address
#   GET    /api/v1/settings/block-link      block-link: {enabled} -- the footer (the block link and the reply line) in incoming mail
#   PUT    /api/v1/settings/block-link      set-block-link: {enabled}
#   GET    /api/v1/invites                  invites: may the account invite now (open, left, unlimited, reason, opens_in_days) and every invite sent
#   POST   /api/v1/invites                  invite-send: {address} -> 201; the mail with the link goes out (docs/invites.md)
#   DELETE /api/v1/invites/<id>             invite-revoke: an invite that is out is withdrawn
#   POST   /api/v1/invites/accept           invite-accept (anyone): {token, name, password, display_name} -> 201, the account <name>@<base_domain>
#   GET    /api/v1/account/standing         standing: the standing, the score, its changes, the bands
#
# The reply identity (a reply to mail that came to a masked address goes out from it) has no switch of its own: it is
# on for the whole realm (features.mail.reply_identity, docs/mail.md "Reply from the alias"), and the footer switch above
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
# the realm's domains (identity.domains, schema identity 021; docs/domains.md), or undef before that table is there
sub domains_store ($app) { my $s = scalar eval { require Hearth::Domains::Store; $app->store_for('domains', 'Hearth::Domains::Store') }; return $s && eval { $s->table_ok } ? $s : undef }
# the mail domains: base_domain and features.mail.domains -- an account under one owns <local>.<domain>
# -- and the domains table's mail domains (Hearth::Domains::Source; at most once a minute through the identity store's handle)
sub mail_domains ($app) {
    my $m = $app->feature('mail');
    my $memo = $app->{mail_domains_memo};
    unless ($memo && time - $memo->{at} < 60) {
        require Hearth::Domains::Source;
        my @t = eval { my $s = $app->identity; $s->can('dbh') && $s->dbh ? do { my @r = Hearth::Domains::Source::rows(cfg => $app->hearth, dbh => $s->dbh, cache_file => undef); $app->{mail_domains_gone} = [ Hearth::Domains::Source::out_of_mail(@r) ]; Hearth::Domains::Source::mail(@r) } : () };
        $memo = $app->{mail_domains_memo} = { at => time, domains => \@t };
    }
    my %seen;
    my %gone = map { $_ => 1 } @{ $app->{mail_domains_gone} // [] }; delete $gone{ lc $app->base_domain };      # less the tombstones (identity 023)
    return [ grep { !$gone{$_} && !$seen{$_}++ } map { lc } ($app->base_domain, (ref $m->{domains} eq 'ARRAY' ? @{ $m->{domains} } : ()), @{ $memo->{domains} }) ];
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

# the drive's own block of the account answer: where a device mounts the folder (webdav.<base_domain>, the webdav feature's
# site -- the plan's address; docs/drive.md "The layout on disk"); absent for a realm whose database has no drive tables
sub drive_block ($app) {
    my $q = quotas($app);
    return () unless $q && eval { $q->table_ok('drive') };
    return (drive => { webdav_url => 'https://webdav.' . $app->base_domain . '/' });
}

# the phone app's block of the account answer: the connect link for this address and where to get the app (docs/login.md "The phone
# app"); absent when features.login.app.enabled is false here
sub app_block ($app, $email) {
    my $s = Hearth::Login::Connect::settings($app->hearth);
    return () unless $s->{enabled};
    my $b = Hearth::Login::Connect::api_block($app->base_domain, $email, $s);
    $b->{entry_code} = Hearth::Realm::entry_code($app->hearth);     # the phone app's Entry Code timeouts (docs/vault.md): minutes, whole numbers
    return (app => $b);
}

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
# the account's own space as the account page's "Your space" says it (Hearth::Quotas::space; docs/api.md "Your space"):
# { mail => { used_bytes, used_mb, limit_mb (0 = unlimited), unlimited, own_limit, percent, over, messages, counted_at },
#   drive => { ... files ... }, counted_at } -- a feature the realm's database has no tables for is absent; used_*, percent,
# the count and counted_at are null for one never counted; the top counted_at is the older of the two counts (null: none)
sub space_block ($app, $id) {
    my $q = quotas($app);
    my $sp = $q ? (eval { $q->space($id) } // {}) : {};
    my (%out, @ages);
    for my $f (grep { $sp->{$_} } Hearth::Quotas::features()) {
        my $r = $sp->{$f};
        my $counted = defined $r->{bytes};
        push @ages, $r->{age} if $counted && defined $r->{age};
        $out{$f} = { used_bytes => ($counted ? $r->{bytes} + 0 : undef), used_mb => ($counted ? int($r->{bytes} / 1048576 + 0.5) : undef),
                     limit_mb => $r->{limit_mb} + 0, unlimited => jbool(!$r->{limit_mb}), own_limit => jbool($r->{own}),
                     percent => (defined $r->{percent} ? $r->{percent} + 0 : undef), over => jbool($r->{over}),
                     Hearth::Quotas::items_word($f) => ($counted && defined $r->{items} ? $r->{items} + 0 : undef),
                     counted_at => ($counted && defined $r->{age} ? iso(time - $r->{age}) : undef) };
    }
    my ($oldest) = sort { $b <=> $a } @ages;
    $out{counted_at} = defined $oldest ? iso(time - $oldest) : undef;
    return \%out;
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
    # the records are Hearth::API::Abilities' (the contract); the handler of each is the sub here named after its id
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::account();
    return 1;
}

# ---- the handlers, one per ability, named after the ids ----------------------------------------------------------------

sub account ($c) {
    my $me = $c->api_current;
    my $app = $c->app;
    my $a = eval { $app->identity->find($me->{email}) } // {};
    return $c->render(json => {
        account_id => $me->{account_id} + 0, email => $me->{email}, display_name => $a->{display_name} // $me->{display_name}, roles => [ Hearth::API::App::roles_of($me) ],
        status => $a->{status} // $me->{status}, created_at => iso($a->{created_at}), recovery_email => $a->{recovery_email},
        recovery_email_confirmed => jbool(defined $a->{recovery_email} && defined $a->{recovery_email_confirmed_at}),
        domain => Hearth::Identity::Account::own_domain($me->{email}, mail_domains($app)),
        limits_and_usage($app, $me->{account_id}),
        space => space_block($app, $me->{account_id}),
        drive_block($app),
        app_block($app, $me->{email}),
        realm_name => Hearth::Realm::name($app->hearth),
        vault => Hearth::API::Vault::block($app, $me->{account_id}),
        token => { kind => $me->{kind}, scope => $me->{scope}, name => $me->{name}, expires_at => iso($me->{expires_at}) },
    });
}
sub set_account ($c) {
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
        # with a second factor enrolled the change needs a current code (the recovery address is where the mail factor's codes go):
        # the admin token, or `code` / `recovery_code` in the body -- Hearth::API::Auth checks them
        if (($me->{kind} // '') eq 'admin') { }
        elsif (Hearth::API::Auth::has_factor($c, $me)) {
            return if Hearth::API::Auth::code_throttled($c, $me);
            my ($how, $why) = Hearth::API::Auth::check_code($c, $me, $b);
            return $c->api_error(400, 'changing the recovery address needs a current code: ' . $why) if defined $why;
            return Hearth::API::Auth::code_wrong($c, $me) unless $how;
        }
        # without a factor a NEW address needs the current password (`current_password`), as the account page asks it: a reset
        # link goes there, so a stolen session or write token must not point it elsewhere (the review of 2026-12-31, S1);
        # clearing it (the links go to the mailbox here again) needs nothing
        elsif (length $r) { Hearth::API::Auth::current_password_ok($c, $me, $b, 'changing the recovery address') or return }
        eval { $store->set_recovery_email($me->{account_id}, length $r ? $r : undef); 1 } or return $c->api_error(400, ucfirst Hearth::Util::errmsg($@));     # the store audits (recovery.set | recovery.cleared)
        push @changed, 'recovery_email';
        # the mailbox here hears of it, and the new address gets its confirmation link
        Hearth::API::Auth::notice_recovery_changed($c, $me, length $r ? $r : undef);
        push @changed, 'confirmation_mailed' if length $r && Hearth::API::Auth::send_confirmation($c, $me);
    }
    return $c->api_error(400, 'nothing to change: give display_name or recovery_email' . (exists $b->{code} || exists $b->{recovery_code} ? ' beside the code' : '')) unless @changed;
    my $a = eval { $store->find($me->{email}) } // {};
    return $c->render(json => { account_id => $me->{account_id} + 0, email => $me->{email}, display_name => $a->{display_name}, recovery_email => $a->{recovery_email},
                                recovery_email_confirmed => jbool(defined $a->{recovery_email} && defined $a->{recovery_email_confirmed_at}), changed => \@changed });
}
sub activity ($c) {
    my $me = $c->api_current;
    my $limit = limit_param($c, 50, 500);
    my $before = ($c->param('before') // '') =~ /^\d+$/ ? $c->param('before') + 0 : undef;
    my $store = $c->app->identity;
    my @rows = eval { $store->audit_rows(email => $me->{email}, limit => $limit, (defined $before ? (before => $before) : ())) };
    my $total = eval { $store->audit_count(email => $me->{email}) } // scalar @rows;
    my @items = map { activity_item($_) } @rows;
    return $c->render(json => { items => \@items, total => $total + 0, next => (@items == $limit ? $items[-1]{id} : undef) });
}
sub my_addresses ($c) {
    my $me = $c->api_current;
    my @items = map { address_item($_) } masked($c, $me);
    return $c->render(json => { domain => Hearth::Identity::Account::own_domain($me->{email}, mail_domains($c->app)), items => \@items, total => scalar @items });
}
sub blocked_list ($c) {
    my $me = $c->api_current;
    my $q = lc($c->param('q') // ''); $q =~ s/^\s+|\s+$//g;
    my @rows = Hearth::Identity::Account::blocked_rows(masked($c, $me));
    @rows = grep { CORE::index(lc $_->{address}, $q) >= 0 } @rows if length $q;
    my @items = map { { %{ address_item($_) }, why => blocked_why($_) } } @rows;
    return $c->render(json => { items => \@items, total => scalar @items });
}
# a block in words, for a Settings screen: "blocked 2026-12-10 09:30 from a message's link"
sub blocked_why ($m) {
    return 'blocked' unless defined $m->{blocked_at};
    my $via = $m->{blocked_via} // '';
    my $how = $via eq 'block_link' ? " from a message's link" : $via eq 'page' ? ' on the account page' : $via eq 'cli' ? ' by an administrator' : $via eq 'api' ? ' through the API' : '';
    return 'blocked ' . (substr(iso($m->{blocked_at}) // "$m->{blocked_at}", 0, 16) =~ tr/T/ /r) . $how;
}
# BEGIN pim-contacts-identities: AI approvals in one place (Hearth::AI::Consents; docs/ai.md "Your AI approvals")
sub ai_store ($c) {
    require Hearth::AI::Consents;
    my $app = $c->app;
    my $ov = eval { $app->relay->overview };
    return Hearth::AI::Consents->new(dbh => $app->identity->dbh, available => Hearth::AI::Consents::in_suite($app->hearth, $ov));
}
sub ai_item_json ($i) { return { %$i, map { $_ => jbool($i->{$_}) } qw(agreed stale available) } }
sub ai_failed ($c, $e) {
    return $c->api_error($e->{status} // 500, $e->{error}) if ref $e eq 'HASH';
    $c->app->log->error('ai consents: ' . Hearth::Util::errmsg($e));
    return $c->api_error(503, 'the database that keeps your agreements did not answer; try again in a moment');
}
sub ai_consents ($c) {
    my $me = $c->api_current;
    my $k = eval { ai_store($c) } or return ai_failed($c, $@);
    my $items = eval { $k->list($me->{account_id}) } or return ai_failed($c, $@);
    return $c->render(json => { items => [ map { ai_item_json($_) } @$items ], total => scalar @$items, ai => jbool($k->{available}) });
}
sub ai_consent_agree ($c) {
    my $me = $c->api_current;
    my $b = body($c) // return;
    my $use = $c->param('use') // '';
    my $k = eval { ai_store($c) } or return ai_failed($c, $@);
    my $item = eval { $k->agree($me->{account_id}, $use, ref $b->{sha} ? undef : $b->{sha}) } or return ai_failed($c, $@);
    $c->audit('ai.agreed', use => $use);
    return $c->render(json => ai_item_json($item));
}
sub ai_consent_withdraw ($c) {
    my $me = $c->api_current;
    my $use = $c->param('use') // '';
    my $k = eval { ai_store($c) } or return ai_failed($c, $@);
    my $item = eval { $k->withdraw($me->{account_id}, $use) } or return ai_failed($c, $@);
    $c->audit('ai.withdrawn', use => $use);
    return $c->render(json => ai_item_json($item));
}
# END pim-contacts-identities
sub block_address ($c) {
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
}
sub unblock_address ($c) {
    my $me = $c->api_current;
    my $address = lc($c->param('address') // ''); $address =~ s/^\s+|\s+$//g;
    my $n = eval { $c->app->identity->unblock_alias($me->{account_id}, $address, via => 'api') };
    return $c->api_error(404, "$address is not a blocked address of yours") unless $n;
    return $c->render(json => { address => $address, blocked => JSON::PP::false });
}
sub block_link ($c) {
    my $me = $c->api_current;
    my $on = Hearth::Identity::Account::footer_link(blocklinks($c->app), $me->{account_id});
    return $c->api_error(404, 'the block link is not set up in this realm') unless defined $on;
    return $c->render(json => { enabled => jbool($on) });
}
sub set_block_link ($c) {
    my $me = $c->api_current;
    my $b = body($c) // return;
    return $c->api_error(400, 'enabled must be true or false') unless exists $b->{enabled};
    my $want = Hearth::Util::bool($b->{enabled});
    my $on = eval { Hearth::Identity::Account::set_footer_link($c->app->identity, blocklinks($c->app), $me->{account_id}, $want, via => 'api', (($me->{kind} // '') eq 'personal' && defined $me->{name} ? (token => $me->{name}) : ())) };
    return $c->api_error(404, lcfirst(Hearth::Util::errmsg($@) =~ s/\.$//r)) unless defined $on;
    return $c->render(json => { enabled => jbool($on) });
}

# ---- invites and standing (docs/invites.md; Hearth::Identity::Standing, the same store the page and the header use) ----

sub standing_store ($c) { my $st = eval { $c->app->standing }; return ($st && $st->can('table_ok') && $st->table_ok) ? $st : undef }
sub no_invites ($c) { return $c->api_error(404, 'invites are not set up in this realm yet (identity 015)') }
# a refusal of the store ({ status, error }) as the API's answer
sub refused ($c, $e) { return $c->api_error(ref $e eq 'HASH' ? ($e->{status} // 400) : 500, Hearth::Identity::Standing::error_text($e)) }
sub invite_item ($r) {
    return { invite_id => $r->{invite_id} + 0, address => $r->{address}, status => $r->{status}, created_at => iso($r->{created_at}), expires_at => iso($r->{expires_at}),
             accepted_at => iso($r->{accepted_at}), account => $r->{account} };
}

# the invites facts as JSON: `left` stays a number -- an unlimited account reads 999 there (UNLIMITED_LEFT), so a client
# that knows only `left` (the phone apps) shows an open box -- `unlimited` says the truth, `custom` that an administrator
# set the account's own number (identity 016), `default_quota` what the rules give (the realm's quota plus the score's)
# -- and since identity 018 the rolling window, as fields added beside them (the apps built on the ones above keep
# working): `limit` invites (null when unlimited) in any `window_days` days, `used` the ones sent in that window,
# `next_free_in_days`/`next_free_at` when the oldest of them leaves it (null unless none is left), `custom_window` that
# the window is the account's own, `default_window_days` the realm's
sub invites_json ($s) {
    return { open => jbool($s->{open}), left => ($s->{left} // 0) + 0, quota => ($s->{quota} // 0) + 0, used => ($s->{used} // 0) + 0, unlimited => jbool($s->{unlimited}),
             custom => jbool(defined $s->{own}), default_quota => ($s->{default_quota} // 0) + 0, opens_in_days => $s->{opens_in_days}, reason => $s->{reason},
             limit => (defined $s->{limit} ? $s->{limit} + 0 : undef), window_days => ($s->{window_days} // 30) + 0, custom_window => jbool(defined $s->{own_window_days}),
             default_window_days => ($s->{default_window_days} // $s->{window_days} // 30) + 0,
             next_free_in_days => (defined $s->{next_free_in_days} ? $s->{next_free_in_days} + 0 : undef), next_free_at => (defined $s->{next_free_at} ? iso($s->{next_free_at}) : undef) };
}
sub invites ($c) {
    my $me = $c->api_current; my $st = standing_store($c) or return no_invites($c);
    my $s = $st->invite_state($me->{account_id});
    my @items = map { invite_item($_) } @{ $st->invites_of($me->{account_id}) };
    return $c->render(json => { %{ invites_json($s) }, items => \@items, total => scalar @items });
}
sub invite_send ($c) {
    my $me = $c->api_current; my $st = standing_store($c) or return no_invites($c);
    my $b = body($c) // return;
    my $address = ref $b->{address} ? '' : $b->{address} // '';
    my $r = eval { $st->send_invite($me->{account_id}, $address, via => 'api') } or return refused($c, $@);
    return $c->render(json => { invite_id => $r->{invite_id}, address => $r->{address}, mailed => jbool($r->{mailed}), left => $r->{left} + 0, unlimited => jbool($r->{unlimited}), expires_at => iso($r->{expires_at}),
                                (defined $r->{mail_error} ? (mail_error => $r->{mail_error}, link => $r->{link}) : ()) }, status => 201);
}
sub invite_revoke ($c) {
    my $me = $c->api_current; my $st = standing_store($c) or return no_invites($c);
    my $id = $c->param('id') // '';
    my $n = eval { $st->revoke_invite($me->{account_id}, $id, via => 'api') };
    return $c->api_error(404, 'no invite of yours with that id is out') unless $n;
    return $c->render(json => { invite_id => $id + 0, withdrawn => JSON::PP::true });
}
sub invite_accept ($c) {
    my $st = standing_store($c) or return no_invites($c);
    my $b = body($c) // return;
    my %f = map { $_ => (ref $b->{$_} ? '' : $b->{$_} // '') } qw(token name password display_name);
    require Hearth::API::Auth;
    if (defined(my $why = Hearth::API::Auth::password_refusal($c, $f{password}, 'the password', email => lc($f{name}) . '@' . $c->app->base_domain, name => $f{display_name}))) { return $c->api_error(400, $why) }
    return $c->api_error(400, 'the display name is up to 100 characters') if length $f{display_name} > 100;
    my $id = eval { $st->accept_invite($f{token}, name => $f{name}, display_name => $f{display_name}, password_hash => Hearth::Identity::Password::hash($f{password}), client => $c->tx->remote_address) }
        or return refused($c, $@);
    my $a = $st->account($id);
    return $c->render(json => { account_id => $id + 0, email => $a->{email}, recovery_email => $a->{recovery_email} }, status => 201);
}
# the standing and the score, for the account itself or (Hearth::API::Admin) an administrator's view of one
sub standing_json ($sum) {
    return {
        score => $sum->{score} + 0, standing => $sum->{standing}, standing_reason => $sum->{standing_reason}, standing_at => iso($sum->{standing_at}),
        changes => [ map { +{ event_id => $_->{event_id} + 0, kind => $_->{kind}, day => $_->{day}, points => $_->{points} + 0, now => $_->{now} + 0, streak => $_->{streak}, depth => $_->{depth},
                              undone => jbool($_->{undone}), words => $_->{words} } } @{ $sum->{changes} } ],
        bands => $sum->{bands}, rules => $sum->{rules}, whathappened => $sum->{whathappened},
        ($sum->{sends} ? (sends => { per_day => (defined $sum->{sends}{per_day} ? $sum->{sends}{per_day} + 0 : undef), unlimited => jbool($sum->{sends}{unlimited}), applies => jbool($sum->{sends}{applies}), sent_today => $sum->{sends}{sent_today} + 0 }) : ()),
        invites => invites_json($sum->{invites}),
    };
}
sub standing ($c) {
    my $me = $c->api_current; my $st = standing_store($c) or return no_invites($c);
    my $sum = $st->summary($me->{account_id}) or return $c->api_error(404, 'no such account');
    return $c->render(json => standing_json($sum));
}

# ---- my domains (docs/domains.md): the domains an administrator assigned to this account ---------------------------------
sub my_domains ($c) {
    my $me = $c->api_current;
    require Hearth::Domains::Check;
    my $st = domains_store($c->app);
    my @items = $st ? map { Hearth::Domains::Check::item($_) } $st->list(account_id => $me->{account_id}) : ();
    return $c->render(json => { items => \@items, total => scalar @items });
}

# the domains of an account's own and the administrator's offers/requests (docs/domains.md "Domains of your own"): their
# handlers live in Hearth::API::AccountDomains and are installed here under the ids' names when this module loads
require Hearth::API::AccountDomains; Hearth::API::AccountDomains->install;

# POST /account/lock (lock-account): the account locks itself (Hearth::Identity::Lock); this token goes with the rest
sub lock_account ($c) {
    my $me = $c->api_current;
    my $b = body($c) // return;
    return $c->api_error(400, 'confirm must be the word LOCK') unless uc(ref $b->{confirm} ? '' : $b->{confirm} // '') eq 'LOCK';
    require Hearth::Identity::Lock;
    my $why = ref $b->{why} ? undef : $b->{why};
    my $r = eval { Hearth::Identity::Lock::lock($c->app->identity, $me->{account_id}, how => 'api', client => $c->tx->remote_address, why => $why, via => 'api') }
        or return $c->api_error(500, 'the account could not be locked: ' . Hearth::Util::errmsg($@));
    return $c->render(json => { locked => jbool(1), email => $me->{email}, revoked => { map { $_ => ($r->{revoked}{$_} // 0) + 0 } qw(sessions tokens apps browsers) },
                                said => "$me->{email} is locked: nothing can sign in to it and nothing is sent from it; mail still arrives." });
}

1;
