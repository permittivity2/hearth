# The server hardening of the review of 2026-12-31 (tracker open/2026-12-31_infra_fable-reviews/fable-5-server-0135-0143.md),
# on a throwaway PostgreSQL with the identity and fleet schemas: the S1 attack sequence (a stolen write token on an account
# without a second factor: the recovery address, the forgot-password link, the unlock code) now fails at every step; S1b
# (app passwords and personal tokens need the password, a change ends the recent ones); S4 (device-remove ends an app's
# refresh token through every rotation); S7 (device-register brings no removed device back, claims no second device, keeps
# the kind, is not an app's); S8 (mail.kick-account queued by every path that ends credentials, once); S9 (reset links
# spent by a revocation and a lock; a locked account takes no password from a link); L5 (acks are the device's own);
# L12 (the account stamp a remembered answer is compared with moves); L23 (the lock is one transaction).
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();

plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
require Pg; no warnings 'once';
my $pg = Pg::start(modules => [qw(identity fleet)]);
plan skip_all => $Pg::why unless $pg;
$ENV{MOJO_REVERSE_PROXY} = 1;
my $dbh = $pg->{dbh};
require Hearth::Identity::Store; require Hearth::Identity::Password; require Hearth::Identity::Lock; require Hearth::Identity::Devices;
require Hearth::Login::App; require Hearth::API::App; require Hearth::Mailer; require Hearth::Notifications; require Hearth::API::Devices;

my $store = Hearth::Identity::Store->new(dbh => $dbh, key => 'k' x 32);
my $pw = 'a long test password';
my $mk = sub ($name, @roles) { return $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user', @roles]) };
my ($ann, $bob, $cat, $dan, $root) = ($mk->('ann'), $mk->('bob'), $mk->('cat'), $mk->('dan'), $mk->('root', 'admin'));
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
my $n = sub ($sql, @b) { my ($v) = $dbh->selectrow_array($sql, undef, @b); return $v // 0 };
my @sent;
my $mailer = Hearth::Mailer->new(from => 'noreply@example.com', transport => sub ($from, $rcpt, $msg) { push @sent, { to => $rcpt, text => $msg =~ s/\r\n/\n/gr }; 1 });
my $cfg = { base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, mail => { domains => [] }, api => {}, identity => {}, web => {} } };
my $login = sub { my $t = Test::Mojo->new('Hearth::Login::App'); $t->app->hearth($cfg); $t->app->store($store); $t->ua->max_redirects(0); $t->app->mailer($mailer); return $t };
my $api = sub { my $t = Test::Mojo->new('Hearth::API::App'); $t->app->hearth($cfg); $t->app->identity($store); $t->app->mailer($mailer); return $t };
my %origin = (Origin => 'http://login.example.com');
my $H = sub ($tok) { return { Authorization => "Bearer $tok" } };
my $kicks = sub ($email) { return $n->(q{SELECT count(*) FROM fleet.requests WHERE kind = 'mail.kick-account' AND args->>'email' = ?}, $email) };
my $live_resets = sub ($id) { return $n->(q{SELECT count(*) FROM identity.tokens WHERE account_id = ? AND kind = 'reset' AND used_at IS NULL}, $id) };

# ---- S1: the attack sequence with a stolen write token, account without a second factor ---------------------------------------
{
    my $A = $api->();
    my $tok = $store->api_session({ account_id => $ann, email => 'ann@example.com' }, ip => '192.0.2.1', ua => 'test')->{token};
    # 1. point the recovery address at the attacker's: refused without the password, wrong password counted
    $A->patch_ok('/api/v1/account' => $H->($tok) => json => { recovery_email => 'attacker@evil.example' })->status_is(400)->json_like('/error' => qr/current password \(current_password\)/, 'S1: no password, no new recovery address');
    $A->patch_ok('/api/v1/account' => $H->($tok) => json => { recovery_email => 'attacker@evil.example', current_password => 'guess' })->status_is(403);
    is $n->(q{SELECT count(*) FROM identity.audit WHERE event = 'login.failed' AND details->>'email' = 'ann@example.com'}), 1, 'a wrong guess counts toward the sign-in throttle';
    ok !$store->recovery_address($ann), 'nothing set';
    $A->patch_ok('/api/v1/account' => $H->($tok) => json => { recovery_email => '' })->status_is(200, 'clearing it needs nothing');
    # 2. even with the password (the attacker has it): the forgot link goes to the mailbox here until the address is confirmed
    #    and has stood 7 days -- the owner hears of the change at once (at_once notice) and can lock the account first
    $A->patch_ok('/api/v1/account' => $H->($tok) => json => { recovery_email => 'attacker@evil.example', current_password => $pw })->status_is(200);
    my $L = $login->();
    @sent = ();
    $L->post_ok('/forgot' => form => { email => 'ann@example.com' })->status_is(200)->text_like('.notice' => qr/If ann\@example\.com has an account here/);
    is_deeply [ map { $_->{to} } @sent ], ['ann@example.com'], 'S1: unconfirmed: the link goes to the mailbox here, not to the new address';
    $store->confirm_recovery_email($ann);
    @sent = ();
    $L->post_ok('/forgot' => form => { email => 'ann@example.com' })->status_is(200)->text_like('.notice' => qr/If ann\@example\.com has an account here/, 'the same words');
    is_deeply [ map { $_->{to} } @sent ], ['ann@example.com'], 'S1: confirmed an hour ago: still the mailbox here';
    # 3. the owner locks: the freshly confirmed address gets no unlock code
    Hearth::Identity::Lock::lock($store, $ann, how => 'link');
    @sent = ();
    $L->post_ok('/unlock/code' => \%origin => form => { email => 'ann@example.com' })->status_is(200);
    is scalar(@sent), 0, 'S1: no unlock code to an address confirmed within 7 days';
    like Hearth::Identity::Lock::unlock_how($store, $cfg, $store->find_by_id($ann), base => 'https://login.example.com'), qr/ask the administrators: .*only once it has been confirmed for 7 days/, 'the lock mail says the administrators, and why';
    # 4. settled: the same address takes the link and the code (the owner's own, a week on)
    Hearth::Identity::Lock::unlock($store, $ann, how => 'admin', by => 'root@example.com');
    $dbh->do("UPDATE identity.accounts SET recovery_email_confirmed_at = now() - interval '8 days' WHERE account_id = ?", undef, $ann);
    $dbh->do("DELETE FROM identity.audit WHERE event IN ('unlock.asked', 'login.failed')");
    @sent = ();
    $L->post_ok('/forgot' => form => { email => 'ann@example.com' })->status_is(200);
    is_deeply [ map { $_->{to} } @sent ], ['attacker@evil.example'], 'settled 7 days: the recovery address';
    $store->set_recovery_email($ann, undef);
}

# ---- S9: reset links end with a revocation and a lock; a locked account takes no password from a link ----------------------------
{
    my $raw = $store->create_token($bob, 'reset', 2);
    is $live_resets->($bob), 1, 'a reset link out';
    my $r = $store->revoke_access($bob, keep => '', reason => 'admin');
    is $r->{reset_links}, 1, 'S9: revoke_access spends it'; is $live_resets->($bob), 0;
    ok !$store->token($raw), 'the link is dead';
    $raw = $store->create_token($bob, 'reset', 2);
    Hearth::Identity::Lock::lock($store, $bob, how => 'admin', by => 'root@example.com');
    ok !$store->token($raw), 'S9: the lock spends it too';
    # a link made while locked (an administrator could, or a race): refused with the locked words, the link kept
    my $late = $store->create_token($bob, 'reset', 2);
    is $store->token($late)->{locked_at} ? 1 : 0, 1, 'the token row says the account is locked';
    my $L = $login->();
    $L->post_ok("/reset/$late" => \%origin => form => { token => $late, password => 'Another quite long password 9', password2 => 'Another quite long password 9' })->status_is(403)
      ->content_like(qr/This account is locked: a link cannot set its password/, 'S9: the page refuses');
    my $A = $api->();
    $A->post_ok("/api/v1/auth/accept-invitation" => json => { token => $late, password => "Another quite long password 9" })->status_is(403)->json_is('/link' => 'refused', 'and the API');
    ok Hearth::Identity::Password::verify($pw, $store->password_hash($bob)), 'the password is what it was';
    Hearth::Identity::Lock::unlock($store, $bob, how => 'admin', by => 'root@example.com');
    $store->set_status($bob, 'disabled');
    my $l2 = $store->create_token($bob, 'reset', 2);
    $L->post_ok("/reset/$l2" => \%origin => form => { token => $l2, password => 'Another quite long password 9', password2 => 'Another quite long password 9' })->status_is(410)
      ->content_like(qr/This account is disabled: its password cannot be set with a link/, 'a suspended account: refused clearly');
    $store->set_status($bob, 'active');
}

# ---- S8: mail.kick-account, queued once by every path that ends credentials -------------------------------------------------------
{
    $dbh->do('DELETE FROM fleet.requests');
    $store->set_password($cat, Hearth::Identity::Password::hash('cat password two'), via => 'page');
    is $kicks->('cat@example.com'), 1, 'S8: a new password queues a kick';
    $store->revoke_access($cat, keep => '', reason => 'change');
    is $kicks->('cat@example.com'), 1, 'one queued row is not doubled';
    my $rq = $dbh->selectrow_hashref(q{SELECT kind, args, asked_by, state FROM fleet.requests WHERE kind = 'mail.kick-account'});
    is_deeply [ @$rq{qw(state asked_by)} ], ['queued', 'hearth'], 'queued by hearth';
    is_deeply JSON::PP->new->decode($rq->{args}), { email => 'cat@example.com', account_id => $cat + 0, reason => 'password' }, 'its args';
    $dbh->do(q{UPDATE fleet.requests SET state = 'done'});
    Hearth::Identity::Lock::lock($store, $cat, how => 'admin', by => 'root@example.com');
    is $kicks->('cat@example.com'), 2, 'the lock queues one after its commit';
    Hearth::Identity::Lock::unlock($store, $cat, how => 'admin', by => 'root@example.com');
    $dbh->do(q{UPDATE fleet.requests SET state = 'done'});
    $store->set_status($cat, 'disabled');
    is $kicks->('cat@example.com'), 3, 'a suspension queues one';
    $store->set_status($cat, 'active');
    is $kicks->('cat@example.com'), 3, 'restoring does not';
    my $inv = $store->create_token($dan, 'invite', 2);
    $store->set_password($dan, Hearth::Identity::Password::hash('dan password two'), link => 'invite');
    is $kicks->('dan@example.com'), 0, 'an invitation\'s first password: nothing to kick';
    # inside a caller's transaction nothing is queued (the caller queues after its commit)
    $dbh->begin_work; is $store->kick_mail($dan, 'x'), undef, 'in a transaction: undef'; $dbh->rollback;
}

# ---- L23: the lock is one transaction -----------------------------------------------------------------------------------------
{
    my $sid = Hearth::Util::random_token(48, 'alnum');
    $store->create_session(session_id => $sid, account_id => $dan, days => 1, client => '192.0.2.1');
    {
        no warnings 'redefine';
        local *Hearth::Identity::Store::revoke_access = sub ($self, @a) { $self->{dbh}->do('DELETE FROM identity.sessions WHERE account_id = ?', undef, $dan); die "the disk is full\n" };
        ok !eval { Hearth::Identity::Lock::lock($store, $dan, how => 'admin', by => 'root@example.com'); 1 }, 'L23: a revocation that dies fails the lock';
    }
    is $n->('SELECT count(*) FROM identity.accounts WHERE account_id = ? AND locked_at IS NOT NULL', $dan), 0, 'and the flag is rolled back with it';
    ok $store->session($sid), 'the session deleted in the failed step is back (one transaction)';
    is $n->('SELECT count(*) FROM identity.lock_tombstones WHERE account_id = ?', $dan), 0, 'no tombstones left';
    ok $dbh->{AutoCommit}, 'the handle is out of the transaction';
}

# ---- L12: the stamp a remembered answer (the webdav daemon's 60 s) is compared with ---------------------------------------------
{
    my $s0 = $store->access_stamp($dan);
    ok $s0 && $s0->{status} eq 'active' && !defined $s0->{locked_at}, 'the stamp: status, lock, updated_at';
    $dbh->do("UPDATE identity.accounts SET updated_at = now() - interval '1 hour' WHERE account_id = ?", undef, $dan);
    my $s1 = $store->access_stamp($dan)->{updated_at};
    my $tok = $store->create_personal_token($dan, name => 'x', scope => 'write');
    $store->revoke_personal_token($dan, Hearth::Identity::Store::personal_token_id($tok));
    isnt $store->access_stamp($dan)->{updated_at}, $s1, 'a revoked personal token moves it';
    $dbh->do("UPDATE identity.accounts SET updated_at = now() - interval '1 hour' WHERE account_id = ?", undef, $dan);
    require Hearth::Identity::AppPasswords;
    my $ap = Hearth::Identity::AppPasswords::create($store, $dan, name => 'x', scopes => ['files']);
    $s1 = $store->access_stamp($dan)->{updated_at};
    Hearth::Identity::AppPasswords::revoke($store, $dan, $ap->{row}{id});
    isnt $store->access_stamp($dan)->{updated_at}, $s1, 'a revoked app password moves it';
    is $store->access_stamp('x'), undef, 'no such account: undef';
}

# ---- S4: device-remove ends an app's refresh token, through every rotation ----------------------------------------------------
{
    $store->register_oauth_app(client_id => 'app_phone', name => 'A phone app', redirect_uris => ['com.example.app:/cb'], registered_by => '192.0.2.50');
    $dbh->do(q{INSERT INTO identity.oauth_consents (account_id, client_id, scope) VALUES (?, 'app_phone', 'write offline_access') ON CONFLICT DO NOTHING}, undef, $dan);
    my $d = Hearth::Identity::Devices::register($store, $dan, uuid => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d', name => 'Phone', kind => 'android');
    my $pair = $store->issue_app_tokens(client_id => 'app_phone', account_id => $dan, scope => 'write offline_access', device_id => $d->{device_id});
    my $next = $store->app_refresh($pair->{refresh_token}, 'app_phone');
    ok $next && $next->{refresh_token}, 'rotated once';
    is $n->(q{SELECT count(*) FROM identity.oauth_tokens WHERE account_id = ? AND client_id = 'app_phone' AND device_id IS NULL AND expires_at > now()}, $dan), 0, 'every token of the pair and its rotation is the device\'s';
    # a pair of no device that link_token ties (the family): the refresh goes with the access token
    my $loose = $store->issue_app_tokens(client_id => 'app_phone', account_id => $dan, scope => 'write offline_access');
    my $lh = $store->api_token_resolve($loose->{token})->{token_hash};
    ok Hearth::Identity::Devices::link_token($store, $lh, $d->{device_id}, family => { account_id => $dan, client_id => 'app_phone' }) >= 2, 'link_token ties the refresh token too';
    Hearth::Identity::Devices::remove($store, $dan, '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d');
    ok !$store->app_refresh($next->{refresh_token}, 'app_phone'), 'S4: the rotated refresh token is dead with the device';
    ok !$store->app_refresh($loose->{refresh_token}, 'app_phone'), 'and the linked one';
}

# ---- S7: device-register --------------------------------------------------------------------------------------------------
{
    my $U = '0b9f8e7d-6c5b-4a39-8281-706f5e4d3c2b';
    my $d = Hearth::Identity::Devices::register($store, $cat, uuid => $U, name => 'Cat phone', kind => 'ios');
    my $again = Hearth::Identity::Devices::register($store, $cat, uuid => $U, kind => 'cli', resurrect => 0);
    is $again->{kind}, 'ios', 'S7: the kind is kept';
    Hearth::Identity::Devices::remove($store, $cat, $U);
    ok !eval { Hearth::Identity::Devices::register($store, $cat, uuid => $U, kind => 'cli', resurrect => 0); 1 }, 'S7: a token alone brings no removed device back';
    like $@, qr/was removed from the account/;
    my $A = $api->();
    my $in = $store->api_session({ account_id => $cat, email => 'cat@example.com' }, ip => '192.0.2.1', ua => 'test');
    $A->post_ok('/api/v1/devices' => $H->($in->{token}) => json => { uuid => $U, kind => 'cli' })->status_is(409)->json_like('/error' => qr/was removed/, 'over the API: 409');
    my $V = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
    $A->post_ok('/api/v1/devices' => $H->($in->{token}) => json => { uuid => $V, kind => 'cli' })->status_is(201, 'a new one: made');
    $A->post_ok('/api/v1/devices' => $H->($in->{token}) => json => { uuid => '11111111-2222-4333-8444-555555555555', kind => 'cli' })->status_is(409)->json_like('/error' => qr/belongs to another device already/, 'S7: a token of a device claims no other');
    ok Hearth::API::Abilities::not_for_apps((grep { $_->{id} eq 'device-register' } Hearth::API::Abilities::all())[0]), 'S7: an app\'s token may not call it';
    # L5: acks are the device's own
    my $note = Hearth::Notifications::notify($store, $cat, kind => 'security', payload => { event => 'x', title => 'x' });
    my $W = '99999999-2222-4333-8444-555555555555';
    my $in2 = $store->api_session({ account_id => $cat, email => 'cat@example.com' }, ip => '192.0.2.1', ua => 'test');
    $A->post_ok('/api/v1/devices' => $H->($in2->{token}) => json => { uuid => $W, kind => 'cli' })->status_is(201);
    my $other = Hearth::Notifications::notify($store, $cat, kind => 'security', payload => { event => 'y', title => 'y' });
    $A->post_ok("/api/v1/notifications/$other->{uuid}/ack" => $H->($in->{token}) => json => { device => $W })->status_is(403)->json_like('/error' => qr/acknowledges its own notifications only/, 'L5: one device does not ack another\'s');
    $A->post_ok("/api/v1/notifications/$other->{uuid}/ack" => $H->($in2->{token}) => json => {})->status_is(200, 'its own device does');
}

# ---- S5: the long poll's caps and its one shared query ---------------------------------------------------------------------------
{
    my $A = $api->();
    my $in = $store->api_session({ account_id => $root, email => 'root@example.com' }, ip => '192.0.2.1', ua => 'test');
    my $D = 'dddddddd-2222-4333-8444-555555555555';
    $A->post_ok('/api/v1/devices' => $H->($in->{token}) => json => { uuid => $D, kind => 'cli' })->status_is(201);
    is_deeply Hearth::Notifications::newest($store, []), {}, 'newest of nothing: {}';
    my $dev = Hearth::Identity::Devices::get($store, $root, $D);
    Hearth::Notifications::notify($store, $root, kind => 'system', payload => { title => 'a' });
    is_deeply Hearth::Notifications::newest($store, [ $dev->{device_id}, 'x' ]), { $dev->{device_id} => 1 }, 'newest: one query for several devices';
    {
        local $Hearth::API::Devices::MAX_PER_ACCOUNT = 0;
        $A->get_ok('/api/v1/notifications?after=1&wait=5' => $H->($in->{token}))->status_is(429)->header_is('Retry-After' => 5, 'S5: the account\'s cap: 429');
    }
    # two polls of the same token with a cap of one: the older is answered with its empty page when the newer comes
    local $Hearth::API::Devices::MAX_PER_TOKEN = 1;
    my $url = $A->ua->server->url->clone->path('/api/v1/notifications')->query(after => 1, wait => 20);
    my ($first, $second);
    $A->ua->get_p($url => $H->($in->{token}))->then(sub ($tx) { $first = [ $tx->res->code, $tx->res->json ] });
    Mojo::IOLoop->timer(0.3 => sub { $A->ua->get_p($url => $H->($in->{token}))->then(sub ($tx) { $second = [ $tx->res->code, $tx->res->json ] }) });
    Mojo::IOLoop->timer(0.8 => sub { Hearth::Notifications::notify($store, $root, kind => 'system', payload => { title => 'b' }) });
    my $t0 = time;
    Mojo::IOLoop->one_tick while !($first && $second) && time - $t0 < 15;
    is_deeply $first, [ 200, { items => [], cursor => '1', more => JSON::PP::false } ], 'S5: the older poll of the token: its empty page';
    is $second->[0], 200, 'the newer one'; is $second->[1]{items}[0]{summary}, 'b', 'woken by the shared tick';
    is Hearth::API::Devices::waiters(), 0, 'no waiter left';
}

# ---- L4: the mail kind is content-free -------------------------------------------------------------------------------------------
{
    require Hearth::Notifications::Kinds;
    ok !eval { Hearth::Notifications::Kinds::check('mail', { count => 1, from => 'x@example.com' }); 1 }, 'L4: a mail notification takes no sender';
    ok !eval { Hearth::Notifications::Kinds::check('mail', { count => 1, subject => 'hello' }); 1 }, 'nor a subject';
}

done_testing;
