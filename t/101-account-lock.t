# The account lock (docs/login.md "Locking an account"; Hearth::Identity::Lock, identity 030) on a throwaway PostgreSQL: a
# lock takes everything signed in (sessions, tokens, apps, trusted browsers) and every door refuses the account -- the sign-in
# page and the API's sign-in with the locked words (an administrator's: the one line, nothing else), HTTP Basic, an old token
# (403 and why, not a bare 401), a refresh -- while mail TO it is still delivered and nothing is sent FROM it (send_check);
# the ways in: a notice mail's Lock link (GET shows, POST locks, once), lock-account over the API, the account page's button,
# an administrator (page and API), root; the ways back: a code to the confirmed recovery address, a request to the
# administrators (approve / deny), another administrator, root. Public doors answer the same words for any address and are
# throttled. A lock link never sets a password.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Mojo::Util ();

plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
require Pg; no warnings 'once';
my $pg = Pg::start();
plan skip_all => $Pg::why unless $pg;
$ENV{MOJO_REVERSE_PROXY} = 1;
my $dbh = $pg->{dbh};
require Hearth::Identity::Store; require Hearth::Identity::Password; require Hearth::Identity::Lock; require Hearth::Security::Notice;
require Hearth::Login::App; require Hearth::API::App; require Hearth::Mailer; require Hearth::Mail;

my $store = Hearth::Identity::Store->new(dbh => $dbh, key => 'k' x 32);
my $pw = 'a long test password';
my $mk = sub ($name, @roles) { return $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user', @roles]) };
my $ann = $mk->('ann'); my $bob = $mk->('bob'); my $root = $mk->('root', 'admin'); my $eve = $mk->('eve', 'admin');
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
my $n = sub ($sql, @b) { my ($v) = $dbh->selectrow_array($sql, undef, @b); return $v // 0 };
my @sent;
my $mailer = Hearth::Mailer->new(from => 'noreply@example.com', transport => sub ($from, $rcpt, $msg) { push @sent, { to => $rcpt, text => $msg =~ s/\r\n/\n/gr }; 1 });
my $cfg = { base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false, controller => 'hearth-padmin97' }, mail => { domains => [] }, api => {}, identity => {}, web => {} } };
my $login = sub {
    my $t = Test::Mojo->new('Hearth::Login::App');
    $t->app->hearth($cfg); $t->app->store($store); $t->ua->max_redirects(0); $t->app->mailer($mailer);
    return $t;
};
my $api = sub {
    my $t = Test::Mojo->new('Hearth::API::App');
    $t->app->hearth($cfg); $t->app->identity($store); $t->app->mailer($mailer);
    return $t;
};
my %origin = (Origin => 'http://login.example.com');
my $locked = sub ($id) { return $n->('SELECT count(*) FROM identity.accounts WHERE account_id = ? AND locked_at IS NOT NULL', $id) };
my $clear_asks = sub { $dbh->do("DELETE FROM identity.audit WHERE event = 'unlock.asked'") };

# ---- the store: lock and unlock --------------------------------------------------------------------------------------------
my $sid = Hearth::Util::random_token(48, 'alnum');
$store->create_session(session_id => $sid, account_id => $ann, days => 1, client => '192.0.2.1');
my $in = $store->api_session({ account_id => $ann }, ip => '192.0.2.2', ua => 'test');
my $personal = $store->create_personal_token($ann, name => 'laptop', scope => 'write');
my $browser = $store->trust_browser($ann, client => '192.0.2.1', user_agent => 'Firefox');
my $r = Hearth::Identity::Lock::lock($store, $ann, how => 'admin', by => 'root@example.com', why => 'a test');
ok $r->{locked} && !$r->{already}, 'locked';
is $r->{revoked}{sessions}, 2, 'the page session and the API sign-in\'s'; is $r->{revoked}{tokens}, 1, 'the personal token'; is $r->{revoked}{browsers}, 1, 'the trusted browser';
ok $locked->($ann), 'locked_at set';
ok !$store->session($sid), 'no session answers';
ok !$store->api_token_resolve($personal), 'no token answers';
is $store->lock_tombstone($personal)->{email}, 'ann@example.com', 'the personal token is remembered: a call with it hears why';
is $store->lock_tombstone($in->{refresh_token})->{email}, 'ann@example.com', 'so is the refresh token';
ok !$store->check_credentials('ann@example.com', $pw), 'the password signs nothing in';
is $store->check_credentials('ann@example.com', $pw, locked => 1)->{email}, 'ann@example.com', 'locked => 1: the row, for the words';
ok !$store->check_credentials('ann@example.com', 'wrong one', locked => 1), 'a wrong password is still wrong';
ok Hearth::Identity::Lock::lock($store, $ann, how => 'admin')->{already}, 'locked again: already';
is $n->("SELECT count(*) FROM identity.audit WHERE account_id = ? AND event = 'account.locked'", $ann), 1, 'audited once';
is $n->("SELECT count(*) FROM identity.security_events WHERE account_id = ? AND kind = 'locked'", $ann), 1, 'the notice queued';
# mail in and out
like $n->('SELECT identity.send_check(?)', 'ann@example.com'), qr/^REJECT 5\.7\.1 This account is locked/, 'nothing is sent from it (Postfix\'s submission check)';
is $n->(Hearth::Mail::mailbox_query() =~ s/'%s'/?/gr, 'ann@example.com'), 1, 'mail to it is still delivered (the mailbox lookup)';
is $n->('SELECT identity.send_check(?)', 'bob@example.com'), 'DUNNO', 'another account sends';
# Roundcube's password change refuses a locked account
ok !eval { $dbh->selectrow_array('SELECT identity.set_password(?, ?)', undef, 'ann@example.com', Hearth::Identity::Password::hash('x' x 12)); 1 }, 'identity.set_password() refuses it';
# unlock
ok !Hearth::Identity::Lock::unlock($store, $ann, how => 'admin', by => 'root@example.com')->{already}, 'unlocked';
ok !$locked->($ann), 'locked_at cleared'; ok !$store->lock_tombstone($personal), 'the tombstones gone';
ok $store->check_credentials('ann@example.com', $pw), 'the password signs in again';
ok Hearth::Identity::Lock::unlock($store, $ann)->{already}, 'twice: already';

# ---- the doors: page, API, Basic, an old token, a refresh -------------------------------------------------------------------
my $tok = $store->api_session({ account_id => $ann }, ip => '192.0.2.2', ua => 'test');
Hearth::Identity::Lock::lock($store, $ann, how => 'admin', by => 'root@example.com');
my $L = $login->();
$L->post_ok('/login' => form => { email => 'ann@example.com', password => $pw })->status_is(403)->text_like('.error' => qr/^Your account is locked: nothing can sign in to it and nothing is sent from it; mail to it still arrives\. To unlock it, ask the administrators: http:\/\/\S+\/unlock$/, 'the page: why and how back')
  ->header_isnt('Set-Cookie' => qr/hearth_session=[A-Za-z0-9]/);
$L->post_ok('/login' => form => { email => 'ann@example.com', password => 'wrong password here' })->status_is(401, 'a wrong password: the usual answer, nothing said of the lock');
$L->get_ok('/auth' => { Authorization => 'Basic ' . Mojo::Util::b64_encode("ann\@example.com:$pw", '') })->status_is(401, 'HTTP Basic (calendar sync, WebDAV): refused');
my $A = $api->();
$A->post_ok('/api/v1/auth/login' => json => { email => 'ann@example.com', password => $pw })->status_is(403)->json_is('/locked' => JSON::PP::true)
  ->json_like('/error' => qr/^Your account is locked/)->json_is('/how' => 'https://login.example.com/unlock');
$A->get_ok('/api/v1/account' => { Authorization => "Bearer $tok->{token}" })->status_is(403, 'a token the lock revoked: 403 and why')->json_is('/locked' => JSON::PP::true)->json_like('/error' => qr/^Your account is locked/);
$A->post_ok('/api/v1/auth/refresh' => json => { refresh_token => $tok->{refresh_token} })->status_is(403)->json_is('/locked' => JSON::PP::true, 'a refresh: the same');
$A->get_ok('/api/v1/account' => { Authorization => 'Bearer ' . ('z' x 48) })->status_is(401, 'an unknown token: still a plain 401');
# an administrator's account: the one line, nothing else
my $rtok = $store->api_session({ account_id => $root }, ip => '192.0.2.2', ua => 'test');
Hearth::Identity::Lock::lock($store, $root, how => 'cli');
my $admin_words = 'Your account is locked. ssh to hearth-padmin97 and run: sudo hearth account unlock root@example.com';
$A->post_ok('/api/v1/auth/login' => json => { email => 'root@example.com', password => $pw })->status_is(403);
is_deeply $A->tx->res->json, { error => $admin_words, locked => JSON::PP::true }, 'an administrator\'s sign-in over the API: only the line';
$A->get_ok('/api/v1/admin/accounts' => { Authorization => "Bearer $rtok->{token}" })->status_is(403);
is_deeply $A->tx->res->json, { error => $admin_words, locked => JSON::PP::true }, 'and any call with its old token';
$L->post_ok('/login' => form => { email => 'root@example.com', password => $pw })->status_is(403)->text_is('.error' => $admin_words, 'the page: the same line');
is Hearth::Identity::Lock::admin_words({}, 'x@example.com'), 'Your account is locked. ssh to an operator node of this realm and run: sudo hearth account unlock x@example.com', 'no controller named: an operator node';
# another administrator unlocks it over the API
my $etok = do { my $s = $store->api_session({ account_id => $eve }, ip => '192.0.2.4', ua => 'test', proved => 1); $store->admin_step_up($eve, $store->api_token_resolve($s->{token})->{session_id})->{token} };
my %E = (Authorization => "Bearer $etok");
$A->post_ok('/api/v1/admin/accounts/root@example.com/unlock' => \%E)->status_is(200)->json_is('/unlocked' => JSON::PP::true)->json_is('/already' => JSON::PP::false);
ok !$locked->($root), 'another administrator unlocked it';
$A->post_ok('/api/v1/admin/accounts/bob@example.com/lock' => \%E => json => { why => 'a test' })->status_is(200)->json_is('/locked' => JSON::PP::true);
ok $locked->($bob), 'and locks another';
$A->post_ok("/api/v1/admin/accounts/$eve/lock" => \%E => json => {})->status_is(400, 'not its own here');
$A->post_ok('/api/v1/admin/accounts/bob@example.com/unlock' => \%E)->status_is(200);
Hearth::Identity::Lock::unlock($store, $ann, how => 'admin');

# ---- lock-account over the API, and the account page's button --------------------------------------------------------------
my $bt = $store->api_session({ account_id => $bob }, ip => '192.0.2.5', ua => 'test');
$A->post_ok('/api/v1/account/lock' => { Authorization => "Bearer $bt->{token}" } => json => { confirm => 'yes' })->status_is(400, 'confirm must be LOCK');
$A->post_ok('/api/v1/account/lock' => { Authorization => "Bearer $bt->{token}" } => json => { confirm => 'LOCK', why => 'phone stolen' })->status_is(200)->json_is('/locked' => JSON::PP::true)->json_is('/revoked/sessions' => 1);
ok $locked->($bob), 'bob locked himself';
is $n->("SELECT details->>'how' FROM identity.audit WHERE account_id = ? AND event = 'account.locked' ORDER BY audit_id DESC LIMIT 1", $bob), 'api', 'audited: how';
$A->get_ok('/api/v1/account' => { Authorization => "Bearer $bt->{token}" })->status_is(403)->json_is('/locked' => JSON::PP::true, 'his token now says why');
Hearth::Identity::Lock::unlock($store, $bob, how => 'admin');
$L = $login->();
$L->post_ok('/login' => form => { email => 'bob@example.com', password => $pw, next => '/account' })->status_is(302);
$L->get_ok('/account')->status_is(200)->element_exists('form[action="/account/lock"] input[name=confirm]', 'the account page has the button');
$L->post_ok('/account/lock' => \%origin => form => { confirm => 'nope' })->status_is(400);
$L->post_ok('/account/lock' => \%origin => form => { confirm => 'LOCK' })->status_is(200)->text_is('h1' => 'Locked')->content_like(qr/ask the administrators/);
ok $locked->($bob), 'locked from the page'; $L->get_ok('/account')->status_is(302, 'and signed out');
Hearth::Identity::Lock::unlock($store, $bob, how => 'admin');

# ---- a notice mail's Lock link -----------------------------------------------------------------------------------------------
my $lt = Hearth::Identity::Lock::make_token($store, $ann, 'lock');
my $lt2 = Hearth::Identity::Lock::make_token($store, $ann, 'lock');
ok Hearth::Identity::Lock::token($store, $lt, 'lock'), 'an earlier link stays good when a later one is made';
$L = $login->();
$L->get_ok("/reset/$lt")->status_is(404, 'a lock link never opens the password page');
$L->post_ok("/reset/$lt" => \%origin => form => { password => 'Quiet harbour lantern 7', password2 => 'Quiet harbour lantern 7' })->status_is(404, 'nor sets a password');
$A->post_ok('/api/v1/auth/accept-invitation' => json => { token => $lt, password => 'Quiet harbour lantern 7' })->status_is(410, 'not over the API either');
$L->get_ok("/lock/$lt")->status_is(200)->text_is('h1' => 'Lock ann@example.com?')->element_exists("form[action=\"/lock/$lt\"]");
ok !$locked->($ann), 'GET changes nothing';
$L->post_ok("/lock/$lt" => form => {})->status_is(403, 'a POST from elsewhere: refused');
$L->post_ok("/lock/$lt" => \%origin => form => {})->status_is(200)->text_is('h1' => 'Locked');
ok $locked->($ann), 'locked by the link';
is $n->("SELECT details->>'how' FROM identity.audit WHERE account_id = ? AND event = 'account.locked' ORDER BY audit_id DESC LIMIT 1", $ann), 'link', 'how';
$L->post_ok("/lock/$lt" => \%origin => form => {})->status_is(404, 'once');
Hearth::Identity::Lock::unlock($store, $ann, how => 'admin');
$A->post_ok('/api/v1/auth/lock' => json => { token => $lt2 })->status_is(200)->json_is('/locked' => JSON::PP::true, 'the API takes the same link');
$A->post_ok('/api/v1/auth/lock' => json => { token => $lt2 })->status_is(410, 'once');
$L->get_ok('/lock/' . ('q' x 48))->status_is(404)->text_is('h1' => 'This link has expired');

# ---- the way back: a code to the confirmed recovery address ----------------------------------------------------------------
$clear_asks->();
$store->set_recovery_email($ann, 'ann.home@example.net');
@sent = ();
$L->post_ok('/unlock/code' => \%origin => form => { email => 'ann@example.com' })->status_is(200)->text_like('.notice' => qr/If ann\@example\.com is a locked account with a confirmed recovery address/);
is scalar(@sent), 0, 'the recovery address is not confirmed: no code (and the same words)';
$store->confirm_recovery_email($ann);
$dbh->do("DELETE FROM identity.audit WHERE event = 'unlock.code_sent'");
# confirmed just now: still no code -- an address pointed elsewhere and confirmed from there must not be the way back in
# until it has stood 7 days (the review of 2026-12-31, S1); the administrators are the way meanwhile
$L->post_ok('/unlock/code' => \%origin => form => { email => 'ann@example.com' })->status_is(200)->text_like('.notice' => qr/If ann\@example\.com is a locked account with a confirmed recovery address/);
is scalar(@sent), 0, 'confirmed an hour ago: no code yet (the same words)';
is $store->recovery_address($ann)->{settled}, 0, 'the address is not settled';
$dbh->do("UPDATE identity.accounts SET recovery_email_confirmed_at = now() - interval '8 days' WHERE account_id = ?", undef, $ann);
is $store->recovery_address($ann)->{settled}, 1, 'eight days on: settled';
$L->post_ok('/unlock/code' => \%origin => form => { email => 'ann@example.com' })->status_is(200)->element_exists('form[action="/unlock"] input[name=code]');
is scalar(@sent), 1, 'a code mailed'; is $sent[0]{to}, 'ann.home@example.net', 'to the confirmed, settled recovery address';
my ($code) = $sent[0]{text} =~ /The code: (\d{4} \d{3} \d{3})/;
ok $code, 'ten digits';
$L->post_ok('/unlock' => \%origin => form => { email => 'ann@example.com', code => '0000000000' })->status_is(403, 'a wrong code');
ok $locked->($ann), 'still locked';
$L->post_ok('/unlock' => \%origin => form => { email => 'ann@example.com', code => $code })->status_is(302)->header_is(Location => '/login');
ok !$locked->($ann), 'unlocked with the code';
is $n->("SELECT details->>'how' FROM identity.audit WHERE account_id = ? AND event = 'account.unlocked' ORDER BY audit_id DESC LIMIT 1", $ann), 'code', 'audited: how';
$L->post_ok('/unlock' => \%origin => form => { email => 'ann@example.com', code => $code })->status_is(403, 'the code is spent');
# an administrator's account gets no code
Hearth::Identity::Lock::lock($store, $root, how => 'cli');
$store->set_recovery_email($root, 'root.home@example.net'); $store->confirm_recovery_email($root);
@sent = ();
ok !Hearth::Identity::Lock::send_code($store, $cfg, 'root@example.com', mailer => $mailer), 'an administrator\'s account: no code';
is scalar(@sent), 0, 'nothing mailed';
# over the API
Hearth::Identity::Lock::lock($store, $ann, how => 'cli');
$dbh->do("DELETE FROM identity.audit WHERE event = 'unlock.code_sent'");
@sent = ();
$A->post_ok('/api/v1/auth/unlock/code' => json => { email => 'ann@example.com' })->status_is(202)->json_like('/said' => qr/If ann\@example\.com is a locked account/);
$A->post_ok('/api/v1/auth/unlock/code' => json => { email => 'nobody@example.com' })->status_is(202)->json_like('/said' => qr/If nobody\@example\.com is a locked account/, 'the same words for no account');
($code) = ($sent[0]{text} // '') =~ /The code: (\d{4} \d{3} \d{3})/;
$A->post_ok('/api/v1/auth/unlock' => json => { email => 'ann@example.com', code => $code })->status_is(200)->json_is('/unlocked' => JSON::PP::true);
ok !$locked->($ann), 'unlocked over the API';

# ---- the way back: a request to the administrators ------------------------------------------------------------------------
$clear_asks->();
Hearth::Identity::Lock::lock($store, $bob, how => 'admin', by => 'root@example.com');
$L->post_ok('/unlock/request' => \%origin => form => { email => 'bob@example.com', note => 'it was me' })->status_is(200)->text_like('.notice' => qr/the administrators have your request/);
$L->post_ok('/unlock/request' => \%origin => form => { email => 'bob@example.com' })->status_is(200, 'a second ask');
$L->post_ok('/unlock/request' => \%origin => form => { email => 'nobody@example.com' })->status_is(200)->text_like('.notice' => qr/If nobody\@example\.com is a locked account/, 'the same words for no account');
is $n->("SELECT count(*) FROM identity.unlock_requests WHERE account_id = ? AND state = 'open'", $bob), 1, 'one open request (the second added nothing)';
$A->get_ok('/api/v1/admin/unlock-requests' => \%E)->status_is(200)->json_is('/total' => 1)->json_is('/items/0/email' => 'bob@example.com')->json_is('/items/0/note' => 'it was me')->json_is('/items/0/locked' => JSON::PP::true);
my $rid = $A->tx->res->json->{items}[0]{id};
# the admin page lists it with Approve and Turn down
my $R = $login->();
$R->post_ok('/login' => form => { email => 'eve@example.com', password => $pw, next => '/admin' })->status_is(302);
$R->get_ok('/admin/accounts')->status_is(200)->element_exists('#unlock-requests')->text_is('#unlock-requests .addr' => 'bob@example.com')
  ->element_exists("#unlock-requests form[action=\"/admin/unlock-requests\"] input[name=id][value=\"$rid\"]");
$A->post_ok("/api/v1/admin/unlock-requests/$rid" => \%E => json => { answer => 'maybe' })->status_is(400);
$A->post_ok("/api/v1/admin/unlock-requests/$rid" => \%E => json => { answer => 'deny', note => 'call us' })->status_is(200)->json_is('/state' => 'denied');
ok $locked->($bob), 'denied: still locked';
is $n->("SELECT count(*) FROM identity.security_events WHERE account_id = ? AND kind = 'unlock_denied'", $bob), 1, 'and told';
$A->post_ok("/api/v1/admin/unlock-requests/$rid" => \%E => json => { answer => 'approve' })->status_is(409, 'answered already');
$A->post_ok('/api/v1/admin/unlock-requests/999999' => \%E => json => { answer => 'approve' })->status_is(404);
# the lock mail's link: a request without typing the address; approved on the page
my $ut = Hearth::Identity::Lock::make_token($store, $bob, 'unlockreq');
$L->get_ok("/unlock/request/$ut")->status_is(200)->text_is('h1' => 'Ask to unlock bob@example.com');
$L->post_ok("/unlock/request/$ut" => \%origin => form => { note => 'please' })->status_is(200)->text_is('h1' => 'Asked');
my ($rid2) = $dbh->selectrow_array("SELECT id FROM identity.unlock_requests WHERE account_id = ? AND state = 'open'", undef, $bob);
ok $rid2, 'filed'; is $n->('SELECT via FROM identity.unlock_requests WHERE id = ?', $rid2), 'link', 'by the link';
$R->post_ok('/admin/unlock-requests' => \%origin => form => { id => $rid2, answer => 'approve' })->status_is(302);
ok !$locked->($bob), 'approved on the admin page: unlocked';
is $n->('SELECT state FROM identity.unlock_requests WHERE id = ?', $rid2), 'approved';
# the admin page's Lock and Unlock
$R->post_ok('/admin/accounts/lock' => \%origin => form => { email => 'ann@example.com', why => 'leak' })->status_is(302);
ok $locked->($ann), 'locked on the admin page';
$R->get_ok('/admin/accounts/show?email=ann@example.com')->status_is(200)->element_exists('#locked')->element_exists('form[action="/admin/accounts/unlock"]');
$R->post_ok('/admin/accounts/unlock' => \%origin => form => { email => 'ann@example.com' })->status_is(302);
ok !$locked->($ann), 'and unlocked';

# ---- the public doors are throttled --------------------------------------------------------------------------------------
$clear_asks->();
$A->post_ok('/api/v1/auth/unlock/request' => json => { email => 'nobody@example.com' })->status_is(202) for 1 .. Hearth::Identity::Lock::CLIENT_TRIES();
$A->post_ok('/api/v1/auth/unlock/request' => json => { email => 'nobody@example.com' })->status_is(429)->header_like('Retry-After' => qr/^\d+$/);
$L->post_ok('/unlock/code' => \%origin => form => { email => 'ann@example.com' })->status_is(429, 'the page too');
$clear_asks->();

# ---- root's verbs ------------------------------------------------------------------------------------------------------------
require Hearth::Identity;
my $out = '';
my $id = Hearth::Identity->new(name => 'identity', store => $store);
{ no warnings 'redefine'; local *Hearth::Identity::say = sub ($self, @l) { $out .= join("\n", @l) . "\n" };
  $id->cmd_lock('bob@example.com', '--why', 'operator test');
  like $out, qr/identity: bob\@example\.com is locked: .*nothing signs in or is sent until it is unlocked/, 'hearth account lock';
  ok $locked->($bob), 'locked by root';
  $id->cmd_unlock_requests(); like $out, qr/no open unlock requests/, 'hearth account unlock-requests';
  $id->cmd_unlock('bob@example.com');
  like $out, qr/identity: bob\@example\.com is unlocked/, 'hearth account unlock';
  ok !$locked->($bob), 'unlocked by root';
}

$pg->{stop}->();
done_testing;
