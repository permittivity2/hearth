# The second factor's lifetime (docs/login.md "The second factor"; schema identity 019): one realm-wide setting, in
# minutes (60 by default, 5 to 1440), for both doors -- the admin page's step-up and the API's admin token. The
# migration (idempotent, the backfill of a step-up made before it), the store (the default, the bounds, set/back to the
# default, audited; each step-up writes its own expiry so a change moves only the step-ups after it; the gate reads
# the expiry, or the hour from second_factor_at before 019), the admin page's Settings (the field, Save, Back to the
# default, refused to a plain account), the API (second-factor-lifetime, set-second-factor-lifetime, admin-token's
# expires_in) and `hearth account 2fa lifetime [<minutes>|default]` -- on a throwaway PostgreSQL, skipped where none
# can be made.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth::Util qw(slurp spew_atomic);

plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
require Pg; no warnings "once";
my $pg = Pg::start();
plan skip_all => $Pg::why unless $pg;
$ENV{MOJO_REVERSE_PROXY} = 1;
my $dbh = $pg->{dbh};
require Hearth::Identity::Store; require Hearth::Identity::Password; require Hearth::Identity::Admin;
my $store = Hearth::Identity::Store->new(dbh => $dbh);
{ package FakeMailer81; sub new ($c) { bless {}, $c } sub send ($self, %m) { return 1 } sub where { 'test' } sub from { 'noreply@example.com' } }
my $cfg = { base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, mail => { domains => [] } } };
my $pw = 'a long test password';
my $mk = sub ($name, %o) { return $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => [ 'user', ($o{admin} ? 'admin' : ()) ]) };
my $file = "$FindBin::Bin/../schema/identity/019_suite_settings.sql";
my $boss = $mk->('boss', admin => 1); my $ann = $mk->('ann');
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
my $sess = sub ($id) { my $sid = Hearth::Util::random_token(40, 'alnum'); $store->create_session(session_id => $sid, account_id => $id, days => 1, client => '192.0.2.1'); return $sid };
my $until = sub ($sid) { my ($u) = $dbh->selectrow_array('SELECT extract(epoch FROM second_factor_until)::bigint FROM identity.sessions WHERE session_id = ?', undef, $sid); return $u };

# ---- the migration ------------------------------------------------------------------------------------------------------
ok $store->settings_cols, 'identity 019: identity.settings and sessions.second_factor_until';
my $old = $sess->($boss);
$dbh->do("UPDATE identity.sessions SET second_factor_at = now() - interval '10 minutes', second_factor_until = NULL WHERE session_id = ?", undef, $old);
ok eval { $dbh->do(slurp($file)); $dbh->do(slurp($file)); 1 }, 'the migration runs again, twice, without an error' or diag $@;
my ($rec) = $dbh->selectrow_array("SELECT count(*) FROM schema_migrations WHERE module = 'identity' AND version = 18");
is $rec, 1, 'recorded once';
ok abs($until->($old) - (time + 50 * 60)) < 30, 'a step-up made before 019 keeps its hour (second_factor_at + 1 hour)';

# ---- the store ----------------------------------------------------------------------------------------------------------
my $st = $store->step_up_setting;
is $st->{minutes}, 60, 'the default: 60 minutes'; ok !$st->{custom}, 'not set'; is_deeply [ @$st{qw(default min max)} ], [ 60, 5, 1440 ], 'the bounds';
is $store->step_up_seconds, 3600, 'an hour in seconds';
for my $bad ('4', '1441', 'lots', '', '-5', '1.5') { ok !eval { Hearth::Identity::Store::parse_step_up_minutes($bad); 1 }, "'$bad' is refused"; like $@, qr/whole number of minutes, from 5 to 1440/, 'with the sentence' }
is Hearth::Identity::Store::parse_step_up_minutes(' 90 '), 90, 'a number with blanks'; ok !defined Hearth::Identity::Store::parse_step_up_minutes('default'), '"default" is undef';

# a step-up at the default: the session's own expiry and the admin token an hour
my $s1 = $sess->($boss);
my $up = $store->admin_step_up($boss, $s1, method => 'none', via => 'test');
is $up->{expires_in}, 3600, 'the admin token: an hour by default';
ok abs($until->($s1) - (time + 3600)) < 10, 'the session\'s proof holds an hour';
my ($tok_left) = $dbh->selectrow_array("SELECT extract(epoch FROM expires_at - now())::int FROM identity.oauth_tokens WHERE kind = 'admin' ORDER BY created_at DESC LIMIT 1");
ok abs($tok_left - 3600) < 10, 'the token row expires in an hour';

# set 120: the next step-up holds two hours, the one made keeps its hour
$st = $store->set_step_up_minutes(120, by => { account_id => $boss, email => 'boss@example.com' }, via => 'test');
is $st->{minutes}, 120, 'set to 120'; ok $st->{custom}, 'custom'; is $st->{updated_by}, 'boss@example.com', 'by whom'; like $st->{updated_at}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'when, ISO';
ok abs($until->($s1) - (time + 3600)) < 10, 'the step-up made before keeps its expiry';
my $s2 = $sess->($boss);
$up = $store->admin_step_up($boss, $s2, method => 'none', via => 'test');
is $up->{expires_in}, 7200, 'the next admin token: two hours';
ok abs($until->($s2) - (time + 7200)) < 10, 'the next session proof: two hours';
my $s3 = $sess->($boss); $store->session_proved($s3);
ok abs($until->($s3) - (time + 7200)) < 10, 'a sign-in that proved the factor holds as long';
# the gate
ok Hearth::Identity::Store::step_up_live($store->session($s2)), 'a fresh step-up is live';
$dbh->do("UPDATE identity.sessions SET second_factor_until = now() - interval '1 second' WHERE session_id = ?", undef, $s2);
ok !Hearth::Identity::Store::step_up_live($store->session($s2)), 'past its own expiry: not live';
ok !Hearth::Identity::Store::step_up_live($store->session($sess->($ann))), 'never proved: not live';
ok Hearth::Identity::Store::step_up_live({ second_factor_epoch => time - 600 }), 'before 019 (no expiry): the hour from second_factor_at';
ok !Hearth::Identity::Store::step_up_live({ second_factor_epoch => time - 3700 }), '... and past it';
ok !Hearth::Identity::Store::step_up_live({ second_factor_epoch => time - 600, second_factor_until_epoch => time - 1 }), 'the expiry wins over the hour';
# a shorter lifetime does not cut a step-up already made
$store->set_step_up_minutes(5, by => { account_id => $boss, email => 'boss@example.com' }, via => 'test');
ok Hearth::Identity::Store::step_up_live($store->session($s3)), 'set to 5: a step-up made at 120 still holds';
ok abs($until->($s3) - (time + 7200)) < 10, '... with its own expiry';
# out of bounds in the table (a hand edit) is clamped; back to the default
$dbh->do("UPDATE identity.settings SET value = '99999' WHERE name = 'second_factor_minutes'"); is $store->step_up_minutes, 1440, 'a hand-edited value is clamped';
$st = $store->set_step_up_minutes(undef, by => { account_id => $boss, email => 'boss@example.com' }, via => 'test');
is $st->{minutes}, 60, 'back to the default'; ok !$st->{custom}, 'no row';
# audited
my $aud = $dbh->selectall_arrayref("SELECT details FROM identity.audit WHERE account_id = ? AND event = 'settings.changed' ORDER BY audit_id", { Slice => {} }, $boss);
my @d = map { JSON::PP->new->decode($_->{details}) } @$aud;
is_deeply [ map { "$_->{from}>$_->{to}" } @d ], [ '60>120', '120>5', '1440>60' ], 'every change audited, from and to';
is Hearth::Identity::Admin::event_words('settings.changed', $d[0]), "the second factor's lifetime set to 120 minutes (was 60)", 'the activity words';
is Hearth::Identity::Admin::event_words('settings.changed', $d[2]), "the second factor's lifetime set to 60 minutes (the default) (was 1440)", 'back to the default, in words';

# ---- the admin page ---------------------------------------------------------------------------------------------------------
require Hearth::Login::App;
my $H = {};
my $app = sub { my $t = Test::Mojo->new('Hearth::Login::App'); $t->app->hearth($cfg); $t->app->store($store); $t->app->mailer(FakeMailer81->new); $t->ua->max_redirects(0); $t };
my $sign_in = sub ($tm, $email) { $tm->ua->cookie_jar->empty; $tm->post_ok('/login' => $H => form => { email => $email, password => $pw, next => '/account' })->status_is(302) };
my $ta = $app->(); $sign_in->($ta, 'boss@example.com');
my %post = (%$H, Origin => 'https://login.example.com');
$ta->get_ok('/admin' => $H)->status_is(200)->element_exists('a[href="/admin/settings"]', 'the menu has Settings');
$ta->get_ok('/admin/settings' => $H)->status_is(200)->element_exists('section#second-factor', 'the block')
  ->element_exists('form[action="/admin/settings/second-factor"] input[name=minutes][type=number][min=5][max=1440][value=60]', 'the field, with the bounds and the value')
  ->element_exists('form[action="/admin/settings/second-factor"] button[type=submit]', 'Save')
  ->element_exists_not('input[name=default]', 'no Back to the default while the default holds')
  ->content_like(qr/60 minutes<\/strong> \(the default\)/, 'says the default');
$ta->post_ok('/admin/settings/second-factor' => \%post => form => { minutes => 90 })->status_is(302)->header_is(Location => '/admin/settings');
is $store->step_up_minutes, 90, 'saved: 90';
$ta->get_ok('/admin/settings' => $H)->status_is(200)->text_like('.banner--ok' => qr/now holds for 90 minutes/, 'the notice')
  ->element_exists('input[name=minutes][value=90]', 'the box says 90')->content_like(qr/set by boss\@example\.com/, 'who set it')
  ->element_exists('input[name=default][value=1]', 'Back to the default is offered');
$ta->post_ok('/admin/settings/second-factor' => \%post => form => { minutes => 3 })->status_is(400)->text_like('.banner--error' => qr/from 5 to 1440/);
is $store->step_up_minutes, 90, 'nothing changed';
$ta->post_ok('/admin/settings/second-factor' => $H => form => { minutes => 30 })->status_is(403, 'a post without the Origin is refused');
$ta->post_ok('/admin/settings/second-factor' => \%post => form => { default => 1 })->status_is(302);
is $store->step_up_minutes, 60, 'back to the default';
my $tu = $app->(); $sign_in->($tu, 'ann@example.com');
$tu->get_ok('/admin/settings' => $H)->status_is(403, 'a plain account cannot see it');
$tu->post_ok('/admin/settings/second-factor' => \%post => form => { minutes => 1440 })->status_is(403, 'nor change it'); is $store->step_up_minutes, 60, 'nothing changed';
# the gate with the factor on: a session past its own expiry goes to /second-factor (boss signed in above, a factor for the test)
{
    my $on = { %$cfg, features => { %{ $cfg->{features} }, login => { admin_second_factor => JSON::PP::true } } };
    my $tg = Test::Mojo->new('Hearth::Login::App'); $tg->app->hearth($on); $tg->app->store($store); $tg->app->mailer(FakeMailer81->new); $tg->ua->max_redirects(0);
    $tg->ua->cookie_jar($ta->ua->cookie_jar);
    $dbh->do("INSERT INTO identity.second_factors (account_id, kind, secret, confirmed_at) VALUES (?, 'mail', 'boss\@outside.example.org', now())", undef, $boss);
    my ($sid) = $dbh->selectrow_array('SELECT session_id FROM identity.sessions WHERE account_id = ? ORDER BY created_at DESC LIMIT 1', undef, $boss);
    $dbh->do("UPDATE identity.sessions SET second_factor_at = now(), second_factor_until = now() + interval '5 minutes' WHERE session_id = ?", undef, $sid);
    $tg->get_ok('/admin/settings' => $H)->status_is(200, 'a live step-up opens the admin page');
    $dbh->do("UPDATE identity.sessions SET second_factor_until = now() - interval '1 second' WHERE session_id = ?", undef, $sid);
    $tg->get_ok('/admin/settings' => $H)->status_is(302)->header_like(Location => qr{^/second-factor\?next=%2Fadmin%2Fsettings}, 'past its own expiry: back to /second-factor');
    $dbh->do("UPDATE identity.sessions SET second_factor_at = now() - interval '10 minutes', second_factor_until = NULL WHERE session_id = ?", undef, $sid);
    $tg->get_ok('/admin/settings' => $H)->status_is(200, 'no expiry written (before 019): the hour from second_factor_at');
    $dbh->do('DELETE FROM identity.second_factors WHERE account_id = ?', undef, $boss);
}

# ---- the API ------------------------------------------------------------------------------------------------------------
require Hearth::API::App;
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
my $tx = Test::Mojo->new('Hearth::API::App');
$tx->app->hearth({ %$cfg, features => { %{ $cfg->{features} }, api => {}, identity => {}, web => {} } }); $tx->app->identity($store);
my $token = sub ($email) { $tx->post_ok('/api/v1/auth/login' => json => { email => $email, password => $pw })->status_is(200); return 'Bearer ' . $tx->tx->res->json('/token') };
my $AT = $token->('ann@example.com'); my $BT = $token->('boss@example.com');
$tx->get_ok('/api/v1/admin/settings/second-factor-lifetime' => { Authorization => $AT })->status_is(403, 'a plain account may not read it');
$tx->get_ok('/api/v1/admin/settings/second-factor-lifetime' => { Authorization => $BT })->status_is(403, 'a sign-in token is not the admin token');
$tx->get_ok('/api/v1' => { Authorization => $BT })->status_is(200);
my %ids = map { $_->{id} => 1 } @{ $tx->tx->res->json('/abilities') // [] };
ok $ids{'second-factor-lifetime'} && $ids{'set-second-factor-lifetime'}, 'both abilities are in an administrator\'s index';
# the step-up through the API (the realm asks no factor here): the admin token lives the setting
$store->set_step_up_minutes(45, via => 'test');
$tx->post_ok('/api/v1/auth/admin-token' => { Authorization => $BT } => json => {})->status_is(200)->json_is('/expires_in' => 2700, 'admin-token: expires_in is the setting');
my $ADM = 'Bearer ' . $tx->tx->res->json('/token');
$tx->get_ok('/api/v1/admin/settings/second-factor-lifetime' => { Authorization => $ADM })->status_is(200)
  ->json_is('/minutes' => 45)->json_is('/default' => 60)->json_is('/min' => 5)->json_is('/max' => 1440)->json_is('/custom' => JSON::PP::true);
$tx->put_ok('/api/v1/admin/settings/second-factor-lifetime' => { Authorization => $ADM } => json => {})->status_is(400)->json_like('/error' => qr/give minutes/);
$tx->put_ok('/api/v1/admin/settings/second-factor-lifetime' => { Authorization => $ADM } => json => { minutes => 2000 })->status_is(400)->json_like('/error' => qr/from 5 to 1440/);
$tx->put_ok('/api/v1/admin/settings/second-factor-lifetime' => { Authorization => $ADM } => json => { minutes => 180 })->status_is(200)
  ->json_is('/minutes' => 180)->json_is('/custom' => JSON::PP::true)->json_is('/updated_by' => 'boss@example.com')->json_is('/said' => 'A step-up now holds for 180 minutes.');
$tx->get_ok('/api/v1/auth/introspect' => { Authorization => $ADM })->status_is(200);
my $exp = $tx->tx->res->json('/expires_at');
$tx->post_ok('/api/v1/auth/admin-token' => { Authorization => $BT } => json => {})->status_is(200)->json_is('/expires_in' => 10800, 'the next admin token: three hours');
$tx->get_ok('/api/v1/auth/introspect' => { Authorization => $ADM })->status_is(200)->json_is('/expires_at' => $exp, 'the token made before keeps its expiry');
$tx->put_ok('/api/v1/admin/settings/second-factor-lifetime' => { Authorization => $ADM } => json => { default => JSON::PP::true })->status_is(200)->json_is('/minutes' => 60)->json_is('/custom' => JSON::PP::false);
my $n = $dbh->selectrow_array("SELECT count(*) FROM identity.audit WHERE account_id = ? AND event = 'settings.changed' AND details->>'via' = 'api'", undef, $boss);
is $n, 2, 'the API\'s changes are audited on the administrator';

# ---- hearth account 2fa lifetime [<minutes>|default] -------------------------------------------------------------------------
{
    my $d = tempdir(CLEANUP => 1);
    mkdir "$d/$_" for qw(config.d features etc);
    spew_atomic("$d/features/identity.yml", slurp("$FindBin::Bin/../features/identity.yml"));
    spew_atomic("$d/hearth.conf", "base_domain: example.com\ninclude: $d/config.d/\n");
    spew_atomic("$d/config.d/identity.yml", "features:\n  identity:\n    enabled: true\n");
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
    local $ENV{HEARTH_CONF} = "$d/hearth.conf"; local $ENV{HEARTH_FEATURES_DIR} = "$d/features"; local $ENV{HEARTH_STATE} = "$d/state.yml";
    local $ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; local $ENV{HEARTH_PROC} = "$d/noproc"; local $ENV{HEARTH_LOCK} = "$d/lock"; local $ENV{HEARTH_NO_ROOT_CHECK} = 1;
    local $ENV{SUDO_USER} = 'tester';
    require Hearth::CLI;
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    local *Hearth::CLI::module = sub ($self, $name) { my $m = $orig->($self, $name); $m->{dbh} = $dbh if $m->isa('Hearth::Identity'); $m };
    my $run = sub (@argv) {
        my ($out, $err) = ('', '');
        open my $o, '>', \$out; open my $e, '>', \$err;
        my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = eval { Hearth::CLI->run(@argv) } // do { $err .= $@; 1 } }
        return ($rc, $out, $err);
    };
    my ($rc, $out, $err) = $run->('account', '2fa', 'lifetime');
    is $rc, 0, 'lifetime' or diag $err; like $out, qr/^identity: a step-up holds for 60 minutes \(the default\); bounds 5 to 1440$/m, 'shows the default';
    ($rc, $out, $err) = $run->('account', '2fa', 'lifetime', '30');
    is $rc, 0, 'lifetime 30' or diag $err; like $out, qr/^identity: a step-up holds for 30 minutes, set by an operator \(tester\) at \S+ from now on/m, 'set';
    is $store->step_up_minutes, 30, 'in the database';
    ($rc, $out, $err) = $run->('account', '2fa', 'lifetime', '3');
    isnt $rc, 0, 'lifetime 3 is refused'; like $err, qr/from 5 to 1440/, 'with the sentence'; is $store->step_up_minutes, 30, 'nothing changed';
    ($rc, $out, $err) = $run->('account', '2fa', 'lifetime', '--json');
    is $rc, 0, '--json'; my $j = eval { JSON::PP->new->decode($out) }; is $j->{minutes}, 30, 'json minutes'; ok $j->{custom}, 'json custom';
    ($rc, $out, $err) = $run->('account', '2fa', 'lifetime', 'default');
    is $rc, 0, 'lifetime default' or diag $err; like $out, qr/60 minutes \(the default\) from now on/, 'back to the default'; is $store->step_up_minutes, 60, 'no row';
    ($rc, $out, $err) = $run->('account', '2fa', 'lifetime', '30', '40');
    isnt $rc, 0, 'two numbers: usage';
}

done_testing;
