# Invites per rolling window (docs/invites.md "How many"; schema identity 018): an account may send at most N invites
# within any trailing D days (5 in 30 by default). The migration (idempotent, its checks), the store with the clock
# moved by backdating the invites (5 in 30 days, the 6th refused with the day the next frees up, an invite 31 days old
# no longer counts, a withdrawn one gives its place back, an account's own count and window, the suite's numbers set
# by an administrator over the config, an administrator made unlimited), the header's words, the admin page (the
# account's Invites block with its days box, the suite's numbers on Invite), the API (the additive fields of
# `invites`, set-invite-allowance with days, invite-settings / set-invite-settings) and `hearth account
# invite-settings` -- on a throwaway PostgreSQL, skipped where none can be made.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Digest::SHA qw(sha256_hex);
use Hearth::Util qw(slurp spew_atomic);

plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
require Pg; no warnings "once";
my $pg = Pg::start();
plan skip_all => $Pg::why unless $pg;
$ENV{MOJO_REVERSE_PROXY} = 1;
my $dbh = $pg->{dbh};
require Hearth::Identity::Store; require Hearth::Identity::Standing; require Hearth::Identity::Password; require Hearth::Identity::Admin;
my $store = Hearth::Identity::Store->new(dbh => $dbh);
{ package FakeMailer81; sub new ($c) { bless {}, $c } sub send ($self, %m) { return 1 } sub where { 'test' } sub from { 'noreply@example.com' } }
my $cfg = { base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, mail => { domains => [] } } };
my $pw = 'a long test password';
my $mk = sub ($name, %o) {
    my $id = $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => [ 'user', ($o{admin} ? 'admin' : ()) ]);
    $dbh->do("UPDATE identity.accounts SET created_at = now() - make_interval(days => ?), recovery_email = ? WHERE account_id = ?", undef, $o{age} // 400, "$name\@outside.example.org", $id);
    return $id;
};
# an invite sent $days ago (fractions of a day allowed), out or accepted: the clock moved back by the row's own stamps
my $n = 0;
my $past = sub ($id, $days, %o) {
    $n++;
    my $status = $o{status} // 'accepted';
    my ($iid) = $dbh->selectrow_array(<<'SQL', undef, $id, "old$n\@example.org", "old$n\@example.org", sha256_hex("tok$n"), $status, $days, $days, $status);
INSERT INTO identity.invites (account_id, address, address_key, token_hash, status, created_at, expires_at, accepted_at)
VALUES (?, ?, ?, ?, ?, now() - make_interval(secs => ? * 86400), now() - make_interval(secs => ? * 86400) + interval '14 days', CASE WHEN ? = 'accepted' THEN now() END) RETURNING invite_id
SQL
    return $iid;
};
my $file = "$FindBin::Bin/../schema/identity/018_invite_window.sql";

# ---- the migration --------------------------------------------------------------------------------------------------
my ($col) = $dbh->selectrow_array("SELECT data_type FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'invite_window_days'");
is $col, 'integer', 'identity 018: identity.accounts.invite_window_days, an integer';
ok eval { $dbh->do(slurp($file)); $dbh->do(slurp($file)); 1 }, 'the migration runs again, twice, without an error' or diag $@;
my ($rec) = $dbh->selectrow_array("SELECT count(*) FROM schema_migrations WHERE module = 'identity' AND version = 18");
is $rec, 1, 'recorded once';
my $ann = $mk->('ann'); my $bob = $mk->('bob'); my $cat = $mk->('cat'); my $boss = $mk->('boss', admin => 1);
ok !eval { $dbh->do('UPDATE identity.accounts SET invite_window_days = 0 WHERE account_id = ?', undef, $ann); 1 }, 'a window of 0 days is refused by the check';
ok !eval { $dbh->do("INSERT INTO identity.invite_settings (name, value) VALUES ('wait_days', 3)"); 1 }, 'invite_settings holds quota and window_days only';
ok !eval { $dbh->do("INSERT INTO identity.invite_settings (name, value) VALUES ('quota', 0)"); 1 }, 'and never 0';

# ---- the window ---------------------------------------------------------------------------------------------------
my $st = Hearth::Identity::Standing->new(dbh => $dbh, cfg => $cfg, mailer => FakeMailer81->new, now => sub { time });
my $by = { account_id => $boss, email => 'boss@example.com' };
$past->($ann, $_) for 25, 20, 10, 5, 1;
my $s = $st->invite_state($ann);
ok !$s->{open}, 'five sent in 30 days: closed'; is $s->{used}, 5, '5 used in the window'; is $s->{left}, 0, '0 left'; is $s->{window_days}, 30, 'the window: 30 days';
is $s->{next_free_in_days}, 5, 'the oldest (25 days ago) frees up in 5 days'; ok abs($s->{next_free_at} - (time + 5 * 86400)) < 120, 'next_free_at: 5 days from now';
is $s->{reason}, 'You have no invites left. Next invite in 5 days.', 'the reason says when';
my $no = eval { $st->send_invite($ann, 'sixth@example.org'); 1 } ? 'sent' : "$@->{status} $@->{error}";
is $no, '403 You have no invites left. Next invite in 5 days.', 'the 6th is refused, with the day the next frees up';
is_deeply $st->invite_bar($ann), { open => 0, left => 0, opens_in_days => undef, reason => 'You have no invites left. Next invite in 5 days.', standing => 'good', next_free_in_days => 5 }, 'the header\'s facts carry it';
require Hearth::Login::Invites;
is Hearth::Login::App::Controller::Invites::box_words($st->invite_bar($ann)), 'Next invite in 5 days', 'the box says it in a few words';
is $st->used($ann), 5, 'used() still counts every invite out or accepted';
# the clock moves: the oldest is 31 days old
$dbh->do("UPDATE identity.invites SET created_at = now() - interval '31 days' WHERE account_id = ? AND address = 'old1\@example.org'", undef, $ann);
$s = $st->invite_state($ann);
ok $s->{open}, 'an invite 31 days old no longer counts: open'; is $s->{used}, 4, '4 in the window'; is $s->{left}, 1, '1 left'; ok !defined $s->{next_free_in_days}, 'nothing to wait for';
ok $st->send_invite($ann, 'sixth@example.org'), 'the next goes out';
$s = $st->invite_state($ann); is $s->{left}, 0, 'none left again'; is $s->{next_free_in_days}, 10, 'the oldest in the window now (20 days ago) frees up in 10 days';
# a withdrawn invite gives its place back (the rule of identity 015, kept)
my ($six) = $dbh->selectrow_array("SELECT invite_id FROM identity.invites WHERE address = 'sixth\@example.org'");
ok $st->revoke_invite($ann, $six), 'withdrawn';
$s = $st->invite_state($ann); is $s->{left}, 1, 'its place comes back'; ok $s->{open}, 'open';
# an expired, never accepted one too
my $ex = $past->($bob, 3, status => 'sent'); $dbh->do("UPDATE identity.invites SET expires_at = now() - interval '1 minute' WHERE invite_id = ?", undef, $ex);
is $st->invite_state($bob)->{used}, 0, 'an invite that ran out unused does not count';

# ---- an account's own numbers ---------------------------------------------------------------------------------------
$past->($bob, $_) for 2, 6, 9;
is $st->invite_state($bob)->{left}, 2, 'bob: 3 of 5 in 30 days, 2 left';
my $r = $st->set_invite_limit($bob, limit => 2, days => 7, by => $by, via => 'test');
is $r->{to}, 2, 'its own count: 2'; is $r->{to_days}, 7, 'its own window: 7 days';
$s = $r->{state}; is $s->{window_days}, 7, 'in any 7 days'; is $s->{used}, 2, 'two of them in the last 7 days'; is $s->{left}, 0, 'none left';
is $s->{own_window_days}, 7, 'own_window_days'; is $s->{default_window_days}, 30, 'the suite\'s window said'; is $s->{next_free_in_days}, 1, 'the one of 6 days ago frees up tomorrow';
$r = $st->set_invite_limit($bob, days => 0, by => $by);
ok !defined $r->{to_days}, 'days 0: the suite\'s window again'; is $r->{to}, 2, 'the count left as it was'; is $r->{state}{used}, 3, '3 in 30 days'; is $r->{state}{left}, 0, '0 left of 2';
$r = $st->set_invite_limit($bob, limit => '', by => $by);
ok !defined $r->{to}, 'an empty count: the suite\'s'; is $r->{state}{left}, 2, '2 left of 5';
$r = $st->set_invite_allowance($bob, 4, days => 10, by => $by);
is $r->{to}, 4, 'the older call takes days beside the count'; is $r->{to_days}, 10, 'its window 10';
$r = $st->set_invite_allowance($bob, undef, by => $by);
ok !defined $r->{to} && !defined $r->{to_days}, 'undef: both back to the suite\'s';
my $refused = sub (@a) { my $ok = eval { $st->set_invite_limit(@a); 1 }; return $ok ? 'no refusal' : "$@->{status} $@->{error}" };
like $refused->($bob, days => 'week'), qr/^400 The window is a whole number of days/, 'a word for days is refused';
like $refused->($bob, days => 3651), qr/^400 The window/, 'more than ten years is refused';
like $refused->($bob), qr/^400 Give the number of invites/, 'neither is refused';
my @aud = map { JSON::PP->new->decode($_->[0]) } @{ $dbh->selectall_arrayref("SELECT details FROM identity.audit WHERE account_id = ? AND event = 'invite.allowance' ORDER BY audit_id", undef, $bob) };
is scalar @aud, 5, 'every change audited';
is Hearth::Identity::Admin::event_words('invite.allowance', $aud[0]), 'number of invites set by an administrator: 2 invites in any 7 days (by boss@example.com)', 'the activity words';
is Hearth::Identity::Admin::event_words('invite.allowance', $aud[1]), 'number of invites set by an administrator: 2 invites, the suite\'s window (by boss@example.com)', 'the window back';
is Hearth::Identity::Admin::event_words('invite.allowance', $aud[4]), 'number of invites set by an administrator: back to the suite\'s numbers (by boss@example.com)', 'both back';

# ---- the suite's numbers ----------------------------------------------------------------------------------------------
my $is = $st->invite_settings;
is $is->{quota}, 5, 'the suite: 5'; is $is->{window_days}, 30, 'in 30 days'; ok !$is->{quota_set} && !$is->{window_days_set}, 'from the config (its defaults)'; ok $is->{settings_ok}, 'editable';
my $cst = Hearth::Identity::Standing->new(dbh => $dbh, cfg => { %$cfg, features => { %{ $cfg->{features} }, login => { invites => { quota => 4, window_days => 60 } } } }, mailer => FakeMailer81->new, now => sub { time });
is $cst->invite_settings->{quota}, 4, 'the config\'s quota'; is $cst->invite_settings->{window_days}, 60, 'and window';
$is = $st->set_invite_settings(quota => 3, window_days => 10, by => $by, via => 'test');
is $is->{quota}, 3, 'set: 3'; is $is->{window_days}, 10, 'in 10 days'; ok $is->{quota_set} && $is->{window_days_set}, 'set by an administrator'; is $is->{config_quota}, 5, 'the config\'s still said';
is $cst->invite_settings->{quota}, 3, 'the database\'s number holds over the config\'s';
$s = $st->invite_state($cat);
is $s->{quota}, 3, 'cat goes by the suite\'s 3'; is $s->{window_days}, 10, 'in 10 days'; is $s->{suite_quota}, 3, 'suite_quota';
$past->($cat, $_) for 1, 2, 12;
$s = $st->invite_state($cat); is $s->{used}, 2, 'two in the last 10 days'; is $s->{left}, 1, '1 left';
$st->set_invite_limit($bob, limit => 7, by => $by);
$s = $st->invite_state($bob); is $s->{quota}, 7, 'an account\'s own count stays over the suite\'s'; is $s->{window_days}, 10, 'its window is the suite\'s 10';
like((eval { $st->set_invite_settings(quota => 0); 1 } ? '' : "$@->{status} $@->{error}"), qr/^400 The number of invites per window is a whole number of invites, 1 to 100000/, 'a suite quota of 0 is refused');
like((eval { $st->set_invite_settings(window_days => 'x'); 1 } ? '' : "$@->{status} $@->{error}"), qr/^400 The window is a whole number of days, 1 to 3650/, 'a word for the window is refused');
like((eval { $st->set_invite_settings(); 1 } ? '' : "$@->{status} $@->{error}"), qr/^400 Give/, 'nothing given is refused');
my ($sa) = $dbh->selectrow_array("SELECT details FROM identity.audit WHERE account_id = ? AND event = 'invite.settings' ORDER BY audit_id DESC LIMIT 1", undef, $boss);
is Hearth::Identity::Admin::event_words('invite.settings', JSON::PP->new->decode($sa)), 'the suite\'s invite numbers set by an administrator: 3 invites, in any 10 days (by boss@example.com)', 'audited, in words';
$is = $st->set_invite_settings(quota => '', by => $by);
is $is->{quota}, 5, 'empty: the config\'s again'; is $is->{window_days}, 10, 'the window left as it was';
$st->set_invite_settings(window_days => undef, by => $by);
is $st->invite_settings->{window_days}, 30, 'and the window';

# ---- an administrator made unlimited -----------------------------------------------------------------------------------
my $chief = $mk->('chief', admin => 1, age => 1);
$past->($chief, $_) for 1 .. 5;
$s = $st->invite_state($chief); ok !$s->{open}, 'an administrator goes by the numbers too'; is $s->{wait_days_left}, 0, 'but never waits';
$st->set_invite_limit($chief, limit => 0, by => $by);
$s = $st->invite_state($chief); ok $s->{open}, 'made unlimited: open'; ok $s->{unlimited}, 'unlimited'; is $s->{left}, 999, '`left` 999'; ok !defined $s->{limit}, 'no limit'; ok !defined $s->{next_free_in_days}, 'nothing to wait for';

# ---- before identity 018: the config's window, nothing breaks ---------------------------------------------------------
$dbh->do('ALTER TABLE identity.accounts DROP COLUMN invite_window_days'); $dbh->do('DROP TABLE identity.invite_settings');
my $old = Hearth::Identity::Standing->new(dbh => $dbh, cfg => $cfg, mailer => FakeMailer81->new, now => sub { time });
$s = $old->invite_state($cat); is $s->{window_days}, 30, 'the config\'s window'; ok !defined $s->{own_window_days}, 'no own window'; is $s->{left}, 2, '5 - 3 in 30 days';
ok !$old->invite_settings->{settings_ok}, 'not editable';
like((eval { $old->set_invite_settings(quota => 3); 1 } ? '' : "$@->{status} $@->{error}"), qr/^503 .*identity 018/, 'the suite setter names the migration');
like((eval { $old->set_invite_limit($cat, days => 7); 1 } ? '' : "$@->{status} $@->{error}"), qr/^503 .*identity 018/, 'so does an account\'s window');
ok eval { $old->set_invite_allowance($cat, undef, by => $by); 1 }, 'back to the default still works (the count alone)' or diag explain $@;
$dbh->do(slurp($file));
ok $st->window_column_ok && $st->settings_table_ok, 'the migration replayed';

# ---- the admin page -----------------------------------------------------------------------------------------------------
require Hearth::Login::App;
my $H = {};
sub all_like ($tm, $sel, $re, $name) { my $e = $tm->tx->res->dom->at($sel); like($e ? $e->all_text : '', $re, $name); return $tm }
my $app = sub { my $t = Test::Mojo->new('Hearth::Login::App'); $t->app->hearth($cfg); $t->app->store($store); $t->app->mailer(FakeMailer81->new); $t->ua->max_redirects(0); $t };
my $sign_in = sub ($tm, $email) { $tm->ua->cookie_jar->empty; $tm->post_ok('/login' => $H => form => { email => $email, password => $pw, next => '/account' })->status_is(302) };
my $ta = $app->(); $sign_in->($ta, 'boss@example.com');
my %post = (%$H, Origin => 'https://login.example.com');
$ta->post_ok('/admin/accounts/invites' => \%post => form => { email => 'ann@example.com', left => 2, days => 7 })->status_is(302);
$ta->get_ok('/admin/accounts/show?email=ann@example.com' => $H)->text_like('.banner--ok' => qr/^ann\@example\.com: 0 invites left \(2 per 7 days\)\.$/, 'the notice')
  ->element_exists('#invites input[name=left][value=2]')->element_exists('#invites input[name=days][value=7]');
all_like($ta, '#invites dl', qr/Used\s*2 sent in the last 7 days.*Left\s*0 of 2 per 7 days -- the next frees up in 2 days -- set by an administrator/s, 'the window in the block');
$ta->post_ok('/admin/accounts/invites' => \%post => form => { email => 'ann@example.com', left => '', days => '' })->status_is(302);
ok !defined $st->invite_override($ann) && !defined $st->invite_window_override($ann), 'both boxes empty: the suite\'s numbers';
$ta->get_ok('/admin/invite' => $H)->status_is(200)->element_exists('#limits a[href="/admin/limits#invites"]', 'Invite points to Limits');
$ta->get_ok('/admin/limits' => $H)->status_is(200)->element_exists('section#invites form[action="/admin/invites/settings"] input[name=limit][placeholder=5]', 'the suite\'s numbers on Limits');
all_like($ta, 'section#invites', qr/at most 5 invites in any 30 days/, 'in words');
$ta->post_ok('/admin/invites/settings' => \%post => form => { limit => 4, days => 14 })->status_is(302)->header_like(Location => qr{/admin/limits#invites$});
$ta->get_ok('/admin/limits' => $H)->text_like('.banner--ok' => qr/^Every account: at most 4 invites in any 14 days/)->element_exists('#invites input[name=limit][value=4]')->element_exists('#invites input[name=days][value=14]');
$ta->post_ok('/admin/invites/settings' => \%post => form => { limit => 'many', days => 14 })->status_is(302);
$ta->get_ok('/admin/limits' => $H)->text_like('.banner--error' => qr/whole number/);
my $tu = $app->(); $sign_in->($tu, 'cat@example.com');
$tu->post_ok('/admin/invites/settings' => \%post => form => { limit => 50 })->status_is(403, 'a plain account cannot');
$tu->get_ok('/account' => $H)->status_is(200);
all_like($tu, '#invites .panel__body p', qr/You have 1 of 4 left: you may send 4 in any 14 days\./, 'the account page says the window');
$ta->post_ok('/admin/invites/settings' => \%post => form => { limit => '', days => '' })->status_is(302);

# ---- the API ---------------------------------------------------------------------------------------------------------
require Hearth::API::App;
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/')");
my $tx = Test::Mojo->new('Hearth::API::App');
$tx->app->hearth({ %$cfg, features => { %{ $cfg->{features} }, api => {}, identity => {}, web => {} } }); $tx->app->identity($store);
$tx->app->standing->{mailer} = FakeMailer81->new;
my $token = sub ($email) { $tx->post_ok('/api/v1/auth/login' => json => { email => $email, password => $pw })->status_is(200); return 'Bearer ' . $tx->tx->res->json('/token') };
my $AT = $token->('ann@example.com'); my $BT = $token->('boss@example.com');
$tx->get_ok('/api/v1/invites' => { Authorization => $AT })->status_is(200)->json_is('/left' => 1)->json_is('/quota' => 5)->json_is('/limit' => 5)->json_is('/used' => 4)
  ->json_is('/window_days' => 30)->json_is('/custom_window' => JSON::PP::false)->json_is('/next_free_in_days' => undef)->json_is('/open' => JSON::PP::true);
$tx->get_ok('/api/v1/admin/invite-settings' => { Authorization => $AT })->status_is(403, 'a plain account may not read the suite\'s numbers');
{ no warnings 'redefine'; my $orig = \&Hearth::Identity::Store::api_token_resolve; local *Hearth::Identity::Store::api_token_resolve = sub { my $r = $orig->(@_); if ($r) { $r->{kind} = 'admin'; $r->{scope} = 'admin' } return $r };
  $tx->post_ok('/api/v1/admin/accounts/ann@example.com/invites' => { Authorization => $BT } => json => { days => 7 })->status_is(200)
    ->json_is('/invites/window_days' => 7)->json_is('/invites/custom_window' => JSON::PP::true)->json_is('/invites/custom' => JSON::PP::false)->json_is('/invites/left' => 3)->json_is('/set' => '5 per 7 days');
  $tx->post_ok('/api/v1/admin/accounts/ann@example.com/invites' => { Authorization => $BT } => json => { limit => 2 })->status_is(200)
    ->json_is('/invites/limit' => 2)->json_is('/invites/left' => 0)->json_is('/invites/next_free_in_days' => 2)->json_like('/invites/next_free_at' => qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/)
    ->json_is('/said' => 'ann@example.com: 0 invites left (2 per 7 days).');
  $tx->post_ok('/api/v1/admin/accounts/ann@example.com/invites' => { Authorization => $BT } => json => { days => 'x' })->status_is(400)->json_like('/error' => qr/whole number of days/);
  $tx->get_ok('/api/v1/admin/invite-settings' => { Authorization => $BT })->status_is(200)->json_is('/limit' => 5)->json_is('/window_days' => 30)->json_is('/limit_set' => JSON::PP::false)->json_is('/editable' => JSON::PP::true)->json_is('/wait_days' => 14);
  $tx->put_ok('/api/v1/admin/invite-settings' => { Authorization => $BT } => json => { limit => 6, days => 20 })->status_is(200)->json_is('/limit' => 6)->json_is('/window_days' => 20)->json_is('/limit_set' => JSON::PP::true)
    ->json_like('/said' => qr/at most 6 invites in any 20 days/);
  $tx->put_ok('/api/v1/admin/invite-settings' => { Authorization => $BT } => json => {})->status_is(400);
  $tx->put_ok('/api/v1/admin/invite-settings' => { Authorization => $BT } => json => { limit => undef, days => undef })->status_is(200)->json_is('/limit' => 5)->json_is('/window_days' => 30);
  $tx->post_ok('/api/v1/admin/accounts/ann@example.com/invites' => { Authorization => $BT } => json => { default => JSON::PP::true })->status_is(200)->json_is('/invites/window_days' => 30)->json_is('/invites/custom_window' => JSON::PP::false);
}
$tx->get_ok('/api/v1/invites' => { Authorization => $AT })->status_is(200)->json_is('/window_days' => 30);
$tx->get_ok('/api/v1' => { Authorization => $BT })->status_is(200);
my %ids = map { $_->{id} => 1 } @{ $tx->tx->res->json('/abilities') // [] };
ok $ids{'invite-settings'} && $ids{'set-invite-settings'}, 'both new abilities are in an administrator\'s index';

# ---- hearth account invite-settings, and an account's --days ----------------------------------------------------------
{
    my $d = tempdir(CLEANUP => 1);
    mkdir "$d/$_" for qw(config.d features etc);
    spew_atomic("$d/features/identity.yml", slurp("$FindBin::Bin/../features/identity.yml"));
    spew_atomic("$d/hearth.conf", "base_domain: example.com\ninclude: $d/config.d/\n");
    spew_atomic("$d/config.d/identity.yml", "features:\n  identity:\n    enabled: true\n");
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
    local $ENV{HEARTH_CONF} = "$d/hearth.conf"; local $ENV{HEARTH_FEATURES_DIR} = "$d/features"; local $ENV{HEARTH_STATE} = "$d/state.yml";
    local $ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; local $ENV{HEARTH_PROC} = "$d/noproc"; local $ENV{HEARTH_LOCK} = "$d/lock"; local $ENV{HEARTH_NO_ROOT_CHECK} = 1;
    require Hearth::CLI;
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    local *Hearth::CLI::module = sub ($self, $name) { my $m = $orig->($self, $name); if ($m->isa('Hearth::Identity')) { $m->{dbh} = $dbh; $m->{standing_obj} = $st } $m };
    my $run = sub (@argv) {
        my ($out, $err) = ('', '');
        open my $o, '>', \$out; open my $e, '>', \$err;
        my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) }
        return ($rc, $out, $err);
    };
    my ($rc, $out, $err) = $run->('account', 'invite-settings');
    is $rc, 0, 'invite-settings' or diag $err; like $out, qr/^identity: every account may send 5 invites in any 30 days \(plus what its score earns\), from its 14th day$/m, 'the suite\'s numbers';
    ($rc, $out, $err) = $run->('account', 'invite-settings', '--limit', '8', '--days', '15');
    is $rc, 0, '--limit 8 --days 15' or diag $err; like $out, qr/8 invites in any 15 days/, 'set'; like $out, qr/the number set by an administrator \(config: 5\)/, 'says whose';
    ($rc, $out, $err) = $run->('account', 'invite-settings', '--limit', '0');
    isnt $rc, 0, '--limit 0 refused'; like $err, qr/whole number of invites, 1 to 100000/, 'says why';
    ($rc, $out, $err) = $run->('account', 'invite-settings', '--default');
    is $rc, 0, '--default'; like $out, qr/5 invites in any 30 days/, 'the config\'s again';
    ($rc, $out, $err) = $run->('account', 'invites', 'ann@example.com', '--set', '3', '--days', '7');
    is $rc, 0, '--set 3 --days 7' or diag $err; like $out, qr/^identity: ann\@example\.com: 1 invite left \(3 per 7 days\)$/m, 'says so';
    ($rc, $out, $err) = $run->('account', 'invites', 'ann@example.com');
    like $out, qr/^ann\@example\.com: may invite, 1 of 3 left in any 7 days \(numbers set by an administrator\)$/m, 'the listing';
    ($rc, $out, $err) = $run->('account', 'invites', 'ann@example.com', '--days', '0');
    is $rc, 0, '--days 0'; like $out, qr/\(3 per 30 days\)/, 'the suite\'s window again';
    ($rc, $out, $err) = $run->('account', 'invites', 'ann@example.com', '--days', '7', '--default');
    isnt $rc, 0, '--days with --default refused';
    require Hearth::MCP::Tools;
    my %t = map { $_->{name} => $_ } grep { ($_->{verb} // '') eq 'invite-settings' } Hearth::MCP::Tools->new(cli => Hearth::CLI->new)->all;
    ok $t{'account_invite-settings'}, 'MCP: account_invite-settings (the read)' or diag explain [ sort keys %t ]; ok $t{'account_invite-settings_set'}, 'account_invite-settings_set (the write)';
    ok $t{'account_invite-settings'}{read} && !$t{'account_invite-settings_set'}{read}, 'the setter is a write';
}

done_testing;
