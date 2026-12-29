# An account's own number of invites (docs/invites.md "An account's own numbers"; schema identity 016): the migration
# (idempotent, the check on the column), the store (N invites per window -- 30 days here, the rolling window itself is
# t/81-invite-window.t -- 0 = unlimited, back to the default; withdrawn invites give their place back; the wait and the standing still apply; audited; nothing breaks
# before the migration), the admin page's Invites block and its form, the header's words, the account page, the API
# (set-invite-allowance, `left` a number with `unlimited` beside it in invites/invite-send/standing) and
# `hearth account invites <email> --set N | --default` -- on a throwaway PostgreSQL, skipped where none can be made.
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
require Hearth::Identity::Store; require Hearth::Identity::Standing; require Hearth::Identity::Password; require Hearth::Identity::Admin;
my $store = Hearth::Identity::Store->new(dbh => $dbh);
my @mails;
{ package FakeMailer79; sub new ($c) { bless {}, $c } sub send ($self, %m) { push @mails, { %m }; return 1 } sub where { 'test' } sub from { 'noreply@example.com' } }
my $cfg = { base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, mail => { domains => [] } } };
my $pw = 'a long test password';
my $mk = sub ($name, %o) {
    my $id = $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => [ 'user', ($o{admin} ? 'admin' : ()) ]);
    $dbh->do("UPDATE identity.accounts SET created_at = now() - make_interval(days => ?), recovery_email = ? WHERE account_id = ?", undef, $o{age} // 30, "$name\@outside.example.org", $id);
    return $id;
};
my $file = "$FindBin::Bin/../schema/identity/016_invite_quota.sql";

# ---- the migration --------------------------------------------------------------------------------------------------
my ($col) = $dbh->selectrow_array("SELECT data_type FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'invite_quota'");
is $col, 'integer', 'identity 016: identity.accounts.invite_quota, an integer';
ok eval { $dbh->do(slurp($file)); $dbh->do(slurp($file)); 1 }, 'the migration runs again, twice, without an error (several identity nodes apply it)' or diag $@;
my ($rec) = $dbh->selectrow_array("SELECT count(*) FROM schema_migrations WHERE module = 'identity' AND version = 16");
is $rec, 1, 'recorded once';
my $ann = $mk->('ann'); my $boss = $mk->('boss', admin => 1); my $newbie = $mk->('newbie', age => 2); my $chief = $mk->('chief', admin => 1, age => 1);
ok !eval { $dbh->do('UPDATE identity.accounts SET invite_quota = -2 WHERE account_id = ?', undef, $ann); 1 }, 'below -1 is refused by the check';
ok eval { $dbh->do('UPDATE identity.accounts SET invite_quota = -1 WHERE account_id = ?', undef, $ann); $dbh->do('UPDATE identity.accounts SET invite_quota = NULL WHERE account_id = ?', undef, $ann); 1 }, '-1 (unlimited) and NULL (the rules) are taken';

# ---- the store ---------------------------------------------------------------------------------------------------------
my $st = Hearth::Identity::Standing->new(dbh => $dbh, cfg => $cfg, mailer => FakeMailer79->new, now => sub { time });
my $by = { account_id => $boss, email => 'boss@example.com' };
my $s = $st->invite_state($ann);
ok $s->{open}, 'ann (30 days old) may invite'; is $s->{left}, 5, '5 left'; is $s->{quota}, 5, q{of 5}; is $s->{limit}, 5, q{limit 5}; is $s->{window_days}, 30, q{in any 30 days}; is $s->{default_window_days}, 30, q{the suite window: 30}; ok !defined $s->{next_free_in_days}, q{nothing to wait for}; is $s->{default_quota}, 5, 'the default: 5'; is $s->{suite_quota}, 5, 'the suite\'s 5';
ok !defined $s->{own}, 'no own number'; ok !$s->{unlimited}, 'not unlimited'; is $s->{wait_days_left}, 0, 'the wait is over'; ok !$s->{admin}, 'not an administrator';
$st->send_invite($ann, "pal$_\@example.org") for 1 .. 2;
my ($iid) = $dbh->selectrow_array("SELECT invite_id FROM identity.invites WHERE address = 'pal1\@example.org'");
is $st->invite_state($ann)->{left}, 3, 'two sent: 3 left';
my $r = $st->set_invite_allowance($ann, 4, by => $by, via => 'test');
is $r->{to}, 4, q{four per window: 4 stored}; ok !defined $r->{from}, q{from the rules};
$s = $r->{state}; is $s->{left}, 2, q{2 left (4 - 2 sent in the window)}; is $s->{quota}, 4, q{of 4}; is $s->{own}, 4, q{its own number}; is $s->{default_quota}, 5, q{the default still said}; ok !defined $s->{own_window_days}, q{the suite window};
$st->revoke_invite($ann, $iid);
$s = $st->invite_state($ann); is $s->{used}, 1, 'one withdrawn'; is $s->{left}, 3, q{its place comes back: 3 left of 4};
$r = $st->set_invite_allowance($ann, 0, by => $by);
is $r->{to}, -1, '0 is unlimited: -1 stored'; is $r->{from}, 4, q{from 4};
$s = $r->{state}; ok $s->{unlimited}, 'unlimited'; ok $s->{open}, 'open'; is $s->{left}, Hearth::Identity::Standing::UNLIMITED_LEFT(), '`left` reads 999, a number for the apps'; is $s->{quota}, 1 + 999, 'the quota is used + 999'; ok !defined $s->{limit}, q{no limit};
is_deeply $st->invite_bar($ann), { open => 1, left => 999, opens_in_days => undef, reason => undef, standing => 'good', unlimited => 1 }, 'the header\'s facts say unlimited';
my $sent = $st->send_invite($ann, 'pal3@example.org');
is $sent->{left}, 999, 'an unlimited account\'s invite leaves `left` as it is'; ok $sent->{unlimited}, 'and says unlimited';
is $st->invite_state($ann)->{used}, 2, 'it still counts as used';
$r = $st->set_invite_allowance($ann, 3, by => $by);
is $r->{to}, 3, q{from unlimited to 3 per window}; is $r->{state}{left}, 1, q{1 left (3 - 2)}; ok !$r->{state}{unlimited}, q{not unlimited any more};
$r = $st->set_invite_allowance($ann, undef, by => $by);
ok !defined $r->{to}, 'back to the default: NULL'; is $r->{from}, 3, q{from 3}; is $r->{state}{left}, 3, 'the rules: 5 - 2 used = 3 left'; ok !defined $r->{state}{own}, 'no own number';
my $refused = sub (@a) { my $ok = eval { $st->set_invite_allowance(@a); 1 }; return $ok ? 'no refusal' : "$@->{status} $@->{error}" };
like $refused->($ann, 'many'), qr/^400 .*whole number: 0 for unlimited/, 'a word is refused';
like $refused->($ann, -1), qr/^400 /, 'a negative number is refused';
like $refused->($ann, 100001), qr/^400 At most 100000/, 'too many is refused';
like $refused->(999999, 2), qr/^404 No such account/, 'no such account';
# the standing and the wait still apply
$st->set_invite_allowance($newbie, 0, by => $by);
$s = $st->invite_state($newbie);
ok $s->{unlimited}, 'newbie unlimited'; ok !$s->{open}, 'but a new account still waits'; is $s->{wait_days_left}, 12, '12 days to go'; is $s->{reason}, 'Invites open in 12 days.', 'and says so';
$s = $st->invite_state($chief);
ok $s->{open}, 'chief, an administrator a day old, may invite'; ok $s->{admin}, 'an administrator'; is $s->{wait_days_left}, 0, 'an administrator never waits';
$st->set_invite_allowance($chief, 2, by => $by);
$dbh->do("UPDATE identity.accounts SET standing = 'limited' WHERE account_id = ?", undef, $chief);
$s = $st->invite_state($chief); ok !$s->{open}, 'a limited account may not invite, whatever its number'; is $s->{left}, 2, 'its number is kept';
$dbh->do("UPDATE identity.accounts SET standing = 'good' WHERE account_id = ?", undef, $chief);
# audited
my $aud = $dbh->selectall_arrayref("SELECT details FROM identity.audit WHERE account_id = ? AND event = 'invite.allowance' ORDER BY audit_id", { Slice => {} }, $ann);
is scalar @$aud, 4, 'every change of ann\'s number is an audit row';
my @d = map { JSON::PP->new->decode($_->{details}) } @$aud;
is_deeply [ map { $_->{left} } @d ], [ 4, 'unlimited', 3, 'default' ], 'what was set, in words';
is_deeply [ map { $_->{to} } @d ], [ 4, q{unlimited}, 3, q{default} ], q{the numbers per window};
is $d[0]{by}, 'boss@example.com', 'by whom'; is $d[0]{via}, 'test', 'and how';
is Hearth::Identity::Admin::event_words('invite.allowance', $d[0]), 'number of invites set by an administrator: 4 invites (by boss@example.com)', 'the activity words';
is Hearth::Identity::Admin::event_words('invite.allowance', $d[3]), "number of invites set by an administrator: back to the suite's numbers (by boss\@example.com)", 'and back to the rules';
# before the migration: the rules alone, nothing breaks; the setter says what is missing
$dbh->do('ALTER TABLE identity.accounts DROP COLUMN invite_quota');
my $old = Hearth::Identity::Standing->new(dbh => $dbh, cfg => $cfg, mailer => FakeMailer79->new, now => sub { time });
$s = $old->invite_state($ann); ok !defined $s->{own}, 'without the column: no own number'; is $s->{left}, 3, 'the rules'; ok $s->{open}, 'and the account may invite';
like((eval { $old->set_invite_allowance($ann, 2); 1 } ? '' : "$@->{status} $@->{error}"), qr/^503 .*identity 016/, 'the setter names the migration');
$dbh->do(slurp($file));
ok $st->quota_column_ok, 'the migration replayed: the column is back';

# ---- the admin page ----------------------------------------------------------------------------------------------------
require Hearth::Login::App;
my $H = {};
sub all_like ($tm, $sel, $re, $name) { my $e = $tm->tx->res->dom->at($sel); like($e ? $e->all_text : '', $re, $name); return $tm }
my $app = sub { my $t = Test::Mojo->new('Hearth::Login::App'); $t->app->hearth($cfg); $t->app->store($store); $t->app->mailer(FakeMailer79->new); $t->ua->max_redirects(0); $t };
my $sign_in = sub ($tm, $email) { $tm->ua->cookie_jar->empty; $tm->post_ok('/login' => $H => form => { email => $email, password => $pw, next => '/account' })->status_is(302) };
my $ta = $app->(); $sign_in->($ta, 'boss@example.com');
my %post = (%$H, Origin => 'https://login.example.com');
$ta->get_ok('/admin/accounts/show?email=ann@example.com' => $H)->status_is(200)->element_exists('section#invites', 'the Invites block')
  ->element_exists('#invites form[action="/admin/accounts/invites"] input[name=left][type=number][value=""][placeholder=5]', 'a number box, empty: the suite\'s 5')
  ->element_exists('#invites form input[name=days][type=number][value=""][placeholder=30]', 'and a days box, empty: the suite\'s 30')
  ->element_exists_not('#invites button[name=default]', 'no Back to the default while the rules hold');
all_like($ta, '#invites dl', qr/Used\s*2 sent in the last 30 days, out or accepted\s*Left\s*3 of 5 per 30 days -- by the suite's numbers\s*By default\s*5 per 30 days \(the suite's 5; change it for everyone\)\s*The wait\s*over \(a new account waits 14 days\)\s*Now\s*may invite/, 'used, left, the default, the wait, now');
diag $ta->tx->res->dom->at('#invites')->all_text =~ s/\s+/ /gr if $ENV{TEST_VERBOSE};
$ta->post_ok('/admin/accounts/invites' => \%post => form => { email => 'ann@example.com', left => 7 })->status_is(302)->header_like(Location => qr/#invites$/);
$ta->get_ok('/admin/accounts/show?email=ann@example.com' => $H)->text_like('.banner--ok' => qr/^ann\@example\.com: 5 invites left \(7 per 30 days\)\.$/, 'the notice');
all_like($ta, '#invites dl', qr/Left\s*5 of 7 per 30 days -- set by an administrator/, 'its own number');
$ta->element_exists('#invites button[name=default][value=1]', 'Back to the default is offered');
$ta->post_ok('/admin/accounts/invites' => \%post => form => { email => 'ann@example.com', left => 0 })->status_is(302);
$ta->get_ok('/admin/accounts/show?email=ann@example.com' => $H)->text_like('.banner--ok' => qr/unlimited invites\./);
all_like($ta, '#invites dl', qr/Left\s*unlimited -- set by an administrator\s/, 'unlimited');
$ta->element_exists('#invites input[name=left][value=0]', 'the box says 0');
$ta->post_ok('/admin/accounts/invites' => \%post => form => { email => 'ann@example.com', left => 'lots' })->status_is(400)->text_like('.banner--error' => qr/whole number/);
$ta->get_ok('/admin/accounts/show?email=chief@example.com' => $H); all_like($ta, '#invites dl', qr/The wait\s*none: an administrator never waits/, 'an administrator never waits');
$ta->get_ok('/admin/accounts/show?email=newbie@example.com' => $H); all_like($ta, '#invites dl', qr/The wait\s*12 days to go \(a new account waits 14 days\)\s*Now\s*Invites open in 12 days\./, 'a new account\'s wait');
# the account page and the header, as ann
my $tu = $app->(); $sign_in->($tu, 'ann@example.com');
$tu->get_ok('/account' => $H)->status_is(200)->element_exists('input.invitebar__input[placeholder="Invites: unlimited"]:not([disabled])', 'the header: Invites: unlimited')
  ->element_exists('nav a[href="#invites"]', 'the bar names the block');
all_like($tu, '#invites summary', qr/Invites\s*\(unlimited\)/, 'the account page\'s block says unlimited');
all_like($tu, '#invites .panel__body p', qr/Your invites are unlimited\./, 'in words');
$tu->post_ok('/invites/send' => { %$H, Origin => 'https://notes.example.com', Accept => 'application/json' } => form => { address => 'pal4@example.org' })->status_is(200)
  ->json_is('/words' => 'Invites: unlimited')->json_like('/said' => qr/Invites: unlimited\.$/);
$tu->post_ok('/admin/accounts/invites' => \%post => form => { email => 'ann@example.com', left => 50 })->status_is(403, 'a plain account cannot set it'); is $st->invite_override($ann), -1, 'nothing changed';
# back to the default from the page
$ta->post_ok('/admin/accounts/invites' => \%post => form => { email => 'ann@example.com', default => 1 })->status_is(302);
$ta->get_ok('/admin/accounts/show?email=ann@example.com' => $H)->text_like('.banner--ok' => qr/invites by the suite's numbers again, 2 invites left \(5 per 30 days\)\./);
ok !defined $st->invite_override($ann), 'the column is NULL again';

# ---- the API ---------------------------------------------------------------------------------------------------------
require Hearth::API::App;
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/')");
my $tx = Test::Mojo->new('Hearth::API::App');
$tx->app->hearth({ %$cfg, features => { %{ $cfg->{features} }, api => {}, identity => {}, web => {} } }); $tx->app->identity($store);
$tx->app->standing->{mailer} = FakeMailer79->new;
my $token = sub ($email) { $tx->post_ok('/api/v1/auth/login' => json => { email => $email, password => $pw })->status_is(200); return 'Bearer ' . $tx->tx->res->json('/token') };
my $AT = $token->('ann@example.com'); my $BT = $token->('boss@example.com');
$tx->get_ok('/api/v1/invites' => { Authorization => $AT })->status_is(200)->json_is('/left' => 2)->json_is('/unlimited' => JSON::PP::false)->json_is('/custom' => JSON::PP::false)->json_is('/default_quota' => 5)
  ->json_is('/limit' => 5)->json_is('/window_days' => 30)->json_is('/custom_window' => JSON::PP::false)->json_is('/default_window_days' => 30)->json_is('/next_free_in_days' => undef)->json_is('/next_free_at' => undef);
$tx->post_ok('/api/v1/admin/accounts/ann@example.com/invites' => { Authorization => $AT } => json => { left => 9 })->status_is(403, 'a plain account may not');
$tx->get_ok('/api/v1' => { Authorization => $BT })->status_is(200);
ok((grep { $_->{id} eq 'set-invite-allowance' } @{ $tx->tx->res->json('/abilities') // [] }), 'the ability is in an administrator\'s index') or diag explain [ map { $_->{id} } @{ $tx->tx->res->json('/abilities') // [] } ];
{ no warnings 'redefine'; my $orig = \&Hearth::Identity::Store::api_token_resolve; local *Hearth::Identity::Store::api_token_resolve = sub { my $r = $orig->(@_); if ($r) { $r->{kind} = 'admin'; $r->{scope} = 'admin' } return $r };
  $tx->post_ok('/api/v1/admin/accounts/ann@example.com/invites' => { Authorization => $BT } => json => {})->status_is(400)->json_like('/error' => qr/give left/);
  $tx->post_ok('/api/v1/admin/accounts/ann@example.com/invites' => { Authorization => $BT } => json => { left => 'x' })->status_is(400)->json_like('/error' => qr/whole number/);
  $tx->post_ok('/api/v1/admin/accounts/ann@example.com/invites' => { Authorization => $BT } => json => { left => 4 })->status_is(200)
    ->json_is('/set' => '4 per 30 days')->json_is('/invites/left' => 1)->json_is('/invites/quota' => 4)->json_is('/invites/limit' => 4)->json_is('/invites/used' => 3)->json_is('/invites/custom' => JSON::PP::true)
    ->json_is('/invites/unlimited' => JSON::PP::false)->json_is('/invites/wait_days_left' => 0)->json_is('/invites/admin' => JSON::PP::false)->json_is('/said' => 'ann@example.com: 1 invite left (4 per 30 days).');
  $tx->post_ok("/api/v1/admin/accounts/$ann/invites" => { Authorization => $BT } => json => { left => 0 })->status_is(200)->json_is('/set' => 'unlimited')->json_is('/invites/unlimited' => JSON::PP::true)->json_is('/invites/left' => 999)->json_is('/invites/limit' => undef);
  $tx->get_ok('/api/v1/admin/accounts/ann@example.com/standing' => { Authorization => $BT })->status_is(200)->json_is('/invites/unlimited' => JSON::PP::true)->json_is('/invites/custom' => JSON::PP::true);
}
$tx->get_ok('/api/v1/invites' => { Authorization => $AT })->status_is(200)->json_is('/open' => JSON::PP::true)->json_is('/left' => 999, '`left` stays a number for the apps')->json_is('/unlimited' => JSON::PP::true);
$tx->get_ok('/api/v1/account/standing' => { Authorization => $AT })->status_is(200)->json_is('/invites/unlimited' => JSON::PP::true)->json_is('/invites/left' => 999);
$tx->post_ok('/api/v1/invites' => { Authorization => $AT } => json => { address => 'pal5@example.org' })->status_is(201)->json_is('/left' => 999)->json_is('/unlimited' => JSON::PP::true);
{ no warnings 'redefine'; my $orig = \&Hearth::Identity::Store::api_token_resolve; local *Hearth::Identity::Store::api_token_resolve = sub { my $r = $orig->(@_); if ($r) { $r->{kind} = 'admin'; $r->{scope} = 'admin' } return $r };
  $tx->post_ok('/api/v1/admin/accounts/ann@example.com/invites' => { Authorization => $BT } => json => { default => JSON::PP::true })->status_is(200)->json_is('/set' => 'default')->json_is('/invites/custom' => JSON::PP::false)
    ->json_like('/said' => qr/by the suite's numbers again, 1 invite left \(5 per 30 days\)\./);
}
my $n = $dbh->selectrow_array("SELECT count(*) FROM identity.audit WHERE account_id = ? AND event = 'invite.allowance' AND details->>'via' = 'api'", undef, $ann);
is $n, 3, 'the API\'s changes are audited too';

# ---- hearth account invites <email> --set N | --default -------------------------------------------------------------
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
    my ($rc, $out, $err) = $run->('account', 'invites', 'ann@example.com', '--set', '6');
    is $rc, 0, '--set 6' or diag $err; like $out, qr/^identity: ann\@example\.com: 2 invites left \(6 per 30 days\)$/m, 'says so';
    ($rc, $out, $err) = $run->('account', 'invites', 'ann@example.com');
    like $out, qr/^ann\@example\.com: may invite, 2 of 6 left in any 30 days \(a number set by an administrator\)$/m, 'the listing names it';
    ($rc, $out, $err) = $run->('account', 'invites', 'ann@example.com', '--set', '0');
    is $rc, 0, '--set 0'; like $out, qr/^identity: ann\@example\.com: unlimited invites$/m, 'unlimited';
    ($rc, $out, $err) = $run->('account', 'standing', 'ann@example.com');
    like $out, qr/^  invites: open, unlimited \(a number set by an administrator\)$/m, 'hearth account standing says it';
    ($rc, $out, $err) = $run->('account', 'invites', 'ann@example.com', '--default');
    is $rc, 0, '--default'; like $out, qr/^identity: ann\@example\.com: invites by the suite's numbers again, 1 invite left \(5 per 30 days\)$/m, 'back to the rules';
    ($rc, $out, $err) = $run->('account', 'invites', 'ann@example.com', '--set', '2', '--default');
    isnt $rc, 0, 'both: refused'; like $err, qr/usage: hearth account invites <email> --set <N> \[--days <D>\] \| --days <D> \| --default/, 'with the usage';
    ($rc, $out, $err) = $run->('account', 'invites', 'ann@example.com', '--set', 'x');
    isnt $rc, 0, 'a word: refused'; like $err, qr/whole number/, 'says why';
    my ($c) = $dbh->selectrow_array("SELECT count(*) FROM identity.audit WHERE account_id = ? AND event = 'invite.allowance' AND details->>'via' = 'cli'", undef, $ann);
    is $c, 3, 'the CLI\'s changes are audited';
    # the MCP tool: its own name beside `account invites [<email>]`
    require Hearth::MCP::Tools;
    my @t = grep { ($_->{verb} // '') eq 'invites' } Hearth::MCP::Tools->new(cli => Hearth::CLI->new)->all;
    my %t = map { $_->{name} => $_ } @t;
    ok $t{account_invites}, 'account_invites (the read)'; ok $t{account_invites_set}, 'account_invites_set (the write)';
    ok $t{account_invites}{read} && !$t{account_invites_set}{read}, 'the setter is a write';
    is $t{account_invites_set}{title}, 'hearth account invites', 'its title is the command a person types';
}

done_testing;
