# Your space (docs/login.md "Your space", docs/api.md "Your space") and the default limit's move from a terabyte to 100 GB
# (docs/mail.md "Quotas", docs/drive.md "Quotas"), on a throwaway PostgreSQL (skipped where none can be made) and Test::Mojo:
# the built-in default is 100G; schema mail 006 / drive 009 write the old terabyte as the own limit of every account that
# existed before (only when the realm's recorded default is still the terabyte, never a deleted account, never over an own
# limit), so nothing shrinks and an account made after gets 100 GB; Hearth::Quotas::space; the account page's block and the
# bar's item; the API's account answer's `space`.
use v5.36;
use utf8;
use Test::More;
binmode($_, ':encoding(UTF-8)') for Test::More->builder->output, Test::More->builder->failure_output, Test::More->builder->todo_output;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use File::Temp qw(tempdir);
use File::Copy qw(copy);
use JSON::PP ();
use Hearth::Util qw(slurp parse_size size_text DEFAULT_QUOTA);

# ---- the built-in default --------------------------------------------------------------------------------------------
is DEFAULT_QUOTA, '100G', 'the built-in default limit is 100G';
is parse_size(DEFAULT_QUOTA), 102400, '... 102400 MB';
is size_text(parse_size(DEFAULT_QUOTA)), '100 GB', '... in words 100 GB';
require Hearth::Quotas;
is Hearth::Quotas::percent(102400, 2.2 * 1024 ** 3), 2.2, 'percent: one decimal under 10';
is Hearth::Quotas::percent(1024, 0.37 * 1024 ** 3), 37, 'percent: whole above';
is Hearth::Quotas::percent(0, 5), undef, 'percent: none without a limit';
is Hearth::Quotas::percent(1024, undef), undef, 'percent: none without a count';

plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
require Pg; no warnings "once";
my $pg = Pg::start(modules => [qw(identity)]);
plan skip_all => $Pg::why unless $pg;
$ENV{MOJO_REVERSE_PROXY} = 1;
my $dbh = $pg->{dbh};
my $root = "$FindBin::Bin/..";
require Hearth::DB::Schema; require Hearth::Identity::Store; require Hearth::Identity::Password;
my $store = Hearth::Identity::Store->new(dbh => $dbh);
my $pw = 'a long test password';
my $mk = sub ($name) { return $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user']) };

# ---- a realm as it was before: mail 001-005, drive 001-008, the old default recorded ---------------------------------
my $old = tempdir(CLEANUP => 1);
for my $m (qw(mail drive)) {
    mkdir "$old/$m";
    for my $f (glob "$root/schema/$m/*.sql") { my ($b) = $f =~ m{([^/]+)$}; next if $b =~ /keep_old_default/; copy($f, "$old/$m/$b") or die "copy $f: $!" }
}
my $before = Hearth::DB::Schema->new(dbh => $dbh, dir => $old);
$before->ensure;
$before->apply($_) for qw(mail drive);
my $q = Hearth::Quotas->new(dbh => $dbh);
$q->record_default($_, 1048576) for qw(mail drive);       # what every mail and drive node recorded with the old built-in 1T
my $ann = $mk->('ann');                                     # the default only
my $bob = $mk->('bob'); $q->set_quota('mail', $bob, 5120); # an own mailbox limit of 5 GB, the drive's default
my $gone = $mk->('gone'); $dbh->do("UPDATE identity.accounts SET status = 'deleted' WHERE account_id = ?", undef, $gone);
my $off = $mk->('off'); $dbh->do("UPDATE identity.accounts SET status = 'disabled' WHERE account_id = ?", undef, $off);
is $q->quota_for('mail', $ann), undef, 'before: ann has no limit of her own';

# ---- the upgrade: the real schema directory, mail 006 and drive 009 run ---------------------------------------------
my $now = Hearth::DB::Schema->new(dbh => $dbh, dir => "$root/schema");
my @m = $now->apply('mail'); my @d = $now->apply('drive');
is_deeply [ map { $_->{version} } @m ], [6], 'mail 006 ran'; is_deeply [ map { $_->{version} } @d ], [9], 'drive 009 ran';
is $q->quota_for('mail', $ann), 1048576, 'ann keeps a terabyte of mail as her own limit';
is $q->quota_for('drive', $ann), 1048576, '... and of drive';
is $q->quota_for('mail', $bob), 5120, 'bob\'s own mailbox limit is untouched';
is $q->quota_for('drive', $bob), 1048576, 'bob\'s drive (the default) keeps a terabyte';
is $q->quota_for('mail', $off), 1048576, 'a suspended account keeps it too';
is $q->quota_for('mail', $gone), undef, 'a deleted account gets nothing';
# the first mail/drive node's apply then records the new default
$q->record_default($_, parse_size(DEFAULT_QUOTA)) for qw(mail drive);
my $cy = $mk->('cy');
is $q->quota_for('mail', $cy), undef, 'an account made after has no row';
is $q->space($cy)->{mail}{limit_mb}, 102400, '... and gets the new 100 GB default (mail)';
is $q->space($cy)->{drive}{limit_mb}, 102400, '... (drive)';
is $q->space($ann)->{mail}{limit_mb}, 1048576, 'ann still has a terabyte';
is $q->space($ann)->{mail}{own}, 1, '... as her own limit';
is_deeply [ $now->apply('mail'), $now->apply('drive') ], [], 'the migrations run once (a second apply does nothing)';

# the rule of the migration: only a realm whose recorded default is still the old terabyte
for my $case ([ '2048', 'a realm that set features.mail.quota itself' ], [ undef, 'a new realm (nothing recorded)' ]) {
    my $x = $mk->('x' . int rand 1e6);
    if (defined $case->[0]) { $dbh->do("UPDATE mail.settings SET value = ? WHERE key = 'default_quota_mb'", undef, $case->[0]) }
    else { $dbh->do("DELETE FROM mail.settings WHERE key = 'default_quota_mb'") }
    $dbh->do(slurp("$root/schema/mail/006_keep_old_default.sql"));
    is $q->quota_for('mail', $x), undef, "$case->[1]: no row written";
}
$q->record_default('mail', 102400);

# ---- what an account holds: space() ------------------------------------------------------------------------------------
$q->set_usage('mail', $ann, int(2.2 * 1024 ** 3), 4210);
$dbh->do("UPDATE mail.usage SET counted_at = now() - interval '4 minutes' WHERE account_id = ?", undef, $ann);
$q->set_quota('drive', $ann, 0);                                    # unlimited drive
my $sp = $q->space($ann);
is $sp->{mail}{bytes}, int(2.2 * 1024 ** 3), 'space: mail bytes';
is $sp->{mail}{items}, 4210, 'space: messages';
cmp_ok abs($sp->{mail}{age} - 240), '<', 30, 'space: counted four minutes ago';
is $sp->{mail}{percent}, 0.2, 'space: 2.2 GB of a terabyte is 0.2 %';
is $sp->{drive}{limit_mb}, 0, 'space: an unlimited drive';
is $sp->{drive}{percent}, undef, '... has no percentage';
$q->set_usage('mail', $cy, 101 * 1024 ** 3, 9);
is $q->space($cy)->{mail}{over}, 1, 'space: 101 GB of 100 GB is over';

# ---- the account page --------------------------------------------------------------------------------------------------
require Hearth::Login::App;
my $cfg = { base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, mail => { domains => [] } } };
my $t = Test::Mojo->new('Hearth::Login::App');
$t->app->hearth($cfg); $t->app->store($store); $t->ua->max_redirects(0);
my $H = {};
sub all_text ($tm, $sel) { my $e = $tm->tx->res->dom->at($sel); return $e ? $e->all_text =~ s/\s+/ /gr : '' }
my $sign_in = sub ($email) { $t->ua->cookie_jar->empty; $t->post_ok('/login' => $H => form => { email => $email, password => $pw, next => '/account' })->status_is(302) };
$sign_in->('ann@example.com');
$t->get_ok('/account' => $H)->status_is(200)->element_exists('section#space', 'the Your space block')
  ->element_exists('nav a[href="#space"]', 'the bar names it')
  ->element_exists('#space .space__row[data-feature="mail"] .progress .progress__bar', 'the mailbox has a bar')
  ->element_exists_not('#space .space__row[data-feature="drive"] .progress', 'an unlimited drive has none');
my $block = all_text($t, '#space');
note "the block reads: $block";
like $block, qr/Mailbox 2\.2 GB of 1 TB used in 4,210 messages \(0\.2 %\)/, 'mail: used of limit, the count, the percentage';
like $block, qr/your own limit · counted 4 minutes ago/, 'mail: own limit, counted 4 minutes ago';
like $block, qr/Drive .*no limit/, 'drive: no limit';
like $block, qr/unlimited/, '... worded unlimited';
my ($nav) = grep { $_->attr('href') eq '#space' } $t->tx->res->dom->find('nav a')->each;
like $nav->all_text, qr/Your space\s+0\.2%/, 'the bar\'s item carries the fuller percentage';
my $first = $t->tx->res->dom->find('nav a')->first;
is $first->attr('href'), '#space', 'Your space is the first item of the bar';
$sign_in->('cy@example.com');
$t->get_ok('/account' => $H)->status_is(200)->element_exists('#space .space__row--over[data-feature="mail"]', 'over: the row is marked');
$block = all_text($t, '#space');
note "the block reads: $block";
like $block, qr/Mailbox 101 GB of 100 GB used in 9 messages \(101 %\)/, 'over: 101 GB of 100 GB';
like $block, qr/the realm's default limit/, 'the default limit is worded so';
like $block, qr/Over the limit: your mailbox cannot take new mail/, 'over: what it means';
like $block, qr/Drive not counted yet; the limit is 100 GB/, 'a drive never counted';
like all_text($t, 'nav'), qr/Your space\s+over/, 'the bar says over';

# ---- the API ------------------------------------------------------------------------------------------------------------
require Hearth::API::App;
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/')");
my $tx = Test::Mojo->new('Hearth::API::App');
$tx->app->hearth({ %$cfg, features => { %{ $cfg->{features} }, api => {}, identity => {}, web => {} } }); $tx->app->identity($store);
my $token = sub ($email) { $tx->post_ok('/api/v1/auth/login' => json => { email => $email, password => $pw })->status_is(200); return 'Bearer ' . $tx->tx->res->json('/token') };
my $AT = $token->('ann@example.com');
$tx->get_ok('/api/v1/account' => { Authorization => $AT })->status_is(200)
  ->json_is('/space/mail/used_bytes' => int(2.2 * 1024 ** 3))->json_is('/space/mail/used_mb' => 2253)->json_is('/space/mail/limit_mb' => 1048576)
  ->json_is('/space/mail/unlimited' => JSON::PP::false)->json_is('/space/mail/own_limit' => JSON::PP::true)->json_is('/space/mail/percent' => 0.2)
  ->json_is('/space/mail/over' => JSON::PP::false)->json_is('/space/mail/messages' => 4210)->json_like('/space/mail/counted_at' => qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/)
  ->json_is('/space/drive/limit_mb' => 0)->json_is('/space/drive/unlimited' => JSON::PP::true)->json_is('/space/drive/percent' => undef)
  ->json_is('/space/drive/used_bytes' => undef, 'the drive never counted (no rows): null')
  ->json_is('/space/counted_at' => $tx->tx->res->json('/space/mail/counted_at'), 'the top counted_at is the older count');
my $CT = $token->('cy@example.com');
$tx->get_ok('/api/v1/account' => { Authorization => $CT })->status_is(200)->json_is('/space/mail/limit_mb' => 102400)->json_is('/space/mail/own_limit' => JSON::PP::false)
  ->json_is('/space/mail/over' => JSON::PP::true)->json_is('/space/mail/percent' => 101)->json_is('/space/drive/limit_mb' => 102400);
# the reference says it
require Hearth::API::Abilities;
my ($rec) = grep { $_->{id} eq 'account' } Hearth::API::Abilities::account();
like $rec->{description}, qr/`space`/, 'the account ability\'s reference names space';
my $ex = JSON::PP->new->decode($rec->{response});
ok $ex->{space}{mail} && exists $ex->{space}{counted_at}, 'its example answer carries space';
$pg->{stop}->();
done_testing;
