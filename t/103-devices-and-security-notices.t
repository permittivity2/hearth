# Devices (identity 029) and security notices with the lock (identity 030) together, on a throwaway PostgreSQL: the two
# migrations from a populated identity 028 database (the 0.134.0 shape) in order, and 030 before 029 (a node that applied one
# branch first); a device added to an account with history queues the notice new_device (never the very first device of a
# new account; a removed device back does); a notice mail tells the account's devices (kind security, one copy per device, a
# link to the Lock block, to the unlock page while locked); the lock and the unlock tell them (device-control); a device
# removed while the account is locked; a removed device's old token still hears the locked words while the lock holds.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use File::Temp qw(tempdir);
use JSON::PP ();

require Pg; no warnings 'once';
my $pg = Pg::start(modules => []);
plan skip_all => $Pg::why unless $pg;
my $dbh = $pg->{dbh};
require Hearth::DB::Schema; require Hearth::Identity::Store; require Hearth::Identity::Password; require Hearth::Identity::Devices;
require Hearth::Notifications; require Hearth::Security::Notice; require Hearth::Identity::Lock; require Hearth::Mailer;
use Digest::SHA qw(sha256_hex);

my $src = "$FindBin::Bin/../schema";
# a schema directory with only the identity migrations the filter keeps
my $dir_with = sub ($keep) {
    my $d = tempdir(CLEANUP => 1);
    mkdir "$d/identity";
    opendir my $dh, "$src/identity" or die $!;
    for my $f (grep { /^(\d{3})_.*\.sql$/ && $keep->($1 + 0) } readdir $dh) { symlink "$src/identity/$f", "$d/identity/$f" or die $! }
    return $d;
};
my $versions = sub ($h) { return join ',', map { $_->[0] } @{ $h->selectall_arrayref("SELECT version FROM schema_migrations WHERE module = 'identity' AND version >= 28 ORDER BY version") } };

# ---- the migrations from a 0.134.0-shaped database -----------------------------------------------------------------------
my $old_pw = 'an old test password';
my $populate = sub ($h) {
    my $s = Hearth::Identity::Store->new(dbh => $h);
    my $id = $s->create(email => 'old@example.com', display_name => 'Old', secret_hash => Hearth::Identity::Password::hash($old_pw), roles => ['user']);
    $h->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
    $h->do("INSERT INTO identity.sessions (session_id, account_id, expires_at) VALUES ('s-old', ?, now() + interval '1 day')", undef, $id);
    $h->do("INSERT INTO identity.oauth_tokens (token_hash, kind, client_id, session_id, account_id, expires_at) VALUES (?, 'access', 'hearth-api', 's-old', ?, now() + interval '1 hour')", undef, sha256_hex('t' x 48), $id);
    $h->do("INSERT INTO identity.audit (account_id, event, details) VALUES (?, 'login.ok', '{}')", undef, $id);
    return $id;
};
{
    my $s28 = Hearth::DB::Schema->new(dbh => $dbh, dir => $dir_with->(sub ($v) { $v <= 28 }));
    $s28->ensure; $s28->apply('identity');
    is $versions->($dbh), '28', 'a 0.134.0 database: identity at 028';
    my $id = $populate->($dbh);
    my @done = Hearth::DB::Schema->new(dbh => $dbh, dir => $src)->apply('identity');
    is join(',', map { $_->{version} } @done), '29,30,31,32,33,34', '029 then 030 (and 031, 032, app passwords; 033 the notice mail kinds; 034 the Vault availability) on the populated database';
    is $versions->($dbh), '28,29,30,31,32,33,34', 'all recorded';
    my ($tok) = $dbh->selectrow_array('SELECT count(*) FROM identity.oauth_tokens WHERE account_id = ? AND device_id IS NULL', undef, $id);
    is $tok, 1, 'the old token is kept, with no device';
    my ($la) = $dbh->selectrow_array('SELECT locked_at FROM identity.accounts WHERE account_id = ?', undef, $id);
    ok !defined $la, 'the old account is not locked';
    my $s = Hearth::Identity::Store->new(dbh => $dbh);
    ok $s->devices_col && $s->lock_cols, 'the store sees both';
    ok $s->api_token_resolve('t' x 48), 'the old token still resolves';
}
{
    # 030 first (a node that ran the notices' branch), 029 after: the runner applies the gap, nothing collides
    $dbh->do('CREATE DATABASE reverse_order');
    (my $dsn = $pg->{dsn}) =~ s/dbname=postgres/dbname=reverse_order/;
    my $h = DBI->connect($dsn, 'postgres', '', { RaiseError => 1, PrintError => 0, AutoCommit => 1 }); $h->do('SET client_min_messages TO warning');
    my $s1 = Hearth::DB::Schema->new(dbh => $h, dir => $dir_with->(sub ($v) { $v != 29 }));
    $s1->ensure;
    my @first = $s1->apply('identity');
    ok((grep { $_->{version} == 30 } @first) && !(grep { $_->{version} == 29 } @first), '030 without 029');
    $populate->($h);
    my @done = Hearth::DB::Schema->new(dbh => $h, dir => $src)->apply('identity');
    is join(',', map { $_->{version} } @done), '29', 'then 029 alone';
    is $versions->($h), '28,29,30,31,32,33,34', 'both recorded (and 031, 032, 033)';
    my ($ok) = $h->selectrow_array("SELECT to_regclass('identity.devices') IS NOT NULL AND to_regclass('identity.lock_tombstones') IS NOT NULL");
    ok $ok, 'the tables of both';
    $h->disconnect;
}

# ---- the wiring --------------------------------------------------------------------------------------------------------------
my $store = Hearth::Identity::Store->new(dbh => $dbh, key => 'k' x 32);
my $pw = 'a long test password';
my $mk = sub ($name) { return $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user']) };
my ($ann, $bob, $cat) = map { $mk->($_) } qw(ann bob cat);
my $n = sub ($sql, @b) { my ($v) = $dbh->selectrow_array($sql, undef, @b); return $v // 0 };
my $queued = sub ($id, $kind) { return $n->('SELECT count(*) FROM identity.security_events WHERE account_id = ? AND kind = ? AND mailed_at IS NULL', $id, $kind) };
my @sent;
my $mailer = Hearth::Mailer->new(from => 'noreply@example.com', transport => sub ($from, $rcpt, $msg) { push @sent, { to => $rcpt, text => $msg =~ s/\r\n/\n/gr }; 1 });
my $cfg = { base_domain => 'example.com', features => { login => {} } };
my $run = sub () { @sent = (); return Hearth::Security::Notice::run(dbh => $dbh, cfg => $cfg, mailer => $mailer) };
my $notes = sub ($id, $kind) { return [ map { +{ %$_, payload => JSON::PP->new->decode($_->{payload}) } } @{ $dbh->selectall_arrayref('SELECT device_id, payload::text AS payload FROM identity.notifications WHERE account_id = ? AND kind = ? ORDER BY device_id, seq', { Slice => {} }, $id, $kind) } ] };
my @U = ('3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d', '0b9f8e7d-6c5b-4a39-8281-706f5e4d3c2b', 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', '11111111-2222-4333-8444-555555555555');

# the very first device of a new account: no notice; the second: one
my $d1 = Hearth::Identity::Devices::register($store, $ann, uuid => $U[0], name => 'Pixel 9', kind => 'android', addr => '192.0.2.10');
ok $d1->{new}, 'the first device';
is $queued->($ann, 'new_device'), 0, 'the very first device of a new account: no notice';
my $d2 = Hearth::Identity::Devices::register($store, $ann, uuid => $U[1], name => 'Laptop', kind => 'cli', addr => '198.51.100.7');
is $queued->($ann, 'new_device'), 1, 'a second device: the notice queued';
my ($info) = $dbh->selectrow_array("SELECT info::text FROM identity.security_events WHERE account_id = ? AND kind = 'new_device'", undef, $ann);
like $info, qr/"name":\s*"Laptop \(cli\)"/, 'its name and kind';
like $info, qr/"client":\s*"198\.51\.100\.7"/, 'from where';
Hearth::Identity::Devices::register($store, $ann, uuid => $U[1], name => 'Laptop', kind => 'cli');
is $queued->($ann, 'new_device'), 1, 'the same device again: nothing new';

# the first device of an account that signed in before (an hour ago): a notice; one that signed in a minute ago: none
$dbh->do("INSERT INTO identity.audit (account_id, event, details, at) VALUES (?, 'login.ok', '{}', now() - interval '1 hour')", undef, $bob);
Hearth::Identity::Devices::register($store, $bob, uuid => $U[2], name => 'iPhone', kind => 'ios');
is $queued->($bob, 'new_device'), 1, 'the first device of an account with a sign-in history: a notice';
$dbh->do("INSERT INTO identity.audit (account_id, event, details) VALUES (?, 'login.ok', '{}')", undef, $cat);
Hearth::Identity::Devices::register($store, $cat, uuid => $U[3], name => 'Phone', kind => 'android');
is $queued->($cat, 'new_device'), 0, 'the sign-in that brought the first device does not count as history';

# the mail goes, and the devices hear of it: one notification of kind security per live device
my @l = $run->();
ok((grep { /ann\@example\.com: at_once mail/ } @l), 'the notice mail for ann') or diag explain \@l;
like join("\n", @l), qr/ann\@example\.com: at_once mail .*; 2 device\(s\) told/, 'two devices told';
my $sec = $notes->($ann, 'security');
is scalar(@$sec), 2, 'a copy per device';
is_deeply [ map { $_->{device_id} } @$sec ], [ sort { $a <=> $b } $d1->{device_id}, $d2->{device_id} ], 'both devices';
my $p = $sec->[0]{payload};
is $p->{event}, 'new_device', 'event: the notice kind';
is $p->{title}, 'A new device was added', 'a short title';
is $p->{link}, 'https://login.example.com/account#lock', 'the link: the Lock block (no one-click token)';
is $p->{device}, 'Laptop (cli)', 'the device';
like $p->{body}, qr/A new device was added: Laptop \(cli\), from 198\.51\.100\.7/, 'the event line';
unlike $p->{body}, qr{/lock/[A-Za-z0-9]{20,}}, 'no lock token in a notification';
is scalar(@{ $notes->($bob, 'security') }), 1, 'bob\'s one device told too';

# the lock: device-control to every live device, then the urgent mail and its security notification with the unlock link
my $r = Hearth::Identity::Lock::lock($store, $ann, how => 'cli');
ok $r->{locked} && !$r->{already}, 'ann locked';
my $dc = $notes->($ann, 'device-control');
is scalar(@$dc), 2, 'device-control to both devices';
is_deeply $dc->[0]{payload}, { action => 'lock', event => 'locked', reason => 'the account was locked' }, 'action lock, event locked';
Hearth::Identity::Lock::lock($store, $ann, how => 'cli');
is scalar(@{ $notes->($ann, 'device-control') }), 2, 'locking a locked account tells nobody again';
@l = $run->();
like join("\n", @l), qr/ann\@example\.com: urgent mail .*; 2 device\(s\) told/, 'the urgent mail, the devices told';
$sec = $notes->($ann, 'security');
is $sec->[-1]{payload}{title}, 'Your account was locked', 'the lock\'s title';
is $sec->[-1]{payload}{link}, 'https://login.example.com/unlock', 'while locked: the unlock page';

# a device removed while the account is locked: no crash, its rows gone; an old token of it still hears the locked words
my $raw = 'r' x 48;
$dbh->do("INSERT INTO identity.lock_tombstones (token_hash, account_id, expires_at) VALUES (?, ?, now() + interval '1 day')", undef, sha256_hex($raw), $ann);
my $rm = eval { Hearth::Identity::Devices::remove($store, $ann, $U[1], via => 'cli', by => 'root') };
ok $rm && defined $rm->{device}{revoked_at}, 'a device of a locked account removed' or diag $@;
is $n->('SELECT count(*) FROM identity.notifications WHERE device_id = ?', $d2->{device_id}), 0, 'its notifications gone';
ok $store->lock_tombstone($raw), 'a revoked token still answers locked while the lock holds';
ok !$store->api_token_resolve($raw), '... and opens nothing';

# the unlock: the hint to the live device only
$r = Hearth::Identity::Lock::unlock($store, $ann, how => 'cli');
ok $r->{unlocked} && !$r->{already}, 'ann unlocked';
$dc = $notes->($ann, 'device-control');
is_deeply [ map { $_->{device_id} } @$dc ], [ $d1->{device_id}, $d1->{device_id} ], 'the live device: the lock and the unlock (the removed one\'s rows went with it)';
is_deeply $dc->[-1]{payload}, { action => 'unlock', event => 'unlocked', reason => 'the account was unlocked' }, 'action unlock, event unlocked';
ok !$store->lock_tombstone($raw), 'unlocked: the tombstone gone';

# the removed device signs in again: it is back, and that is a notice
$run->();
my $back = Hearth::Identity::Devices::register($store, $ann, uuid => $U[1], name => 'Laptop', kind => 'cli');
ok $back->{returned}, 'the removed device is back';
is $queued->($ann, 'new_device'), 1, 'a notice for it';
($info) = $dbh->selectrow_array("SELECT info::text FROM identity.security_events WHERE account_id = ? AND kind = 'new_device' AND mailed_at IS NULL", undef, $ann);
like $info, qr/removed before and signed in again/, 'saying so';

# an account with no device: the notice mail goes, nobody to tell, nothing fails
Hearth::Identity::Lock::lock($store, $cat, how => 'cli');
Hearth::Identity::Devices::remove($store, $cat, $U[3]);
$dbh->do("DELETE FROM identity.notifications WHERE account_id = ?", undef, $cat);
@l = $run->();
like join("\n", @l), qr/cat\@example\.com: urgent mail/, 'cat\'s lock mail';
unlike join("\n", @l), qr/cat\@example\.com:[^\n]*device\(s\) told/, 'no device to tell';

done_testing;
