# Chat reset epoch 2 (schema chat/005, the Vault model; docs/vault.md, docs/chat.md "The reset at upgrade"): the migration wipes
# every account's chat setup exactly as chat 004 did (two accounts), keeps a person's own choices and the reports, touches no
# other schema, records reset epoch 2 ONCE (beside epoch 1), `reset_epoch` says 2, an old-epoch client (setup_epoch 1) is refused
# with chat_reset_required, the new one sets up, and `hearth chat reset-status` reads it. Throwaway PostgreSQL.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use File::Temp ();
use File::Copy ();
use DBD::Pg ();
use Hearth;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
use Pg;
my $pg = Pg::start(modules => [qw(identity)]) or plan skip_all => $Pg::why;
$ENV{MOJO_REVERSE_PROXY} = 1; $ENV{MOJO_LOG_LEVEL} = 'fatal';
require Hearth::DB::Schema; require Hearth::Chat::Store; require Hearth::Chat::App;

my $dbh = $pg->{dbh};
my $mk = sub ($email) { my ($id) = $dbh->selectrow_array('INSERT INTO identity.accounts (email) VALUES (?) RETURNING account_id', undef, $email); $id };
my %acct = map { $_ => $mk->("$_\@example.com") } qw(ann bob);
sub rnd ($n) { open my $fh, '<:raw', '/dev/urandom' or die; my $b; read $fh, $b, $n; return \$b }
sub ins ($sql, @v) { my $sth = $dbh->prepare($sql); my $i = 1; for my $v (@v) { ref $v eq 'SCALAR' ? $sth->bind_param($i++, $$v, { pg_type => DBD::Pg::PG_BYTEA() }) : $sth->bind_param($i++, $v) } $sth->execute; return $sth }

# the schema as of release 1 (chat 001-004), then data made under epoch 1
my $src = "$FindBin::Bin/../schema";
my $only4 = File::Temp::tempdir(CLEANUP => 1);
{ mkdir "$only4/chat"; for my $f (glob("$src/chat/*.sql")) { my ($v) = $f =~ m{/(\d{3})_}; File::Copy::copy($f, "$only4/chat/") if $v <= 4 } }
is scalar(() = glob("$only4/chat/*.sql")), 4, 'chat 001-004 are release 1';
my $r1 = Hearth::DB::Schema->new(dbh => $dbh, dir => $only4);
$r1->apply('chat');
is $dbh->selectrow_array('SELECT max(epoch) FROM chat.reset_epochs'), 1, 'epoch 1 recorded by 004';
my %dev;
for my $who (qw(ann bob)) {
    ins(q{INSERT INTO chat.identities (account_id, identity_key, device_list) VALUES (?, ?, ?)}, $acct{$who}, rnd(32), rnd(80));
    ($dev{$who}) = $dbh->selectrow_array(q{INSERT INTO chat.devices (device_id, account_id, kind) VALUES (?, ?, 'cli') RETURNING device_id}, undef, "words-locked-device-$who-0123456789", $acct{$who});
    ins(q{INSERT INTO chat.key_packages (device_id, body) VALUES (?, ?)}, $dev{$who}, rnd(300));
    $dbh->do(q{INSERT INTO chat.cursors (device_id, acked_seq) VALUES (?, 3)}, undef, $dev{$who});
    $dbh->do(q{INSERT INTO chat.rate (account_id, what, window_start, n) VALUES (?, 'message', now(), 2)}, undef, $acct{$who});
    ins(q{INSERT INTO chat.links (link_id, account_id, body, expires_at) VALUES (?, ?, ?, now() + interval '1 hour')}, "link-$who-" . ('x' x 20), $acct{$who}, rnd(20));
}
my $gid = ${ rnd(16) };
ins('INSERT INTO chat.groups (group_id, epoch) VALUES (?, 1)', \$gid);
ins('INSERT INTO chat.group_members (group_id, device_id, joined_seq) VALUES (?, ?, 1)', \$gid, $dev{$_}) for qw(ann bob);
ins('INSERT INTO chat.group_accounts (group_id, account_id) VALUES (?, ?)', \$gid, $acct{$_}) for qw(ann bob);
ins(q{INSERT INTO chat.messages (group_id, sender_device, kind, epoch, body) VALUES (?, ?, 'app', 1, ?)}, \$gid, $dev{ann}, rnd(200));
ins(q{INSERT INTO chat.welcomes (device_id, group_id, body) VALUES (?, ?, ?)}, $dev{bob}, \$gid, rnd(200));
$dbh->do(q{INSERT INTO chat.known (account_id, other_account_id, source) VALUES (?, ?, 'chatted'), (?, ?, 'contact')}, undef, $acct{ann}, $acct{bob}, $acct{ann}, $acct{bob});
$dbh->do(q{INSERT INTO chat.blocks (account_id, blocked_account_id) VALUES (?, ?)}, undef, $acct{bob}, $acct{ann});
$dbh->do(q{INSERT INTO chat.settings (account_id, who_may_start) VALUES (?, 'known')}, undef, $acct{ann});
ins(q{INSERT INTO chat.reports (reporter_account, reported_account, proof) VALUES (?, ?, ?)}, $acct{ann}, $acct{bob}, rnd(40));
my $n = sub ($t) { my ($c) = $dbh->selectrow_array("SELECT count(*) FROM $t"); $c + 0 };
my ($accounts, $aliases, $migs) = map { $n->($_) } qw(identity.accounts identity.audit schema_migrations);

# ---- the migration (the full schema directory: 005 is the next one)
my $full = Hearth::DB::Schema->new(dbh => $dbh, dir => $src);
my @done = $full->apply('chat');
ok( (grep { $_->{version} == 5 } @done), 'chat 005 applied' );
is_deeply [ map { $_->{version} } @done ], [5], 'and only it';
is $n->($_), 0, "$_ emptied" for qw(chat.identities chat.devices chat.key_packages chat.cursors chat.groups chat.group_members chat.group_accounts chat.messages chat.welcomes chat.links chat.rate chat.claims);
is $dbh->selectrow_array(q{SELECT count(*) FROM chat.known WHERE source = 'chatted'}), 0, 'the chatted ledger is gone';
is $dbh->selectrow_array(q{SELECT count(*) FROM chat.known WHERE source = 'contact'}), 1, 'the contacts list stays';
is $n->('chat.blocks'), 1, 'a block stays'; is $n->('chat.settings'), 1, 'the settings stay'; is $n->('chat.reports'), 1, 'the reports stay';
is $n->('identity.accounts'), $accounts, 'the accounts are untouched'; is $n->('identity.audit'), $aliases, 'and the audit log';
is $n->('schema_migrations'), $migs + 1, 'one migration recorded';
my @e = @{ $dbh->selectall_arrayref('SELECT epoch, accounts, devices, groups, note FROM chat.reset_epochs ORDER BY epoch', { Slice => {} }) };
is_deeply [ map { $_->{epoch} } @e ], [ 1, 2 ], 'epochs 1 and 2';
is_deeply [ @{ $e[1] }{qw(accounts devices groups)} ], [ 2, 2, 1 ], 'epoch 2 counts: 2 accounts, 2 devices, 1 conversation';
like $e[1]{note}, qr/device keys replace the four words/, 'the note says why';

# ---- run by hand again: one epoch, nothing wiped
ins(q{INSERT INTO chat.identities (account_id, identity_key, device_list) VALUES (?, ?, ?)}, $acct{ann}, rnd(32), rnd(80));
$dbh->do(do { open my $fh, '<', "$src/chat/005_reset_epoch_2.sql" or die; local $/; <$fh> });
is $n->('chat.reset_epochs'), 2, 'run again: still two epochs'; is $n->('chat.identities'), 1, 'run again: nothing wiped';
$dbh->do('DELETE FROM chat.identities');
is_deeply [ $full->apply('chat') ], [], 'the runner applies it once';

# ---- a realm that never had chat data: 004 and 005 in one go record both, with zeros
{
    $dbh->do('CREATE DATABASE fresh'); (my $dsn = $pg->{dsn}) =~ s/dbname=postgres/dbname=fresh/;
    my $h = DBI->connect($dsn, 'postgres', '', { RaiseError => 1, PrintError => 0, AutoCommit => 1 }); $h->do('SET client_min_messages TO warning');
    my $s = Hearth::DB::Schema->new(dbh => $h, dir => $src); $s->ensure; $s->apply('identity'); $s->apply('chat');
    is_deeply $h->selectcol_arrayref('SELECT epoch FROM chat.reset_epochs ORDER BY epoch'), [ 1, 2 ], 'a fresh realm: both epochs, so clients set up under 2';
    is_deeply [ $h->selectrow_array('SELECT accounts, devices, groups FROM chat.reset_epochs WHERE epoch = 2') ], [ 0, 0, 0 ], 'with zeros';
}

# ---- the relay: the epoch is 2, an epoch 1 client is refused, a new one sets up
my $store = Hearth::Chat::Store->new(dbh => $dbh);
is $store->reset_epoch, 2, 'the store says reset_epoch 2';
require Hearth::Chat::Store;
{
    package FakeIds;
    sub new ($class, $acct) { my %t; for my $who (keys %$acct) { $t{ $who x 16 } = { account_id => $acct->{$who}, email => "$who\@example.com", roles => ['user'], status => 'active', kind => 'session', scope => 'write', session_id => "s-$who" } } return bless { t => \%t }, $class }
    sub api_token_resolve ($self, $raw) { my $t = $self->{t}{$raw} or return undef; return { %$t } }
    sub session ($self, $id) { return undef }
    sub touch_session ($self, $id) { 1 }
    sub _audit ($self, @) { 1 }
    sub count_sessions ($self) { 1 }
}
my $cfg = { base_domain => 'example.com', features => { chat => { enabled => 1, preview => 1 }, api => {}, identity => {}, web => {}, login => { enabled => 1 } } };
my $chat = Hearth::Chat::App->new; $chat->hearth($cfg); $chat->identity(FakeIds->new(\%acct));
$chat->store_for('chat', 'Hearth::Chat::Store', $store);
my $t = Test::Mojo->new($chat);
my $H = sub ($who) { return { Authorization => 'Bearer ' . ($who x 16), 'X-Hearth-Chat' => '1' } };
$t->get_ok('/api/devices' => $H->('ann'))->status_is(200)->json_is('/reset_epoch' => 2);
$t->post_ok('/api/devices' => $H->('ann') => json => { label => 'release 1', kind => 'cli', setup_epoch => 1 })->status_is(409)->json_is('/code' => 'chat_reset_required')->json_is('/reset_epoch' => 2, 'a client that set up under epoch 1: refused');
$t->post_ok('/api/devices' => $H->('ann') => json => { label => 'old', kind => 'cli' })->status_is(409)->json_is('/code' => 'chat_reset_required', 'one that sends none: refused');
is $n->('chat.devices'), 0, 'nothing registered';
$t->post_ok('/api/devices' => $H->('ann') => json => { label => 'new', kind => 'cli', setup_epoch => 2 })->status_is(201)->json_is('/reset_epoch' => 2, 'the new client sets up');
$t->get_ok('/api/changes' => { %{ $H->('ann') }, 'X-Hearth-Device' => 'words-locked-device-ann-0123456789' })->status_is(409)->json_is('/code' => 'chat_reset_required', 'a device id the wipe removed: told to reset');

# ---- hearth chat reset-status
{
    require Hearth::Chat;
    my $m = bless { dbh => $dbh }, 'Hearth::Chat';
    my $r = $store->reset_info;
    is $r->{epoch}, 2, 'reset_info: epoch 2'; is $r->{accounts}, 2, 'with its counts';
}
done_testing;
