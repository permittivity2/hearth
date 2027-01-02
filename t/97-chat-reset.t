# Chat release 1, the alpha reset (schema chat/004, docs/chat.md "The reset at upgrade"): the migration removes every
# account's chat setup (identities, devices, key packages, conversations, posts, Welcomes, counters) and nothing else (the
# accounts, a person's own settings and blocks, other schemas' rows), records reset epoch 1 once (a second run changes
# nothing), the relay tells clients the epoch, an old client (no setup_epoch) cannot register a device over the wiped
# state (409 chat_reset_required), a device the realm no longer knows is told the same, a new client sets up, and
# `hearth chat reset-status` reads it. Throwaway PostgreSQL; the API app relays to the chat daemon on the loopback.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use IO::Socket::IP;
use MIME::Base64 qw(encode_base64);
use Hearth;
use DBD::Pg ();
use File::Temp ();

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
use Pg;
my $pg = Pg::start(modules => [qw(identity)]) or plan skip_all => $Pg::why;
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{MOJO_LOG_LEVEL} = 'fatal';
$ENV{HEARTH_THEME_DIR} = "$pg->{dir}/no-theme";
require Hearth::DB::Schema;
require Hearth::API::App;
require Hearth::API::Relay;
require Hearth::Chat::App;
require Hearth::Chat::Store;
require Hearth::Chat;
require Mojo::IOLoop;
require Mojo::Server::Daemon;

my $dbh = $pg->{dbh};
my $mk = sub ($email) { my ($id) = $dbh->selectrow_array('INSERT INTO identity.accounts (email) VALUES (?) RETURNING account_id', undef, $email); $id };
my %acct = map { $_ => $mk->("$_\@example.com") } qw(ann bob);
# this file tests chat 004 (epoch 1): the schema directory it applies stops at 004 (005, epoch 2, has its own test: t/111-chat-reset-2.t)
my $schema_dir = File::Temp::tempdir(CLEANUP => 1);
{
    require File::Copy; mkdir "$schema_dir/chat";
    for my $f (glob("$FindBin::Bin/../schema/chat/*.sql")) { my ($v) = $f =~ m{/(\d{3})_[^/]+$}; File::Copy::copy($f, "$schema_dir/chat/") if $v <= 4 }
}
my $schema = Hearth::DB::Schema->new(dbh => $dbh, dir => $schema_dir);
sub rnd ($n) { open my $fh, '<:raw', '/dev/urandom' or die; my $b; read $fh, $b, $n; return \$b }      # a scalar ref: bound as bytea by ins()
sub ins ($sql, @v) { my $sth = $dbh->prepare($sql); my $i = 1; for my $v (@v) { ref $v eq 'SCALAR' ? $sth->bind_param($i++, $$v, { pg_type => DBD::Pg::PG_BYTEA() }) : $sth->bind_param($i++, $v) } $sth->execute; return $sth }

# ---- the alpha's state: chat 001-003 only, two accounts with everything set up
{
    my $d = "$FindBin::Bin/../schema";
    my @upto = grep { $_->{version} <= 3 } $schema->available('chat');
    is scalar(@upto), 3, 'chat 001-003 are the alpha\'s';
    # apply 001-003 by hand (a private copy of the dir without 004)
    require File::Temp; require File::Copy;
    my $tmp = File::Temp::tempdir(CLEANUP => 1);
    mkdir "$tmp/chat"; File::Copy::copy($_->{file}, "$tmp/chat/") for @upto;
    my $alpha = Hearth::DB::Schema->new(dbh => $dbh, dir => $tmp);
    $alpha->apply('chat');
}
ok !$dbh->selectrow_array(q{SELECT to_regclass('chat.reset_epochs')}), 'no reset table before 004';
my %dev;
for my $who (qw(ann bob)) {
    ins(q{INSERT INTO chat.identities (account_id, identity_key, device_list) VALUES (?, ?, ?)}, $acct{$who}, rnd(32), rnd(80));
    ($dev{$who}) = $dbh->selectrow_array(q{INSERT INTO chat.devices (device_id, account_id, kind) VALUES (?, ?, 'cli') RETURNING device_id}, undef, "alpha-device-$who-0123456789", $acct{$who});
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
# another schema's rows stay: a hearth.schema_migrations row and the accounts
my ($accounts_before) = $dbh->selectrow_array('SELECT count(*) FROM identity.accounts');

# ---- the migration
my @done = $schema->apply('chat');
is_deeply [ map { $_->{version} } @done ], [4], 'chat 004 is the one applied';
my $n = sub ($t) { my ($c) = $dbh->selectrow_array("SELECT count(*) FROM $t"); $c + 0 };
is $n->($_), 0, "$_ emptied" for qw(chat.identities chat.devices chat.key_packages chat.cursors chat.groups chat.group_members chat.group_accounts chat.messages chat.welcomes chat.links chat.rate chat.claims);
is $dbh->selectrow_array(q{SELECT count(*) FROM chat.known WHERE source = 'chatted'}), 0, 'the chatted ledger is gone';
is $dbh->selectrow_array(q{SELECT count(*) FROM chat.known WHERE source = 'contact'}), 1, 'the contacts list stays';
is $n->('chat.blocks'), 1, 'a block stays (the person\'s own choice)';
is $n->('chat.settings'), 1, 'the settings stay';
is $n->('chat.reports'), 1, 'the abuse reports stay';
is $n->('identity.accounts'), $accounts_before, 'the accounts are untouched';
my $r = $dbh->selectrow_hashref('SELECT * FROM chat.reset_epochs');
is $r->{epoch}, 1, 'reset epoch 1';
is_deeply [ @{$r}{qw(accounts devices groups)} ], [ 2, 2, 1 ], 'the counts at the reset: 2 accounts, 2 devices, 1 conversation';
# re-running the file by hand (the runner never does) is harmless: no second epoch, nothing wiped again
ins(q{INSERT INTO chat.identities (account_id, identity_key, device_list) VALUES (?, ?, ?)}, $acct{ann}, rnd(32), rnd(80));
$dbh->do(do { open my $fh, '<', "$FindBin::Bin/../schema/chat/004_alpha_reset.sql" or die; local $/; <$fh> });
is $n->('chat.reset_epochs'), 1, 'run again: still one epoch';
is $n->('chat.identities'), 1, 'run again: nothing wiped';
$dbh->do('DELETE FROM chat.identities');
is_deeply [ $schema->apply('chat') ], [], 'the runner applies it once';

# ---- the relay: the epoch in answers, the old client refused, the new one in
{
    package FakeIds;
    sub new ($class, $acct) { my %t; for my $who (keys %$acct) { $t{ $who x 16 } = { account_id => $acct->{$who}, email => "$who\@example.com", roles => ['user'], status => 'active', kind => 'session', scope => 'write', session_id => "s-$who" } } return bless { t => \%t }, $class }
    sub api_token_resolve ($self, $raw) { my $t = $self->{t}{$raw} or return undef; return { %$t } }
    sub session ($self, $id) { return undef }
    sub touch_session ($self, $id) { 1 }
    sub _audit ($self, @) { 1 }
    sub count_sessions ($self) { 1 }
}
my $ids = FakeIds->new(\%acct);
sub free_port () { my $s = IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => 0, Listen => 1, ReuseAddr => 1) or die "no port: $@"; my $p = $s->sockport; close $s; return $p }
my $port = free_port();
my $chat = Hearth::Chat::App->new;
my $cfg = { base_domain => 'example.com', features => { chat => { enabled => 1, preview => 1 }, api => {}, identity => {}, web => {}, login => { enabled => 1 } } };
$chat->hearth($cfg); $chat->identity($ids);
$chat->store_for('chat', 'Hearth::Chat::Store', Hearth::Chat::Store->new(dbh => $dbh));
my $srv = Mojo::Server::Daemon->new(app => $chat, listen => ["http://127.0.0.1:$port"], silent => 1)->start;
my $t = Test::Mojo->new('Hearth::API::App');
$t->ua->ioloop(Mojo::IOLoop->singleton); $t->ua->server->ioloop(Mojo::IOLoop->singleton);
my $api = $t->app;
$api->hearth($cfg); $api->identity($ids);
$api->relay(Hearth::API::Relay->new(app => $api, scheme => 'http', port => $port, nodes_for => sub ($f) { $f eq 'chat' ? [ { address => '127.0.0.1', name => 'node-a' } ] : [] }));
sub H ($who, $dev = undef) { return { Authorization => 'Bearer ' . ($who x 16), (defined $dev ? ('X-Hearth-Device' => $dev) : ()) } }

$t->get_ok('/api/v1/chat/devices' => H('ann'))->status_is(200)->json_is('/reset_epoch' => 1)->json_is('/devices' => []);
# an old client: no setup_epoch
$t->post_ok('/api/v1/chat/devices' => H('ann') => json => { label => 'old', kind => 'cli' })->status_is(409)
  ->json_is('/code' => 'chat_reset_required')->json_is('/reset_epoch' => 1)->json_like('/error' => qr/out of date/);
$t->post_ok('/api/v1/chat/devices' => H('ann') => json => { label => 'old', kind => 'cli', setup_epoch => 0 })->status_is(409)->json_is('/code' => 'chat_reset_required');
is $n->('chat.devices'), 0, 'the old client registered nothing';
# an old device id the realm dumped: every call says reset
$t->get_ok('/api/v1/chat/keypackages' => H('ann', 'alpha-device-ann-0123456789'))->status_is(409)->json_is('/code' => 'chat_reset_required')->json_is('/error' => 'Chat has been reset. Set it up again.');
$t->get_ok('/api/v1/chat/changes' => H('ann', 'alpha-device-ann-0123456789'))->status_is(409)->json_is('/code' => 'chat_reset_required');
# the new client
$t->post_ok('/api/v1/chat/devices' => H('ann') => json => { label => 'new', kind => 'cli', setup_epoch => 1 })->status_is(201)->json_is('/reset_epoch' => 1);
my $a1 = $t->tx->res->json->{device_id};
$t->post_ok('/api/v1/chat/devices' => H('bob') => json => { label => 'new', kind => 'cli', setup_epoch => 1 })->status_is(201);
my $b1 = $t->tx->res->json->{device_id};
$t->put_ok('/api/v1/chat/identity' => H('ann', $a1) => json => { identity_key => encode_base64(${ rnd(32) }, ''), device_list => encode_base64(${ rnd(80) }, '') })->status_is(200)->json_is('/reset_epoch' => 1);
$t->get_ok('/api/v1/chat/identity/ann@example.com' => H('bob', $b1))->status_is(200)->json_is('/reset_epoch' => 1);
$t->get_ok('/api/v1/chat/identity/bob@example.com' => H('ann', $a1))->status_is(404)->json_is('/reset_epoch' => 1);
$t->get_ok('/api/v1/chat/changes' => H('ann', $a1))->status_is(200)->json_is('/reset_epoch' => 1);
$t->get_ok('/api/v1/chat/keypackages' => H('ann', $a1))->status_is(200)->json_is('/reset_epoch' => 1);
# a device of another account is still the plain 403, not a reset
$t->get_ok('/api/v1/chat/keypackages' => H('ann', $b1))->status_is(403);

# ---- a second reset (an operator's future one) moves the epoch; the verb reads it
$dbh->do(q{INSERT INTO chat.reset_epochs (epoch, accounts, devices, groups, note) VALUES (2, 5, 6, 7, 'test')});
$t->get_ok('/api/v1/chat/devices' => H('ann', $a1))->json_is('/reset_epoch' => 2);
$dbh->do('DELETE FROM chat.reset_epochs WHERE epoch = 2');

my $mod = Hearth::Chat->new;
{
    no warnings qw(redefine once);
    local *Hearth::Chat::dbh = sub { $dbh };
    my $out = ''; open my $fh, '>', \$out;
    my $m = bless { cli => { out => $fh, opt => {}, dry => 0 } }, 'Hearth::Chat';
    local *Hearth::Chat::getopts = sub { 1 };
    local *Hearth::Chat::say = sub ($self, $line) { $out .= "$line\n" };
    is $m->cmd_reset_status, 0, 'reset-status exits 0';
    like $out, qr/reset epoch 1, made .*: 2 account\(s\) had chat set up \(2 device\(s\), 1 conversation\(s\)\)/, 'reset-status says when and how many';
    $out = '';
    $m->{cli}{opt}{json} = 1;
    is $m->cmd_reset_status, 0;
    like $out, qr/"reset_epoch"\s*:\s*1/, 'reset-status --json';
}
done_testing;
