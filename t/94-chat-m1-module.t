# The chat feature module at stage M1 (Hearth::Chat): the config it checks (the numbers, the limits), the doctor's
# chat checks where the relay answers (its live connection, what waits undelivered, the clean-up stalled, the schema's
# size, open reports), the minute's housekeeping (Hearth::Fleet's `minutely` hook: the clean-up under an advisory lock,
# one node of a pool at a time) and `hearth chat prune`.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use JSON::PP ();
use Pg;
use Hearth::Util qw(spew_atomic);
use Hearth::Config;
use Hearth::CLI;
use Hearth::Chat;
use Hearth::Chat::Store;

$ENV{HEARTH_NO_ROOT_CHECK} = 1;
my $pg = Pg::start(modules => [qw(identity chat)]) or plan skip_all => $Pg::why;
my $dbh = $pg->{dbh};
my $d = tempdir(CLEANUP => 1);
spew_atomic("$d/hearth.conf", "base_domain: example.com\ndatabase: { host: 127.0.0.1 }\nfeatures: { chat: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $out = '';
open my $oh, '>', \$out;
my $cli = bless { out => $oh, err => $oh, opt => {}, config => $cfg }, 'Hearth::CLI';
my $live = 'listening';
my $mod = sub (%f) {
    Hearth::Chat->new(cli => $cli, name => 'chat', config => $cfg, fcfg => { enabled => 1, %f }, runner => sub { (0, '', '') }, connect => sub { $dbh },
                      http => sub ($url) { { success => 1, status => 200, reason => 'OK', content => JSON::PP::encode_json({ ok => JSON::PP::true, db => 'ok', hearthd => '1', live => $live }) } });
};

# ---- the config
my $c = $mod->(preview => 'true', retention_days => 'month', limits => { messages_per_minute => 'lots', hugs_per_day => 3 })->check;
like join("\n", @{ $c->{problems} }), qr/retention_days must be a whole number/, 'a number that is no number';
like join("\n", @{ $c->{problems} }), qr/limits\.hugs_per_day is no limit/, 'a limit that does not exist';
like join("\n", @{ $c->{problems} }), qr/limits\.messages_per_minute must be a whole number/;
is_deeply $mod->()->check->{problems}, [], 'preview off: nothing of the relay is looked at';

# ---- the doctor where the relay answers
$c = $mod->(preview => 'true')->check;
is_deeply $c->{problems}, [], 'all well';
like join("\n", @{ $c->{notes} }), qr/preview is on/;
$live = 'down';
like join("\n", @{ $mod->(preview => 'true')->check->{problems} }), qr/live connection to the database is down/, 'the live connection down: a problem';
$live = 'listening';

# a post nobody has acked for nine days, then for forty
my ($a) = $dbh->selectrow_array(q{INSERT INTO identity.accounts (email) VALUES ('ann@example.com') RETURNING account_id});
my ($b) = $dbh->selectrow_array(q{INSERT INTO identity.accounts (email) VALUES ('bob@example.com') RETURNING account_id});
my $s = Hearth::Chat::Store->new(dbh => $dbh);
my $da = $s->device_add($a, kind => 'cli'); my $db = $s->device_add($b, kind => 'cli');
my $g = 'g' x 16;
$s->create($da, $g, epoch => 1, devices => [ $db->{device_id} ], welcomes => { $db->{device_id} => 'w' x 100 });
$s->send_message($da, $g, epoch => 1, body => 'c' x 100, client_id => 'old-post-001');
$dbh->do(q{UPDATE chat.messages SET created_at = now() - interval '9 days'});
like join("\n", @{ $mod->(preview => 'true')->check->{notes} }), qr/oldest undelivered chat post is 9 days old \(1 posts wait/, 'nine days: a note';
$dbh->do(q{UPDATE chat.messages SET created_at = now() - interval '40 days'});
like join("\n", @{ $mod->(preview => 'true')->check->{problems} }), qr/40 days old, past the retention of 30 days: the minute's clean-up is not running/, 'past retention: a problem';

# ---- the minute's housekeeping: the clean-up, one node a minute
is_deeply [ $mod->()->minutely ], [], 'preview off: nothing';
my @l = $mod->(preview => 'true')->minutely;
like $l[0], qr/deleted 0 chat posts every device had, 1 past retention, 0 old Welcomes/, 'the old post goes, said in one journal line';
is $dbh->selectrow_array('SELECT count(*) FROM chat.messages'), 0;
is_deeply [ $mod->(preview => 'true')->minutely ], [], 'nothing to do: no line';
{
    my $other = $pg->{connect}->();
    $other->selectrow_array(q{SELECT pg_advisory_lock(hashtext('hearth.chat.prune'))});
    $s->send_message($da, $g, epoch => 1, body => 'c' x 100, client_id => 'old-post-002');
    $dbh->do(q{UPDATE chat.messages SET created_at = now() - interval '40 days'});
    is_deeply [ $mod->(preview => 'true')->minutely ], [], 'another node of the pool holds the clean-up: this one skips it';
    is $dbh->selectrow_array('SELECT count(*) FROM chat.messages'), 1;
    $other->disconnect;
}
is $mod->(preview => 'true')->cmd_prune, 0, 'hearth chat prune';
like $out, qr/chat: deleted 0 acked post\(s\), 1 past retention/, 'says what went';
is $dbh->selectrow_array('SELECT count(*) FROM chat.messages'), 0;
is_deeply [ map { $_->{name} } $mod->()->verbs ], [qw(status url prune reset-status)];

$pg->{stop}->();
done_testing;
