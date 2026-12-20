# The fleet overview (Hearth::Fleet::Overview, `hearth fleet overview`): fake status and doctor answers of
# three nodes merged into the grid -- off/ok/problem/down cells, the words, an unreachable row, the columns
# in manifest order; the terminal grid; fleet.prom; the file (mode, group), --cached, stale; --write where
# this node asks no nodes.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use JSON::PP ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Fleet::Overview;
use Hearth::Fleet;

my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state fleet textfile);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.5, 10.0.0.6, 10.0.0.7]\n");
spew_atomic("$d/features/$_.yml", "name: $_\nsummary: $_\n") for qw(backup db login mail web);   # manifest order: alphabetical
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_FLEET_DIR} = "$d/fleet"; $ENV{HEARTH_FLEET_STATE} = "$d/fleetstate"; $ENV{HEARTH_FLEET_OVERVIEW} = "$d/state/overview.json"; $ENV{HEARTH_TEXTFILE_DIR} = "$d/textfile";

my $T = JSON::PP::true; my $F = JSON::PP::false;
my $NO_LISTENER = 'no listener on 10.0.0.7:8470 (sudo hearth enable fleet there, then hearth fleet allow "<this line>" --from <this address>)';
sub unit ($u, $s = 'active') { return { unit => $u, status => $s, tied => $T } }     # no `wanted`: as a node before 0.57 answers
sub mask ($u, $s = 'masked') { return { unit => $u, status => $s, tied => $F, wanted => $F } }
my %status = (
    '10.0.0.5' => { hearth => '0.56.1', hostname => 'node5', base_domain => 'home.test', ok => $F, vips => [ { feature => 'mail', address => '10.0.0.140', held => $T } ], ram_mb => 1024, ram_avail_mb => 500, disk_avail_mb => 9000, uptime_seconds => 86400 * 3 + 7,
                    features => [ { name => 'web', enabled => $T, problem => $F, units => [ unit('nginx.service') ], warnings => [] },
                                  { name => 'db', enabled => $T, problem => $F, units => [ { unit => 'patroni.service', status => 'active', tied => $T, wanted => $T }, mask('postgresql.service') ], warnings => [ 'db: 3 roles' ], cluster => { scope => '18-main', role => 'primary', leader => 'node5' } },
                                  { name => 'mail', enabled => $T, problem => $T, units => [ unit('postfix.service'), unit('dovecot.service', 'inactive') ], warnings => [ 'mail: dovecot.service is not running' ] },
                                  { name => 'login', enabled => $T, problem => $T, units => [ unit('hearth-login.service') ], warnings => [ 'login: hearth-login is not answering on http://127.0.0.1:8081' ] },
                                  { name => 'backup', enabled => $F, state => 'off', problem => $F, units => [ unit('hearth-backup.timer', 'masked') ], warnings => [] } ],
                    warnings => [ 'mail: dovecot.service is not running', 'login: hearth-login is not answering on http://127.0.0.1:8081', 'RAM oversubscribed: enabled features need 2000 MB, this machine has 1024 MB' ] },
    '10.0.0.6' => { hearth => '0.56.0', hostname => 'node6', ok => $T, vips => [ { feature => 'mail', address => '10.0.0.140', held => $F } ],
                    features => [ { name => 'web', enabled => $T, problem => $F, units => [ unit('nginx.service') ], warnings => [] },
                                  { name => 'backup', enabled => $F, state => 'off', problem => $T, units => [ unit('hearth-backup.timer', 'active') ], warnings => [] },
                                  { name => 'newthing', enabled => $T, problem => $F, units => [], warnings => [] } ],      # a feature only a newer node knows
                    warnings => [] },
);
my %doctor = (
    '10.0.0.5' => { healthy => $F, problems => [ 'mail: dovecot.service inactive', 'login: hearth-login is not answering on http://127.0.0.1:8081', 'disk: 900 MB free on /' ] },
    '10.0.0.6' => { healthy => $F, problems => [ 'backup: hearth-backup.timer active (the feature is off: hearth apply stops it)' ] },
);
my @answers = (
    { node => '10.0.0.5', status => { node => '10.0.0.5', exit => 1, %{ $status{'10.0.0.5'} } }, doctor => { node => '10.0.0.5', exit => 1, %{ $doctor{'10.0.0.5'} } }, pin => { name => 'node5.home.test', hearthd => '0.56.1', last_contact => 1000 } },
    { node => '10.0.0.6', status => { node => '10.0.0.6', exit => 0, %{ $status{'10.0.0.6'} } }, doctor => { node => '10.0.0.6', exit => 1, %{ $doctor{'10.0.0.6'} } }, pin => { name => 'node6.home.test', hearthd => '0.56.0', last_contact => 1001 } },
    { node => '10.0.0.7', status => { node => '10.0.0.7', error => $NO_LISTENER }, doctor => { node => '10.0.0.7', error => $NO_LISTENER }, pin => { name => 'node7.home.test', hearthd => '0.55.0', last_contact => 500 } },
);

# ---- the merge
my $ov = Hearth::Fleet::Overview::build(answers => \@answers, features => [qw(backup db login mail web)], now => 2000, from => { hostname => 'master', address => '10.0.0.5' });
is_deeply $ov->{features}, [qw(backup db login mail web newthing)], 'the columns: what any node enables or runs while off, manifest order, then a feature only a newer node knows' or diag explain $ov->{features};
is scalar @{ $ov->{nodes} }, 3, 'one row per node, in fleet.nodes order';
my ($n5, $n6, $n7) = @{ $ov->{nodes} };
is $n5->{hostname}, 'node5'; is $n5->{name}, 'node5.home.test', 'the certificate name from the pin'; is $n5->{hearthd}, '0.56.1'; ok $n5->{reachable}, 'reachable'; ok !$n5->{ok}, 'not ok'; ok !$n5->{healthy}, 'not healthy';
is $n5->{uptime_seconds}, 86400 * 3 + 7, 'uptime rides along'; is $n5->{ram_avail_mb}, 500; is $n5->{last_contact}, 1000;
is_deeply { map { $_ => $n5->{features}{$_}{state} } @{ $ov->{features} } }, { backup => 'off', db => 'ok', login => 'problem', mail => 'down', web => 'ok', newthing => 'off' }, 'node5: off, ok, problem, down' or diag explain $n5->{features};
is $n5->{features}{db}{role}, 'leader', 'a clustered feature says what the member is (Patroni\'s primary = the leader)'; ok !exists $n6->{features}{web}{role}, 'no role where none is reported';
is_deeply $n5->{features}{mail}{problems}, [ 'dovecot.service inactive', 'dovecot.service is not running' ], 'down: the unit named, then the words (the doctor\'s line on the same unit is not repeated)' or diag explain $n5->{features}{mail};
is_deeply $n5->{features}{login}{problems}, [ 'hearth-login is not answering on http://127.0.0.1:8081' ], 'problem: status and doctor say the same once' or diag explain $n5->{features}{login};
is_deeply $n5->{features}{db}{notes}, [ '3 roles' ], 'an ok feature keeps its notes'; is_deeply $n5->{features}{db}{problems}, [];
is_deeply $n5->{warnings}, [ 'RAM oversubscribed: enabled features need 2000 MB, this machine has 1024 MB' ], 'node-level warnings: what no feature claimed';
is_deeply $n5->{problems}, [ 'disk: 900 MB free on /' ], 'node-level problems from the doctor: the ones without a feature prefix';
is_deeply $n5->{counts}, { ok => 2, problem => 1, down => 1 }, 'the counts';
is_deeply { map { $_ => $n6->{features}{$_}{state} } @{ $ov->{features} } }, { backup => 'problem', db => 'off', login => 'off', mail => 'off', web => 'ok', newthing => 'ok' }, 'node6: a unit running while its feature is off is a problem, not off';
is_deeply $n6->{features}{backup}{problems}, [ 'hearth-backup.timer active (the feature is off)', 'hearth-backup.timer active (the feature is off: hearth apply stops it)' ], 'with the words';
ok !$n7->{reachable}, 'node7 unreachable'; is $n7->{error}, $NO_LISTENER, 'with the error line'; is $n7->{hostname}, 'node7', 'its name from the pin'; is $n7->{hearthd}, '0.55.0', 'the version it last showed'; is_deeply $n7->{features}, {}, 'no cells';
is_deeply $ov->{summary}, { nodes => 3, reachable => 2, unreachable => 1, features => 6, problems => 3, nodes_with_problems => 3 }, 'the summary' or diag explain $ov->{summary};
is $ov->{generated_at}, 2000; is $ov->{hearth}, $Hearth::VERSION; is $ov->{from}{hostname}, 'master';
ok Hearth::Fleet::Overview::trouble($ov), 'trouble';

# the units a feature masks on purpose are not down: with the flag (db above: postgresql.service masked under patroni -> ok),
# and without it as an older node answers (a masked unit is taken as such); a wanted unit masked by hand is down
{
    my $o = Hearth::Fleet::Overview::build(features => [qw(certificates db)], now => 1, answers => [ { node => '10.0.0.8', doctor => { healthy => $T, problems => [] }, status => { hostname => 'node8', ok => $T, warnings => [],
        features => [ { name => 'certificates', enabled => $T, problem => $F, units => [ unit('hearth-certificates.timer'), unit('certbot.timer', 'masked') ], warnings => [] },
                      { name => 'db', enabled => $T, problem => $T, units => [ { unit => 'postgresql.service', status => 'masked', tied => $T, wanted => $T } ], warnings => [ 'db: postgresql.service masked' ] } ] } } ]);
    is $o->{nodes}[0]{features}{certificates}{state}, 'ok', 'an older node: certbot.timer masked under the certificates feature is not down';
    is $o->{nodes}[0]{features}{db}{state}, 'down', 'a wanted unit masked by hand is down'; is_deeply $o->{nodes}[0]{features}{db}{problems}, [ 'postgresql.service masked' ];
}

# a doctor that did not answer while status did: reachable, healthy unknown, a warning
my $ov2 = Hearth::Fleet::Overview::build(answers => [ { node => '10.0.0.6', status => $answers[1]{status}, doctor => { node => '10.0.0.6', error => 'node6 answered HTTP 500: boom' } } ], features => [qw(web)], now => 1);
ok $ov2->{nodes}[0]{reachable}; ok !defined $ov2->{nodes}[0]{healthy}, 'healthy unknown without the doctor'; is_deeply $ov2->{nodes}[0]{warnings}, ['doctor: node6 answered HTTP 500: boom'];
is $ov2->{nodes}[0]{features}{backup}{state}, 'problem', 'the status alone still flags the running unit of an off feature';

# an empty fleet, all well
my $ov3 = Hearth::Fleet::Overview::build(answers => [ { node => '10.0.0.6', status => { %{ $answers[1]{status} }, features => [ { name => 'web', enabled => $T, problem => $F, units => [ unit('nginx.service') ], warnings => [] } ] }, doctor => { healthy => $T, problems => [] } } ], features => [qw(web)], now => 1);
ok !Hearth::Fleet::Overview::trouble($ov3), 'no trouble'; is_deeply $ov3->{summary}, { nodes => 1, reachable => 1, unreachable => 0, features => 1, problems => 0, nodes_with_problems => 0 };

# ---- the words and the terminal grid
my @lines = Hearth::Fleet::Overview::problem_lines($ov);
is_deeply \@lines, [ 'node5: login: hearth-login is not answering on http://127.0.0.1:8081', 'node5: mail: DOWN -- dovecot.service inactive; dovecot.service is not running', 'node5: disk: 900 MB free on /',
                     'node5: warning: RAM oversubscribed: enabled features need 2000 MB, this machine has 1024 MB',
                     'node6: backup: hearth-backup.timer active (the feature is off); hearth-backup.timer active (the feature is off: hearth apply stops it)', "node7: UNREACHABLE: $NO_LISTENER" ], 'the problem lines, node by node' or diag explain \@lines;
my @t = Hearth::Fleet::Overview::text($ov, now => 2010);
ok((grep { /^node5 \(10\.0\.0\.5\)\s+0\.56\.1\s+-\s+ok \(leader\)/ } @t), 'the terminal grid: the db cell says ok (leader)') or diag explain \@t;
is $t[0], 'NODE              HEARTHD  backup   db           login    mail  web  newthing', 'the header: node, version, one column per feature' or diag $t[0];
is $t[1], 'node5 (10.0.0.5)  0.56.1   -        ok (leader)  PROBLEM  DOWN  ok   -', 'node5 row' or diag $t[1];
is $t[2], 'node6 (10.0.0.6)  0.56.0   PROBLEM  -            -        -     ok   ok', 'node6 row' or diag $t[2];
is $t[3], "node7 (10.0.0.7)  UNREACHABLE: $NO_LISTENER", 'the unreachable row is one line, and widens no column' or diag $t[3];
is $t[4], '', 'a blank line'; like $t[5], qr/^  node5: login: /, 'then the words'; unlike join("\n", @t), qr/node7: UNREACHABLE/, 'the unreachable row is not repeated below';
is $t[-1], '3 nodes, 2 reachable, 3 features with problems', 'the summary line' or diag $t[-1];
like((Hearth::Fleet::Overview::text($ov, now => 2010, cached => 1))[-1], qr/^3 nodes, 2 reachable, 3 features with problems \(asked 10 s ago, \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\)$/, '--cached says when');
like((Hearth::Fleet::Overview::text($ov, now => 2000 + 600, cached => 1))[-1], qr/asked 10 min ago, .* -- STALE: is hearth-fleet-refresh\.timer running on the masters\?\)$/, 'and that it is stale');

# ---- fleet.prom
my $prom = Hearth::Fleet::Overview::prom_text($ov);
like $prom, qr/^# HELP hearth_fleet_node_up .*\n# TYPE hearth_fleet_node_up gauge\n/m, 'HELP and TYPE';
like $prom, qr/^hearth_fleet_node_up\{fleet_node="10\.0\.0\.5",hostname="node5",hearthd="0\.56\.1"\} 1$/m, 'a node up';
like $prom, qr/^hearth_fleet_node_up\{fleet_node="10\.0\.0\.7",hostname="node7",hearthd="0\.55\.0"\} 0$/m, 'a node down, with what the pin knew';
like $prom, qr/^hearth_fleet_feature_state\{fleet_node="10\.0\.0\.5",hostname="node5",fleet_feature="mail"\} 3$/m, 'down = 3';
like $prom, qr/^hearth_fleet_feature_state\{fleet_node="10\.0\.0\.5",hostname="node5",fleet_feature="login"\} 2$/m, 'problem = 2';
like $prom, qr/^hearth_fleet_feature_state\{fleet_node="10\.0\.0\.5",hostname="node5",fleet_feature="web"\} 1$/m, 'ok = 1';
like $prom, qr/^hearth_fleet_feature_state\{fleet_node="10\.0\.0\.5",hostname="node5",fleet_feature="backup"\} 0$/m, 'off = 0';
unlike $prom, qr/node="10\.0\.0\.7",hostname="node7",feature=/, 'no feature rows for an unreachable node';
like $prom, qr/^hearth_fleet_overview_seconds 2000$/m, 'when';
is scalar(grep { /^hearth_fleet_feature_state\{/ } split /\n/, $prom), 12, '2 reachable nodes x 6 features';

# ---- the file
my $path = Hearth::Fleet::Overview::write($ov, "$d/state/overview.json", gid => (split ' ', $()[0]);
is $path, "$d/state/overview.json"; is((stat $path)[2] & 07777, 0640, 'mode 0640');
SKIP: { skip 'not root: the group is set only by root', 1 unless $> == 0; is((stat $path)[5], (getgrnam('hearth'))[2] // -1, 'group hearth') }
my $back = Hearth::Fleet::Overview::read($path);
is_deeply $back->{features}, $ov->{features}, 'read back'; is $back->{nodes}[0]{features}{mail}{state}, 'down';
ok Hearth::Fleet::Overview::stale($back, 2000 + 181), 'stale after 3 minutes'; ok !Hearth::Fleet::Overview::stale($back, 2000 + 179), 'fresh before';
is Hearth::Fleet::Overview::age($back, 2060), 60, 'age';
is Hearth::Fleet::Overview::read("$d/nope.json"), undef, 'no file: undef';
spew_atomic("$d/state/bad.json", "[1,2]\n"); is Hearth::Fleet::Overview::read("$d/state/bad.json"), undef, 'not an overview: undef';

# ---- the verb, through the CLI with a fake client (in-process: parallel => 0)
{
    package FakeClient;
    sub new ($class, %o) { return bless { %o, calls => [] }, $class }
    sub key ($self) { die "no master key on this node (sudo hearth fleet key makes one)\n" unless $self->{has_key}; return 1 }
    sub ask ($self, $node, $what) {
        push @{ $self->{calls} }, "$node $what";
        return { node => $node, error => $NO_LISTENER } if $node eq '10.0.0.7';
        my $h = $what eq 'status' ? $status{$node} : $doctor{$node};
        return { node => $node, exit => 0, %$h };
    }
    my %label = ('10.0.0.5' => 'node5', '10.0.0.6' => 'node6', '10.0.0.7' => 'node7');
    sub pin ($self, $host) { return { name => "$label{$host}.home.test", hearthd => '0.56.1', last_contact => 1000 } }
}
my $fake = FakeClient->new(has_key => 1);
require Hearth::CLI;
{
    no warnings 'redefine';
    my $orig = \&Hearth::Fleet::new;
    *Hearth::Fleet::new = sub ($class, %o) { $orig->($class, %o, client => $fake, parallel => 0) };
    *Hearth::Fleet::own_address = sub ($self) { '10.0.0.5' };
}
sub run (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } close $o; close $e; return ($rc, $out, $err) }
unlink "$d/state/overview.json";
my ($rc, $out, $err) = run('fleet', 'overview');
is $rc, 1, 'no master key: the verb says what to do, exit 1' or diag $out;
like $err, qr/no master key here \(sudo hearth fleet key makes one\)/, 'the reason' or diag $err;
($rc, $out, $err) = run('fleet', 'overview', '--write');
is $rc, 0, '--write where this node asks no nodes: exit 0 (the timer\'s unit must not fail)'; like $out, qr/^this node asks no nodes: no master key here/, 'one line' or diag $out;
ok !-e "$d/state/overview.json", 'nothing written';
spew_atomic("$d/fleet/master.key", "x\n");
($rc, $out, $err) = run('fleet', 'overview');
is $rc, 1, 'a fresh ask: exit 1 (something is wrong)' or diag $err;
like $out, qr/^NODE\s+HEARTHD\s+backup\s+db\s+login\s+mail\s+web\s+newthing$/m, 'the grid header' or diag $out;
like $out, qr/^node5 \(10\.0\.0\.5\)\s+0\.56\.1\s+-\s+ok \(leader\)\s+PROBLEM\s+DOWN\s+ok\s+-$/m, 'node5 row' or diag $out;
like $out, qr/^node7 \(10\.0\.0\.7\)\s+UNREACHABLE: \Q$NO_LISTENER\E$/m, 'the unreachable row (named from the pin)' or diag $out;
like $out, qr/^3 nodes, 2 reachable, 3 features with problems$/m, 'summary';
is_deeply [ sort @{ $fake->{calls} } ], [ sort map { ("$_ status", "$_ doctor") } qw(10.0.0.5 10.0.0.6 10.0.0.7) ], 'every node asked twice, once for status and once for the doctor';
($rc, $out, $err) = run('--json', 'fleet', 'overview');
my $j = JSON::PP->new->decode($out);
is $j->{summary}{nodes}, 3, '--json: the structure'; is $j->{from}{address}, '10.0.0.5', 'who asked'; is $j->{nodes}[0]{features}{mail}{state}, 'down';
# --write: the file, and fleet.prom when the metrics feature is on here
($rc, $out, $err) = run('fleet', 'overview', '--write');
is $rc, 0, '--write exits 0 whatever the fleet looks like' or diag $err;
like $out, qr/^wrote \Q$d\E\/state\/overview\.json$/m, 'the file named'; like $out, qr/^  3 nodes, 2 reachable, 3 features with problems$/m, 'and the summary';
unlike $out, qr/fleet\.prom/, 'no fleet.prom: the metrics feature is not on here';
ok -f "$d/state/overview.json", 'written'; is((stat "$d/state/overview.json")[2] & 07777, 0640, 'mode 0640');
spew_atomic("$d/config.d/metrics.yml", "features:\n  metrics:\n    enabled: true\n");
spew_atomic("$d/textfile/fleet.prom", "stale\n");
($rc, $out, $err) = run('fleet', 'overview', '--write');
is $rc, 0; like $out, qr/^removed \Q$d\E\/textfile\/fleet\.prom \(not the metrics server\)$/m, 'a metrics client (an edge) writes no fleet.prom, and a stale one goes'; ok !-e "$d/textfile/fleet.prom", 'gone';
spew_atomic("$d/config.d/metrics.yml", "features:\n  metrics:\n    enabled: true\n    server: true\n");
($rc, $out, $err) = run('fleet', 'overview', '--write', '--quiet');
is $rc, 0; is $out, '', '--quiet: nothing said'; ok -f "$d/textfile/fleet.prom", 'fleet.prom written on the metrics server';
like slurp("$d/textfile/fleet.prom"), qr/^hearth_fleet_node_up\{fleet_node="10\.0\.0\.7",hostname="node7",hearthd="0\.56\.1"\} 0$/m, 'the unreachable node in fleet.prom' or diag slurp("$d/textfile/fleet.prom");
# --cached: the file, and when it was made
($rc, $out, $err) = run('fleet', 'overview', '--cached');
is $rc, 1; like $out, qr/^node5 \(10\.0\.0\.5\)\s+0\.56\.1\s+-\s+ok \(leader\)\s+PROBLEM\s+DOWN\s+ok\s+-$/m, '--cached: the same grid from the file'; like $out, qr/\(asked \d+ s ago, /, 'and when it was asked';
($rc, $out, $err) = run('--json', 'fleet', 'overview', '--cached');
is JSON::PP->new->decode($out)->{summary}{reachable}, 2, '--cached --json';
($rc, $out, $err) = run('fleet', 'overview', '--cached', '--write');
is $rc, 2, '--cached with --write is a usage error';
unlink "$d/state/overview.json";
($rc, $out, $err) = run('fleet', 'overview', '--cached');
is $rc, 1; like $err, qr/^hearth: no fleet overview yet: no master of this suite has refreshed it \(hearth-fleet-refresh\.timer on a master writes it every minute; sudo hearth fleet overview --write there asks now\) -- no database block here: the file \Q$d\E\/state\/overview\.json alone/m, 'no file, no database: what to do' or diag $err;

# ---- the suite's database carries the overview (Hearth::Fleet::Store, through store/load): a fake store
{
    package FakeFleetStore;
    sub new { bless { row => undef, fail => undef, saves => 0 }, shift }
    sub dbh ($self) { $self }
    sub save ($self, $json, $by, $at) { die $self->{fail} if $self->{fail}; $self->{row} = { json => $json, by_host => $by, written_at => $at }; $self->{saves}++; 1 }
    sub row ($self) { die $self->{fail} if $self->{fail}; return $self->{row} }
}
my $fs = FakeFleetStore->new;
my $r = Hearth::Fleet::Overview::store({ %$ov }, store => $fs, path => "$d/state/overview.json", now => 2005, by => 'node5');
is_deeply $r, { file => "$d/state/overview.json", database => 1, error => undef }, 'store: the file and the database' or diag explain $r;
is $fs->{row}{by_host}, 'node5', 'the row says who'; is $fs->{row}{written_at}, 2005, 'and when';
my $row_ov = JSON::PP->new->decode($fs->{row}{json}); is $row_ov->{written_by}, 'node5'; is $row_ov->{written_at}, 2005, 'the JSON carries written_by and written_at'; ok !exists $row_ov->{source}, 'and no source (that is the reader\'s)';
is Hearth::Fleet::Overview::read("$d/state/overview.json")->{written_by}, 'node5', 'the file too';
my ($l, $info) = Hearth::Fleet::Overview::load(store => $fs, path => "$d/state/overview.json", now => 2100);
is $l->{source}, 'database', 'load: the database row while fresh'; is_deeply $info, { database => 1, db_error => undef, db_row => 1, db_at => 2005, file => 1, file_at => 2005 }, 'what was found' or diag explain $info;
is Hearth::Fleet::Overview::source_line($l, 2040), "fleet overview from node5, 40 s ago (the suite's database)", 'the first line of a kept grid: whose, how old, whence';
is((Hearth::Fleet::Overview::text($l, now => 2040, cached => 1))[0], "fleet overview from node5, 40 s ago (the suite's database)", 'the terminal grid starts with it');
Hearth::Fleet::Overview::write({ %$ov, written_by => 'node6', written_at => 2500, generated_at => 2500 }, "$d/state/overview.json");
$l = Hearth::Fleet::Overview::load(store => $fs, path => "$d/state/overview.json", now => 2600);
is $l->{source}, 'file', 'a row older than three refreshes and a fresher file: the file'; is $l->{written_by}, 'node6';
like Hearth::Fleet::Overview::source_line($l, 2600), qr/^fleet overview from node6, 1 min ago \(the file \Q$d\E\/state\/overview\.json\)$/, 'says so';
Hearth::Fleet::Overview::write({ %$ov, written_by => 'node6', written_at => 1500, generated_at => 1500 }, "$d/state/overview.json");
is(Hearth::Fleet::Overview::load(store => $fs, path => "$d/state/overview.json", now => 2600)->{source}, 'database', 'both old: the fresher of the two, the row');
$fs->{row} = undef;
($l, $info) = Hearth::Fleet::Overview::load(store => $fs, path => "$d/state/overview.json", now => 2600);
is $l->{source}, 'file', 'no row yet: the file'; is $info->{db_row}, 0;
unlink "$d/state/overview.json";
($l, $info) = Hearth::Fleet::Overview::load(store => $fs, path => "$d/state/overview.json", now => 2600);
is $l, undef, 'nothing anywhere';
is Hearth::Fleet::Overview::nothing_line($info), 'no fleet overview yet: no master of this suite has refreshed it (hearth-fleet-refresh.timer on a master writes it every minute; sudo hearth fleet overview --write there asks now)', 'the words, with a database';
$fs->{fail} = "DBD::Pg::st execute failed: ERROR:  relation \"fleet.overview\" does not exist at /x line 1.\n";
Hearth::Fleet::Overview::write({ %$ov }, "$d/state/overview.json");
($l, $info) = Hearth::Fleet::Overview::load(store => $fs, path => "$d/state/overview.json", now => 2600);
is $l->{source}, 'file', 'the database failing: the file';
is $info->{db_error}, 'ERROR: relation "fleet.overview" does not exist -- the fleet schema is not in the suite\'s database yet: sudo hearth apply (or hearth db migrate fleet) on a node with a database block', 'the error in one line, with what to do';
like Hearth::Fleet::Overview::nothing_line($info), qr/ -- the suite's database: ERROR: relation "fleet\.overview" does not exist/, 'nothing_line carries it';
$r = Hearth::Fleet::Overview::store({ %$ov }, store => $fs, path => "$d/state/overview.json", now => 2605);
is $r->{database}, 0, 'store with the database failing: the file is still written'; like $r->{error}, qr/^ERROR: relation "fleet\.overview" does not exist -- the fleet schema/, 'and the error comes back'; ok -f "$d/state/overview.json";
$fs->{fail} = undef;
$r = Hearth::Fleet::Overview::store({ %$ov }, store => undef, path => "$d/state/overview.json", now => 2605);
is_deeply $r, { file => "$d/state/overview.json", database => 0, error => undef }, 'no database at all (an edge): the file alone, nothing wrong';
# through the CLI: --write with a database block (the store a fake), then a node that asks no nodes reads what was kept
{
    no warnings qw(redefine once);
    require Hearth::Fleet::Store;
    *Hearth::Fleet::Store::for_config = sub ($class, $cfg) { return (ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} }) ? $fs : undef };
}
spew_atomic("$d/config.d/database.yml", "database:\n  host: 203.0.113.30\n  name: hearth\n  user: hearth\n");
unlink "$d/state/overview.json"; $fs->{row} = undef;
($rc, $out, $err) = run('fleet', 'overview', '--write');
is $rc, 0; like $out, qr/^wrote \Q$d\E\/state\/overview\.json\nwrote the suite's database \(fleet\.overview\)\n/m, '--write: the file and the database' or diag $out; is $err, '', 'nothing wrong';
is $fs->{row}{by_host}, JSON::PP->new->decode($fs->{row}{json})->{from}{hostname}, 'the row is by the node that asked';
$fs->{fail} = "DBD::Pg::st execute failed: ERROR:  relation \"fleet.overview\" does not exist\n";
($rc, $out, $err) = run('fleet', 'overview', '--write', '--quiet');
is $rc, 0, 'the database failing does not fail the timer\'s run'; like $err, qr/^warning: the fleet overview did not reach the suite's database: ERROR: relation "fleet\.overview" does not exist -- the fleet schema/, '--quiet or not, the journal hears why' or diag $err;
$fs->{fail} = undef;
unlink "$d/fleet/master.key";
($rc, $out, $err) = run('fleet', 'overview');
is $rc, 1, 'a node that asks no nodes reads what the masters kept: exit 1, something is wrong in the fleet' or diag $err;
like $out, qr/^fleet overview from \S+, \d+ s ago \(the suite's database\)\n\nNODE\s+HEARTHD/, 'the first line says whose and whence, then the grid' or diag $out;
like $out, qr/^node5 \(10\.0\.0\.5\)\s+0\.56\.1\s+-\s+ok \(leader\)\s+PROBLEM\s+DOWN\s+ok\s+-$/m, 'the same grid';
($rc, $out, $err) = run('--json', 'fleet', 'overview');
$j = JSON::PP->new->decode($out); is $j->{source}, 'database', '--json says where it came from'; ok $j->{written_at}, 'and when';
$fs->{row} = undef;
($rc, $out, $err) = run('fleet', 'overview');
is $rc, 1; like $out, qr/^fleet overview from \S+, \d+ s ago \(the file \Q$d\E\/state\/overview\.json\)$/m, 'no row: the file here' or diag $out;
unlink "$d/state/overview.json";
($rc, $out, $err) = run('fleet', 'overview');
is $rc, 1; like $err, qr/^hearth: no fleet overview yet: no master of this suite has refreshed it \(.*\); this node asks no nodes itself: no master key here \(sudo hearth fleet key makes one\)/, 'nothing kept and not a master: both said' or diag $err;
spew_atomic("$d/fleet/master.key", "x\n"); unlink "$d/config.d/database.yml";
# help and completion name the verb
($rc, $out, $err) = run('fleet', 'help');
like $out, qr/^  overview \[--json\] \[--cached \| --write\]\s+the fleet grid/m, 'hearth fleet help lists it' or diag $out;
like slurp("$FindBin::Bin/../completions/hearth"), qr/fleet\) COMPREPLY=\(\$\(compgen -W "status doctor overview /, 'bash completion knows it';
($rc, $out, $err) = run('help');
like $out, qr/^  fleet overview \[--json\|--cached\]/m, 'hearth help lists it';

# the parallel path: forked children hand their answers back whole (the fake client answers in the child)
{
    my $fleet = Hearth::Fleet->new(cli => bless({ out => \*STDOUT, err => \*STDERR, opt => {} }, 'Hearth::CLI'));
    $fleet->{parallel} = 1;
    my $before = scalar @{ $fake->{calls} };
    my @both = $fleet->ask_both('10.0.0.5', '10.0.0.7', '10.0.0.6');
    is_deeply [ map { $_->{node} } @both ], [qw(10.0.0.5 10.0.0.7 10.0.0.6)], 'in the order asked';
    is $both[0]{status}{hostname}, 'node5', 'status came back through the pipe'; ok !$both[0]{doctor}{healthy}, 'and the doctor';
    is $both[1]{status}{error}, $NO_LISTENER, 'the unreachable one too';
    is scalar @{ $fake->{calls} }, $before, 'the parent recorded no call: the children asked';
}

# ---- the floating addresses the nodes report: who holds, who is in the pool; nobody or two is shouted
is_deeply [ Hearth::Fleet::Overview::vip_lines($ov) ], [ 'vip mail 10.0.0.140: held by node5 (pool: node5, node6)' ], 'one line per vip: the holder and the pool' or diag explain [ Hearth::Fleet::Overview::vip_lines($ov) ];
ok((grep { $_ eq '  vip mail 10.0.0.140: held by node5 (pool: node5, node6)' } Hearth::Fleet::Overview::text($ov, now => 2010)), 'the terminal grid carries it');
is_deeply [ Hearth::Fleet::Overview::vip_lines({ nodes => [ { hostname => 'a', vips => [ { feature => 'db', address => '10.0.0.130', held => 0 } ] }, { hostname => 'b', vips => [ { feature => 'db', address => '10.0.0.130', held => 0 } ] } ] }) ],
          [ 'vip db 10.0.0.130: held by NOBODY (pool: a, b)' ], 'held by nobody: in capitals';
is_deeply [ Hearth::Fleet::Overview::vip_lines({ nodes => [ { hostname => 'a', vips => [ { feature => 'db', address => '10.0.0.130', held => 1 } ] }, { node => '10.0.0.9', vips => [ { feature => 'db', address => '10.0.0.130', held => 1 } ] }, { hostname => 'c', error => 'down' } ] }) ],
          [ 'vip db 10.0.0.130: held by a AND 10.0.0.9 (SPLIT) (pool: a, 10.0.0.9)' ], 'two holders: SPLIT; an unreachable node reports none';
is_deeply [ Hearth::Fleet::Overview::vip_lines({ nodes => [ { hostname => 'a' } ] }) ], [], 'no vips: no lines';

done_testing;
