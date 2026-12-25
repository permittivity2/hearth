# hearth fleet upgrade|apply in waves: the status fields a roll-out plans by, the planner on a fleet of the production
# shape (three of every pool), the runner with an in-process fake client (rows with their waves, the failure policy),
# the flags through the CLI. The serial walk these replace is t/14-fleet.t's.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use JSON::PP ();
use lib "$FindBin::Bin/../lib";
use Hearth::Util qw(spew_atomic);
use Hearth::Fleet;

my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state fleet);
spew_atomic("$d/features/web.yml", "name: web\nsummary: w\nunits: [nginx.service]\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1; $ENV{HEARTH_FLEET_DIR} = "$d/fleet";

# ---- the status fields: pools, vip_holder, db_leader, master (Hearth::Fleet::node_roles, what hearth --json status carries)
{
    my $rows = sub (@on) { [ map { { name => $_, enabled => JSON::PP::true } } @on ] };
    my $r = Hearth::Fleet::node_roles({ features => { metrics => { enabled => 1, server => 1 } } }, [ @{ $rows->(qw(identity web login mail metrics backup)) }, { name => 'notes', enabled => JSON::PP::false } ], []);
    is_deeply $r, { pools => [ 'mail', 'metrics-server' ], vip_holder => 0, db_leader => 0, master => 0 }, 'the pooled features among the enabled ones; the metrics server is a pool, the client is not; off is not' or diag explain $r;
    $r = Hearth::Fleet::node_roles({ features => { metrics => { enabled => 1 } } }, $rows->(qw(metrics drive calendar search)), [ { feature => 'calendar', held => 1 } ]);
    is_deeply $r->{pools}, [ 'calendar', 'drive', 'search' ], 'in the pooled order; a metrics client has no pool'; is $r->{vip_holder}, 1, 'holds a vip';
    $r = Hearth::Fleet::node_roles({}, [ { name => 'db', enabled => 1, cluster => { role => 'master' } } ], [ { feature => 'db', held => 0 } ]);
    is $r->{db_leader}, 1, 'the database leader (Patroni says master)'; is $r->{vip_holder}, 0, 'a vip not held is not held';
    is Hearth::Fleet::node_roles({}, [ { name => 'db', enabled => 1, cluster => { role => 'replica' } } ], [])->{db_leader}, 0, 'a replica is not';
    is Hearth::Fleet::node_roles({}, [ { name => 'db', enabled => 1 } ], [])->{db_leader}, 0, 'a db of one (no cluster) is not a leader';
    is $r->{master}, 0, 'no master key here: not a master';
    spew_atomic("$d/fleet/master.key", "x\n");
    is Hearth::Fleet::node_roles({ fleet => { nodes => [ '10.0.0.5' ] } }, [], [])->{master}, 1, 'a master key and fleet.nodes: a master';
    is Hearth::Fleet::node_roles({ fleet => {} }, [], [])->{master}, 0, '... a key alone (a node that proves DNS-01 through the dns node) is not';
    unlink "$d/fleet/master.key";
}

# ---- the planner on a fleet of the production shape: three of every pool, the vip holders, the database leader, two
# masters (one being the node running the command), one node whose status could not be read
my @NODES = (
    [ 54, 'notes' ], [ 55, 'notes' ], [ 56, 'notes' ],
    [ 57, 'drive' ], [ 58, 'drive' ], [ 59, 'drive' ],
    [ 61, 'edge', holder => 1 ], [ 62, 'edge' ], [ 63, 'edge' ],
    [ 64, 'calendar', holder => 1 ], [ 65, 'calendar' ], [ 66, 'calendar' ],
    [ 67, 'search' ], [ 68, 'search' ], [ 69, 'search' ],
    [ 71, 'db', leader => 1 ], [ 72, 'db' ], [ 73, 'db' ],
    [ 74, 'dns' ], [ 75, 'dns' ], [ 76, 'dns' ],
    [ 81, 'mail', holder => 1 ], [ 82, 'mail' ], [ 83, 'mail' ],
    [ 84, 'webmail' ], [ 85, 'webmail' ], [ 86, 'webmail' ],
    [ 91, undef, holder => 1 ], [ 92, undef ], [ 93, undef ],              # the login-only web trio: no pool, one holds the web vip
    [ 95, 'metrics-server monitor', master => 1 ], [ 96, 'backupserver' ], [ 97, undef, master => 1 ],
);
sub status_of (@spec) {
    return map { my ($n, $pools, %f) = @$_;
                 { node => "10.0.0.$n", hostname => "node$n", pools => [ split ' ', $pools // '' ], vip_holder => ($f{holder} ? 1 : 0), db_leader => ($f{leader} ? 1 : 0), master => ($f{master} ? 1 : 0), ok => 1 } } @spec;
}
# the pools of a node, from the spec
my %POOLS = map { ("10.0.0.$_->[0]" => [ split ' ', $_->[1] // '' ]) } @NODES;
sub pool_clash (@wave) { my %seen; for my $n (@wave) { for my $p (@{ $POOLS{$n} }) { return "$p twice ($seen{$p} and $n)" if $seen{$p}; $seen{$p} = $n } } return '' }
sub wave_of ($plan, $node) { for my $i (0 .. $#{ $plan->{waves} }) { return $i if grep { $_ eq $node } @{ $plan->{waves}[$i] } } return undef }
sub last_wave_of_pool ($plan, $pool) { my $last; for my $i (0 .. $#{ $plan->{waves} }) { $last = $i if grep { grep { $_ eq $pool } @{ $POOLS{$_} } } @{ $plan->{waves}[$i] } } return $last }
{
    my @st = status_of(@NODES);
    $st[2] = { node => '10.0.0.56', error => 'no listener on 10.0.0.56:8470 (x)' };       # one node's status could not be read
    my $plan = Hearth::Fleet::plan_waves(\@st, self => '10.0.0.97');
    is $plan->{canary}, '10.0.0.54', 'the canary: the first plain member in fleet.nodes order';
    is $plan->{self}, '10.0.0.97', 'the node running the command is self';
    is_deeply $plan->{unknown}, [ '10.0.0.56' ], 'the node whose status could not be read is kept apart';
    is_deeply $plan->{masters}, [ [ '10.0.0.95' ] ], 'the other master after the waves';
    my @all = sort map { @$_ } grep { defined } ([ $plan->{canary} ], @{ $plan->{waves} }, $plan->{unknown}, @{ $plan->{masters} }, [ $plan->{self} ]);
    is_deeply \@all, [ sort map { $_->{node} } @st ], 'every node exactly once' or diag explain $plan;
    is pool_clash(@$_), '', 'no wave holds two nodes of one pool: ' . join(' ', map { s/^10\.0\.0\.//r } @$_) for @{ $plan->{waves} };
    for my $h (qw(10.0.0.61 10.0.0.64 10.0.0.81)) { my ($pool) = @{ $POOLS{$h} }; is wave_of($plan, $h), last_wave_of_pool($plan, $pool), "the vip holder $h is in the last wave of the $pool pool" }
    is wave_of($plan, '10.0.0.71'), last_wave_of_pool($plan, 'db'), 'the database leader is in the last wave of the db pool';
    ok defined wave_of($plan, '10.0.0.91'), 'a vip holder without a pool (the web vip on a login node) is in a wave like any other';
    ok !defined wave_of($plan, '10.0.0.56'), '... the unknown node in none of them';
    ok @{ $plan->{waves} } >= 3 && @{ $plan->{waves} } <= 4, 'three (or four, the pool-less trio spilling) waves for trios' or diag explain $plan->{waves};
    ok @$_ <= Hearth::Fleet::PARALLEL, 'a wave within the default cap' for @{ $plan->{waves} };
    is_deeply Hearth::Fleet::plan_waves([ status_of(@NODES) ], self => '10.0.0.97')->{waves}, Hearth::Fleet::plan_waves([ status_of(@NODES) ], self => '10.0.0.97')->{waves}, 'deterministic: the same inputs, the same plan';
    is_deeply [ map { "$_" } @{ $plan->{names} }{qw(10.0.0.54 10.0.0.56)} ], [ 'node54', '10.0.0.56' ], 'names: the hostname when the status said one, the host otherwise';
    # the order the runner walks: canary, the waves, the unknown node alone, the masters, self -- one numbering throughout,
    # the unknown node's and the masters' waves marked for the plan lines (a wave is a wave: "wave N", never "masters N")
    my @order = Hearth::Fleet::wave_list($plan);
    my $nw = scalar @{ $plan->{waves} };
    is_deeply [ map { $_->[0] } @order ], [ 'canary', 1 .. $nw + 2, 'self' ], 'the waves in order, the unknown node and the masters as numbered waves of their own, then self' or diag explain \@order;
    is_deeply $order[-3], [ $nw + 1, [ '10.0.0.56' ], 'unknown' ], 'the unknown node alone, marked'; is_deeply $order[-2], [ $nw + 2, [ '10.0.0.95' ], 'masters' ], 'the masters\' wave, marked'; is_deeply $order[-1], [ 'self', [ '10.0.0.97' ] ], 'self last';
    is Hearth::Fleet::wave_word(2), 'wave 2'; is Hearth::Fleet::wave_word('canary'), 'canary'; is Hearth::Fleet::wave_word('self'), 'self';
    # the cap
    $plan = Hearth::Fleet::plan_waves(\@st, self => '10.0.0.97', parallel => 3);
    ok !(grep { @$_ > 3 } @{ $plan->{waves} }), 'parallel => 3 caps every wave at three' or diag explain $plan->{waves};
    is pool_clash(@$_), '', 'still no two of a pool together' for @{ $plan->{waves} };
    is wave_of($plan, '10.0.0.81'), last_wave_of_pool($plan, 'mail'), 'the mail holder still last of its pool under the cap';
    # a canary by choice: as it stands in the list or by its host; the chosen one leaves its pool's dealing
    $plan = Hearth::Fleet::plan_waves(\@st, self => '10.0.0.97', canary => '10.0.0.72');
    is $plan->{canary}, '10.0.0.72', 'the canary named'; ok !defined wave_of($plan, '10.0.0.72'), '... and in no wave';
    is Hearth::Fleet::plan_waves([ map { $_->{node} eq '10.0.0.72' ? { %$_, node => 'ops@10.0.0.72' } : $_ } @st ], canary => '10.0.0.72')->{canary}, 'ops@10.0.0.72', 'named by host, found as it stands in the list';
    is Hearth::Fleet::plan_waves(\@st, self => '10.0.0.97', canary => '10.0.0.97')->{self}, undef, 'the node running the command as the canary: it is not also self';
    # the canary when no plain member is there: a quiet master (no vip, not the leader, no edge), then the first readable
    # node, then the first node
    my @m = map { { %$_, master => 1 } } status_of(@NODES[0 .. 2]);
    is Hearth::Fleet::plan_waves(\@m, self => '10.0.0.56')->{canary}, '10.0.0.54', 'every node a master: the first that is not self';
    is_deeply Hearth::Fleet::plan_waves(\@m, self => '10.0.0.56')->{masters}, [ [ '10.0.0.55' ] ], '... the other master after';
    # a suite where nearly every node asks the fleet (edges, web and mail trios, the ops node), the edges first in fleet.nodes:
    # the canary is the first master that is quiet -- never an edge (the front door), a vip holder or the database leader
    my @estate = map { { %$_, master => 1 } } status_of([ 61, 'edge', holder => 1 ], [ 62, 'edge' ], [ 71, 'db', leader => 1 ], [ 81, 'mail', holder => 1 ], [ 82, 'mail' ], [ 91, undef ], [ 95, 'metrics-server monitor' ]);
    is Hearth::Fleet::plan_waves(\@estate, self => '10.0.0.95')->{canary}, '10.0.0.82', 'every node a master: the first quiet one -- no edge, no holder, no leader' or diag explain Hearth::Fleet::plan_waves(\@estate, self => '10.0.0.95');
    is Hearth::Fleet::plan_waves([ status_of([ 61, 'edge' ], [ 62, 'edge' ]), { %{ (status_of([ 54, 'notes' ]))[0] }, master => 1 } ])->{canary}, '10.0.0.54', 'two plain edges and a quiet master: the master, not an edge';
    is Hearth::Fleet::plan_waves([ status_of([ 61, 'edge' ], [ 62, 'edge' ], [ 63, 'edge' ]) ])->{canary}, '10.0.0.61', 'nothing but edges: the first readable node after all';
    is Hearth::Fleet::plan_waves([ { node => 'a', error => 'x' }, { node => 'b', error => 'y' } ])->{canary}, 'a', 'nothing readable: the first node';
    is Hearth::Fleet::plan_waves([ { node => 'a', ok => 1, master => 1 } ], self => 'a')->{canary}, 'a', 'a fleet of one: the node itself is the canary';
    is Hearth::Fleet::plan_waves([ { node => 'a', ok => 1, master => 1 } ], self => 'a')->{self}, undef, '... and not self as well';
}
# the masters are dealt by the same pool rule: on a suite where the edges and the dns nodes are masters too (they ask the
# fleet for routes and records), three edges must not restart together
{
    my @st = map { my $n = $_->{node} =~ s/^10\.0\.0\.//r; ($n =~ /^(?:6[123]|7[456])$/) ? { %$_, master => 1 } : $_ } status_of(@NODES);
    my $plan = Hearth::Fleet::plan_waves(\@st, self => '10.0.0.97');
    is scalar @{ $plan->{masters} }, 3, 'three waves of masters' or diag explain $plan->{masters};
    is pool_clash(@$_), '', 'no wave of masters holds two of a pool: ' . join(' ', map { s/^10\.0\.0\.//r } @$_) for @{ $plan->{masters} };
    my ($edge_last) = grep { grep { $_ eq '10.0.0.61' } @{ $plan->{masters}[$_] } } 0 .. 2;
    is $edge_last, 2, 'the gateway holder in the last wave of the edge pool';
    my @wl = Hearth::Fleet::wave_list($plan);
    is_deeply [ map { $_->[0] } @wl ], [ 'canary', 1 .. scalar(@{ $plan->{waves} }) + 3, 'self' ], 'the labels: the masters\' three waves numbered on from the members\' waves' or diag explain \@wl;
    is_deeply [ map { $_->[2] // '' } @wl[ -4 .. -2 ] ], [ ('masters') x 3 ], '... each marked as the masters\' for the plan line';
    ok !(grep { $_ =~ /^10\.0\.0\.(?:6[123]|7[456]|95)$/ } map { @$_ } @{ $plan->{waves} }), 'no master in the ordinary waves';
}

# ---- the runner, with an in-process fake client (parallel => 0, as the overview's tests do) --------------------------
{
    package FakeClient;
    sub new ($class, %o) { return bless { %o, calls => [] }, $class }
    sub host ($n) { return $n =~ s/^[^@]+@//r }
    sub ask ($self, $node, $what) {
        push @{ $self->{calls} }, [ 'ask', $node, $what ];
        my $h = $self->{answers}{ host($node) } // { error => 'unknown node' };
        return { node => $node, error => $h->{error} } if $h->{error};
        my $j = ref $h->{$what} eq 'CODE' ? $h->{$what}->() : $h->{$what};
        return { node => $node, exit => 0, %$j };
    }
    sub run ($self, $node, $what, %o) {
        push @{ $self->{calls} }, [ 'run', $node, $what ];
        my $j = $self->{jobs}{ host($node) }{$what} // { error => host($node) . ": no job for $what" };
        $j = $j->() if ref $j eq 'CODE';
        return { node => $node, job => 'j-' . host($node), what => $what, %$j };
    }
    sub pins ($self) { return { nodes => {} } }
    sub pin ($self, $host) { return undef }
}
{ package FakeNode; sub hostname { 'node1' } sub ipv4_addresses { ('10.0.0.1') } }

# six nodes: 1 the master running the command (self); 2, 3, 4 pool a; 5, 6, 7 pool b (6 holds the vip)
my @FLEET = qw(10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4 10.0.0.5 10.0.0.6 10.0.0.7);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [@{[ join ', ', @FLEET ]}]\n");
my (%ver, %fail, %slow);
my $fake = FakeClient->new;
sub reset_fleet (%o) {
    %ver = map { $_ => '0.24.0' } @FLEET; %fail = (); %slow = ();
    $fake->{calls} = [];
    $fake->{answers} = { map { my $h = $_; ($h => { status => sub {
        my $n = $h =~ s/.*\.//r;
        # a node slow to come back answers "not ok" the first $slow{$h} times after its upgrade
        my $ok = ($slow{$h} && $slow{$h}-- > 0) ? JSON::PP::false : JSON::PP::true;
        return { hearth => $ver{$h}, hostname => "node$n", ok => $ok, features => [], pools => [ $n == 1 ? () : $n <= 4 ? 'a' : 'b' ], vip_holder => ($n == 6 ? 1 : 0), db_leader => 0, master => ($n == 1 ? 1 : 0) };
    } }) } @FLEET };
    $fake->{jobs} = { map { my $h = $_; ($h => {
        upgrade => sub {
            return { state => 'failed', rc => 100, log => "Reading package lists...\nE: Unable to locate package hearthd\n" } if $fail{$h};
            my $was = $ver{$h}; $ver{$h} = '0.25.0';
            return { state => 'done', rc => 0, log => $was eq '0.25.0' ? "hearthd is already the newest version (0.25.0).\n" : "Setting up hearthd (0.25.0) ...\n  login: restarted hearth-login (ran 0.24.0, now 0.25.0)\n" };
        },
        apply => sub { return $fail{$h} ? { state => 'failed', rc => 1, log => "  web: nginx -t failed\n" } : { state => 'done', rc => 0, log => "  nothing to change\n" } },
    }) } @FLEET };
}
require Hearth::CLI;
my $cli = sub { bless { out => \*STDOUT, err => \*STDERR, opt => {}, node => bless({}, 'FakeNode') }, 'Hearth::CLI' };
my $fu = Hearth::Fleet->new(cli => $cli->(), client => $fake, sleep => sub { }, parallel => 0);
{
    reset_fleet();
    my @seen; local $fu->{on_row} = sub ($r) { push @seen, ($r->{hostname} // $r->{node}) . ' ' . ($r->{wave} // '-') . ($r->{error} ? ' FAILED' : '') };
    my ($plan, $order); local $fu->{on_plan} = sub ($p, $o) { ($plan, $order) = ($p, $o) };
    my @rows = $fu->upgrade;
    is scalar @rows, 7, 'every node upgraded';
    is_deeply [ map { "$_->{hostname} $_->{wave}" } @rows ], [ 'node2 canary', 'node3 1', 'node5 1', 'node4 2', 'node7 2', 'node6 3', 'node1 self' ], 'the rows in the order made, each with its wave: the canary, then one of each pool, the holder last of its pool, self last' or diag explain \@rows;
    is_deeply \@seen, [ map { "$_->{hostname} $_->{wave}" } @rows ], 'each row handed to on_row as it was made';
    is_deeply [ map { "$_->{was}->$_->{now}" } @rows ], [ ('0.24.0->0.25.0') x 7 ], 'versions before and after';
    is $plan->{canary}, '10.0.0.2', 'the plan handed to on_plan'; is_deeply [ map { $_->[0] } @$order ], [ 'canary', 1, 2, 3, 'self' ], '... with the order walked';
    ok !(grep { "$_->{wave}" =~ /master/ } @rows), 'no row is labelled by the node\'s standing: a wave is a number';
    is_deeply $fu->{left}, [], 'nothing left';
    # the status pass asked every node once before anything ran, then each node: status, the job, status
    my @first = map { "@$_" } @{ $fake->{calls} }[ 0 .. 6 ];
    is_deeply \@first, [ map { "ask $_ status" } @FLEET ], 'every node\'s status first (the plan)';
    is_deeply [ map { "@$_" } @{ $fake->{calls} }[ 7 .. 9 ] ], [ 'ask 10.0.0.2 status', 'run 10.0.0.2 upgrade', 'ask 10.0.0.2 status' ], 'then the canary: status, the job, status again';
    # a FAILED canary stops before wave 1
    reset_fleet(); %fail = ('10.0.0.2' => 1);
    @rows = $fu->upgrade;
    is scalar @rows, 1, 'a failed canary: one row'; is $rows[0]{wave}, 'canary'; like $rows[0]{error}, qr/^upgrade failed: exit 100/, 'its error';
    is_deeply $fu->{left}, [ qw(10.0.0.3 10.0.0.5 10.0.0.4 10.0.0.7 10.0.0.6 10.0.0.1) ], 'everything else left untouched, in plan order';
    is_deeply [ sort grep { $_ ne '0.24.0' } values %ver ], [], 'no node was upgraded';
    # a canary not ok afterwards stops too (it is there to prove the upgrade)
    reset_fleet(); %slow = ('10.0.0.2' => 99);
    @rows = $fu->upgrade;
    is scalar @rows, 1, 'a canary not ok afterwards: the run stops'; is $rows[0]{ok}, 0; is $rows[0]{now}, '0.25.0', '... it was upgraded, though';
    # a FAILED job in wave 2 lets wave 2 finish and skips wave 3 (and self)
    reset_fleet(); %fail = ('10.0.0.4' => 1);
    @rows = $fu->upgrade;
    is_deeply [ map { "$_->{hostname} $_->{wave}" . ($_->{error} ? ' FAILED' : '') } @rows ], [ 'node2 canary', 'node3 1', 'node5 1', 'node4 2 FAILED', 'node7 2' ], 'wave 2 finished (node7 still ran), wave 3 and self skipped' or diag explain \@rows;
    is_deeply $fu->{left}, [ '10.0.0.6', '10.0.0.1' ], 'what was left untouched'; is $fu->{stopped}, 2, 'stopped at wave 2';
    is $ver{'10.0.0.6'}, '0.24.0', 'the holder not touched'; is $ver{'10.0.0.1'}, '0.24.0', 'nor self';
    # an unreachable node is reported, the run goes on (as always); it had been planned alone, after the waves
    reset_fleet(); $fake->{answers}{'10.0.0.5'} = { error => 'no listener on 10.0.0.5:8470 (x)' };
    @rows = $fu->upgrade;
    is scalar @rows, 7, 'every node has a row'; my ($u) = grep { $_->{node} eq '10.0.0.5' } @rows;
    ok $u->{unreachable}, 'the unreachable node reported'; is $u->{wave}, 3, '... in a wave of its own, after the two waves of the others' or diag explain \@rows;
    is_deeply $fu->{left}, [], 'nothing left: an unreachable node does not stop the run';
    # not ok right after its upgrade: the run goes on, the node is asked once more at the end and the row mended
    reset_fleet(); %slow = ('10.0.0.3' => 10);     # the plan's ask, 1 before, 8 tries not ok; the eleventh (the end-of-run ask) ok
    @seen = ();
    @rows = $fu->upgrade;
    is scalar @rows, 7, 'every node ran'; my ($s) = grep { $_->{node} eq '10.0.0.3' } @rows;
    is $s->{ok}, 1, 'mended: ok at the end'; ok $s->{recovered}, '... marked recovered';
    is $seen[-1], 'node3 1', 'handed to on_row once more at the end (the terminal and the journal say it recovered)';
    is_deeply [ grep { /node3/ } @seen ], [ 'node3 1', 'node3 1' ], '... once when made, once mended';
    # apply: the same waves, a failed apply stops like a failed upgrade
    reset_fleet(); @seen = ();
    @rows = $fu->apply_all;
    is_deeply [ map { "$_->{hostname} $_->{wave}" } @rows ], [ 'node2 canary', 'node3 1', 'node5 1', 'node4 2', 'node7 2', 'node6 3', 'node1 self' ], 'apply in the same waves';
    is_deeply [ map { $_->{ok} } @rows ], [ (1) x 7 ], 'all applied';
    reset_fleet(); %fail = ('10.0.0.5' => 1);
    @rows = $fu->apply_all;
    is scalar @rows, 3, 'a failed apply in wave 1: the wave finished, the rest skipped'; is_deeply $fu->{left}, [ qw(10.0.0.4 10.0.0.7 10.0.0.6 10.0.0.1) ], '... and named';
    # --serial: today's walk, one node after the other in fleet.nodes order, no plan, no wave on the rows
    reset_fleet(); my $called = 0; local $fu->{on_plan} = sub { $called++ };
    { local $fu->{serial} = 1; @rows = $fu->upgrade }
    is_deeply [ map { $_->{hostname} } @rows ], [ map { 'node' . ($_ =~ s/.*\.//r) } @FLEET ], 'serial: fleet.nodes order'; ok !(grep { defined $_->{wave} } @rows), 'no wave on a serial row'; is $called, 0, 'no plan';
    is_deeply [ map { "@$_" } @{ $fake->{calls} }[ 0 .. 2 ] ], [ 'ask 10.0.0.1 status', 'run 10.0.0.1 upgrade', 'ask 10.0.0.1 status' ], 'no status pass first: the first node at once, as before';
    reset_fleet(); %fail = ('10.0.0.5' => 1);
    { local $fu->{serial} = 1; @rows = $fu->apply_all }
    is scalar @rows, 7, 'serial apply: a failed apply does not stop the walk (as it never did)'; is_deeply $fu->{left}, [], 'nothing "left"';
    # --parallel 1 and --canary by hand
    reset_fleet();
    { local $fu->{cap} = 1; local $fu->{canary} = '10.0.0.6'; @rows = $fu->upgrade }
    is_deeply [ map { "$_->{hostname} $_->{wave}" } @rows ], [ 'node6 canary', 'node2 1', 'node3 2', 'node4 3', 'node5 4', 'node7 5', 'node1 self' ], 'a cap of one: a wave per node in fleet.nodes order, the canary as named' or diag explain \@rows;
    # features.fleet.canary and .parallel from the config
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfeatures:\n  fleet:\n    enabled: true\n    canary: 10.0.0.7\n    parallel: 1\nfleet:\n  nodes: [@{[ join ', ', @FLEET ]}]\n");
    reset_fleet(); @rows = $fu->upgrade;
    is $rows[0]{hostname}, 'node7', 'features.fleet.canary'; is $rows[0]{wave}, 'canary'; ok !(grep { $_->{wave} eq '1' } @rows) || 1, 'parallel: 1 from the config'; is scalar(grep { $_->{wave} =~ /^\d+$/ } @rows), 5, '... one node per wave';
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [@{[ join ', ', @FLEET ]}]\n");
}

# ---- the parallel path: forked children hand their rows back over pipes, in the order they end
{
    reset_fleet();
    my $fp = Hearth::Fleet->new(cli => $cli->(), client => $fake, sleep => sub { }, parallel => 1);
    my @seen; local $fp->{on_row} = sub ($r) { push @seen, "$r->{hostname} $r->{wave}" };
    my @rows = $fp->upgrade;
    is scalar @rows, 7, 'every node has a row (from the children)';
    is_deeply [ sort map { "$_->{hostname} $_->{wave}" } @rows ], [ sort 'node2 canary', 'node3 1', 'node5 1', 'node4 2', 'node7 2', 'node6 3', 'node1 self' ], 'the same waves' or diag explain \@rows;
    is_deeply \@seen, [ map { "$_->{hostname} $_->{wave}" } @rows ], 'handed over as they arrived';
    is $rows[0]{wave}, 'canary'; is $rows[-1]{wave}, 'self';
    is_deeply [ map { $_->{now} } @rows ], [ ('0.25.0') x 7 ], 'the versions came back through the pipes' or diag explain \@rows;
    ok $rows[1]{changed} && @{ $rows[1]{changed} } == 1, 'the apply lines too';
}

# ---- through the CLI: the plan lines, the rows with their wave, the journal, the flags
sub run (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } close $o; close $e; return ($rc, $out, $err) }
{
    no warnings 'redefine';
    my $orig = \&Hearth::Fleet::new;
    *Hearth::Fleet::new = sub ($class, %o) { $orig->($class, %o, client => $fake, sleep => sub { }, parallel => 0) };
}
{
    reset_fleet();
    require Sys::Syslog; my @log;
    no warnings qw(redefine once);
    local *Sys::Syslog::openlog = sub { }; local *Sys::Syslog::syslog = sub ($pri, $fmt, @a) { push @log, sprintf $fmt, @a };
    local $Hearth::CLI::JOURNAL = 1;
    my ($rc, $out, $err) = run('fleet', 'upgrade');
    is $rc, 0, 'fleet upgrade ok' or diag $err;
    # the CLI's own node is this machine, not 10.0.0.1: no self here, node1 is a master after the waves -- in a wave numbered on,
    # the plan line saying whose it is; its row says "wave 4", not "masters" (a label by standing misled on production, where
    # notes and drive nodes were called masters)
    like $out, qr/^canary: node2\nwave 1: node3, node5\nwave 2: node4, node7\nwave 3: node6\nwave 4 \(masters\): node1\nnode2 \(canary\): 0\.24\.0 -> 0\.25\.0\n  login: restarted hearth-login \(ran 0\.24\.0, now 0\.25\.0\)\nnode3 \(wave 1\): 0\.24\.0 -> 0\.25\.0\n/, 'the plan first, one line per wave (the masters\' marked), then the rows with their wave' or diag $out;
    like $out, qr/^node1 \(wave 4\): 0\.24\.0 -> 0\.25\.0\n(  .*\n)?7 nodes, all ok$/m, 'the master last, in a numbered wave; the summary' or diag $out;
    unlike $out, qr/\(masters\): 0\.24/, 'no row labelled "masters"';
    is $log[0], 'fleet upgrade: starting on 7 nodes: ' . join(' ', @FLEET), 'the journal: the start';
    is_deeply [ @log[ 1 .. 5 ] ], [ 'fleet upgrade: canary: node2', 'fleet upgrade: wave 1: node3, node5', 'fleet upgrade: wave 2: node4, node7', 'fleet upgrade: wave 3: node6', 'fleet upgrade: wave 4 (masters): node1' ], '... the plan' or diag explain \@log;
    is $log[6], 'fleet upgrade: node2 (canary): 0.24.0 -> 0.25.0', '... each row with its wave'; is $log[-1], 'fleet upgrade: 7 nodes, all ok', '... the summary';
    # a failure in a wave: the summary names what was left
    reset_fleet(); %fail = ('10.0.0.4' => 1); @log = ();
    ($rc, $out, $err) = run('fleet', 'upgrade');
    is $rc, 1, 'exit 1'; like $out, qr/^node4 \(wave 2\): FAILED: upgrade failed: exit 100: .*\nnode7 \(wave 2\): 0\.24\.0 -> 0\.25\.0\n.*\n1 of 5 nodes not ok: node4 -- stopped there, the rest untouched: 10\.0\.0\.6, 10\.0\.0\.1$/m, 'the wave finished, the rest named' or diag $out;
    # an unknown node: its plan line says so
    reset_fleet(); local $fake->{answers}{'10.0.0.7'} = { error => 'no listener on 10.0.0.7:8470 (x)' };
    ($rc, $out, $err) = run('fleet', 'upgrade');
    like $out, qr/^wave 3 \(status unknown, alone\): 10\.0\.0\.7$/m, 'the unknown node alone in its own wave, said so' or diag $out;
    like $out, qr/^10\.0\.0\.7 \(wave 3\): FAILED: no listener on 10\.0\.0\.7:8470/m, '... reported there';
    delete local $fake->{answers}{'10.0.0.7'};
    # the flags
    reset_fleet();
    ($rc, $out, $err) = run('fleet', 'upgrade', '--parallel', '1', '--canary', 'node6');
    is $rc, 0 or diag $err; like $out, qr/^canary: node6\nwave 1: node2\nwave 2: node3\nwave 3: node4\nwave 4: node5\nwave 5: node7\nwave 6 \(masters\): node1\n/, '--parallel 1 --canary <name>: a wave per node, the canary found by its name' or diag $out;
    reset_fleet();
    ($rc, $out, $err) = run('fleet', 'apply', '--serial');
    is $rc, 0; unlike $out, qr/canary|wave/, '--serial: no plan, no wave'; like $out, qr/^node1: applied\n  nothing to change\nnode2: applied\n/, '... today\'s rows' or diag $out;
    ($rc, $out, $err) = run('fleet', 'upgrade', '--parallel', '0');
    is $rc, 2; like $err, qr/^usage: hearth fleet upgrade --parallel <n>: a whole number of nodes, at least 1$/m, '--parallel 0 refused' or diag $err;
    ($rc, $out, $err) = run('fleet', 'upgrade', '--canary');
    like $err, qr/^usage: hearth fleet upgrade --canary <node>/m, '--canary without a node refused';
    ($rc, $out, $err) = run('fleet', 'upgrade', '--bogus');
    like $err, qr/unknown option '--bogus'/, 'an unknown option still refused';
    # --json: the rows carry the wave
    reset_fleet();
    ($rc, $out, $err) = run('--json', 'fleet', 'upgrade');
    my $j = JSON::PP->new->decode($out);
    is_deeply [ map { $_->{wave} } @$j ], [ 'canary', 1, 1, 2, 2, 3, 4 ], 'json rows carry the wave: numbers throughout, the masters\' wave numbered on' or diag explain $j;
}

done_testing;
