# One hearth (docs/fleet.md "One hearth"): `hearth <feature> <verb>` on a node where the feature is off runs on a node of
# fleet.nodes that has it -- the one holding the feature's vip first -- its output and exit code passed through; the
# node -> features map kept 60 s; `hearth fleet exec <node> <verb>`. A fake client stands in for the listeners.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use JSON::PP ();
use Time::HiRes ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Fleet;
use Hearth::CLI;

my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d etc state fleet);
my $T = JSON::PP::true; my $F = JSON::PP::false;
sub conf ($nodes) { spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n" . ($nodes ? "fleet:\n  nodes: [$nodes]\n" : '')) }
conf('10.0.0.5, 10.0.0.6, 10.0.0.7');
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$FindBin::Bin/../features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_FLEET_DIR} = "$d/fleet"; $ENV{HEARTH_FLEET_STATE} = "$d/fleetstate"; $ENV{HEARTH_FLEET_FEATURES} = "$d/state/fleet-features.json";
delete $ENV{HEARTH_FLEET_INSIDE};

my %status = (
    '10.0.0.5' => { hostname => 'node5', features => [ { name => 'web', enabled => $T }, { name => 'mail', enabled => $F } ], vips => [] },
    '10.0.0.6' => { hostname => 'node6', features => [ { name => 'mail', enabled => $T }, { name => 'db', enabled => $T } ], vips => [ { feature => 'mail', address => '10.0.0.140', held => $F } ] },
    '10.0.0.7' => { hostname => 'node7', features => [ { name => 'mail', enabled => $T } ], vips => [ { feature => 'mail', address => '10.0.0.140', held => $T } ] },
);
{
    package FakeClient;
    sub new ($class, %o) { return bless { calls => [], verbs => [], %o }, $class }
    sub ask ($self, $node, $what) {
        push @{ $self->{calls} }, "$node $what";
        Time::HiRes::sleep(0.7) if $self->{slow};     # the real child's fetch takes a while (the last case)
        return { node => $node, error => "no listener on $node:8470" } if $self->{down}{$node};
        return { node => $node, exit => 0, text => '{}', %{ $status{$node} } };
    }
    sub verb ($self, $node, $argv, %o) {
        push @{ $self->{verbs} }, [ $node, $argv ];
        die "no listener on $node:8470\n" if $self->{down}{$node};
        die "$node: $argv->[0] is not enabled on " . ($status{$node}{hostname} // $node) . "\n" if $self->{not_here}{$node};     # the listener's 409
        die "$node: refused: 'apply' is not run through the listener\n" if $argv->[0] eq 'apply';
        return { node => $node, rc => 3, out => "quota ok\n", err => "a warning\n" } if "@$argv" =~ /quota/;
        return { node => $node, rc => 0, out => "ran @$argv\n", err => '' };
    }
    sub pin ($self, $host) { return undef }
}
our $inline = 1;
my $fake = FakeClient->new;
our $inline = 1;
{
    no warnings 'redefine';
    my $orig = \&Hearth::Fleet::new;
    *Hearth::Fleet::new = sub ($class, %o) { $orig->($class, %o, client => $fake, parallel => 0, inline_refresh => $main::inline) };   # the refresh behind a command, done at once here (the real child: the last case)
}
sub run (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } close $o; close $e; return ($rc, $out, $err) }
sub calls () { return scalar @{ $fake->{calls} } }

# ---- a verb of a feature that is off here goes to the node that has it, the vip holder first
my ($rc, $out, $err) = run('mail', 'quota', 'x@example.com', '5G');
is $rc, 3, 'the exit code is the node\'s';
is $out, "quota ok\n", 'its stdout, unchanged';
is $err, "hearth: mail is not enabled here; running on node7\na warning\n", 'one line first, then its stderr, unchanged: node7 holds the mail vip, node6 does not';
is_deeply $fake->{verbs}, [ [ '10.0.0.7', [ 'mail', 'quota', 'x@example.com', '5G' ] ] ], 'the argv went whole, to the holder';
is_deeply [ sort @{ $fake->{calls} } ], [ map { "$_ status" } qw(10.0.0.5 10.0.0.6 10.0.0.7) ], 'every node asked its status once';
ok -f "$d/state/fleet-features.json", 'the map is kept';
is((stat "$d/state/fleet-features.json")[2] & 07777, 0600, 'root\'s file');

# the global options go along, after the feature word
$fake->{verbs} = [];
($rc, $out, $err) = run('--json', 'mail', 'list', '--type', 'x');
is_deeply $fake->{verbs}[0][1], [ 'mail', '--json', 'list', '--type', 'x' ], '--json is carried, the verb\'s own options too';
is calls(), 3, 'the second command asked nothing: the map is kept for 60 s';
is $rc, 0; is $out, "ran mail --json list --type x\n";

# the map ages: older than 60 s it still serves the command (asking 30 nodes takes seconds), and is fetched again behind it
sub map_file () { return JSON::PP->new->decode(slurp("$d/state/fleet-features.json")) }
sub age_map ($by, $edit = undef) { my $j = map_file(); $j->{at} -= $by; $edit->($j) if $edit; spew_atomic("$d/state/fleet-features.json", JSON::PP->new->encode($j)) }
{
    age_map(61, sub ($j) { $_->{vips}[0]{held} = ($_->{node} eq '10.0.0.6' ? $T : $F) for @{ $j->{nodes} } });   # the old map says node6 holds the vip
    $fake->{verbs} = [];
    run('mail', 'list');
    is $fake->{verbs}[0][0], '10.0.0.6', 'a map older than 60 s still decides: the command went where it said';
    is calls(), 6, 'and the fleet was asked again (behind the command; at once in this test)';
    ok time - map_file()->{at} < 5, 'the map is fresh now'; is((grep { $_->{node} eq '10.0.0.7' && $_->{vips}[0]{held} } @{ map_file()->{nodes} }), 1, 'and says node7');
    # older than a day: fetched first, the command goes by the fresh one
    age_map(86401, sub ($j) { $_->{vips}[0]{held} = ($_->{node} eq '10.0.0.6' ? $T : $F) for @{ $j->{nodes} } });
    $fake->{verbs} = [];
    run('mail', 'list');
    is $fake->{verbs}[0][0], '10.0.0.7', 'a map older than a day is fetched before the command runs'; is calls(), 9;
    # a kept map with no node in it is not worth going by either
    age_map(61, sub ($j) { $j->{nodes} = [] });
    run('mail', 'list'); is $fake->{verbs}[-1][0], '10.0.0.7'; is calls(), 12, 'an empty old map: asked first';
}
# no vip held anywhere: the first node that has it
{
    local $status{'10.0.0.7'}{vips}[0]{held} = $F;
    unlink "$d/state/fleet-features.json"; $fake->{verbs} = [];
    run('mail', 'list');
    is $fake->{verbs}[0][0], '10.0.0.6', 'no holder visible: the first node that has the feature';
}
# ---- the map was wrong about the node (used up to a day old): the fleet is asked afresh and the verb runs where it says now
{
    # the listener answered 409: the feature left that node
    age_map(10, sub ($j) { $j->{nodes} = [ { node => '10.0.0.5', name => 'node5', features => ['mail'], vips => [] } ] });
    local $fake->{not_here} = { '10.0.0.5' => 1 };
    $fake->{verbs} = []; my $before = calls();
    ($rc, $out, $err) = run('mail', 'list');
    is $rc, 0, 'ran in the end'; is $out, "ran mail list\n";
    is $err, "hearth: mail is not enabled here; running on node5\nhearth: node5 could not run it (10.0.0.5: mail is not enabled on node5); running on node7\n", 'says what happened, then where it ran';
    is_deeply [ map { $_->[0] } @{ $fake->{verbs} } ], [ '10.0.0.5', '10.0.0.7' ], 'tried the node the map named, then the one the fresh map names';
    is calls() - $before, 3, 'the fleet asked once more';
    # the node is away: the same
    age_map(10, sub ($j) { $j->{nodes} = [ { node => '10.0.0.6', name => 'node6', features => ['mail'], vips => [ { feature => 'mail', held => 1 } ] } ] });
    local $fake->{down} = { '10.0.0.6' => 1 };
    $fake->{verbs} = [];
    ($rc, $out, $err) = run('mail', 'list');
    is $rc, 0; like $err, qr/^hearth: node6 could not run it \(no listener on 10\.0\.0\.6:8470\); running on node7$/m, 'an unreachable node: the next one';
    # the fresh map names the same node, or none: the failure stands, exit 1, and the map is dropped
    local $fake->{down} = { '10.0.0.6' => 1, '10.0.0.7' => 1 };     # status still answers (ask), verbs do not
    age_map(10, sub ($j) { $j->{nodes} = [ { node => '10.0.0.7', name => 'node7', features => ['mail'], vips => [ { feature => 'mail', held => 1 } ] } ] });
    ($rc, $out, $err) = run('mail', 'list');
    is $rc, 1, 'nowhere else to go: exit 1'; like $err, qr/^hearth: no listener on 10\.0\.0\.7:8470$/m, 'the reason';
    ok !-e "$d/state/fleet-features.json", 'the map is dropped: the next command asks afresh';
}
# a feature without a vip
unlink "$d/state/fleet-features.json"; $fake->{verbs} = [];
($rc, $out, $err) = run('db', 'status');
like $err, qr/^hearth: db is not enabled here; running on node6$/m, 'a feature with no vip: the node that has it';

# ---- nobody has it: exit 2, and the map is asked again once before saying so
my $before = calls();
($rc, $out, $err) = run('drive', 'list');
is $rc, 2, 'no node has it: exit 2'; is $err, "hearth: no node in the fleet runs drive\n", 'the line'; is $out, '';
is calls() - $before, 0, 'the map was fresh (made moments ago): not asked again just for a miss';
{
    my $j = JSON::PP->new->decode(slurp("$d/state/fleet-features.json")); $j->{at} -= 30;
    spew_atomic("$d/state/fleet-features.json", JSON::PP->new->encode($j));
    $before = calls();
    run('drive', 'list');
    is calls() - $before, 3, 'a miss on a map older than 5 s is asked again (the feature may have been enabled a moment ago)';
}
# some nodes silent
{
    local $fake->{down} = { '10.0.0.6' => 1 };
    unlink "$d/state/fleet-features.json";
    ($rc, $out, $err) = run('drive', 'list');
    is $rc, 2; like $err, qr/^hearth: no node in the fleet runs drive \(1 node did not answer: hearth fleet status\)$/, 'says that one did not answer';
}
# nobody answers
{
    local $fake->{down} = { map { $_ => 1 } qw(10.0.0.5 10.0.0.6 10.0.0.7) };
    unlink "$d/state/fleet-features.json";
    ($rc, $out, $err) = run('mail', 'list');
    is $rc, 1; like $err, qr/^hearth: no node of the fleet answered, so none can run mail: no listener on 10\.0\.0\.5:8470 \(and 2 more\)$/, 'nothing could be asked: the reason, exit 1';
}

# ---- what stays as it was
unlink "$d/state/fleet-features.json"; $before = calls(); $fake->{verbs} = [];
($rc, $out, $err) = run('mail', 'help');
is $rc, 0; like $out, qr/^usage: hearth mail <verb>/, 'help is local'; is calls(), $before, 'and asks nobody';
{
    local $ENV{HEARTH_FLEET_INSIDE} = 1;
    ($rc, $out, $err) = run('mail', 'quota', 'x');
    is $rc, 1, 'a verb running for a master is never sent on'; like $err, qr/^hearth: mail is not enabled \(sudo hearth enable mail\)$/m;
}
conf('');
($rc, $out, $err) = run('mail', 'quota', 'x');
is $rc, 1, 'no fleet.nodes: today\'s message'; is $err, "hearth: mail is not enabled (sudo hearth enable mail)\n", 'exactly';
is scalar @{ $fake->{verbs} }, 0, 'nothing went anywhere';
conf('10.0.0.5, 10.0.0.6, 10.0.0.7');
($rc, $out, $err) = run('mail', 'nosuchverb');     # the node says what it thinks of it: the verb is not checked here
is $rc, 0, 'the verb is the node\'s to judge';

# ---- hearth fleet exec <node> <verb> ...: whatever is enabled here
$fake->{verbs} = [];
($rc, $out, $err) = run('fleet', 'exec', '10.0.0.5', 'account', 'list');
is $rc, 0; is $out, "ran account list\n"; is $err, '', 'no "running on" line: the node was named';
is_deeply $fake->{verbs}, [ [ '10.0.0.5', [ 'account', 'list' ] ] ];
($rc, $out, $err) = run('--json', 'fleet', 'exec', '10.0.0.6', 'mail', 'quota', 'x@example.com', '1G');
is $rc, 3, 'its exit code'; is $out, "quota ok\n"; is $err, "a warning\n";
is_deeply $fake->{verbs}[-1], [ '10.0.0.6', [ 'mail', '--json', 'quota', 'x@example.com', '1G' ] ], 'options after the first word';
($rc, $out, $err) = run('fleet', 'exec', '10.0.0.6', 'apply');
is $rc, 1, 'a refusal'; is $err, "hearth: 10.0.0.6: refused: 'apply' is not run through the listener\n", 'the node\'s reason';
($rc, $out, $err) = run('fleet', 'exec', '10.0.0.6');
is $rc, 2, 'usage'; like $err, qr/^usage: hearth fleet exec <node> <verb> \[<arg>\.\.\.\]/;
my $nv = scalar @{ $fake->{verbs} };
($rc, $out, $err) = run('--dry-run', 'fleet', 'exec', '10.0.0.6', 'mail', 'list');
is $rc, 0; like $out, qr/^would run on 10\.0\.0\.6: hearth mail list$/m; is scalar @{ $fake->{verbs} }, $nv, 'a dry run sends nothing';

# ---- a node by the name its status gives (the fleet screen's), with or without the domain, any case; an address is never looked up
$fake->{verbs} = [];
($rc, $out, $err) = run('fleet', 'exec', 'node6', 'mail', 'list');
is $rc, 0, 'by name' or diag $err; is $fake->{verbs}[-1][0], '10.0.0.6', 'fleet exec node6: the node the map calls node6';
run('fleet', 'exec', 'NODE7.home.test', 'mail', 'list'); is $fake->{verbs}[-1][0], '10.0.0.7', 'with a domain, any case';
run('fleet', 'exec', '10.0.0.9', 'mail', 'list'); is $fake->{verbs}[-1][0], '10.0.0.9', 'an address goes as given (another suite\'s node, say)';
run('fleet', 'exec', 'elsewhere.example', 'mail', 'list'); is $fake->{verbs}[-1][0], 'elsewhere.example', 'a name the map does not know goes as given (the connect says whether it resolves)';
run('fleet', 'ask', 'node5', 'status'); is $fake->{calls}[-1], '10.0.0.5 status', 'fleet ask by name too';
($rc, $out, $err) = run('--dry-run', 'fleet', 'exec', 'node6', 'mail', 'list'); like $out, qr/^would run on 10\.0\.0\.6: hearth mail list$/m, 'the dry run names the address';

# ---- help and completion name it
($rc, $out, $err) = run('fleet', 'help');
like $out, qr/^  exec <node> <verb> \[<arg>\.\.\.\]\s+run `hearth <verb> <arg>\.\.\.` on that node/m, 'hearth fleet help lists it' or diag $out;
($rc, $out, $err) = run('help');
like $out, qr/^  fleet exec <node> <verb> \[<arg>\.\.\.\]/m, 'hearth help lists it';
like slurp("$FindBin::Bin/../completions/hearth"), qr/fleet\) COMPREPLY=.*dns-challenge exec help/, 'bash completion knows it';

# ---- the real thing: the refresh behind a command is a child of its own; the command does not wait for it
{
    local $inline = 0;
    unlink "$d/state/fleet-features.json"; run('mail', 'list');      # a fresh map
    age_map(61);
    pipe(my $r, my $w) or die "pipe: $!";     # a descriptor the command holds across the fork, as a shell's pipe or an ssh session would
    local $fake->{slow} = 1;                   # the child's fetch takes two seconds
    my $t0 = time; $before = calls();
    run('mail', 'list');
    is calls(), $before, 'the command itself asked nobody';
    close $w;
    my $rin = ''; vec($rin, fileno($r), 1) = 1;
    ok scalar(select(my $rout = $rin, undef, undef, 1.0)), 'the child holds none of the command\'s descriptors: the pipe closed at once (a shell pipe or an ssh session would have waited for the fetch)';
    my $fresh; for (1 .. 100) { my $j = eval { map_file() }; if ($j && $j->{at} >= $t0) { $fresh = 1; last } select undef, undef, undef, 0.1 }
    ok $fresh, 'and the map was fetched again behind it, by a child of its own';
    ok -e "$d/state/fleet-features.json.lock", 'the lock that keeps it to one fetch at a time';
}

done_testing;
