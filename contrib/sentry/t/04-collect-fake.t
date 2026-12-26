# collect.pl end to end on the fixtures: a baseline, a second run with the planted changes, a third identical run
# with an empty diff; the files a run writes; latest/ rotated; the exit codes; the ssh argv is the fixed shape
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use File::Temp qw(tempdir);
use JSON::PP ();
use Sentry::Collect ();

my $dir = tempdir(CLEANUP => 1);
my $sentry = "$dir/sentry";
mkdir $sentry;
open my $fh, '>', "$sentry/suites.yml";
print {$fh} "sentry_dir: $sentry\nsuites:\n  sandbox: { enabled: true, base_domain: example.net, transport: ssh-each, nodes: [me\@192.0.2.51], edges: [], nodes_expected: 3 }\n";
close $fh;
open $fh, '>', "$sentry/allowlist.yml"; print {$fh} "---\n[]\n"; close $fh;
my $collect = "$FindBin::Bin/../collect.pl";
my $fx = "$FindBin::Bin/fixtures";
sub run ($date, $facts) {
    my $out = qx($^X $collect --config $sentry/suites.yml --suite sandbox --date $date --fake-facts $fx/$facts --quiet 2>&1);
    return ($? >> 8, $out);
}
sub json ($path) { open my $f, '<', $path or return undef; local $/; return JSON::PP->new->utf8->decode(<$f>) }

my ($exit, $out) = run('2026-12-24', 'facts-a');
is $exit, 1, 'the first run exits 1 (a baseline is a non-empty diff)';
like $out, qr/baseline \(first collection\)/, '... and says baseline';
my $r1 = "$sentry/runs/2026-12-24/sandbox";
ok -f "$r1/$_", "$_ written" for qw(fleet-security.json nodes/sb-1.json nodes/sb-2.json nodes/sb-3.json suite.json summary.json errors.json diff.json diff.md);
ok -d "$sentry/latest/sandbox/nodes", 'latest/ rotated';
ok -f "$sentry/latest/sandbox/nodes/sb-2.json", '... with the nodes';
ok !-e "$sentry/latest/sandbox/diff.json", '... without the diff';
my $s1 = json("$r1/summary.json");
is $s1->{nodes}{collected}, 3, 'three nodes collected';
is $s1->{nodes}{expected}, 3, 'three expected';
is $s1->{errors}, 0, 'no errors';
my $suite = json("$r1/suite.json");
is $suite->{suite}, 'sandbox', 'suite.json names the suite';
is scalar @{ $suite->{roster} }, 3, 'the roster from the facts';
is_deeply $suite->{data_planes}, [], "no data plane without the fleet overview (the document names nodes, not addresses)";
is_deeply(json("$r1/errors.json"), [], 'errors.json empty');
ok((grep { $_->{kind} eq 'added' && $_->{section} eq 'users' && $_->{key} eq 'me' } @{ json("$r1/diff.json")->{added} }), 'the baseline lists the operator account as added');

($exit, $out) = run('2026-12-25', 'facts-b');
is $exit, 1, 'the second run exits 1 (changes)';
like $out, qr/9 added, 0 removed, 4 changed/, 'the counts on the line';
my $d2 = json("$sentry/runs/2026-12-25/sandbox/diff.json");
ok !$d2->{baseline}, 'not a baseline';
my %added = map { ("$_->{node}|$_->{section}|$_->{key}" => 1) } @{ $d2->{added} };
ok $added{"sb-2|$_"}, "planted: $_" for ('users|mallory', 'keys|mallory SHA256:MALLORYKEY000000000000000000000000000000000', 'timers|totally-fine.timer', 'listeners|tcp:0.0.0.0:4444:nc', 'setuid|/usr/local/bin/sh', 'world_writable|/etc/motd', 'outbound|1.1.1.1:443');
ok((grep { $_->{section} eq 'nft' && $_->{node} eq 'sb-2' } @{ $d2->{changed} }), 'the nft hash change');
my $md = do { local (@ARGV, $/) = ("$sentry/runs/2026-12-25/sandbox/diff.md"); <> };
like $md, qr/## Signs of compromise \(10\)/, 'ten signs of compromise in diff.md (nine added, the nft hash changed)';
like $md, qr/### node sb-2/, 'on sb-2';
like $md, qr/sb-3: section `access` not read/, 'the blind spot';

($exit, $out) = run('2026-12-26', 'facts-b');
is $exit, 0, 'the third run (the same facts) exits 0';
like $out, qr/no change/, '... no change';
ok json("$sentry/runs/2026-12-26/sandbox/diff.json")->{empty}, 'diff.json says empty';

# a hand-made change in a fixture: the diff names it
my $tmpfx = tempdir(CLEANUP => 1);
for my $f (glob("$fx/facts-b/*.json")) { my ($b) = $f =~ m{([^/]+)$}; open my $i, '<', $f; open my $o, '>', "$tmpfx/$b"; local $/; print {$o} scalar <$i> }
my $sb1 = json("$tmpfx/sb-1.json");
push @{ $sb1->{sections}{users}{sudo_members}{sudo} }, 'mallory';
open $fh, '>', "$tmpfx/sb-1.json"; print {$fh} JSON::PP->new->utf8->encode($sb1); close $fh;
my $out4 = qx($^X $collect --config $sentry/suites.yml --suite sandbox --date 2026-12-27 --fake-facts $tmpfx --quiet 2>&1);
is $? >> 8, 1, 'a hand-made change: exit 1';
my $d4 = json("$sentry/runs/2026-12-27/sandbox/diff.json");
is scalar @{ $d4->{added} }, 1, 'exactly one addition';
is $d4->{added}[0]{section}, 'sudo_members', '... in sudo_members';
is $d4->{added}[0]{key}, 'sudo:mallory', '... mallory in sudo';
is $d4->{added}[0]{node}, 'sb-1', '... on sb-1';

# the ssh argv the collector would run: the fixed shape, the target as given, the verb a constant
my @argv = Sentry::Collect::ssh_argv('me@192.0.2.51', $Sentry::Collect::VERB{node_facts});
is_deeply \@argv, ['ssh', '-n', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '--', 'me@192.0.2.51', 'sudo hearth --json security facts'], 'ssh -n BatchMode, the verb as one constant argument';
ok !(grep { /'/ } map { $_->{q} } @Sentry::Collect::PROM), 'no PromQL holds a quote (it travels inside single quotes)';
ok !(grep { !/^sudo hearth / } values %Sentry::Collect::VERB), 'every verb is a hearth read verb under sudo';
ok !(grep { /\b(apply|enable|disable|export|import|forget|ban|unban|exempt add|delete|deprovision|restart|stop)\b/ } values %Sentry::Collect::VERB), 'no write verb in the table';

# a fleet answer's shapes all normalise to one facts document per node
my @e = Sentry::Collect::facts_entries([ { node => '192.0.2.1', hostname => 'a', facts => { os => {} } }, { node => '192.0.2.2', name => 'b.example.com', error => 'no answer' } ]);
is scalar @e, 2, 'a list of entries';
is $e[0]{hostname}, 'a', 'the hostname from the entry';
ok exists $e[0]{os}, 'the facts lifted';
is $e[1]{hostname}, 'b', 'a name shortened to its host';
is $e[1]{error}, 'no answer', 'the error kept';
@e = Sentry::Collect::facts_entries({ nodes => { '192.0.2.3' => { hostname => 'c', users => {} } } });
is $e[0]{node}, '192.0.2.3', 'a hash keyed by address';
is Sentry::Collect::host_of({}, 'me@192.0.2.51'), '192.0.2.51', 'an ssh target as the fallback host loses its user';
my @bans = Sentry::Collect::parse_badips_list("ADDRESS                                  LAST SEEN           BANNED UNTIL        REPORTED BY / RULE\n203.0.113.9                              2026-12-25 23:48:31 2027-01-01 23:48:31 web-a,web-b / nginx-probe\n");
is scalar @bans, 1, 'a ban row parsed';
is $bans[0]{address}, '203.0.113.9', '... the address';
is_deeply $bans[0]{reported_by}, ['web-a', 'web-b'], '... the reporters';
is $bans[0]{rule}, 'nginx-probe', '... the rule';
done_testing;
