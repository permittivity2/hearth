# hearth fleet status|doctor: every node over ssh (a fake one here), one table.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Util qw(spew_atomic);
use Hearth::Fleet;

my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.5, ops\@10.0.0.6, root\@10.0.0.7]\n");
spew_atomic("$d/features/web.yml", "name: web\nsummary: w\nunits: [nginx.service]\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1; $ENV{HEARTH_FLEET_DIR} = "$d/fleet";

{ package FakeNode; sub hostname { 'ct' } }
my @cmds;
my %answer = (
    '10.0.0.5'     => [ 0, '{"hearth":"0.14.0","hostname":"node5","ok":true,"features":[{"name":"web","enabled":true,"problem":false},{"name":"db","enabled":true,"problem":false}],"warnings":[]}' ],
    'ops@10.0.0.6' => [ 1, '{"hearth":"0.13.0","hostname":"node6","ok":false,"features":[{"name":"mail","enabled":true,"problem":true}],"warnings":["mail: postfix.service inactive"]}' ],
    'root@10.0.0.7' => [ 255, '', 'ssh: connect to host 10.0.0.7 port 22: Connection refused' ],
);
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @cmds, [@cmd]; my ($node) = grep { exists $answer{$_} } @cmd; my $a = $answer{$node} // [ 255, '', 'unknown node' ]; return ($a->[0], $a->[1], $a->[2] // '') };
require Hearth::CLI;
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {} }, 'Hearth::CLI';
my $fleet = Hearth::Fleet->new(cli => $cli, runner => $runner);
is_deeply [ $fleet->nodes ], [ '10.0.0.5', 'ops@10.0.0.6', 'root@10.0.0.7' ], 'nodes from the config';
my @a = $fleet->status;
is scalar @a, 3, 'one answer per node';
is $a[0]{hostname}, 'node5', 'json parsed'; ok $a[0]{ok}, 'node5 ok';
ok !$a[1]{ok}, 'node6 not ok (hearth exit 1 still carries json)';
like $a[2]{error}, qr/Connection refused/, 'unreachable node reported';
like "@{ $cmds[0] }", qr/^ssh -o BatchMode=yes -o ConnectTimeout=8 10\.0\.0\.5 sudo -n hearth --json status$/, 'ssh as the operator, sudo -n on the node';
like "@{ $cmds[2] }", qr/root\@10\.0\.0\.7 hearth --json status$/, 'no sudo when the ssh user is root';
my @rows = $fleet->status_rows(@a);
is_deeply $rows[0], [ 'node5 (10.0.0.5)', '0.14.0', 'db web', 'ok' ], 'status row' or diag explain \@rows;
like $rows[1][3], qr/^PROBLEM: mail \(1 warning\)$/, 'problem row'; like $rows[2][3], qr/^UNREACHABLE: /, 'unreachable row';

sub run (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } close $o; close $e; return ($rc, $out, $err) }
{
    no warnings 'redefine';
    my $orig = \&Hearth::Fleet::new;
    *Hearth::Fleet::new = sub ($class, %o) { $orig->($class, %o, runner => $runner) };
}
my ($rc, $out, $err) = run('fleet');
is $rc, 1, 'fleet status exits 1 when a node is not ok' or diag $err;
like $out, qr/^NODE\s+HEARTH\s+ENABLED\s+STATE$/m, 'table header'; like $out, qr/^node5 \(10\.0\.0\.5\)\s+0\.14\.0\s+db web\s+ok$/m, 'node5 row'; like $out, qr/node6: mail: postfix\.service inactive/, 'warnings listed under the node';
like $out, qr/^2 of 3 nodes not ok$/m, 'summary';
($rc, $out, $err) = run('fleet', 'status', '10.0.0.5');
is $rc, 0, 'a chosen node only'; like $out, qr/^1 node, all ok$/m, 'summary for one node';
%answer = ('10.0.0.5' => [ 0, '{"hostname":"node5","healthy":true,"problems":[],"ok":[]}' ], 'ops@10.0.0.6' => [ 1, '{"hostname":"node6","healthy":false,"problems":["mail: postfix.service inactive"],"ok":[]}' ], 'root@10.0.0.7' => [ 255, '', 'down' ]);
($rc, $out, $err) = run('fleet', 'doctor');
is $rc, 1, 'fleet doctor exits 1'; like $out, qr/^node5: healthy$/m, 'healthy node'; like $out, qr/^node6: 1 problem\n  BAD  mail: postfix\.service inactive$/m, 'problem listed'; like $out, qr/^root\@10\.0\.0\.7: UNREACHABLE: down$/m, 'unreachable';
($rc, $out, $err) = run('--json', 'fleet', 'doctor', '10.0.0.5');
like $out, qr/"healthy" : true/, 'json passthrough';
($rc, $out, $err) = run('fleet', 'nonsense');
is $rc, 2, 'usage error';
spew_atomic("$d/hearth.conf", "base_domain: home.test\n");
($rc, $out, $err) = run('fleet');
is $rc, 1, 'no nodes configured'; like $err, qr/no nodes listed/, 'says so';

# ---- fleet.user and the fleet key: root-only, hearth's own known_hosts, used by whoever can read it
{
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.5, root\@10.0.0.7]\n  user: ops\n");
    my $cfgu = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $fu = Hearth::Fleet->new(cli => bless({ out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfgu, node => bless({}, 'FakeNode') }, 'Hearth::CLI'), runner => $runner);
    is $fu->target('10.0.0.5'), 'ops@10.0.0.5', 'fleet.user prefixes a bare node'; is $fu->target('root@10.0.0.7'), 'root@10.0.0.7', 'an explicit user wins';
    ok !-e $fu->key_file, 'no key yet'; like "@{[ $fu->ssh_opts ]}", qr/^-o BatchMode=yes -o ConnectTimeout=8$/, 'without a key: plain ssh options';
    @cmds = (); %answer = ('ops@10.0.0.5' => [ 0, '{"hostname":"node5","ok":true,"features":[]}' ], 'root@10.0.0.7' => [ 0, '{"hostname":"node7","ok":true,"features":[]}' ]);
    my @a = $fu->status;
    like "@{ $cmds[0] }", qr/^ssh -o BatchMode=yes -o ConnectTimeout=8 ops\@10\.0\.0\.5 sudo -n hearth --json status$/, 'ssh as fleet.user with sudo -n';
    like "@{ $cmds[1] }", qr/root\@10\.0\.0\.7 hearth --json status$/, 'root: no sudo';
    # the key
    my $keygen = 0;
    my $saved = $runner;
    $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; if ($cmd[0] eq 'ssh-keygen') { $keygen++; my ($f) = map { $cmd[$_ + 1] } grep { $cmd[$_] eq '-f' } 0 .. $#cmd; spew_atomic($f, "PRIVATE\n", 0600); spew_atomic("$f.pub", "ssh-ed25519 AAAAfake hearth-fleet\@ct\n"); push @cmds, [@cmd]; return (0, '', '') } return $saved->(@cmd) };
    $fu->{runner} = $runner;
    is $fu->ensure_key, 'ssh-ed25519 AAAAfake hearth-fleet@ct', 'key made, public half returned';
    is $keygen, 1, 'ssh-keygen ran once'; is((stat "$d/fleet")[2] & 0777, 0700, 'fleet dir is root-only'); is((stat $fu->key_file)[2] & 0777, 0600, 'key is 0600');
    like "@{ $cmds[-1] }", qr/^ssh-keygen -q -t ed25519 -N  -C hearth-fleet\@ct -f \Q$d\E\/fleet\/id_ed25519$/, 'the ssh-keygen command' or diag "@{ $cmds[-1] }";
    is $fu->ensure_key, 'ssh-ed25519 AAAAfake hearth-fleet@ct', 'second call: reuses it'; is $keygen, 1, 'no second ssh-keygen';
    like "@{[ $fu->ssh_opts ]}", qr/^-o BatchMode=yes -o ConnectTimeout=8 -i \Q$d\E\/fleet\/id_ed25519 -o IdentitiesOnly=yes -o UserKnownHostsFile=\Q$d\E\/fleet\/known_hosts -o StrictHostKeyChecking=accept-new$/, 'with a readable key: it and hearth\x27s known_hosts are used';
    @cmds = (); $fu->status;
    like "@{ $cmds[0] }", qr/-i \Q$d\E\/fleet\/id_ed25519 .* ops\@10\.0\.0\.5 sudo -n hearth --json status$/, 'the key on the ssh command line';
    # the verb
    {
        no warnings 'redefine';
        my $orig = \&Hearth::Fleet::new;
        *Hearth::Fleet::new = sub ($class, %o) { $orig->($class, %o, runner => $runner) };
        my ($rc, $out, $err) = run('fleet', 'key');
        is $rc, 0, 'fleet key ok' or diag $err; like $out, qr/the fleet key is \Q$d\E\/fleet\/id_ed25519 \(root only\); its public half:\n\n  ssh-ed25519 AAAAfake hearth-fleet\@ct\n\nAppend that line to ~ops\/\.ssh\/authorized_keys on every node in fleet\.nodes/, 'fleet key output' or diag $out;
        ($rc, $out, $err) = run('fleet', 'key', 'extra');
        is $rc, 2, 'fleet key takes no arguments';
    }
    $runner = $saved;
}

done_testing;
