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

# ---- fleet upgrade: apt on each node, version before and after; stops at a failing node. fleet apply.
{
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.5, 10.0.0.6]\n  user: ops\n");
    my $cfgu = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my (%ver, %apt_fail);
    %ver = ('ops@10.0.0.5' => '0.24.0', 'ops@10.0.0.6' => '0.24.0');
    my $fr = sub (@cmd) {
        pop @cmd if ref $cmd[-1];
        push @cmds, [@cmd];
        my ($node) = grep { /@/ } @cmd;
        my $last = $cmd[-1];
        if ($last =~ /apt-get .*install hearthd/) {
            return (100, '', "E: Unable to locate package hearthd") if $apt_fail{$node};
            my $was = $ver{$node}; $ver{$node} = '0.25.0';
            return (0, $was eq '0.25.0' ? "hearthd is already the newest version (0.25.0).\n" : "The following packages will be upgraded:\n  hearthd\nSetting up hearthd (0.25.0) ...\n  login: restarted hearth-login (ran 0.24.0, now 0.25.0)\n", '');
        }
        return (0, "  nothing to change\n", '') if $last eq 'sudo -n hearth apply';
        return (0, qq({"hearth":"$ver{$node}","hostname":"host-) . ($node =~ /(\d+)$/)[0] . qq(","ok":true,"features":[]}), '') if $last eq 'status';
        return (255, '', 'unexpected');
    };
    my $fu = Hearth::Fleet->new(cli => bless({ out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfgu, node => bless({}, 'FakeNode') }, 'Hearth::CLI'), runner => $fr);
    $fu->{runner} = $fr;   # the fleet-key block above left Hearth::Fleet::new injecting the other runner
    @cmds = ();
    my @rows = $fu->upgrade;
    is scalar @rows, 2, 'both nodes'; is_deeply [ map { "$_->{was}->$_->{now}" } @rows ], [ '0.24.0->0.25.0', '0.24.0->0.25.0' ], 'versions before and after';
    is_deeply $rows[0]{changed}, [ '  login: restarted hearth-login (ran 0.24.0, now 0.25.0)' ], 'what the upgrade applied';
    like "@{ $cmds[1] }", qr/^ssh -o BatchMode=yes -o ConnectTimeout=8 (?:-i \S+ -o IdentitiesOnly=yes -o UserKnownHostsFile=\S+ -o StrictHostKeyChecking=accept-new )?ops\@10\.0\.0\.5 sudo -n env DEBIAN_FRONTEND=noninteractive sh -c 'apt-get -q update >\/dev\/null && apt-get -q -y install hearthd'$/, 'the apt command, one shell string through sudo -n';
    is scalar(grep { $_->[-1] =~ /apt-get/ } @cmds), 2, 'apt ran on both';
    # a failing node stops the roll-out
    %ver = ('ops@10.0.0.5' => '0.24.0', 'ops@10.0.0.6' => '0.24.0'); %apt_fail = ('ops@10.0.0.5' => 1); @cmds = ();
    @rows = $fu->upgrade;
    is scalar @rows, 1, 'stopped after the first node'; like $rows[0]{error}, qr/^apt failed: E: Unable to locate package hearthd/, 'its error';
    is $ver{'ops@10.0.0.6'}, '0.24.0', 'the second node was not touched';
    %apt_fail = ();
    # fleet apply
    @cmds = (); @rows = $fu->apply_all;
    is_deeply [ map { $_->{ok} } @rows ], [ 1, 1 ], 'applied on both'; like "@{ $cmds[1] }", qr/ops\@10\.0\.0\.5 sudo -n hearth apply$/, 'the apply command';
    # through the CLI
    {
        no warnings 'redefine';
        local *Hearth::Fleet::new = sub ($class, %o) { bless { cli => $o{cli}, runner => $fr }, $class };
        %ver = ('ops@10.0.0.5' => '0.24.0', 'ops@10.0.0.6' => '0.25.0');
        my ($rc, $out, $err) = run('fleet', 'upgrade');
        is $rc, 0, 'fleet upgrade ok' or diag $err;
        like $out, qr/^host-5: 0\.24\.0 -> 0\.25\.0\n  login: restarted hearth-login \(ran 0\.24\.0, now 0\.25\.0\)\nhost-6: already 0\.25\.0\n/, 'the report' or diag $out;
        like $out, qr/^2 nodes, all ok$/m, 'summary';
        %apt_fail = ('ops@10.0.0.6' => 1); %ver = ('ops@10.0.0.5' => '0.25.0', 'ops@10.0.0.6' => '0.24.0');
        ($rc, $out, $err) = run('fleet', 'upgrade');
        is $rc, 1, 'a failure exits 1'; like $out, qr/^host-6: FAILED: apt failed: E: Unable to locate package hearthd\n1 of 2 nodes not ok$/m, 'failure reported';
        %apt_fail = ();
        ($rc, $out, $err) = run('fleet', 'apply');
        is $rc, 0, 'fleet apply ok'; like $out, qr/^host-5: applied\n  nothing to change\nhost-6: applied\n  nothing to change\n2 nodes, all ok$/m, 'apply report' or diag $out;
        ($rc, $out, $err) = run('fleet', 'nonsense');
        is $rc, 2, 'usage';
    }
}

done_testing;
