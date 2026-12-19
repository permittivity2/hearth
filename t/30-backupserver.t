# The backupserver feature: the system user and directories on prepare, authorized_keys
# written whole from the nodes record (one borg serve line per node, confined to its own
# repository), add/remove with the key on stdin, drift detection, status/check with fake
# df/du/borg, the printed repository URL, disabled/forget, the config checks, usage errors.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use Cwd ();
use JSON::PP;
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::BackupServer;
use Hearth::Storage;

my $root = "$FindBin::Bin/..";
my $d = Cwd::realpath(tempdir(CLEANUP => 1));     # borg compares the repository path literally, so the module wants the real path
mkdir "$d/$_" for qw(config.d features etc ssh);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(backupserver backup);
spew_atomic("$d/config.d/backupserver.yml", "features:\n  backupserver:\n    enabled: true\n    root: $d/backups\n");
spew_atomic("$d/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nMatch User nobody\n    AllowUsers nobody\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;

# the manifest
require Hearth::Features;
my $m = Hearth::Features->new(dir => "$d/features")->get('backupserver');
is $m->{module}, 'Hearth::BackupServer', 'manifest names the module';
is_deeply $m->{packages}, ['borgbackup'], 'borg is the package'; is_deeply $m->{units}, [], 'no units: sshd is the system\'s';

# fakes: the user database, df/du, borg check as the user
my (%users, %groups, @cmds, %fake);
%fake = (free => 20480, size => {}, borg_bad => {});
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, [@cmd];
    my $line = "@cmd";
    if ($cmd[0] eq 'useradd') { $users{ $cmd[-1] } = 1; return (0, '', '') }
    if ($cmd[0] eq 'groupadd') { $groups{ $cmd[-1] } = 1; return (0, '', '') }
    if ($cmd[0] eq 'userdel') { delete $users{ $cmd[-1] }; return (0, '', '') }
    return (0, "Filesystem 1048576-blocks Used Available Capacity Mounted on\n/dev/sda1 100000 79520 $fake{free} 80% /\n", '') if $cmd[0] eq 'df';
    return (0, ($fake{size}{ $cmd[-1] } // 1) . "\t$cmd[-1]\n", '') if $cmd[0] eq 'du';
    return (0, "2: eth0    inet 203.0.113.9/24 brd 203.0.113.255 scope global eth0\\       valid_lft forever preferred_lft forever\n", '') if $line eq 'ip -4 -o addr show scope global';
    if ($cmd[0] eq 'runuser') { my $p = $cmd[-1]; return $fake{borg_bad}{$p} ? (2, '', "Failed to create/acquire the lock $p/lock.exclusive (timeout).") : (0, '', '') }
    return (0, '', '');
};
require Hearth::CLI;
my $err = '';
sub cli ($cfg) { open my $e, '>', \$err; return bless { out => \*STDOUT, err => $e, opt => {}, config => $cfg }, 'Hearth::CLI' }
my $NOW = 1_796_600_000;
sub bs (%o) {
    my %fcfg = %{ delete $o{fcfg} // {} };
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    return Hearth::BackupServer->new(cli => cli($cfg), name => 'backupserver', config => $cfg, fcfg => { enabled => 1, root => "$d/backups", %fcfg }, runner => $runner,
                                     nodes_file => "$d/etc/backupserver/nodes.yml", sshd_config => "$d/ssh/sshd_config", now => sub { $NOW },
                                     getpw => sub ($u) { $users{$u} ? ($u, 'x', 1234, 1234) : () }, getgr => sub ($g) { $groups{$g} ? ($g, 'x', 1234) : () }, %o);
}
sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }
sub with_stdin ($text) { open my $fh, '<', \$text; return $fh }
my $KEY_A = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq4GdK1dX4a6iTjX7s3Qa5WjOqkpf6b1rW8Y6g2oDLe root@node-a (hearth backup)';
my $KEY_B = 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7x3h5fXzK7lmsYgWJqpQ2gR4a2hYbXl9vJm1lN4Zq9hJmYd7mY1ZbYb5H3fUKt9uJ7bw3f2n1k0Y2m3n4o5p6q7r8s9t0u1v2w3x4y5z6A7B8C9D0E1F2G3H4I5J6K7L8M9N0O1P2Q3R4S5T6U7V8W9X0Y1Z2a3b4c5d6e7f8g9h0i1j2k3l4m5n6o7p8q9r0s1t2u3v4w5x6y7z8A9B0C1D2E3F4G5H6I7J8K9L0M1N2O3P4Q5R6S7T8U9V0W1X2Y3Z4a5b6c7d8e9f0g1h2i3j4k5l6m7n8o9p0q1r2s3t4u5v6w7x8y9z0A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4Y5Z6a7b8c9d0e1f2g3h4i5j6k7l8m9n0o1p2q3r4s5t6u7v8w9x0y1z2A3B4C5D6E7F8G9H0I1J2K3L4M5N6O7P8Q9R0S1T2U3V4W5X6Y7Z8a9b0c1d2e3f4g5h6i7j8k9l0m1n2o3p4q5r6s7t8u9v0w1x2y3z4A5B6C7D8E9F0G1H2I3J4K5L6M7N8O9P0Q1R2S3T4U5V6W7X8Y9Z0== backup@node-b';

# ---- config defaults and checks
my $s = bs();
is $s->root, "$d/backups", 'root'; is $s->user, 'hearth-backups', 'default user'; is $s->keep_free_mb, 2048, 'default keep_free_mb';
is bs(fcfg => { root => undef })->root, '/srv/hearth/backups', 'default root';
is $s->authorized_keys, "$d/backups/.ssh/authorized_keys", 'authorized_keys under the root (the user\'s home)';
is $s->repo_path('node-a'), "$d/backups/node-a", 'one directory per node';
is $s->host, '203.0.113.9', 'host: the first global address when nothing says otherwise';
{
    my $m = bs(host_ips => ['203.0.113.9', '198.51.100.42']);
    no warnings 'redefine';
    local *Hearth::Config::load = sub { return { fleet => { nodes => ['198.51.100.41', '198.51.100.42'] } } };
    is $m->host, '198.51.100.42', 'host: this node\'s fleet address when fleet.nodes names it (the data plane, not the admin one)';
    is $m->url('node-a'), 'ssh://hearth-backups@198.51.100.42/./node-a', 'and the URL add prints uses it';
} is bs(fcfg => { host => 'backups.home.test' })->host, 'backups.home.test', 'or features.backupserver.host';
is $s->url('node-a'), 'ssh://hearth-backups@203.0.113.9/./node-a', 'the URL a node puts in features.backup.repository';
is_deeply [ $s->firewall_ports ], [], 'nothing of its own in the firewall without allow or fleet.nodes';
is_deeply [ bs(fcfg => { allow => ['203.0.113.0/24', '198.51.100.7/32'] })->firewall_ports ], [ { port => 22, proto => 'tcp', from => ['203.0.113.0/24', '198.51.100.7/32'] } ], 'allow: 22/tcp from those networks (borg over ssh)';
{
    my $m = bs();
    no warnings 'redefine';
    local *Hearth::Config::load = sub { return { fleet => { nodes => ['203.0.113.11', 'root@203.0.113.12', '203.0.113.11', 'not-an-address'] } } };
    is_deeply [ $m->firewall_ports ], [ { port => 22, proto => 'tcp', from => ['203.0.113.11/32', '203.0.113.12/32'] } ], 'else every address in fleet.nodes, once, as /32 (a user@ prefix dropped, junk skipped)';
}
ok !$s->can('backup_paths'), 'a backup server is not backed up by default';
is_deeply {}, $s->nodes, 'no nodes yet';
like join("\n", @{ $s->check->{problems} }), qr/the system user hearth-backups does not exist \(sudo hearth apply\)/, 'no user yet: a problem';
like join("\n", @{ $s->check->{problems} }), qr/authorized_keys is not what the nodes record says/, 'no authorized_keys yet: a problem';
like join("\n", @{ $s->check->{notes} }), qr/no nodes yet: hearth backupserver add <node>/, 'noted';
is $s->status_text, 'no nodes yet (hearth backupserver add <node>)', 'status text before';
like join("\n", @{ bs(fcfg => { root => 'relative', user => 'Bad User', keep_free_mb => 'lots', host => 'not a host' })->check->{problems} }), qr/root must be an absolute path.*user must be a system account name.*keep_free_mb must be a whole number.*host 'not a host' is not an address or host name/s, 'config problems';

# ---- prepare: the user, the root, authorized_keys (empty of keys, but hearth's)
my @ch = $s->prepare;
like join("\n", @ch), qr/^(?:created group hearth-backups \(gid 5004[^)]*\)\n)?made the system user hearth-backups \((?:uid 5004; )?no password; the nodes' keys sign in\)\nmade \Q$d\E\/backups\nwrote \Q$d\E\/backups\/\.ssh\/authorized_keys for 0 nodes$/, 'prepare report' or diag explain \@ch;
like join(" ", map { "@$_" } grep { $_->[0] eq 'useradd' } @cmds), qr/^useradd --system (?:--uid 5004 )?--gid hearth-backups --home-dir \Q$d\E\/backups --no-create-home --shell \/bin\/sh --comment Hearth backup server hearth-backups$/, 'useradd argv: a system user whose home is the root, a real shell for the forced command, its own group, the pinned uid when free (Hearth::Storage)';
like join(" ", map { "@$_" } grep { $_->[0] eq 'groupadd' } @cmds), qr/^groupadd --system (?:--gid 5004 )?hearth-backups$/, 'its group first';
is((stat "$d/backups")[2] & 0777, 0750, 'root 0750'); is((stat "$d/backups/.ssh")[2] & 0777, 0700, '.ssh 0700'); is((stat "$d/backups/.ssh/authorized_keys")[2] & 0777, 0600, 'authorized_keys 0600');
my $ak = slurp("$d/backups/.ssh/authorized_keys");
like $ak, qr/^# Managed by hearth \(backupserver feature\)/, 'marked as hearth\'s'; unlike $ak, qr/^command=/m, 'no key lines yet';
is_deeply [ bs()->prepare ], [], 'second prepare: nothing';
is_deeply bs()->check->{problems}, [], 'check clean after prepare' or diag explain bs()->check;

# ---- add: the key on stdin, validated; the record, the repository directory, authorized_keys, the URL
my ($rc, $out, $x) = run_verb(bs(), 'add');
like $x, qr/^usage: hearth backupserver add <node>/, 'add needs a node';
($rc, $out, $x) = run_verb(bs(stdin => with_stdin("$KEY_A\n")), 'add', 'Node_A'); like $x, qr/'Node_A' is not a node name/, 'node name validated';
($rc, $out, $x) = run_verb(bs(stdin => with_stdin("$KEY_A\n")), 'add', '..'); like $x, qr/'\.\.' is not a node name/, 'no path tricks';
($rc, $out, $x) = run_verb(bs(stdin => with_stdin("hello world\n")), 'add', 'node-a'); like $x, qr/that is not an ssh public key/, 'key validated';
($rc, $out, $x) = run_verb(bs(stdin => with_stdin("ssh-ed25519 not*base64 x\n")), 'add', 'node-a'); like $x, qr/that is not an ssh public key/, 'base64 checked';
($rc, $out, $x) = run_verb(bs(stdin => with_stdin('')), 'add', 'node-a'); like $x, qr/no key was given on stdin/, 'empty stdin';
@cmds = ();
($rc, $out, $x) = run_verb(bs(stdin => with_stdin("$KEY_A\n")), 'add', 'node-a');
is $rc, 0, 'added' or diag $x;
like $out, qr/^node-a: added \(SHA256:[A-Za-z0-9+\/]{43}\)\n  made the repository directory \Q$d\E\/backups\/node-a\n  rewrote \Q$d\E\/backups\/\.ssh\/authorized_keys for 1 node\nOn node-a, in \/etc\/hearth\/config\.d\/backup\.yml:\n  features:\n    backup:\n      repository: ssh:\/\/hearth-backups\@203\.0\.113\.9\/\.\/node-a\nthen there: sudo hearth apply && sudo hearth backup run\n$/, 'add report with the URL' or diag $out;
ok -d "$d/backups/node-a", 'repository directory made'; is((stat "$d/backups/node-a")[2] & 0777, 0700, 'and private');
my $rec = YAML::XS::Load(slurp("$d/etc/backupserver/nodes.yml"));
is $rec->{nodes}{'node-a'}{key}, 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq4GdK1dX4a6iTjX7s3Qa5WjOqkpf6b1rW8Y6g2oDLe', 'the record keeps type and key, not the comment';
like $rec->{nodes}{'node-a'}{added}, qr/^\d{4}-\d\d-\d\d \d\d:\d\d$/, 'added when';
$ak = slurp("$d/backups/.ssh/authorized_keys");
is((grep { /^command=/ } split /\n/, $ak), 1, 'one key line');
like $ak, qr{^command="borg serve --restrict-to-repository \Q$d\E/backups/node-a",restrict ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq4GdK1dX4a6iTjX7s3Qa5WjOqkpf6b1rW8Y6g2oDLe node-a$}m, 'the line: borg serve confined to the node\'s repository, restrict, the key, the node as comment';
unlike $ak, qr/root\@node-a/, 'the key\'s own comment is dropped';
ok !grep({ $_->[0] eq 'useradd' } @cmds), 'the user already existed';
# a second node, with a key that carries a comment with spaces; the file is sorted
($rc, $out, $x) = run_verb(bs(stdin => with_stdin("$KEY_B\n")), 'add', 'node-b');
is $rc, 0, 'second node' or diag $x;
$ak = slurp("$d/backups/.ssh/authorized_keys");
my @lines = grep { /^command=/ } split /\n/, $ak;
is scalar(@lines), 2, 'two key lines'; like $lines[0], qr/node-a$/, 'sorted'; like $lines[1], qr/^command="borg serve --restrict-to-repository \Q$d\E\/backups\/node-b",restrict ssh-rsa AAAAB3NzaC1yc2E\S+ node-b$/, 'rsa line';
# the same key for another node is refused; the same node again replaces its key (a reinstalled node)
($rc, $out, $x) = run_verb(bs(stdin => with_stdin("$KEY_A\n")), 'add', 'node-c'); like $x, qr/that key is node-a's: one key reaches one repository/, 'one key, one repository';
ok !-d "$d/backups/node-c", 'nothing made for the refused node';
my $KEY_A2 = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAnotherKeyForNodeAAfterReinstall0000000000a root@node-a';
($rc, $out, $x) = run_verb(bs(stdin => with_stdin("$KEY_A2\n")), 'add', 'node-a');
is $rc, 0, 're-add' or diag $x; like $out, qr/^node-a: key replaced \(SHA256:\S+; the repository is kept\)/, 'says the key was replaced';
like slurp("$d/backups/.ssh/authorized_keys"), qr/AAAAIAnotherKeyForNodeA\S+ node-a$/m, 'new key in place'; unlike slurp("$d/backups/.ssh/authorized_keys"), qr/IGq4GdK1dX4a6/, 'old one gone';
is bs()->nodes->{'node-a'}{added}, $rec->{nodes}{'node-a'}{added}, 'added date kept';

# ---- nodes
($rc, $out, $x) = run_verb(bs(), 'nodes');
like $out, qr/^NODE\s+KEY\s+ADDED\s+REPOSITORY\nnode-a\s+SHA256:\S+\s+\d{4}-\d\d-\d\d \d\d:\d\d\s+\Q$d\E\/backups\/node-a\nnode-b\s+SHA256:\S+/, 'nodes table' or diag $out;
($rc, $out, $x) = run_verb(bs(), 'nodes', '--json');
my $j = decode_json($out);
is scalar(@$j), 2, 'json: two nodes'; is $j->[1]{url}, 'ssh://hearth-backups@203.0.113.9/./node-b', 'json url'; like $j->[0]{fingerprint}, qr/^SHA256:/, 'json fingerprint';

# ---- drift: an edited authorized_keys is a problem and is rewritten by apply; a foreign one is replaced too
spew_atomic("$d/backups/.ssh/authorized_keys", slurp("$d/backups/.ssh/authorized_keys") . "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIStrayKeyThatSomeoneAddedByHand0000000000000 me\n", 0600);
like join("\n", @{ bs()->check->{problems} }), qr/authorized_keys is not what the nodes record says \(sudo hearth apply rewrites it\)/, 'drift is a problem';
@ch = bs()->prepare;
like "@ch", qr/^rewrote \Q$d\E\/backups\/\.ssh\/authorized_keys for 2 nodes \(it had drifted\)$/, 'apply rewrites it' or diag explain \@ch;
unlike slurp("$d/backups/.ssh/authorized_keys"), qr/StrayKey/, 'the stray key is gone';
is_deeply bs()->check->{problems}, [], 'clean again';
spew_atomic("$d/backups/.ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIStrayKeyThatSomeoneAddedByHand0000000000000 me\n", 0600);
like "@{[ bs()->prepare ]}", qr/\(it was not hearth's\)$/, 'a file that is not hearth\'s is replaced and said so';

# ---- status and check: df, du, mtimes; freshness from the repositories' index files
spew_atomic("$d/backups/node-a/config", "[repository]\n"); spew_atomic("$d/backups/node-a/index.7", 'x');
utime $NOW - 5 * 3600, $NOW - 5 * 3600, "$d/backups/node-a/index.7";
$fake{size} = { "$d/backups/node-a" => 3100, "$d/backups/node-b" => 1 };
$s = bs();
my $i = $s->repo_info('node-a');
is $i->{size_mb}, 3100, 'size from du'; is $i->{changed}, $NOW - 5 * 3600, 'changed = the newest index.N'; ok $i->{initialised}, 'initialised';
ok !$s->repo_info('node-b')->{initialised}, 'node-b: empty directory, nothing pushed';
is $s->free_mb, 20480, 'free from df';
is $s->status_text, '2 nodes, 3.0 GB, 20.0 GB free; newest backup 5 h ago', 'status text';
is_deeply $s->check->{problems}, [], 'all well'; like join("\n", @{ $s->check->{notes} }), qr/^node-b has not pushed yet \(its repository is empty\)$/, 'the empty one is noted';
($rc, $out, $x) = run_verb($s, 'status');
is $rc, 0, 'status ok' or diag $x;
like $out, qr/^backupserver: 2 nodes, 3\.0 GB, 20\.0 GB free; newest backup 5 h ago -- \Q$d\E\/backups, user hearth-backups\nNODE\s+SIZE\s+LAST BACKUP\s+ADDED\s+REPOSITORY\nnode-a\s+3\.0 GB\s+5 h ago\s+\d{4}-\d\d-\d\d\s+ssh:\/\/hearth-backups\@203\.0\.113\.9\/\.\/node-a\nnode-b\s+1 MB\s+nothing yet\s+\d{4}-\d\d-\d\d\s+ssh:\/\/hearth-backups\@203\.0\.113\.9\/\.\/node-b\n  note: node-b has not pushed yet/, 'status table' or diag $out;
($rc, $out, $x) = run_verb($s, 'status', '--json');
$j = decode_json($out);
is $j->{free_mb}, 20480, 'json free'; is $j->{nodes}[0]{size_mb}, 3100, 'json size'; is $j->{nodes}[0]{url}, 'ssh://hearth-backups@203.0.113.9/./node-a', 'json url'; is_deeply $j->{problems}, [], 'json problems';
# without root the repositories (0700, the backups user's) cannot be read: say so, guess nothing
SKIP: {
    skip 'running as root: everything is readable', 10 if $> == 0;
    chmod 0000, "$d/backups/node-a", "$d/backups/node-b";
    my $blind = bs();
    is $blind->repo_info('node-a')->{readable}, 0, 'unreadable repository'; ok !defined $blind->repo_info('node-a')->{initialised}, 'nothing guessed';
    is $blind->status_text, '2 nodes, 20.0 GB free (sizes and ages need root: sudo hearth status)', 'status text says so';
    is_deeply $blind->check->{problems}, [], 'no problem invented'; is_deeply $blind->check->{notes}, [], 'no note either';
    chmod 0000, "$d/backups";     # the root itself, as a plain user finds it (0750, the backups user's)
    $blind = bs();
    ok !defined $blind->authorized_keys_current, 'authorized_keys unreadable: unknown, not drifted';
    ok !defined $blind->repo_info('node-a')->{exists}, 'whether a repository exists is unknown too';
    is $blind->status_text, '2 nodes, 20.0 GB free (sizes and ages need root: sudo hearth status)', 'status text says so';
    is_deeply [ @{ $blind->check->{problems} }, @{ $blind->check->{notes} } ], [], 'nothing invented';
    chmod 0750, "$d/backups"; chmod 0700, "$d/backups/node-a", "$d/backups/node-b";
}
# stale: three days without a push is a note (the node's own doctor says it failed), low disk is a problem
$NOW += 3 * 86400;
$s = bs();
like join("\n", @{ $s->check->{notes} }), qr/^no backup from node-a for 3 days \(last \d{4}-\d\d-\d\d \d\d:\d\d\)$/m, 'stale node noted';
like $s->status_text, qr/newest backup 3 days ago/, 'age in days';
$NOW -= 3 * 86400;
$fake{free} = 1500;
like join("\n", @{ bs()->check->{problems} }), qr/^1500 MB free under \Q$d\E\/backups, under keep_free_mb \(2048\)$/, 'low disk is a problem';
is_deeply bs(fcfg => { keep_free_mb => 1000 })->check->{problems}, [], 'keep_free_mb from the config';
($rc, $out, $x) = run_verb(bs(), 'status'); is $rc, 1, 'status exits 1 on a problem'; like $out, qr/  problem: 1500 MB free/, 'and prints it';
$fake{free} = 20480;
# sshd settings that would keep the nodes out
spew_atomic("$d/ssh/sshd_config", "AllowUsers admin deploy\nPubkeyAuthentication no\n");
like join("\n", @{ bs()->check->{problems} }), qr/sshd: PubkeyAuthentication is off.*sshd: AllowUsers in .* does not include hearth-backups/s, 'sshd checks';
spew_atomic("$d/ssh/sshd_config", "AllowUsers admin hearth-backups\n"); is_deeply bs()->check->{problems}, [], 'listed in AllowUsers: fine';
mkdir "$d/ssh/sshd_config.d"; spew_atomic("$d/ssh/sshd_config.d/50-cloud.conf", "DenyUsers hearth-backups\n");
like join("\n", @{ bs()->check->{problems} }), qr/sshd: DenyUsers in .* names hearth-backups/, 'the .d directory is read too';
unlink "$d/ssh/sshd_config.d/50-cloud.conf"; spew_atomic("$d/ssh/sshd_config", "PasswordAuthentication yes\n");
# borg check as the user, every repository
@cmds = ();
($rc, $out, $x) = run_verb(bs(), 'check');
is $rc, 0, 'check ok' or diag $x; like $out, qr/^node-a: ok \(3\.0 GB, last backup 5 h ago\)\nnode-b: nothing pushed yet\n$/, 'check report' or diag $out;
is_deeply [ grep { $_->[0] eq 'runuser' } @cmds ], [[ 'runuser', '-u', 'hearth-backups', '--', 'env', "HOME=$d/backups", 'borg', 'check', '--repository-only', '--lock-wait', '10', "$d/backups/node-a" ]], 'borg check as the user, repository only (no passphrase here)';
$fake{borg_bad}{"$d/backups/node-a"} = 1;
($rc, $out, $x) = run_verb(bs(), 'check'); is $rc, 1, 'a broken repository exits 1'; like $out, qr/^node-a: BROKEN or busy -- Failed to create\/acquire the lock/, 'says why';
delete $fake{borg_bad}{"$d/backups/node-a"};

# ---- remove: the key goes at once; the repository stays unless --data
($rc, $out, $x) = run_verb(bs(), 'remove'); like $x, qr/^usage: hearth backupserver remove <node> \[--data\]/, 'remove needs a node';
($rc, $out, $x) = run_verb(bs(), 'remove', 'nope'); like $x, qr/no node 'nope' here/, 'unknown node';
($rc, $out, $x) = run_verb(bs(), 'remove', 'node-b');
is $rc, 0, 'removed' or diag $x;
like $out, qr/^node-b: key removed, it can no longer push\n  rewrote \Q$d\E\/backups\/\.ssh\/authorized_keys for 1 node\n  its repository is kept at \Q$d\E\/backups\/node-b \(hearth backupserver remove node-b --data would have removed it\)\n$/, 'remove report' or diag $out;
unlike slurp("$d/backups/.ssh/authorized_keys"), qr/node-b/, 'key line gone'; ok -d "$d/backups/node-b", 'repository kept'; ok !bs()->nodes->{'node-b'}, 'out of the record';
($rc, $out, $x) = run_verb(bs(stdin => with_stdin("$KEY_B\n")), 'add', 'node-b'); is $rc, 0, 'added again';
($rc, $out, $x) = run_verb(bs(), 'remove', 'node-b', '--data');
is $rc, 0, 'removed with data' or diag $x; like $out, qr/  removed its repository \Q$d\E\/backups\/node-b$/m, 'says so'; ok !-d "$d/backups/node-b", 'repository gone';
{ my $dry = bs(); $dry->{cli}{opt}{'dry-run'} = 1; ($rc, $out, $x) = run_verb($dry, 'remove', 'node-a'); like $out, qr/^would remove node-a's key; its repository .* would stay/, 'dry run'; ok bs()->nodes->{'node-a'}, 'nothing changed' }

# ---- disabled: nothing can push; forget: the record goes too; the repositories are data
@ch = bs()->disabled;
like "@ch", qr/^removed \Q$d\E\/backups\/\.ssh\/authorized_keys \(nothing can push until the feature is enabled again; the repositories and the nodes record stay\)$/, 'disabled removes authorized_keys' or diag explain \@ch;
ok !-e "$d/backups/.ssh/authorized_keys", 'gone'; ok -f "$d/etc/backupserver/nodes.yml", 'record kept'; ok -d "$d/backups/node-a", 'repository kept';
is_deeply [ bs()->disabled ], [], 'idempotent';
like "@{[ bs()->prepare ]}", qr/^wrote .*authorized_keys for 1 node$/, 'enabled again: written back from the record';
@ch = bs()->forget;
like join("\n", @ch), qr/^removed \Q$d\E\/backups\/\.ssh\/authorized_keys.*\nremoved \Q$d\E\/etc\/backupserver\/nodes\.yml$/, 'forget: authorized_keys and the record' or diag explain \@ch;
ok !-e "$d/etc/backupserver" && !-e "$d/backups/.ssh", 'both directories gone'; ok -d "$d/backups/node-a", 'the repositories stay';
is_deeply [ bs()->data ], [ { what => 'the nodes\' repositories', path => "$d/backups" } ], 'data: the root';
@cmds = ();
@ch = bs()->forget_data;
like join("\n", @ch), qr/^removed the nodes' repositories \(\Q$d\E\/backups\)\nremoved the system user hearth-backups$/, '--data: the root and the user' or diag explain \@ch;
ok !-d "$d/backups", 'root gone'; is_deeply [ grep { $_->[0] eq 'userdel' } @cmds ], [[ 'userdel', 'hearth-backups' ]], 'userdel (not -r: the home was the root, already gone)';
is_deeply [ bs()->data ], [], 'nothing left to list';

# ---- storage (Hearth::Storage): sshd serves the repositories, so the doctor's mount check is the guard; the pool of one is untouched
{
    my %mnt;      # what findmnt says about the root: empty = the root filesystem (today's case)
    local $Hearth::Storage::RUNNER = sub (@cmd) { return (0, '', '') unless $cmd[0] eq 'findmnt'; return (0, ($cmd[-1] eq 'FSTYPE' ? ($mnt{type} // 'ext4') : ($mnt{target} // '/')) . "\n", '') };
    my @pch = bs()->prepare; like join("\n", @pch), qr/made the system user hearth-backups/, 'the root and the user again (forget --data took them)'; unlike join("\n", @pch), qr/storage|RequiresMountsFor/, 'the pool of one: nothing about storage';
    my $c0 = bs()->check; is_deeply [ grep { /storage/ } @{ $c0->{problems} }, @{ $c0->{notes} } ], [], 'nothing for the doctor' or diag explain $c0;
    my $forced = bs(fcfg => { storage => 'shared' });
    eval { $forced->prepare }; is $@, "storage: $d/backups is to be shared but sits on the root filesystem (nothing is mounted there)\n", 'shared forced with nothing mounted: prepare refuses';
    like join("\n", @{ $forced->check->{problems} }), qr/^storage: \Q$d\E\/backups is to be shared but sits on the root filesystem \(nothing is mounted there\)$/m, 'and the doctor';
    %mnt = (type => 'nfs4', target => "$d/backups");
    is_deeply [ bs()->prepare ], [], 'on nfs under auto: nothing to write (no unit of hearth\'s to hang a RequiresMountsFor= on)';
    my $ac = bs()->check; is_deeply $ac->{problems}, [], 'no problem' or diag explain $ac; is_deeply [ grep { /storage/ } @{ $ac->{notes} } ], [ "storage: $d/backups is on nfs4, treated as shared" ], 'the note';
    like join("\n", @{ bs(fcfg => { storage => 'drbd' })->check->{problems} }), qr/^storage must be local, shared or auto \(got 'drbd'\)$/m, 'a mode that is not a word we know';
}

# ---- the dispatcher: an unknown verb, help
sub run_cli (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } close $o; close $e; return ($rc, $out, $err) }
($rc, $out, $err) = run_cli('backupserver', 'help');
is $rc, 0, 'help'; like $out, qr/add <node>\s+allow a node: its public key on stdin/, 'verbs listed';
($rc, $out, $err) = run_cli('backupserver', 'frobnicate');
is $rc, 2, 'unknown verb is a usage error';

done_testing;
