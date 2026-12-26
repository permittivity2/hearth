# hearth fleet status|doctor|upgrade|apply: every node through its fleet listener (a fake client here),
# one table; the master key and the trust (key|allow|deny); trust|forget|nodes; the ssh leftovers.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use JSON::PP ();
use lib "$FindBin::Bin/../lib";
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Fleet;

my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.5, ops\@10.0.0.6, 10.0.0.7]\n");
spew_atomic("$d/features/web.yml", "name: web\nsummary: w\nunits: [nginx.service]\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1; $ENV{HEARTH_FLEET_DIR} = "$d/fleet";

{ package FakeNode; sub hostname { 'ct' } sub ipv4_addresses { ('10.0.0.5') } }
my $NO_LISTENER = 'no listener on 10.0.0.7:8470 (sudo hearth enable fleet there, then hearth fleet allow "<this line>" --from <this address>)';

# ---- the fake client: what Hearth::Fleet::Client answers, without a network -------------------------
{
    package FakeClient;
    sub new ($class, %o) { return bless { %o, calls => [], pins => {} }, $class }
    sub host ($n) { return $n =~ s/^[^@]+@//r }
    # answers: host -> { error => ..., status => { exit, json }, doctor => {...} }
    sub ask ($self, $node, $what) {
        push @{ $self->{calls} }, [ 'ask', $node, $what ];
        my $h = $self->{answers}{ host($node) } // { error => 'unknown node' };
        return { node => $node, error => $h->{error} } if $h->{error};
        my $a = $h->{$what} or return { node => $node, error => "no $what answer" };
        my $j = ref $a->{json} eq 'CODE' ? $a->{json}->() : $a->{json};
        return { node => $node, exit => $a->{exit} // 0, text => JSON::PP->new->canonical->encode($j), %$j };
    }
    # jobs: host -> { apply => { state, rc, log } | CODE, upgrade => ... }
    sub run ($self, $node, $what, %o) {
        push @{ $self->{calls} }, [ 'run', $node, $what ];
        my $j = $self->{jobs}{ host($node) }{$what} // { error => host($node) . ": no job for $what" };
        $j = $j->() if ref $j eq 'CODE';
        return { node => $node, job => '20260101-120000-abcdef', what => $what, %$j };
    }
    sub healthz ($self, $node) { push @{ $self->{calls} }, [ 'healthz', $node ]; my $h = $self->{health}{ host($node) } // { error => 'no listener on ' . host($node) . ':8470 (x)' }; return { node => $node, %$h } }
    sub pins ($self) { return { nodes => $self->{pins} } }
    sub pin ($self, $host) { return $self->{pins}{$host} }
    sub trust ($self, $host, $name) { push @{ $self->{calls} }, [ 'trust', $host, $name ]; return $self->{pins}{$host} = { name => $name, by_hand => 1, first_seen => 1 } }
    sub forget ($self, $host) { push @{ $self->{calls} }, [ 'forget', $host ]; return delete $self->{pins}{$host} ? 1 : 0 }
    # a DNS-01 proof on the dns node: answers as Hearth::Fleet::Client::dns_challenge would
    sub dns_challenge ($self, $node, $what, $name, $value = undef) {
        push @{ $self->{calls} }, [ 'dns_challenge', $node, $what, $name, $value ];
        return { node => $node, error => $self->{dns_error} } if $self->{dns_error};
        return { node => $node, ok => 1, what => $what, name => $name, record => "_acme-challenge.$name", value => $value, node_name => 'ns5.home.test', output => [ "published _acme-challenge.$name TXT" ] };
    }
}
my $fake = FakeClient->new(answers => {
    '10.0.0.5' => { status => { json => { hearth => '0.14.0', hostname => 'node5', ok => JSON::PP::true, features => [ { name => 'web', enabled => 1, problem => 0 }, { name => 'db', enabled => 1, problem => 0 } ], warnings => [] } } },
    '10.0.0.6' => { status => { exit => 1, json => { hearth => '0.13.0', hostname => 'node6', ok => JSON::PP::false, features => [ { name => 'mail', enabled => 1, problem => 1 } ], warnings => ['mail: postfix.service inactive'] } } },
    '10.0.0.7' => { error => $NO_LISTENER },
});
require Hearth::CLI;
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {} }, 'Hearth::CLI';
my $fleet = Hearth::Fleet->new(cli => $cli, client => $fake, runner => sub { die 'the runner is the ssh days' });
is_deeply [ $fleet->nodes ], [ '10.0.0.5', 'ops@10.0.0.6', '10.0.0.7' ], 'nodes from the config';
my @a = $fleet->status;
is scalar @a, 3, 'one answer per node';
is $a[0]{hostname}, 'node5', 'json parsed'; ok $a[0]{ok}, 'node5 ok';
ok !$a[1]{ok}, 'node6 not ok (hearth exit 1 still carries json)'; is $a[1]{exit}, 1, 'the node\'s exit code rides along';
is $a[2]{error}, $NO_LISTENER, 'a node without a listener: what to do there, then here';
is_deeply [ map { "@$_" } @{ $fake->{calls} } ], [ 'ask 10.0.0.5 status', 'ask ops@10.0.0.6 status', 'ask 10.0.0.7 status' ], 'every node asked through the client (a user@ from the ssh days is passed on; the client drops it)';
my @rows = $fleet->status_rows(@a);
is_deeply $rows[0], [ 'node5 (10.0.0.5)', '0.14.0', 'db web', 'ok' ], 'status row' or diag explain \@rows;
like $rows[1][3], qr/^PROBLEM: mail \(1 warning\)$/, 'problem row';
is $rows[2][3], "UNREACHABLE: $NO_LISTENER", 'the UNREACHABLE row says exactly what to do';

sub run (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } close $o; close $e; return ($rc, $out, $err) }
{
    no warnings 'redefine';
    my $orig = \&Hearth::Fleet::new;
    *Hearth::Fleet::new = sub ($class, %o) { $orig->($class, %o, client => $fake, sleep => sub { }, parallel => 0) };   # parallel 0: the asks in this process, so the fake sees them
}
my ($rc, $out, $err) = run('fleet');
is $rc, 1, 'fleet status exits 1 when a node is not ok' or diag $err;
like $out, qr/^NODE\s+HEARTH\s+ENABLED\s+STATE$/m, 'table header'; like $out, qr/^node5 \(10\.0\.0\.5\)\s+0\.14\.0\s+db web\s+ok$/m, 'node5 row'; like $out, qr/node6: mail: postfix\.service inactive/, 'warnings listed under the node';
like $out, qr/^10\.0\.0\.7\s+-\s+-\s+UNREACHABLE: \Q$NO_LISTENER\E$/m, 'the unreachable row in the table' or diag $out;
like $out, qr/^2 of 3 nodes not ok$/m, 'summary';
($rc, $out, $err) = run('fleet', 'status', '10.0.0.5');
is $rc, 0, 'a chosen node only'; like $out, qr/^1 node, all ok$/m, 'summary for one node';
$fake->{answers} = { '10.0.0.5' => { doctor => { json => { hostname => 'node5', healthy => JSON::PP::true, problems => [], ok => [] } } },
                     '10.0.0.6' => { doctor => { exit => 1, json => { hostname => 'node6', healthy => JSON::PP::false, problems => ['mail: postfix.service inactive'], ok => [] } } },
                     '10.0.0.7' => { error => '10.0.0.7 refused: unknown key -- on 10.0.0.7: hearth fleet allow "<this node\'s line>" --from <this node\'s address>' } };
($rc, $out, $err) = run('fleet', 'doctor');
is $rc, 1, 'fleet doctor exits 1'; like $out, qr/^node5: healthy$/m, 'healthy node'; like $out, qr/^node6: 1 problem\n  BAD  mail: postfix\.service inactive$/m, 'problem listed';
like $out, qr/^10\.0\.0\.7: UNREACHABLE: 10\.0\.0\.7 refused: unknown key -- on 10\.0\.0\.7: hearth fleet allow/m, 'a refusal: the listener\'s reason and what to do';
($rc, $out, $err) = run('--json', 'fleet', 'doctor', '10.0.0.5');
like $out, qr/"healthy" : true/, 'json passthrough';
# fleet security: every node's facts through the client (ask ... security), one line of counts per node, exit 1 when one did not answer
{
    my $facts5 = { hostname => 'node5', hearthd => '0.108.0', took_ms => 4321, missing => [ { section => 'app.dns', why => 'needs root' } ],
                   sections => { network => { unexpected => [ { port => 4444 } ], outbound => { outside => [ { peer => '1.1.1.1' } ] }, nft => { foreign_tables => [] } }, persistence => { units => { foreign_count => 2 }, cron => { foreign => [] } },
                                 files => { setuid => { unowned => [ {} ] }, world_writable => { count => 1 }, hearth_etc => { loose_modes => [] } }, users => { uid0 => ['root'], key_count => 3, password_empty => [] },
                                 packages => { verify => { changed => [ {}, {} ] }, origins => { foreign => [] }, security_updates => { count => 1 } }, access => { ssh => { failed => { total => 7 }, accepted => { total => 2 } }, daemons => { signin_failed => { total => 0 }, token_refused => { total => 0 } }, fleet => { refused => [] } }, os => {}, app => {} } };
    my $facts6 = { hostname => 'node6', hearthd => '0.108.0', took_ms => 900, missing => [], sections => { users => { uid0 => ['root'] } } };
    $fake->{answers} = { '10.0.0.5' => { security => { json => $facts5 } }, '10.0.0.6' => { security => { json => $facts6 } }, '10.0.0.7' => { error => $NO_LISTENER } };
    my $n = scalar @{ $fake->{calls} };
    ($rc, $out, $err) = run('fleet', 'security');
    is $rc, 1, 'fleet security exits 1 when a node did not answer' or diag $err;
    like $out, qr/^node5 \(10\.0\.0\.5\): listeners unexpected 1 · outbound outside 1 · foreign units 2 · foreign cron 0 · unowned setuid 1 · world-writable 1 · uid0 1 \(root\) · keys 3 · changed by dpkg -V 2 · foreign packages 0 · updates waiting 1 · ssh failed 7 · sign-ins failed 0 · tokens refused 0 · asks refused 0 · missing 1  \(4321 ms\)$/m, 'one line of counts per node' or diag $out;
    like $out, qr/^  missing: app\.dns: needs root$/m, 'what the node could not read, under it';
    like $out, qr/^node6 \(10\.0\.0\.6\): listeners unexpected 0 · .* · uid0 1 \(root\) · keys 0 .*\(900 ms\)$/m, 'a thin document still has a line';
    like $out, qr/^10\.0\.0\.7: UNREACHABLE: \Q$NO_LISTENER\E$/m, 'the unreachable node';
    like $out, qr/^1 of 3 nodes did not answer$/m, 'the summary';
    is_deeply [ map { "@$_" } @{ $fake->{calls} }[ $n .. $#{ $fake->{calls} } ] ], [ 'ask 10.0.0.5 security', 'ask ops@10.0.0.6 security', 'ask 10.0.0.7 security' ], 'every node asked for security through the client';
    ($rc, $out, $err) = run('--json', 'fleet', 'security', '10.0.0.5', '10.0.0.7');
    is $rc, 1; my $j = JSON::PP->new->decode($out);
    is scalar @$j, 2, '--json: one element per node'; ok $j->[0]{ok}, 'ok'; is $j->[0]{node}, '10.0.0.5'; is $j->[0]{hostname}, 'node5'; is $j->[0]{facts}{hostname}, 'node5', 'the document under facts'; is $j->[0]{facts}{sections}{network}{unexpected}[0]{port}, 4444;
    ok !$j->[1]{ok}; is $j->[1]{error}, $NO_LISTENER, 'the error of a node that did not answer';
    ($rc, $out, $err) = run('fleet', 'security', '10.0.0.5');
    is $rc, 0, 'one node that answered: exit 0'; like $out, qr/^1 node answered$/m;
    ($rc, $out, $err) = run('fleet', 'security', '--bogus');
    is $rc, 2, 'an unknown option is a usage error';
    ($rc, $out, $err) = run('fleet', 'ask', '10.0.0.5', 'security');
    is $rc, 0, 'fleet ask <node> security' or diag $err; like $out, qr/"hostname":"node5"/, 'prints the node\'s JSON as it printed it';
    $fake->{answers} = { '10.0.0.5' => { doctor => { json => { hostname => 'node5', healthy => JSON::PP::true, problems => [], ok => [] } } },
                         '10.0.0.6' => { doctor => { exit => 1, json => { hostname => 'node6', healthy => JSON::PP::false, problems => ['mail: postfix.service inactive'], ok => [] } } },
                         '10.0.0.7' => { error => '10.0.0.7 refused: unknown key -- on 10.0.0.7: hearth fleet allow "<this node\'s line>" --from <this node\'s address>' } };
}
($rc, $out, $err) = run('fleet', 'nonsense');
is $rc, 2, 'usage error';
($rc, $out, $err) = run('fleet', 'help');
is $rc, 0, 'fleet help'; like $out, qr/^  ask <node> status\|doctor\|features\|security/m, 'lists the verbs'; like $out, qr/^  security \[--json\] \[<node>\.\.\.\]/m, 'security among them'; like $out, qr/^  trust <node> <certificate name>/m, 'trust among them'; unlike $out, qr/ssh/, 'nothing about ssh';
spew_atomic("$d/hearth.conf", "base_domain: home.test\n");
($rc, $out, $err) = run('fleet');
is $rc, 1, 'no nodes configured'; like $err, qr/no nodes listed/, 'says so';

# ---- the master key, allow and deny: config.d/fleet-masters.yml
{
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.5, 10.0.0.7]\n");
    SKIP: {
        skip 'CryptX is not installed', 9 unless eval { require Crypt::PK::Ed25519; 1 };
        my ($rc, $out, $err) = run('fleet', 'key');
        is $rc, 0, 'fleet key ok' or diag $err;
        like $out, qr/^made the master key \Q$d\E\/fleet\/master\.key \(root only\); its public line:\n\n  (hearth-key ed25519 [A-Za-z0-9+\/]{43}= localhost)\n\nOn every node this one is to ask \(fleet\.nodes\), as root:\n\n  hearth fleet allow "\1" --from \S+\n/, 'fleet key output: the line and the allow command' or diag $out;
        ok -f "$d/fleet/master.key", 'the key file'; is((stat "$d/fleet/master.key")[2] & 0777, 0600, 'is 0600'); ok !-e "$d/fleet/id_ed25519", 'no ssh key made';
        my ($line) = $out =~ /^  (hearth-key \S+ \S+ \S+)$/m;
        like $out, qr/^The fleet overview is not refreshed here \(nothing here reads it: no login feature, not the metrics server\); hearth fleet overview asks by hand, features\.fleet\.overview: true ties the timer here too\.$/m, 'key: says the overview timer does not follow here (nothing reads the overview)' or diag $out;
        ($rc, $out, $err) = run('fleet', 'key');
        like $out, qr/^the master key is .*; its public line:\n\n  \Q$line\E\n/, 'second call: the same key' or diag $out;
        # --line: the allow line alone on stdout, for a script (gap 3: scripts had to grep an indented line out of prose)
        ($rc, $out, $err) = run('fleet', 'key', '--line');
        is $rc, 0, 'fleet key --line ok' or diag $err; is $out, "$line\n", 'stdout is the bare hearth-key line and nothing else';
        ($rc, $out, $err) = run('fleet', 'key', '--line', 'extra'); is $rc, 2, '--line takes no argument';
        ($rc, $out, $err) = run('--json', 'fleet', 'key');
        is JSON::PP->new->decode($out)->{key}, $line, '--json: the line under key';
        spew_atomic("$d/config.d/login.yml", "features:\n  login:\n    enabled: true\n");
        ($rc, $out, $err) = run('fleet', 'key');
        like $out, qr/^The fleet overview is refreshed here every minute by hearth-fleet-refresh\.timer \(the login feature is enabled here: the admin page shows the grid, and the suite\'s database carries it to every login node\)\.$/m, 'with the login feature here: the timer follows' or diag $out;
        spew_atomic("$d/config.d/login.yml", "features:\n  login:\n    enabled: true\n  fleet:\n    overview: false\n");
        ($rc, $out, $err) = run('fleet', 'key');
        like $out, qr/^The fleet overview is not refreshed here \(features\.fleet\.overview: false\)/m, 'overview: false turns it off even there' or diag $out;
        unlink "$d/config.d/login.yml";
        spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
        ($rc, $out, $err) = run('fleet', 'key');
        like $out, qr/^fleet\.nodes is not set: this node asks no nodes yet \(set it, then hearth apply\)\.$/m, 'no fleet.nodes: says so' or diag $out;
        spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.5, 10.0.0.7]\n");
        ($rc, $out, $err) = run('fleet', 'key', 'extra');
        is $rc, 2, 'fleet key takes no arguments';
        # allow / deny: fleet.masters in config.d/fleet-masters.yml
        ($rc, $out, $err) = run('fleet', 'allow', $line, '--from', '10.0.0.5,10.0.1.0/24');
        is $rc, 0, 'fleet allow ok' or diag $err;
        like $out, qr/^  allowed localhost from 10\.0\.0\.5 10\.0\.1\.0\/24 \(\Q$d\E\/config\.d\/fleet-masters\.yml\)$/m, 'says what it allowed, and where' or diag $out;
        my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf")->load;
        is_deeply $cfg->{fleet}{masters}, [ { key => $line, from => ['10.0.0.5', '10.0.1.0/24'] } ], 'fleet.masters in the config' or diag explain $cfg->{fleet};
        is_deeply [ @{ $cfg->{fleet}{nodes} } ], [ '10.0.0.5', '10.0.0.7' ], 'fleet.nodes from hearth.conf untouched (the drop-in merges)';
        my $fl = Hearth::Fleet->new(cli => bless({ out => \*STDOUT, err => \*STDERR, opt => {}, node => bless({}, 'FakeNode') }, 'Hearth::CLI'));
        ok $fl->allows($line, ['10.0.1.0/24', '10.0.0.5']), 'allows: the same addresses in any order'; ok !$fl->allows($line, ['10.0.0.5']), '... not a subset';
        ($rc, $out, $err) = run('fleet', 'allow', $line, '--from', '10.0.0.6');
        $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf")->load;
        is_deeply $cfg->{fleet}{masters}, [ { key => $line, from => ['10.0.0.6'] } ], 'the same key again replaces its entry';
        ($rc, $out, $err) = run('fleet', 'allow');
        is $rc, 0, 'fleet allow lists' or diag $err; like $out, qr/^MASTER\s+FROM\s+LAST ASKED\s+KEY\nlocalhost\s+10\.0\.0\.6\s+never\s+[A-Za-z0-9+\/]{43}=$/m, 'the table' or diag $out;
        ($rc, $out, $err) = run('--json', 'fleet', 'allow');
        like $out, qr/"label" : "localhost"/, 'json list';
        ($rc, $out, $err) = run('fleet', 'allow', 'ssh-ed25519 AAAA bob', '--from', '10.0.0.6');
        is $rc, 1, 'not a fleet key line'; like $err, qr/not a fleet key line/, 'says so';
        ($rc, $out, $err) = run('fleet', 'allow', $line, '--from', '10.0.0');
        is $rc, 1, 'a bad address'; like $err, qr/--from: '10\.0\.0' is not an IPv4 address/, 'says which';
        ($rc, $out, $err) = run('fleet', 'allow', $line);
        is $rc, 2, 'a line without --from is a usage error';
        ($rc, $out, $err) = run('fleet', 'deny', 'nobody');
        is $rc, 1, 'deny an unknown master'; like $err, qr/no master named nobody/, 'says so';
        ($rc, $out, $err) = run('fleet', 'deny', 'localhost');
        is $rc, 0, 'deny by label' or diag $err; like $out, qr/^  denied localhost$/m, 'says so';
        $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf")->load;
        is_deeply $cfg->{fleet}{masters}, [], 'gone from the config';
        ($rc, $out, $err) = run('fleet', 'allow');
        like $out, qr/^no master may ask this node yet/, 'the empty list says what to do';

        # ---- a master in its own fleet.nodes allows itself: hearth fleet key, on a node whose fleet address (10.0.0.5,
        # FakeNode) is in the list -- the key may ask this node from that address without the allow line run by hand
        my $own = sub (%opt) { Hearth::Fleet->new(cli => bless({ out => \*STDOUT, err => \*STDERR, opt => {%opt}, node => bless({}, 'FakeNode') }, 'Hearth::CLI')) };
        my $key_out = sub ($fl, @a) { my $o = ''; open my $fh, '>', \$o; $fl->{cli}{out} = $fh; my $r = eval { $fl->cmd_key(@a) }; my $x = $@; close $fh; return ($r, $o, $x) };
        my ($r, $o, $x) = $key_out->($own->());
        is $r, 0, 'key ok' or diag $x;
        like $o, qr/^  allowed here from 10\.0\.0\.5 \(this node is in fleet\.nodes, so it asks itself too\) \(\Q$d\E\/config\.d\/fleet-masters\.yml\)$/m, 'the key is allowed here from this node\'s fleet address' or diag $o;
        (my $own_line = $line) =~ s/ localhost$/ ct/;        # the same key, labelled with the FakeNode's hostname
        $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf")->load;
        is_deeply $cfg->{fleet}{masters}, [ { key => $own_line, from => ['10.0.0.5'] } ], 'in fleet.masters' or diag explain $cfg->{fleet};
        ($r, $o) = $key_out->($own->());
        unlike $o, qr/allowed here/, 'again: already allowed, nothing said'; like $o, qr/^the master key is /, 'the key as before';
        # an entry with other addresses is widened, not replaced; one that covers the address is left alone
        run('fleet', 'allow', $line, '--from', '10.0.1.0/24');
        ($r, $o) = $key_out->($own->());
        like $o, qr/allowed here from 10\.0\.0\.5/, 'widened';
        is_deeply +Hearth::Config->new(conf_path => "$d/hearth.conf")->load->{fleet}{masters}, [ { key => $own_line, from => ['10.0.1.0/24', '10.0.0.5'] } ], 'the other address kept (the entry is the same key)';
        run('fleet', 'allow', $line, '--from', '10.0.0.0/24');
        ($r, $o) = $key_out->($own->());
        unlike $o, qr/allowed here/, 'a network that covers the address: nothing to add';
        is_deeply +Hearth::Config->new(conf_path => "$d/hearth.conf")->load->{fleet}{masters}, [ { key => $line, from => ['10.0.0.0/24'] } ], 'untouched';
        # dry run says, writes nothing; this node not in fleet.nodes: nothing
        run('fleet', 'deny', 'localhost');
        ($r, $o) = $key_out->($own->('dry-run' => 1));
        like $o, qr/^  would allow here from 10\.0\.0\.5 \(this node is in fleet\.nodes\)$/m, 'dry run says' or diag $o;
        is_deeply +Hearth::Config->new(conf_path => "$d/hearth.conf")->load->{fleet}{masters} // [], [], 'and writes nothing';
        spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.6, 10.0.0.7]\n");
        ($r, $o) = $key_out->($own->());
        unlike $o, qr/allow(ed)? here/, 'this node not in fleet.nodes: it asks itself nowhere, nothing allowed';
        is_deeply +Hearth::Config->new(conf_path => "$d/hearth.conf")->load->{fleet}{masters} // [], [], 'still nothing';
        spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.5, 10.0.0.7]\n");
    }
}

# ---- fleet upgrade: the job on each node, version before and after, the postinst's lines from the job log;
# stops at a failing node. fleet apply. All of it --serial (the default is waves: t/65-fleet-waves.t).
{
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.5, 10.0.0.6]\n");
    my (%ver, %fail);
    my $status = sub ($host) { return { json => sub { +{ hearth => $ver{$host}, hostname => 'host-' . ($host =~ /(\d+)$/)[0], ok => JSON::PP::true, features => [] } } } };
    my $upgrade = sub ($host) { return sub {
        return { state => 'failed', rc => 100, log => "Reading package lists...\nE: Unable to locate package hearthd\n" } if $fail{$host};
        my $was = $ver{$host}; $ver{$host} = '0.25.0';
        return { state => 'done', rc => 0, log => $was eq '0.25.0' ? "hearthd is already the newest version (0.25.0).\n" : "The following packages will be upgraded:\n  hearthd\nSetting up hearthd (0.25.0) ...\n  login: restarted hearth-login (ran 0.24.0, now 0.25.0)\n" };
    } };
    $fake->{answers} = { map { $_ => { status => $status->($_) } } qw(10.0.0.5 10.0.0.6) };
    $fake->{jobs} = { map { $_ => { upgrade => $upgrade->($_), apply => { state => 'done', rc => 0, log => "  nothing to change\n" } } } qw(10.0.0.5 10.0.0.6) };
    %ver = ('10.0.0.5' => '0.24.0', '10.0.0.6' => '0.24.0'); $fake->{calls} = [];
    my $fu = Hearth::Fleet->new(cli => bless({ out => \*STDOUT, err => \*STDERR, opt => {}, node => bless({}, 'FakeNode') }, 'Hearth::CLI'), client => $fake, sleep => sub { });
    $fu->{serial} = 1;      # today's walk, one node after the other: what these tests were written against (the waves: t/65-fleet-waves.t)
    my @rows = $fu->upgrade;
    is scalar @rows, 2, 'both nodes'; is_deeply [ map { "$_->{was}->$_->{now}" } @rows ], [ '0.24.0->0.25.0', '0.24.0->0.25.0' ], 'versions before and after';
    is_deeply $rows[0]{changed}, [ '  login: restarted hearth-login (ran 0.24.0, now 0.25.0)' ], 'what the upgrade applied, from the job log';
    is $rows[0]{job}, '20260101-120000-abcdef', 'the job id in the row'; ok $rows[0]{ok}, 'ok afterwards';
    is_deeply [ map { "@$_" } @{ $fake->{calls} } ], [ 'ask 10.0.0.5 status', 'run 10.0.0.5 upgrade', 'ask 10.0.0.5 status', 'ask 10.0.0.6 status', 'run 10.0.0.6 upgrade', 'ask 10.0.0.6 status' ], 'status, the job, status again, node by node';
    # a failing node stops the roll-out
    %ver = ('10.0.0.5' => '0.24.0', '10.0.0.6' => '0.24.0'); %fail = ('10.0.0.5' => 1); $fake->{calls} = [];
    @rows = $fu->upgrade;
    is scalar @rows, 1, 'stopped after the first node'; is $rows[0]{error}, 'upgrade failed: exit 100: Reading package lists... | E: Unable to locate package hearthd', 'its error, with the log\'s last lines';
    is $ver{'10.0.0.6'}, '0.24.0', 'the second node was not touched'; ok !(grep { $_->[1] eq '10.0.0.6' } @{ $fake->{calls} }), '... nor asked';
    %fail = ();
    # a node without a listener is skipped, the rest go on
    $fake->{answers}{'10.0.0.5'} = { error => $NO_LISTENER =~ s/10\.0\.0\.7/10.0.0.5/r };
    @rows = $fu->upgrade;
    is scalar @rows, 2, 'an unreachable node is reported and the next one upgraded'; like $rows[0]{error}, qr/^no listener on 10\.0\.0\.5:8470/, 'its row'; is $rows[1]{now}, '0.25.0', 'the other node upgraded';
    $fake->{answers}{'10.0.0.5'} = { status => $status->('10.0.0.5') };
    # the listener answered the status but the job could not be started (the connect failed, nothing ran there):
    # reported like an unreachable node, the next one is upgraded -- only a job that ran and FAILED stops the roll-out
    {
        %ver = ('10.0.0.5' => '0.24.0', '10.0.0.6' => '0.24.0');
        local $fake->{jobs}{'10.0.0.5'}{upgrade} = { job => undef, error => 'cannot connect to 10.0.0.5:8470: the listener did not finish the TLS handshake in 10 s -- busy? (SSL wants a read first) (tried 3 times)' };
        my @r = $fu->upgrade;
        is scalar @r, 2, 'the loop went on'; like $r[0]{error}, qr/^the upgrade was not started: cannot connect to 10\.0\.0\.5:8470: .* \(tried 3 times\)$/, 'the first node: why' or diag explain \@r;
        ok $r[0]{unreachable}, '... marked unreachable'; is $r[1]{now}, '0.25.0', 'the second node upgraded';
    }
    # a listener away right after the upgrade (hearthd restarted it): status is asked again
    {
        my $n = 0;
        local $fake->{answers}{'10.0.0.5'} = { status => { json => sub { die 'x' } } };
        no warnings 'redefine';
        local *FakeClient::ask = sub ($self, $node, $what) { $n++; return $n == 1 ? { node => $node, hearth => '0.24.0', hostname => 'host-5', ok => 1 } : $n <= 3 ? { node => $node, error => 'no listener on 10.0.0.5:8470 (x)' } : { node => $node, hearth => '0.25.0', hostname => 'host-5', ok => 1 } };
        %ver = ('10.0.0.5' => '0.24.0');
        my @r = $fu->upgrade('10.0.0.5');
        is $r[0]{now}, '0.25.0', 'the version after the upgrade, once the listener is back' or diag explain \@r; is $n, 4, 'asked until it answered';
    }
    # fleet apply
    $fake->{calls} = []; @rows = $fu->apply_all;
    is_deeply [ map { $_->{ok} } @rows ], [ 1, 1 ], 'applied on both'; is $rows[0]{out}, "  nothing to change\n", 'the job log is the output';
    is_deeply [ map { "@$_" } @{ $fake->{calls} } ], [ 'ask 10.0.0.5 status', 'run 10.0.0.5 apply', 'ask 10.0.0.6 status', 'run 10.0.0.6 apply' ], 'status then the apply job, node by node';
    $fake->{jobs}{'10.0.0.6'}{apply} = { state => 'failed', rc => 1, log => "  web: nginx -t failed\n" };
    @rows = $fu->apply_all;
    is $rows[1]{ok}, 0, 'a failed apply'; is $rows[1]{error}, 'hearth apply exited 1', 'its error';
    $fake->{jobs}{'10.0.0.6'}{apply} = { state => 'done', rc => 0, log => "  nothing to change\n" };
    # every row is handed over the moment it is made (the CLI prints it then, gap 37)
    {
        %ver = ('10.0.0.5' => '0.24.0', '10.0.0.6' => '0.25.0'); %fail = ();
        my @seen; local $fu->{on_row} = sub ($r) { push @seen, ($r->{hostname} // $r->{node}) . ($r->{error} ? ' FAILED' : '') };
        my @r = $fu->upgrade;
        is_deeply \@seen, [ map { $_->{hostname} } @r ], 'upgrade: each row handed to on_row as it is made, in order';
        @seen = (); @r = $fu->apply_all;
        is_deeply \@seen, [ map { $_->{hostname} } @r ], 'apply: the same';
    }
    # through the CLI
    {
        %ver = ('10.0.0.5' => '0.24.0', '10.0.0.6' => '0.25.0');
        my ($rc, $out, $err) = run('fleet', 'upgrade', '--serial');
        is $rc, 0, 'fleet upgrade ok' or diag $err;
        # the rows went to the journal as they came, then the summary (the roll-out of 2026-12-23 left no trace: gap 37)
        {
            require Sys::Syslog; my @log; my $opened = 0;
            no warnings qw(redefine once);
            local *Sys::Syslog::openlog = sub { $opened++ }; local *Sys::Syslog::syslog = sub ($pri, $fmt, @a) { push @log, sprintf $fmt, @a };
            local $Hearth::CLI::JOURNAL = 1;
            %ver = ('10.0.0.5' => '0.24.0', '10.0.0.6' => '0.25.0');
            my ($rc2, $out2) = run('fleet', 'upgrade', '--serial');
            is $rc2, 0; is $opened, 1, 'the journal opened once';
            is_deeply \@log, [ 'fleet upgrade: starting on 2 nodes: 10.0.0.5 10.0.0.6', 'fleet upgrade: host-5: 0.24.0 -> 0.25.0', 'fleet upgrade: host-6: already 0.25.0', 'fleet upgrade: 2 nodes, all ok' ], 'one journal line per node and the summary' or diag explain \@log;
            like $out2, qr/^host-5: 0\.24\.0 -> 0\.25\.0\n  login: restarted hearth-login \(ran 0\.24\.0, now 0\.25\.0\)\nhost-6: already 0\.25\.0\n2 nodes, all ok$/m, 'the terminal shows the same rows and the summary' or diag $out2;
            @log = (); %ver = ('10.0.0.5' => '0.24.0', '10.0.0.6' => '0.25.0');
            ($rc2, $out2) = run('--json', 'fleet', 'upgrade', '--serial');
            is_deeply \@log, [], '--json: nothing to the journal';
        }
        %ver = ('10.0.0.5' => '0.24.0', '10.0.0.6' => '0.25.0');
        ($rc, $out, $err) = run('fleet', 'upgrade', '--serial');
        is $rc, 0, 'fleet upgrade ok (again)' or diag $err;
        like $out, qr/^host-5: 0\.24\.0 -> 0\.25\.0\n  login: restarted hearth-login \(ran 0\.24\.0, now 0\.25\.0\)\nhost-6: already 0\.25\.0\n/, 'the report' or diag $out;
        like $out, qr/^2 nodes, all ok$/m, 'summary';
        %fail = ('10.0.0.6' => 1); %ver = ('10.0.0.5' => '0.25.0', '10.0.0.6' => '0.24.0');
        ($rc, $out, $err) = run('fleet', 'upgrade', '--serial');
        is $rc, 1, 'a failure exits 1'; like $out, qr/^host-6: FAILED: upgrade failed: exit 100: Reading package lists\.\.\. \| E: Unable to locate package hearthd\n1 of 2 nodes not ok: host-6$/m, 'failure reported, the summary names the node';
        # the first node's upgrade fails: the roll-out stops there, and the summary names what was left untouched
        %fail = ('10.0.0.5' => 1); %ver = ('10.0.0.5' => '0.24.0', '10.0.0.6' => '0.24.0');
        ($rc, $out, $err) = run('fleet', 'upgrade', '--serial');
        is $rc, 1; like $out, qr/^host-5: FAILED: upgrade failed: exit 100: .*\n1 of 1 node not ok: host-5 -- stopped there, the rest untouched: 10\.0\.0\.6$/m, 'stopped at a failed upgrade: the rest named' or diag $out;
        is $ver{'10.0.0.6'}, '0.24.0', '... and not touched';
        # a node that cannot be reached is reported, the rest upgraded; the summary names it, nothing is "untouched"
        {
            %fail = (); %ver = ('10.0.0.5' => '0.24.0', '10.0.0.6' => '0.24.0');
            local $fake->{answers}{'10.0.0.5'} = { error => 'cannot connect to 10.0.0.5:8470: the listener did not finish the TLS handshake in 10 s -- busy? (SSL wants a read first) (tried 3 times)' };
            ($rc, $out, $err) = run('fleet', 'upgrade', '--serial');
            is $rc, 1, 'an unreachable node: exit 1'; like $out, qr/^10\.0\.0\.5: FAILED: cannot connect to 10\.0\.0\.5:8470: .*\nhost-6: 0\.24\.0 -> 0\.25\.0\n.*\n1 of 2 nodes not ok: 10\.0\.0\.5$/m, 'reported, the next node upgraded, the summary names it' or diag $out;
            unlike $out, qr/stopped there/, 'nothing was left untouched';
        }
        %fail = ();
        ($rc, $out, $err) = run('fleet', 'apply', '--serial');
        is $rc, 0, 'fleet apply ok'; like $out, qr/^host-5: applied\n  nothing to change\nhost-6: applied\n  nothing to change\n2 nodes, all ok$/m, 'apply report' or diag $out;
        ($rc, $out, $err) = run('--json', 'fleet', 'apply', '--serial');
        like $out, qr/"job" : "20260101-120000-abcdef"/, 'json rows carry the job id';
    }
}

# ---- trust, forget, nodes: the certificate name pinned for a node, by hand or cleared
{
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.5, 203.0.113.9]\n");
    $fake->{health} = { '10.0.0.5' => { ok => 1, hearthd => '0.25.0', name => 'node5.home.test' }, '203.0.113.9' => { ok => 1, hearthd => '0.25.0', name => 'node9.other.test' } };
    $fake->{pins} = { '10.0.0.5' => { name => 'node5.home.test', hearthd => '0.25.0', last_contact => time - 10, first_seen => 1 } };
    my ($rc, $out, $err) = run('fleet', 'trust', '203.0.113.9', 'Node9.Other.Test');
    is $rc, 0, 'fleet trust ok' or diag $err;
    like $out, qr/^trusted 203\.0\.113\.9 as node9\.other\.test \(by hand; hearth fleet forget 203\.0\.113\.9 clears it\)\n  its listener answers with that name, hearthd 0\.25\.0\n/, 'the pin written (lower-cased), the listener asked' or diag $out;
    is_deeply $fake->{pins}{'203.0.113.9'}, { name => 'node9.other.test', by_hand => 1, first_seen => 1 }, 'pinned by hand';
    ($rc, $out, $err) = run('fleet', 'nodes');
    is $rc, 0, 'fleet nodes ok' or diag $err;
    like $out, qr/^10\.0\.0\.5\s+answering\s+node5\.home\.test\s+0\.25\.0\s+10 s ago$/m, 'a node pinned on contact' or diag $out;
    like $out, qr/^203\.0\.113\.9\s+answering\s+node9\.other\.test \(by hand\)\s+0\.25\.0\s+never$/m, 'a node trusted by hand says so' or diag $out;
    ($rc, $out, $err) = run('--json', 'fleet', 'nodes');
    like $out, qr/"by_hand" : true/, 'json: by_hand';
    $fake->{health}{'203.0.113.9'} = { error => '203.0.113.9: the certificate does not carry node9.other.test, the name trusted by hand; it carries node9.elsewhere.test (sudo hearth fleet trust 203.0.113.9 <the right name>, or hearth fleet forget 203.0.113.9)' };
    ($rc, $out, $err) = run('fleet', 'trust', '203.0.113.9', 'node9.other.test');
    is $rc, 0, 'trust writes the pin even when the listener does not show the name' or diag $err; like $err, qr/^note: 203\.0\.113\.9: the certificate does not carry node9\.other\.test, the name trusted by hand/, '... and says so';
    ($rc, $out, $err) = run('fleet', 'nodes');
    is $rc, 1, 'nodes: a node refused exits 1'; like $out, qr/^203\.0\.113\.9\s+NO: 203\.0\.113\.9: the certificate does not carry .*\s+node9\.other\.test \(by hand\)/m, 'the row names the reason and the hand pin' or diag $out;
    ($rc, $out, $err) = run('fleet', 'trust', '203.0.113.9', 'not a name');
    is $rc, 1, 'trust: a name that is not one'; like $err, qr/'not a name' is not a DNS name/, 'says so';
    ($rc, $out, $err) = run('fleet', 'trust', '203.0.113.9');
    is $rc, 2, 'trust: usage';
    ($rc, $out, $err) = run('fleet', 'forget', '203.0.113.9');
    is $rc, 0, 'forget ok'; like $out, qr/^forgot the certificate name pinned for 203\.0\.113\.9 \(node9\.other\.test, trusted by hand\) \(the next contact pins the name it shows, if it is under \.home\.test\)$/, 'forget names the hand pin it cleared' or diag $out;
    ok !exists $fake->{pins}{'203.0.113.9'}, 'the pin is gone';
    ($rc, $out, $err) = run('fleet', 'forget', '203.0.113.9');
    like $out, qr/^nothing was pinned for 203\.0\.113\.9$/, 'twice: nothing';
    ($rc, $out, $err) = run('--dry-run', 'fleet', 'trust', '203.0.113.9', 'node9.other.test');
    like $out, qr/^would trust 203\.0\.113\.9 as node9\.other\.test \(by hand\)$/, 'dry run'; ok !exists $fake->{pins}{'203.0.113.9'}, '... writes nothing';
    # a node outside fleet.nodes that was asked from here (the edge's features.edge.nodes) is listed too
    $fake->{pins}{'198.51.100.7'} = { name => 'node7.third.test', by_hand => 1, first_seen => 1 };
    $fake->{health}{'198.51.100.7'} = { ok => 1, hearthd => '0.25.0', name => 'node7.third.test' };
    ($rc, $out, $err) = run('fleet', 'nodes');
    like $out, qr/^198\.51\.100\.7\s+answering\s+node7\.third\.test \(by hand\)\s+0\.25\.0\s+never$/m, 'a pinned node outside fleet.nodes is listed (with its hand pin)' or diag $out;
    is scalar(() = $out =~ /^(?:10\.0\.0\.5|203\.0\.113\.9|198\.51\.100\.7)\s/mg), 3, 'fleet.nodes first, then the others, each once';
    delete $fake->{pins}{'198.51.100.7'};
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
    $fake->{pins} = {};
    ($rc, $out, $err) = run('fleet', 'nodes');
    is $rc, 1, 'no nodes and nothing pinned'; like $err, qr/no nodes listed .* and none asked from here yet/, 'says so';
    $fake->{pins}{'10.0.0.5'} = { name => 'node5.home.test', first_seen => 1 };
    ($rc, $out, $err) = run('fleet', 'nodes');
    is $rc, 0, 'nothing in fleet.nodes, one pinned: listed' or diag $err; like $out, qr/^10\.0\.0\.5\s+answering/m, 'the pinned node';
}

# ---- the ssh days: the old key files go at hearth apply; fleet.user/fleet.ssh are a warning
{
    my $fl = Hearth::Fleet->new(cli => bless({ out => \*STDOUT, err => \*STDERR, opt => {}, node => bless({}, 'FakeNode') }, 'Hearth::CLI'), client => $fake);
    is_deeply [ $fl->remove_ssh_key ], [], 'nothing to remove';
    mkdir "$d/fleet"; spew_atomic("$d/fleet/id_ed25519", "k\n", 0600); spew_atomic("$d/fleet/id_ed25519.pub", "p\n"); spew_atomic("$d/fleet/known_hosts", "h\n");
    { local $fl->{cli}{opt}{'dry-run'} = 1; is_deeply [ $fl->remove_ssh_key ], ['would remove the old ssh fleet key (Hearth no longer uses ssh between nodes)'], 'dry run says so'; ok -e "$d/fleet/id_ed25519", '... and leaves it' }
    is_deeply [ $fl->remove_ssh_key ], ['removed the old ssh fleet key (Hearth no longer uses ssh between nodes)'], 'the changed line';
    ok !-e "$d/fleet/$_", "$_ gone" for qw(id_ed25519 id_ed25519.pub known_hosts);
    ok -e "$d/fleet/master.key", 'the master key stays' if -e "$d/fleet/master.key";
    is_deeply [ $fl->remove_ssh_key ], [], 'idempotent';
    spew_atomic("$d/fleet/known_hosts", "h\n");
    is_deeply [ $fl->remove_ssh_key ], ['removed the old ssh fleet key (Hearth no longer uses ssh between nodes)'], 'a known_hosts alone goes too';
    is_deeply [ Hearth::Fleet::config_warnings({ fleet => { nodes => ['10.0.0.5'] } }) ], [], 'no warning for a clean fleet block';
    is_deeply [ Hearth::Fleet::config_warnings({ fleet => { nodes => ['10.0.0.5'], user => 'ops' } }) ], ['fleet.user/fleet.ssh are no longer used: Hearth does not ssh between nodes (docs/fleet.md)'], 'fleet.user is a warning';
    is_deeply [ Hearth::Fleet::config_warnings({ fleet => { ssh => ['-p', '2222'] } }) ], ['fleet.user/fleet.ssh are no longer used: Hearth does not ssh between nodes (docs/fleet.md)'], 'fleet.ssh too';
    is_deeply [ Hearth::Fleet::config_warnings({}) ], [], 'no fleet block: nothing';
    # the fleet plane written into config.d/fleet.yml, the feature's drop-in (gap 4 of the 32-node build): a note while it
    # does no harm, a problem when it outranks fleet-plane.yml (the drop-ins merge in name order)
    my $cfgobj = sub { Hearth::Config->new(conf_path => "$d/hearth.conf") };
    unlink "$d/config.d/fleet.yml", "$d/config.d/fleet-plane.yml";
    is_deeply Hearth::Fleet::plane_misplaced($cfgobj->()), { problems => [], notes => [] }, 'no fleet.yml: nothing';
    spew_atomic("$d/config.d/fleet.yml", "features:\n  fleet:\n    enabled: true\n");
    is_deeply Hearth::Fleet::plane_misplaced($cfgobj->()), { problems => [], notes => [] }, 'the feature\'s own flag in fleet.yml: nothing';
    spew_atomic("$d/config.d/fleet.yml", "features:\n  fleet:\n    enabled: true\nfleet:\n  nodes: [10.0.0.5, 10.0.0.6]\n  dns: 10.0.0.5\n");
    my $pm = Hearth::Fleet::plane_misplaced($cfgobj->());
    is_deeply $pm->{problems}, [], 'the plane in fleet.yml and no fleet-plane.yml: no problem yet';
    like $pm->{notes}[0], qr/^fleet\.nodes, fleet\.dns in \Q$d\E\/config\.d\/fleet\.yml: the fleet plane belongs in \Q$d\E\/config\.d\/fleet-plane\.yml \(fleet\.yml is the fleet feature's drop-in, features\.fleet\.enabled; drop-ins merge in name order, so fleet\.yml outranks fleet-plane\.yml\); there is no fleet-plane\.yml yet -- move the block before the next hearth import writes one it would outrank \(docs\/fleet\.md\)$/, '... a note naming the file, the keys and the fix' or diag explain $pm;
    spew_atomic("$d/config.d/fleet-plane.yml", "fleet:\n  nodes: [10.0.0.5, 10.0.0.6]\n  dns: 10.0.0.5\n");
    $pm = Hearth::Fleet::plane_misplaced($cfgobj->());
    is_deeply $pm->{problems}, [], 'both files say the same: no problem'; like $pm->{notes}[0], qr/both say the same today -- move the block/, '... still a note';
    spew_atomic("$d/config.d/fleet-plane.yml", "fleet:\n  nodes: [10.0.0.5, 10.0.0.6, 10.0.0.7]\n  dns: 10.0.0.5\n");
    $pm = Hearth::Fleet::plane_misplaced($cfgobj->());
    is_deeply $pm->{notes}, [], 'they differ: no note'; like $pm->{problems}[0], qr/outranks fleet-plane\.yml\) -- and it does: fleet\.nodes in fleet-plane\.yml is ignored\. Move the block to fleet-plane\.yml and run hearth apply \(docs\/fleet\.md\)$/, '... a problem: the newer list in fleet-plane.yml is ignored (an administrator box left itself out of its own upgrade this way)' or diag explain $pm;
    is_deeply [ $cfgobj->()->load->{fleet}{nodes} ], [ ['10.0.0.5', '10.0.0.6'] ], 'and indeed the merged config reads fleet.yml\'s list';
    # the doctor carries it (hearth apply warns the same way)
    { my $acli = Hearth::CLI->new;
      my $sdr = sub (@cmd) { pop @cmd if ref $cmd[-1]; return (0, "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n", '') if "@cmd" =~ /systemctl .*show/; return (0, '', '') };
      require Hearth::Systemd; require Hearth::Node; $acli->{systemd} = Hearth::Systemd->new(runner => $sdr, etc_dir => "$d/etc"); $acli->{node} = Hearth::Node->new(runner => $sdr, proc => "$d/noproc");
      my $doc = $acli->doctor_data;
      like join("\n", @{ $doc->{problems} }), qr/fleet\.nodes, fleet\.dns in .*fleet\.yml: the fleet plane belongs in/, 'hearth doctor: the problem' or diag explain $doc;
      unlike join("\n", @{ $doc->{notes} }), qr/fleet plane/, '... not a note too'; }
    unlink "$d/config.d/fleet.yml", "$d/config.d/fleet-plane.yml";
}

# ---- fleet dns-challenge: the explicit form of what the certbot hook does on a node without the dns feature;
# fleet nodes lists the dns node fleet.dns names
{
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.5]\n  dns: 10.0.0.9\n");
    $fake->{calls} = [];
    my ($rc, $out, $err) = run('fleet', 'dns-challenge', '10.0.0.9', 'set', 'Edge.home.test.', 'tok_123-X');
    is $rc, 0, 'dns-challenge set' or diag $err;
    is_deeply $fake->{calls}[-1], [ 'dns_challenge', '10.0.0.9', 'set', 'edge.home.test', 'tok_123-X' ], 'the client asked the dns node: the name lower-cased, no trailing dot';
    like $out, qr/^10\.0\.0\.9 \(ns5\.home\.test\) published _acme-challenge\.edge\.home\.test TXT "tok_123-X"\n  published _acme-challenge\.edge\.home\.test TXT$/m, 'says so, with what hearth said there' or diag $out;
    ($rc, $out, $err) = run('fleet', 'dns-challenge', '10.0.0.9', 'clear', 'edge.home.test');
    is $rc, 0, 'clear'; is_deeply $fake->{calls}[-1], [ 'dns_challenge', '10.0.0.9', 'clear', 'edge.home.test', undef ], 'asked to remove'; like $out, qr/^10\.0\.0\.9 \(ns5\.home\.test\) removed the _acme-challenge\.edge\.home\.test records$/m, 'says so';
    ($rc, $out, $err) = run('--json', 'fleet', 'dns-challenge', '10.0.0.9', 'set', 'edge.home.test', 'v');
    like $out, qr/"record" : "_acme-challenge\.edge\.home\.test"/, 'json'; like $out, qr/"node_name" : "ns5\.home\.test"/, '... with the node\'s name';
    my $n = scalar @{ $fake->{calls} };
    ($rc, $out, $err) = run('--dry-run', 'fleet', 'dns-challenge', '10.0.0.9', 'set', 'edge.home.test', 'v');
    like $out, qr/^would ask 10\.0\.0\.9 to publish _acme-challenge\.edge\.home\.test TXT "v"$/m, 'dry run'; is scalar @{ $fake->{calls} }, $n, '... asks nothing';
    ($rc, $out, $err) = run('fleet', 'dns-challenge', '10.0.0.9', 'set', 'edge.home.test', 'has space');
    is $rc, 1, 'a bad value is refused here'; like $err, qr/the value must be 1 to 128 characters of A-Z a-z 0-9 - _/, 'says so'; is scalar @{ $fake->{calls} }, $n, '... before the wire';
    ($rc, $out, $err) = run('fleet', 'dns-challenge', '10.0.0.9', 'set', 'bad name', 'v');
    is $rc, 1, 'a bad name is refused here'; like $err, qr/'bad name' is not a DNS name/, 'says so';
    ($rc, $out, $err) = run('fleet', 'dns-challenge', '10.0.0.9', 'set', 'edge.home.test');
    is $rc, 2, 'usage'; like $err, qr/^usage: hearth fleet dns-challenge <node> set <name> <value> \| <node> clear <name>$/m, 'the usage line';
    ($rc, $out, $err) = run('fleet', 'dns-challenge', '10.0.0.9', 'clear');
    is $rc, 2, 'usage (clear)';
    { local $fake->{dns_error} = "10.0.0.9 refused the challenge: 'edge.home.test' is not under a zone this node serves (other.test)";
      ($rc, $out, $err) = run('fleet', 'dns-challenge', '10.0.0.9', 'set', 'edge.home.test', 'v');
      is $rc, 1, 'the dns node\'s refusal fails the verb'; like $err, qr/^hearth: 10\.0\.0\.9 refused the challenge: 'edge\.home\.test' is not under a zone this node serves \(other\.test\)$/m, 'with its words' }
    # fleet nodes: the dns node is listed with the rest, before any contact
    $fake->{health} = { '10.0.0.5' => { ok => 1, hearthd => '0.57.0', name => 'node5.home.test' }, '10.0.0.9' => { ok => 1, hearthd => '0.57.0', name => 'ns5.home.test' } };
    ($rc, $out, $err) = run('fleet', 'nodes');
    is $rc, 0, 'nodes ok' or diag $err; like $out, qr/^10\.0\.0\.5\s+answering\s+node5\.home\.test/m, 'the fleet.nodes entry'; like $out, qr/^10\.0\.0\.9\s+answering\s+ns5\.home\.test/m, 'the fleet.dns node too' or diag $out;
    # fleet.dns as a list: every dns node listed
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.0.0.5]\n  dns: [10.0.0.9, 10.0.0.19]\n");
    $fake->{health}{'10.0.0.19'} = { ok => 1, hearthd => '0.57.0', name => 'ns6.home.test' };
    ($rc, $out, $err) = run('fleet', 'nodes');
    is $rc, 0, 'nodes ok with a list' or diag $err; like $out, qr/^10\.0\.0\.9\s+answering\s+ns5\.home\.test/m, 'the first dns node'; like $out, qr/^10\.0\.0\.19\s+answering\s+ns6\.home\.test/m, 'and the second';
}

done_testing;
