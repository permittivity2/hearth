# The firewall feature: the nftables ruleset derived from the config and the enabled
# features (manifest ports, or a module's firewall_ports), its own table so other
# tables survive a reload, takeover of a foreign /etc/nftables.conf (kept aside,
# ruleset flushed once), reconcile idempotence, nft -c before writing, disable
# putting things back, config checks, the ssh warning, the verbs -- and what a module asks to
# have forwarded (firewall_forward: the edge's gateway), rendered as the forward and nat chains.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Firewall;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features nftables.d);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(firewall web mail dns db login antispam webmail edge);
spew_atomic("$d/config.d/firewall.yml", "features:\n  firewall:\n    enabled: true\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1; $ENV{HEARTH_VIP_DIR} = "$d/vip";

my $conf = "$d/nftables.conf";
my (@cmds, %nft);
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, [@cmd];
    my $line = "@cmd";
    if ($line eq 'nft list table inet hearth') { return $nft{loaded} ? (0, "table inet hearth {\n\tchain input {\n\t}\n}\n", '') : (1, '', "Error: No such file or directory\nlist table inet hearth\n") }
    if ($cmd[0] eq 'nft' && $cmd[1] eq '-c')  { return $nft{bad} ? (1, '', "$cmd[3]:9:9-14: Error: syntax error, unexpected junk\n") : (0, '', '') }
    if ($line eq "nft -f $conf")              { $nft{loaded} = 1; $nft{loads}++; return (0, '', '') }
    if ($line eq 'nft flush ruleset')         { $nft{flushed}++; $nft{loaded} = 0; return (0, '', '') }
    if ($line eq 'nft delete table inet hearth') { $nft{loaded} = 0; return (0, '', '') }
    if ($line eq 'systemctl --no-ask-password is-enabled nftables.service') { return (0, ($nft{boot} ? "enabled\n" : "disabled\n"), '') }
    if ($line eq 'systemctl --no-ask-password enable nftables.service')     { $nft{boot} = 1; return (0, '', '') }
    return (0, '', '');
};
require Hearth::CLI;
my $err = '';
sub cli ($cfg) { open my $e, '>', \$err; return bless { out => \*STDOUT, err => $e, opt => {}, config => $cfg }, 'Hearth::CLI' }
sub fw (%o) {
    my %fcfg = %{ delete $o{fcfg} // {} };
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    return Hearth::Firewall->new(cli => cli($cfg), name => 'firewall', config => $cfg, fcfg => { enabled => 1, %fcfg }, runner => $runner,
                                 conf_file => $conf, include_dir => "$d/nftables.d", is_root => 1, ssh_client => '10.20.1.9', %o);
}
sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }

# ---- defaults
my $m = fw(ports => []);
is_deeply [ $m->admin_nets ], [], 'no admin_nets'; ok $m->icmp, 'ping answered by default'; is_deeply [ $m->open_entries ], [], 'nothing extra';
my $r = $m->render;
like $r, qr/^#!\/usr\/sbin\/nft -f\n# Managed by hearth \(firewall feature\)/, 'header';
like $r, qr/^table inet hearth \{\}\nflush table inet hearth\ntable inet hearth \{$/m, 'the atomic own-table reload idiom';
like $r, qr/type filter hook input priority filter; policy drop;/, 'input closed';
like $r, qr/ct state established,related accept\n\s+ct state invalid drop\n\s+iifname "lo" accept/, 'the basics';
like $r, qr/icmp type echo-request accept\n\s+icmpv6 type echo-request accept/, 'ping';
like $r, qr/icmpv6 type \{ nd-router-advert, nd-neighbor-solicit/, 'IPv6 neighbour discovery always';
like $r, qr/tcp dport 22 accept    # admin_nets not set: ssh from anywhere/, 'ssh from anywhere without admin_nets';
like $r, qr/chain forward \{ type filter hook forward priority filter; policy drop; \}/, 'no forwarding';
like $r, qr/chain output \{ type filter hook output priority filter; policy accept; \}/, 'output open';
like $r, qr/^include "\Q$d\E\/nftables\.d\/\*"\n$/m, 'includes the directory (bad-ips lives there)';
unlike $r, qr/set (admin|trusted)_/, 'no sets without nets';
is $m->summary, 'ssh from anywhere; nothing else open', 'summary';
like join("\n", @{ $m->check->{notes} }), qr/ssh is open to the world: set features\.firewall\.admin_nets/, 'noted';
like $r, qr/udp dport 68 accept    # DHCP client/, 'DHCP client replies';
is $m->status_text, 'not loaded (hearth apply): ssh from anywhere; nothing else open', 'status before loading';
is fw(ports => [], is_root => 0)->status_text, 'ssh from anywhere; nothing else open', 'unprivileged status: no table probe';
unlike fw(ports => [], fcfg => { icmp => 0 })->render, qr/echo-request/, 'icmp: false drops ping';

# ---- the full picture: nets, feature ports, extra ports
my @ports = ({ port => '80', proto => 'tcp', feature => 'web' }, { port => '443', proto => 'tcp', feature => 'web' },
             { port => '53', proto => 'udp', feature => 'dns' }, { port => '53', proto => 'tcp', feature => 'dns' },
             { port => '5432', proto => 'tcp', from => ['10.50.0.0/22'], feature => 'db' });
my %full = (admin_nets => [ '10.20.0.0/22', '2001:DB8::/32' ], trusted_nets => ['10.50.0.0/22'],
            open => [ { port => '6000-6100', proto => 'udp', from => ['203.0.113.0/24'] }, { port => 8443 } ]);
my $f = fw(ports => \@ports, fcfg => \%full);
$r = $f->render;
like $r, qr/^    set admin_v4 \{ type ipv4_addr; flags interval; elements = \{ 10\.20\.0\.0\/22 \} \}$/m, 'admin set v4';
like $r, qr/^    set admin_v6 \{ type ipv6_addr; flags interval; elements = \{ 2001:db8::\/32 \} \}$/m, 'admin set v6, lower-cased';
like $r, qr/^    set trusted_v4 \{ type ipv4_addr; flags interval; elements = \{ 10\.50\.0\.0\/22 \} \}$/m, 'trusted set';
unlike $r, qr/set trusted_v6/, 'no v6 trusted set';
like $r, qr/ip saddr \@trusted_v4 accept\n\s+ip saddr \@admin_v4 tcp dport 22 accept\n\s+ip6 saddr \@admin_v6 tcp dport 22 accept\n/, 'trusted then ssh';
unlike $r, qr/tcp dport 22 accept    # admin_nets/, 'ssh no longer open to all';
like $r, qr/^        tcp dport \{ 53, 80, 443, 8443 \} accept    # dns, open, web$/m, 'tcp ports from anywhere in one set, sorted, credited';
like $r, qr/^        udp dport 53 accept    # dns$/m, 'a single udp port';
like $r, qr/^        ip saddr \{ 10\.50\.0\.0\/22 \} tcp dport 5432 accept    # db$/m, 'a restricted port';
like $r, qr/^        ip saddr \{ 203\.0\.113\.0\/24 \} udp dport 6000-6100 accept    # open$/m, 'a restricted range';
is $f->summary, 'ssh from 10.20.0.0/22, 2001:db8::/32; open 53, 53/udp, 80, 443, 8443; 5432 from 10.50.0.0/22; 6000-6100/udp from 203.0.113.0/24', 'summary';
$nft{loaded} = 1; is_deeply $f->check->{problems}, [], 'good config'; %nft = (); unlike join("\n", @{ $f->check->{notes} }), qr/open to the world/, 'ssh note gone';

# ---- config problems
my $bad = fw(ports => [], fcfg => { admin_nets => [ '300.1.1.1', '10.0.0.0/33', 'ok' ], trusted_nets => '2001:db8::/129',
                                    open => [ { port => 70000 }, { port => 80, proto => 'icmp' }, { port => '10-5' }, { port => 25, from => ['nope'] }, 'x' ] });
my $p = join "\n", @{ $bad->check->{problems} };
like $p, qr/admin_nets: '300\.1\.1\.1' is not a network/, 'octet'; like $p, qr/admin_nets: '10\.0\.0\.0\/33'/, 'prefix'; like $p, qr/admin_nets: 'ok'/, 'word';
like $p, qr/trusted_nets: '2001:db8::\/129'/, 'v6 prefix';
like $p, qr/open: port '70000' is not a port or a range/, 'port'; like $p, qr/open: proto 'icmp' is not tcp or udp/, 'proto'; like $p, qr/open: port '10-5'/, 'range order';
like $p, qr/open: from 'nope' is not a network/, 'from'; like $p, qr/open: every entry is a map/, 'entry shape';
ok !(grep { /not loaded/ } @{ $bad->check->{problems} }), 'no table probe while the config is wrong';

# ---- reconcile: takeover of a foreign file, then idempotent, then a change
spew_atomic($conf, "#!/usr/sbin/nft -f\nflush ruleset\ntable inet filter {\n\tchain input { type filter hook input priority 0; policy drop; }\n}\n");
%nft = (); @cmds = ();
my @ch = $f->reconcile;
like "@ch", qr/kept the previous \Q$conf\E as \Q$conf\E\.before-hearth/, 'foreign file kept aside';
like "@ch", qr/wrote \Q$conf\E \(ssh from 10\.20\.0\.0\/22/, 'written'; like "@ch", qr/loaded the ruleset \(flushed the previous one first\)/, 'flushed once, loaded';
like "@ch", qr/enabled nftables\.service \(loads the ruleset at boot\)/, 'boot';
is slurp($conf), $f->render, 'the file is the render'; like slurp("$conf.before-hearth"), qr/table inet filter/, 'the kept copy';
is $nft{flushed}, 1, 'one flush'; ok $nft{loaded}, 'table loaded'; ok $nft{boot}, 'service enabled';
ok((grep { "@$_" =~ /^nft -c -f .*\.nft$/ } @cmds), 'nft -c before writing');
my @order = map { "@$_" } grep { $_->[0] eq 'nft' && $_->[1] ne 'list' } @cmds;
like "@order", qr/nft -c -f \S+ nft flush ruleset nft -f \Q$conf\E$/, 'check, flush, load -- in that order';
ok -d "$d/nftables.d", 'include directory made';
is_deeply [ $f->reconcile ], [], 'second reconcile: nothing';
is $f->status_text, 'loaded: ssh from 10.20.0.0/22, 2001:db8::/32; open 53, 53/udp, 80, 443, 8443; 5432 from 10.50.0.0/22; 6000-6100/udp from 203.0.113.0/24', 'status when loaded';
is_deeply $f->check->{problems}, [], 'loaded, current: no problems';
my $g = fw(ports => \@ports, fcfg => { %full, icmp => 0 });
like join("\n", @{ $g->check->{notes} }), qr/the rules changed with the config or the features: hearth apply writes/, 'drift noted';
%nft = (loaded => 1, boot => 1); @cmds = ();
@ch = $g->reconcile;
like "@ch", qr/^updated \Q$conf\E .* loaded the ruleset$/, 'updated and loaded, no flush, no kept copy';
is $nft{flushed}, undef, 'no flush on an update'; unlike slurp($conf), qr/echo-request/, 'new content';
# a ruleset nft rejects is never written
$nft{bad} = 1;
my $before = slurp($conf);
my $h = fw(ports => \@ports, fcfg => { %full, open => [ { port => 1 } ] });
eval { $h->reconcile }; like $@, qr/the derived ruleset does not parse: .*syntax error, unexpected junk/, 'nft -c failure dies';
is slurp($conf), $before, 'file untouched'; $nft{bad} = 0;
# not loaded (a reboot without nftables.service, say): loads again without rewriting
%nft = (loaded => 0, boot => 1);
is_deeply [ $g->reconcile ], ['loaded the ruleset'], 'reload only';
# dry run
{ local $g->{cli}{opt}{'dry-run'} = 1; my $k = fw(ports => \@ports, fcfg => { %full, icmp => 1 }); $k->{cli}{opt}{'dry-run'} = 1; my $saved = slurp($conf);
  like join("\n", $k->reconcile), qr/^would update \Q$conf\E/, 'dry run says'; is slurp($conf), $saved, 'and changes nothing'; }

# ---- the ssh warning
ok Hearth::Firewall::_in_nets('10.20.1.9', '10.20.0.0/22'), 'inside'; ok !Hearth::Firewall::_in_nets('10.21.1.9', '10.20.0.0/22'), 'outside';
ok Hearth::Firewall::_in_nets('10.20.1.9', '192.0.2.1', '10.20.1.9'), 'a bare address is a /32'; ok Hearth::Firewall::_in_nets('2001:db8::1', '10.20.0.0/22'), 'IPv6 client: no false alarm';
$err = ''; %nft = (loaded => 1, boot => 1);
fw(ports => \@ports, fcfg => \%full, ssh_client => '192.0.2.7')->reconcile;
like $err, qr/warning: firewall: your ssh client 192\.0\.2\.7 is outside admin_nets -- this session keeps working/, 'warned';
$err = ''; fw(ports => \@ports, fcfg => \%full, ssh_client => '10.20.1.9')->reconcile; is $err, '', 'no warning from inside';
$err = ''; fw(ports => \@ports, fcfg => { %full, admin_nets => [] })->reconcile; is $err, '', 'no admin_nets: nothing to warn about';

# ---- disabled: the table goes, the kept file comes back
%nft = (loaded => 1, boot => 1); @cmds = ();
@ch = $g->disabled;
is_deeply \@ch, [ 'deleted table inet hearth (input is open again)', "put back the $conf from before hearth" ], 'disabled';
like slurp($conf), qr/table inet filter/, 'the foreign file is back'; ok !-e "$conf.before-hearth", 'kept copy consumed'; ok !$nft{loaded}, 'table gone';
is_deeply [ $g->disabled ], [], 'disabled twice: nothing (the file is not ours, the table is gone)';
# ours, nothing kept: a file with no rules of its own
spew_atomic($conf, $g->render); %nft = (loaded => 1);
@ch = $g->disabled;
like "@ch", qr/left \Q$conf\E with no rules of its own/, 'minimal file';
like slurp($conf), qr/^#!\/usr\/sbin\/nft -f\n# Written by hearth when its firewall feature was disabled.*\ninclude "\Q$d\E\/nftables\.d\/\*"\n$/s, 'still includes the directory';

# ---- the enabled features decide the ports
spew_atomic("$d/config.d/$_.yml", "features:\n  $_:\n    enabled: true\n") for qw(web mail dns login antispam webmail);
spew_atomic("$d/config.d/db.yml", "features:\n  db:\n    enabled: true\n    listen: [10.50.0.5]\n    allow: [10.50.0.0/22]\n");
my $real = fw();
my @got = sort map { "$_->{feature} $_->{port}/$_->{proto}" . ($_->{from} ? ' from ' . join(',', @{ $_->{from} }) : '') } $real->feature_ports;
is_deeply \@got, [ 'db 5432/tcp from 10.50.0.0/22', 'dns 53/tcp', 'dns 53/udp', 'mail 143/tcp', 'mail 25/tcp', 'mail 587/tcp', 'mail 993/tcp', 'web 443/tcp', 'web 80/tcp' ],
    'manifest ports for web; the modules speak for dns (udp too), mail, db (from its allow nets); login/antispam/webmail open nothing' or diag explain \@got;
spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n    submission: false\n");
ok !(grep { $_->{port} eq '587' } fw()->feature_ports), 'no submission, no 587';
spew_atomic("$d/config.d/db.yml", "features:\n  db:\n    enabled: true\n");
ok !(grep { $_->{feature} eq 'db' } fw()->feature_ports), 'db without allow nets opens nothing';

# ---- verbs
%nft = (loaded => 1, boot => 1);
my ($rc, $out, $x) = run_verb($f, 'status');
is $rc, 0, 'status ok';
like $out, qr/^firewall: loaded -- \Q$conf\E\n  ssh:      from 10\.20\.0\.0\/22, 2001:db8::\/32\n  trusted:  10\.50\.0\.0\/22\n  ping:     answered\n  dns:      53\/tcp from anywhere\n  dns:      53\/udp from anywhere\n  web:      80\/tcp from anywhere\n  web:      443\/tcp from anywhere\n  db:       5432\/tcp from 10\.50\.0\.0\/22\n  open:     6000-6100\/udp from 203\.0\.113\.0\/24\n  open:     8443\/tcp from anywhere\n$/, 'status text' or diag $out;
($rc, $out) = run_verb($f, 'status', '--json');
like $out, qr/"loaded" : 1/, 'json'; like $out, qr/"ssh_from" : \[\s*"10\.20\.0\.0\/22"/, 'json ssh';
%nft = (loaded => 0);
($rc, $out) = run_verb($f, 'status'); is $rc, 1, 'not loaded: exit 1'; like $out, qr/NOT loaded \(hearth apply\)/, 'said';
($rc, $out) = run_verb($f, 'rules'); is $out, $f->render . "\n", 'rules prints the render';
($rc, $out) = run_verb($f, 'test'); like $out, qr/^ok: the derived ruleset parses \(\d+ lines; ssh from 10\.20/, 'test ok';
$nft{bad} = 1; ($rc, $out, $x) = run_verb($f, 'test'); like $x, qr/does not parse/, 'test fails loudly'; $nft{bad} = 0;
%nft = (loaded => 1); ($rc, $out) = run_verb($f, 'live'); like $out, qr/^table inet hearth \{\n\tchain input/, 'live prints the kernel table';
%nft = (loaded => 0); ($rc, $out, $x) = run_verb($f, 'live'); like $x, qr/table inet hearth is not loaded \(hearth apply\)/, 'live when missing';
($rc, $out, $x) = run_verb($f, 'rules', 'extra'); like $x, qr/^usage: hearth firewall rules/, 'usage';

# ---- forwarding: nothing unless a module asks (firewall_forward); the edge's gateway asks for the data network
# out of the public interface, masqueraded -- the forward chain gets rules, a nat chain appears
my @fwd = ({ in => 'eth1', out => 'eth0', net => '198.51.100.0/24', masquerade => 1, feature => 'edge', what => 'gateway',
             comment => "gateway: the fleet's outbound", nat_comment => "gateway: leaves as this edge's public address" });
my $gw = fw(ports => [], fcfg => { admin_nets => ['203.0.113.0/24'] }, forwards => \@fwd);
$r = $gw->render;
like $r, qr/^    chain forward \{\n        type filter hook forward priority filter; policy drop;\n        ct state invalid drop\n        ct state established,related accept\n        iifname "eth1" oifname "eth0" ip saddr 198\.51\.100\.0\/24 accept    # gateway: the fleet's outbound\n    \}$/m, 'the forward chain: the data network from its interface out of the public one, the replies back as established' or diag $r;
like $r, qr/^    chain postrouting \{\n        type nat hook postrouting priority srcnat; policy accept;\n        oifname "eth0" ip saddr 198\.51\.100\.0\/24 masquerade    # gateway: leaves as this edge's public address\n    \}$/m, 'the nat chain: only that network, only out of the public interface, as this node\'s address there';
like $r, qr/    \}\n    chain forward \{.*\n    \}\n    chain postrouting \{.*\n    \}\n    chain output \{/s, 'input, forward, postrouting, output -- in that order, one table';
unlike $r, qr/chain forward \{ type filter hook forward priority filter; policy drop; \}/, 'the one-line drop is gone';
is scalar(() = $r =~ /masquerade/g), 1, 'one masquerade line: nothing else is NATed';
is $gw->summary, 'ssh from 203.0.113.0/24; nothing else open; gateway for 198.51.100.0/24 in eth1 out eth0 (nat)', 'the summary says gateway';
unlike fw(ports => [], forwards => [])->render, qr/postrouting|masquerade|oifname/, 'no forwards: no nat, no forward rule (the pool of one)';
like fw(ports => [], forwards => [])->render, qr/chain forward \{ type filter hook forward priority filter; policy drop; \}/, 'and the one-line drop as ever';
# a forward without masquerade: no nat chain
my $plain = fw(ports => [], forwards => [ { in => 'eth1', out => 'eth2', net => '198.51.100.0/24', feature => 'x' } ])->render;
like $plain, qr/iifname "eth1" oifname "eth2" ip saddr 198\.51\.100\.0\/24 accept    # x$/m, 'forwarded, credited to the feature'; unlike $plain, qr/postrouting|masquerade/, 'no nat chain';
%nft = (loaded => 1, boot => 1);
($rc, $out) = run_verb($gw, 'status');
like $out, qr/^  forward:  198\.51\.100\.0\/24 in eth1 -> out eth0, nat to this node's address there \(edge gateway\)$/m, 'status lists it' or diag $out;
($rc, $out) = run_verb($gw, 'status', '--json');
is_deeply JSON::PP->new->decode($out)->{forwards}, [ { in => 'eth1', out => 'eth0', net => '198.51.100.0/24', masquerade => 1, feature => 'edge' } ], 'json: forwards';
# asked of the real module: the edge feature enabled with a gateway, placed on this machine's interfaces
{
    require Hearth::Edge; require Hearth::Node;
    spew_atomic("$d/config.d/edge.yml", "features:\n  edge:\n    enabled: true\n    gateway: 198.51.100.254\n");
    my $ip = sub (@cmd) {
        my $o = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
        my $line = "@cmd";
        return (0, "2: eth0    inet 203.0.113.11/24 brd 203.0.113.255 scope global eth0\\       valid_lft forever preferred_lft forever\n3: eth1    inet 198.51.100.1/24 brd 198.51.100.255 scope global eth1\\       valid_lft forever preferred_lft forever\n", '') if $line eq 'ip -4 -o addr show scope global';
        return (0, "default via 203.0.113.1 dev eth0 proto static\n", '') if $line eq 'ip -4 route show default';
        return (0, '', '');
    };
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $c = cli($cfg);
    $c->{module}{edge} = Hearth::Edge->new(cli => $c, name => 'edge', config => $cfg, fcfg => $cfg->feature('edge'), runner => $ip, nginx_dir => "$d/nginx", state_file => "$d/edge-routes.json", node_ips => ['203.0.113.11'], sysctl_file => "$d/sysctl.conf");
    my $real = Hearth::Firewall->new(cli => $c, name => 'firewall', config => $cfg, fcfg => { enabled => 1 }, runner => $runner, conf_file => $conf, include_dir => "$d/nftables.d", is_root => 0, ports => [],
                                     ifaces => [ { iface => 'eth0', address => '203.0.113.11', prefix => 24, secondary => 0 }, { iface => 'eth1', address => '198.51.100.1', prefix => 24, secondary => 0 } ]);
    is_deeply [ $real->forward_rules ], [ { in => 'eth1', out => 'eth0', net => '198.51.100.0/24', masquerade => 1, feature => 'edge', what => 'gateway', comment => "gateway: the fleet's outbound", nat_comment => "gateway: leaves as this edge's public address" } ], 'the edge module asked, its answer credited to it' or diag explain [ $real->forward_rules ];
    my $rr = $real->render;
    like $rr, qr/oifname "eth0" ip saddr 198\.51\.100\.0\/24 masquerade/, 'rendered'; like $rr, qr/iifname "eth1" ip saddr 198\.51\.100\.0\/24 ip daddr 224\.0\.0\.18 ip protocol 112 accept    # vrrp: edge 198\.51\.100\.254/, 'and the gateway\'s VRRP on the data interface, from the vip work';
    like $real->summary, qr/vrrp on eth1 from 198\.51\.100\.0\/24; gateway for 198\.51\.100\.0\/24 in eth1 out eth0 \(nat\)$/, 'summary: vrrp and the gateway';
    spew_atomic("$d/config.d/edge.yml", "features:\n  edge:\n    enabled: true\n");
    $c = cli(Hearth::Config->new(conf_path => "$d/hearth.conf"));
    $c->{module}{edge} = Hearth::Edge->new(cli => $c, name => 'edge', config => $c->{config}, fcfg => $c->{config}->feature('edge'), runner => $ip, nginx_dir => "$d/nginx", state_file => "$d/edge-routes.json", node_ips => ['203.0.113.11']);
    is_deeply [ Hearth::Firewall->new(cli => $c, name => 'firewall', config => $c->{config}, fcfg => { enabled => 1 }, runner => $runner, conf_file => $conf, include_dir => "$d/nftables.d", is_root => 0, ports => [])->forward_rules ], [], 'an edge without a gateway asks for nothing';
    unlink "$d/config.d/edge.yml";
}

# ---- behind the edges (fleet.edges): the ports the edge routes to a node open only to the edges, the trusted and the
# admin networks; a suite without fleet.edges, and public: true, are as before; the edge's own ports (public => 1) stay public
{
    my @p = ({ port => '80', proto => 'tcp', feature => 'web' }, { port => '443', proto => 'tcp', feature => 'web' }, { port => '53', proto => 'udp', feature => 'dns' }, { port => '53', proto => 'tcp', feature => 'dns' },
             { port => '25', proto => 'tcp', feature => 'mail' }, { port => '8443', proto => 'tcp', from => ['198.51.100.1/32'], feature => 'web' }, { port => '5432', proto => 'tcp', from => ['10.50.0.0/22'], feature => 'db' },
             { port => '8470', proto => 'tcp', from => ['10.50.0.9/32'], feature => 'fleet' });
    my %nets = (admin_nets => ['10.20.0.0/22'], trusted_nets => ['10.50.0.0/22']);
    # without fleet.edges: everything as before
    my $plain = fw(ports => \@p, fcfg => \%nets);
    ok !$plain->behind_edges, 'no fleet.edges: not behind edges';
    like $plain->render, qr/^        tcp dport \{ 25, 53, 80, 443 \} accept    # dns, mail, web$/m, 'the routed ports from anywhere';
    is_deeply [ $plain->limited_ports ], [], 'nothing limited'; unlike join("\n", @{ $plain->check->{notes} }), qr/edges/, 'no note';
    # with fleet.edges
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  edges: [198.51.100.1, 198.51.100.2]\n");
    my $b = fw(ports => \@p, fcfg => \%nets);
    ok $b->behind_edges, 'behind the edges'; is_deeply [ $b->edges ], ['198.51.100.1/32', '198.51.100.2/32'], 'the edges as /32s';
    my $r = $b->render;
    like $r, qr/^        ip saddr \{ 198\.51\.100\.1\/32, 198\.51\.100\.2\/32, 10\.50\.0\.0\/22, 10\.20\.0\.0\/22 \} tcp dport \{ 25, 53, 80, 443 \} accept    # behind the edges: dns, mail, web$/m, 'the routed tcp ports: one line, from the edges, the trusted and the admin networks' or diag $r;
    like $r, qr/^        ip saddr \{ 198\.51\.100\.1\/32, 198\.51\.100\.2\/32, 10\.50\.0\.0\/22, 10\.20\.0\.0\/22 \} udp dport 53 accept    # behind the edges: dns$/m, '53/udp likewise';
    unlike $r, qr/^        (tcp|udp) dport (?!68 accept    # DHCP)[^\n]*accept/m, 'not one port from anywhere (the DHCP client reply aside)' or diag $r;
    like $r, qr/^        ip saddr \{ 10\.50\.0\.0\/22 \} tcp dport 5432 accept    # db$/m, 'a port with its own from is as it was';
    like $r, qr/^        ip saddr \{ 198\.51\.100\.1\/32 \} tcp dport 8443 accept    # web$/m, 'the edge listener too';
    is_deeply [ sort map { "$_->{port}/$_->{proto}" } $b->limited_ports ], [sort qw(25/tcp 53/tcp 53/udp 80/tcp 443/tcp)], 'the limited set';
    is $b->summary, 'ssh from 10.20.0.0/22; open to the edges only: 25, 53, 53/udp, 80, 443; 8443 from 198.51.100.1/32; 5432 from 10.50.0.0/22; 8470 from 10.50.0.9/32', 'the summary says so';
    like join("\n", @{ $b->check->{notes} }), qr/^behind the edges \(fleet\.edges\): 25, 53, 53\/udp, 80, 443 open only to the edges \(198\.51\.100\.1, 198\.51\.100\.2\) and the trusted\/admin networks -- features\.firewall\.public: true opens them to everyone$/m, 'the doctor\'s one note' or diag explain $b->check;
    is scalar(grep { /edges/ } @{ $b->check->{notes} }), 1, 'one note';
    %nft = (loaded => 1, boot => 1);
    my ($rc, $out) = run_verb($b, 'status');
    like $out, qr/^  web:      80\/tcp from the edges \(198\.51\.100\.1, 198\.51\.100\.2\) and the trusted\/admin networks$/m, 'status: from the edges' or diag $out;
    like $out, qr/^  db:       5432\/tcp from 10\.50\.0\.0\/22$/m, 'a restricted port as before';
    ($rc, $out) = run_verb($b, 'status', '--json');
    is scalar(grep { $_->{limited} } @{ JSON::PP->new->decode($out)->{ports} }), 5, 'json: the limited entries marked';
    # no trusted or admin nets: the edges alone
    my $only = fw(ports => \@p, fcfg => {});
    like $only->render, qr/^        ip saddr \{ 198\.51\.100\.1\/32, 198\.51\.100\.2\/32 \} tcp dport \{ 25, 53, 80, 443 \} accept    # behind the edges: dns, mail, web$/m, 'the edges alone';
    like join("\n", @{ $only->check->{notes} }), qr/open only to the edges \(198\.51\.100\.1, 198\.51\.100\.2\) -- features/, 'the note without the networks';
    is $only->summary, 'ssh from anywhere; open to the edges only: 25, 53, 53/udp, 80, 443; 8443 from 198.51.100.1/32; 5432 from 10.50.0.0/22; 8470 from 10.50.0.9/32', 'summary: no "nothing else open" beside it';
    # public: true keeps the old behaviour
    my $pub = fw(ports => \@p, fcfg => { %nets, public => 1 });
    ok !$pub->behind_edges, 'public: true: not limited';
    like $pub->render, qr/^        tcp dport \{ 25, 53, 80, 443 \} accept    # dns, mail, web$/m, 'everything from anywhere again';
    is_deeply [ $pub->limited_ports ], [], 'nothing limited'; unlike join("\n", @{ $pub->check->{notes} }), qr/edges/, 'no note';
    # the edge's own ports are marked public and stay so (it is the front door); a port outside the routed set is not limited either
    my $edge = fw(ports => [ { port => '80', proto => 'tcp', feature => 'edge', public => 1 }, { port => '443', proto => 'tcp', feature => 'edge', public => 1 }, { port => '53', proto => 'udp', feature => 'edge', public => 1 },
                             { port => '53', proto => 'udp', feature => 'dns' }, { port => '8080', proto => 'tcp', feature => 'x' } ], fcfg => \%nets);
    like $edge->render, qr/^        tcp dport \{ 80, 443, 8080 \} accept    # edge, x$/m, 'the edge\'s 80/443 from anywhere, and a port the edge never routes';
    like $edge->render, qr/^        udp dport 53 accept    # edge$/m, 'and its 53';
    like $edge->render, qr/^        ip saddr \{ [^}]+ \} udp dport 53 accept    # behind the edges: dns$/m, 'a dns feature beside it: its 53/udp limited (the edge\'s own line opens the port anyway)';
    # asked of the real modules: the edge module marks its ports public, the web feature's are limited, the mail feature's
    # PROXY ports keep their own from (the edges)
    {
        require Hearth::Edge;
        spew_atomic("$d/config.d/edge.yml", "features:\n  edge:\n    enabled: true\n    routes:\n      sites: { www.home.test: 10.50.0.7 }\n");
        my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
        my $c = cli($cfg);
        $c->{module}{edge} = Hearth::Edge->new(cli => $c, name => 'edge', config => $cfg, fcfg => $cfg->feature('edge'), runner => sub { (0, '', '') }, nginx_dir => "$d/nginx", state_file => "$d/edge-routes.json", node_ips => ['203.0.113.11']);
        my $real = Hearth::Firewall->new(cli => $c, name => 'firewall', config => $cfg, fcfg => { enabled => 1, %nets }, runner => $runner, conf_file => $conf, include_dir => "$d/nftables.d", is_root => 0);
        my %got = map { ("$_->{feature} $_->{port}/$_->{proto}" => ($_->{limited} ? 'limited' : $_->{public} ? 'public' : ($_->{from} && @{ $_->{from} }) ? 'from ' . join(',', @{ $_->{from} }) : 'anywhere')) } $real->all_ports;
        is $got{'edge 80/tcp'}, 'public', 'the edge\'s 80 public'; is $got{'edge 443/tcp'}, 'public', 'and 443';
        is $got{'web 80/tcp'}, 'limited', 'the web feature\'s 80 limited'; is $got{'web 443/tcp'}, 'limited', 'and 443';
        is $got{'mail 25/tcp'}, 'limited', 'mail 25 limited'; is $got{'mail 10025/tcp'}, 'from 198.51.100.1/32,198.51.100.2/32', 'the PROXY port from the edges as the mail module says';
        is $got{'dns 53/udp'}, 'limited', 'dns 53/udp limited';
        ok !(grep { $_ eq 'anywhere' } values %got), 'nothing from anywhere on this node' or diag explain \%got;
        like $real->render, qr/^        tcp dport \{ 80, 443 \} accept    # edge$/m, 'rendered: the edge\'s ports public';
        like $real->render, qr/tcp dport \{ 25, 53, 80, 143, 443, 993 \} accept    # behind the edges: dns, mail, web$/m, 'the others limited' or diag $real->render;
        unlink "$d/config.d/edge.yml";
    }
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
}

# a node without the feature: the doctor's note about a ruleset Hearth did not write (Hearth::CLI::doctor_data asks)
is_deeply [ Hearth::Firewall::foreign_ruleset_note('') ], [], 'empty ruleset: nothing';
is_deeply [ Hearth::Firewall::foreign_ruleset_note("table inet badips {\n\tset badipv4 {\n\t\ttype ipv4_addr\n\t\tflags interval,timeout\n\t}\n}\n") ], [], 'a table that only holds a set (bad-ips): nothing filters, nothing said';
like((Hearth::Firewall::foreign_ruleset_note("table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tct state established,related accept\n\t}\n\tchain output {\n\t\ttype filter hook output priority filter; policy drop;\n\t}\n}\ntable inet badips {\n\tset badipv4 {\n\t\ttype ipv4_addr\n\t}\n}\n"))[0],
     qr/^this node runs a firewall Hearth did not write \(nftables: inet filter, inet badips; the firewall feature is off\): Hearth does not know what it lets through -- `hearth enable firewall` takes it over/, 'the OS\'s own filter with hooks: the note names the tables');
is_deeply [ Hearth::Firewall::foreign_ruleset_note("table inet hearth {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n") ], [], 'Hearth\'s own table: nothing';

done_testing;
