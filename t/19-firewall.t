# The firewall feature: the nftables ruleset derived from the config and the enabled
# features (manifest ports, or a module's firewall_ports), its own table so other
# tables survive a reload, takeover of a foreign /etc/nftables.conf (kept aside,
# ruleset flushed once), reconcile idempotence, nft -c before writing, disable
# putting things back, config checks, the ssh warning, the verbs.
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
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(firewall web mail dns db login antispam webmail);
spew_atomic("$d/config.d/firewall.yml", "features:\n  firewall:\n    enabled: true\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;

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

# a node without the feature: the doctor's note about a ruleset Hearth did not write (Hearth::CLI::doctor_data asks)
is_deeply [ Hearth::Firewall::foreign_ruleset_note('') ], [], 'empty ruleset: nothing';
is_deeply [ Hearth::Firewall::foreign_ruleset_note("table inet badips {\n\tset badipv4 {\n\t\ttype ipv4_addr\n\t\tflags interval,timeout\n\t}\n}\n") ], [], 'a table that only holds a set (bad-ips): nothing filters, nothing said';
like((Hearth::Firewall::foreign_ruleset_note("table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tct state established,related accept\n\t}\n\tchain output {\n\t\ttype filter hook output priority filter; policy drop;\n\t}\n}\ntable inet badips {\n\tset badipv4 {\n\t\ttype ipv4_addr\n\t}\n}\n"))[0],
     qr/^this node runs a firewall Hearth did not write \(nftables: inet filter, inet badips; the firewall feature is off\): Hearth does not know what it lets through -- `hearth enable firewall` takes it over/, 'the OS\'s own filter with hooks: the note names the tables');
is_deeply [ Hearth::Firewall::foreign_ruleset_note("table inet hearth {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n") ], [], 'Hearth\'s own table: nothing';

done_testing;
