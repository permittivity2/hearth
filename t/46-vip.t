# The floating addresses (Hearth::VIP, docs/redundancy.md): the deterministic rules (router id,
# priority, placement on this node's interfaces), the config checks, keepalived.conf as rendered
# with the default track script and a module's own, the notify script and the holder flag, the
# firewall's VRRP rule, the apply step against a fake systemd/apt (install, write, gate, reload,
# teardown), `hearth status` and the doctor, the fleet overview carrying vips -- and the pool-of-one
# invariant: with no vip configured, nothing of this exists and not one command runs for it.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use JSON::PP ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Features;
use Hearth::Systemd;
use Hearth::Node;
use Hearth::State;
use Hearth::Apply;
use Hearth::Module;
use Hearth::CLI;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::VIP;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state vip nftables.d);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/web.yml", "name: web\nsummary: w\npackages: [nginx]\nunits: [nginx.service]\nports: [80, 443]\n");
spew_atomic("$d/features/demo.yml", "name: demo\nsummary: a module with its own track\nmodule: Hearth::Module::DemoVIP\nunits: []\n");
spew_atomic("$d/features/db.yml", "name: db\nsummary: d\npackages: [postgresql]\nmanagers:\n  systemd: { units: [postgresql.service] }\n  patroni: { units: [patroni.service], mask: [postgresql.service] }\ndefault_manager: systemd\n");
spew_atomic("$d/features/firewall.yml", slurp("$root/features/firewall.yml"));
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_VIP_DIR} = "$d/vip"; $ENV{HEARTH_KEEPALIVED_CONF} = "$d/keepalived.conf";
$ENV{HEARTH_NFTABLES_CONF} = "$d/nftables.conf"; $ENV{HEARTH_NFTABLES_D} = "$d/nftables.d";

{   # a module whose health is more than "the unit runs": the database leader's shape
    package Hearth::Module::DemoVIP;
    use parent 'Hearth::Module';
    $INC{'Hearth/Module/DemoVIP.pm'} = __FILE__;      # the CLI's loader requires it by file name
    our $TRACK = { script => '/usr/bin/curl -sf -o /dev/null http://127.0.0.1:8008/leader', interval => 2, weight => 50, preempt => 1 };
    sub vip_track ($self) { return $TRACK }
    sub tls_names ($self) { return ('Demo.home.test', 'app.home.test', 'app.home.test') }    # what vips[].hosts is read from (lower-cased, sorted, once each)
}

my $NOTIFY = '/usr/libexec/hearth/hearth-vip-notify';
my @eth = ({ iface => 'eth0', address => '203.0.113.5', prefix => 24, secondary => 0 }, { iface => 'eth1', address => '198.51.100.77', prefix => 22, secondary => 0 });

# ---- the rules every member agrees on ------------------------------------------------------------
is Hearth::VIP::router_id('203.0.113.240'), 240, 'router id = the last octet';
is Hearth::VIP::priority('203.0.113.5'), 105, 'priority 100 + last octet mod 50';
is Hearth::VIP::priority('203.0.113.55'), 105, '.55 and .5 tie (the higher address wins the tie)';
is Hearth::VIP::priority('203.0.113.249'), 149, 'the top of the range';
is Hearth::VIP::priority('203.0.113.200'), 100, 'the bottom';
ok((!grep { $_ < 100 || $_ > 149 } map { Hearth::VIP::priority("10.0.0.$_") } 1 .. 254), 'every priority within 100..149: a weight of 50 always outranks the base');
is Hearth::VIP::network('203.0.113.77', 24), '203.0.113.0/24', 'network'; is Hearth::VIP::network('198.51.100.77', 22), '198.51.100.0/22', 'network /22';
ok Hearth::VIP::same_net('203.0.113.240', '203.0.113.5', 24), 'same net'; ok !Hearth::VIP::same_net('203.0.114.240', '203.0.113.5', 24), 'other net';
is_deeply Hearth::VIP::place('203.0.113.240', \@eth), $eth[0], 'placed on the interface carrying the vip\'s network';
is_deeply Hearth::VIP::place('198.51.103.9', \@eth), $eth[1], 'a /22: the whole block';
is Hearth::VIP::place('192.0.2.1', \@eth), undef, 'no network for it here';
my @held = (@eth, { iface => 'eth0', address => '203.0.113.240', prefix => 24, secondary => 1 });
is Hearth::VIP::place('203.0.113.240', \@held, { '203.0.113.240' => 1 })->{address}, '203.0.113.5', 'the vip keepalived already holds here is not this node\'s address: the priority comes from the real one';
is Hearth::VIP::place('203.0.113.241', \@held, { '203.0.113.240' => 1 })->{address}, '203.0.113.5', 'nor for a second vip on the same network';

# ---- the interface the modules code against ----------------------------------------------------
sub mod ($name, %f) { return Hearth::Module->new(name => $name, fcfg => { enabled => 1, %f }) }
is Hearth::VIP::of(mod('web', vip => '203.0.113.240')), '203.0.113.240', 'of: the feature\'s vip';
is Hearth::VIP::of(mod('web')), undef, 'of: none set';
is Hearth::VIP::of(mod('web', vip => 'nope')), undef, 'of: not an address -> none';
is Hearth::VIP::of(mod('db', cluster => { vip => '203.0.113.130' })), '203.0.113.130', 'of: the db feature reads cluster.vip';
is Hearth::VIP::of(mod('db', vip => '203.0.113.130')), undef, 'of: features.db.vip is not where the db vip lives';
is Hearth::VIP::of(mod('edge', gateway => '198.51.100.254')), '198.51.100.254', 'of: the edge feature reads `gateway` -- the fleet\'s default route floats between the edges like any vip (docs/edge.md)';
is Hearth::VIP::of(mod('edge', vip => '198.51.100.254')), undef, 'of: features.edge.vip is not where the edge\'s lives';
is Hearth::VIP::key('edge'), 'gateway', 'key: the edge\'s is called gateway'; is Hearth::VIP::key('db'), 'vip', 'key: everyone else\'s is a vip (the db\'s under cluster)';
is Hearth::VIP::held(mod('web')), 1, 'held: the pool of one holds everything';
is Hearth::VIP::held(mod('web', vip => '203.0.113.240')), 0, 'held: a vip and no flag -> not here';
is Hearth::VIP::holder_file('web'), "$d/vip/web", 'the holder flag';
like Hearth::VIP::dir(), qr{^\Q$d\E/vip$}, 'HEARTH_VIP_DIR';
{ local $ENV{HEARTH_VIP_DIR}; is Hearth::VIP::dir(), '/run/hearth/vip', 'the flags live under /run: a reboot starts with none' }
my $cfg_two = { features => { web => { enabled => 1, vip => '203.0.113.240' }, db => { enabled => 1, cluster => { vip => '203.0.113.130' } },
                              mail => { enabled => 0, vip => '203.0.113.99' }, notes => { enabled => 1 }, login => { enabled => 1, vip => 'junk' } } };
is_deeply [ Hearth::VIP::wanted($cfg_two) ], [ { feature => 'db', address => '203.0.113.130' }, { feature => 'web', address => '203.0.113.240' } ],
    'wanted: enabled features with a valid vip, by feature name (a disabled feature\'s and a bad value are not)';
is_deeply [ Hearth::VIP::wanted({}) ], [], 'wanted: nothing';
is_deeply [ Hearth::VIP::wanted({ features => { edge => { enabled => 1, gateway => '198.51.100.254', vip => '203.0.113.9' } } }) ], [ { feature => 'edge', address => '198.51.100.254' } ], 'wanted: an edge\'s gateway, and only that';
# vip_hosts: the site names reached at the vip (what the edge sends there, docs/edge.md) -- the module's tls_names when
# it has them, else its http_sites' hosts made whole with base_domain, else none; the web feature's vip claims none
{
    package Hearth::Module::SiteOnly { use parent 'Hearth::Module'; sub http_sites ($self) { return ({ name => 'cal', host => 'Cal' }, { name => 'x', host => ['x.other.test', 'y'] }) } }
    my $cfgm = Hearth::Config->new(conf_path => "$d/hearth.conf");
    is_deeply [ Hearth::Module::SiteOnly->new(name => 'cal', config => $cfgm, fcfg => {})->vip_hosts ], ['cal.home.test', 'x.other.test', 'y.home.test'], 'vip_hosts: http_sites hosts, made whole with base_domain';
    is_deeply [ Hearth::Module->new(name => 'plain', fcfg => {})->vip_hosts ], [], 'vip_hosts: a module without sites names none';
    is_deeply [ Hearth::Module::DemoVIP->new(name => 'demo', fcfg => {})->vip_hosts ], ['demo.home.test', 'app.home.test', 'app.home.test'], 'vip_hosts: tls_names when the module has them, lower-cased';
    require Hearth::Web;
    is_deeply [ Hearth::Web->new(name => 'web', fcfg => {})->vip_hosts ], [], 'the web feature\'s vip claims no site: the edge pools its sites over the nodes';
}

# ---- the checks ----------------------------------------------------------------------------------
my $asked = 0;
is_deeply [ Hearth::VIP::check({ features => { web => { enabled => 1 } } }, sub { $asked++; \@eth }) ], [], 'no vip: no problems';
is $asked, 0, '... and the interfaces were not asked for (no `ip` on a node without a vip)';
my @p = Hearth::VIP::check($cfg_two, sub { $asked++; \@eth });
is $asked, 1, 'asked once when a vip is configured';
is_deeply \@p, [ "login: vip 'junk' is not an IPv4 address" ], 'the one bad value' or diag explain \@p;
@p = Hearth::VIP::check({ features => { web => { enabled => 1, vip => '192.0.2.10' } } }, \@eth);
like $p[0], qr/^web: vip 192\.0\.2\.10 is on none of this node's networks \(203\.0\.113\.0\/24, 198\.51\.100\.0\/22\) -- it cannot be floated here$/, 'off every network here';
@p = Hearth::VIP::check({ features => { web => { enabled => 1, vip => '203.0.113.0' }, db => { enabled => 1, cluster => { vip => '203.0.113.255' } } } }, \@eth);
is scalar(@p), 2, 'two problems'; like "@p", qr/web: vip 203\.0\.113\.0: the last octet is the VRRP router id and must be 1\.\.254/, 'router id 0'; like "@p", qr/db: vip 203\.0\.113\.255: the last octet/, 'router id 255';
@p = Hearth::VIP::check({ features => { web => { enabled => 1, vip => '203.0.113.240' }, db => { enabled => 1, cluster => { vip => '198.51.100.240' } } } }, \@eth);
is scalar(@p), 2, 'a collision is both features\' problem';
like $p[0], qr/^db: vip 198\.51\.100\.240 shares its last octet \(the VRRP router id 240\) with the web vip$/, 'said from db\'s side';
like $p[1], qr/^web: vip 203\.0\.113\.240 shares its last octet \(the VRRP router id 240\) with the db vip$/, 'and from web\'s';
@p = Hearth::VIP::check({ features => { web => { enabled => 1, vip => '203.0.113.5' } } }, \@eth);
like $p[0], qr/^web: vip 203\.0\.113\.5 is this node's own address; a floating address is one no node owns$/, 'the node\'s own address is not a vip';
is_deeply [ Hearth::VIP::check({ features => { web => { enabled => 1, vip => '203.0.113.240' } } }, \@held) ], [], 'the vip held here (a secondary) is fine';
# the edge's gateway: the same checks, worded with its key
is_deeply [ Hearth::VIP::check({ features => { edge => { enabled => 1, gateway => 'junk' } } }, \@eth) ], [ "edge: gateway 'junk' is not an IPv4 address" ], 'edge: not an address, said as gateway';
like((Hearth::VIP::check({ features => { edge => { enabled => 1, gateway => '192.0.2.254' } } }, \@eth))[0], qr/^edge: gateway 192\.0\.2\.254 is on none of this node's networks/, 'edge: off every network, as gateway');
like((Hearth::VIP::check({ features => { edge => { enabled => 1, gateway => '198.51.100.77' } } }, \@eth))[0], qr/^edge: gateway 198\.51\.100\.77 is this node's own address/, 'edge: the node\'s own address');
is_deeply [ Hearth::VIP::check({ features => { edge => { enabled => 1, gateway => '198.51.100.254' } } }, \@eth) ], [], 'edge: a gateway on the data network is fine';

# ---- the track scripts ---------------------------------------------------------------------------
is_deeply Hearth::VIP::default_track(['nginx.service', 'other.service']), { script => '/usr/bin/systemctl is-active --quiet nginx.service', interval => 2, fall => 2, rise => 2, weight => 0 }, 'the default: the first unit, asked of systemd';
is Hearth::VIP::default_track([]), undef, 'no unit: nothing to track';
is_deeply Hearth::VIP::normalise_track($Hearth::Module::DemoVIP::TRACK, 'demo'), { script => '/usr/bin/curl -sf -o /dev/null http://127.0.0.1:8008/leader', interval => 2, fall => 2, rise => 2, weight => 50, preempt => 1 }, 'a module\'s own: fall and rise default to 2, preempt kept';
is Hearth::VIP::normalise_track(undef, 'x'), undef, 'no hash: no script'; is Hearth::VIP::normalise_track({ interval => 3 }, 'x'), undef, 'no script: none';
like exception(sub { Hearth::VIP::normalise_track({ script => '/bin/true', weight => 300 }, 'x') }), qr/^x: vip_track weight must be a whole number between -253 and 253$/, 'weight range';
like exception(sub { Hearth::VIP::normalise_track({ script => '/bin/true', interval => 0 }, 'x') }), qr/^x: vip_track interval must be a positive whole number$/, 'interval';
like exception(sub { Hearth::VIP::normalise_track({ script => '/bin/sh -c "x"' }, 'x') }), qr/^x: vip_track script must not contain quotes or newlines$/, 'quotes would break the config line';
like exception(sub { Hearth::VIP::normalise_track({ script => '/bin/true', timeout => 5 }, 'x') }), qr/^x: vip_track: unknown key timeout$/, 'exactly the documented keys';
sub exception ($code) { my $r = eval { $code->(); 1 }; return $r ? '' : ($@ =~ s/\s+$//r) }

# the default hook on a real module object, through the CLI's features
my $cli = Hearth::CLI->new(opt => {});
my $webmod = Hearth::Module->new(cli => $cli, name => 'web', fcfg => { enabled => 1 });
is_deeply $webmod->vip_track, { script => '/usr/bin/systemctl is-active --quiet nginx.service', interval => 2, fall => 2, rise => 2, weight => 0 }, 'Hearth::Module::vip_track: the manifest\'s first unit';
is Hearth::Module->new(name => 'web', fcfg => {})->vip_track, undef, 'without a CLI (no manifests): nothing to track';
is_deeply Hearth::Module->new(cli => $cli, name => 'db', fcfg => { enabled => 1, manager => 'patroni' })->vip_track->{script}, '/usr/bin/systemctl is-active --quiet patroni.service', 'the chosen manager\'s unit';

# ---- rendering -----------------------------------------------------------------------------------
my %tracks = (web => Hearth::VIP::default_track(['nginx.service']), db => $Hearth::Module::DemoVIP::TRACK, demo => undef);
my $cfg_r = { features => { web => { enabled => 1, vip => '203.0.113.240' }, db => { enabled => 1, cluster => { vip => '198.51.100.130' } }, demo => { enabled => 1, vip => '203.0.113.7' } } };
my @inst = Hearth::VIP::instances($cfg_r, \@eth, sub ($n) { $tracks{$n} });
is_deeply [ map { [ @$_{qw(feature address iface prefix own router_id priority)} ] } @inst ],
    [ [ 'db', '198.51.100.130', 'eth1', 22, '198.51.100.77', 130, 127 ], [ 'demo', '203.0.113.7', 'eth0', 24, '203.0.113.5', 7, 105 ], [ 'web', '203.0.113.240', 'eth0', 24, '203.0.113.5', 240, 105 ] ],
    'instances: placed, numbered, by feature' or diag explain \@inst;
my $conf = Hearth::VIP::render(@inst);
like $conf, qr/^# Managed by hearth \(vip\) -- do not edit; set or remove features\.<feature>\.vip and run `hearth apply`\.\n/, 'the marker is the first line';
like $conf, qr/^global_defs \{\n    enable_script_security\n    script_user root\n\}\n/m, 'global_defs: scripts as root, checked';
my $web_block = <<"EOT";
vrrp_script hearth_web {
    script "/usr/bin/systemctl is-active --quiet nginx.service"
    interval 2
    fall 2
    rise 2
    weight 0
}

vrrp_instance hearth_web {
    state BACKUP
    interface eth0
    virtual_router_id 240
    priority 105
    advert_int 1
    nopreempt
    garp_master_delay 1
    garp_master_refresh 60
    virtual_ipaddress {
        203.0.113.240/24 dev eth0
    }
    track_script {
        hearth_web
    }
    notify_master "$NOTIFY web MASTER"
    notify_backup "$NOTIFY web BACKUP"
    notify_fault  "$NOTIFY web FAULT"
    notify_stop   "$NOTIFY web STOP"
}
EOT
like $conf, qr/\n\Q$web_block\E\z/, 'the web instance, exactly' or diag $conf;
like $conf, qr/vrrp_script hearth_db \{\n    script "\/usr\/bin\/curl -sf -o \/dev\/null http:\/\/127\.0\.0\.1:8008\/leader"\n    interval 2\n    fall 2\n    rise 2\n    weight 50\n\}/, 'the module\'s own script with its weight';
my ($db_inst) = $conf =~ /(vrrp_instance hearth_db \{.*?\n\})/s;
unlike $db_inst, qr/nopreempt/, 'preempt => 1: no nopreempt, the weight decides';
like $db_inst, qr/interface eth1\n    virtual_router_id 130\n    priority 127\n/, 'db on eth1, id 130, priority 100 + 77 mod 50';
like $db_inst, qr/198\.51\.100\.130\/22 dev eth1/, 'the prefix of this node\'s address on that network';
my ($demo_inst) = $conf =~ /(vrrp_instance hearth_demo \{.*?\n\})/s;
unlike $conf, qr/vrrp_script hearth_demo/, 'no track for a feature with nothing to track'; unlike $demo_inst, qr/track_script/, '... and no track_script block';
like $demo_inst, qr/nopreempt/, 'no track: nopreempt as ever';
unlike $conf, qr/auth|unicast/, 'no VRRP authentication, no peer list';
is Hearth::VIP::render(), '', 'nothing wanted: no file';
# the edge's gateway renders as every vip does: its instance, the router id its last octet, on the data interface
{
    my @gi = Hearth::VIP::instances({ features => { edge => { enabled => 1, gateway => '198.51.100.254' } } }, \@eth, sub { Hearth::VIP::default_track(['nginx.service', 'hearth-edge-refresh.timer']) });
    is_deeply [ map { [ @$_{qw(feature address iface prefix own router_id priority)} ] } @gi ], [ [ 'edge', '198.51.100.254', 'eth1', 22, '198.51.100.77', 254, 127 ] ], 'the gateway placed on the interface carrying its network, id 254';
    my $gc = Hearth::VIP::render(@gi);
    like $gc, qr/vrrp_instance hearth_edge \{\n    state BACKUP\n    interface eth1\n    virtual_router_id 254\n    priority 127\n    advert_int 1\n    nopreempt\n/, 'an ordinary instance: nopreempt, the holder keeps it until it fails';
    like $gc, qr/198\.51\.100\.254\/22 dev eth1/, 'the address with the prefix of this node\'s on that network';
    like $gc, qr/vrrp_script hearth_edge \{\n    script "\/usr\/bin\/systemctl is-active --quiet nginx\.service"/, 'tracking the edge\'s first unit, nginx (the default track)';
    like $gc, qr/notify_master "\Q$NOTIFY\E edge MASTER"/, 'the notify writes the edge\'s flag (Hearth::VIP::held for the edge)';
    is Hearth::VIP::summary(@gi), 'edge 198.51.100.254 on eth1', 'summary';
}
is Hearth::VIP::render({ feature => 'web', address => '192.0.2.1', problem => 'x' }), '', 'a vip with a problem is not rendered';
is Hearth::VIP::summary(@inst), 'db 198.51.100.130 on eth1, demo 203.0.113.7 on eth0, web 203.0.113.240 on eth0', 'summary';
ok((grep { $_->{problem} } Hearth::VIP::instances({ features => { web => { enabled => 1, vip => '192.0.2.1' } } }, \@eth)), 'an instance that cannot be placed carries its problem');

# ---- the notify script and the holder flag -------------------------------------------------------
my $script = "$root/bin/hearth-vip-notify";
like slurp("$root/debian/hearthd.install"), qr/^bin\/hearth-vip-notify usr\/libexec\/hearth$/m, 'shipped to usr/libexec/hearth';
my $vipmod = mod('web', vip => '203.0.113.240');
is system($^X, $script, 'web', 'MASTER'), 0, 'MASTER: exit 0';
ok -f "$d/vip/web", 'the flag is written'; like slurp("$d/vip/web"), qr/^MASTER since \d{4}-\d\d-\d\dT/, 'and says since when';
like slurp("$d/vip/web.state"), qr/^MASTER \d{4}-/, 'the state file'; is Hearth::VIP::held($vipmod), 1, 'held() sees it';
is system($^X, $script, 'web', 'BACKUP'), 0, 'BACKUP: exit 0'; ok !-e "$d/vip/web", 'the flag goes'; like slurp("$d/vip/web.state"), qr/^BACKUP /, 'state BACKUP'; is Hearth::VIP::held($vipmod), 0, 'not held';
is system($^X, $script, 'web', 'master'), 0, 'lower case accepted'; ok -f "$d/vip/web", 'flag back';
is system($^X, $script, 'web', 'FAULT'), 0, 'FAULT'; ok !-e "$d/vip/web", 'flag gone on FAULT'; like slurp("$d/vip/web.state"), qr/^FAULT /, 'state FAULT';
is system($^X, $script, 'web', 'STOP'), 0, 'STOP'; like slurp("$d/vip/web.state"), qr/^STOP /, 'state STOP';
isnt system("$^X $script web BOGUS 2>/dev/null"), 0, 'an unknown state is refused';
isnt system("$^X $script 'Web;rm' MASTER 2>/dev/null"), 0, 'a bad feature name is refused';
isnt system("$^X $script web 2>/dev/null"), 0, 'a missing state is refused';
ok !-e "$d/vip/Web;rm", 'nothing written for it';
{   # keepalived runs its scripts under umask 077: the directory and the flags must still be readable by everyone
    local $ENV{HEARTH_VIP_DIR} = "$d/fresh/vip"; my $um = umask 0077;
    is system($^X, $script, 'db', 'MASTER'), 0, 'a missing directory is made'; umask $um;
    ok -d "$d/fresh/vip" && -f "$d/fresh/vip/db", 'made, flag inside';
    is((stat "$d/fresh/vip")[2] & 0777, 0755, 'the directory is 0755 so every reader sees the flags');
    is((stat "$d/fresh")[2] & 0777, 0755, '... and its parent, whatever umask keepalived runs the script under');
    is((stat "$d/fresh/vip/db")[2] & 0777, 0644, 'the flag is readable');
}
like slurp("$root/tmpfiles/hearth.conf"), qr{^d /run/hearth/vip 0755 root root -$}m, 'systemd-tmpfiles makes the directory at boot too';
like slurp("$root/debian/hearthd.install"), qr{^tmpfiles/hearth\.conf usr/lib/tmpfiles\.d$}m, '... and the package ships that';

unlink "$d/vip/web.state";

# ---- the firewall's rule -----------------------------------------------------------------------
require Hearth::Firewall;
my $fw_runner = sub (@cmd) { my $o = ref $cmd[-1] eq 'HASH' ? pop @cmd : {}; return (0, '', '') };
sub fw ($cfgref = undef) {
    my $c = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $fcli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $c }, 'Hearth::CLI';
    return Hearth::Firewall->new(cli => $fcli, name => 'firewall', config => $c, fcfg => { enabled => 1 }, runner => $fw_runner, conf_file => "$d/nftables.conf", include_dir => "$d/nftables.d", is_root => 0, ports => [], ifaces => \@eth);
}
spew_atomic("$d/config.d/firewall.yml", "features:\n  firewall:\n    enabled: true\n");
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n");
my $fw = fw();
my $rules = $fw->render;
unlike $rules, qr/vrrp|igmp|112/, 'no vip: not a VRRP line in the ruleset (the pool of one)';
is_deeply [ $fw->vip_rules ], [], 'no rules';
is $fw->summary, 'ssh from anywhere; nothing else open', 'summary unchanged';
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    vip: 203.0.113.240\n");
$fw = fw();
is_deeply [ $fw->vip_rules ], [ { iface => 'eth0', net => '203.0.113.0/24', features => ['web 203.0.113.240'] } ], 'one rule per interface and network';
$rules = $fw->render;
like $rules, qr/^        iifname "eth0" ip saddr 203\.0\.113\.0\/24 ip daddr 224\.0\.0\.18 ip protocol 112 accept    # vrrp: web 203\.0\.113\.240$/m, 'VRRP from the vip\'s network on its interface, to the group';
like $rules, qr/^        iifname "eth0" ip protocol igmp accept    # multicast membership \(vrrp\)$/m, 'IGMP on that interface (a snooping switch keeps the group flowing)';
like $fw->summary, qr/; vrrp on eth0 from 203\.0\.113\.0\/24$/, 'summary says so';
spew_atomic("$d/config.d/db.yml", "features:\n  db:\n    enabled: true\n    cluster: { vip: 203.0.113.130 }\n");
$fw = fw();
is_deeply [ $fw->vip_rules ], [ { iface => 'eth0', net => '203.0.113.0/24', features => [ 'db 203.0.113.130', 'web 203.0.113.240' ] } ], 'two vips on one network: one rule, both credited';
is scalar(() = $fw->render =~ /ip protocol 112 accept/g), 1, 'one VRRP line';
spew_atomic("$d/config.d/db.yml", "features:\n  db:\n    enabled: true\n    cluster: { vip: 192.0.2.130 }\n");
is_deeply [ fw()->vip_rules ], [ { iface => 'eth0', net => '203.0.113.0/24', features => ['web 203.0.113.240'] } ], 'a vip that cannot be placed here opens nothing';
# the edge's gateway on the data network: VRRP let in there, credited to it
spew_atomic("$d/config.d/edge.yml", "features:\n  edge:\n    enabled: true\n    gateway: 198.51.100.254\n");
is_deeply [ fw()->vip_rules ], [ { iface => 'eth1', net => '198.51.100.0/22', features => ['edge 198.51.100.254'] }, { iface => 'eth0', net => '203.0.113.0/24', features => ['web 203.0.113.240'] } ], 'the gateway: VRRP on the data interface, from the data network (by feature: edge before web)';
like fw()->render, qr/^        iifname "eth1" ip saddr 198\.51\.100\.0\/22 ip daddr 224\.0\.0\.18 ip protocol 112 accept    # vrrp: edge 198\.51\.100\.254$/m, 'the line';
unlink "$d/config.d/edge.yml";
unlink "$d/config.d/db.yml", "$d/config.d/firewall.yml";

# ---- the apply step against a fake world -------------------------------------------------------
my (%unit, %pkg, @cmds, @ip);
my $set_ip = sub (@a) { @ip = map { my $i = $_; sprintf('%d: %s    inet %s/%d brd 203.0.113.255 scope global%s %s\       valid_lft forever preferred_lft forever', 2, $i->{iface}, $i->{address}, $i->{prefix}, $i->{secondary} ? ' secondary' : '', $i->{iface}) } @a };
$set_ip->(@eth);
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, join ' ', @cmd;
    my $prog = shift @cmd;
    if ($prog eq 'ip') { return (0, join("\n", @ip) . "\n", '') }
    if ($prog eq 'systemctl') {
        shift @cmd while @cmd && $cmd[0] =~ /^--/ && $cmd[0] ne '--';
        my $verb = shift @cmd;
        if ($verb eq 'show') {
            my $u = $cmd[-1];
            my $s = $unit{$u} // { LoadState => 'not-found', ActiveState => 'inactive' };
            return (0, join('', map { "$_=" . ($s->{$_} // '') . "\n" } qw(LoadState ActiveState SubState UnitFileState FragmentPath)), '');
        }
        my $runtime = grep { $_ eq '--runtime' } @cmd;
        shift @cmd while @cmd && $cmd[0] =~ /^--/ && $cmd[0] ne '--';
        shift @cmd if @cmd && $cmd[0] eq '--';
        for my $u (@cmd) {
            if    ($verb eq 'mask')   { $unit{$u} = { %{ $unit{$u} // {} }, LoadState => 'masked', ActiveState => 'inactive', UnitFileState => ($runtime ? 'masked-runtime' : 'masked') } }
            elsif ($verb eq 'unmask') { my $rt = ($unit{$u}{UnitFileState} // '') eq 'masked-runtime'; next if ($runtime && !$rt) || (!$runtime && $rt); $unit{$u}{LoadState} = $pkg{ $unit{$u}{pkg} // '' } ? 'loaded' : 'not-found'; $unit{$u}{UnitFileState} = 'disabled' }
            elsif ($verb eq 'start')  { return (1, '', "Unit $u not found.") if ($unit{$u}{LoadState} // '') ne 'loaded'; $unit{$u}{ActiveState} = 'active'; $unit{$u}{starts}++ }
            elsif ($verb eq 'stop')   { $unit{$u}{ActiveState} = 'inactive' }
            elsif ($verb eq 'reload') { $unit{$u}{reloads}++ }
            elsif ($verb eq 'disable') { unlink "$d/etc/multi-user.target.wants/$u" }
        }
        return (0, '', '');
    }
    if ($prog eq 'dpkg-query') { my $p = $cmd[-1]; return $pkg{$p} ? (0, "installed $pkg{$p}", '') : (1, '', 'no packages found') }
    if ($prog eq 'apt-get') {
        return (0, '', '') if $cmd[-1] eq 'update';
        my @i = @cmd[ (grep { $cmd[$_] eq '--' } 0 .. $#cmd)[0] + 1 .. $#cmd ];
        for my $p (@i) {       # "postinst": the unit appears, enabled, and starts unless masked
            $pkg{$p} = '1:2.3.4-1';
            my $u = $p eq 'nginx' ? 'nginx.service' : 'keepalived.service';
            $unit{$u}{pkg} = $p;
            if (($unit{$u}{LoadState} // '') eq 'masked') { $unit{$u}{ActiveState} = 'inactive' }
            else { $unit{$u} = { %{ $unit{$u} // {} }, LoadState => 'loaded', ActiveState => 'active', UnitFileState => 'enabled' } }
            mkdir "$d/etc/multi-user.target.wants"; symlink "/usr/lib/systemd/system/$u", "$d/etc/multi-user.target.wants/$u";
        }
        return (0, '', '');
    }
    if ($prog eq '/usr/sbin/keepalived') { return (0, '', '') }
    return (0, '', '');
};
sub world (%o) {
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $sd  = Hearth::Systemd->new(runner => $runner, etc_dir => "$d/etc");
    my $acli = Hearth::CLI->new(opt => {}); $acli->{config} = $cfg;
    $acli->{node} = Hearth::Node->new(runner => $runner, proc => "$d/noproc"); $acli->{systemd} = $sd;
    return ($cfg, $sd, Hearth::Apply->new(config => $cfg, features => Hearth::Features->new(dir => "$d/features"), systemd => $sd,
        node => $acli->{node}, state => Hearth::State->new(path => "$d/state/state.yml"), modules => sub ($n) { $acli->module($n) }, %o), $acli);
}
sub status_json ($acli) { my $out = ''; open my $o, '>', \$out; local $acli->{out} = $o; local $acli->{opt}{json} = 1; my $rc = $acli->cmd_status; close $o; return (JSON::PP->new->decode($out), $rc) }
sub vipline ($r) { return grep { /^vip: / } @{ $r->{changed} } }
sub status_text ($acli) { my $out = ''; open my $o, '>', \$out; local $acli->{out} = $o; my $rc = $acli->cmd_status; close $o; return ($out, $rc) }

# held() asks the interfaces when the module has a node to ask: the flag without the address is not holding
{
    my $m = mod('web', vip => '203.0.113.240'); $m->{cli} = Hearth::CLI->new(opt => {}); $m->{cli}{node} = Hearth::Node->new(runner => $runner, proc => "$d/noproc");
    is system($^X, $script, 'web', 'MASTER'), 0, 'MASTER (the notify script)';
    $set_ip->(@eth); is Hearth::VIP::held($m), 0, 'the flag says MASTER but the address is not on this node: not held (the flag outlived the address)';
    $set_ip->(@held); is Hearth::VIP::held($m), 1, 'the flag and the address: held';
    is system($^X, $script, 'web', 'BACKUP'), 0, 'BACKUP'; is Hearth::VIP::held($m), 0, 'no flag: not held, whatever the interfaces say';
    $set_ip->(@eth); unlink "$d/vip/web.state"; @cmds = ();   # as before this block: the address elsewhere, keepalived has said nothing, no command recorded
}

# THE POOL-OF-ONE INVARIANT: web enabled, no vip -- nothing of keepalived exists afterwards and no command touched it
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n");
my ($cfg, $sd, $apply, $acli) = world();
my $r = $apply->run;
is_deeply $r->{errors}, [], 'apply: no errors' or diag explain $r;
unlike "@{ $r->{changed} }", qr/vip|keepalived/, 'nothing about vips changed';
like "@{ $r->{changed} }", qr/installed nginx/, '(web was set up)';
ok !(grep { /keepalived/ } @cmds), 'not one command mentioned keepalived (no dpkg-query, no apt, no systemctl)';
ok !(grep { /^ip / } @cmds), 'the interfaces were not even asked for';
ok !-e "$d/keepalived.conf", 'no keepalived.conf';
ok !-e "$d/etc/hearth.target.wants/keepalived.service" && !-e "$d/etc/keepalived.service.d", 'keepalived.service not tied to hearth.target';
ok !$pkg{keepalived}, 'keepalived not installed';
@cmds = ();
my ($js, $rc) = status_json($acli);
is_deeply $js->{vips}, [], 'hearth status --json: vips is an empty list';
is $rc, 0, 'status ok';
ok !(grep { /keepalived|^ip / } @cmds), 'status ran nothing for vips either';
my ($text) = status_text($acli);
unlike $text, qr/vip/, 'no vip line in the table view';
my $doc = $acli->doctor_data;
unlike join("\n", @{ $doc->{ok} }, @{ $doc->{problems} }, @{ $doc->{notes} }), qr/vip/, 'the doctor says nothing about vips';
ok !(grep { /keepalived|^ip / } @cmds), 'nor ran anything for them';
my $fw1 = fw(); unlike $fw1->render, qr/112|igmp/, 'no VRRP rule';

# a vip: keepalived installed (masked first), the file written and checked, the unit tied and started
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    vip: 203.0.113.240\n");
@cmds = ();
($cfg, $sd, $apply, $acli) = world();
$r = $apply->run;
is_deeply $r->{errors}, [], 'apply with a vip: no errors' or diag explain $r;
my ($vipline) = vipline($r);
like $vipline, qr/^vip: installed keepalived, wrote \Q$d\E\/keepalived\.conf \(web 203\.0\.113\.240 on eth0\), tied keepalived\.service to hearth\.target, took over keepalived\.service from its own boot wiring, started keepalived\.service$/, 'the sequence' or diag explain $r;
my ($mask_i) = grep { $cmds[$_] =~ /systemctl .*mask --runtime -- keepalived\.service/ } 0 .. $#cmds;
my ($inst_i) = grep { $cmds[$_] =~ /^apt-get .*install -- keepalived$/ } 0 .. $#cmds;
ok(defined $mask_i && defined $inst_i && $mask_i < $inst_i, 'masked (runtime) before apt install, so the postinst does not start it') or diag "mask=$mask_i install=$inst_i";
ok((grep { /systemctl .*unmask --runtime -- keepalived\.service/ } @cmds), 'the runtime mask lifted after');
ok -f "$d/keepalived.conf", 'the file'; is((stat "$d/keepalived.conf")[2] & 0777, 0644, '0644: no secret in it');
is slurp("$d/keepalived.conf"), Hearth::VIP::render(Hearth::VIP::instances($cfg->load, \@eth, sub { Hearth::VIP::default_track(['nginx.service']) })), 'the file is the render, with the default track for nginx';
like slurp("$d/keepalived.conf"), qr/script "\/usr\/bin\/systemctl is-active --quiet nginx\.service"/, 'tracking nginx';
ok -l "$d/etc/hearth.target.wants/keepalived.service", 'wants link'; like slurp("$d/etc/keepalived.service.d/hearth.conf"), qr/PartOf=hearth\.target/, 'PartOf drop-in';
is $unit{'keepalived.service'}{ActiveState}, 'active', 'running'; ok -d "$d/vip", 'the flag directory';
ok((grep { /^systemctl .*disable --quiet -- keepalived\.service/ } @cmds), 'the stock multi-user wiring dropped');
if (-x '/usr/sbin/keepalived') { ok((grep { m{^/usr/sbin/keepalived -t -f } } @cmds), 'keepalived -t ran on the text before writing') } else { pass 'keepalived -t skipped: no /usr/sbin/keepalived on this box' }

# idempotent
@cmds = (); ($cfg, $sd, $apply, $acli) = world();
$r = $apply->run;
is_deeply [ grep { /^vip/ } @{ $r->{changed} } ], [], 'second run: nothing' or diag explain $r;
ok !(grep { /apt-get.*install|mask|start|reload -- keepalived/ } @cmds), 'no changing command';

# status: not held, held, the flag vs the interface
($js, $rc) = status_json($acli);
is_deeply $js->{vips}, [ { feature => 'web', address => '203.0.113.240', held => 0, hosts => [] } ], 'status --json: the vip, not held here; no module here, so no hosts';
is $rc, 0, 'status ok: not holding the address is not a problem';
($text) = status_text($acli);
like $text, qr/^vip: web 203\.0\.113\.240 -- held elsewhere$/m, 'the line: held elsewhere (keepalived has said nothing yet)';
system($^X, $script, 'web', 'BACKUP'); ($text) = status_text($acli);
like $text, qr/^vip: web 203\.0\.113\.240 -- held elsewhere \(BACKUP here\)$/m, 'held elsewhere, this node BACKUP';
system($^X, $script, 'web', 'FAULT'); ($text) = status_text($acli);
like $text, qr/^vip: web 203\.0\.113\.240 -- not held here: FAULT \(the tracked service is down here\)$/m, 'FAULT: nginx is down here';
$doc = $acli->doctor_data;
like join("\n", @{ $doc->{ok} }), qr/^web: vip 203\.0\.113\.240 held elsewhere$/m, 'doctor ok: held elsewhere'; is_deeply [ grep { /vip/ } @{ $doc->{problems} } ], [], 'no vip problems';
# MASTER: the flag and the address on the interface
system($^X, $script, 'web', 'MASTER'); $set_ip->(@eth, { iface => 'eth0', address => '203.0.113.240', prefix => 24, secondary => 1 });
($js) = status_json($acli); is_deeply $js->{vips}, [ { feature => 'web', address => '203.0.113.240', held => 1, hosts => [] } ], 'held here';
($text) = status_text($acli); like $text, qr/^vip: web 203\.0\.113\.240 -- held here \(MASTER\)$/m, 'the line: held here';
$doc = $acli->doctor_data; like join("\n", @{ $doc->{ok} }), qr/^web: vip 203\.0\.113\.240 held here$/m, 'doctor: held here';
# the vip held here is a secondary: a re-render still reads the priority from the real address
@cmds = (); ($cfg, $sd, $apply, $acli) = world(); $r = $apply->run;
is_deeply [ grep { /^vip/ } @{ $r->{changed} } ], [], 'holding the vip changes nothing in the file (priority from the real address)' or diag explain $r;
is_deeply [ grep { /^vip/ } @{ $r->{errors} } ], [], '... and the held address is not "this node\'s own address"';
# a flag of a feature with no vip instance here is stale: apply removes it, the live one stays
spew_atomic("$d/vip/old", "MASTER since 2026-01-01T00:00:00Z\n"); spew_atomic("$d/vip/old.state", "MASTER 2026-01-01T00:00:00Z\n"); spew_atomic("$d/vip/web", "MASTER since 2026-01-01T00:00:00Z\n");
@cmds = (); ($cfg, $sd, $apply, $acli) = world(); $r = $apply->run;
ok !-e "$d/vip/old" && !-e "$d/vip/old.state", 'the stale flag of a feature with no vip here is removed';
like join("\n", vipline($r)), qr/removed the stale flag \S+\/old \(no vip of old here\)/, 'and said so' or diag explain [ vipline($r) ];
ok -f "$d/vip/web", 'the live flag stays';

# disagreement: the flag without the address, the address without the flag
$set_ip->(@eth); $doc = $acli->doctor_data;
like join("\n", @{ $doc->{problems} }), qr/^web: vip 203\.0\.113\.240: the holder flag and the interface disagree \(flag: MASTER, address on this node: no\) -- systemctl restart keepalived$/m, 'flag but no address: a problem';
($text) = status_text($acli); like $text, qr/-- the flag says MASTER but the address is not on this node$/m, 'status says so too';
system($^X, $script, 'web', 'BACKUP'); $set_ip->(@eth, { iface => 'eth0', address => '203.0.113.240', prefix => 24, secondary => 1 }); $doc = $acli->doctor_data;
like join("\n", @{ $doc->{problems} }), qr/flag: none, address on this node: yes/, 'address but no flag: a problem';
$set_ip->(@eth);
# keepalived not running: status exit 1, a doctor problem
$unit{'keepalived.service'}{ActiveState} = 'failed';
($js, $rc) = status_json($acli); is $rc, 1, 'keepalived down: status exit 1';
like join("\n", @{ $js->{warnings} }), qr/^web: vip 203\.0\.113\.240: keepalived\.service is not running \(hearth apply\)$/m, 'the warning';
$doc = $acli->doctor_data; like join("\n", @{ $doc->{problems} }), qr/^web: vip 203\.0\.113\.240: keepalived\.service is not running \(hearth apply\)$/m, 'the doctor problem';
@cmds = (); ($cfg, $sd, $apply, $acli) = world(); $r = $apply->run;
like join(" ", vipline($r)), qr/^vip: started keepalived\.service$/, 'apply starts it again'; ok((grep { /reset-failed -- keepalived/ } @cmds), 'after reset-failed');

# a changed vip: the file updated, keepalived reloaded (not restarted: the other instances keep their state)
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    vip: 203.0.113.241\n");
@cmds = (); ($cfg, $sd, $apply, $acli) = world(); $r = $apply->run;
like join(" ", vipline($r)), qr/^vip: updated \Q$d\E\/keepalived\.conf \(web 203\.0\.113\.241 on eth0\), reloaded keepalived\.service$/m, 'updated and reloaded' or diag explain $r;
like slurp("$d/keepalived.conf"), qr/virtual_router_id 241/, 'the new id'; is $unit{'keepalived.service'}{reloads}, 1, 'one reload';

# a module's own track, a second vip on the db feature's cluster block
spew_atomic("$d/config.d/demo.yml", "features:\n  demo:\n    enabled: true\n    vip: 198.51.100.9\n");
@cmds = (); ($cfg, $sd, $apply, $acli) = world(); $r = $apply->run;
is_deeply $r->{errors}, [], 'no errors' or diag explain $r;
my $k = slurp("$d/keepalived.conf");
like $k, qr/vrrp_script hearth_demo \{\n    script "\/usr\/bin\/curl -sf -o \/dev\/null http:\/\/127\.0\.0\.1:8008\/leader"\n    interval 2\n    fall 2\n    rise 2\n    weight 50\n\}/, 'the demo module\'s vip_track rendered';
like $k, qr/vrrp_instance hearth_demo \{\n    state BACKUP\n    interface eth1\n    virtual_router_id 9\n    priority 127\n    advert_int 1\n    garp_master_delay 1/, 'preempt: no nopreempt line; eth1 for the /22';
like $k, qr/vrrp_instance hearth_web/, 'web still there';
($js) = status_json($acli);
is_deeply $js->{vips}, [ { feature => 'demo', address => '198.51.100.9', held => 0, hosts => ['app.home.test', 'demo.home.test'] }, { feature => 'web', address => '203.0.113.241', held => 0, hosts => [] } ],
    'two vips, by feature; hosts from the module\'s tls_names, lower-cased, sorted, once each (what the edge sends to the vip)';

# a bad vip: an error, the others still rendered; status flags it
spew_atomic("$d/config.d/demo.yml", "features:\n  demo:\n    enabled: true\n    vip: 192.0.2.9\n");
($cfg, $sd, $apply, $acli) = world(); $r = $apply->run;
is_deeply $r->{errors}, [ 'vip: demo: vip 192.0.2.9 is on none of this node\'s networks (203.0.113.0/24, 198.51.100.0/22) -- it cannot be floated here' ], 'the error' or diag explain $r;
unlike slurp("$d/keepalived.conf"), qr/hearth_demo/, 'not rendered'; like slurp("$d/keepalived.conf"), qr/hearth_web/, 'web kept';
($js, $rc) = status_json($acli); is $rc, 1, 'status exit 1';
like join("\n", @{ $js->{warnings} }), qr/^demo: vip 192\.0\.2\.9 is on none of this node's networks/m, 'the warning';
is_deeply $js->{vips}, [ { feature => 'web', address => '203.0.113.241', held => 0, hosts => [] } ], 'only the placed vip is listed';
$doc = $acli->doctor_data; like join("\n", @{ $doc->{problems} }), qr/^demo: vip 192\.0\.2\.9 is on none/m, 'and the doctor problem';
spew_atomic("$d/config.d/demo.yml", "features:\n  demo:\n    enabled: true\n    vip: 'not an address'\n");
($cfg, $sd, $apply, $acli) = world(); $r = $apply->run;
is_deeply $r->{errors}, [ "vip: demo: vip 'not an address' is not an IPv4 address" ], 'a non-address' or diag explain $r;
unlink "$d/config.d/demo.yml";

# the dry run: says, changes nothing
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    vip: 203.0.113.242\n");
{
    my $cfgd = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $sdd = Hearth::Systemd->new(runner => $runner, etc_dir => "$d/etc", dry_run => 1);
    my $dapply = Hearth::Apply->new(config => $cfgd, features => Hearth::Features->new(dir => "$d/features"), systemd => $sdd,
        node => Hearth::Node->new(runner => $runner, proc => "$d/noproc", dry_run => 1), state => Hearth::State->new(path => "$d/state/state.yml", dry_run => 1));
    @cmds = (); $r = $dapply->run;
    like join(" ", vipline($r)), qr/vip: would update \Q$d\E\/keepalived\.conf \(web 203\.0\.113\.242 on eth0\)/, 'dry run says' or diag explain $r;
    like slurp("$d/keepalived.conf"), qr/virtual_router_id 241/, 'the file untouched'; ok !(grep { /reload/ } @cmds), 'no reload';
}

# the end of the vip: the file goes, keepalived stops and is untied, the flags are cleared (the package stays)
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n");
system($^X, $script, 'web', 'MASTER');
@cmds = (); ($cfg, $sd, $apply, $acli) = world(); $r = $apply->run;
like join(" ", vipline($r)), qr/^vip: removed \Q$d\E\/keepalived\.conf \(no vip is wanted here\), stopped keepalived\.service, untied keepalived\.service$/m, 'torn down' or diag explain $r;
ok !-e "$d/keepalived.conf", 'file gone'; ok !-e "$d/etc/hearth.target.wants/keepalived.service", 'want gone'; ok !-e "$d/etc/keepalived.service.d/hearth.conf", 'drop-in gone';
is $unit{'keepalived.service'}{ActiveState}, 'inactive', 'stopped'; ok $pkg{keepalived}, 'the package is kept (hearth never purges it)';
ok !-e "$d/vip/web" && !-e "$d/vip/web.state", 'the flags are cleared';
ok !(grep { /apt-get.*(remove|purge)/ } @cmds), 'no apt remove';
# and once more: now truly the pool of one again -- not a command
@cmds = (); ($cfg, $sd, $apply, $acli) = world(); $r = $apply->run;
is_deeply [ grep { /^vip/ } @{ $r->{changed} } ], [], 'nothing'; ok !(grep { /keepalived|^ip / } @cmds), 'no command for vips (package installed or not makes no difference)';
($js) = status_json($acli); is_deeply $js->{vips}, [], 'vips empty again';

# a foreign keepalived.conf is kept aside and put back
spew_atomic("$d/keepalived.conf", "vrrp_instance theirs {\n    interface eth0\n}\n");
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    vip: 203.0.113.240\n");
($cfg, $sd, $apply, $acli) = world(); $r = $apply->run;
like join(" ", vipline($r)), qr/kept the previous \Q$d\E\/keepalived\.conf as \Q$d\E\/keepalived\.conf\.before-hearth, wrote/, 'kept aside'; like slurp("$d/keepalived.conf.before-hearth"), qr/theirs/, 'the copy';
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n");
($cfg, $sd, $apply, $acli) = world(); $r = $apply->run;
like join(" ", vipline($r)), qr/put back the \Q$d\E\/keepalived\.conf from before hearth/, 'put back'; like slurp("$d/keepalived.conf"), qr/theirs/, 'theirs again'; ok !-e "$d/keepalived.conf.before-hearth", 'the copy gone';
unlink "$d/keepalived.conf";

# `hearth disable web` with a vip: the instance goes on that apply (the vip key stays in the drop-in, inert)
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n    vip: 203.0.113.240\n");
($cfg, $sd, $apply, $acli) = world(); $apply->run; like slurp("$d/keepalived.conf"), qr/hearth_web/, 'instance rendered';
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: false\n    vip: 203.0.113.240\n");
($cfg, $sd, $apply, $acli) = world(only => ['web']); $r = $apply->run;
like join(" ", vipline($r)), qr/vip: removed .*keepalived\.conf/, 'a partial apply (hearth disable web) takes the instance down with the feature' or diag explain $r;
is_deeply [ Hearth::VIP::wanted($cfg->load) ], [], 'a disabled feature wants nothing';

# ---- the fleet overview carries the vips --------------------------------------------------------
require Hearth::Fleet::Overview;
my $T = JSON::PP::true; my $F = JSON::PP::false;
my $ov = Hearth::Fleet::Overview::build(features => ['web'], now => 1000, answers => [
    { node => '203.0.113.5', status => { node => '203.0.113.5', hostname => 'a', ok => $T, features => [ { name => 'web', enabled => $T, problem => $F, units => [], warnings => [] } ], warnings => [], vips => [ { feature => 'web', address => '203.0.113.240', held => 1 } ] }, doctor => { healthy => $T, problems => [] }, pin => {} },
    { node => '203.0.113.6', status => { node => '203.0.113.6', hostname => 'b', ok => $T, features => [], warnings => [] }, doctor => { healthy => $T, problems => [] }, pin => {} },
    { node => '203.0.113.7', status => { node => '203.0.113.7', error => 'no listener' }, doctor => { error => 'no listener' }, pin => {} },
]);
is_deeply $ov->{nodes}[0]{vips}, [ { feature => 'web', address => '203.0.113.240', held => 1 } ], 'the node\'s vips copied into its row';
is_deeply $ov->{nodes}[1]{vips}, [], 'an older node without the key: an empty list';
ok !exists $ov->{nodes}[2]{vips}, 'an unreachable node: no cells, no vips';

# the doctor notes a log file that grew huge (Hearth::Node::huge_log_files: find's apparent sizes; gap 38)
{
    my ($cfg, $sd, $apply, $acli) = world();
    my $node = Hearth::Node->new(runner => sub (@cmd) { return (0, "/var/log/syslog\t6122500381\n/var/log/big.log\t1200000000\n", '') if $cmd[0] eq 'find'; return $runner->(@cmd) }, proc => "$d/noproc");
    is_deeply [ $node->huge_log_files ], [ { path => '/var/log/syslog', mb => 5838 }, { path => '/var/log/big.log', mb => 1144 } ], 'huge_log_files: path and whole megabytes from find';
    is_deeply [ Hearth::Node->new(runner => sub { (1, '', 'find: permission denied') }, proc => "$d/noproc")->huge_log_files ], [], 'nothing when find cannot look';
    $acli->{node} = $node;
    my $doc = $acli->doctor_data;
    like join("\n", @{ $doc->{notes} }), qr{^/var/log/syslog is 5\.7 GB: something logs a lot \(journalctl -t <program> finds it; the journal is capped, rsyslog's files rotate weekly\)$}m, 'the doctor notes it';
    like join("\n", @{ $doc->{notes} }), qr{^/var/log/big\.log is 1\.1 GB: }m, 'each file';
    ok !grep({ /something logs a lot/ } @{ $doc->{problems} }), 'a note, not a problem (the disk check is the problem when it comes to that)';
}

done_testing;
