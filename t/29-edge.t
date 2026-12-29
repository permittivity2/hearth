# The edge feature: routes from the nodes' answers (kept when a node is down) with the
# config's own on top, every route a pool (an nginx upstream, even of one node: the
# pool-of-one invariant), the two nginx files (stream half by name and port, :80 by Host),
# nginx -t with rollback, the reload, the stock default site, the firewall ports, the
# config checks, disable/forget, the verbs -- and the gateway (features.edge.gateway: the fleet's
# default route as the edge's floating address, forwarding on, the forward and nat rules the firewall
# renders for it, the status line, the doctor's checks).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use JSON::PP;
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Edge;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features nginx nginx/modules-enabled nginx/conf.d nginx/sites-available nginx/sites-enabled state vip proc proc/sys proc/sys/net proc/sys/net/ipv4);
spew_atomic("$d/proc/sys/net/ipv4/ip_forward", "0\n");
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  nodes: [10.50.2.11, 10.50.2.12]\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(edge web mail dns firewall);
spew_atomic("$d/config.d/edge.yml", "features:\n  edge:\n    enabled: true\n");
spew_atomic("$d/nginx/sites-available/default", "server { listen 80 default_server; }\n");
symlink "$d/nginx/sites-available/default", "$d/nginx/sites-enabled/default";
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_PROC} = "$d/proc"; $ENV{HEARTH_VIP_DIR} = "$d/vip";

# the manifest
require Hearth::Features;
my $m = Hearth::Features->new(dir => "$d/features")->get('edge');
is $m->{module}, 'Hearth::Edge', 'manifest names the module';
is_deeply $m->{packages}, [qw(nginx libnginx-mod-stream)], 'nginx with its stream module';
is_deeply $m->{units}, ['nginx.service', 'hearth-edge-refresh.timer'], 'nginx and the refresh timer are the units';

# fakes: the nodes' answers, nginx -t, systemctl, TCP probes
our %answers;
our ($ip_addr, $ip_route) = ('', '');      # what `ip` says about this machine: its addresses, its default route
my (@cmds, %nginx, %up, %nft);
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, [@cmd];
    my $line = "@cmd";
    return (0, $ip_addr, '') if $line eq 'ip -4 -o addr show scope global';
    return (0, $ip_route, '') if $line eq 'ip -4 route show default';
    if ($line =~ /^sysctl -q -w net\.ipv4\.ip_forward=(\d)$/) { spew_atomic("$d/proc/sys/net/ipv4/ip_forward", "$1\n"); return (0, '', '') }
    return ($nft{postrouting} ? (0, "table inet hearth {\n\tchain postrouting {\n\t}\n}\n", '') : (1, '', "Error: No such file or directory\n")) if $line eq 'nft list chain inet hearth postrouting';
    return ($nginx{bad} ? (1, '', "nginx: [emerg] unknown directive \"junk\" in /etc/nginx/x.conf:3\nnginx: configuration file /etc/nginx/nginx.conf test failed\n") : (0, '', "nginx: configuration file /etc/nginx/nginx.conf test is successful\n")) if $line eq 'nginx -t';
    return ($nginx{active} ? (0, "active\n", '') : (3, "inactive\n", '')) if $line =~ /is-active -- nginx\.service$/;
    if ($line =~ /reload -- nginx\.service$/) { $nginx{reloads}++; return (0, '', '') }
    return (0, '', '');
};
package FakeFleet { sub new ($c, %o) { bless {%o}, $c } sub ask ($self, $node, $what) { my $a = $main::answers{$node}; return { node => $node, error => "ssh: connect to host $node port 22: No route to host" } unless $a; return { node => $node, %$a } } }
sub node_answer (%o) {
    return { hearth => '0.41.0', hostname => $o{hostname}, ok => JSON::PP::true, ($o{base_domain} ? (base_domain => $o{base_domain}) : ()), (exists $o{vips} ? (vips => $o{vips}) : ()), features => [
        { name => 'web',  enabled => ($o{hosts} ? JSON::PP::true : JSON::PP::false), hosts => $o{hosts} // [] },
        { name => 'mail', enabled => ($o{mail} ? JSON::PP::true : JSON::PP::false), ($o{mail_edge} ? (edge_ports => { 25 => 10025, 587 => 10587, 143 => 10143, 993 => 10993 }) : ()) },
        { name => 'dns',  enabled => ($o{dns}  ? JSON::PP::true : JSON::PP::false) },
    ] };
}
require Hearth::CLI;
my $err = '';
sub cli ($cfg) { open my $e, '>', \$err; return bless { out => \*STDOUT, err => $e, opt => {}, config => $cfg }, 'Hearth::CLI' }
sub edge (%o) {
    my %fcfg = %{ delete $o{fcfg} // {} };
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    return Hearth::Edge->new(cli => cli($cfg), name => 'edge', config => $cfg, fcfg => { enabled => 1, %fcfg }, runner => $runner,
                             nginx_dir => "$d/nginx", state_file => "$d/state/routes.json", fleet => FakeFleet->new, log_dir => "$d/log",
                             connect => sub ($hp) { $up{$hp} // 1 }, node_ips => ['203.0.113.2', '10.0.0.2'], sysctl_file => "$d/sysctl.d/90-hearth-edge-gateway.conf", is_root => 0, %o);
}
sub ip_forward () { my $v = slurp("$d/proc/sys/net/ipv4/ip_forward"); chomp $v; return $v }
# what nginx would do with a rendered file: every upstream's servers, and what each map key points at
sub pools ($text) {
    my %up; while ($text =~ /upstream (\S+) \{\n(.*?)\n\s*\}/sg) { my ($name, $body) = ($1, $2); $up{$name} = [ $body =~ /^\s*server (.+);$/mg ] }
    my ($map) = $text =~ /map \S+ \S+ \{\n(.*?)\n\s*\}/s;
    my %m = map { /^\s*(\S+)\s+(\S+);$/ ? ($1 => $2) : () } split /\n/, $map // '';
    delete @m{qw(hostnames default)};
    return (\%up, \%m);
}
sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }

# ---- nothing known yet
my $e = edge();
is_deeply [ $e->nodes ], [qw(10.50.2.11 10.50.2.12)], 'nodes default to fleet.nodes';
ok $e->discover, 'discovery on by default';
my $r = $e->routes;
is_deeply $r->{sites}, {}, 'no sites'; is_deeply $r->{mail}, [], 'no mail'; is_deeply $r->{dns}, [], 'no dns';
is $e->status_text, 'no routes; nodes asked never', 'status before asking';
like join("\n", @{ $e->check->{notes} }), qr/no routes yet/, 'noted';
is_deeply [ $e->firewall_ports ], [], 'nothing to open';
my $s = $e->render_stream;
like $s, qr/^# Managed by hearth \(edge feature\)/, 'stream header';
like $s, qr/^stream \{\n.*\n\}\n\z/ms, 'a stream block';
unlike $s, qr/listen/, 'no listeners without routes';
like $e->render_http, qr/listen 203\.0\.113\.2:80 default_server;\n\s+listen 10\.0\.0\.2:80 default_server;.*if \(\$hearth_edge_http = ""\) \{ return 444; \}/s, ':80 on every global address, answers nothing for unknown hosts';
is_deeply [ $e->listen_addrs ], ['203.0.113.2', '10.0.0.2'], 'listens on the global addresses by default';
is_deeply [ edge(fcfg => { listen => ['203.0.113.2'] })->listen_addrs ], ['203.0.113.2'], 'or on what the config says';
like "@{ edge(fcfg => { listen => ['127.0.0.1'] })->check->{problems} }", qr/listen: the loopback \(127\.0\.0\.1\) is systemd-resolved's/, 'never the loopback';
like "@{ edge(fcfg => { listen => ['x'] })->check->{problems} }", qr/listen address 'x' is not an IPv4 address/, 'listen checked';
like "@{ edge(node_ips => [])->check->{problems} }", qr/no address to listen on/, 'no address at all';

# ---- the nodes answer
%answers = ('10.50.2.11' => node_answer(hostname => 'node-a', hosts => ['home.test', 'www.home.test', 'login.home.test'], mail => 1, dns => 1),
            '10.50.2.12' => node_answer(hostname => 'node-b', hosts => ['drive.home.test', 'notes.home.test'], dns => 1));
$e = edge();
my @ch = $e->prepare;
like join("\n", @ch), qr/asked 10\.50\.2\.11: new answers\nasked 10\.50\.2\.12: new answers/, 'both nodes asked';
like join("\n", @ch), qr/wrote \Q$d\E\/nginx\/modules-enabled\/70-hearth-edge\.conf/, 'stream file written';
like join("\n", @ch), qr/wrote \Q$d\E\/nginx\/conf\.d\/hearth-edge\.conf/, 'http file written';
like join("\n", @ch), qr/disabled nginx's stock default site/, 'stock default site out of the way';
ok !-e "$d/nginx/sites-enabled/default", 'the symlink is gone';
ok -f "$d/state/routes.json", 'answers kept';
is_deeply [ grep { "@$_" eq 'nginx -t' } @cmds ], [['nginx', '-t']], 'nginx -t once';
$r = $e->routes;
is_deeply $r->{sites}, { 'home.test' => ['10.50.2.11'], 'www.home.test' => ['10.50.2.11'], 'login.home.test' => ['10.50.2.11'], 'drive.home.test' => ['10.50.2.12'], 'notes.home.test' => ['10.50.2.12'] }, 'sites: each a pool of the one node that serves it';
is_deeply $r->{mail}, ['10.50.2.11'], 'mail node'; is_deeply $r->{dns}, ['10.50.2.11', '10.50.2.12'], 'both dns nodes';
is_deeply $r->{notes}, ['client addresses are not passed on for https (fleet.edges on the nodes gives them an edge listener)', 'client addresses are not passed on for mail (fleet.edges on the nodes gives them edge listeners)'], 'the nodes have no edge listener: noted for https and mail';
ok !$r->{proxy_protocol}, 'so no PROXY protocol';
$s = slurp("$d/nginx/modules-enabled/70-hearth-edge.conf");
like $s, qr/upstream hearth_edge_tls_drive_home_test \{\n\s+server 10\.50\.2\.12:443 max_fails=2 fail_timeout=10s;\n\s+\}/, 'a site is a pool: an upstream of the one node, with max_fails (which nginx ignores in a pool of one)';
like $s, qr/map \$ssl_preread_server_name \$hearth_edge_tls \{\n\s+hostnames;\n\s+default 127\.0\.0\.1:1;\n\s+drive\.home\.test\s+hearth_edge_tls_drive_home_test;\n/, 'SNI map points at the pool';
like $s, qr/login\.home\.test\s+hearth_edge_tls_login_home_test;/, 'another site';
# THE POOL-OF-ONE INVARIANT: one node per name, so every pool has one server, and it is exactly the address:port the
# map sent the name to before pools existed
{
    my ($up, $map) = pools($s);
    is_deeply [ sort keys %$map ], [ sort keys %{ $r->{sites} } ], 'every site is in the SNI map';
    is_deeply { map { $_ => $up->{ $map->{$_} } } keys %$map }, { map { $_ => [ "$r->{sites}{$_}[0]:443 max_fails=2 fail_timeout=10s" ] } keys %{ $r->{sites} } }, 'each name -> a pool of exactly its node on :443';
    my ($hup, $hmap) = pools(slurp("$d/nginx/conf.d/hearth-edge.conf"));
    is_deeply { map { $_ => $hup->{ $hmap->{$_} } } keys %$hmap }, { map { $_ => [ "$r->{sites}{$_}[0]:80 max_fails=2 fail_timeout=10s" ] } keys %{ $r->{sites} } }, 'and on :80';
    is scalar(grep { @$_ != 1 } (map { $up->{$_} } values %$map), (map { $hup->{$_} } values %$hmap)), 0, 'no site pool has more than one server while one node serves each name';
    is_deeply $r->{site_vip}, {}, 'no node reports a vip: no site goes to one (every pool is its nodes)';
}
like $s, qr/listen 203\.0\.113\.2:443;\n\s+listen 10\.0\.0\.2:443;\n\s+ssl_preread on;\n\s+proxy_pass \$hearth_edge_tls;/, '443 listener on the addresses, passes by name';
like $s, qr/upstream hearth_edge_mail_25 \{\n\s+server 10\.50\.2\.11:25 max_fails=2 fail_timeout=10s;\n\s+\}/, 'mail upstream';
like $s, qr/# mail: 10\.50\.2\.11 -- 25 and 587 round robin over every node; 143 and 993 to the one node\n/, 'one mail node: said so';
like $s, qr/listen 203\.0\.113\.2:993;\n\s+listen 10\.0\.0\.2:993;\n\s+proxy_pass hearth_edge_mail_993;\n\s+proxy_timeout 10m;/, 'imaps listener';
like $s, qr/upstream hearth_edge_dns \{\n\s+server 10\.50\.2\.11:53 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.12:53 max_fails=2 fail_timeout=10s;\n\s+\}/, 'dns upstream over both, a failing one left out for a while';
like $s, qr/listen 203\.0\.113\.2:53 udp;\n\s+listen 10\.0\.0\.2:53 udp;\n\s+proxy_pass hearth_edge_dns;\n\s+proxy_responses 1;/, 'dns over udp';
like $s, qr/access_log \Q$d\E\/log\/hearth-edge\.log hearth_edge;/, 'its own log';
my $h = slurp("$d/nginx/conf.d/hearth-edge.conf");
like $h, qr/^upstream hearth_edge_http_drive_home_test \{\n\s+server 10\.50\.2\.12:80 max_fails=2 fail_timeout=10s;\n\}/m, ':80 pools in the http context';
like $h, qr/map \$host \$hearth_edge_http \{\n\s+hostnames;\n\s+default "";\n\s+drive\.home\.test\s+hearth_edge_http_drive_home_test;\n/, 'Host map points at the pool';
like $h, qr/proxy_pass http:\/\/\$hearth_edge_http;\n\s+proxy_set_header Host \$host;/, ':80 passed with the Host';
like $h, qr/log_format hearth_edge_http '.*\$upstream_addr.*';\n.*access_log \Q$d\E\/log\/hearth-edge-http\.log hearth_edge_http;/s, 'the :80 log says which member answered';
is_deeply [ sort map { "$_->{port}/$_->{proto}" } $e->firewall_ports ], [sort qw(80/tcp 443/tcp 25/tcp 587/tcp 143/tcp 993/tcp 53/tcp 53/udp)], 'firewall: everything routed';
is_deeply [ $e->backends ], [qw(10.50.2.11:143 10.50.2.11:25 10.50.2.11:443 10.50.2.11:53 10.50.2.11:587 10.50.2.11:80 10.50.2.11:993 10.50.2.12:443 10.50.2.12:53 10.50.2.12:80)], 'backends';
like $e->status_text, qr/^5 sites by name, mail -> 10\.50\.2\.11, dns -> 10\.50\.2\.11\/10\.50\.2\.12; nodes asked \d+ s ago$/, 'status text';
is_deeply $e->check->{problems}, [], 'check clean';

# reconcile reloads a running nginx once the files changed
$nginx{active} = 1;
is_deeply [ $e->reconcile ], ['reloaded nginx'], 'reload';
is $nginx{reloads}, 1, 'one reload';
is_deeply [ edge()->prepare ], [], 'a second prepare changes nothing';
is_deeply [ edge()->reconcile ], [], 'and reloads nothing';

# ---- the verbs
my ($rc, $out, $x) = run_verb(edge(), 'routes');
is $rc, 0, 'routes exits 0';
like $out, qr/^KIND\s+MATCH\s+TO\s+HOW\s+SAID BY\n/, 'routes table';
like $out, qr/^https\s+drive\.home\.test\s+10\.50\.2\.12:443\s+one node\s+node-b$/m, 'a site route, said by its node';
like $out, qr/^mail\s+:25\s+10\.50\.2\.11:25\s+one node\s+node-a$/m, 'a mail route';
like $out, qr/^dns\s+:53 tcp\+udp\s+10\.50\.2\.11:53, 10\.50\.2\.12:53\s+round robin\s+node-a, node-b$/m, 'the dns pool: one row, both members';
($rc, $out) = run_verb(edge(), 'routes', '--json');
my $j = JSON::PP->new->decode($out);
is scalar(grep { $_->{kind} eq 'https' } @$j), 5, 'json: five https routes';
is_deeply [ grep { $_->{kind} eq 'dns' } @$j ], [ { kind => 'dns', match => ':53 tcp+udp', to => '10.50.2.11:53, 10.50.2.12:53', members => ['10.50.2.11:53', '10.50.2.12:53'], mode => 'round robin', from => 'node-a, node-b' } ], 'json: members and mode';
($rc, $out) = run_verb(edge(), 'status');
is $rc, 0, 'status ok';
like $out, qr/^edge: 5 sites by name/, 'status line';
like $out, qr/^  10\.50\.2\.11 \(node-a\): home\.test, login\.home\.test, www\.home\.test, mail, dns$/m, 'what node-a serves';
like $out, qr/files: .*70-hearth-edge\.conf, .*hearth-edge\.conf$/m, 'files named';
$up{'10.50.2.12:443'} = 0;
($rc, $out) = run_verb(edge(), 'status');
is $rc, 1, 'a backend down: status exits 1';
like $out, qr/^  10\.50\.2\.12:443 is not answering$/m, 'and says which';
unlike join("\n", @{ edge()->check->{notes} }), qr/not answering/, 'check does not probe (status does; a down node would cost seconds at every doctor)';
%up = ();
($rc, $out) = run_verb(edge(), 'test');
is $rc, 0, 'test ok'; like $out, qr/test is successful/, 'nginx -t output';

# ---- a node goes quiet: its routes are kept, with a note
delete $answers{'10.50.2.12'};
$e = edge();
is_deeply [ $e->ask_nodes ], [], 'no new answers (the quiet node keeps its old ones)';
$r = $e->routes;
is_deeply $r->{sites}{'drive.home.test'}, ['10.50.2.12'], 'route kept';
like join("\n", @{ $r->{notes} }), qr/^10\.50\.2\.12 did not answer \(ssh: connect to host 10\.50\.2\.12 port 22: No route to host\); using what it said before$/m, 'noted';
($rc, $out) = run_verb(edge(), 'status');
like $out, qr/10\.50\.2\.12 \(node-b\): not answering: ssh: connect.*; routes kept from \d+ s ago/, 'status shows it';
# it comes back with a site less
$answers{'10.50.2.12'} = node_answer(hostname => 'node-b', hosts => ['drive.home.test'], dns => 1);
$e = edge();
is_deeply [ $e->ask_nodes ], ['10.50.2.12'], 'a changed answer';
ok !exists $e->routes->{sites}{'notes.home.test'}, 'the site is gone';
@ch = $e->write_files;
like "@ch", qr/rewrote .*70-hearth-edge\.conf/, 'rewritten';
unlike slurp("$d/nginx/modules-enabled/70-hearth-edge.conf"), qr/notes\.home\.test/, 'and no longer passed';

# a node that never answered
$e = edge(fcfg => { nodes => ['10.50.2.99'] });
$e->ask_nodes;
like join("\n", @{ $e->routes->{notes} }), qr/^10\.50\.2\.99 has never answered \(ssh: connect/m, 'never answered';
is_deeply $e->routes->{sites}, {}, 'and it brought no routes (edge.nodes replaces fleet.nodes)';
$e = edge(); $e->ask_nodes;   # back to the fleet's nodes: the state follows the list
ok !exists $e->state->{nodes}{'10.50.2.99'}, 'a node no longer listed is forgotten';

# ---- the same host from two nodes: one pool of both (round robin), noted
$answers{'10.50.2.12'} = node_answer(hostname => 'node-b', hosts => ['drive.home.test', 'login.home.test'], dns => 1);
$e = edge(); $e->ask_nodes;
is_deeply $e->routes->{sites}{'login.home.test'}, ['10.50.2.11', '10.50.2.12'], 'both nodes in the pool';
like join("\n", @{ $e->routes->{notes} }), qr/^login\.home\.test is pooled over 10\.50\.2\.11, 10\.50\.2\.12 \(round robin\)$/m, 'noted';
$s = $e->render_stream;
like $s, qr/upstream hearth_edge_tls_login_home_test \{\n\s+server 10\.50\.2\.11:443 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.12:443 max_fails=2 fail_timeout=10s;\n\s+\}/, 'one upstream with two servers';
like $s, qr/login\.home\.test\s+hearth_edge_tls_login_home_test;/, 'the name points at it';
like $s, qr/upstream hearth_edge_tls_drive_home_test \{\n\s+server 10\.50\.2\.12:443 max_fails=2 fail_timeout=10s;\n\s+\}/, 'the other site stays a pool of one';
like $e->render_http, qr/upstream hearth_edge_http_login_home_test \{\n\s+server 10\.50\.2\.11:80 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.12:80 max_fails=2 fail_timeout=10s;\n\}/, ':80 pooled too';
is $e->routes->{source}{'site:login.home.test'}, 'node-a, node-b', 'both said so';
is_deeply [ grep { /:(443|80)$/ } $e->backends ], [qw(10.50.2.11:443 10.50.2.11:80 10.50.2.12:443 10.50.2.12:80)], 'every member is a backend to probe';
($rc, $out) = run_verb($e, 'routes');
like $out, qr/^https\s+login\.home\.test\s+10\.50\.2\.11:443, 10\.50\.2\.12:443\s+round robin\s+node-a, node-b$/m, 'routes shows the members and the mode';
like $out, qr/^http\s+login\.home\.test\s+10\.50\.2\.11:80, 10\.50\.2\.12:80\s+round robin\s+node-a, node-b$/m, '... for :80 too';
# the PROXY-protocol decision looks at every member: one node of the pool without an edge listener keeps everyone on :443
$answers{'10.50.2.11'}{features}[0]{edge_port} = 8443;
$e = edge(); $e->ask_nodes; $r = $e->routes;
ok !$r->{proxy_protocol}, 'one member plain: no PROXY protocol';
like join("\n", @{ $r->{notes} }), qr/client addresses are not passed on for https: 10\.50\.2\.12 does not listen for the edge/, 'the plain member named';
delete $answers{'10.50.2.11'}{features}[0]{edge_port}; edge()->ask_nodes;

# ---- the nodes listen for the edge (fleet.edges on their side): the client's address rides along
$answers{'10.50.2.11'}{features}[0]{edge_port} = 8443;
$answers{'10.50.2.12'}{features}[0]{edge_port} = 8443;
$e = edge(); is_deeply [ $e->ask_nodes ], ['10.50.2.11', '10.50.2.12'], 'a changed answer from both';
$r = $e->routes;
ok $r->{proxy_protocol}, 'PROXY protocol on: every node takes it';
is_deeply [ grep { /for https/ } @{ $r->{notes} } ], [], 'no https address note';
$s = $e->render_stream;
like $s, qr/upstream hearth_edge_tls_drive_home_test \{\n\s+server 10\.50\.2\.12:8443 max_fails=2 fail_timeout=10s;/, 'the pool is on the edge port';
like $s, qr/upstream hearth_edge_tls_login_home_test \{\n\s+server 10\.50\.2\.11:8443 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.12:8443 max_fails=2 fail_timeout=10s;/, 'both members of the pooled name on their edge ports';
like $s, qr/proxy_pass \$hearth_edge_tls;\n\s+proxy_protocol on;/, 'and the listener sends the client address';
is_deeply [ grep { /:(443|8443)$/ } $e->backends ], [qw(10.50.2.11:8443 10.50.2.12:8443)], 'backends probed on the edge port';
($rc, $out) = run_verb($e, 'routes');
like $out, qr/^https\s+drive\.home\.test\s+10\.50\.2\.12:8443 \+client address\s+one node\s+node-b$/m, 'routes says so';
$answers{'10.50.2.12'} = node_answer(hostname => 'node-b', hosts => ['drive.home.test', 'notes.home.test'], dns => 1); $answers{'10.50.2.12'}{features}[0]{edge_port} = 8443;
$e = edge(); $e->ask_nodes;
# one node without: everything stays on 443, named
delete $answers{'10.50.2.12'}{features}[0]{edge_port};
$e = edge(); $e->ask_nodes; $r = $e->routes;
ok !$r->{proxy_protocol}, 'one plain node: no PROXY protocol for anyone';
like join("\n", @{ $r->{notes} }), qr/client addresses are not passed on for https: 10\.50\.2\.12 does not listen for the edge/, 'the plain node named';
like $e->render_stream, qr/server 10\.50\.2\.12:443 max_fails.*server 10\.50\.2\.11:443 max_fails/s, 'all on 443';
unlike $e->render_stream, qr/proxy_protocol on/, 'no PROXY protocol';
$answers{'10.50.2.11'}{features}[0]{edge_port} = undef; $e = edge(); $e->ask_nodes;

# ---- the mail node listens for the edge: its ports go with the client address
$answers{'10.50.2.11'} = node_answer(hostname => 'node-a', hosts => ['home.test', 'www.home.test', 'login.home.test'], mail => 1, mail_edge => 1, dns => 1);
$e = edge(); is_deeply [ $e->ask_nodes ], ['10.50.2.11'], 'a changed answer';
$r = $e->routes;
is_deeply $r->{mail_pp}, { 25 => 1, 587 => 1, 143 => 1, 993 => 1 }, 'PROXY protocol on every mail port';
$s = $e->render_stream;
like $s, qr/upstream hearth_edge_mail_25 \{\n\s+server 10\.50\.2\.11:10025 max_fails=2 fail_timeout=10s;\n\s+\}\n\s+server \{\n(?:\s+listen [\d.]+:25;\n)+\s+proxy_pass hearth_edge_mail_25;\n\s+proxy_timeout 10m;\n\s+proxy_protocol on;/, 'smtp to the edge port with the client address';
like $s, qr/server 10\.50\.2\.11:10993 max_fails/, 'imaps too';
is_deeply [ grep { /:(25|10025|993|10993)$/ } $e->backends ], [qw(10.50.2.11:10025 10.50.2.11:10993)], 'backends probed on the edge ports';
($rc, $out) = run_verb($e, 'routes');
like $out, qr/^mail\s+:25\s+10\.50\.2\.11:10025 \+client address\s+one node\s+node-a$/m, 'routes says so';
ok !(grep { /for mail/ } @{ $r->{notes} }), 'no mail note';
# the mail node stops listening for the edge
$answers{'10.50.2.11'} = node_answer(hostname => 'node-a', hosts => ['home.test', 'www.home.test', 'login.home.test'], mail => 1, dns => 1);
$e = edge(); $e->ask_nodes; $r = $e->routes;
is_deeply [ values %{ $r->{mail_pp} } ], [0, 0, 0, 0], 'plain again';
like join("\n", @{ $r->{notes} }), qr/client addresses are not passed on for mail \(fleet\.edges on the nodes gives them edge listeners\)/, 'noted';
like $e->render_stream, qr/server 10\.50\.2\.11:25 max_fails/, 'back on 25';

# ---- the mail pool: 25 and 587 round robin over every mail node; 143 and 993 to the mail vip the nodes report,
# else to the first with the rest as backups
$answers{'10.50.2.12'} = node_answer(hostname => 'node-b', hosts => ['drive.home.test', 'notes.home.test'], mail => 1, dns => 1);
$e = edge(); $e->ask_nodes; $r = $e->routes;
is_deeply $r->{mail}, ['10.50.2.11', '10.50.2.12'], 'two mail nodes'; ok !$r->{mail_vip}, 'no vip reported';
$s = $e->render_stream;
like $s, qr/upstream hearth_edge_mail_25 \{\n\s+server 10\.50\.2\.11:25 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.12:25 max_fails=2 fail_timeout=10s;\n\s+\}/, '25: round robin, nobody a backup';
like $s, qr/upstream hearth_edge_mail_587 \{\n\s+server 10\.50\.2\.11:587 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.12:587 max_fails=2 fail_timeout=10s;\n\s+\}/, '587 too';
like $s, qr/upstream hearth_edge_mail_143 \{\n\s+server 10\.50\.2\.11:143 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.12:143 max_fails=2 fail_timeout=10s backup;\n\s+\}/, '143: the first, the second a backup';
like $s, qr/upstream hearth_edge_mail_993 \{\n\s+server 10\.50\.2\.11:993 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.12:993 max_fails=2 fail_timeout=10s backup;\n\s+\}/, '993 likewise';
like $s, qr/# mail: 10\.50\.2\.11, 10\.50\.2\.12 -- 25 and 587 round robin over every node; 143 and 993 to the first node that answers, the rest backups/, 'said so';
($rc, $out) = run_verb($e, 'routes');
like $out, qr/^mail\s+:25\s+10\.50\.2\.11:25, 10\.50\.2\.12:25\s+round robin\s+node-a, node-b$/m, 'routes: 25 round robin';
like $out, qr/^mail\s+:143\s+10\.50\.2\.11:143, 10\.50\.2\.12:143 backup\s+active-passive\s+node-a, node-b$/m, 'routes: 143 active-passive';
# the mail nodes report the mail pool's floating address: 143 and 993 go there, one server
my @vips = ({ feature => 'mail', address => '203.0.113.140', held => JSON::PP::true });
$answers{'10.50.2.11'} = node_answer(hostname => 'node-a', hosts => ['home.test', 'www.home.test', 'login.home.test'], mail => 1, dns => 1, vips => \@vips);
$answers{'10.50.2.12'} = node_answer(hostname => 'node-b', hosts => ['drive.home.test', 'notes.home.test'], mail => 1, dns => 1, vips => [ { feature => 'mail', address => '203.0.113.140', held => JSON::PP::false }, { feature => 'db', address => '203.0.113.130', held => 0 }, 'junk', { feature => 'x', address => 'nope' } ]);
$e = edge(); is_deeply [ $e->ask_nodes ], ['10.50.2.11', '10.50.2.12'], 'a vip is a changed answer';
$r = $e->routes;
is $r->{mail_vip}, '203.0.113.140', 'the mail vip read from the nodes';
is_deeply $e->state->{nodes}{'10.50.2.12'}{vips}, [ { feature => 'mail', address => '203.0.113.140', held => 0, hosts => [] }, { feature => 'db', address => '203.0.113.130', held => 0, hosts => [] } ], 'vips kept, junk dropped; no hosts from a hearthd that does not report them';
is_deeply $r->{site_vip}, {}, 'a vip without hosts changes no site route';
is_deeply $r->{sites}{'login.home.test'}, ['10.50.2.11'], 'the sites are their nodes as before';
$s = $e->render_stream;
like $s, qr/upstream hearth_edge_mail_25 \{\n\s+server 10\.50\.2\.11:25 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.12:25 max_fails=2 fail_timeout=10s;\n\s+\}/, '25 still round robin over the nodes';
like $s, qr/upstream hearth_edge_mail_143 \{\n\s+server 203\.0\.113\.140:143 max_fails=2 fail_timeout=10s;\n\s+\}/, '143: the vip, one server';
like $s, qr/upstream hearth_edge_mail_993 \{\n\s+server 203\.0\.113\.140:993 max_fails=2 fail_timeout=10s;\n\s+\}/, '993: the vip';
like $s, qr/143 and 993 to the mail pool's floating address 203\.0\.113\.140/, 'said so';
is_deeply [ grep { /:(143|993)$/ } $e->backends ], [qw(203.0.113.140:143 203.0.113.140:993)], 'the vip is what is probed for 143/993';
like $e->status_text, qr/mail -> 10\.50\.2\.11\/10\.50\.2\.12 \(143\/993 at the vip 203\.0\.113\.140\)/, 'status text names the vip';
($rc, $out) = run_verb($e, 'routes');
like $out, qr/^mail\s+:993\s+203\.0\.113\.140:993\s+vip\s+node-a, node-b$/m, 'routes: 993 to the vip';
($rc, $out) = run_verb($e, 'status');
like $out, qr/^  10\.50\.2\.11 \(node-a\): .*mail \(vip 203\.0\.113\.140, held here\), dns$/m, 'status: the holder';
like $out, qr/^  10\.50\.2\.12 \(node-b\): .*mail \(vip 203\.0\.113\.140\), dns$/m, '... and the other member';
($rc, $out) = run_verb($e, 'status', '--json'); like $out, qr/"mail_vip" : "203\.0\.113\.140"/, 'json has it';
# the vip with the client address: the nodes' edge ports apply at the vip too (every member takes it)
for my $n ('10.50.2.11', '10.50.2.12') { $answers{$n}{features}[1]{edge_ports} = { 25 => 10025, 587 => 10587, 143 => 10143, 993 => 10993 } }
$e = edge(); $e->ask_nodes; $r = $e->routes;
like $e->render_stream, qr/upstream hearth_edge_mail_143 \{\n\s+server 203\.0\.113\.140:10143 max_fails=2 fail_timeout=10s;\n\s+\}\n\s+server \{\n(?:\s+listen [\d.]+:143;\n)+\s+proxy_pass hearth_edge_mail_143;\n\s+proxy_timeout 10m;\n\s+proxy_protocol on;/, 'the vip on the edge port, with the client address';
like $e->render_stream, qr/server 10\.50\.2\.12:10587 max_fails=2 fail_timeout=10s;/, '587 on the edge ports too';
# only one member listens for the edge: nothing goes with the client address, the vip on 143
delete $answers{'10.50.2.12'}{features}[1]{edge_ports};
$e = edge(); $e->ask_nodes;
like $e->render_stream, qr/server 203\.0\.113\.140:143 max_fails/, 'back to 143 at the vip'; unlike $e->render_stream, qr/proxy_protocol on/, 'no PROXY protocol anywhere';
# the holder changing hands is not a changed answer (no route changes)
$answers{'10.50.2.11'}{vips}[0]{held} = JSON::PP::false; $answers{'10.50.2.12'}{vips}[0]{held} = JSON::PP::true;
$e = edge(); is_deeply [ $e->ask_nodes ], [], 'a failover changes no route';
# the nodes disagree on the vip: back to the nodes, noted
$answers{'10.50.2.12'}{vips}[0]{address} = '203.0.113.141';
$e = edge(); $e->ask_nodes; $r = $e->routes;
ok !$r->{mail_vip}, 'no vip in force';
like join("\n", @{ $r->{notes} }), qr/^the mail nodes report different mail vips \(203\.0\.113\.140 from 10\.50\.2\.11, 203\.0\.113\.141 from 10\.50\.2\.12\): 143 and 993 go to the nodes, active\/passive$/m, 'noted';
like $e->render_stream, qr/server 10\.50\.2\.12:143 max_fails=2 fail_timeout=10s backup;/, 'active-passive again';
# mail nodes of two realms in one pool: round robin would mix their mail -- noted, with the way out
$answers{'10.50.2.11'} = node_answer(hostname => 'node-a', hosts => ['home.test', 'www.home.test', 'login.home.test'], mail => 1, dns => 1, base_domain => 'home.test');
$answers{'10.50.2.12'} = node_answer(hostname => 'node-b', hosts => ['drive.home.test', 'notes.home.test'], mail => 1, dns => 1, base_domain => 'Other.test');
$e = edge(); $e->ask_nodes;
like join("\n", @{ $e->routes->{notes} }), qr/^the mail nodes belong to different realms \(home\.test: 10\.50\.2\.11; other\.test: 10\.50\.2\.12\) -- pin routes\.mail to one realm's nodes$/m, 'two realms noted';
is_deeply [ grep { /suites/ } @{ edge(fcfg => { routes => { mail => '10.50.2.11' } })->routes->{notes} } ], [], 'pinned by hand: no note';
$answers{'10.50.2.12'} = node_answer(hostname => 'node-b', hosts => ['drive.home.test', 'notes.home.test'], dns => 1);
$answers{'10.50.2.11'} = node_answer(hostname => 'node-a', hosts => ['home.test', 'www.home.test', 'login.home.test'], mail => 1, dns => 1);
$e = edge(); $e->ask_nodes;

# ---- a site the nodes report under a floating address (vips[].hosts: calendar, with contacts riding on it): the
# pool is the vip, one server, 443 and 80; the other sites stay pooled over the nodes
my $cal_vip = sub ($held, @hosts) { { feature => 'calendar', address => '203.0.113.141', held => $held, hosts => \@hosts } };
%answers = ('10.50.2.11' => node_answer(hostname => 'node-a', hosts => ['home.test', 'www.home.test', 'login.home.test', 'calendar.home.test', 'contacts.home.test'], mail => 1, dns => 1,
                                        vips => [ $cal_vip->(JSON::PP::true, 'Calendar.home.test', 'contacts.home.test'),
                                                  { feature => 'mail', address => '203.0.113.140', held => 1, hosts => ['mail.home.test', 'imap.home.test', 'smtp.home.test'] } ]),
            '10.50.2.12' => node_answer(hostname => 'node-b', hosts => ['drive.home.test', 'notes.home.test', 'login.home.test', 'calendar.home.test', 'contacts.home.test'], dns => 1,
                                        vips => [ $cal_vip->(JSON::PP::false, 'calendar.home.test', 'contacts.home.test', 'bad host', 'contacts.home.test') ]));
$e = edge(); is_deeply [ $e->ask_nodes ], ['10.50.2.11', '10.50.2.12'], 'new answers';
is_deeply $e->state->{nodes}{'10.50.2.12'}{vips}, [ { feature => 'calendar', address => '203.0.113.141', held => 0, hosts => ['calendar.home.test', 'contacts.home.test'] } ], 'hosts kept lower-cased, sorted, once each; a bad name dropped';
$r = $e->routes;
is_deeply $r->{site_vip}{'calendar.home.test'}, { address => '203.0.113.141', feature => 'calendar', members => ['10.50.2.11', '10.50.2.12'], port => 443 }, 'the site goes to the vip';
is_deeply [ sort keys %{ $r->{site_vip} } ], ['calendar.home.test', 'contacts.home.test'], 'both sites the nodes put under the vip -- the mail vip\'s names, which no node serves as a site, route nothing';
ok !exists $r->{sites}{'imap.home.test'}, 'no route for a vip host that is not a site';
is_deeply $r->{sites}{'calendar.home.test'}, ['10.50.2.11', '10.50.2.12'], 'its members are the nodes that said so';
is_deeply $r->{sites}{'login.home.test'}, ['10.50.2.11', '10.50.2.12'], 'a site without a vip is pooled as before';
like join("\n", @{ $r->{notes} }), qr/^calendar\.home\.test goes to the calendar vip 203\.0\.113\.141 \(said by 10\.50\.2\.11, 10\.50\.2\.12\)$/m, 'noted';
like join("\n", @{ $r->{notes} }), qr/^login\.home\.test is pooled over 10\.50\.2\.11, 10\.50\.2\.12 \(round robin\)$/m, 'the round robin note stays for the other';
unlike join("\n", @{ $r->{notes} }), qr/calendar\.home\.test is pooled/, 'no round robin note for the vip site';
$s = $e->render_stream;
like $s, qr/upstream hearth_edge_tls_calendar_home_test \{\n\s+server 203\.0\.113\.141:443 max_fails=2 fail_timeout=10s;\n\s+\}/, '443: one server, the vip';
like $s, qr/upstream hearth_edge_tls_contacts_home_test \{\n\s+server 203\.0\.113\.141:443 max_fails=2 fail_timeout=10s;\n\s+\}/, 'contacts rides on the same vip';
like $s, qr/upstream hearth_edge_tls_login_home_test \{\n\s+server 10\.50\.2\.11:443 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.12:443 max_fails=2 fail_timeout=10s;\n\s+\}/, 'login still round robin over the nodes';
like $s, qr/# calendar\.home\.test: the calendar vip 203\.0\.113\.141 \(one writer at a time behind it; said by 10\.50\.2\.11, 10\.50\.2\.12\)/, 'said so in the file';
like $e->render_http, qr/upstream hearth_edge_http_calendar_home_test \{\n\s+server 203\.0\.113\.141:80 max_fails=2 fail_timeout=10s;\n\}/, ':80 to the vip too';
is_deeply [ grep { /^203\.0\.113\.141/ } $e->backends ], [qw(203.0.113.141:443 203.0.113.141:80)], 'the vip is what is probed for those sites';
like $e->status_text, qr/^7 sites by name \(2 at a vip\), mail/, 'status text counts them';
($rc, $out) = run_verb($e, 'routes');
like $out, qr/^https\s+calendar\.home\.test\s+203\.0\.113\.141:443\s+vip\s+node-a, node-b$/m, 'routes: HOW vip, SAID BY the members';
like $out, qr/^http\s+contacts\.home\.test\s+203\.0\.113\.141:80\s+vip\s+node-a, node-b$/m, '... and :80';
like $out, qr/^https\s+login\.home\.test\s+10\.50\.2\.11:443, 10\.50\.2\.12:443\s+round robin\s+node-a, node-b$/m, 'the others as before';
($rc, $out) = run_verb($e, 'routes', '--json'); $j = JSON::PP->new->decode($out);
is_deeply [ grep { $_->{match} eq 'calendar.home.test' } @$j ],
    [ { kind => 'https', match => 'calendar.home.test', to => '203.0.113.141:443', members => ['203.0.113.141:443'], mode => 'vip', from => 'node-a, node-b' },
      { kind => 'http',  match => 'calendar.home.test', to => '203.0.113.141:80',  members => ['203.0.113.141:80'],  mode => 'vip', from => 'node-a, node-b' } ], 'json: members and mode';
($rc, $out) = run_verb($e, 'status');
like $out, qr/^  10\.50\.2\.11 \(node-a\): .*calendar\.home\.test, .*vip calendar 203\.0\.113\.141 for calendar\.home\.test\/contacts\.home\.test, held here, mail \(vip 203\.0\.113\.140, held here\), dns$/m, 'status: the holder and the names at its vip';
like $out, qr/^  10\.50\.2\.12 \(node-b\): .*vip calendar 203\.0\.113\.141 for calendar\.home\.test\/contacts\.home\.test, dns$/m, '... and the other member';
($rc, $out) = run_verb($e, 'status', '--json'); like $out, qr/"calendar\.home\.test" : "203\.0\.113\.141"/, 'json: site_vip';
# with the client address: the vip on the members' edge port (the same rule as for a node)
$answers{$_}{features}[0]{edge_port} = 8443 for '10.50.2.11', '10.50.2.12';
$e = edge(); $e->ask_nodes; $r = $e->routes;
ok $r->{proxy_protocol}, 'PROXY protocol on: every member takes it'; is $r->{site_vip}{'calendar.home.test'}{port}, 8443, 'the vip on the edge port';
like $e->render_stream, qr/upstream hearth_edge_tls_calendar_home_test \{\n\s+server 203\.0\.113\.141:8443 max_fails=2 fail_timeout=10s;\n\s+\}/, 'rendered so';
like $e->render_http, qr/server 203\.0\.113\.141:80 max_fails/, ':80 stays :80';
($rc, $out) = run_verb($e, 'routes'); like $out, qr/^https\s+calendar\.home\.test\s+203\.0\.113\.141:8443 \+client address\s+vip\s+node-a, node-b$/m, 'routes says so';
# a node serving the site without the vip is left out of it, noted
$answers{'10.50.2.12'}{vips} = [];
$e = edge(); $e->ask_nodes; $r = $e->routes;
is_deeply $r->{sites}{'calendar.home.test'}, ['10.50.2.11'], 'the member alone'; is $r->{site_vip}{'calendar.home.test'}{address}, '203.0.113.141', 'still the vip';
like join("\n", @{ $r->{notes} }), qr/^calendar\.home\.test goes to the calendar vip 203\.0\.113\.141 \(said by 10\.50\.2\.11\); 10\.50\.2\.12 serves it without the vip and is left out$/m, 'noted';
($rc, $out) = run_verb($e, 'routes'); like $out, qr/^https\s+calendar\.home\.test\s+203\.0\.113\.141:8443 \+client address\s+vip\s+node-a$/m, 'said by the member alone';
# the holder changing hands is not a changed answer; a vip's hosts changing is
$answers{'10.50.2.12'}{vips} = [ $cal_vip->(JSON::PP::false, 'calendar.home.test', 'contacts.home.test') ]; edge()->ask_nodes;
$answers{'10.50.2.11'}{vips}[0]{held} = JSON::PP::false; $answers{'10.50.2.12'}{vips}[0]{held} = JSON::PP::true;
$e = edge(); is_deeply [ $e->ask_nodes ], [], 'a failover changes no route';
$answers{'10.50.2.12'}{vips}[0]{hosts} = ['calendar.home.test'];
$e = edge(); is_deeply [ $e->ask_nodes ], ['10.50.2.12'], 'a name leaving a vip is a changed answer';
is_deeply $e->routes->{sites}{'contacts.home.test'}, ['10.50.2.11'], 'that node is no longer a member for it';
# the nodes disagree on the vip: noted, and the site is pooled over the nodes as before
$answers{'10.50.2.12'}{vips} = [ { feature => 'calendar', address => '203.0.113.142', held => 0, hosts => ['calendar.home.test', 'contacts.home.test'] } ];
$e = edge(); $e->ask_nodes; $r = $e->routes;
ok !$r->{site_vip}{'calendar.home.test'}, 'no vip in force';
is_deeply $r->{sites}{'calendar.home.test'}, ['10.50.2.11', '10.50.2.12'], 'round robin over the nodes';
like join("\n", @{ $r->{notes} }), qr/^the nodes disagree on the vip for calendar\.home\.test \(203\.0\.113\.141 from 10\.50\.2\.11, 203\.0\.113\.142 from 10\.50\.2\.12\): pooled over the nodes, round robin$/m, 'noted';
like $e->render_stream, qr/upstream hearth_edge_tls_calendar_home_test \{\n\s+server 10\.50\.2\.11:8443 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.12:8443 max_fails=2 fail_timeout=10s;\n\s+\}/, 'two servers again';
($rc, $out) = run_verb($e, 'routes'); like $out, qr/^https\s+calendar\.home\.test\s+10\.50\.2\.11:8443, 10\.50\.2\.12:8443 \+client address\s+round robin\s+node-a, node-b$/m, 'routes: round robin';
# a hand route still wins over the vip
$answers{'10.50.2.12'}{vips}[0]{address} = '203.0.113.141';
$e = edge(fcfg => { routes => { sites => { 'Calendar.home.test' => '10.50.2.20' } } }); $e->ask_nodes; $r = $e->routes;
ok !$r->{site_vip}{'calendar.home.test'}, 'the hand route replaces the vip'; is_deeply $r->{sites}{'calendar.home.test'}, ['10.50.2.20'], 'the config\'s node';
is $r->{site_vip}{'contacts.home.test'}{address}, '203.0.113.141', 'the other vip site untouched';
($rc, $out) = run_verb($e, 'routes'); like $out, qr/^https\s+calendar\.home\.test\s+10\.50\.2\.20:443\s+one node\s+config$/m, 'routes: config';
$answers{'10.50.2.12'} = node_answer(hostname => 'node-b', hosts => ['drive.home.test', 'notes.home.test'], dns => 1);
$answers{'10.50.2.11'} = node_answer(hostname => 'node-a', hosts => ['home.test', 'www.home.test', 'login.home.test'], mail => 1, dns => 1);
$e = edge(); $e->ask_nodes;

# ---- an edge node's own vip -- the gateway (features.edge.gateway, hosts none) -- changes no route: a vip with no
# hosts is not a site's, and only the mail feature's vip is read for a port
{
    my $before = edge(); my $rb = $before->routes; my $sb = $before->render_stream; my $hb = $before->render_http;
    $answers{$_}{vips} = [ { feature => 'edge', address => '198.51.100.254', held => ($_ eq '10.50.2.11' ? JSON::PP::true : JSON::PP::false), hosts => [] } ] for '10.50.2.11', '10.50.2.12';
    $e = edge(); is_deeply [ $e->ask_nodes ], ['10.50.2.11', '10.50.2.12'], 'the gateway vip is a new answer from both';
    is_deeply $e->state->{nodes}{'10.50.2.11'}{vips}, [ { feature => 'edge', address => '198.51.100.254', held => 1, hosts => [] } ], 'kept as a vip with no hosts';
    $r = $e->routes;
    is_deeply [ @$r{qw(sites site_vip mail mail_vip dns)} ], [ @$rb{qw(sites site_vip mail mail_vip dns)} ], 'not one route changed: the sites, their vips, mail, the mail vip, dns are as before';
    is_deeply $r->{site_vip}, {}, 'no site went to the gateway'; is $r->{mail_vip}, undef, 'the mail vip is still none (an edge vip is not a mail vip)';
    is $e->render_stream, $sb, 'the stream file is byte for byte the same'; is $e->render_http, $hb, 'the http file too';
    unlike $e->render_stream, qr/198\.51\.100\.254/, 'the gateway address appears nowhere in a route';
    ($rc, $out) = run_verb($e, 'status'); like $out, qr/^  10\.50\.2\.11 \(node-a\): .*vip edge 198\.51\.100\.254, held here, mail, dns$/m, 'status shows the node reports it, as it does every vip';
    delete $answers{$_}{vips} for '10.50.2.11', '10.50.2.12'; edge()->ask_nodes;
}

# ---- the config's own routes win
$e = edge(fcfg => { routes => { sites => { 'login.home.test' => '10.50.2.20', 'Extra.Home.Test' => '10.50.2.21' }, mail => ['10.50.2.30', '10.50.2.31'], dns => '10.50.2.40' } });
$r = $e->routes;
is_deeply $r->{sites}{'login.home.test'}, ['10.50.2.20'], 'a site overridden';
is_deeply $r->{sites}{'extra.home.test'}, ['10.50.2.21'], 'a site added (lower-cased)';
is $r->{source}{'site:extra.home.test'}, 'config', 'said by the config';
is_deeply $r->{mail}, ['10.50.2.30', '10.50.2.31'], 'mail replaced by the list';
is_deeply $r->{dns}, ['10.50.2.40'], 'dns replaced';
$s = $e->render_stream;
like $s, qr/upstream hearth_edge_mail_587 \{\n\s+server 10\.50\.2\.30:587 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.31:587 max_fails=2 fail_timeout=10s;\n\s+\}/, 'a hand list: 587 round robin';
like $s, qr/upstream hearth_edge_mail_993 \{\n\s+server 10\.50\.2\.30:993 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.31:993 max_fails=2 fail_timeout=10s backup;\n\s+\}/, '... 993 active-passive';
like $s, qr/# mail: 10\.50\.2\.30, 10\.50\.2\.31 -- 25 and 587 round robin over every node; 143 and 993 to the first node that answers, the rest backups/, 'said so';
like $s, qr/upstream hearth_edge_dns \{\n\s+server 10\.50\.2\.40:53 max_fails=2 fail_timeout=10s;\n\s+\}/, 'dns: a pool of the one hand node';
($rc, $out) = run_verb($e, 'routes');
like $out, qr/^https\s+extra\.home\.test\s+10\.50\.2\.21:443\s+one node\s+config$/m, 'routes shows the config as the source';
like $out, qr/^mail\s+:25\s+10\.50\.2\.30:25, 10\.50\.2\.31:25\s+round robin\s+config, config$/m, 'the hand mail pool';
is_deeply $e->check->{problems}, [], 'valid routes';
# a hand site may name a list: its pool
$e = edge(fcfg => { routes => { sites => { 'login.home.test' => ['10.50.2.20', '10.50.2.21'] } } });
is_deeply $e->routes->{sites}{'login.home.test'}, ['10.50.2.20', '10.50.2.21'], 'a list is the pool';
like $e->render_stream, qr/upstream hearth_edge_tls_login_home_test \{\n\s+server 10\.50\.2\.20:443 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.21:443 max_fails=2 fail_timeout=10s;\n\s+\}/, 'rendered as one';
is_deeply $e->check->{problems}, [], 'a list of addresses is valid';
like "@{ edge(fcfg => { routes => { sites => { 'login.home.test' => ['10.50.2.20', 'x'] } } })->check->{problems} }", qr/routes\.sites: login\.home\.test -> 'x' is not an IPv4 address/, 'each member checked';
like "@{ edge(fcfg => { routes => { sites => { 'login.home.test' => [] } } })->check->{problems} }", qr/routes\.sites: login\.home\.test names no node/, 'an empty list is refused';

# ---- config checks
my $c = edge(fcfg => { routes => { sites => { 'bad host' => '10.50.2.1', 'ok.home.test' => 'node-a' }, mail => 'x', dns => ['10.50.2.1', '300.1.1.1'], junk => 1 }, nodes => ['not a host'] })->check;
like "@{ $c->{problems} }", qr/routes\.sites: 'bad host' is not a host name/, 'bad site name';
like "@{ $c->{problems} }", qr/routes\.sites: ok\.home\.test -> 'node-a' is not an IPv4 address/, 'a node must be an address';
like "@{ $c->{problems} }", qr/routes\.mail: 'x' is not an IPv4 address/, 'bad mail';
like "@{ $c->{problems} }", qr/routes\.dns: '300\.1\.1\.1' is not an IPv4 address/, 'bad dns';
like "@{ $c->{problems} }", qr/routes: unknown key 'junk'/, 'unknown key';
like "@{ $c->{problems} }", qr/edge\.nodes: 'not a host' is not an address or host/, 'bad node';
is_deeply edge(fcfg => { nodes => ['10.50.2.11', 'root@10.50.2.12', 'node-c.home.test'] })->check->{problems}, [], 'addresses, user@address and names are all fine as nodes';
like "@{ edge(fcfg => { routes => [] })->check->{problems} }", qr/routes must be a mapping/, 'routes not a mapping';
# web on the same machine
spew_atomic("$d/config.d/web.yml", "features:\n  web:\n    enabled: true\n");
like "@{ edge()->check->{problems} }", qr/the web feature is enabled on this machine too: both want :443/, 'web and edge do not share a machine';
unlink "$d/config.d/web.yml";
# mail or dns on the edge itself: served here, not passed on
spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n");
spew_atomic("$d/config.d/dns.yml", "features:\n  dns:\n    enabled: true\n");
$e = edge();
is_deeply $e->routes->{mail}, [], 'mail not passed on'; is_deeply $e->routes->{dns}, [], 'dns not passed on';
like join("\n", @{ $e->routes->{notes} }), qr/mail is enabled on this machine: its ports are not passed on\ndns is enabled on this machine: port 53 is not passed on/, 'both noted';
unlike $e->render_stream, qr/:(25|53)/, 'no mail or dns listeners';
is_deeply [ sort map { "$_->{port}/$_->{proto}" } $e->firewall_ports ], [sort qw(80/tcp 443/tcp)], 'firewall: web ports only';
unlink "$d/config.d/mail.yml", "$d/config.d/dns.yml";

# ---- the gateway: features.edge.gateway is the edge's floating address (Hearth::VIP reads it under that key); an edge
# that sets it forwards the data network out of its public interface, NATed -- the firewall renders the rules it asks for
# (firewall_forward), the sysctl file and `sysctl -w` switch forwarding on, the status line says who holds it
my $gw = '198.51.100.254';
my $sysctl = "$d/sysctl.d/90-hearth-edge-gateway.conf";
# the pool of one, as before: no gateway -- nothing of this exists and no command ran for it
ok !(grep { "@$_" =~ /^(sysctl|ip -4 route|nft)\b/ } @cmds), 'without a gateway: not one sysctl, ip route or nft command so far';
ok !-e $sysctl, 'no sysctl file';
$e = edge();
is $e->gateway, undef, 'no gateway'; is $e->gateway_info, undef, 'nothing to forward'; is_deeply [ $e->firewall_forward ], [], 'the firewall is asked for nothing';
is_deeply [ $e->gateway_sysctl ], [], 'gateway_sysctl: nothing to do, nothing read';
is Hearth::VIP::raw_vip('edge', { gateway => $gw, vip => '192.0.2.1' }), $gw, 'Hearth::VIP reads the edge\'s vip from `gateway`';
is Hearth::VIP::of(edge(fcfg => { gateway => $gw })), $gw, 'of(): the gateway is the edge\'s vip';
is Hearth::VIP::key('edge'), 'gateway', 'and calls it that';
# the config: not an address (the vip work says so, under the key\'s name), the firewall feature missing
$e = edge(fcfg => { gateway => 'junk' });
is $e->gateway_raw, 'junk', 'raw'; is $e->gateway, undef, 'not an address: no gateway'; is_deeply [ $e->firewall_forward ], [], 'nothing asked of the firewall';
is_deeply [ Hearth::VIP::check({ features => { edge => { enabled => 1, gateway => 'junk' } } }, []) ], [ "edge: gateway 'junk' is not an IPv4 address" ], 'the vip check says it, as gateway (hearth status and the doctor run it)';
like join("\n", @{ $e->check->{problems} }), qr/^edge\.gateway needs the firewall feature: its forward chain carries the NAT rules$/m, 'the firewall feature is needed';
unlike join("\n", @{ $e->check->{problems} }), qr/not an IPv4 address/, 'check() does not repeat what the vip check says';
$e = edge(fcfg => { gateway => $gw });
like join("\n", @{ $e->check->{problems} }), qr/edge\.gateway needs the firewall feature/, 'a good address, no firewall: still the one problem';
unlike join("\n", @{ $e->check->{problems} }), qr/default route|ip_forward/, 'and nothing about the machine until the config is right';
spew_atomic("$d/config.d/firewall.yml", "features:\n  firewall:\n    enabled: true\n");
# where it sits: in on the interface carrying the gateway\'s network, out of the interface carrying the default route
$ip_addr = "2: eth0    inet 203.0.113.11/24 brd 203.0.113.255 scope global eth0\\       valid_lft forever preferred_lft forever\n"
         . "3: eth1    inet 198.51.100.1/24 brd 198.51.100.255 scope global eth1\\       valid_lft forever preferred_lft forever\n";
$ip_route = "default via 203.0.113.1 dev eth0 proto static\n";
$e = edge(fcfg => { gateway => $gw });
is_deeply $e->gateway_info, { address => $gw, iface => 'eth1', net => '198.51.100.0/24', own => '198.51.100.1', public_iface => 'eth0', public_address => '203.0.113.11', held => 0 }, 'placed: the data network in, the public interface out' or diag explain $e->gateway_info;
is_deeply [ $e->firewall_forward ], [ { in => 'eth1', out => 'eth0', net => '198.51.100.0/24', masquerade => 1, what => 'gateway', comment => "gateway: the fleet's outbound", nat_comment => "gateway: leaves as this edge's public address" } ], 'what the firewall renders: forward the data network out, masqueraded';
is_deeply [ Hearth::VIP::check({ features => { edge => { enabled => 1, gateway => $gw } } }, [ edge()->node->ipv4_interfaces ]) ], [], 'the vip check is happy with it';
# off every network of this node: the vip work says so, nothing is rendered
{
    my $off = edge(fcfg => { gateway => '192.0.2.254' });
    is $off->gateway_info, undef, 'a gateway on none of this node\'s networks cannot be forwarded from here'; is_deeply [ $off->firewall_forward ], [], 'no rules';
    like((Hearth::VIP::check({ features => { edge => { enabled => 1, gateway => '192.0.2.254' } } }, [ $off->node->ipv4_interfaces ]))[0], qr/^edge: gateway 192\.0\.2\.254 is on none of this node's networks \(203\.0\.113\.0\/24, 198\.51\.100\.0\/24\) -- it cannot be floated here$/, 'said by the vip check, under the key\'s name');
}
# no default route: nothing to send it out of
{
    local $ip_route = '';
    my $nr = edge(fcfg => { gateway => $gw });
    is $nr->gateway_info, undef, 'no default route: nothing to forward to'; is_deeply [ $nr->firewall_forward ], [], 'no rules';
    like join("\n", @{ $nr->check->{problems} }), qr/^gateway: this node has no IPv4 default route \(ip -4 route show default\): nothing to send the fleet's outbound out of$/m, 'the doctor says so';
}
# two default routes -- the public one and one into the data plane (gap 6 of the 32-node build: the holder NATed the
# fleet's outbound out of eth1 and black-holed its egress): the doctor names it, and the NAT leaves by the route on the
# interface that carries a listen address, whichever the kernel lists first
{
    local $ip_route = "default via 198.51.100.254 dev eth1 proto static metric 50\ndefault via 203.0.113.1 dev eth0 proto static metric 100\n";
    is_deeply [ edge()->node->ipv4_default_routes ], [ { iface => 'eth1', via => '198.51.100.254', metric => 50 }, { iface => 'eth0', via => '203.0.113.1', metric => 100 } ], 'ipv4_default_routes: both, in the kernel\'s order';
    my $two = edge(fcfg => { gateway => $gw, listen => ['203.0.113.11'] });
    like join("\n", @{ $two->check->{problems} }), qr/^gateway: this node has 2 IPv4 default routes \(via 198\.51\.100\.254 dev eth1, via 203\.0\.113\.1 dev eth0\): an edge keeps one, on its public interface -- a default route into the data plane sends the fleet's outbound back where it came from \(drop it from the node's network configuration\)$/m, 'the doctor: two default routes are a problem, both named' or diag explain $two->check;
    is $two->gateway_info->{public_iface}, 'eth0', 'the NAT leaves by the interface that carries the listen address, not the first route (eth1)';
    is_deeply [ map { $_->{out} } $two->firewall_forward ], ['eth0'], 'what the firewall renders agrees';
    is edge(fcfg => { gateway => $gw })->gateway_info->{public_iface}, 'eth1', 'without a listen address on either: the kernel\'s first, as before';
    local $ip_route = "default via 203.0.113.1 dev eth0 proto static\n";
    unlike join("\n", @{ edge(fcfg => { gateway => $gw })->check->{problems} }), qr/default routes/, 'one route: nothing said';
}
# the machine\'s side, as the doctor sees it: forwarding off, the nat chain not live
@cmds = ();
my $cp = join "\n", @{ edge(fcfg => { gateway => $gw }, is_root => 1)->check->{problems} };
like $cp, qr/^gateway: net\.ipv4\.ip_forward is 0 \(hearth apply\)$/m, 'ip_forward 0: a problem';
like $cp, qr/^gateway: the live firewall has no nat chain for it \(nft list chain inet hearth postrouting\): hearth apply$/m, 'no postrouting chain: a problem (root looked)';
unlike $cp, qr/default route|needs the firewall/, 'nothing else';
@cmds = ();
$cp = join "\n", @{ edge(fcfg => { gateway => $gw }, is_root => 0)->check->{problems} };
like $cp, qr/ip_forward is 0/, 'unprivileged: ip_forward is still read (/proc)'; unlike $cp, qr/nat chain/, 'but the table is not probed'; ok !(grep { $_->[0] eq 'nft' } @cmds), 'no nft without root';
# apply: the sysctl file, and forwarding switched on now
@cmds = ();
$e = edge(fcfg => { gateway => $gw });
@ch = $e->prepare;
like join("\n", @ch), qr/^wrote \Q$sysctl\E \(net\.ipv4\.ip_forward = 1\)\nset net\.ipv4\.ip_forward=1 \(the gateway forwards\)$/m, 'the file written, the setting made live' or diag explain \@ch;
ok -f $sysctl, 'the file'; like slurp($sysctl), qr/^# Managed by hearth \(edge feature\).*\nnet\.ipv4\.ip_forward = 1\n\z/s, 'says so, and whose it is';
is_deeply [ grep { $_->[0] eq 'sysctl' } @cmds ], [ [qw(sysctl -q -w net.ipv4.ip_forward=1)] ], 'sysctl -w once'; is ip_forward(), '1', 'forwarding on';
@cmds = (); is_deeply [ grep { /sysctl|ip_forward/ } edge(fcfg => { gateway => $gw })->prepare ], [], 'a second apply: nothing'; ok !(grep { $_->[0] eq 'sysctl' } @cmds), 'and no sysctl command';
$nft{postrouting} = 1;
is_deeply edge(fcfg => { gateway => $gw }, is_root => 1)->check->{problems}, [], 'forwarding on, the chain live, a route, the firewall feature: no problems';
# status: who holds it, and where the fleet\'s traffic leaves
$e = edge(fcfg => { gateway => $gw });
like $e->status_text, qr/, gateway 198\.51\.100\.254 held elsewhere; nodes asked/, 'status text: the gateway, held elsewhere';
($rc, $out) = run_verb($e, 'status');
like $out, qr/^  gateway 198\.51\.100\.254 held elsewhere \(this edge would send it out of eth0 as 203\.0\.113\.11\)$/m, 'the status line, not holding it' or diag $out;
($rc, $out) = run_verb($e, 'status', '--json'); $j = JSON::PP->new->decode($out);
is_deeply $j->{gateway}, { address => $gw, iface => 'eth1', net => '198.51.100.0/24', own => '198.51.100.1', public_iface => 'eth0', public_address => '203.0.113.11', held => 0 }, 'json: the gateway';
my $ip_addr_before = $ip_addr; $ip_addr .= "3: eth1    inet 198.51.100.254/24 brd 198.51.100.255 scope global secondary eth1\\       valid_lft forever preferred_lft forever\n";   # and the address is here: held() wants both
spew_atomic("$d/vip/edge", "MASTER since now\n");        # keepalived\'s notify says this node holds it
$e = edge(fcfg => { gateway => $gw });
is $e->gateway_info->{held}, 1, 'held here (Hearth::VIP::held)';
like $e->status_text, qr/gateway 198\.51\.100\.254 held here/, 'status text: held here';
($rc, $out) = run_verb($e, 'status');
like $out, qr/^  gateway 198\.51\.100\.254 held here: the fleet's outbound leaves as 203\.0\.113\.11 \(eth0\)$/m, 'the status line, holding it' or diag $out;
unlink "$d/vip/edge"; $ip_addr = $ip_addr_before;
# the key removed: the file goes, forwarding is switched off; then nothing again
@cmds = ();
@ch = edge()->prepare;
like join("\n", @ch), qr/^removed \Q$sysctl\E \(no gateway here\)\nset net\.ipv4\.ip_forward=0$/m, 'torn down' or diag explain \@ch;
ok !-e $sysctl, 'file gone'; is ip_forward(), '0', 'forwarding off'; is_deeply [ grep { $_->[0] eq 'sysctl' } @cmds ], [ [qw(sysctl -q -w net.ipv4.ip_forward=0)] ], 'one sysctl -w';
@cmds = (); is_deeply [ grep { /sysctl|ip_forward/ } edge()->prepare ], [], 'again: nothing'; ok !(grep { $_->[0] eq 'sysctl' } @cmds), 'no command';
# the feature off (disable, forget) with the key still in the drop-in: torn down all the same
edge(fcfg => { gateway => $gw })->prepare; ok -f $sysctl && ip_forward() eq '1', 'set up again';
@ch = edge(fcfg => { gateway => $gw })->disabled;
like join("\n", @ch), qr/removed \Q$sysctl\E \(no gateway here\)\nset net\.ipv4\.ip_forward=0/, 'disabled: the gateway goes with the feature'; ok !-e $sysctl && ip_forward() eq '0', 'gone, off';
edge(fcfg => { gateway => $gw })->prepare;
like join("\n", edge(fcfg => { gateway => $gw })->forget), qr/removed \Q$sysctl\E/, 'forget too'; ok !-e $sysctl, 'gone';
edge()->prepare;    # nginx back as before
# a file of another origin in our place is never overwritten
spew_atomic($sysctl, "net.ipv4.ip_forward = 1\n");
eval { edge(fcfg => { gateway => $gw })->prepare }; like $@, qr/\Q$sysctl\E exists and is not hearth's/, 'a foreign sysctl file is refused';
unlink $sysctl; is_deeply [ edge()->gateway_sysctl ], [], 'a foreign file is not ours to remove either';
# dry run: says, changes nothing
{ my $dr = edge(fcfg => { gateway => $gw }); $dr->{cli}{opt}{'dry-run'} = 1; @cmds = ();
  like join("\n", $dr->gateway_sysctl), qr/^wrote \Q$sysctl\E/, 'dry run says'; ok !-e $sysctl, 'writes nothing'; ok !(grep { $_->[0] eq 'sysctl' } @cmds), 'runs nothing'; }
unlink "$d/config.d/firewall.yml"; ($ip_addr, $ip_route) = ('', ''); %nft = ();

# ---- nginx -t rejects: the previous files come back, apply fails
$e = edge(fcfg => { routes => { sites => { 'new.home.test' => '10.50.2.50' } } });
my $before = slurp("$d/nginx/modules-enabled/70-hearth-edge.conf");
$nginx{bad} = 1;
eval { $e->write_files };
like $@, qr/^nginx -t rejects the edge's configuration, previous files put back: nginx: \[emerg\] unknown directive "junk"/, 'dies with nginx\'s words';
is slurp("$d/nginx/modules-enabled/70-hearth-edge.conf"), $before, 'previous stream file back';
unlike slurp("$d/nginx/conf.d/hearth-edge.conf"), qr/new\.home\.test/, 'previous http file back';
$nginx{bad} = 0;
($rc, $out) = run_verb(edge(), 'test');
is $rc, 0, 'test fine again';

# a foreign file in our place is never overwritten
spew_atomic("$d/nginx/conf.d/hearth-edge.conf", "server { listen 8080; }\n");
eval { edge(fcfg => { routes => { sites => { 'new.home.test' => '10.50.2.50' } } })->write_files };
like $@, qr/hearth-edge\.conf exists and is not hearth's/, 'foreign file refused';
spew_atomic("$d/nginx/conf.d/hearth-edge.conf", edge()->render_http);

# ---- refresh
%answers = ('10.50.2.11' => node_answer(hostname => 'node-a', hosts => ['home.test'], mail => 1), '10.50.2.12' => node_answer(hostname => 'node-b', hosts => ['drive.home.test']));
$nginx{reloads} = 0;
($rc, $out) = run_verb(edge(), 'refresh');
is $rc, 0, 'refresh ok';
like $out, qr/^new answers from 10\.50\.2\.11, 10\.50\.2\.12\n  rewrote .*conf\.d\/hearth-edge\.conf\n  rewrote .*70-hearth-edge\.conf\n  reloaded nginx\nedge: 2 sites by name, mail -> 10\.50\.2\.11; nodes asked \d+ s ago$/m, 'refresh asked, rewrote, reloaded';
is $nginx{reloads}, 1, 'reloaded once';
($rc, $out) = run_verb(edge(), 'refresh');
like $out, qr/^the nodes say what they said before\nedge: /m, 'nothing new';
($rc, $out) = run_verb(edge(), 'refresh', '--quiet');
is $rc, 0, 'quiet refresh ok'; is $out, '', 'quiet: nothing changed, nothing said';
($rc, $out, my $err) = run_verb(edge(), 'refresh', '--loud'); like $err, qr/usage: hearth edge refresh \[--quiet\]/, 'an unknown option is refused';

# ---- a refresh whose routes change the port set re-renders the firewall (the timer learns routes nobody applied: the
# firewall feature's rules from the last apply would leave the new ports closed). The firewall module is asked to
# reconcile -- here a fake counting the calls; the port set the firewall last rendered is kept in the state.
package FakeFirewall { sub new ($c) { bless { renders => 0 }, $c } sub reconcile ($self) { $self->{renders}++; return $self->{quiet} ? () : ('updated /etc/nftables.conf (open 25, 80, 443)', 'loaded the ruleset') } }
my $fw = FakeFirewall->new;
%answers = ('10.50.2.11' => node_answer(hostname => 'node-a', hosts => ['home.test']), '10.50.2.12' => node_answer(hostname => 'node-b', hosts => ['drive.home.test']));
edge(firewall => $fw)->prepare;
is $fw->{renders}, 0, 'an apply records the port set and asks the firewall for nothing (it renders after the edge in the same run)';
is_deeply edge()->state->{firewall_ports}, ['80/tcp', '443/tcp'], 'the set the firewall rendered with, in the state';
is_deeply [ edge(firewall => $fw)->firewall_follow ], [], 'the same set: nothing to follow'; is $fw->{renders}, 0, 'no render';
# a mail pool appears: four ports more
$answers{'10.50.2.11'} = node_answer(hostname => 'node-a', hosts => ['home.test'], mail => 1);
($rc, $out) = run_verb(edge(firewall => $fw), 'refresh');
is $rc, 0, 'refresh ok';
like $out, qr/^  the routes changed the ports the firewall opens \(added 25\/tcp, 143\/tcp, 587\/tcp, 993\/tcp\): firewall updated \/etc\/nftables\.conf \(open 25, 80, 443\), loaded the ruleset$/m, 'the refresh says the firewall was re-rendered, and for which ports' or diag $out;
is $fw->{renders}, 1, 'one firewall render';
is_deeply edge()->state->{firewall_ports}, [qw(25/tcp 80/tcp 143/tcp 443/tcp 587/tcp 993/tcp)], 'the state follows';
# the same set again, and a route change that keeps the set: no render
($rc, $out) = run_verb(edge(firewall => $fw), 'refresh');
unlike $out, qr/firewall/, 'nothing new: the firewall is not mentioned'; is $fw->{renders}, 1, 'and not rendered';
$answers{'10.50.2.12'} = node_answer(hostname => 'node-b', hosts => ['drive.home.test', 'notes.home.test']);
($rc, $out) = run_verb(edge(firewall => $fw), 'refresh');
like $out, qr/new answers from 10\.50\.2\.12/, 'a new site'; unlike $out, qr/firewall/, 'the port set is the same: the firewall is left alone'; is $fw->{renders}, 1, 'still one render';
# quiet (the timer): the firewall line is a change, so it is said
$answers{'10.50.2.11'} = node_answer(hostname => 'node-a', hosts => ['home.test'], mail => 1, dns => 1);
($rc, $out) = run_verb(edge(firewall => $fw), 'refresh', '--quiet');
like $out, qr/the routes changed the ports the firewall opens \(added 53\/tcp, 53\/udp\)/, '--quiet still says it'; is $fw->{renders}, 2, 'rendered again';
# ports gone: rendered too; a firewall that has nothing to change is said so
$fw->{quiet} = 1;
$answers{'10.50.2.11'} = node_answer(hostname => 'node-a', hosts => ['home.test']);
($rc, $out) = run_verb(edge(firewall => $fw), 'refresh');
like $out, qr/the routes changed the ports the firewall opens \(removed 25\/tcp, 53\/tcp, 53\/udp, 143\/tcp, 587\/tcp, 993\/tcp\): the firewall is already as it should be$/m, 'ports removed: the firewall asked, nothing to change said so' or diag $out;
is $fw->{renders}, 3, 'rendered'; delete $fw->{quiet};
# no record yet (a state from before this): the firewall is asked once, idempotently
{ my $st = JSON::PP->new->decode(slurp("$d/state/routes.json")); delete $st->{firewall_ports}; spew_atomic("$d/state/routes.json", JSON::PP->new->encode($st)); }
($rc, $out) = run_verb(edge(firewall => $fw), 'refresh');
like $out, qr/the routes changed the ports the firewall opens \(added 80\/tcp, 443\/tcp\)/, 'no record: everything counts as added, the firewall asked'; is $fw->{renders}, 4, 'once';
($rc, $out) = run_verb(edge(firewall => $fw), 'refresh'); is $fw->{renders}, 4, 'recorded: not again';
# without the firewall feature here only the record is kept, nothing said; with it enabled the real module is the one asked
$answers{'10.50.2.11'} = node_answer(hostname => 'node-a', hosts => ['home.test'], mail => 1);
is edge()->firewall, undef, 'no firewall feature: nothing to ask';
($rc, $out) = run_verb(edge(), 'refresh');
unlike $out, qr/firewall/, 'nothing said'; is_deeply edge()->state->{firewall_ports}, [qw(25/tcp 80/tcp 143/tcp 443/tcp 587/tcp 993/tcp)], 'but the set is recorded';
spew_atomic("$d/config.d/firewall.yml", "features:\n  firewall:\n    enabled: true\n");
isa_ok edge()->firewall, 'Hearth::Firewall', 'the firewall feature enabled: its module';
unlink "$d/config.d/firewall.yml";

# ---- balance (docs/edge.md "Balance"): a site's pool shared otherwise than round robin -- as the nodes ask
# (the web feature's status: balance => { host => mode }), or by hand (features.edge.balance), the hand winning
{
    my $with = sub ($a, $b) { $a->{features}[0]{balance} = $b; $a };
    $answers{'10.50.2.11'} = $with->(node_answer(hostname => 'node-a', hosts => ['chat.home.test', 'login.home.test']), { 'chat.home.test' => 'hash' });
    $answers{'10.50.2.12'} = $with->(node_answer(hostname => 'node-b', hosts => ['chat.home.test', 'login.home.test']), { 'chat.home.test' => 'hash', 'bad name!' => 'hash', 'login.home.test' => 'nonsense' });
    my $e = edge(); $e->ask_nodes;
    my $r = $e->routes;
    is_deeply $r->{balance}, { 'chat.home.test' => 'hash' }, 'chat: hash, as both nodes ask; the malformed reports left out';
    is Hearth::Edge::site_mode($r, 'chat.home.test'), 'sticky: hash of the client address', 'the mode in words';
    is Hearth::Edge::site_mode($r, 'login.home.test'), 'round robin', 'the other site as before';
    like join("\n", @{ $r->{notes} }), qr/^chat\.home\.test is pooled over 10\.50\.2\.11, 10\.50\.2\.12 \(sticky: hash of the client address, as its nodes ask\)$/m, 'noted';
    my $s = $e->render_stream;
    like $s, qr/upstream hearth_edge_tls_chat_home_test \{\n\s+hash \$remote_addr consistent;\n\s+server 10\.50\.2\.11:443 max_fails=2 fail_timeout=10s;\n\s+server 10\.50\.2\.12:443 max_fails=2 fail_timeout=10s;\n\s+\}/, '443: hash consistent in the upstream';
    like $s, qr/upstream hearth_edge_tls_login_home_test \{\n\s+server 10\.50\.2\.11:443/, 'login: no directive (round robin)';
    like $e->render_http, qr/upstream hearth_edge_http_chat_home_test \{\n\s+hash \$remote_addr consistent;\n\s+server 10\.50\.2\.11:80/, ':80 the same';
    my ($rc, $out) = run_verb($e, 'routes');
    like $out, qr/^https\s+chat\.home\.test\s+10\.50\.2\.11:443, 10\.50\.2\.12:443\s+sticky: hash of the client address\s+node-a, node-b$/m, 'routes shows the mode';
    like $e->status_text, qr/2 sites by name \(1 sticky\)/, 'the status line counts it';
    ($rc, $out) = run_verb($e, 'status', '--json');
    is_deeply decode_json($out)->{routes}{balance}, { 'chat.home.test' => 'hash' }, 'status --json: routes.balance';
    # the nodes disagree: round robin, noted
    $answers{'10.50.2.12'} = node_answer(hostname => 'node-b', hosts => ['chat.home.test', 'login.home.test']);
    $e = edge(); $e->ask_nodes; $r = $e->routes;
    ok !$r->{balance}{'chat.home.test'}, 'disagreement: round robin';
    like join("\n", @{ $r->{notes} }), qr/^the nodes disagree on how to share chat\.home\.test \(sticky: hash of the client address from 10\.50\.2\.11, round robin from 10\.50\.2\.12\): round robin$/m, 'noted';
    # by hand: the config wins (and least_conn, and round_robin taking a node's ask back)
    $e = edge(fcfg => { balance => { 'chat.home.test' => 'least_conn', 'login.home.test' => 'hash' } }); $r = $e->routes;
    is_deeply $r->{balance}, { 'chat.home.test' => 'least_conn', 'login.home.test' => 'hash' }, 'the config wins';
    like $e->render_stream, qr/upstream hearth_edge_tls_chat_home_test \{\n\s+least_conn;\n/, 'least_conn rendered';
    like join("\n", @{ $r->{notes} }), qr/^login\.home\.test is pooled over .* \(sticky: hash of the client address, features\.edge\.balance\)$/m, 'noted with where it comes from';
    $answers{'10.50.2.12'} = $with->(node_answer(hostname => 'node-b', hosts => ['chat.home.test', 'login.home.test']), { 'chat.home.test' => 'hash' });
    $e = edge(fcfg => { balance => { 'chat.home.test' => 'round_robin' } }); $e->ask_nodes;
    ok !$e->routes->{balance}{'chat.home.test'}, 'round_robin by hand takes the nodes\' ask back';
    # a pool of one or a vip site: no directive
    $answers{'10.50.2.12'} = node_answer(hostname => 'node-b', hosts => ['login.home.test']);
    $e = edge(); $e->ask_nodes;
    unlike $e->render_stream, qr/hash \$remote_addr/, 'one node: no directive';
    is Hearth::Edge::site_mode($e->routes, 'chat.home.test'), 'one node', 'one node';
    # the config checks
    my $c = edge(fcfg => { balance => { 'chat.home.test' => 'sticky', 'not a name' => 'hash' } })->check;
    like join("\n", @{ $c->{problems} }), qr/balance: chat\.home\.test -> 'sticky' is not round_robin, hash or least_conn/, 'a bad mode is a problem';
    like join("\n", @{ $c->{problems} }), qr/balance: 'not a name' is not a host name/, 'a bad name is a problem';
    like join("\n", @{ edge(fcfg => { balance => 'hash' })->check->{problems} }), qr/balance must be a mapping/, 'not a mapping';
    is Hearth::Edge::balance_mode('least-connections'), 'least_conn', 'spellings: least-connections';
    is Hearth::Edge::balance_mode('Round Robin'), 'round_robin', 'Round Robin';
    is Hearth::Edge::balance_mode('rotate'), undef, 'unknown: undef';
}

# ---- disable puts nginx back; forget drops the kept answers too
$e = edge();
@ch = $e->disabled;
like "@ch", qr/removed .*70-hearth-edge\.conf/, 'stream file removed';
like "@ch", qr/removed .*conf\.d\/hearth-edge\.conf/, 'http file removed';
like "@ch", qr/re-enabled nginx's stock default site/, 'default site back';
ok -l "$d/nginx/sites-enabled/default", 'the symlink again';
ok -f "$d/state/routes.json", 'answers kept across disable';
is_deeply [ edge()->disabled ], [], 'disable twice: nothing';
edge()->prepare;
@ch = edge()->forget;
like "@ch", qr/removed .*routes\.json/, 'forget drops the answers';
ok !-f "$d/state/routes.json", 'gone';

# usage errors
($rc, $out, $x) = run_verb(edge(), 'routes', 'extra');
like $x, qr/^usage: hearth edge routes/, 'usage';

done_testing;
