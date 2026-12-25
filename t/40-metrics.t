# The exposing half of fleet metrics (docs/metrics-exposed.md): fleet.metrics and the one switch, the
# manifests' `metrics:` key and what it brings (packages, units), the firewall's ports to the metrics node
# alone, the daemons' /_hearth/metrics/<site>/ locations on the default server, /metrics itself on a Hearth app and on the login,
# the features' rendered exporter configs with and without metrics, the monitor's hearth.prom, the
# doctor's view, and apply asserting the exporters off when metrics go.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Config;
use Hearth::Features;
use Hearth::Util qw(spew_atomic slurp metrics_node);
use Hearth::Exporters;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state nginx nginx/sites-available nginx/sites-enabled nginx/conf.d www textfile secrets);
chmod 0700, "$d/secrets";
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(web mail db dns antispam login notes firewall edge badips monitor backup certificates);
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_NGINX_DIR} = "$d/nginx"; $ENV{HEARTH_WWW_DIR} = "$d/www"; $ENV{HEARTH_LANDING_DIR} = "$d/landing"; $ENV{HEARTH_THEME_DIR} = "$d/theme"; $ENV{HEARTH_THEME_ETC} = "$d/theme-etc";
$ENV{HEARTH_TEXTFILE_DIR} = "$d/textfile"; $ENV{HEARTH_SECRETS_DIR} = "$d/secrets"; $ENV{HEARTH_ETC} = "$d/hearth-etc";
$ENV{HEARTH_MONITOR_STATE} = "$d/state/monitor.yml"; $ENV{HEARTH_BACKUP_STATE} = "$d/state/backup.yml";

sub set_fleet ($text) { if (defined $text) { spew_atomic("$d/config.d/fleet.yml", $text) } else { unlink "$d/config.d/fleet.yml" } }
sub set_metrics_feature ($v) { if (defined $v) { spew_atomic("$d/config.d/metrics.yml", "features:\n  metrics:\n    enabled: " . ($v ? 'true' : 'false') . "\n") } else { unlink "$d/config.d/metrics.yml" } }
# the whole switch at once: the metrics feature on this node and the node that scrapes it
sub set_scrape ($on) { if ($on) { set_fleet("fleet:\n  metrics: 10.0.0.9\n"); set_metrics_feature(1) } else { set_fleet(undef); set_metrics_feature(0) } }
sub cfg { return Hearth::Config->new(conf_path => "$d/hearth.conf") }

# ---- the address and the switch
is metrics_node({ fleet => { metrics => '10.0.0.9' } }), '10.0.0.9', 'fleet.metrics read';
is metrics_node({ fleet => { metrics => ' 10.0.0.9 ' } }), '10.0.0.9', 'trimmed';
ok !defined metrics_node({ fleet => { metrics => '' } }), 'empty is unset'; ok !defined metrics_node({ fleet => {} }), 'absent'; ok !defined metrics_node({}), 'no fleet block'; ok !defined metrics_node(undef), 'no config';
ok !defined metrics_node({ fleet => { metrics => ['a'] } }), 'a list is not an address';
ok !cfg()->metrics_on, 'off by default'; ok !defined cfg()->metrics_node, 'no node by default';
set_fleet("fleet:\n  metrics: 10.0.0.9\n");
is cfg()->metrics_node, '10.0.0.9', 'the config knows the node'; ok !cfg()->metrics_on, 'fleet.metrics alone does not turn the exporters on: the metrics feature does';
set_fleet(undef); set_metrics_feature(1);
ok cfg()->metrics_on, 'the metrics feature enabled turns them on'; ok !defined cfg()->metrics_node, '... with no node yet';
set_metrics_feature(0); ok !cfg()->metrics_on, 'metrics configured off: off';
set_metrics_feature(undef);

# ---- the manifests: metrics entries, validated; packages and units follow the switch
{
    my $f = Hearth::Features->new(dir => "$d/features");
    is_deeply [ map { $_->{job} } $f->metrics_jobs('mail') ], [qw(postfix dovecot)], 'mail declares two jobs';
    is_deeply [ $f->metrics_jobs('login') ], [ { job => 'hearth', via => 'web', site => 'login', path => '/_hearth/metrics/login/' } ], 'a daemon through nginx: via web, the site, the path derived from its name';
    is Hearth::Exporters::web_path('notes'), '/_hearth/metrics/notes/', 'the one definition of the path the web feature renders and the server scrapes';
    is_deeply [ $f->metrics_jobs('firewall') ], [], 'none by default';
    is_deeply [ $f->metrics_packages('mail') ], ['prometheus-postfix-exporter'], 'the exporter package'; is_deeply [ $f->metrics_units('mail') ], ['prometheus-postfix-exporter.service'], 'its unit';
    ok !$f->metrics_on, 'the switch is off without a word';
    is_deeply [ $f->packages_for('mail') ], [ grep { !/exporter/ } $f->packages_for('mail') ], 'off: no exporter package';
    unlike "@{ ($f->units_for('mail'))[0] }", qr/exporter/, 'off: no exporter unit';
    my $on = Hearth::Features->new(dir => "$d/features", metrics => sub { 1 });
    ok $on->metrics_on, 'a code ref switch';
    is_deeply [ grep { /exporter/ } $on->packages_for('mail') ], ['prometheus-postfix-exporter'], 'on: the exporter package is the feature\'s';
    is_deeply [ grep { /exporter/ } @{ ($on->units_for('mail'))[0] } ], ['prometheus-postfix-exporter.service'], 'on: the exporter unit is gated with the feature';
    is_deeply [ grep { /exporter/ } $on->packages_for('db', { manager => 'patroni' }) ], ['prometheus-postgres-exporter'], 'a managed feature: the manager\'s packages plus the exporter';
    is_deeply [ $on->packages_for('login') ], [ Hearth::Features->new(dir => "$d/features")->packages_for('login') ], 'via web: nothing to install';
    my $x = tempdir(CLEANUP => 1);
    my %bad = (
        "metrics: x"                                           => qr/metrics must be a list/,
        "metrics: [x]"                                         => qr/every metrics entry is a mapping/,
        "metrics: [{ job: 'No Way', port: 1 }]"                => qr/job 'No Way' must be a lower-case word/,
        "metrics: [{ job: a }]"                                => qr/job a: bad port ''/,
        "metrics: [{ job: a, port: 70000 }]"                   => qr/bad port '70000'/,
        "metrics: [{ job: a, via: ssh, host: x }]"             => qr/via must be web/,
        "metrics: [{ job: a, via: web }]"                      => qr/via web needs site/,
        "metrics: [{ job: a, via: web, site: x.y }]"           => qr/via web needs site/,
        "metrics: [{ job: a, via: web, site: x, port: 9 }]"    => qr/via web takes no port/,
        "metrics: [{ job: a, via: web, site: x, path: /p }]"   => qr{via web takes no path \(it is /_hearth/metrics/<site>/\)},
        "metrics: [{ job: a, port: 9, path: metrics }]"        => qr/path must start with/,
        "metrics: [{ job: a, port: 9, packages: nginx }]"      => qr/packages must be a list/,
        "metrics: [{ job: a, port: 9, units: [nope] }]"        => qr/not a systemd unit name/,
        "metrics: [{ job: a, port: 9, packages: ['Bad Pkg'] }]" => qr/bad package name/,
    );
    for my $src (sort keys %bad) { spew_atomic("$x/x.yml", "name: x\nsummary: s\nunits: [x.service]\n$src\n"); eval { Hearth::Features->new(dir => $x)->get('x') }; like $@, $bad{$src}, "rejected: $src" }
    spew_atomic("$x/x.yml", "name: x\nsummary: s\nunits: [x.service]\nmetrics: [{ job: a, port: 9, path: /m }]\n");
    is_deeply [ Hearth::Features->new(dir => $x)->metrics_jobs('x') ], [ { job => 'a', port => 9, path => '/m' } ], 'a port job with its own path';
}

# ---- the CLI's features follow the config
require Hearth::CLI;
sub cli ($cfg = undef) { my $c = bless { out => \*STDOUT, err => \*STDERR, opt => {} }, 'Hearth::CLI'; $c->{config} = $cfg if $cfg; return $c }
{   # enabling or disabling metrics applies every feature (their exporters follow the switch); any other feature, itself alone
    { package Hearth::Module::Allof; use parent 'Hearth::Module'; sub applies_to_all { 1 } }
    { package Hearth::Module::Oneof; use parent 'Hearth::Module'; }
    my $c = cli(); $c->{module}{allof} = bless {}, 'Hearth::Module::Allof'; $c->{module}{oneof} = bless {}, 'Hearth::Module::Oneof';
    is $c->apply_scope('allof'), undef, 'a switch that reaches every feature: the apply has no --only';
    is_deeply $c->apply_scope('oneof'), ['oneof'], 'any other feature: itself alone';
    is_deeply $c->apply_scope('nosuch'), ['nosuch'], 'no module: itself (apply says what is wrong)';
    require Hearth::Metrics; ok Hearth::Metrics->applies_to_all, 'metrics is such a switch';
}
{
    set_metrics_feature(1);
    ok cli()->features->metrics_on, 'the CLI\'s manifests see the switch';
    set_metrics_feature(0);
    ok !cli()->features->metrics_on, '... and its absence';
}

# ---- the firewall: exporter ports to the metrics node alone, from the manifests; 9100 for the node exporter
{
    require Hearth::Firewall;
    spew_atomic("$d/config.d/on.yml", "features:\n  firewall: { enabled: true }\n  mail: { enabled: true }\n  db: { enabled: true }\n  web: { enabled: true }\n  edge: { enabled: true }\n  login: { enabled: true }\n  dns: { enabled: true }\n  antispam: { enabled: true }\n");
    my $fw = sub { my $c = cfg(); Hearth::Firewall->new(cli => cli($c), name => 'firewall', config => $c, fcfg => { enabled => 1 }, ports => [], runner => sub { (0, '', '') }, is_root => 0) };
    is_deeply [ $fw->()->metrics_ports ], [], 'nothing without fleet.metrics';
    set_metrics_feature(1);
    is_deeply [ $fw->()->metrics_ports ], [], 'metrics enabled but no node: still nothing (a port nobody may reach is not opened)';
    set_fleet("fleet:\n  metrics: 10.0.0.9\n");
    my @p = $fw->()->metrics_ports;
    is_deeply [ map { "$_->{port}/$_->{proto}" } @p ], [qw(11334/tcp 9187/tcp 8081/tcp 9113/tcp 9154/tcp 9166/tcp 9100/tcp)], 'every enabled feature\'s port jobs once (web and edge share 9113), the node exporter last' or diag explain \@p;
    is_deeply [ map { @{ $_->{from} } } @p ], [ ('10.0.0.9/32') x 7 ], 'all from the metrics node alone';
    like $fw->()->render, qr/^        ip saddr \{ 10\.0\.0\.9\/32 \} tcp dport 9154 accept    # mail \(postfix metrics\)$/m, 'rendered as a restricted port';
    like $fw->()->render, qr/ip saddr \{ 10\.0\.0\.9\/32 \} tcp dport 9100 accept    # node exporter \(metrics\)/, '9100 too';
    # the metrics manifest says ports: [9100] for the status line; walked by the firewall (no ports => [] here) it must not become "9100 from anywhere"
    spew_atomic("$d/features/metrics.yml", slurp("$root/features/metrics.yml"));
    my @walked = do { my $c = cfg(); Hearth::Firewall->new(cli => cli($c), name => 'firewall', config => $c, fcfg => { enabled => 1 }, runner => sub { (0, '', '') }, is_root => 0)->feature_ports };
    ok scalar(grep { $_->{feature} eq 'metrics' } @walked) == 0, 'the metrics feature opens no port of its own: 9100 is the metrics node\'s alone' or diag explain \@walked;
    unlink "$d/features/metrics.yml";
    unlike $fw->()->render, qr/tcp dport (?:\{[^}]*)?9154[^\n]*accept    # (?!mail \(postfix)/, 'never from anywhere';
    like $fw->()->summary, qr/9154 from 10\.0\.0\.9\/32/, 'in the summary';
    set_metrics_feature(undef); set_fleet(undef);
    unlink "$d/config.d/on.yml";
}

# ---- the web feature: the daemons' metrics on the default server, one path per proxied site with a Hearth daemon behind it
{
    require Hearth::Web;
    spew_atomic("$d/features/shop.yml", "name: shop\nsummary: s\nmodule: Hearth::Module::Shop\n");
    { package Hearth::Module::Shop; use parent 'Hearth::Module'; sub http_sites ($self) { return ({ name => 'shop', host => 'shop', proxy => 'http://127.0.0.1:4000', metrics => 'http://127.0.0.1:4000/', auth => 1 }, { name => 'plain', host => 'plain', proxy => 'http://127.0.0.1:4001' }, { name => 'files', host => 'files', root => '/srv/f', metrics => 'http://127.0.0.1:4002' }) } }
    $INC{'Hearth/Module/Shop.pm'} = 1;
    spew_atomic("$d/config.d/shop.yml", "features:\n  shop: { enabled: true }\n  web: { enabled: true }\n  login: { enabled: true }\n");
    my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; return (0, '', 'nginx: ok') if "@cmd" eq 'nginx -t'; return (3, '', '') if "@cmd" =~ /is-active/; return (0, '', '') };
    my $web = sub (%fcfg) { my $c = cfg(); Hearth::Web->new(cli => cli($c), name => 'web', config => $c, fcfg => { enabled => 1, %fcfg }, runner => $runner, http => sub { { success => 1, status => 200 } }) };
    my ($sites, $problems) = $web->()->sites;
    is_deeply $problems, [], 'no problems' or diag explain $problems;
    my %by = map { $_->{name} => $_ } @$sites;
    is $by{shop}{metrics}, 'http://127.0.0.1:4000', 'the site carries where its daemon\'s /metrics is, without a trailing slash';
    ok !exists $by{plain}{metrics}, 'a site without a Hearth daemon says nothing'; ok !exists $by{files}{metrics}, 'a root site ignores it';
    is_deeply $by{landing}{metrics_apps}, [ { name => 'login', upstream => 'http://127.0.0.1:8081' }, { name => 'shop', upstream => 'http://127.0.0.1:4000' } ], 'the default server (the landing) carries every daemon\'s path (the login\'s too); nobody else does';
    ok !exists $by{shop}{metrics_apps} && !exists $by{plain}{metrics_apps}, 'the sites themselves carry none';
    my $r = $web->()->render($by{shop});
    unlike $r, qr{/_hearth/metrics}, 'no metrics path on the daemon\'s own site: its name is not what the metrics node sends as Host';
    like $r, qr/    absolute_redirect off;\n    location = \/metrics \{ return 404; \}\n    location = \/_hearth\/auth \{/, 'and /metrics there is 404, before the login\'s locations: the daemon answers it, but not to the site\'s visitors';
    unlike $web->()->render($by{plain}), qr{location = /metrics}, 'a site without a daemon has no such thing to hide';
    $r = $web->()->render($by{landing});
    like $r, qr/    absolute_redirect off;\n    location \^~ \/_hearth\/metrics\/login\/ \{\n(?:.*\n){6}    \}\n    location \^~ \/_hearth\/metrics\/shop\/ \{\n        # fleet\.metrics is not set: nobody\n        deny all;\n        access_log off;\n        proxy_pass http:\/\/127\.0\.0\.1:4000\/metrics;\n        proxy_http_version 1\.1;\n        proxy_set_header Host \$host;\n    \}\n    root /, 'on the default server, by the site\'s name, to the daemon\'s /metrics; without fleet.metrics denied to everyone' or diag $r;
    unlike $r, qr/auth_request/, 'no auth_request anywhere near it: the metrics node has no cookie';
    is scalar(() = $r =~ /location \^~ \/_hearth\/metrics\//g), 2, 'one location per daemon (the login and the shop), once each';
    unlike $web->()->render($by{plain}), qr{/_hearth/metrics}, 'nothing on a site without a daemon either';
    set_fleet("fleet:\n  metrics: 10.0.0.9\n");
    $r = $web->()->render($by{landing});
    like $r, qr/    location \^~ \/_hearth\/metrics\/shop\/ \{\n        allow 10\.0\.0\.9;\n        deny all;\n/, 'with fleet.metrics: the node alone';
    my (undef, $p2) = do { local $Hearth::Module::Shop::{http_sites}; no warnings 'redefine'; local *Hearth::Module::Shop::http_sites = sub { ({ name => 'shop', host => 'shop', proxy => 'http://127.0.0.1:4000', metrics => 'ftp://x' }) }; $web->()->sites };
    like "@$p2", qr/site shop: metrics must be an http:\/\/host:port URL/, 'a bad metrics address is a problem';
    # the plain-HTTP default server that only redirects to https still serves the paths (the metrics node scrapes over http, by address)
    mkdir "$d/tls"; spew_atomic("$d/tls/node-fullchain.crt", "CERT\n"); spew_atomic("$d/tls/node.key", "KEY\n"); $ENV{HEARTH_TLS_DIR} = "$d/tls";
    spew_atomic("$d/config.d/certs.yml", "features:\n  certificates: { enabled: true, manager: letsencrypt }\n");
    my ($s2) = $web->()->sites; my %b2 = map { $_->{name} => $_ } @$s2;
    my $rt = $web->()->render($b2{landing});
    like $rt, qr/^server \{\n    listen 80 default_server;\n    listen \[::\]:80 default_server;\n    server_name home\.test www\.home\.test;\n    location \^~ \/_hearth\/metrics\/login\/ \{\n.*?    \}\n    location \^~ \/_hearth\/metrics\/shop\/ \{\n        allow 10\.0\.0\.9;\n        deny all;\n.*?    \}\n    location \/ \{\n        return 301 https:\/\/\$host\$request_uri;\n    \}\n\}\nserver \{\n    listen 443 ssl default_server;/ms, ':80 serves the paths and redirects the rest' or diag $rt;
    is scalar(() = $rt =~ /location \^~ \/_hearth\/metrics\/shop\//g), 2, 'on both servers';
    like $web->()->render($b2{shop}), qr/^server \{\n    listen 80;\n    listen \[::\]:80;\n    server_name shop\.home\.test;\n    return 301 https:\/\/\$host\$request_uri;\n\}\n/m, 'the daemon\'s own site keeps the bare redirect';
    # no default server: the paths have nowhere to live, and the doctor says so once somebody scrapes
    my ($s3) = $web->(default_server => 0)->sites;
    ok !grep({ $_->{metrics_apps} } @$s3), 'without a default server no site carries the paths';
    unlike join('', map { $web->(default_server => 0)->render($_) } @$s3), qr{/_hearth/metrics}, 'and none is rendered';
    set_metrics_feature(1);
    my $w0 = $web->(default_server => 0); $w0->{exporter_probe} = sub { { success => 1, status => 200 } };
    like join("\n", @{ $w0->check->{notes} }), qr/^the metrics node scrapes login, shop at \/_hearth\/metrics\/<site>\/ on the default server, and no hearth site is the default here \(features\.web\.landing, default_server\): it will find nothing$/m, 'the doctor notes it';
    unlike join("\n", @{ $web->()->check->{notes} }), qr/no hearth site is the default/, 'not with the landing as the default';
    set_metrics_feature(undef);
    unlink "$d/config.d/certs.yml"; delete $ENV{HEARTH_TLS_DIR};
    # reconcile: the stub_status server and the exporter's drop-in while metrics are wanted, gone after
    set_metrics_feature(1);
    my @ch = $web->()->reconcile;
    like "@ch", qr/wrote \Q$d\E\/nginx\/conf\.d\/hearth-stub-status\.conf \(the stub_status server\)/, 'stub_status written';
    like "@ch", qr/wrote \Q$d\E\/etc\/prometheus-nginx-exporter\.service\.d\/hearth-metrics\.conf \(the prometheus-nginx-exporter\.service drop-in\)/, 'exporter drop-in written';
    like slurp("$d/nginx/conf.d/hearth-stub-status.conf"), qr/^server \{\n    listen 127\.0\.0\.1:8099;\n    server_name _;\n    access_log off;\n    location = \/stub_status \{\n        stub_status;\n        allow 127\.0\.0\.1;\n        deny all;\n    \}\n\}\n$/m, 'the loopback stub_status server';
    like slurp("$d/etc/prometheus-nginx-exporter.service.d/hearth-metrics.conf"), qr/^\[Service\]\nExecStart=\nExecStart=\/usr\/bin\/prometheus-nginx-exporter --nginx\.scrape-uri=http:\/\/127\.0\.0\.1:8099\/stub_status \$ARGS\n$/m, 'the exporter reads it';
    is_deeply [ grep { /stub_status|drop-in/ } $web->()->reconcile ], [], 'second reconcile: nothing';
    set_metrics_feature(0); set_fleet(undef);
    @ch = $web->()->reconcile;
    like "@ch", qr/removed .*hearth-stub-status\.conf/, 'off: stub_status removed'; like "@ch", qr/removed .*prometheus-nginx-exporter\.service\.d\/hearth-metrics\.conf/, 'off: drop-in removed';
    ok !-e "$d/nginx/conf.d/hearth-stub-status.conf" && !-e "$d/etc/prometheus-nginx-exporter.service.d", 'gone, directory too';
    # the doctor: a note when the node is unnamed, a probe of the exporter when it is
    set_metrics_feature(1);
    my $w = $web->(); $w->{exporter_probe} = sub ($addr, $port, $path) { { success => 1, status => 200 } };
    like join("\n", @{ $w->check->{notes} }), qr/^fleet\.metrics is not set: the nginx exporter answers nobody yet \(it names the node that scrapes the fleet\)$/m, 'noted, not a problem'; is_deeply $w->check->{problems}, [], 'no problem';
    set_fleet("fleet:\n  metrics: 10.0.0.9\n");
    $w = $web->(); $w->{exporter_probe} = sub { { success => 0, status => 599 } };
    like join("\n", @{ $w->check->{problems} }), qr/^the nginx exporter is not answering on 127\.0\.0\.1:9113\/metrics -- journalctl -u prometheus-nginx-exporter\.service$/m, 'an exporter that does not answer is a problem';
    like join("\n", @{ $w->check->{notes} }), qr/the firewall feature is off: the nginx exporter on port 9113 answers anyone who reaches it \(hearth enable firewall opens it to 10\.0\.0\.9 alone\)/, 'no firewall: noted';
    spew_atomic("$d/config.d/fw.yml", "features:\n  firewall: { enabled: true }\n");
    $w = $web->(); $w->{exporter_probe} = sub { { success => 1, status => 200 } };
    my $wc = $w->check; is_deeply [ @{ $wc->{problems} }, grep { /metrics|exporter/ } @{ $wc->{notes} } ], [], 'answering, firewall on, node named: nothing to say';
    set_fleet(undef); set_metrics_feature(undef); unlink "$d/config.d/fw.yml", "$d/config.d/shop.yml", "$d/features/shop.yml";
}

# ---- /metrics on a Hearth app, and on the login service
SKIP: {
    skip 'Mojolicious is not installed (apt install libmojolicious-perl)', 24 unless eval { require Test::Mojo; require Mojolicious; 1 };
    {
        package Hearth::Demo::App;
        use Mojo::Base 'Hearth::App', -signatures;
        sub startup ($self) {
            $self->hearth({ base_domain => 'home.test', features => {} });
            $self->hearth_startup(__PACKAGE__);
            my $r = $self->routes;
            $r->get('/ok')->to(cb => sub ($c) { $c->render(text => 'ok') });
            $r->post('/made')->to(cb => sub ($c) { $c->render(text => 'made', status => 201) });
            $r->get('/boom')->to(cb => sub ($c) { $c->render(text => 'bad', status => 500) });
            $r->get('/slow')->to(cb => sub ($c) { select(undef, undef, undef, 0.03); $c->render(text => 'slow') });
            # an app's own counter: declared with its help text, bumped where the thing happens
            Hearth::App::Metrics::counter($self, hearth_demo_things_total => 'Things that happened.');
            $r->get('/thing')->to(cb => sub ($c) { Hearth::App::Metrics::count($self, 'hearth_demo_things_total'); $c->render(text => 'done') });
        }
    }
    my $t = Test::Mojo->new('Hearth::Demo::App');
    $t->get_ok('/metrics')->status_is(200)->content_type_like(qr{^text/plain; version=0\.0\.4})->content_like(qr/^# TYPE hearth_http_requests_total counter$/m, 'the counter is declared even before a request');
    $t->get_ok('/metrics')->content_like(qr/^# HELP hearth_demo_things_total Things that happened\.\n# TYPE hearth_demo_things_total counter\nhearth_demo_things_total\{app="demo"\} 0$/m, 'an app\'s own counter is declared at zero, with its help text and the app label');
    $t->get_ok('/ok')->status_is(200); $t->get_ok('/ok'); $t->post_ok('/made')->status_is(201); $t->get_ok('/boom')->status_is(500); $t->get_ok('/nope')->status_is(404); $t->get_ok('/slow');
    my $m = $t->get_ok('/metrics')->status_is(200)->tx->res->text;
    like $m, qr/^hearth_http_requests_total\{app="demo",method="GET",status_class="2xx"\} 3$/m, 'GET 2xx counted (the scrapes are not)' or diag $m;
    like $m, qr/^hearth_http_requests_total\{app="demo",method="POST",status_class="2xx"\} 1$/m, 'POST'; like $m, qr/status_class="5xx"\} 1$/m, '5xx'; like $m, qr/status_class="4xx"\} 1$/m, 'a 404 counts';
    like $m, qr/^hearth_http_request_seconds_bucket\{app="demo",le="0\.005"\} \d+\n.*le="\+Inf"\} 6\nhearth_http_request_seconds_sum\{app="demo"\} \d+\.\d+\nhearth_http_request_seconds_count\{app="demo"\} 6$/ms, 'the histogram: six requests';
    my ($b5) = $m =~ /le="0\.005"\} (\d+)/; my ($b100) = $m =~ /le="0\.1"\} (\d+)/;
    ok $b5 < 6 && $b100 >= $b5, 'the 30 ms request is past the 5 ms bucket, buckets are cumulative' or diag $m;
    like $m, qr/^hearth_http_in_flight\{app="demo"\} 0$/m, 'nothing in flight between requests';
    like $m, qr/^hearth_build_info\{app="demo",version="\Q$Hearth::VERSION\E"\} 1$/m, 'the build';
    like $m, qr/^process_start_time_seconds\{app="demo"\} \d{10}$/m, 'start time';
    like $m, qr/^process_resident_memory_bytes\{app="demo"\} \d+$/m, 'memory' if -r '/proc/self/statm';
    # the app's own counter, bumped where the thing happens
    $t->get_ok('/thing')->status_is(200); $t->get_ok('/thing');
    $t->get_ok('/metrics')->content_like(qr/^hearth_demo_things_total\{app="demo"\} 2$/m, 'an app\'s own counter counts');
    is Hearth::App::Metrics::count($t->app, 'hearth_nobody_declared_total'), undef, 'a counter nobody declared is not made up on the way';
    ok !($t->tx->res->headers->set_cookie), 'no cookie on a scrape';
    require Hearth::Login::App;
    my $l = Test::Mojo->new('Hearth::Login::App'); $l->app->hearth({ base_domain => 'home.test', features => { login => {} } });
    $l->get_ok('/metrics')->status_is(200)->content_like(qr/^hearth_build_info\{app="login",version=/m, 'the login service has it too');
}

# ---- Exporters: a drop-in follows the switch, systemd is told, a running exporter restarted
{
    my @cmds; my $active = 1;
    { package Hearth::Module::Exp; use parent 'Hearth::Module'; sub runner ($self) { $self->{runner} } sub init ($self, %o) { $self->{runner} = $o{runner} } }
    my $mod = sub { my $c = cfg(); Hearth::Module::Exp->new(cli => cli($c), name => 'exp', config => $c, fcfg => {}, runner => sub (@cmd) { push @cmds, "@cmd"; return ($active ? 0 : 3, '', '') if "@cmd" =~ /is-active/; (0, '', '') }) };
    set_fleet("fleet:\n  metrics: 10.0.0.9\n"); set_metrics_feature(1);
    my @c = Hearth::Exporters::dropin($mod->(), 'x-exporter.service', "[Service]\nEnvironment=A=b\n");
    is_deeply \@c, [ "wrote $d/etc/x-exporter.service.d/hearth-metrics.conf (the x-exporter.service drop-in)" ], 'written';
    like slurp("$d/etc/x-exporter.service.d/hearth-metrics.conf"), qr/^# Managed by hearth \(exp feature, metrics\) -- do not edit; it goes when metrics are not wanted here\.\n\[Service\]\nEnvironment=A=b\n$/, 'header and text';
    is_deeply [ grep { /systemctl/ } @cmds ], [ 'systemctl --no-ask-password daemon-reload', 'systemctl --no-ask-password is-active -- x-exporter.service', 'systemctl --no-ask-password restart -- x-exporter.service' ], 'systemd re-read, the running exporter restarted';
    is_deeply [ Hearth::Exporters::dropin($mod->(), 'x-exporter.service', "[Service]\nEnvironment=A=b\n") ], [], 'unchanged: nothing';
    @cmds = (); $active = 0;
    @c = Hearth::Exporters::dropin($mod->(), 'x-exporter.service', "[Service]\nEnvironment=A=c\n");
    like "@c", qr/^updated /, 'a change is an update'; ok !(grep { /restart/ } @cmds), 'not running: no restart (apply starts it)';
    set_metrics_feature(0);
    @c = Hearth::Exporters::dropin($mod->(), 'x-exporter.service', "[Service]\nEnvironment=A=c\n");
    like "@c", qr/^removed /, 'off: removed'; ok !-e "$d/etc/x-exporter.service.d", 'and its directory';
    { my $dm = $mod->(); $dm->{cli}{opt}{'dry-run'} = 1; set_metrics_feature(1); @cmds = ();
      like join('', Hearth::Exporters::dropin($dm, 'y.service', "[Service]\n")), qr/^wrote/, 'dry run says'; ok !-e "$d/etc/y.service.d" && !@cmds, 'dry run does nothing'; set_fleet(undef) }
    # own_address: the candidate fleet.nodes lists, else the first
    set_fleet("fleet:\n  nodes: [10.0.1.5, 10.0.1.6]\n");
    is Hearth::Exporters::own_address($mod->(), '10.0.0.5', '10.0.1.5'), '10.0.1.5', 'the fleet address among the candidates';
    is Hearth::Exporters::own_address($mod->(), '10.0.0.5', '10.0.0.6'), '10.0.0.5', 'none listed: the first';
    set_fleet("fleet:\n  nodes: [10.0.1.5]\n  metrics: 10.0.2.9\n");
    is Hearth::Exporters::own_address($mod->(), '10.0.0.5', '10.0.2.5'), '10.0.2.5', 'not listed (an edge): the address on the metrics node\'s /24';
    is Hearth::Exporters::own_address($mod->(), '10.20.0.5', '10.0.7.5'), '10.0.7.5', '... or its /16';
    is Hearth::Exporters::own_address($mod->(), '192.168.0.5', '172.16.0.5'), '192.168.0.5', 'on neither: the first';
    ok Hearth::Exporters::same_net('10.0.2.5', '10.0.2.200', 24) && !Hearth::Exporters::same_net('10.0.2.5', '10.0.3.5', 24) && Hearth::Exporters::same_net('10.0.2.5', '10.0.3.5', 16) && !Hearth::Exporters::same_net('fe80::1', '10.0.0.1', 16), 'same_net';
    ok !defined Hearth::Exporters::own_address($mod->()), 'no candidates: undef';
    set_scrape(0);
}

# ---- mail: Dovecot's stats listener and metric blocks, 2.3 and 2.4, only while wanted
{
    require Hearth::Mail;
    my $mail = sub { my $c = cfg(); Hearth::Mail->new(cli => cli($c), name => 'mail', config => $c, fcfg => { enabled => 1 }) };
    is $mail->()->dovecot_metrics(1), '', 'off: nothing'; is $mail->()->dovecot_metrics(0), '', 'off: nothing (2.3)';
    set_scrape(1);
    my $m24 = $mail->()->dovecot_metrics(1);
    like $m24, qr/^# -- metrics \(fleet\.metrics scrapes :9166\/metrics\)\nservice stats \{\n  inet_listener http \{\n    port = 9166\n  \}\n\}\n/, 'the stats listener';
    like $m24, qr/metric auth_success \{\n  filter = \(event=auth_request_finished AND success=yes\)\n\}\nmetric auth_failure \{\n  filter = \(event=auth_request_finished AND NOT success=yes\)\n\}\n/, 'sign-ins that worked and failed';
    like $m24, qr/metric imap_command \{\n  filter = event=imap_command_finished\n  group_by cmd_name \{\n    method discrete \{\n    \}\n  \}\n\}\nmetric mail_delivery \{\n  filter = event=mail_delivery_finished\n\}\n$/, 'IMAP commands by name (2.4 block form), deliveries';
    like $mail->()->dovecot_metrics(0), qr/metric imap_command \{\n  filter = event=imap_command_finished\n  group_by = cmd_name\n\}\n/, '2.3 lists group_by on one line';
    # the postfix exporter reads /var/log/mail.log where rsyslog writes one (the journal reader finds nothing)
    { local $ENV{HEARTH_MAIL_LOG} = "$d/mail.log";
      my $mm = sub { my $m = $mail->(); $m->{runner} = sub { (3, '', '') }; $m };
      is_deeply [ $mm->()->postfix_exporter_dropin ], [], 'no log file: the stock unit (the journal)';
      spew_atomic("$d/mail.log", "");
      like join('', $mm->()->postfix_exporter_dropin), qr/^wrote \Q$d\E\/etc\/prometheus-postfix-exporter\.service\.d\/hearth-metrics\.conf/, 'a log file: a drop-in';
      like slurp("$d/etc/prometheus-postfix-exporter.service.d/hearth-metrics.conf"), qr/^\[Service\]\nExecStart=\nExecStart=\/usr\/bin\/prometheus-postfix-exporter --postfix\.logfile_path=\Q$d\E\/mail\.log \$ARGS\n$/m, 'reads the file, no --systemd.enable';
      unlink "$d/mail.log";
      like join('', $mm->()->postfix_exporter_dropin), qr/^removed /, 'the file gone: back to the stock unit';
      spew_atomic("$d/mail.log", ""); $mm->()->postfix_exporter_dropin; set_scrape(0);
      like join('', $mm->()->postfix_exporter_dropin), qr/^removed /, 'metrics off: gone'; unlink "$d/mail.log" }
    set_scrape(0);
}

# ---- db: the exporter's role (pg_monitor, peer authentication: no password), its environment, the drop-in
{
    require Hearth::DB;
    my (@cmds, %roles);
    my $runner = sub (@cmd) { my $o = ref $cmd[-1] eq 'HASH' ? pop @cmd : {}; push @cmds, { argv => [@cmd], stdin => $o->{stdin} };
        return (0, "18 main 5432 online postgres /var/lib/postgresql/18/main /var/log/postgresql/postgresql-18-main.log\n", '') if $cmd[0] eq 'pg_lsclusters';
        if ("@cmd" =~ /SELECT count\(\*\) FROM pg_roles WHERE rolname = '(\w+)'/) { return (0, ($roles{$1} ? "1\n" : "0\n"), '') }
        return (0, '', '') };
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
    my $db = sub (%f) { my $c = cfg(); Hearth::DB->new(cli => cli($c), name => 'db', config => $c, fcfg => { enabled => 1, %f }, runner => $runner) };
    is_deeply [ $db->()->exporter_setup ], [], 'off: nothing';
    set_scrape(1);
    my @c = $db->()->exporter_setup;
    like "@c", qr/created database role prometheus \(pg_monitor, for the postgres exporter\)/, 'the role';
    my ($sql) = map { $_->{stdin} } grep { "@{ $_->{argv} }" =~ /psql .* -f -$/ } @cmds;
    is $sql, "BEGIN;\nSET LOCAL lock_timeout = '60s';\nSELECT pg_advisory_xact_lock(hashtext('hearth.catalog')) AS locked \\gset\nCREATE ROLE prometheus LOGIN;\nGRANT pg_monitor TO prometheus;\nCOMMIT;\n", 'LOGIN without a password, read-only statistics, under the catalog lock';
    like "@c", qr/wrote \Q$d\E\/hearth-etc\/metrics\/postgres-exporter\.env \(the postgres exporter's connection\)/, 'the environment file';
    like slurp("$d/hearth-etc/metrics/postgres-exporter.env"), qr/^DATA_SOURCE_NAME=postgresql:\/\/prometheus\@\/hearth\?host=\/var\/run\/postgresql&sslmode=disable$/m, 'the DSN: the OS user over the socket, the suite database, no password';
    like "@c", qr/wrote \Q$d\E\/etc\/prometheus-postgres-exporter\.service\.d\/hearth-metrics\.conf/, 'the drop-in';
    like slurp("$d/etc/prometheus-postgres-exporter.service.d/hearth-metrics.conf"), qr/^\[Service\]\nEnvironmentFile=-\Q$d\E\/hearth-etc\/metrics\/postgres-exporter\.env\n$/m, 'read after the distribution\'s default file (a later file wins)';
    $roles{prometheus} = 1;
    is_deeply [ $db->()->exporter_setup ], [], 'again: nothing';
    my $pm = $db->(manager => 'patroni', cluster => { name => 'main', members => ['203.0.113.11'] });
    $pm->{http} = sub { { status => 503, content => '' } };        # Patroni not answering: not the leader, postgres not up here
    is_deeply [ grep { /role/ } $pm->exporter_setup ], [], 'patroni, not the leader: no role work (post_init makes the role; the leader makes it good)';
    unlike join("\n", @{ $pm->check->{notes} }), qr/create the exporter role by hand/, '... and no hand note any more (t/47-patroni.t has the rest)';
    set_scrape(0);
    @c = $db->()->exporter_setup;
    like "@c", qr/removed .*postgres-exporter\.env/, 'off: env file gone'; like "@c", qr/removed .*prometheus-postgres-exporter\.service\.d/, 'off: drop-in gone';
    unlink "$d/config.d/database.yml";
}

# ---- dns: PowerDNS's webserver on this node's fleet address, for the metrics node, the loopback and itself
{
    require Hearth::DNS;
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
    my $dns = sub (%f) { my $c = cfg(); Hearth::DNS->new(cli => cli($c), name => 'dns', config => $c, fcfg => { enabled => 1, listen => [ '10.0.0.5', '10.0.1.5' ], %f }, runner => sub { (0, '', '') }, node_ips => ['10.0.0.5']) };
    unlike $dns->()->pdns_conf_text('pw'), qr/webserver/, 'off: no webserver';
    set_fleet("fleet:\n  metrics: 10.0.0.9\n  nodes: [10.0.1.5]\n"); set_metrics_feature(1);
    my $t = $dns->()->pdns_conf_text('pw');
    like $t, qr/\nsecurity-poll-suffix=\n# the packet and query caches: [^\n]*\ncache-ttl=20\nquery-cache-ttl=20\nnegquery-cache-ttl=20\n# metrics: \/metrics on the webserver, for the metrics node\nwebserver=yes\nwebserver-address=10\.0\.1\.5\nwebserver-port=8081\nwebserver-allow-from=127\.0\.0\.1,10\.0\.1\.5,10\.0\.0\.9\nwebserver-loglevel=none\napi=no\n$/, 'bound to the listen address that is in fleet.nodes; the node, the loopback and itself may ask' or diag $t;
    set_scrape(1);
    like $dns->()->pdns_conf_text('pw'), qr/webserver-address=10\.0\.0\.5\n/, 'no fleet.nodes match: the first listen address';
    set_scrape(0); set_metrics_feature(1);
    like $dns->()->pdns_conf_text('pw'), qr/webserver=yes\nwebserver-address=10\.0\.0\.5\nwebserver-port=8081\nwebserver-allow-from=127\.0\.0\.1,10\.0\.0\.5\n/, 'metrics enabled, no node yet: the webserver waits for it';
    my $dm = $dns->(); $dm->{exporter_probe} = sub ($addr, $port, $path) { ok "$addr:$port$path" eq '10.0.0.5:8081/metrics', 'the doctor asks the webserver address'; { success => 1, status => 200 } };
    like join("\n", @{ $dm->check->{notes} }), qr/fleet\.metrics is not set: the pdns exporter answers nobody yet/, 'noted';
    set_metrics_feature(undef); unlink "$d/config.d/database.yml";
}

# ---- antispam: the controller on every address, trusting the metrics node, only while wanted
{
    require Hearth::Antispam;
    my $as = sub { my $c = cfg(); Hearth::Antispam->new(cli => cli($c), name => 'antispam', config => $c, fcfg => { enabled => 1 }, runner => sub { (0, '', '') }) };
    is $as->()->rspamd_files->{'worker-controller.inc'}, "bind_socket = \"127.0.0.1:11334\";\nsecure_ip = \"127.0.0.1\";\nsecure_ip = \"::1\";\n", 'off: the loopback, as before';
    set_scrape(1);
    is $as->()->rspamd_files->{'worker-controller.inc'}, "bind_socket = \"*:11334\";\nsecure_ip = \"127.0.0.1\";\nsecure_ip = \"::1\";\nsecure_ip = \"10.0.0.9\";   # the metrics node reads /metrics\n", 'on: every address, the node trusted (one bind line: loopback + wildcard would collide)';
    set_scrape(0); set_metrics_feature(1);
    is $as->()->rspamd_files->{'worker-controller.inc'}, "bind_socket = \"*:11334\";\nsecure_ip = \"127.0.0.1\";\nsecure_ip = \"::1\";\n", 'enabled without a node: listens, trusts nobody new';
    set_metrics_feature(undef);
}

# ---- badips: bad-ips writes badips.prom itself when told where and how often
{
    require Hearth::BadIPs;
    $ENV{HEARTH_BADIPS_CONF_DIR} = "$d/badips.d"; $ENV{HEARTH_BADIPS_CONF_MAIN} = "$d/badips.conf"; $ENV{HEARTH_BADIPS_BIN} = "$d/nobin";
    my $bi = sub (%f) { my $c = cfg(); Hearth::BadIPs->new(cli => cli($c), name => 'badips', config => $c, fcfg => { enabled => 1, %f }, runner => sub { (0, '', '') }, is_root => 0) };
    like $bi->()->role_text, qr/\nmetrics_dir =\n$/, 'off: no metrics file';
    set_scrape(1);
    like $bi->()->role_text, qr/\nblock_interfaces = \nmetrics_dir = \Q$d\E\/textfile\nmetrics_interval = 30\n$/, 'on: the textfile directory, every 30 s';
    like $bi->(metrics_interval => 60)->role_text, qr/metrics_interval = 60\n/, 'the interval from the config';
    like join("\n", @{ $bi->(metrics_interval => 2)->check->{problems} }), qr/metrics_interval must be 5-3600 seconds \(got '2'\)/, 'bounds (what bad-ips accepts)';
    is_deeply [ $bi->()->ensure_textfile_dir ], [ (getgrnam('badips')) ? ("$d/textfile writable by group badips (bad-ips writes badips.prom there)") : () ], 'the directory is granted only once the badips group exists (the package made it)';
    set_scrape(0);
}

# ---- monitor: hearth.prom after every check, whole and renamed into place; absent directory, no file
{
    require Hearth::Monitor;
    { package FakeNode40; sub hostname { 'ct' } }
    { package FakeMailer40; sub new { bless {}, shift } sub where { 'x' } sub send { 1 } }
    my $NOW = 1_796_600_000;
    my $mon = sub (%o) { my $c = cfg(); my $cl = cli($c); $cl->{node} = bless({}, 'FakeNode40');
        Hearth::Monitor->new(cli => $cl, name => 'monitor', config => $c, fcfg => { enabled => 1 }, runner => sub { (0, '', '') }, mailer => FakeMailer40->new, now => sub { $NOW },
                             doctor => sub { { problems => [ 'mail: postfix.service inactive', 'disk: 100 MB free' ], ok => [], notes => [] } }, %o) };
    spew_atomic("$d/config.d/on.yml", "features:\n  mail: { enabled: true }\n  monitor: { enabled: true }\n  backup: { enabled: true }\n");
    spew_atomic("$d/state/backup.yml", "last_run: '2026-12-12 03:24'\nepoch: " . ($NOW - 7200) . "\ngood_epoch: " . ($NOW - 7200) . "\nstatus: ok\n");
    my $r = $mon->()->run_check;
    ok -f "$d/textfile/hearth.prom", 'written';
    my $p = slurp("$d/textfile/hearth.prom");
    like $p, qr/^# HELP hearth_doctor_problems .*\n# TYPE hearth_doctor_problems gauge\nhearth_doctor_problems 2\n/m, 'the problem count';
    like $p, qr/^hearth_doctor_last_run_seconds $NOW$/m, 'when';
    like $p, qr/^# TYPE hearth_backup_age_seconds gauge\nhearth_backup_age_seconds 7200$/m, 'seconds since the last good backup';
    like $p, qr/^hearth_version_info\{version="\Q$Hearth::VERSION\E"\} 1$/m, 'the version';
    like $p, qr/^# TYPE hearth_feature_enabled gauge\nhearth_feature_enabled\{feature="backup"\} 1\nhearth_feature_enabled\{feature="mail"\} 1\nhearth_feature_enabled\{feature="monitor"\} 1\n/m, 'the enabled features, sorted';
    unlike $p, qr/hearth_cert_days_left/, 'no certificates feature: no certificate line';
    unlike $p, qr/home\.test|ct\b/, 'no host or domain in a label';
    opendir my $dh, "$d/textfile"; my @files = grep { !/^\./ } readdir $dh; closedir $dh;
    is_deeply \@files, ['hearth.prom'], 'written through a temp file and renamed: nothing else left behind';
    # a failed backup after a good one: the age counts from the good one
    spew_atomic("$d/state/backup.yml", "last_run: x\nepoch: " . ($NOW - 60) . "\ngood_epoch: " . ($NOW - 7200) . "\nstatus: failed\n");
    $mon->()->run_check; like slurp("$d/textfile/hearth.prom"), qr/^hearth_backup_age_seconds 7200$/m, 'a failed run does not reset the age';
    spew_atomic("$d/state/backup.yml", "last_run: x\nepoch: " . ($NOW - 60) . "\nstatus: failed\n");
    $mon->()->run_check; unlike slurp("$d/textfile/hearth.prom"), qr/hearth_backup_age_seconds/, 'never a good one: absent (the doctor says so)';
    # fleet mode: this node's problems are the ones with its name
    set_fleet("fleet:\n  nodes: [10.0.0.5, 10.0.0.6]\n");
    $mon->(fleet_doctor => sub (@n) { ({ node => '10.0.0.5', hostname => 'ct', problems => ['mail: down'] }, { node => '10.0.0.6', hostname => 'other', problems => [ 'a', 'b' ] }) })->run_check;
    like slurp("$d/textfile/hearth.prom"), qr/^hearth_doctor_problems 1$/m, 'fleet mode: this node\'s own count';
    set_fleet(undef);
    # the certificate's days left when the feature is here
    spew_atomic("$d/config.d/certs.yml", "features:\n  certificates: { enabled: true }\n");
    { no warnings qw(redefine once); require Hearth::Certificates; local *Hearth::Certificates::cert_info = sub ($self, $file) { { not_after => $NOW + 40 * 86400 } }; local *Hearth::Certificates::now = sub { $NOW };
      $mon->()->run_check; like slurp("$d/textfile/hearth.prom"), qr/^# TYPE hearth_cert_days_left gauge\nhearth_cert_days_left\{name="node"\} 40\.00$/m, 'days left on the node certificate' }
    unlink "$d/config.d/certs.yml";
    # no textfile directory (the node exporter is not here): nothing written, nothing said
    local $ENV{HEARTH_TEXTFILE_DIR} = "$d/nowhere";
    ok $mon->()->run_check, 'runs'; ok !-e "$d/nowhere", 'no directory made';
    unlink "$d/config.d/on.yml", "$d/state/backup.yml", "$d/state/monitor.yml";
}

# ---- apply: the exporters run with the feature while metrics are wanted, and are asserted off when they go
{
    require Hearth::Systemd; require Hearth::Node; require Hearth::State; require Hearth::Apply;
    my $x = tempdir(CLEANUP => 1);
    mkdir "$x/$_" for qw(config.d features etc state);
    spew_atomic("$x/hearth.conf", "base_domain: home.test\ninclude: $x/config.d/\n");
    spew_atomic("$x/features/web.yml", "name: web\nsummary: w\npackages: [nginx]\nunits: [nginx.service]\nmetrics: [{ job: nginx, port: 9113, packages: [nginx-exporter], units: [nginx-exporter.service] }]\n");
    my (%unit, %pkg, @cmds);
    my $runner = sub (@cmd) {
        push @cmds, join ' ', @cmd;
        my $prog = shift @cmd;
        if ($prog eq 'systemctl') {
            shift @cmd while @cmd && $cmd[0] =~ /^--/ && $cmd[0] ne '--';
            my $verb = shift @cmd;
            if ($verb eq 'show') { my $s = $unit{ $cmd[-1] } // { LoadState => 'not-found', ActiveState => 'inactive' }; return (0, join('', map { "$_=" . ($s->{$_} // '') . "\n" } qw(LoadState ActiveState SubState UnitFileState FragmentPath)), '') }
            my $runtime = grep { $_ eq '--runtime' } @cmd;
            shift @cmd while @cmd && $cmd[0] =~ /^--/ && $cmd[0] ne '--'; shift @cmd if @cmd && $cmd[0] eq '--';
            for my $u (@cmd) {
                if ($verb eq 'mask') { $unit{$u} = { %{ $unit{$u} // {} }, LoadState => 'masked', ActiveState => 'inactive', UnitFileState => ($runtime ? 'masked-runtime' : 'masked') } }
                elsif ($verb eq 'unmask') { my $rt = ($unit{$u}{UnitFileState} // '') eq 'masked-runtime'; next if ($runtime && !$rt) || (!$runtime && $rt); $unit{$u}{LoadState} = $pkg{ $unit{$u}{pkg} // '' } ? 'loaded' : 'not-found'; $unit{$u}{UnitFileState} = 'disabled' }
                elsif ($verb eq 'start') { return (1, '', "Unit $u not found.") if ($unit{$u}{LoadState} // '') ne 'loaded'; $unit{$u}{ActiveState} = 'active' }
                elsif ($verb eq 'stop') { $unit{$u}{ActiveState} = 'inactive' }
            }
            return (0, '', '');
        }
        if ($prog eq 'dpkg-query') { my $p = $cmd[-1]; return $pkg{$p} ? (0, "installed $pkg{$p}", '') : (1, '', 'none') }
        if ($prog eq 'apt-get') {
            return (0, '', '') if $cmd[-1] eq 'update';
            for my $p (@cmd[ (grep { $cmd[$_] eq '--' } 0 .. $#cmd)[0] + 1 .. $#cmd ]) {
                $pkg{$p} = '1.0'; my $u = $p eq 'nginx' ? 'nginx.service' : 'nginx-exporter.service'; $unit{$u}{pkg} = $p;
                if (($unit{$u}{LoadState} // '') eq 'masked') { $unit{$u}{ActiveState} = 'inactive' } else { $unit{$u} = { %{ $unit{$u} // {} }, LoadState => 'loaded', ActiveState => 'active', UnitFileState => 'enabled' } }
            }
            return (0, '', '');
        }
        return (0, '', '');
    };
    my $world = sub {
        my $c = Hearth::Config->new(conf_path => "$x/hearth.conf");
        my $sd = Hearth::Systemd->new(runner => $runner, etc_dir => "$x/etc");
        return Hearth::Apply->new(config => $c, features => Hearth::Features->new(dir => "$x/features", metrics => sub { $c->metrics_on }), systemd => $sd,
                                  node => Hearth::Node->new(runner => $runner, proc => "$x/noproc"), state => Hearth::State->new(path => "$x/state/state.yml"));
    };
    spew_atomic("$x/config.d/web.yml", "features:\n  web:\n    enabled: true\n");
    my $r = $world->()->run;
    is_deeply $r->{errors}, [], 'no errors'; like "@{ $r->{changed} }", qr/installed nginx\b(?! nginx-exporter)/, 'metrics off: nginx alone';
    ok !$pkg{'nginx-exporter'}, 'no exporter package';
    spew_atomic("$x/config.d/fleet.yml", "fleet:\n  metrics: 10.0.0.9\n"); spew_atomic("$x/config.d/metrics.yml", "features:\n  metrics:\n    enabled: true\n");
    $r = $world->()->run;
    is_deeply $r->{errors}, [], 'no errors' or diag explain $r;
    like "@{ $r->{changed} }", qr/installed nginx-exporter.*tied nginx-exporter\.service to hearth\.target.*started nginx-exporter\.service/, 'metrics on: the exporter installed, tied and started with the feature' or diag explain $r;
    is $unit{'nginx-exporter.service'}{ActiveState}, 'active', 'running'; ok -l "$x/etc/hearth.target.wants/nginx-exporter.service", 'hearth\'s';
    is_deeply $world->()->run->{changed}, [], 'again: nothing';
    unlink "$x/config.d/fleet.yml", "$x/config.d/metrics.yml";
    $r = $world->()->run;
    like "@{ $r->{changed} }", qr/^web: stopped nginx-exporter\.service, masked nginx-exporter\.service, untied nginx-exporter\.service$/m, 'metrics gone: the exporter hearth tied is stopped, masked and untied; nginx stays' or diag explain $r;
    is $unit{'nginx.service'}{ActiveState}, 'active', 'nginx untouched'; is $unit{'nginx-exporter.service'}{LoadState}, 'masked', 'off is asserted';
    is_deeply $world->()->run->{changed}, [], 'and stays so quietly';
    # an exporter hearth never tied (the admin's own), with metrics never configured: left alone
    %unit = (%unit, 'other-exporter.service' => { LoadState => 'loaded', ActiveState => 'active' });
    spew_atomic("$x/features/web.yml", "name: web\nsummary: w\npackages: [nginx]\nunits: [nginx.service]\nmetrics: [{ job: nginx, port: 9113, units: [other-exporter.service] }]\n");
    is_deeply $world->()->run->{changed}, [], 'not hearth\'s, not configured off: not touched'; is $unit{'other-exporter.service'}{ActiveState}, 'active', 'still running';
    spew_atomic("$x/config.d/metrics.yml", "features:\n  metrics:\n    enabled: false\n");
    like "@{ $world->()->run->{changed} }", qr/stopped other-exporter\.service, masked other-exporter\.service/, 'metrics configured off: asserted off like any disabled feature\'s unit';
}

done_testing;
