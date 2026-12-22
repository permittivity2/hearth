# certificates.prom (Hearth::Certificates::Metrics): the text for scope suite with a fake database and bundles installed
# from real certificates made by openssl (installed, behind, unknown), for a puller without the database (what the last pull
# learned), for scope node, the label escaping, nothing secret in it, the file written and removed by forget; and the shipped
# dashboard only asks for metrics the writer makes.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use JSON::PP ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp run_cmd);
use Hearth::Certificates;
use Hearth::Certificates::Metrics;

my ($orc) = run_cmd('openssl', 'version');
plan skip_all => 'openssl is not installed' if $orc != 0;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state tls ca le prom);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/certificates.yml", slurp("$root/features/certificates.yml"));
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_TLS_DIR} = "$d/tls"; $ENV{HEARTH_CA_DIR} = "$d/ca"; $ENV{HEARTH_LETSENCRYPT_DIR} = "$d/le"; $ENV{HEARTH_TEXTFILE_DIR} = "$d/prom";
delete $ENV{HEARTH_FLEET_INSIDE};
spew_atomic("$d/config.d/c.yml", "features:\n  certificates:\n    enabled: true\n    manager: letsencrypt\n    scope: suite\n");

my $NOW = time;
my $runner = sub (@cmd) { my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {}; return run_cmd(@cmd, ($opt && %$opt ? ($opt) : ())) };
sub mkcert ($names, $days) {
    my $t = tempdir(CLEANUP => 1);
    my ($rc, $out, $err) = run_cmd('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', $days, '-subj', "/CN=$names->[0]",
        '-addext', 'subjectAltName=' . join(',', map { "DNS:$_" } @$names), '-keyout', "$t/k", '-out', "$t/c");
    die "openssl: $err" if $rc != 0;
    return (slurp("$t/c") . "-----BEGIN CERTIFICATE-----\nSU5URVJNRURJQVRF\n-----END CERTIFICATE-----\n", slurp("$t/k"));
}
{ package FakeStore; sub new ($c, %o) { bless {%o}, $c } sub table_ok { 1 } sub bundles ($s) { @{ $s->{bundles} } } sub domains ($s) { @{ $s->{domains} } } }
{ package FakeNode; sub hostname { 'dns1' } }
require Hearth::CLI;
sub certs (%o) {
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg, node => bless({}, 'FakeNode') }, 'Hearth::CLI';
    return Hearth::Certificates->new(cli => $cli, name => 'certificates', command => 'cert', config => $cfg, runner => $runner, now => sub { $NOW },
        fcfg => { enabled => 1, manager => 'letsencrypt', scope => 'suite', %{ delete $o{fcfg} // {} } }, migrate => sub { () }, %o);
}

# two bundles installed here: suite (current) and domains-1 (older than the suite's newest); domains-2 is not installed
my $c0 = certs(store => undef);
my %fp;
for my $b ([ 'suite', [ 'home.test', '*.home.test' ], 80 ], [ 'domains-1', [ 'alpha.example', '*.alpha.example' ], 20 ]) {
    my ($chain, $key) = mkcert($b->[1], $b->[2]);
    $c0->suite->install($b->[0], fullchain => $chain, key => $key, names => $b->[1], issued_by => 'dns1', issued_at => $NOW - 3600);
    $fp{ $b->[0] } = $c0->suite->meta($b->[0])->{fingerprint};
}
my @bundles = (
    { name => 'suite', kind => 'suite', names => [ 'home.test', '*.home.test' ], fingerprint => $fp{suite}, issued_by => 'dns1', issued_at => $NOW - 3600, not_after => $NOW + 80 * 86400 },
    { name => 'domains-1', kind => 'domains', names => [ 'alpha.example', '*.alpha.example' ], fingerprint => 'ffff' x 16, issued_by => 'dns2', issued_at => $NOW - 60, not_after => $NOW + 90 * 86400 },
    { name => 'domains-2', kind => 'domains', names => [], fingerprint => undef, issued_by => undef, issued_at => undef, not_after => undef },
);
my @domains = (
    { domain => 'alpha.example', bundle => 'domains-1', dropped_at => undef, set_aside_reason => undef },
    { domain => 'beta.example',  bundle => 'domains-1', dropped_at => undef, set_aside_reason => undef },              # not in the certificate yet: pending
    { domain => 'gone.example',  bundle => 'domains-1', dropped_at => $NOW - 5, set_aside_reason => undef },
    { domain => 'bad.example',   bundle => 'domains-2', dropped_at => undef, set_aside_reason => "the zone says \"ns.elsewhere\"\\ here\nand more" . ('x' x 200) },
);

my $t = Hearth::Certificates::Metrics::text(certs(store => FakeStore->new(bundles => \@bundles, domains => \@domains)));
sub has ($re, $why) { like $t, $re, $why }
has qr/^# HELP hearth_cert_scope .+\n# TYPE hearth_cert_scope gauge\nhearth_cert_scope\{scope="suite"\} 1\n/m, 'the scope, with HELP and TYPE';
has qr/^hearth_cert_bundle_not_after_seconds\{bundle="suite",kind="suite"\} \d+$/m, 'the suite bundle expiry, kind suite';
has qr/^hearth_cert_bundle_not_after_seconds\{bundle="domains-1",kind="domains"\} \d+$/m, 'a customer bundle expiry';
my ($na) = $t =~ /^hearth_cert_bundle_not_after_seconds\{bundle="suite",kind="suite"\} (\d+)$/m;
ok abs($na - ($NOW + 80 * 86400)) < 3 * 86400, 'the expiry is the certificate\'s: 80 days out';
has qr/^hearth_cert_names\{bundle="suite"\} 2$/m, 'names counted';
has qr/^hearth_cert_bundle_current\{bundle="suite"\} 1$/m, 'suite: installed is the newest';
has qr/^hearth_cert_bundle_current\{bundle="domains-1"\} 0$/m, 'domains-1: behind the suite\'s newest';
unlike $t, qr/bundle_current\{bundle="domains-2"\}|not_after_seconds\{bundle="domains-2"/, 'not installed here: no series';
has qr/^hearth_cert_domain_info\{bundle="suite",domain="home\.test",state="in"\} 1$/m, "the base domain is the suite bundle's domain";
has qr/^hearth_cert_domain_info\{bundle="domains-1",domain="alpha\.example",state="in"\} 1$/m, 'a covered domain is in';
has qr/^hearth_cert_domain_info\{bundle="domains-1",domain="beta\.example",state="pending"\} 1$/m, 'an assigned but uncovered domain is pending';
has qr/^hearth_cert_domain_info\{bundle="domains-1",domain="gone\.example",state="dropped"\} 1$/m, 'dropped';
has qr/^hearth_cert_domain_info\{bundle="domains-2",domain="bad\.example",state="set_aside"\} 1$/m, 'set aside';
has qr/^hearth_cert_domain_set_aside_info\{bundle="domains-2",domain="bad\.example",reason="the zone says \\"ns\.elsewhere\\"\\\\ here and more/m, 'the reason: quote and backslash escaped, newline gone';
my ($reason) = $t =~ /reason="([^\n]*)"\} 1$/m;
ok length($reason) <= 140, 'the reason is cut (' . length($reason) . ' characters with escapes)';
has qr/^hearth_cert_bundle_info\{bundle="domains-1",issued_by="dns2",kind="domains"\} 1$/m, 'bundle info';
has qr/^hearth_cert_bundle_domains\{bundle="domains-1"\} 2$/m, 'domains in the bundle: the dropped one not counted';
has qr/^hearth_cert_set_aside_domains 1$/m, 'set aside total';
has qr/^hearth_cert_pending_additions\{bundle="domains-1"\} 1$/m, 'pending per bundle'; has qr/^hearth_cert_pending_additions\{bundle="domains-2"\} 0$/m, 'a bundle with none pending says 0';
has qr/^hearth_cert_bundle_issued_at_seconds\{bundle="domains-1"\} \d+$/m, 'issued at'; unlike $t, qr/issued_at_seconds\{bundle="domains-2"/, 'never issued: no series';
my %seen; $seen{$_}++ for $t =~ /^# TYPE (\S+) gauge$/mg;
ok !(grep { $_ > 1 } values %seen), "one HELP/TYPE per metric" or diag explain \%seen;
for my $n (keys %seen) { like $t, qr/^# HELP \Q$n\E /m, "$n has HELP" }
unlike $t, qr/PRIVATE KEY|BEGIN CERT|\/etc\/hearth|\.key|$fp{suite}/i, 'nothing secret: no key, no path, no fingerprint';

# a puller without the database: what the last pull learned decides current
{
    my $c = certs(store => undef);
    unlike Hearth::Certificates::Metrics::text($c), qr/bundle_current|domain_info/, 'no database and nothing learned: current absent, no domain series';
    Hearth::Certificates::Metrics::remember_newest($c, [ { name => 'suite', fingerprint => $fp{suite} }, { name => 'domains-1', fingerprint => 'abcd' } ]);
    my $p = Hearth::Certificates::Metrics::text($c);
    like $p, qr/^hearth_cert_bundle_current\{bundle="suite"\} 1$/m, 'the newest known to be the installed one';
    like $p, qr/^hearth_cert_bundle_current\{bundle="domains-1"\} 0$/m, 'and a different one is behind';
    unlike $p, qr/hearth_cert_set_aside_domains|bundle_info/, 'the suite database metrics only where the database answers';
    ok -f "$d/tls/bundles/.newest.json", 'kept beside the bundles';
}

# scope node: the node certificate
{
    spew_atomic("$d/config.d/c.yml", "features:\n  certificates:\n    enabled: true\n    manager: internal\n");
    my $c = certs(fcfg => { manager => 'internal', scope => 'node' });
    unlike Hearth::Certificates::Metrics::text($c), qr/bundle_not_after/, 'no certificate yet: only the scope';
    my ($chain, $key) = mkcert([ 'home.test', 'www.home.test' ], 30);
    unlink "$d/tls/$_" for qw(node.crt node.key node-fullchain.crt);
    spew_atomic("$d/tls/node.crt", $chain); spew_atomic("$d/tls/node-fullchain.crt", $chain); spew_atomic("$d/tls/node.key", $key, 0600);
    my $p = Hearth::Certificates::Metrics::text($c);
    like $p, qr/^hearth_cert_scope\{scope="node"\} 1$/m, 'scope node';
    like $p, qr/^hearth_cert_bundle_not_after_seconds\{bundle="node",kind="node"\} \d+$/m, 'the node certificate as bundle node';
    like $p, qr/^hearth_cert_names\{bundle="node"\} 2$/m, 'its names'; like $p, qr/^hearth_cert_bundle_current\{bundle="node"\} 1$/m, 'always current';
    unlike $p, qr/domain_info|bundle_info/, 'no suite series under scope node';
    ok $c->write_metrics, 'written'; ok -f "$d/prom/certificates.prom", 'into the textfile directory'; is slurp("$d/prom/certificates.prom"), $p, 'the same text';
    my @f = $c->forget; like "@f", qr/removed \Q$d\E\/prom\/certificates\.prom/, 'forget names the file'; ok !-e "$d/prom/certificates.prom", 'forget removes it';
    is_deeply [ $c->forget ], [], 'nothing twice';
    rmdir "$d/prom"; ok !$c->write_metrics, 'no textfile directory: nothing written, no complaint';
}

# the shipped dashboard asks only for metrics the writer makes (or the probe's, or the fleet's)
{
    my $text = slurp("$root/lib/Hearth/Certificates/Metrics.pm");
    my %made = map { $_ => 1 } $text =~ /^#\s+(hearth_cert_\w+)/mg;
    ok scalar(keys %made) >= 11, 'the design comment lists the metrics (' . scalar(keys %made) . ')';
    my $j = JSON::PP->new->decode(slurp("$root/share/metrics/dashboards/certificates.json"));
    is $j->{title}, 'Certificates', 'the dashboard'; is $j->{uid}, 'hearth-certificates', 'its uid';
    my @exprs;
    my $walk; $walk = sub ($ps) { for my $p (@$ps) { push @exprs, map { $_->{expr} } @{ $p->{targets} // [] }; $walk->($p->{panels}) if $p->{panels} } };
    $walk->($j->{panels});
    ok @exprs >= 10, scalar(@exprs) . ' queries';
    my %used = map { $_ => 1 } map { /\b(hearth_cert_\w+)/g } @exprs;
    ok !(grep { !$made{$_} } keys %used), 'every hearth_cert_ metric it uses is one the writer makes' or diag join ' ', grep { !$made{$_} } keys %used;
    for my $m (qw(hearth_cert_domain_info hearth_cert_bundle_not_after_seconds hearth_cert_bundle_current hearth_cert_bundle_info hearth_cert_domain_set_aside_info hearth_cert_pending_additions)) { ok $used{$m}, "the dashboard shows $m" }
    ok((grep { /probe_ssl_earliest_cert_expiry\{job="blackbox-http"\}/ } @exprs), 'and the public probe\'s expiry');
    my $rules = join "\n", map { slurp("$root/share/metrics/rules/$_.yml") } qw(hearth);
    my @cert_exprs = $rules =~ /alert: HearthCert\w+\n\s+expr: ([^\n]+)/g;
    is scalar(@cert_exprs), 3, 'three certificate alerts';
    ok !(grep { my $e = $_; grep { !$made{$_} } $e =~ /\b(hearth_cert_\w+)/g } @cert_exprs), 'their expressions use metrics the writer makes';
}

done_testing;
