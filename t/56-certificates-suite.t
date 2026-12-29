# The certificates feature, scope suite (docs/certificates.md "Suite scope: bundles"): which domains go in which bundle
# (packing, stability, batching), the pre-flight with a fake resolver, an issuer's round with a fake certbot and an
# in-memory database (the claim, the order, the publish, the files), a puller's round with a fake fleet client
# (checked, installed, the node files linked to the suite bundle, the consumers told once), the account carried by a tar,
# the doctor and the verbs. The certificates are real ones made by openssl.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use JSON::PP ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp run_cmd);
use Hearth::Certificates;
use Hearth::Certificates::Suite;

my ($orc) = run_cmd('openssl', 'version');
plan skip_all => 'openssl is not installed' if $orc != 0;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state tls ca le);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(certificates dns);
spew_atomic("$d/features/shop.yml", "name: shop\nsummary: s\nmodule: Hearth::Module::Shop\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_TLS_DIR} = "$d/tls"; $ENV{HEARTH_CA_DIR} = "$d/ca"; $ENV{HEARTH_LETSENCRYPT_DIR} = "$d/le"; $ENV{HEARTH_CERTBOT_HOOK} = '/usr/libexec/hearth/hearth-certbot-hook';
delete $ENV{HEARTH_FLEET_INSIDE};

our @told;
our @shop_names = ('shop.home.test');
{
    package Hearth::Module::Shop;
    use parent 'Hearth::Module';
    sub tls_names ($self) { return @main::shop_names }
    sub tls_changed ($self) { push @main::told, 'shop'; return ('reloaded shop') }
}
$INC{'Hearth/Module/Shop.pm'} = 1;

# ---- the clock, the fake certbot, the fake database, the fake fleet ----------------------------------------------
our $NOW = time; our $START = $NOW;
my (@cmds, %certbot);
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    return run_cmd(@cmd, ($opt && %$opt ? ($opt) : ())) if $cmd[0] eq 'openssl' || $cmd[0] eq 'tar';
    push @cmds, [@cmd];
    if ($cmd[0] eq 'certbot') {
        $certbot{calls}++;
        $certbot{settle_last} = $ENV{HEARTH_CHALLENGE_SETTLE_LAST};
        return (1, '', "certbot: error: the DNS problem: NXDOMAIN looking up TXT for _acme-challenge.$certbot{fail}") if $certbot{fail};
        my ($lineage) = map { $cmd[$_ + 1] } grep { $cmd[$_] eq '--cert-name' } 0 .. $#cmd;
        my @names = map { $cmd[$_ + 1] } grep { $cmd[$_] eq '-d' } 0 .. $#cmd;
        my ($chain, $key) = mkcert(\@names, ($certbot{days} // 90) + int(($NOW - $START) / 86400));
        mkdir "$d/le/live"; mkdir "$d/le/live/$lineage";
        spew_atomic("$d/le/live/$lineage/fullchain.pem", $chain);
        spew_atomic("$d/le/live/$lineage/privkey.pem", $key);
        push @{ $certbot{orders} }, { lineage => $lineage, names => [@names], staging => scalar(grep { $_ eq '--staging' } @cmd), force => scalar(grep { $_ eq '--force-renewal' } @cmd), hook => (grep { /hearth-certbot-hook auth/ } @cmd)[0] };
        return (0, '', '');
    }
    return (0, '', '');
};
# a certificate for the names, valid this many days, made by openssl: (the chain: certificate and a stand-in intermediate, the key)
sub mkcert ($names, $days = 90) {
    my $t = tempdir(CLEANUP => 1);
    my ($rc, $out, $err) = run_cmd('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', $days, '-subj', "/CN=$names->[0]",
        '-addext', 'subjectAltName=' . join(',', map { "DNS:$_" } @$names), '-keyout', "$t/k", '-out', "$t/c");
    die "openssl: $err" if $rc != 0;
    return (slurp("$t/c") . "-----BEGIN CERTIFICATE-----\nSU5URVJNRURJQVRF\n-----END CERTIFICATE-----\n", slurp("$t/k"));
}
# a bundle as a dns node lists it: the certificate made by openssl now, the dates as given (what the listing says, not the pem)
sub listed_bundle ($name, $names, %o) {
    my ($chain, $key) = mkcert($names, $o{days} // 90);
    my $t = tempdir(CLEANUP => 1); spew_atomic("$t/c", $chain);
    my ($rc, $out) = run_cmd('openssl', 'x509', '-in', "$t/c", '-noout', '-fingerprint', '-sha256');
    my ($fp) = $out =~ /Fingerprint=(\S+)/; $fp = lc($fp =~ s/://gr);
    return { name => $name, names => $names, fingerprint => $fp, not_before => $o{not_before} // $NOW - 100, not_after => $NOW + ($o{days} // 90) * 86400, issued_by => $o{by} // 'dns1', issued_at => $o{issued_at} // $NOW - 100, fullchain => $chain, key => $key };
}
{
    # the realm's database, in memory: the same methods as Hearth::Certificates::Store
    package FakeStore;
    sub new { bless { bundles => {}, domains => {}, log => [] }, shift }
    sub table_ok { 1 }
    sub ensure_bundle ($s, $n) { $s->{bundles}{$n} //= { name => $n, kind => ($n eq 'suite' ? 'suite' : 'domains'), names => [], cert_pem => undef }; 1 }
    sub bundle ($s, $n) { $s->{bundles}{$n} }
    sub bundles ($s) { map { $s->{bundles}{$_} } sort { ($a eq 'suite' ? 0 : 1) <=> ($b eq 'suite' ? 0 : 1) || $a cmp $b } keys %{ $s->{bundles} } }
    sub domains ($s) { map { { %{ $s->{domains}{$_} } } } sort { $s->{domains}{$a}{bundle} cmp $s->{domains}{$b}{bundle} || $a cmp $b } keys %{ $s->{domains} } }
    sub assign ($s, $d, $b, $now) { $s->ensure_bundle($b); if ($s->{domains}{$d}) { $s->{domains}{$d}{dropped_at} = undef } else { $s->{domains}{$d} = { domain => $d, bundle => $b, added_at => $now, dropped_at => undef, set_aside_reason => undef, set_aside_at => undef } } push @{ $s->{log} }, "assign $d $b"; 1 }
    sub drop ($s, $d, $now) { $s->{domains}{$d}{dropped_at} //= $now; push @{ $s->{log} }, "drop $d"; 1 }
    sub set_aside ($s, $d, $why, $now) { @{ $s->{domains}{$d} }{qw(set_aside_reason set_aside_at)} = ($why, $now); 1 }
    sub clear_aside ($s, $d) { @{ $s->{domains}{$d} }{qw(set_aside_reason set_aside_at)} = (undef, undef); 1 }
    sub remove_domains ($s, @d) { for (@d) { delete $s->{domains}{$_} if $s->{domains}{$_} && $s->{domains}{$_}{dropped_at} } 1 }
    sub claim ($s, $n, $by, $now, $stale) { $s->ensure_bundle($n); my $b = $s->{bundles}{$n}; return 0 if $s->{refuse_claim}; return 0 if defined $b->{renewing_since} && $b->{renewing_since} >= $now - $stale; @$b{qw(renewing_since renewing_by)} = ($now, $by); 1 }
    sub release ($s, $n) { @{ $s->{bundles}{$n} }{qw(renewing_since renewing_by)} = (undef, undef); 1 }
    sub publish ($s, $n, %c) { my $b = $s->{bundles}{$n}; @$b{keys %c} = values %c; @$b{qw(renewing_since renewing_by last_error)} = (undef, undef, undef); 1 }
    sub fail ($s, $n, $why, $now) { my $b = $s->{bundles}{$n}; @$b{qw(renewing_since renewing_by last_error last_attempt)} = (undef, undef, $why, $now); 1 }
}
{
    package FakeFleet;       # the dns nodes' listeners: node => { bundles => { name => { meta..., fullchain, key } }, down => 1 }
    sub new { bless { nodes => { '10.0.0.9' => { bundles => {} } }, asked => [], refreshed => [] }, shift }
    sub cert_bundles ($s, $node) { push @{ $s->{asked} }, "list $node"; my $n = $s->{nodes}{$node}; return { node => $node, error => "no listener on $node:8470 (down)" } if !$n || $n->{down};
        return { node => $node, ok => 1, bundles => [ map { my $b = $n->{bundles}{$_}; +{ map { $_ => $b->{$_} } qw(name names fingerprint not_before not_after issued_by issued_at) } } sort keys %{ $n->{bundles} } ] } }
    sub cert_bundle ($s, $node, $name) { push @{ $s->{asked} }, "get $node $name"; my $n = $s->{nodes}{$node}; return { node => $node, error => "no listener on $node:8470 (down)" } if !$n || $n->{down};
        my $b = $n->{bundles}{$name} or return { node => $node, error => "$node: this node holds no bundle $name" }; return { node => $node, ok => 1, %$b } }
    sub cert_refresh ($s, $node) { push @{ $s->{refreshed} }, $node; return { node => $node, error => "no listener on $node:8470 (down)" } if $s->{nodes}{$node} && $s->{nodes}{$node}{down}; return { node => $node, ok => 1 } }
}
require Hearth::CLI;
sub cli ($cfg) { return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg, node => bless({}, 'FakeNode') }, 'Hearth::CLI' }
{ package FakeNode; sub hostname { 'dns1' } }
my ($store, $fleet, %aside_resolver);
our %delegation;       # domain -> [ ns names ] or { error }
sub certs (%o) {
    my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
    return Hearth::Certificates->new(cli => cli($cfg), name => 'certificates', command => 'cert', config => $cfg,
        fcfg => { enabled => 1, manager => 'letsencrypt', scope => 'suite', email => 'ops@home.test', %{ delete $o{fcfg} // {} } }, runner => $runner, now => sub { $NOW },
        store => $store, fleet_client => $fleet, node_ips => ['10.0.0.1'], migrate => sub { () },
        resolver => sub ($dom) { my $r = $delegation{$dom} // { error => 'no such domain in the fake registry' }; return ref $r eq 'HASH' ? $r : { ns => $r } }, %o);
}
sub config_for_issuer (%o) {
    my $zones = join '', map { "      - $_\n" } @{ $o{zones} // [qw(alpha.example beta.example)] };
    my $mail = $o{mail} ? "  mail:\n    domains: [" . join(', ', @{ $o{mail} }) . "]\n" : '';
    spew_atomic("$d/config.d/suite.yml", "features:\n  shop:\n    enabled: true\n  dns:\n    enabled: true\n    nameservers: [ns1, ns2]\n    zones:\n$zones$mail" . "  certificates:\n    enabled: true\n    manager: letsencrypt\n    scope: suite\nfleet:\n  nodes: [10.0.0.1, 10.0.0.2, 10.0.0.3]\n  dns: [10.0.0.1, 10.0.0.9]\n");
}
sub config_for_puller (%o) {
    spew_atomic("$d/config.d/suite.yml", "features:\n  shop:\n    enabled: true\n" . ($o{web} ? "  web:\n    enabled: true\n" : '') . "  certificates:\n    enabled: true\n    manager: letsencrypt\n    scope: suite\nfleet:\n  nodes: [10.0.0.1, 10.0.0.2, 10.0.0.3]\n  dns: [10.0.0.1, 10.0.0.9]\n");
}
sub run_verb ($m, @argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; $m->{cli}{out} = $o; $m->{cli}{err} = $e; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; close $e; $m->{cli}{out} = \*STDOUT; $m->{cli}{err} = \*STDERR; return ($rc, $out, $err, $x) }

# ---- packing: which bundle a new domain goes to ---------------------------------------------------------------
{
    my $pack = \&Hearth::Certificates::Suite::pack_domains;
    is_deeply $pack->([], [ 'b.example', 'a.example' ], 40), { 'a.example' => 'domains-1', 'b.example' => 'domains-1' }, 'the first domains open domains-1, in name order';
    my @rows = map { { domain => "d$_.example", bundle => 'domains-1' } } 1 .. 40;
    is_deeply $pack->(\@rows, ['new.example'], 40), { 'new.example' => 'domains-2' }, 'the 41st opens domains-2';
    is_deeply $pack->(\@rows, [ 'd7.example', 'new.example' ], 40), { 'new.example' => 'domains-2' }, 'a domain that has a bundle keeps it: not assigned again';
    my @two = (@rows, map { { domain => "e$_.example", bundle => 'domains-2' } } 1 .. 3);
    is_deeply $pack->(\@two, [ 'n1.example', 'n2.example' ], 40), { 'n1.example' => 'domains-2', 'n2.example' => 'domains-2' }, 'a new one fills the emptiest bundle with room';
    my @hole = (@rows[ 0 .. 9 ], map { { domain => "e$_.example", bundle => 'domains-2' } } 1 .. 30);
    is_deeply $pack->(\@hole, [ 'n1.example' ], 40), { 'n1.example' => 'domains-1' }, 'the emptiest is domains-1 (10 against 30)';
    is_deeply $pack->(\@hole, [ 'n1.example', 'n2.example' ], 2), { 'n1.example' => 'domains-3', 'n2.example' => 'domains-3' }, 'bundles at their size: the next number opens, and the one after fills';
    is_deeply $pack->([ { domain => 'x.example', bundle => 'suite' } ], ['y.example'], 40), { 'y.example' => 'domains-1' }, 'the suite bundle is never a customer bundle';
    my %first = %{ $pack->([], [ map { "m$_.example" } 1 .. 100 ], 40) };
    my %again = %{ $pack->([ map { { domain => $_, bundle => $first{$_} } } keys %first ], [ keys %first, 'zz.example' ], 40) };
    is_deeply \%again, { 'zz.example' => 'domains-3' }, '100 domains: three bundles (40, 40, 20); running it again moves nobody';
    my %n; $n{$_}++ for values %first;
    is_deeply \%n, { 'domains-1' => 40, 'domains-2' => 40, 'domains-3' => 20 }, 'a first run fills the bundles one after the other: each new domain goes to the emptiest bundle with room' or diag explain \%n;
}

# ---- config and the role -----------------------------------------------------------------------------------------
config_for_issuer();
$store = FakeStore->new; $fleet = FakeFleet->new;
{
    my $c = certs();
    is $c->scope, 'suite', 'scope suite'; ok $c->suite_scope, 'scope suite on'; ok $c->suite->issuer, 'the dns feature here: an issuer';
    is $c->suite->size, 40, 'bundle_domains defaults to 40'; is $c->suite->batch, 3600, 'batch_minutes defaults to 60';
    is certs(fcfg => { bundle_domains => 10, batch_minutes => 5 })->suite->size, 10, 'bundle_domains from the config'; is certs(fcfg => { batch_minutes => 5 })->suite->batch, 300, 'batch_minutes from the config';
    is_deeply [ $c->suite->pull_nodes ], ['10.0.0.9'], 'the other dns nodes: fleet.dns without this node\'s own address';
    is_deeply [ $c->suite->fleet_nodes ], [ '10.0.0.2', '10.0.0.3' ], 'the refresh goes to every other node';
    ok !certs(fcfg => { manager => 'internal' })->suite_scope, 'scope suite with the internal CA is no scope suite (a problem the doctor names)';
    like join("\n", @{ certs(fcfg => { manager => 'internal' })->check->{problems} }), qr/scope: suite needs manager: letsencrypt/, 'said';
    like join("\n", @{ certs(fcfg => { scope => 'galaxy' })->check->{problems} }), qr/scope must be node or suite \(got 'galaxy'\)/, 'a bad scope';
    like join("\n", @{ certs(fcfg => { bundle_domains => 51 })->check->{problems} }), qr/bundle_domains over 50 would put more than 100 names/, 'more than 100 names a certificate is refused';
    like join("\n", @{ certs(fcfg => { batch_minutes => 'soon' })->check->{problems} }), qr/batch_minutes must be a whole number/, 'a bad batch';
    is $c->suite->lineage('domains-1'), 'hearth-domains-1', 'one certbot lineage per bundle';
}

# ---- what is wanted: derived from the config of the moment -------------------------------------------------------------
{
    @shop_names = ('shop.home.test', 'a.b.home.test', 'www.alpha.example', 'x.unzoned.example', 'Shop.home.test');
    config_for_issuer(mail => [ 'alpha.example', 'gamma.example' ], zones => [ 'alpha.example', 'beta.example', 'home.test', 'sub.home.test', 'deep.sub.home.test' ]);
    my $w = certs()->suite->wanted;
    is_deeply $w->{domains}, [ 'alpha.example', 'beta.example', 'deep.sub.home.test', 'gamma.example' ], 'the zones, the mail domains, and the names\' domains; never base_domain or what *.base_domain covers (sub.home.test is one label deeper)' or diag explain $w;
    is_deeply $w->{suite_extra}, ['a.b.home.test'], 'a host two labels under base_domain is no wildcard\'s: it joins the suite bundle by name';
    is_deeply $w->{notes}, [ 'x.unzoned.example is under no zone this dns node serves: no bundle covers it' ], 'a host under no zone: a note, not an order';
    @shop_names = ('shop.home.test');
    config_for_issuer();
    is_deeply certs()->suite->wanted, { domains => [ 'alpha.example', 'beta.example' ], suite_extra => [], notes => [] }, 'the zones alone';
}

# ---- the pre-flight: zone served, delegation names our nameservers ---------------------------------------------------------
{
    my $s = certs()->suite;
    %delegation = ('alpha.example' => [ 'ns1.home.test', 'NS2.home.test.' ], 'beta.example' => [ 'ns1.home.test', 'ns.elsewhere.example' ], 'gamma.example' => [], 'delta.example' => { error => 'the parent did not answer' });
    is_deeply [ $s->preflight('alpha.example') ], [ 1, undef ], 'delegated to our nameservers (case and trailing dots aside): passes';
    like( ($s->preflight('beta.example'))[1], qr/^delegated to ns\.elsewhere\.example, not to ns1\.home\.test, ns2\.home\.test$/, 'one foreign nameserver in the set: refused, named' );
    config_for_issuer(zones => [ 'alpha.example', 'beta.example', 'gamma.example', 'delta.example' ]);
    $s = certs()->suite;
    is_deeply [ $s->preflight('gamma.example') ], [ 0, 'the registry gives it no nameservers' ], 'no delegation';
    is_deeply [ $s->preflight('delta.example') ], [ 0, 'cannot look up its delegation: the parent did not answer' ], 'a lookup that fails is a no';
    is_deeply [ $s->preflight('other.example') ], [ 0, "this realm's dns does not serve other.example (features.dns.zones)" ], 'a zone this dns does not serve';
    config_for_issuer();
}

# ---- the plan of one bundle: reasons, batching, backoff ----------------------------------------------------------------------
{
    my $s = certs()->suite;
    my $issued = $NOW - 10 * 86400;
    my $row = { names => [ 'a.example', '*.a.example' ], cert_pem => 'x', not_after => $NOW + 60 * 86400, issued_at => $issued };
    my @m = ({ domain => 'a.example', added_at => $issued - 5 });
    my $p = $s->plan_bundle('domains-1', $row, \@m);
    is $p->{reason}, undef, 'current: nothing to order'; is_deeply $p->{names}, [ 'a.example', '*.a.example' ], 'apex and wildcard per domain';
    $p = $s->plan_bundle('domains-1', { names => [] }, \@m);
    is $p->{reason}, 'no certificate yet', 'no certificate: at once, nothing waits';
    $p = $s->plan_bundle('domains-1', { %$row, not_after => $NOW + 20 * 86400 }, \@m);
    is $p->{reason}, 'it expires in 20 days', 'renew_days (30): due';
    $p = $s->plan_bundle('domains-1', { %$row, not_after => $NOW - 5 }, \@m);
    is $p->{reason}, 'it has expired', 'expired';
    $p = $s->plan_bundle('domains-1', $row, \@m, force => 1);
    is $p->{reason}, 'asked to', 'forced';
    # a new domain: waits for company
    my @two = (@m, { domain => 'b.example', added_at => $NOW - 120 });
    $p = $s->plan_bundle('domains-1', { %$row, issued_at => $NOW - 7200 }, \@two);
    is $p->{reason}, undef, 'a domain two minutes old waits'; like $p->{wait}, qr/^2 new names wait for company: reissued in 5\d min$/, 'and says for how long' or diag $p->{wait};
    is_deeply $p->{missing}, [ 'b.example', '*.b.example' ], 'the missing names';
    @two = (@m, { domain => 'b.example', added_at => $NOW - 3700 });
    $p = $s->plan_bundle('domains-1', { %$row, issued_at => $NOW - 7200 }, \@two);
    like $p->{reason}, qr/^2 new names: b\.example, \*\.b\.example$/, 'an hour old: ordered';
    $p = $s->plan_bundle('domains-1', { %$row, issued_at => $NOW - 600 }, \@two);
    is $p->{reason}, undef, 'but not within an hour of the last order of the bundle'; like $p->{wait}, qr/reissued in 5\d min/, 'the wait counts from it' or diag $p->{wait};
    # a domain dropped stays in the certificate until the next reissue, and by itself is no reason
    my @dropped = ({ domain => 'a.example', added_at => 1 }, { domain => 'gone.example', added_at => 1, dropped_at => $NOW - 100 });
    $p = $s->plan_bundle('domains-1', { %$row, names => [ 'a.example', '*.a.example', 'gone.example', '*.gone.example' ] }, \@dropped);
    is $p->{reason}, undef, 'a removal alone reorders nothing'; is_deeply $p->{dropped}, ['gone.example'], 'it is listed as leaving';
    $p = $s->plan_bundle('domains-1', { %$row, names => [ 'a.example', '*.a.example', 'gone.example', '*.gone.example' ], not_after => $NOW + 5 * 86400 }, \@dropped);
    is $p->{reason}, 'it expires in 5 days', 'at renewal it is due'; is_deeply $p->{names}, [ 'a.example', '*.a.example' ], 'and the order leaves the removed domain off';
    # a set-aside domain is out of the order
    my @aside = (@m, { domain => 'bad.example', added_at => 1, set_aside_reason => 'no delegation' });
    $p = $s->plan_bundle('domains-1', { names => [] }, \@aside);
    is_deeply $p->{names}, [ 'a.example', '*.a.example' ], 'set aside: not asked for'; is_deeply $p->{aside}, [ { domain => 'bad.example', reason => 'no delegation' } ], 'and remembered';
    $p = $s->plan_bundle('domains-1', { names => [] }, [ { domain => 'bad.example', added_at => 1, set_aside_reason => 'no' } ]);
    is $p->{reason}, undef, 'nothing left to order'; like $p->{wait}, qr/nothing to order/, 'says so';
    # after a failed order: wait before the next try, unless forced
    $p = $s->plan_bundle('domains-1', { names => [], last_error => 'validation failed', last_attempt => $NOW - 600 }, \@m);
    is $p->{reason}, undef, 'a failed order is not retried at once'; like $p->{wait}, qr/^no certificate yet, but the last order failed 10 min ago; the next try is in 3 h \(hearth cert renew --force tries now\)$/, 'with the reason' or diag $p->{wait};
    $p = $s->plan_bundle('domains-1', { names => [], last_error => 'validation failed', last_attempt => $NOW - 4 * 3600 }, \@m);
    is $p->{reason}, 'no certificate yet', 'three hours later it is tried again';
    $p = $s->plan_bundle('domains-1', { names => [], last_error => 'x', last_attempt => $NOW - 60 }, \@m, force => 1);
    is $p->{reason}, 'no certificate yet', 'forced: now';
    # the suite bundle: base_domain and the wildcard, plus what the wildcard does not reach
    $p = $s->plan_bundle('suite', { names => [] }, [], suite_extra => ['a.b.home.test']);
    is_deeply $p->{names}, [ 'home.test', '*.home.test', 'a.b.home.test' ], 'suite: the apex, the wildcard, the extras';
}

# ---- the issuer's round ---------------------------------------------------------------------------------------------------------
{
    config_for_issuer();
    $store = FakeStore->new; $fleet = FakeFleet->new;
    %delegation = map { $_ => [ 'ns1.home.test', 'ns2.home.test' ] } qw(alpha.example beta.example);
    @told = (); @cmds = (); %certbot = ();
    my $c = certs();
    my @ch = $c->prepare;
    like "@ch", qr/added alpha\.example to bundle domains-1/, 'the domains assigned' or diag explain \@ch;
    like "@ch", qr/ordered bundle suite: 2 names \(no certificate yet\)/, 'the suite bundle ordered'; like "@ch", qr/ordered bundle domains-1: 4 names \(no certificate yet\)/, 'and the customer bundle';
    is_deeply [ map { $_->{lineage} } @{ $certbot{orders} } ], [ 'hearth-suite', 'hearth-domains-1' ], 'one order per bundle, a lineage each';
    is_deeply $certbot{orders}[0]{names}, [ 'home.test', '*.home.test' ], 'suite: apex and wildcard'; is_deeply $certbot{orders}[1]{names}, [ 'alpha.example', '*.alpha.example', 'beta.example', '*.beta.example' ], 'domains-1: apex and wildcard per domain';
    ok $certbot{orders}[1]{force}, 'ordered with --force-renewal: Hearth decided'; ok !$certbot{orders}[1]{staging}, 'production'; like $certbot{orders}[1]{hook}, qr/hearth-certbot-hook auth$/, 'the manual hooks as ever';
    is $certbot{settle_last}, 1, 'the hook is told to wait for the proofs after the last one only';
    is_deeply \@told, ['shop'], 'the consumers told, once, after both orders';
    for my $b (qw(suite domains-1)) {
        ok -f "$d/tls/bundles/$b/$_", "bundles/$b/$_" for qw(fullchain.crt cert.crt key postfix.pem meta.json);
        is((stat "$d/tls/bundles/$b/key")[2] & 0777, 0600, "$b: the key is private"); is((stat "$d/tls/bundles/$b/postfix.pem")[2] & 0777, 0600, "$b: and so is Postfix's file, which holds it");
    }
    like slurp("$d/tls/bundles/suite/postfix.pem"), qr/^-----BEGIN (?:EC )?PRIVATE KEY-----.*-----END (?:EC )?PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----/s, 'postfix.pem: the key, then the chain';
    for my $f (qw(node.crt node-fullchain.crt node.key)) { ok -l "$d/tls/$f", "$f is a link now" }
    is readlink("$d/tls/node.key"), 'bundles/suite/key', 'node.key -> the suite bundle'; is slurp("$d/tls/node-fullchain.crt"), slurp("$d/tls/bundles/suite/fullchain.crt"), 'and reads as it';
    my $row = $store->bundle('domains-1');
    is_deeply $row->{names}, [ 'alpha.example', '*.alpha.example', 'beta.example', '*.beta.example' ], 'the database knows what the certificate covers';
    is $row->{issued_by}, 'dns1', 'who ordered it'; ok !defined $row->{renewing_since}, 'the claim released'; ok $row->{cert_pem} && $row->{chain_pem}, 'certificate and chain in the database';
    unlike join('', map { $_ // '' } values %$row), qr/PRIVATE KEY/, 'and never the key';
    is $row->{fingerprint}, $c->suite->meta('domains-1')->{fingerprint}, 'the fingerprint of the installed one';
    ok $row->{not_after} > $NOW + 80 * 86400, 'expiry kept';
    is_deeply [ sort @{ $fleet->{refreshed} } ], [ '10.0.0.2', '10.0.0.3' ], 'the other nodes told to pull, not this one';
    is $c->check->{problems}[0], undef, 'the doctor: healthy' or diag explain $c->check;
    ($c->{cli}{opt}{json}) = (0);
    # again: nothing due, nothing ordered
    %certbot = (); @told = (); $fleet->{refreshed} = [];
    is_deeply [ certs()->prepare ], [], 'a second apply: nothing to do'; ok !$certbot{calls}, 'no order'; is_deeply \@told, [], 'nobody told'; is_deeply $fleet->{refreshed}, [], 'nobody pushed';
    # the other dns node lists a certificate the realm's database does not name as newest -- dated newer, even: on a node that
    # sees the database the row's fingerprint is the truth, the peers only say where to fetch (gap 26)
    my $mine = $c->suite->meta('suite');
    $fleet->{nodes}{'10.0.0.9'}{bundles}{suite} = listed_bundle('suite', [ 'home.test', '*.home.test' ], not_before => $NOW + 60, issued_at => $NOW + 60, by => 'dns9');
    { local $NOW = $NOW + 120; @ch = certs()->prepare; }
    like "@ch", qr/^bundle suite: 10\.0\.0\.9 lists a certificate that is not the one the realm's database names as newest: not installed from it$/m, 'a peer\'s stray certificate is not installed on the issuer' or diag explain \@ch;
    is certs()->suite->meta('suite')->{fingerprint}, $mine->{fingerprint}, 'the issuer keeps what the database names';
    delete $fleet->{nodes}{'10.0.0.9'}{bundles}{suite};
}

# ---- additions are batched, removals wait, a domain keeps its bundle -------------------------------------------------------------------
{
    config_for_issuer(zones => [ 'alpha.example', 'beta.example', 'gamma.example' ]);
    $delegation{'gamma.example'} = [ 'ns1.home.test', 'ns2.home.test' ];
    %certbot = (); @told = ();
    my @ch = certs()->prepare;
    like "@ch", qr/added gamma\.example to bundle domains-1/, 'a new domain: assigned (the one bundle with room)';
    ok !$certbot{calls}, 'but no order yet: it waits for company'; unlike "@ch", qr/ordered/, 'nothing ordered';
    my ($rc, $out) = run_verb(certs(), 'bundles');
    like $out, qr/domains-1:.*gamma\.example/, 'bundles lists it';
    { local $NOW = $NOW + 3700; @ch = certs()->prepare; }
    like "@ch", qr/ordered bundle domains-1: 6 names \(2 new names: gamma\.example, \*\.gamma\.example\)/, 'an hour later: one order for the addition' or diag explain \@ch;
    is scalar(@{ $certbot{orders} // [] }), 1, 'one order, not one per name';
    # a removal: marked, the certificate untouched
    config_for_issuer(zones => [ 'alpha.example', 'gamma.example' ]);
    %certbot = ();
    { local $NOW = $NOW + 7400; @ch = certs()->prepare; }
    like "@ch", qr/beta\.example is no longer wanted: it leaves bundle domains-1 at the bundle's next renewal/, 'dropped, said so';
    ok !$certbot{calls}, 'no reissue for a removal';
    my ($beta) = grep { $_->{domain} eq 'beta.example' } $store->domains;
    ok $beta && $beta->{dropped_at}, 'the row stays, marked'; is $beta->{bundle}, 'domains-1', 'in its bundle';
    # wanted again before it fell off: taken back
    config_for_issuer(zones => [ 'alpha.example', 'beta.example', 'gamma.example' ]);
    { local $NOW = $NOW + 7500; @ch = certs()->prepare; }
    like "@ch", qr/beta\.example is wanted again: kept in bundle domains-1/, 'back'; ok !(grep { $_->{domain} eq 'beta.example' && $_->{dropped_at} } $store->domains), 'no longer dropped';
    # and a removal that is renewed: falls off
    config_for_issuer(zones => [ 'alpha.example', 'gamma.example' ]);
    %certbot = ();
    { local $NOW = $NOW + 7600; certs()->prepare; }
    { local $NOW = $NOW + 62 * 86400; %certbot = (); @ch = certs()->prepare; }
    like "@ch", qr/ordered bundle domains-1: 4 names \(it expires in \d+ days\); left off: beta\.example/, 'the renewal leaves it off' or diag explain \@ch;
    ok !(grep { $_->{domain} eq 'beta.example' } $store->domains), 'and the row is gone';
    is_deeply +((grep { $_->{lineage} eq 'hearth-domains-1' } @{ $certbot{orders} })[0] // {})->{names}, [ 'alpha.example', '*.alpha.example', 'gamma.example', '*.gamma.example' ], 'the order' or diag explain $certbot{orders};
}

# ---- a domain that fails the pre-flight is set aside, the others are ordered ---------------------------------------------------------------------
{
    config_for_issuer(zones => [ 'alpha.example', 'gamma.example', 'zeta.example' ]);
    $store = FakeStore->new; $fleet = FakeFleet->new;
    %delegation = ('alpha.example' => [ 'ns1.home.test' ], 'gamma.example' => [ 'ns1.home.test' ], 'zeta.example' => [ 'ns.registrar-parking.example' ]);
    %certbot = (); @told = ();
    my @ch = certs()->prepare;
    like "@ch", qr/set aside zeta\.example: delegated to ns\.registrar-parking\.example, not to ns1\.home\.test, ns2\.home\.test/, 'set aside, with the reason' or diag explain \@ch;
    like "@ch", qr/ordered bundle domains-1: 4 names/, 'the others are ordered'; is_deeply $certbot{orders}[1]{names}, [ 'alpha.example', '*.alpha.example', 'gamma.example', '*.gamma.example' ], 'without it';
    my $c = certs();
    like join("\n", @{ $c->check->{notes} }), qr/set aside, not in any order until they pass the pre-flight: zeta\.example \(delegated to ns\.registrar-parking\.example/, 'the doctor names it';
    my ($rc, $out) = run_verb($c, 'status'); like $out, qr/set aside:    zeta\.example \(bundle domains-1\): delegated to/, 'status says so';
    # fixed at the registrar: retried at the next round
    %delegation = (%delegation, 'zeta.example' => [ 'ns1.home.test', 'ns2.home.test' ]);
    %certbot = ();
    { local $NOW = $NOW + 600; @ch = certs()->prepare; }
    like "@ch", qr/zeta\.example passes the pre-flight now: back in bundle domains-1/, 'retried, and passes'; ok !$certbot{calls}, 'its order waits for the batch';
    { local $NOW = $NOW + 3800; @ch = certs()->prepare; }
    like "@ch", qr/ordered bundle domains-1: 6 names \(2 new names: zeta\.example/, 'then it is ordered'; is_deeply [ grep { defined $_->{set_aside_reason} } $store->domains ], [], 'nothing set aside';
    # all of a bundle's domains failing: nothing ordered, no certbot
    $store = FakeStore->new; %delegation = (); %certbot = ();
    config_for_issuer(zones => [ 'alpha.example' ]);
    @ch = certs()->prepare;
    unlike "@ch", qr/ordered bundle domains-1/, 'a bundle with no domain left that passes is not ordered';
    is_deeply [ map { $_->{lineage} } @{ $certbot{orders} } ], ['hearth-suite'], 'only the suite bundle';
    # a domain that was fine when ordered and is not at renewal: the pre-flight of every member before the order finds it
    $store = FakeStore->new; %certbot = ();
    config_for_issuer(zones => [ 'alpha.example', 'gamma.example' ]);
    %delegation = map { $_ => [ 'ns1.home.test' ] } qw(alpha.example gamma.example);
    certs()->prepare;
    %delegation = ('alpha.example' => [ 'ns1.home.test' ], 'gamma.example' => ['ns.parking.example']); %certbot = ();
    { local $NOW = $NOW + 70 * 86400; @ch = certs()->prepare; }
    like "@ch", qr/set aside gamma\.example: delegated to ns\.parking\.example/, 'at renewal: a member that no longer passes is found out';
    is_deeply +((grep { $_->{lineage} eq 'hearth-domains-1' } @{ $certbot{orders} })[0] // {})->{names}, [ 'alpha.example', '*.alpha.example' ], 'and the order leaves it off';
    # every member failing at renewal (each delegated elsewhere): nothing is ordered
    %delegation = map { $_ => ['ns.parking.example'] } qw(alpha.example gamma.example); %certbot = ();
    { local $NOW = $NOW + 140 * 86400; @ch = certs()->prepare; }
    like "@ch", qr/bundle domains-1: every domain of it failed the pre-flight; nothing to order/, 'no member passing at renewal: no order for the bundle' or diag explain \@ch;
}

# ---- every candidate failing on the LOOKUP is the resolver's fault, not the domains' (gap 25 of the 32-node build: the first
#      production run set 25 domains aside because the box's search domain was appended to the TLD query): nothing set aside,
#      no customer bundle ordered, the round fails naming the cause, the doctor says so until a round gets answers
{
    config_for_issuer(zones => [ 'alpha.example', 'gamma.example' ]);
    $store = FakeStore->new; $fleet = FakeFleet->new; %certbot = (); @told = ();
    unlink glob("$d/tls/bundles/.preflight-blocked.json");
    %delegation = map { $_ => { error => 'the parent did not answer' } } qw(alpha.example gamma.example);
    my $c = certs();
    my @ch = eval { $c->prepare }; my $x = $@;
    like $x, qr/^certificates: the pre-flight could not look up any delegation \(the parent did not answer\): the resolver on this node; no customer bundle ordered$/, 'the apply fails naming the lookup, not a domain' or diag "$x @ch";
    is_deeply [ grep { defined $_->{set_aside_reason} } $store->domains ], [], 'nothing set aside';
    is_deeply [ map { $_->{lineage} } @{ $certbot{orders} } ], ['hearth-suite'], 'the suite bundle (no pre-flight of its own) is ordered; no customer bundle';
    like join("\n", @{ $c->suite->{errors} }), qr/the pre-flight could not look up any delegation/, 'the round\'s errors carry it once';
    ok -f "$d/tls/bundles/.preflight-blocked.json", 'the cause is kept for the doctor';
    like join("\n", @{ certs()->check->{problems} }), qr/^the pre-flight could not look up the delegation of any of 2 domains \(0 min ago\): the parent did not answer -- the resolver on this node \(resolv\.conf, a search domain appended to the TLD\?\); nothing is set aside and no customer bundle is ordered until it works \(hearth cert renew tries now\)$/m, 'the doctor: one problem, the lookup' or diag explain certs()->check;
    unlike join("\n", @{ certs()->check->{notes} }), qr/set aside/, '... and no domain set aside';
    # the resolver works again: the next round pre-flights, orders, and the doctor is quiet
    %delegation = map { $_ => [ 'ns1.home.test', 'ns2.home.test' ] } qw(alpha.example gamma.example); %certbot = ();
    @ch = certs()->prepare;
    like "@ch", qr/ordered bundle domains-1: 4 names/, 'the next round orders' or diag explain \@ch;
    ok !-e "$d/tls/bundles/.preflight-blocked.json", 'the cause is cleared'; is_deeply [ grep { /pre-flight/ } @{ certs()->check->{problems} } ], [], 'the doctor is quiet';
    # one domain whose lookup fails is set aside as before: a single failure is no verdict on the resolver
    config_for_issuer(zones => [ 'alpha.example', 'gamma.example', 'delta.example' ]);
    %delegation = (%delegation, 'delta.example' => { error => 'the parent did not answer' }); %certbot = ();
    { local $NOW = $NOW + 4000; @ch = certs()->prepare; }
    like "@ch", qr/set aside delta\.example: cannot look up its delegation: the parent did not answer/, 'one lookup failing among passing domains: that domain is set aside' or diag explain \@ch;
    ok !-e "$d/tls/bundles/.preflight-blocked.json", 'and the lookup is not blamed';
}

# ---- the claim: another node is ordering it ------------------------------------------------------------------------------------------------------
{
    config_for_issuer(zones => ['alpha.example']);
    $store = FakeStore->new; $fleet = FakeFleet->new; %delegation = ('alpha.example' => [ 'ns1.home.test' ]); %certbot = ();
    $store->ensure_bundle('suite'); @{ $store->{bundles}{suite} }{qw(renewing_since renewing_by)} = ($NOW - 60, 'dns2');
    my @ch = certs()->prepare;
    like "@ch", qr/bundle suite: dns2 is ordering it -- left to it/, 'a fresh claim of another node: left to it'; like "@ch", qr/ordered bundle domains-1/, 'the other bundle goes on';
    is_deeply [ map { $_->{lineage} } @{ $certbot{orders} } ], ['hearth-domains-1'], 'no order for the claimed bundle';
    like join("\n", @{ certs()->check->{notes} }, @{ certs()->check->{problems} }), qr/bundle suite has no certificate yet/, 'the doctor knows it has none';
    # the claim of a node that died is taken over
    $store->{bundles}{suite}{renewing_since} = $NOW - 5401; %certbot = ();
    @ch = certs()->prepare;
    like "@ch", qr/ordered bundle suite/, 'a claim older than 90 minutes: taken over';
    $store->{bundles}{suite}{renewing_since} = $NOW - 6000; $store->{bundles}{suite}{renewing_by} = 'dns3';
    like join("\n", @{ certs()->check->{problems} }), qr/bundle suite: dns3 has been ordering it for 100 minutes -- a stuck order\?/, 'the doctor: a stale claim is a problem';
}

# ---- a failed order: the claim released, the reason kept, the next try later ---------------------------------------------------------------------------------
{
    config_for_issuer(zones => ['alpha.example']);
    $store = FakeStore->new; $fleet = FakeFleet->new; %delegation = ('alpha.example' => [ 'ns1.home.test' ]);
    %certbot = (fail => 'alpha.example');
    my $c = certs();
    my $died = eval { $c->prepare; 1 } ? undef : $@;
    like $died, qr/^certificates: bundle suite: certbot failed: certbot: error: the DNS problem: NXDOMAIN looking up TXT for _acme-challenge\.alpha\.example; bundle domains-1: certbot failed/, 'an issuer\'s failed order fails the apply, naming every bundle' or diag $died;
    my $row = $store->bundle('suite');
    like $row->{last_error}, qr/^certbot failed: .*NXDOMAIN/, 'the reason is kept'; ok !defined $row->{renewing_since}, 'the claim released'; is $row->{last_attempt}, $NOW, 'and when';
    %certbot = (); my @ch = certs()->prepare;
    unlike "@ch", qr/ordered/, 'the timer\'s next round within three hours: waits';
    like join("\n", @{ certs()->check->{problems} }), qr/bundle suite has no certificate yet: the last order failed: certbot failed/, 'the doctor: a problem, with the reason' or diag explain certs()->check;
    { local $NOW = $NOW + 4 * 3600; @ch = certs()->prepare; }
    like "@ch", qr/ordered bundle suite/, 'four hours later: tried, and it works'; ok !defined $store->bundle('suite')->{last_error}, 'the error is cleared';
    # --force tries now
    $store->fail('domains-1', 'again', $NOW); %certbot = ();
    my ($rc, $out) = run_verb(certs(), 'renew', '--bundle', 'domains-1', '--force');
    is $rc, 0, 'renew --bundle --force ok'; like $out, qr/ordered bundle domains-1: 2 names \(asked to\)/, 'ordered now'; is scalar(@{ $certbot{orders} }), 1, 'that bundle only';
    # the admin page (docs/fleet.md "Admin requests and facts"): an issuer's facts carry the bundles, and it serves certificates.renew --
    # the request does what renew --bundle --force does and answers with the round's lines; a bad bundle name, or errors, are a die
    $store->fail('domains-1', 'again', $NOW); %certbot = ();
    my $c2 = certs();
    ok $c2->orders_bundles, 'the dns node under scope suite orders bundles'; ok $c2->serves_requests, '... and serves certificates.renew';
    my %k = $c2->admin_requests; is_deeply [ keys %k ], ['certificates.renew'], 'the kind declared'; is $k{'certificates.renew'}{code}, 'request_renew', 'its method';
    my @lines = $c2->request_renew({ bundle => 'domains-1', force => JSON::PP::true });
    like join("\n", @lines), qr/ordered bundle domains-1: 2 names \(asked to\)/, 'the request orders the bundle now' or diag explain \@lines; is scalar(@{ $certbot{orders} }), 1, 'that bundle only';
    eval { certs()->request_renew({ bundle => 'nonsense' }) }; like $@, qr/^certificates\.renew: no bundle 'nonsense' \(suite, domains-1, \.\.\.\)$/, 'a bad bundle name dies' or diag $@;
    %certbot = (); @lines = certs()->request_renew({});
    ok scalar(@lines), 'no bundle named: a round over every bundle answers something' or diag explain \@lines; is scalar(@{ $certbot{orders} // [] }), 0, '... nothing due: nothing ordered';
    %certbot = (fail => 'alpha.example');
    eval { certs()->request_renew({ bundle => 'domains-1', force => 1 }) };
    like $@, qr/^error: bundle domains-1: certbot failed: .*\nbundle domains-1: the order failed: certbot failed/, 'a failed order: the request dies with the errors first, then the round\'s lines' or diag $@;
    %certbot = ();
    my $f = certs()->admin_facts;
    is $f->{scope}, 'suite', 'facts: scope suite'; is $f->{manager}, 'letsencrypt', 'the manager'; ok $f->{orders}, 'orders';
    is_deeply [ map { $_->{bundle} } @{ $f->{certificates} } ], [ 'suite', 'domains-1' ], 'the installed bundles as the certificates here, suite first' or diag explain $f->{certificates};
    ok $f->{certificates}[0]{days_left} >= 89 && $f->{certificates}[0]{days_left} <= 90, 'days left from the file'; is_deeply $f->{certificates}[0]{names}, [ 'home.test', '*.home.test' ], 'the names';
    is_deeply [ map { $_->{name} } @{ $f->{bundles} } ], [ 'suite', 'domains-1' ], 'the bundles' or diag explain $f->{bundles};
    my ($b1) = grep { $_->{name} eq 'domains-1' } @{ $f->{bundles} };
    is_deeply [ sort keys %$b1 ], [qw(current days_left domains installed_here last_error name not_after ordered_at ordered_by ordering_by set_aside)], 'a bundle\'s keys';
    is_deeply $b1->{domains}, ['alpha.example'], 'its domains'; is $b1->{ordered_by}, 'dns1', 'who ordered it'; is $b1->{ordered_at}, $NOW, 'when'; ok $b1->{installed_here} && $b1->{current}, 'installed here and current';
    ok $b1->{days_left} >= 89 && $b1->{days_left} <= 90, 'days left of the bundle' or diag $b1->{days_left}; like $b1->{last_error}, qr/certbot failed/, 'the last error (the failed order above) is carried'; is_deeply $b1->{set_aside}, [], 'nothing set aside';
    is_deeply JSON::PP->new->canonical->decode(JSON::PP->new->canonical->encode($f)), $f, 'JSON-able';
    # a puller orders nothing: no bundles in its facts, and it serves no request
    config_for_puller();
    my $p = certs(node_ips => ['10.0.0.77']);
    ok !$p->orders_bundles, 'a puller orders nothing'; ok !$p->serves_requests, '... serves nothing';
    ok !exists $p->admin_facts->{bundles}, '... no bundles in its facts'; ok !$p->admin_facts->{orders}, '... orders false';
    eval { $p->request_renew({ bundle => 'suite' }) }; like $@, qr/^certificates\.renew: this node does not order the realm's bundles \(the dns feature is not enabled here\)$/, 'asked anyway: the reason';
}

# ---- a puller: what it fetches, what it checks, what it links ------------------------------------------------------------------------------------------------------
my %served;      # what the dns nodes hold, as the issuer above made them
{
    config_for_puller();
    unlink glob("$d/tls/node*"); system 'rm', '-rf', "$d/tls/bundles";
    $store = undef; @told = ();
    my $mk = sub ($name, $names, $issued_at = $NOW - 100, $days = 90) {
        my ($chain, $key) = mkcert($names, $days);
        my $t = tempdir(CLEANUP => 1); spew_atomic("$t/c", $chain);
        my ($rc, $out) = run_cmd('openssl', 'x509', '-in', "$t/c", '-noout', '-fingerprint', '-sha256');
        my ($fp) = $out =~ /Fingerprint=(\S+)/; $fp = lc($fp =~ s/://gr);
        return { name => $name, names => $names, fingerprint => $fp, not_before => $issued_at, not_after => $NOW + $days * 86400, issued_by => 'dns1', issued_at => $issued_at, fullchain => $chain, key => $key };   # as a real listing: notBefore and issued_at agree
    };
    $fleet = FakeFleet->new;
    $fleet->{nodes}{'10.0.0.1'} = { bundles => { suite => $mk->('suite', [ 'home.test', '*.home.test' ]), 'domains-1' => $mk->('domains-1', [ 'alpha.example', '*.alpha.example' ]) } };
    $fleet->{nodes}{'10.0.0.9'} = { down => 1 };
    my $c = certs(node_ips => ['10.0.0.77']);
    ok !$c->suite->issuer, 'no dns feature here: a puller'; is_deeply [ $c->suite->pull_nodes ], [ '10.0.0.1', '10.0.0.9' ], 'it asks every dns node in order';
    like join("\n", @{ $c->check->{problems} }), qr/no realm bundle \(suite\) installed here yet \(hearth cert pull\)/, 'before the first pull: a problem' or diag explain $c->check;
    my ($rc, $out, $err, $x) = run_verb($c, 'pull');
    is $rc, 0, 'pull ok' or diag "$x $err";
    like $out, qr/installed bundle suite from 10\.0\.0\.1 \(2 names, expires \d{4}-\d\d-\d\d\)\n/, 'the suite bundle installed' or diag $out;
    unlike $out, qr/domains-1/, 'a node with no web, mail or dns feature wants no customer bundle';
    like $out, qr/the node certificate is the realm bundle \(suite\) now/, 'and the node files linked'; is_deeply \@told, ['shop'], 'the consumers told once';
    is_deeply [ sort grep { /^(?:node|ca)/ } map { s{.*/}{}r } glob("$d/tls/*") ], [ qw(node-fullchain.crt node.crt node.key) ], 'the three files'; ok -l "$d/tls/node.crt", 'links';
    is_deeply $fleet->{asked}, [ 'list 10.0.0.1', 'get 10.0.0.1 suite' ], 'asked the first dns node: its list, then the bundle';
    ($rc, $out) = run_verb($c, 'pull');
    is $out, "the bundles here are current (Let's Encrypt, realm bundle, 2 names, 90 days left)\n", 'a second pull: nothing changes' or diag $out; is_deeply \@told, ['shop'], 'nobody told again';
    is_deeply certs(node_ips => ['10.0.0.77'])->check->{problems}, [], 'the doctor: healthy';
    # a node with the web feature wants every bundle
    config_for_puller(web => 1); @told = ();
    ($rc, $out) = run_verb(certs(node_ips => ['10.0.0.77']), 'pull');
    like $out, qr/installed bundle domains-1 from 10\.0\.0\.1 \(2 names/, 'with web here: the customer bundles too'; unlike $out, qr/suite/, 'the realm one was current';
    # the issuer re-orders: a newer certificate replaces it
    $fleet->{nodes}{'10.0.0.1'}{bundles}{suite} = $mk->('suite', [ 'home.test', '*.home.test' ], $NOW + 5);
    { local $NOW = $NOW + 10; ($rc, $out) = run_verb(certs(node_ips => ['10.0.0.77']), 'pull'); }
    like $out, qr/installed bundle suite from 10\.0\.0\.1/, 'a newer one is installed'; is((certs()->suite->meta('suite') // {})->{fingerprint}, $fleet->{nodes}{'10.0.0.1'}{bundles}{suite}{fingerprint}, 'the newest');
    is slurp("$d/tls/node.key"), $fleet->{nodes}{'10.0.0.1'}{bundles}{suite}{key}, 'node.key reads the new key through its link';
    # a peer that lists an OLDER certificate than the one here is never followed, force or not (gap 26 of the 32-node build: an
    # issuer's `renew --force` pulled a peer's older copy over the certificate it had just ordered; the database said one thing,
    # every node held another)
    my $newest = certs()->suite->meta('suite');
    my $older = listed_bundle('suite', [ 'home.test', '*.home.test' ], not_before => $NOW - 5000, issued_at => $NOW - 5000);
    $fleet->{nodes}{'10.0.0.1'}{bundles}{suite} = $older;
    ($rc, $out) = run_verb(certs(node_ips => ['10.0.0.77']), 'renew', '--force');
    like $out, qr/^bundle suite: 10\.0\.0\.1 lists an older certificate \(issued \d{4}-\d\d-\d\d \d\d:\d\d\) than the one here \(\d{4}-\d\d-\d\d \d\d:\d\d\): kept ours$/m, 'renew --force on a puller: the older copy is named and kept out' or diag $out;
    is certs()->suite->meta('suite')->{fingerprint}, $newest->{fingerprint}, 'the newer certificate stays installed';
    ($rc, $out) = run_verb(certs(node_ips => ['10.0.0.77']), 'pull');
    like $out, qr/kept ours/, 'a plain pull: the same'; is certs()->suite->meta('suite')->{fingerprint}, $newest->{fingerprint}, 'still ours';
    # a peer newer by notBefore but listed with an older issued_at (its clock): notBefore decides
    my $byclock = listed_bundle('suite', [ 'home.test', '*.home.test' ], not_before => $NOW + 20, issued_at => $NOW - 9000);
    $fleet->{nodes}{'10.0.0.1'}{bundles}{suite} = $byclock;
    { local $NOW = $NOW + 30; ($rc, $out) = run_verb(certs(node_ips => ['10.0.0.77']), 'pull'); }
    like $out, qr/installed bundle suite from 10\.0\.0\.1/, 'a certificate newer by its own notBefore is installed whatever the issued_at says'; is certs()->suite->meta('suite')->{fingerprint}, $byclock->{fingerprint}, 'the newest by the certificate\'s date';
    # hearth apply on a puller pulls (gap 32: a node switched to scope suite waited for the timer): the module's prepare, what
    # the apply step calls, fetches, installs and links
    system 'rm', '-rf', "$d/tls/bundles"; unlink glob("$d/tls/node*");
    my @ach = certs(node_ips => ['10.0.0.77'])->prepare;
    like "@ach", qr/installed bundle suite from 10\.0\.0\.1/, 'hearth apply (prepare) on a puller: the bundle is pulled' or diag explain \@ach;
    like "@ach", qr/the node certificate is the realm bundle \(suite\) now/, '... and the node files linked'; ok -l "$d/tls/node.crt", 'a link';
    # the first dns node is down: the second serves
    $fleet->{nodes}{'10.0.0.1'}{down} = 1; $fleet->{nodes}{'10.0.0.9'} = { bundles => { suite => $mk->('suite', [ 'home.test', '*.home.test' ], $NOW + 50) } };
    @{ $fleet->{asked} } = ();
    { local $NOW = $NOW + 60; ($rc, $out) = run_verb(certs(node_ips => ['10.0.0.77']), 'pull'); }
    like $out, qr/installed bundle suite from 10\.0\.0\.9/, 'the next dns node answers when the first does not'; is_deeply $fleet->{asked}, [ 'list 10.0.0.1', 'list 10.0.0.9', 'get 10.0.0.9 suite' ], 'in order' or diag explain $fleet->{asked};
    # all down: said, exit 1
    $fleet->{nodes}{'10.0.0.9'}{down} = 1;
    ($rc, $out, $err, $x) = run_verb(certs(node_ips => ['10.0.0.77']), 'pull');
    like $x . $out, qr/cannot ask the dns nodes for the bundles: no listener on 10\.0\.0\.1:8470 \(down\); no listener on 10\.0\.0\.9:8470 \(down\)/, 'none answers: one line with every reason' or diag "$x$out";
}

# ---- what a puller refuses -------------------------------------------------------------------------------------------------------------------------------------------------
{
    config_for_puller();
    unlink glob("$d/tls/node*"); system 'rm', '-rf', "$d/tls/bundles";
    my ($chain, $key) = mkcert([ 'home.test', '*.home.test' ]); my (undef, $other_key) = mkcert(['x.test']);
    my $s = certs(node_ips => ['10.0.0.77'])->suite;
    like exception(sub { $s->install('suite', fullchain => $chain, key => $other_key) }), qr/^bundle suite: the key does not belong to the certificate$/, 'a key of another certificate';
    like exception(sub { $s->install('suite', fullchain => $chain, key => 'nonsense') }), qr/^bundle suite: no private key in it$/, 'no key';
    like exception(sub { $s->install('suite', fullchain => 'nonsense', key => $key) }), qr/^bundle suite: the chain holds no certificate$/, 'no certificate';
    like exception(sub { $s->install('suite', fullchain => $chain, key => $key, names => [ 'home.test', 'not-there.test' ]) }), qr/^bundle suite: the certificate lacks not-there\.test$/, 'a certificate that lacks a name the listing promised';
    like exception(sub { $s->install('../etc', fullchain => $chain, key => $key) }), qr/'\.\.\/etc' is not a bundle name/, 'a name that is no bundle name';
    ok !-e "$d/tls/bundles", 'nothing written by a refused bundle';
    { local $NOW = $NOW + 100 * 86400; like exception(sub { $s->install('suite', fullchain => $chain, key => $key) }), qr/^bundle suite: the certificate has expired$/, 'an expired certificate' }
    is $s->install('suite', fullchain => $chain, key => $key), 1, 'a good one is installed'; is $s->install('suite', fullchain => $chain, key => $key), 0, 'the same again changes nothing';
    is $s->link_node_files, 3, 'three links made'; is $s->link_node_files, 0, 'and left alone';
    # a regular node.key from before (scope node) is replaced by the link
    unlink "$d/tls/node.key"; spew_atomic("$d/tls/node.key", "old\n", 0600);
    is $s->link_node_files, 1, 'a regular file from scope node: replaced by the link'; is slurp("$d/tls/node.key"), slurp("$d/tls/bundles/suite/key"), 'reads as the bundle\'s key';
}
sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }

# ---- which bundle holds a host (web and mail ask) ----------------------------------------------------------------------------------------------------------------------------
{
    system 'rm', '-rf', "$d/tls/bundles"; my $s = certs()->suite;
    my ($c1, $k1) = mkcert([ 'home.test', '*.home.test' ]); my ($c2, $k2) = mkcert([ 'alpha.example', '*.alpha.example' ]);
    $s->install('suite', fullchain => $c1, key => $k1); $s->install('domains-1', fullchain => $c2, key => $k2);
    my $c = certs();
    is $c->files_for('login.home.test')->{bundle}, 'suite', 'an app name: the suite bundle'; is $c->files_for('HOME.test')->{bundle}, 'suite', 'the apex, any case';
    is $c->files_for('mail.alpha.example')->{bundle}, 'domains-1', 'the wildcard of another domain'; is $c->files_for('alpha.example')->{bundle}, 'domains-1', 'its apex';
    is $c->files_for('a.b.home.test'), undef, 'two labels deep: the wildcard does not reach'; is $c->files_for('x.unknown.example'), undef, 'a host in no bundle: none';
    my $f = $c->files_for('www.alpha.example');
    is $f->{crt}, "$d/tls/bundles/domains-1/fullchain.crt", 'the chain'; is $f->{key}, "$d/tls/bundles/domains-1/key", 'the key'; is $f->{postfix}, "$d/tls/bundles/domains-1/postfix.pem", 'and the file for Postfix';
    ok !certs(fcfg => { scope => 'node' })->files_for('login.home.test'), 'scope node: no bundles';
}

# ---- the timer ----------------------------------------------------------------------------------------------------------------------------------------------------------------------
{
    my $f = "$d/etc/hearth-certificates.timer.d/hearth-schedule.conf";
    config_for_puller(); unlink $f;
    my $c = certs(); my @ch = $c->timer_dropin;
    like "@ch", qr/set hearth-certificates\.timer to every 30 minutes/, 'a drop-in under scope suite'; like slurp($f), qr/\[Timer\]\nOnCalendar=\nOnCalendar=\*:0\/30\nRandomizedDelaySec=5min\n/, 'every half hour, a little spread';
    is_deeply [ $c->timer_dropin ], [], 'idempotent'; ok $c->{reload}, 'a daemon-reload is asked for';
    @cmds = (); my $c2 = certs(); $c2->timer_dropin; $c2->{prepared} = 1; unlink $f; $c2->timer_dropin; @cmds = ();
    $c2->{reload} = 1; is_deeply [ $c2->reconcile ], ['timer reloaded'], 'reconcile reloads systemd'; ok((grep { "@$_" =~ /daemon-reload/ } @cmds), 'daemon-reload');
    is_deeply [ $c->forget ], [ "removed $f" ], 'forget removes the schedule'; ok !-e $f, 'gone'; is_deeply [ $c->forget ], [], 'and has nothing else to do'; $c->timer_dropin;
    my $node = certs(fcfg => { scope => 'node' });
    is_deeply [ $node->timer_dropin ], [ 'hearth-certificates.timer back to daily (scope node)' ], 'back to scope node: the drop-in goes'; ok !-e $f, 'removed'; is_deeply [ $node->timer_dropin ], [], 'and nothing else changes';
}

# ---- the Let's Encrypt account, one per realm ------------------------------------------------------------------------------------------------------------------------------
{
    system 'rm', '-rf', "$d/le/accounts", glob("$d/le/accounts.*");
    my $c = certs();
    is $c->account_blob, undef, 'no account yet: nothing to export';
    my ($rc, $out, $err, $x) = run_verb($c, 'account', 'export'); like $x, qr/no Let's Encrypt account on this node yet/, 'the verb says so';
    mkdir "$d/le/accounts"; mkdir "$d/le/accounts/acme-v02.api.letsencrypt.org"; mkdir "$d/le/accounts/acme-v02.api.letsencrypt.org/directory"; mkdir "$d/le/accounts/acme-v02.api.letsencrypt.org/directory/abc123";
    spew_atomic("$d/le/accounts/acme-v02.api.letsencrypt.org/directory/abc123/private_key.json", '{"kty":"EC"}', 0600);
    my $blob = $c->account_blob;
    like $blob, qr/^[A-Za-z0-9+\/=]+$/, 'a base64 blob on one line';
    ($rc, $out) = run_verb($c, 'account', 'export'); is $out, "$blob\n", 'the verb prints it';
    # another node takes it
    system 'rm', '-rf', "$d/le/accounts";
    my @ch = $c->import_account($blob);
    like "@ch", qr/imported the Let's Encrypt account into \Q$d\E\/le\/accounts/, 'imported';
    is slurp("$d/le/accounts/acme-v02.api.letsencrypt.org/directory/abc123/private_key.json"), '{"kty":"EC"}', 'the key file arrived'; is((stat "$d/le/accounts/acme-v02.api.letsencrypt.org/directory/abc123/private_key.json")[2] & 0777, 0600, 'private');
    is_deeply [ $c->import_account($blob) ], [], 'the same account again: nothing changes';
    # a different account already there: moved aside, never mixed (certbot refuses two accounts for one server)
    system 'rm', '-rf', "$d/le/accounts/acme-v02.api.letsencrypt.org/directory/abc123"; mkdir "$d/le/accounts/acme-v02.api.letsencrypt.org/directory/zzz999";
    @ch = $c->import_account($blob);
    like "@ch", qr/kept the previous Let's Encrypt account as \Q$d\E\/le\/accounts\.\d{8}T\d{6}.*imported/, 'another account here: kept aside'; ok -d "$d/le/accounts/acme-v02.api.letsencrypt.org/directory/abc123", 'the realm\'s account is the one in place';
    # through the verb, on stdin
    system 'rm', '-rf', "$d/le/accounts"; open my $in, '<', \"$blob\n"; $c->{cli}{in} = $in;
    ($rc, $out) = run_verb($c, 'account', 'import'); like $out, qr/imported the Let's Encrypt account/, 'import from stdin'; delete $c->{cli}{in};
    # refused: a tar that writes outside accounts/, garbage
    like exception(sub { $c->import_account('not a tar') }), qr/is not a tar archive/, 'garbage';
    my $t = tempdir(CLEANUP => 1); mkdir "$t/evil"; spew_atomic("$t/evil/x", 'x');
    my ($trc, $tar) = run_cmd('tar', '-C', $t, '-cz', 'evil'); my $evil = MIME::Base64::encode_base64($tar, '');
    like exception(sub { $c->import_account($evil) }), qr/holds paths outside accounts\/ \(evil\/?\): refused/, 'a tar of something else is refused';
    # the join bundle carries it, from an issuer only
    require Hearth::Join; require YAML::XS; require Hearth::Features;
    mkdir "$d/secrets"; chmod 0700, "$d/secrets"; $ENV{HEARTH_SECRETS_DIR} = "$d/secrets"; $ENV{HEARTH_THEME_ETC} = "$d/theme"; $ENV{HEARTH_DKIM_DIR} = "$d/dkim"; $ENV{HEARTH_FLEET_DIR} = "$d/fleetkeys";
    spew_atomic("$d/secrets/db.password", "db-secret\n", 0600);
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 203.0.113.9\n  port: 5432\n  name: hearth\n  user: hearth\n  password_file: $d/secrets/db.password\n");
    config_for_issuer();
    my $bundle = Hearth::Join->new(cli => cli(Hearth::Config->new(conf_path => "$d/hearth.conf")))->bundle;
    my $b = YAML::XS::Load($bundle);
    is $b->{acme_account}, $blob, 'an issuer\'s export carries the Let\'s Encrypt account';
    config_for_puller();
    $b = YAML::XS::Load(Hearth::Join->new(cli => cli(Hearth::Config->new(conf_path => "$d/hearth.conf")))->bundle);
    ok !exists $b->{acme_account}, 'a node that does not issue carries none';
    config_for_issuer();
    # a fresh node takes it in
    my $n = tempdir(CLEANUP => 1);
    mkdir "$n/$_" for qw(config.d features secrets le ca tls); chmod 0700, "$n/secrets";
    spew_atomic("$n/hearth.conf", "base_domain: elsewhere.test\ninclude: $n/config.d/\n");
    spew_atomic("$n/features/$_.yml", slurp("$root/features/$_.yml")) for qw(certificates);
    my $bundle2 = YAML::XS::Dump({ hearth_export => 1, base_domain => 'home.test', database => { host => '203.0.113.9', port => 5432, name => 'hearth', user => 'hearth' }, secrets => { 'db.password' => 'db-secret' }, acme_account => $blob });
    my @imp = do {
        local $ENV{HEARTH_CONF} = "$n/hearth.conf"; local $ENV{HEARTH_FEATURES_DIR} = "$n/features"; local $ENV{HEARTH_SECRETS_DIR} = "$n/secrets"; local $ENV{HEARTH_LETSENCRYPT_DIR} = "$n/le";
        local $ENV{HEARTH_CA_DIR} = "$n/ca"; local $ENV{HEARTH_TLS_DIR} = "$n/tls"; local $ENV{HEARTH_THEME_ETC} = "$n/theme"; local $ENV{HEARTH_DKIM_DIR} = "$n/dkim"; local $ENV{HEARTH_STATE} = "$n/state.yml"; local $ENV{HEARTH_SYSTEMD_ETC} = "$n/etc";
        my $cfg = Hearth::Config->new(conf_path => "$n/hearth.conf");
        my $ncli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg, features => Hearth::Features->new(dir => "$n/features"), node => bless({}, 'FakeNode') }, 'Hearth::CLI';
        Hearth::Join->new(cli => $ncli, runner => $runner)->import_bundle($bundle2);
    };
    like "@imp", qr/imported the Let's Encrypt account into \Q$n\E\/le\/accounts/, 'a joining node takes the account in' or diag explain \@imp;
    is slurp("$n/le/accounts/acme-v02.api.letsencrypt.org/directory/abc123/private_key.json"), '{"kty":"EC"}', 'the same account';
}

# ---- verbs: status, bundles, the guards ----------------------------------------------------------------------------------------------------------------------------------------------
{
    config_for_issuer(zones => [ 'alpha.example', 'gamma.example' ]);
    $store = FakeStore->new; $fleet = FakeFleet->new; %delegation = map { $_ => [ 'ns1.home.test', 'ns2.home.test' ] } qw(alpha.example gamma.example);
    system 'rm', '-rf', "$d/tls/bundles"; unlink glob("$d/tls/node*"); %certbot = ();
    my $c = certs(); $c->prepare;
    my ($rc, $out, $err, $x) = run_verb($c, 'status');
    is $rc, 0, 'status ok' or diag $x;
    like $out, qr/^certificates: letsencrypt, scope suite\n  role:         issuer: the dns feature is here/, 'status: the role';
    like $out, qr/  certificate:  \Q$d\E\/tls\/node\.crt \(the realm bundle, suite; chain \Q$d\E\/tls\/node-fullchain\.crt\)\n  issuer:       .*\n  expires:      .* \((?:89|90) days\)\n  covers:       home\.test \*\.home\.test\n/, 'the node certificate is the suite bundle';
    like $out, qr/^  bundle suite: 2 names, expires \d{4}-\d\d-\d\d \((?:89|90) days\), ordered by dns1, installed here: current$/m, 'a line per bundle';
    like $out, qr/^  bundle domains-1: 4 names, expires \d{4}-\d\d-\d\d \((?:89|90) days\), ordered by dns1, installed here: current; 2 domains$/m, 'with its domains';
    ($rc, $out) = run_verb($c, 'status', '--json');
    my $j = JSON::PP->new->decode($out);
    is $j->{scope}, 'suite', 'json: scope'; is $j->{role}, 'issuer', 'role'; is_deeply [ map { $_->{name} } @{ $j->{bundles} } ], [ 'suite', 'domains-1' ], 'bundles'; is_deeply $j->{bundles}[1]{domains}, [ 'alpha.example', 'gamma.example' ], 'with the domains';
    ($rc, $out) = run_verb($c, 'bundles');
    like $out, qr/^BUNDLE\s+DOMAINS\s+NAMES\s+EXPIRES\s+BY\s+HERE\nsuite\s+-\s+2\s+\d{4}-\d\d-\d\d \((?:89|90)d\)\s+dns1\s+current\ndomains-1\s+2\s+4\s+\d{4}-\d\d-\d\d \((?:89|90)d\)\s+dns1\s+current\n/, 'bundles: a table' or diag $out;
    like $out, qr/^  domains-1: alpha\.example gamma\.example$/m, 'and the domains';
    ($rc, $out, $err, $x) = run_verb($c, 'issue'); like $x, qr/scope suite orders bundles, not one certificate: hearth cert renew/, 'issue is not for scope suite';
    ($rc, $out, $err, $x) = run_verb($c, 'renew', '--bundle', 'nonsense'); like $x, qr/^usage: hearth cert renew \[--bundle <name>\] \[--force\]  \(--bundle: suite, domains-1/, 'a bad bundle name';
    ($rc, $out, $err, $x) = run_verb($c, 'renew', '--sideways'); like $x, qr/^usage: hearth cert renew \[--bundle <name>\] \[--force\]$/, 'usage';
    ($rc, $out) = run_verb($c, 'renew'); is $rc, 0, 'renew: nothing due'; like $out, qr/^the realm's bundles are current \(Let's Encrypt, realm bundle, 2 names, (?:89|90) days left\)$/, 'says so' or diag $out;
    %certbot = (); ($rc, $out) = run_verb($c, 'renew', '--force');
    like $out, qr/ordered bundle suite: 2 names \(asked to\)\nordered bundle domains-1: 4 names \(asked to\)/, 'renew --force: every bundle' or diag $out;
    { local $c->{cli}{opt}{force} = 1; %certbot = (); ($rc, $out) = run_verb($c, 'renew', '--bundle=suite'); like $out, qr/ordered bundle suite.*\n\z/s, 'the global --force reaches it; --bundle=name works'; unlike $out, qr/domains-1/, 'one bundle only'; }
    # a puller: renew pulls, there are no orders
    config_for_puller();
    my $p = certs(node_ips => ['10.0.0.77']);
    ($rc, $out, $err, $x) = run_verb($p, 'bundles'); is $rc, 0, 'bundles on a puller: what is installed' or diag $x;
    like $out, qr/^suite\s+-\s+2\s/m, 'the installed bundle, from the disk';
    ($rc, $out, $err, $x) = run_verb(certs(fcfg => { scope => 'node' }), 'bundles'); like $x, qr/bundles are for scope suite/, 'bundles: not for scope node';
    ($rc, $out, $err, $x) = run_verb(certs(fcfg => { scope => 'node' }), 'pull'); like $x, qr/pull is for scope suite/, 'pull: not for scope node';
    ($rc, $out, $err, $x) = run_verb(certs(fcfg => { scope => 'node' }), 'renew', '--bundle', 'suite'); like $x, qr/--bundle is for scope suite/, 'renew --bundle: not for scope node';
}

# ---- the doctor: due, stuck, behind ------------------------------------------------------------------------------------------------------------------------------------------------------------
{
    config_for_issuer(zones => ['alpha.example']);
    $store = FakeStore->new; $fleet = FakeFleet->new; %delegation = ('alpha.example' => [ 'ns1.home.test', 'ns2.home.test' ]);
    system 'rm', '-rf', "$d/tls/bundles"; unlink glob("$d/tls/node*"); %certbot = ();
    certs()->prepare;
    my $c = certs();
    is_deeply $c->check->{problems}, [], 'healthy after an apply';
    { local $NOW = $NOW + 65 * 86400; my $r = $c->check;
      like join("\n", @{ $r->{notes} }), qr/bundle suite is due \(2[45] days left\) and not renewed yet/, 'due: a note'; }
    { local $NOW = $NOW + 100 * 86400; like join("\n", @{ certs()->check->{problems} }), qr/bundle suite has expired \(hearth cert renew --bundle suite on a dns node\)/, 'expired: a problem'; like join("\n", @{ certs()->check->{problems} }), qr/the realm bundle \(suite\) here has expired/, 'here too'; }
    $store->{bundles}{suite}{last_error} = 'validation failed';
    { local $NOW = $NOW + 65 * 86400; like join("\n", @{ certs()->check->{problems} }), qr/bundle suite is due \(2[45] days left\) and the last order failed: validation failed/, 'due and the last order failed: a problem'; }
    $store->{bundles}{suite}{last_error} = undef;
    # behind: the realm has a newer one than this node holds, for longer than two hours
    my $row = $store->bundle('domains-1'); my %keep = %$row;
    $row->{fingerprint} = 'ffff'; $row->{issued_at} = $NOW - 3 * 3600;
    like join("\n", @{ certs()->check->{problems} }), qr/bundle domains-1 here is not the realm's newest \(issued 3 h ago; this one 0 min ago\): hearth cert pull/, 'behind for over 2 h: a problem' or diag explain certs()->check;
    $row->{issued_at} = $NOW - 3600; is_deeply certs()->check->{problems}, [], 'behind for less: not yet';
    %$row = %keep;
    # the node files not links
    unlink "$d/tls/node.key"; spew_atomic("$d/tls/node.key", "x\n");
    like join("\n", @{ certs()->check->{problems} }), qr/the node certificate is not the realm bundle \(node\.crt, node-fullchain\.crt, node\.key should link to/, 'a regular node.key: a problem';
    certs()->suite->link_node_files;
    # no dns node to pull from, no dns here
    config_for_puller(); spew_atomic("$d/config.d/suite.yml", slurp("$d/config.d/suite.yml") =~ s/  dns: .*\n//r =~ s/fleet:\n  nodes:.*\n/fleet:\n  nodes: [10.0.0.1]\n/r);
    like join("\n", @{ certs(node_ips => ['10.0.0.77'])->check->{problems} }), qr/this node has no dns feature and fleet\.dns names no other dns node, so there is nowhere to get the realm's certificates/, 'a puller with nowhere to pull from';
    # an issuer without the database
    config_for_issuer(zones => ['alpha.example']);
    { my $noDB = certs(store => undef); like join("\n", @{ $noDB->check->{problems} }), qr/a dns node orders the bundles and needs the realm's database: no database/, 'an issuer needs the database'; }
    # a name the bundles do not cover
    @shop_names = ('shop.home.test', 'a.b.home.test');
    like join("\n", @{ certs()->check->{notes} }), qr/no installed bundle covers a\.b\.home\.test/, 'a host no bundle covers: a note';
    @shop_names = ('shop.home.test');
}

# ---- the certbot hook: an order of many names waits for the proofs to settle after the last one only
{
    my $bin = "$d/hookbin"; mkdir $bin;
    spew_atomic("$bin/hearth", "#!/bin/sh\necho \"\$@\" >> $d/hook.log\n", 0755);
    local $ENV{HEARTH_BIN} = "$bin/hearth"; local $ENV{CERTBOT_DOMAIN} = 'alpha.example'; local $ENV{CERTBOT_VALIDATION} = 'tok'; local $ENV{HEARTH_CHALLENGE_SETTLE} = 2;
    my $took = sub (%env) { local @ENV{keys %env} = values %env; my $t0 = time; my ($hrc) = run_cmd($^X, "$root/bin/hearth-certbot-hook", 'auth'); die "hook failed" if $hrc; return time - $t0 };
    cmp_ok $took->(CERTBOT_REMAINING_CHALLENGES => 5), '>=', 2, 'without the scope suite\'s mark: every proof waits, as ever';
    cmp_ok $took->(HEARTH_CHALLENGE_SETTLE_LAST => 1, CERTBOT_REMAINING_CHALLENGES => 5), '<', 2, 'with it: a proof with more to come does not wait';
    cmp_ok $took->(HEARTH_CHALLENGE_SETTLE_LAST => 1, CERTBOT_REMAINING_CHALLENGES => 0), '>=', 2, '... the last one does';
    cmp_ok $took->(HEARTH_CHALLENGE_SETTLE_LAST => 1), '>=', 2, '... and so does one certbot did not count (an older certbot)';
    like slurp("$d/hook.log"), qr/^(?:dns challenge set alpha\.example tok\n){4}$/, 'each proof published through hearth';
}

# ---- scope node is untouched --------------------------------------------------------------------------------------------------------------------------------------------------------------------
{
    unlink "$d/etc/hearth-certificates.timer.d/hearth-schedule.conf";
    my $n = certs(fcfg => { scope => 'node' });
    ok !$n->suite_scope, 'scope node'; is_deeply [ $n->timer_dropin ], [], 'no timer drop-in'; ok !$n->files_for('login.home.test'), 'no bundles looked up';
    my $default = certs(fcfg => { scope => undef });
    is $default->scope, 'node', 'the default scope is node'; ok !$default->suite_scope, 'and no realm';
}

done_testing;
