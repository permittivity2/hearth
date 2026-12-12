# The certificates feature: names gathered from the enabled features, an internal
# CA and a node certificate made with the real openssl, reissue when a name is
# added or expiry nears, consumers told, Let's Encrypt through a fake certbot,
# the certbot hook, status and verbs.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp run_cmd);
use Hearth::Certificates;

my ($orc) = run_cmd('openssl', 'version');
plan skip_all => 'openssl is not installed' if $orc != 0;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state tls ca le);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(certificates web dns);
spew_atomic("$d/features/shop.yml", "name: shop\nsummary: s\nmodule: Hearth::Module::Shop\n");
spew_atomic("$d/features/mailish.yml", "name: mailish\nsummary: m\nmodule: Hearth::Module::Mailish\n");
spew_atomic("$d/config.d/shop.yml", "features:\n  shop:\n    enabled: true\n  mailish:\n    enabled: true\n  certificates:\n    enabled: true\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_TLS_DIR} = "$d/tls"; $ENV{HEARTH_CA_DIR} = "$d/ca"; $ENV{HEARTH_LETSENCRYPT_DIR} = "$d/le"; $ENV{HEARTH_CERTBOT_HOOK} = '/usr/libexec/hearth/hearth-certbot-hook';

our @told;
{
    package Hearth::Module::Shop;
    use parent 'Hearth::Module';
    our @names = ('shop.home.test', 'Shop2.home.test');
    sub tls_names ($self) { return @names }
    sub tls_changed ($self) { push @main::told, 'shop'; return ('reloaded shop') }
}
{
    package Hearth::Module::Mailish;
    use parent 'Hearth::Module';
    sub tls_names ($self) { return ('mail.home.test') }
    sub tls_changed ($self) { push @main::told, 'mailish'; die "mailish exploded\n" }
}
$INC{'Hearth/Module/Shop.pm'} = 1; $INC{'Hearth/Module/Mailish.pm'} = 1;

# openssl runs for real; certbot, systemctl and the like are faked
my (@cmds, %certbot);
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    return run_cmd(@cmd) if $cmd[0] eq 'openssl';
    push @cmds, [@cmd];
    if ($cmd[0] eq 'certbot') {
        $certbot{calls}++;
        return (1, '', 'certbot: error: some problem') if $certbot{fail};
        if ($cmd[1] eq 'certonly' || $certbot{renews}) {
            # "issue": a self-signed pair stands in for Let's Encrypt's
            mkdir "$d/le/live"; mkdir "$d/le/live/hearth";
            my @names = map { $cmd[$_ + 1] } grep { $cmd[$_] eq '-d' } 0 .. $#cmd;
            @names = @{ $certbot{names} // ['home.test'] } unless @names;   # renew keeps the names
            $certbot{names} = [@names];
            run_cmd('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '90', '-subj', "/CN=$names[0]",
                    '-addext', 'subjectAltName=' . join(',', map { "DNS:$_" } @names), '-keyout', "$d/le/live/hearth/privkey.pem", '-out', "$d/le/live/hearth/cert.pem");
            spew_atomic("$d/le/live/hearth/fullchain.pem", slurp("$d/le/live/hearth/cert.pem") . "# fake intermediate\n");
        }
        return (0, '', '');
    }
    return (0, '', '');
};
require Hearth::CLI;
our $NOW = time;
sub cli ($cfg) { return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg, node => bless({}, 'FakeNode') }, 'Hearth::CLI' }
{ package FakeNode; sub hostname { 'ct' } }
sub certs (%fcfg) { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); return Hearth::Certificates->new(cli => cli($cfg), name => 'certificates', command => 'cert', config => $cfg, fcfg => { enabled => 1, %fcfg }, runner => $runner, now => sub { $NOW }) }

# ---- names and config
my $c = certs();
is_deeply [ $c->names ], [ 'home.test', 'mail.home.test', 'shop.home.test', 'shop2.home.test' ], 'base_domain first, then the enabled features (sorted by feature), lowercased, deduped';
is_deeply [ certs(names => ['Extra.example.net', 'home.test'])->names ], [ 'home.test', 'mail.home.test', 'shop.home.test', 'shop2.home.test', 'extra.example.net' ], 'config names added, duplicates dropped';
is $c->manager, 'internal', 'internal by default'; is $c->email, 'hostmaster@home.test', 'default email'; is $c->days, 365, 'default days'; is $c->renew_days, 30, 'default renew_days';
is_deeply $c->check->{problems}, [], 'good config';
like join("\n", @{ certs(manager => 'acme', names => ['bad name'], days => 'x')->check->{problems} }), qr/manager must be.*not a host name.*whole numbers/s, 'config problems';
like join("\n", @{ certs(manager => 'letsencrypt', email => 'nope')->check->{problems} }), qr/letsencrypt needs the dns feature.*email 'nope'/s, 'letsencrypt needs dns and an address';
like join("\n", @{ $c->check->{notes} }), qr/no certificate yet/, 'note before the first certificate';
is $c->status_text, 'no certificate yet', 'status before'; is $c->reason_to_issue, 'no certificate yet', 'reason before';

# ---- the internal CA and the first certificate
@told = ();
my @ch = $c->prepare;
like "@ch", qr/made the Hearth CA for home\.test .*ca\.crt.*issued a certificate for 4 names \(no certificate yet; valid 365 days/, 'CA made, certificate issued' or diag explain \@ch;
like "@ch", qr/shop: reloaded shop/, 'consumer told and its answer reported'; like "@ch", qr/mailish: mailish exploded/, 'a consumer that fails is reported, not fatal';
is_deeply \@told, [ 'mailish', 'shop' ], 'every consumer with tls_changed told (feature order)';
ok -f "$d/ca/ca.key" && -f "$d/ca/ca.crt", 'CA files'; is((stat "$d/ca/ca.key")[2] & 0777, 0600, 'CA key is private'); is((stat "$d/ca")[2] & 0777, 0755, 'CA dir readable (the certificate is public)');
ok -f "$d/tls/node.key" && -f "$d/tls/node.crt" && -f "$d/tls/node-fullchain.crt" && -f "$d/tls/ca.crt", 'node files'; is((stat "$d/tls/node.key")[2] & 0777, 0600, 'node key private');
my ($vrc, $vout) = run_cmd('openssl', 'verify', '-CAfile', "$d/ca/ca.crt", "$d/tls/node.crt");
is $vrc, 0, 'the node certificate verifies against the CA' or diag $vout;
my $info = $c->cert_info("$d/tls/node.crt");
is_deeply $info->{names}, [ 'home.test', 'mail.home.test', 'shop.home.test', 'shop2.home.test' ], 'SANs cover every name';
like $info->{issuer}, qr/Hearth CA home\.test/, 'issued by the Hearth CA'; like $info->{subject}, qr/CN\s*=\s*home\.test/, 'subject is base_domain';
ok defined $info->{not_after}, 'expiry parsed'; my $left = $c->days_left($info); ok $left > 360 && $left <= 365.1, "365 days left ($left)";
like slurp("$d/tls/node-fullchain.crt"), qr/BEGIN CERTIFICATE.*END CERTIFICATE.*BEGIN CERTIFICATE.*END CERTIFICATE/s, 'fullchain = certificate + CA';
my ($ca_rc, $ca_out) = run_cmd('openssl', 'x509', '-in', "$d/ca/ca.crt", '-noout', '-ext', 'basicConstraints');
like $ca_out, qr/CA:TRUE/, 'the CA certificate is a CA';
is $c->reason_to_issue, undef, 'nothing due now'; is_deeply [ $c->prepare ], [], 'second prepare: nothing to do';
like $c->status_text, qr/^Hearth CA, 4 names, 36[45] days left$/, 'status text'; is_deeply $c->check->{problems}, [], 'healthy';

# ---- a new name -> reissue; expiry nearing -> reissue; a changed CA -> reissue
push @Hearth::Module::Shop::names, 'new.home.test';
is $c->reason_to_issue, 'new name: new.home.test', 'a new name is a reason';
@told = (); @ch = $c->prepare;
like "@ch", qr/issued a certificate for 5 names \(new name: new\.home\.test/, 'reissued for the new name'; is_deeply \@told, [ 'mailish', 'shop' ], 'consumers told again';
is_deeply $c->cert_info("$d/tls/node.crt")->{names}, [ 'home.test', 'mail.home.test', 'shop.home.test', 'shop2.home.test', 'new.home.test' ], 'new SAN present';
{
    local $NOW = $NOW + 340 * 86400;
    like $c->reason_to_issue, qr/^it expires in 2[45] days$/, 'nearing expiry is a reason';
    like join("\n", @{ $c->check->{notes} }), qr/a new certificate is due: it expires in/, 'noted in check';
    like "@{[ $c->prepare ]}", qr/issued a certificate for 5 names \(it expires in/, 'reissued before expiry';
}
{
    local $NOW = $NOW + 400 * 86400;
    is $c->reason_to_issue, 'it has expired', 'expired is a reason'; like join("\n", @{ $c->check->{problems} }), qr/has expired/, 'expired is a problem'; like $c->status_text, qr/EXPIRED/, 'status says so';
}
unlink "$d/ca/ca.key", "$d/ca/ca.crt";
@ch = $c->prepare;
like "@ch", qr/made the Hearth CA.*issued a certificate for 5 names \(the CA changed/, 'a new CA means a new certificate' or diag explain \@ch;

# ---- dry run
{
    my $dry = certs(); $dry->{cli}{opt}{'dry-run'} = 1;
    push @Hearth::Module::Shop::names, 'dry.home.test';
    like "@{[ $dry->prepare ]}", qr/^would issue a certificate for 6 names \(new name: dry\.home\.test\)$/, 'dry run says what it would do';
    is_deeply $c->cert_info("$d/tls/node.crt")->{names}, [ 'home.test', 'mail.home.test', 'shop.home.test', 'shop2.home.test', 'new.home.test' ], 'and did nothing';
    pop @Hearth::Module::Shop::names;
}

# ---- reconcile: the names checked again after the other features (hearth enable <x> reconciles only x
# plus the modules that go after the others), nothing twice after a prepare in the same run
is_deeply [ $c->reconcile ], [], 'after prepare in this run: reconcile looks no further';
{
    my $later = certs();
    push @Hearth::Module::Shop::names, 'later.home.test';
    like "@{[ $later->reconcile ]}", qr/^issued a certificate for 6 names \(new name: later\.home\.test/, 'a name added by another feature is issued on reconcile';
    is_deeply [ $later->reconcile ], [], 'and once is enough';
    ok $later->can('reconcile_after_others'), 'it goes after the others';
    pop @Hearth::Module::Shop::names;
    $later->issue_if_needed(force => 1);     # back to the 5 names the sections below expect
}

# ---- verbs
sub run_verb ($m, @argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; $m->{cli}{out} = $o; $m->{cli}{err} = $e; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; close $e; $m->{cli}{out} = \*STDOUT; $m->{cli}{err} = \*STDERR; return ($rc, $out, $err, $x) }
my ($rc, $out, $err, $x) = run_verb($c, 'status');
is $rc, 0, 'status ok'; like $out, qr/^certificates: internal\n  names:        home\.test mail\.home\.test shop\.home\.test shop2\.home\.test new\.home\.test\n  certificate:  .*node\.crt \(chain .*node-fullchain\.crt\)\n  issuer:       .*Hearth CA home\.test\n  expires:      .* \(36[45] days\)\n  covers:       home\.test .*\n  ca:           .*ca\.crt \(hearth cert ca prints it\)\n  ca sha256:    [0-9A-F:]+\n$/, 'status text' or diag $out;
($rc, $out) = run_verb($c, 'status', '--json');
like $out, qr/"days_left" : 36[45]/, 'status json'; like $out, qr/"manager" : "internal"/, 'json manager';
($rc, $out) = run_verb($c, 'ca');
like $out, qr/^-----BEGIN CERTIFICATE-----\n.*-----END CERTIFICATE-----\n$/s, 'ca prints the CA certificate'; is $out, slurp("$d/ca/ca.crt"), 'exactly';
@told = ();
($rc, $out) = run_verb($c, 'renew');
is $rc, 0, 'renew ok'; like $out, qr/the certificate is current \(Hearth CA, 5 names/, 'renew: nothing due'; is_deeply \@told, [], 'nobody told';
($rc, $out) = run_verb($c, 'renew', '--force');
like $out, qr/issued a certificate for 5 names \(asked to/, 'renew --force reissues'; is_deeply \@told, [ 'mailish', 'shop' ], 'consumers told';
{ local $c->{cli}{opt}{force} = 1; @told = (); ($rc, $out) = run_verb($c, 'renew'); like $out, qr/asked to/, 'the global --force (eaten by the option parser) reaches renew'; }
($rc, $out) = run_verb($c, 'issue');
like $out, qr/issued a certificate for 5 names \(asked to/, 'issue always issues';
($rc, $out, $err, $x) = run_verb($c, 'deploy');
like $x, qr/deploy is for manager letsencrypt/, 'deploy refused for internal';
($rc, $out, $err, $x) = run_verb($c, 'status', '--bogus');
like $x, qr/^usage: hearth cert status/, 'usage error';

# ---- Let's Encrypt through certbot (faked)
spew_atomic("$d/config.d/dns.yml", "features:\n  dns:\n    enabled: true\n");
unlink "$d/tls/$_" for qw(node.key node.crt node-fullchain.crt);
my $le = certs(manager => 'letsencrypt', staging => 1, email => 'ops@home.test');
is_deeply $le->check->{problems}, [], 'letsencrypt config ok with dns on'; like join("\n", @{ $le->check->{notes} }), qr/staging/, 'staging noted';
@cmds = (); @told = ();
@ch = $le->prepare;
like "@ch", qr/Let's Encrypt issued a certificate for 5 names \(no certificate yet\)/, 'issued through certbot' or diag explain \@ch;
my ($cb) = grep { $_->[0] eq 'certbot' } @cmds;
like "@$cb", qr/^certbot certonly --non-interactive --agree-tos --email ops\@home\.test --cert-name hearth --manual --preferred-challenges dns --manual-auth-hook \/usr\/libexec\/hearth\/hearth-certbot-hook auth --manual-cleanup-hook \/usr\/libexec\/hearth\/hearth-certbot-hook cleanup --key-type ecdsa --renew-with-new-domains --staging -d home\.test -d mail\.home\.test -d shop\.home\.test -d shop2\.home\.test -d new\.home\.test$/, 'the certbot command line' or diag "@$cb";
ok !grep({ "@$_" =~ /^openssl/ } @cmds), 'openssl not faked';
is slurp("$d/tls/node-fullchain.crt"), slurp("$d/le/live/hearth/fullchain.pem"), 'fullchain deployed'; is slurp("$d/tls/node.key"), slurp("$d/le/live/hearth/privkey.pem"), 'key deployed';
is_deeply \@told, [ 'mailish', 'shop' ], 'consumers told';
like $le->status_text, qr/^Let's Encrypt, 5 names, (89|90) days left$/, 'status text (LE)';
is $le->reason_to_issue, undef, 'current';
# renew: certbot decides; nothing new -> nothing deployed
@cmds = (); @told = ();
($rc, $out) = run_verb($le, 'renew');
like "@{ $cmds[0] }", qr/^certbot renew --non-interactive --cert-name hearth$/, 'certbot renew'; like $out, qr/the certificate is current/, 'nothing new'; is_deeply \@told, [], 'nobody told';
# renew: certbot renewed -> deployed, consumers told
$certbot{renews} = 1; @told = ();
($rc, $out) = run_verb($le, 'renew');
like $out, qr/Let's Encrypt renewed the certificate/, 'renewal noticed and deployed'; is_deeply \@told, [ 'mailish', 'shop' ], 'consumers told'; $certbot{renews} = 0;
# certbot failing is an error
$certbot{fail} = 1; @cmds = ();
($rc, $out, $err, $x) = run_verb($le, 'renew');
like $x, qr/certbot renew failed: certbot: error: some problem/, 'certbot failure reported'; $certbot{fail} = 0;
# names changed -> certonly again with the new set
push @Hearth::Module::Shop::names, 'six.home.test';
@cmds = (); @ch = $le->prepare;
like "@ch", qr/Let's Encrypt issued a certificate for 6 names \(new name: six\.home\.test\)/, 'new name -> certbot certonly';
like "@{ (grep { $_->[0] eq 'certbot' } @cmds)[0] }", qr/-d six\.home\.test$/, 'with the new name';
# deploy verb
spew_atomic("$d/le/live/hearth/fullchain.pem", slurp("$d/le/live/hearth/fullchain.pem") . "# changed\n");
@told = (); ($rc, $out) = run_verb($le, 'deploy');
like $out, qr/copied the Let's Encrypt certificate into/, 'deploy copies'; is_deeply \@told, [ 'mailish', 'shop' ], 'and tells';
($rc, $out) = run_verb($le, 'deploy');
like $out, qr/already the current one/, 'deploy: nothing new';
($rc, $out, $err, $x) = run_verb($le, 'ca');
like $x, qr/only for manager internal/, 'no CA with letsencrypt';
# without dns: refused
unlink "$d/config.d/dns.yml";
my $nodns = certs(manager => 'letsencrypt');
unlink "$d/tls/node.key";
like join("\n", @{ $nodns->check->{problems} }), qr/letsencrypt needs the dns feature/, 'check: dns needed';
eval { $nodns->prepare }; like $@, qr/letsencrypt needs the dns feature/, 'prepare: refused without dns';

# ---- the certbot hook: calls hearth dns challenge
{
    my $bin = "$d/bin"; mkdir $bin;
    spew_atomic("$bin/hearth", "#!/bin/sh\necho \"\$@\" >> $d/hook.log\n", 0755);
    local $ENV{HEARTH_BIN} = "$bin/hearth"; local $ENV{HEARTH_CHALLENGE_SETTLE} = 0;
    local $ENV{CERTBOT_DOMAIN} = 'home.test'; local $ENV{CERTBOT_VALIDATION} = 'tok3n';
    my ($hrc) = run_cmd($^X, "$root/bin/hearth-certbot-hook", 'auth');
    is $hrc, 0, 'auth hook ok';
    ($hrc) = run_cmd($^X, "$root/bin/hearth-certbot-hook", 'cleanup');
    is $hrc, 0, 'cleanup hook ok';
    is slurp("$d/hook.log"), "dns challenge set home.test tok3n\ndns challenge clear home.test\n", 'the hook publishes and removes the proof through hearth';
    my ($brc, undef, $berr) = run_cmd($^X, "$root/bin/hearth-certbot-hook", 'auth', { stdin => '' });
    local $ENV{CERTBOT_DOMAIN} = ''; ($brc, undef, $berr) = run_cmd($^X, "$root/bin/hearth-certbot-hook", 'auth');
    isnt $brc, 0, 'hook without CERTBOT_DOMAIN fails'; like $berr, qr/usage: hearth-certbot-hook/, 'usage';
}

# ---- one CA for the fleet: export on one node, import on another, the leaf verifies against the shared CA
{
    my $a = certs();   # the node with the CA made above (internal)
    my ($rc, $out, $err, $x) = run_verb($a, 'ca', 'export');
    is $rc, 0, 'export ok' or diag $x; like $out, qr/^-----BEGIN (EC )?PRIVATE KEY-----\n.*-----END (EC )?PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\n.*-----END CERTIFICATE-----\n$/s, 'the bundle: key then certificate';
    my $bundle = $out;
    my $fp_a = $a->ca_fingerprint; like $fp_a, qr/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/, 'sha256 fingerprint';
    ($rc, $out) = run_verb($a, 'status'); like $out, qr/^  ca sha256:    \Q$fp_a\E$/m, 'status shows the fingerprint';
    # node b: its own CA and certificate first
    my $d2 = tempdir(CLEANUP => 1);
    mkdir "$d2/$_" for qw(tls ca);
    my $b = Hearth::Certificates->new(cli => cli(Hearth::Config->new(conf_path => "$d/hearth.conf")), name => 'certificates', command => 'cert', config => Hearth::Config->new(conf_path => "$d/hearth.conf"), fcfg => { enabled => 1 }, runner => $runner, now => sub { $NOW }, tls_dir => "$d2/tls", ca_dir => "$d2/ca");
    @told = (); my @ch = $b->prepare;
    like "@ch", qr/made the Hearth CA.*issued a certificate/, 'node b has its own CA and certificate';
    isnt $b->ca_fingerprint, $fp_a, 'two different CAs';
    my ($vrc) = run_cmd('openssl', 'verify', '-CAfile', "$d/ca/ca.crt", "$d2/tls/node.crt"); isnt $vrc, 0, 'node b\'s certificate does not verify against a\'s CA yet';
    # import a's CA on b
    open my $in, '<', \$bundle; $b->{cli}{in} = $in; @told = ();
    ($rc, $out, $err, $x) = run_verb($b, 'ca', 'import');
    is $rc, 0, 'import ok' or diag $x;
    like $out, qr/kept the previous CA as \Q$d2\E\/ca\/ca-\d{8}T\d{6}\.crt and \.key\nimported the CA .*Hearth CA home\.test \(sha256 \Q$fp_a\E\)\nissued a certificate for \d+ names \(the CA changed/, 'import report' or diag $out;
    is $b->ca_fingerprint, $fp_a, 'same CA now'; is slurp("$d2/ca/ca.crt"), slurp("$d/ca/ca.crt"), 'same certificate bytes';
    ($vrc) = run_cmd('openssl', 'verify', '-CAfile', "$d/ca/ca.crt", "$d2/tls/node.crt"); is $vrc, 0, 'node b\'s new certificate verifies against the shared CA';
    is_deeply \@told, [ 'mailish', 'shop' ], 'consumers told after the import';
    ok((glob("$d2/ca/ca-*.key")), 'the old key kept aside'); is((stat "$d2/ca/ca.key")[2] & 0777, 0600, 'imported key 0600');
    # the same bundle again: nothing to keep aside, nothing to reissue
    open $in, '<', \$bundle; $b->{cli}{in} = $in;
    ($rc, $out) = run_verb($b, 'ca', 'import'); like $out, qr/^this node already uses that CA \(nothing changed\)\n$/, 'idempotent'; unlike $out, qr/kept the previous|issued/, 'no churn';
    # bad input
    open $in, '<', \"garbage\n"; $b->{cli}{in} = $in; ($rc, $out, $err, $x) = run_verb($b, 'ca', 'import'); like $x, qr/no private key in the input/, 'garbage refused';
    my ($key_only) = $bundle =~ /(-----BEGIN (?:EC )?PRIVATE KEY-----.*?-----END (?:EC )?PRIVATE KEY-----)/s;
    my $other_crt = slurp("$d2/ca/" . (map { s{.*/}{}r } grep { /\.crt$/ } glob("$d2/ca/ca-*.crt"))[0]);
    open $in, '<', \"$key_only\n$other_crt"; $b->{cli}{in} = $in; ($rc, $out, $err, $x) = run_verb($b, 'ca', 'import'); like $x, qr/the key does not belong to the certificate/, 'a mismatched pair refused';
    open $in, '<', \($key_only . "\n" . slurp("$d/tls/node.crt")); $b->{cli}{in} = $in; ($rc, $out, $err, $x) = run_verb($b, 'ca', 'import'); like $x, qr/key does not belong|not a CA/, 'a leaf certificate refused';
    ($rc, $out, $err, $x) = run_verb($b, 'ca', 'nonsense'); like $x, qr/^usage: hearth cert ca \[export\|import\]/, 'usage';
}

# ---- forget: nothing of its own to undo; the CA, the certificates and certbot's files are data
{
    my $cm = certs();
    ok !$cm->can('forget') || !($cm->forget), 'nothing to undo';
    my @data = $cm->data;
    is_deeply [ map { $_->{path} } @data ], [ "$d/ca", "$d/tls", "$d/le" ], 'CA, certificates, certbot';
    like $data[0]{what}, qr/the fleet trusts it/, 'the CA is explained';
    like "@{[ $cm->forget_data ]}", qr/removed the Hearth CA.*removed the certificates.*removed certbot's account/, '--data removes all three';
    ok !-d "$d/ca" && !-d "$d/tls" && !-d "$d/le", 'gone';
}

done_testing;
