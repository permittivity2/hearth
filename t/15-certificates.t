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
            my $staging = (grep { $_ eq '--staging' } @cmd) ? "/O=(STAGING) Let's Encrypt" : '';     # a staging issuer carries (STAGING) in its name, as the real ones do
            run_cmd('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '90', '-subj', "$staging/CN=$names[0]",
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
our (%fleet_probe, %fleet_ask, @probed, @asked);    # the dns node fleet.dns names, as the fakes answer
sub certs (%fcfg) { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); return Hearth::Certificates->new(cli => cli($cfg), name => 'certificates', command => 'cert', config => $cfg, fcfg => { enabled => 1, %fcfg }, runner => $runner, now => sub { $NOW },
                                                                                                          fleet_probe => sub ($n) { push @probed, $n; +{ %fleet_probe } }, fleet_ask => sub ($n) { push @asked, $n; +{ %fleet_ask } }) }

# ---- names and config
my $c = certs();
is_deeply [ $c->names ], [ 'home.test', 'mail.home.test', 'shop.home.test', 'shop2.home.test' ], 'base_domain first, then the enabled features (sorted by feature), lowercased, deduped';
is_deeply [ certs(names => ['Extra.example.net', 'home.test'])->names ], [ 'home.test', 'mail.home.test', 'shop.home.test', 'shop2.home.test', 'extra.example.net' ], 'config names added, duplicates dropped';
is $c->manager, 'internal', 'internal by default'; is $c->email, 'hostmaster@home.test', 'default email'; is $c->days, 365, 'default days'; is $c->renew_days, 30, 'default renew_days';
is_deeply $c->check->{problems}, [], 'good config';
like join("\n", @{ certs(manager => 'acme', names => ['bad name'], days => 'x')->check->{problems} }), qr/manager must be.*not a host name.*whole numbers/s, 'config problems';
like join("\n", @{ certs(manager => 'letsencrypt', email => 'nope')->check->{problems} }), qr/letsencrypt needs the dns feature on this node, or fleet\.dns naming a node that runs it \(docs\/fleet\.md\).*email 'nope'/s, 'letsencrypt needs dns (here or through fleet.dns) and an address';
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

# ---- the admin page's facts and the renew request (docs/fleet.md "Admin requests and facts"): scope node has one certificate,
# no bundles, and serves no request -- certificates.renew is for a node that orders the suite's bundles
{
    my $c = certs();
    my $f = $c->admin_facts;
    is $f->{manager}, 'internal', 'facts: the manager'; is $f->{scope}, 'node', 'the scope'; ok !$f->{orders}, 'orders nothing'; ok !$f->{staging}, 'not staging';
    is scalar @{ $f->{certificates} }, 1, 'one certificate: the node\'s own';
    my $one = $f->{certificates}[0];
    is_deeply [ sort keys %$one ], [qw(bundle days_left issuer names not_after)], 'its keys';
    is $one->{bundle}, undef, 'no bundle under scope node'; like $one->{issuer}, qr/Hearth CA home\.test/, 'the issuer'; ok $one->{not_after} > $NOW, 'not_after a unix time ahead';
    ok $one->{days_left} >= 364 && $one->{days_left} <= 365, 'days_left whole days' or diag $one->{days_left}; is_deeply [ sort @{ $one->{names} } ], [ sort @{ $c->cert_info($c->cert_file)->{names} } ], 'the names on the certificate';
    ok !exists $f->{bundles}, 'no bundles key where the node orders none';
    ok !$c->serves_requests, 'scope node serves no request';
    my %k = $c->admin_requests; is_deeply [ keys %k ], ['certificates.renew'], 'but declares certificates.renew'; is $k{'certificates.renew'}{code}, 'request_renew', 'its method';
    eval { $c->request_renew({ bundle => 'suite', force => 1 }) };
    like $@, qr/^certificates\.renew: this node does not order the suite's bundles \(scope is node: hearth cert renew --force on the node itself reissues its certificate\)$/, 'asked anyway: dies with the reason' or diag $@;
    is_deeply JSON::PP->new->canonical->decode(JSON::PP->new->canonical->encode($f)), $f, 'the facts are JSON-able';
    # no certificate yet: an empty list
    my $bare = certs(); $bare->{tls_dir} = "$d/none";
    is_deeply $bare->admin_facts->{certificates}, [], 'no certificate: none listed';
}


# ---- Let's Encrypt through certbot (faked)
spew_atomic("$d/config.d/dns.yml", "features:\n  dns:\n    enabled: true\n");
unlink "$d/tls/$_" for qw(node.key node.crt node-fullchain.crt);
my $le = certs(manager => 'letsencrypt', staging => 1, email => 'ops@home.test');
is_deeply $le->check->{problems}, [], 'letsencrypt config ok with dns on'; like join("\n", @{ $le->check->{notes} }), qr/staging/, 'staging noted';
my $STAGING = "staging: trusted by neither browsers nor the fleet -- the fleet's masters cannot ask this node until production";
like join("\n", @{ $le->check->{notes} }), qr/^Let's Encrypt staging is on \(features\.certificates\.staging\): the next certificate is \Q$STAGING\E$/m, 'before a certificate: the config note says what staging means';
ok !$le->staging_in_place, 'no certificate yet: none in place';
@cmds = (); @told = ();
@ch = $le->prepare;
like "@ch", qr/Let's Encrypt issued a certificate for 5 names \(no certificate yet\)/, 'issued through certbot' or diag explain \@ch;
is $ch[0], "Let's Encrypt issued a certificate for 5 names (no certificate yet) ($STAGING)", 'the apply line says the certificate is a staging one, and what that means for the fleet' or diag explain \@ch;
ok $le->staging_in_place, 'the certificate in place is a staging one (its issuer says so)';
like join("\n", @{ $le->check->{notes} }), qr/^a Let's Encrypt staging certificate is in place \(\Q$STAGING\E\)$/m, 'the doctor notes it while it is in place' or diag explain $le->check;
is scalar(grep { /staging/ } @{ $le->check->{notes} }), 1, 'one note, not the config one as well';
{
    my (@saved_cmds, @saved_told) = (); @saved_cmds = @cmds; @saved_told = @told;      # the checks below this block read what prepare did
    my ($src, $sout) = run_verb($le, 'status');
    like $sout, qr/^certificates: letsencrypt \(\Q$STAGING\E\)\n/, 'hearth cert status says so' or diag $sout;
    ($src, $sout) = run_verb($le, 'status', '--json'); like $sout, qr/"staging" : true/, 'json: staging';
    # staging switched off while the staging certificate is still in place: the doctor says how to get a production one
    my $off = certs(manager => 'letsencrypt', email => 'ops\@home.test');
    ok $off->staging_in_place, 'still in place'; is $off->reason_to_issue, undef, 'not due by itself';
    like join("\n", @{ $off->check->{notes} }), qr/^a Let's Encrypt staging certificate is in place \(\Q$STAGING\E\) -- staging is off now: hearth cert renew --force issues a production one$/m, 'the way out named' or diag explain $off->check;
    ($src, $sout) = run_verb($off, 'status'); like $sout, qr/^certificates: letsencrypt \(\Q$STAGING\E\)\n/, 'status says it too while the certificate is the staging one';
    @cmds = (); ($src, $sout) = run_verb($off, 'renew', '--force');
    unlike "@{ (grep { $_->[0] eq 'certbot' } @cmds)[0] }", qr/--staging/, 'renew --force without staging: a production certificate asked for';
    ok !$off->staging_in_place, 'and in place'; unlike join("\n", @{ $off->check->{notes} }), qr/staging/, 'no note any more';
    ($src, $sout) = run_verb($off, 'status'); like $sout, qr/^certificates: letsencrypt\n/, 'status plain again';
    # back to the staging one for the tests below, the fakes' records as prepare left them
    $le->issue_if_needed(force => 1); ok $le->staging_in_place, 'staging again';
    @cmds = @saved_cmds; @told = @saved_told;
}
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
is $le->dns_here, 1, 'the dns feature is here'; ok !defined $le->fleet_dns, 'no fleet.dns';
($rc, $out) = run_verb($le, 'status'); like $out, qr/^  dns-01:       answered by the dns feature on this node$/m, 'status: who answers the proof';
# without dns: refused
unlink "$d/config.d/dns.yml";
my $nodns = certs(manager => 'letsencrypt');
unlink "$d/tls/node.key";
like join("\n", @{ $nodns->check->{problems} }), qr/letsencrypt needs the dns feature on this node, or fleet\.dns naming a node that runs it/, 'check: dns needed, here or through fleet.dns';
eval { $nodns->prepare }; like $@, qr/^certificates: letsencrypt needs the dns feature on this node, or fleet\.dns naming a node that runs it \(docs\/fleet\.md\)$/, 'prepare: refused without either';
ok !@probed && !@asked, 'nothing probed without fleet.dns';

# ---- fleet.dns: a node without the dns feature (the edge) publishes its proofs through a dns node's listener
{
    spew_atomic("$d/config.d/fleet.yml", "fleet:\n  dns: 198.51.100.9\n");
    %fleet_probe = (answers => 1, node => 'ns.home.test'); %fleet_ask = (ok => 1, base_domain => 'home.test', name => 'ns.home.test'); @probed = @asked = ();
    my $via = certs(manager => 'letsencrypt', email => 'ops@home.test');
    ok !$via->dns_here, 'no dns feature here'; is $via->fleet_dns, '198.51.100.9', 'fleet.dns read'; ok $via->dns_available, 'the proof can be published: through the listener';
    is_deeply $via->check->{problems}, [], 'check: nothing wrong when the dns node answers and takes this node' or diag explain $via->check;
    $via->dns_available; $via->check;
    is_deeply \@probed, ['198.51.100.9'], 'probed once for the run'; is_deeply \@asked, ['198.51.100.9'], 'asked once for the run';
    # a name on the certificate under none of the zones the dns node serves (it says which): the proof could not be published -- said here, before certbot fails
    %fleet_ask = (ok => 1, base_domain => 'home.test', zones => ['home.test', 'other.example'], name => 'ns.home.test');
    my $outside = certs(manager => 'letsencrypt', email => 'ops@home.test', names => ['www.other.example', 'www.elsewhere.example', 'elsewhere.example']);
    like join("\n", @{ $outside->check->{problems} }), qr/^the dns node 198\.51\.100\.9 serves home\.test, other\.example; no DNS-01 proof can be published for www\.elsewhere\.example, elsewhere\.example -- add its zone to features\.dns\.zones on the dns node, or take the name off the certificate \(the site, features\.certificates\.names\)$/m, 'a name under none of the dns node\'s zones: a problem while a certificate is due' or diag explain $outside->check;
    %fleet_ask = (ok => 1, base_domain => 'home.test', zones => ['home.test', 'other.example', 'elsewhere.example'], name => 'ns.home.test');
    is_deeply certs(manager => 'letsencrypt', email => 'ops@home.test', names => ['www.other.example', 'www.elsewhere.example'])->check->{problems}, [], 'every name under a zone it serves: nothing to say';
    %fleet_ask = (ok => 1, base_domain => 'home.test', name => 'ns.home.test');
    is_deeply certs(manager => 'letsencrypt', email => 'ops@home.test', names => ['www.other.example'])->check->{problems}, [], 'a dns node that does not say its zones: nothing claimed';
    %fleet_ask = (ok => 1, base_domain => 'home.test', name => 'ns.home.test');
    @cmds = (); @told = ();
    my @ch = $via->prepare;
    like "@ch", qr/Let's Encrypt issued a certificate for \d+ names \(no certificate yet\)/, 'issued: certbot ran with the hook (which delegates on this node)' or diag explain \@ch;
    like "@{ (grep { $_->[0] eq 'certbot' } @cmds)[0] }", qr/--manual-auth-hook \/usr\/libexec\/hearth\/hearth-certbot-hook auth/, 'the same hook as with the dns feature here';
    is_deeply \@told, [ 'mailish', 'shop' ], 'consumers told';
    my ($rc, $out) = run_verb($via, 'status');
    like $out, qr/^  dns-01:       published through the listener of 198\.51\.100\.9 \(fleet\.dns\)$/m, 'status: the dns node' or diag $out;
    ($rc, $out) = run_verb($via, 'status', '--json'); like $out, qr/"dns" : "through 198\.51\.100\.9"/, 'json';
    # the dns node's listener not answering: a note while the certificate is current, a problem when one is due
    %fleet_probe = (answers => 0, error => 'no listener on 198.51.100.9:8470 (sudo hearth enable fleet there, then hearth fleet allow "<this line>" --from <this address>)'); @asked = ();
    my $down = certs(manager => 'letsencrypt', email => 'ops@home.test');
    ok !$down->dns_available, 'not available while the listener is down';
    is_deeply $down->check->{problems}, [], 'not a problem while the certificate is current';
    like join("\n", @{ $down->check->{notes} }), qr/^fleet\.dns 198\.51\.100\.9: its listener does not answer \(no listener on 198\.51\.100\.9:8470 .*\) -- the DNS-01 proof cannot be published from here$/m, '... a note' or diag explain $down->check;
    is_deeply \@asked, [], 'a listener that does not answer is not asked';
    {
        local $NOW = $NOW + 80 * 86400;    # 90-day certificate, renew_days 30: due
        my $due = certs(manager => 'letsencrypt', email => 'ops@home.test');
        like join("\n", @{ $due->check->{problems} }), qr/^fleet\.dns 198\.51\.100\.9: its listener does not answer/m, 'a problem when a certificate is due';
        eval { $due->issue_letsencrypt }; like $@, qr/^certificates: the dns node fleet\.dns names, 198\.51\.100\.9, does not answer: no listener on 198\.51\.100\.9:8470 .* -- the DNS-01 proof cannot be published from here$/, 'issue refuses with the reason, before certbot';
        @cmds = (); eval { $due->prepare }; ok !(grep { $_->[0] eq 'certbot' } @cmds), 'certbot was not run';
    }
    # the dns node refusing this node's key, or running no dns feature: how to fix it
    %fleet_probe = (answers => 1, node => 'ns.home.test');
    %fleet_ask = (error => '198.51.100.9 refused: unknown key -- on 198.51.100.9: hearth fleet allow "<this node\'s line>" --from <this node\'s address>', refused => 'unknown key');
    my $refused = certs(manager => 'letsencrypt', email => 'ops@home.test');
    like join("\n", @{ $refused->check->{notes} }), qr/^fleet\.dns 198\.51\.100\.9: its listener refuses this node's key \(unknown key\) -- on 198\.51\.100\.9: hearth fleet allow "<this node's line>" --from <this node's address>$/m, 'refused: how to allow this node' or diag explain $refused->check;
    ok $refused->dns_available, 'the listener answers, so the proof may be publishable (the key is the doctor\'s finding)';
    eval { $refused->issue_letsencrypt }; like $@, qr/^certificates: the dns node fleet\.dns names, 198\.51\.100\.9, will not publish this node's proofs: 198\.51\.100\.9 refused: unknown key -- on 198\.51\.100\.9: hearth fleet allow/, 'issue refuses with the listener\'s reason';
    %fleet_ask = (error => '198.51.100.9: this node runs no dns feature: fleet.dns must name one that does', no_dns => 1);
    like join("\n", @{ certs(manager => 'letsencrypt', email => 'ops@home.test')->check->{notes} }), qr/^fleet\.dns 198\.51\.100\.9 runs no dns feature: it must name a node that does$/m, 'fleet.dns naming a node without the feature';
    %fleet_ask = (error => '198.51.100.9 answered HTTP 500: boom');
    like join("\n", @{ certs(manager => 'letsencrypt', email => 'ops@home.test')->check->{notes} }), qr/^fleet\.dns 198\.51\.100\.9: cannot ask it to publish a proof: 198\.51\.100\.9 answered HTTP 500: boom$/m, 'any other answer, as it came';
    # inside this node's own listener (a master's status, every minute): the signed question only when a certificate is due
    {
        local $ENV{HEARTH_FLEET_INSIDE} = 1;
        %fleet_ask = (error => '198.51.100.9 refused: unknown key', refused => 'unknown key'); @probed = @asked = ();
        my $inside = certs(manager => 'letsencrypt', email => 'ops@home.test');
        is_deeply [ grep { /fleet\.dns/ } @{ $inside->check->{notes} }, @{ $inside->check->{problems} } ], [], 'current certificate: nothing asked, nothing said';
        is_deeply \@probed, ['198.51.100.9'], '... the listener probed (unlogged healthz)'; is_deeply \@asked, [], '... the signed question not asked';
        local $NOW = $NOW + 80 * 86400;
        like join("\n", @{ certs(manager => 'letsencrypt', email => 'ops@home.test')->check->{problems} }), qr/refuses this node's key/, 'due: asked, and a problem';
        is_deeply \@asked, ['198.51.100.9'], '... asked once';
    }
    # fleet.dns as a list: the first node whose listener answers is the one; none answering names them all
    {
        spew_atomic("$d/config.d/fleet.yml", "fleet:\n  dns: [198.51.100.9, 198.51.100.19]\n");
        my %by_node = ('198.51.100.9' => { answers => 0, error => 'no listener on 198.51.100.9:8470 (down)' }, '198.51.100.19' => { answers => 1, node => 'ns2.home.test' });
        my %ask_by = ('198.51.100.19' => { ok => 1, base_domain => 'home.test', name => 'ns2.home.test' });
        my $mk = sub { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
                       Hearth::Certificates->new(cli => cli($cfg), name => 'certificates', command => 'cert', config => $cfg, fcfg => { enabled => 1, manager => 'letsencrypt', email => 'ops@home.test' }, runner => $runner, now => sub { $NOW },
                                                 fleet_probe => sub ($n) { push @probed, $n; +{ %{ $by_node{$n} } } }, fleet_ask => sub ($n) { push @asked, $n; +{ %{ $ask_by{$n} // { error => "$n refused: unknown key", refused => 'unknown key' } } } }) };
        @probed = @asked = ();
        my $two = $mk->();
        is_deeply [ $two->fleet_dns_nodes ], [ '198.51.100.9', '198.51.100.19' ], 'both read, in order';
        ok $two->dns_available, 'available: the second answers'; is $two->fleet_dns, '198.51.100.19', 'the one in use is the first that answers';
        is_deeply $two->check->{problems}, [], 'nothing wrong' or diag explain $two->check;
        is_deeply \@probed, [ '198.51.100.9', '198.51.100.19' ], 'probed in order, once each'; is_deeply \@asked, [ '198.51.100.19' ], 'only the answering one asked';
        my ($rc, $out) = run_verb($two, 'status'); like $out, qr/^  dns-01:       published through the listener of 198\.51\.100\.19 \(fleet\.dns\)$/m, 'status names it';
        # the answering node refuses this node's key: that is what is reported, with its address
        $ask_by{'198.51.100.19'} = { error => '198.51.100.19 refused: unknown key -- on 198.51.100.19: hearth fleet allow "<this node\'s line>" --from <this node\'s address>', refused => 'unknown key' };
        like join("\n", @{ $mk->()->check->{notes} }), qr/^fleet\.dns 198\.51\.100\.19: its listener refuses this node's key \(unknown key\) -- on 198\.51\.100\.19: hearth fleet allow/m, 'the refusing node named';
        eval { $mk->()->issue_letsencrypt }; like $@, qr/^certificates: the dns node fleet\.dns names, 198\.51\.100\.19, will not publish this node's proofs: 198\.51\.100\.19 refused: unknown key/, 'issue refuses, naming it';
        # the first answers after all and takes the key: it is preferred (order matters)
        $by_node{'198.51.100.9'} = { answers => 1, node => 'ns.home.test' }; $ask_by{'198.51.100.9'} = { ok => 1, base_domain => 'home.test', name => 'ns.home.test' };
        @asked = ();
        my $first = $mk->(); is_deeply $first->check->{problems}, [], 'clean again'; is $first->fleet_dns, '198.51.100.9', 'the first again'; is_deeply \@asked, ['198.51.100.9'], 'asked only the first';
        # the first answers but refuses; the second answers and takes it: the second is used
        $ask_by{'198.51.100.9'} = { error => '198.51.100.9 refused: unknown key', refused => 'unknown key' }; $ask_by{'198.51.100.19'} = { ok => 1, base_domain => 'home.test', name => 'ns2.home.test' };
        @asked = ();
        my $second = $mk->(); is_deeply $second->check->{problems}, [], 'clean: the second publishes'; is $second->fleet_dns, '198.51.100.19', 'the second in use'; is_deeply \@asked, [ '198.51.100.9', '198.51.100.19' ], 'asked both, in order';
        # none answers: every node's reason, a note while the certificate is current
        %by_node = ('198.51.100.9' => { answers => 0, error => 'no listener on 198.51.100.9:8470 (down)' }, '198.51.100.19' => { answers => 0, error => 'no listener on 198.51.100.19:8470 (down too)' });
        my $none = $mk->();
        ok !$none->dns_available, 'not available';
        like join("\n", @{ $none->check->{notes} }), qr/^fleet\.dns: none of its dns nodes answers \(198\.51\.100\.9: no listener on 198\.51\.100\.9:8470 \(down\); 198\.51\.100\.19: no listener on 198\.51\.100\.19:8470 \(down too\)\) -- the DNS-01 proof cannot be published from here$/m, 'both named' or diag explain $none->check;
        eval { $none->issue_letsencrypt }; like $@, qr/^certificates: none of the dns nodes fleet\.dns names answers \(198\.51\.100\.9: no listener .*; 198\.51\.100\.19: no listener .*\) -- the DNS-01 proof cannot be published from here$/, 'issue refuses with both reasons';
        is $none->fleet_dns, '198.51.100.9', 'the first is named when none answers';
        spew_atomic("$d/config.d/fleet.yml", "fleet:\n  dns: 198.51.100.9\n");
    }
    %fleet_ask = (ok => 1, base_domain => 'home.test', name => 'ns.home.test');
    # with the dns feature here, fleet.dns is not looked at
    spew_atomic("$d/config.d/dns.yml", "features:\n  dns:\n    enabled: true\n");
    @probed = @asked = ();
    my $both = certs(manager => 'letsencrypt', email => 'ops@home.test');
    ok $both->dns_here && $both->dns_available, 'the dns feature here answers'; is_deeply $both->check->{problems}, [], 'nothing wrong'; is_deeply [ @probed, @asked ], [], 'the dns node is not probed';
    my $here = certs(manager => 'letsencrypt', email => 'ops@home.test', names => ['www.elsewhere.example']);
    like join("\n", @{ $here->check->{problems} }, @{ $here->check->{notes} }), qr/^the dns feature here serves home\.test; no DNS-01 proof can be published for www\.elsewhere\.example -- add its zone to features\.dns\.zones/m, 'with the dns feature here: its zones, the same finding' or diag explain $here->check;
    unlink "$d/config.d/dns.yml", "$d/config.d/fleet.yml";
    unlink "$d/tls/node.key";
}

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

# ---- `hearth enable certificates fleetish` on one line: the certificate issued for the first carries the
# name the second adds (the listener's <node>.<base_domain>) by the end of the command -- the catch-up
# reconcile after the second feature's apply reissues; it did not while the CLI kept the module object of
# the first apply, which remembered prepare() had run ("prepared") and looked no further
{
    my $e = tempdir(CLEANUP => 1);
    mkdir "$e/$_" for qw(config.d features etc tls ca le proc proc/sys proc/sys/kernel);
    spew_atomic("$e/hearth.conf", "base_domain: home.test\ninclude: $e/config.d/\n");
    spew_atomic("$e/features/certificates.yml", slurp("$root/features/certificates.yml"));
    spew_atomic("$e/features/fleetish.yml", "name: fleetish\nsummary: f\nmodule: Hearth::Module::Fleetish\nrequires: [certificates]\nunits: []\n");
    spew_atomic("$e/features/shopish.yml", "name: shopish\nsummary: s\nmodule: Hearth::Module::Shopish\nrequires: [certificates]\nunits: []\n");
    { package Hearth::Module::Shopish; use parent 'Hearth::Module'; our @restarts;
      sub tls_names ($self) { return ('shopish.' . lc $self->config->load->{base_domain}) }
      sub tls_changed ($self) { push @restarts, 'shopish'; return ('reloaded shopish (new certificate)') } }
    $INC{'Hearth/Module/Shopish.pm'} = 1;
    spew_atomic("$e/proc/sys/kernel/hostname", "Node7.lan\n");
    { package Hearth::Module::Fleetish; use parent 'Hearth::Module'; our @restarts;
      sub tls_names ($self) { return (Hearth::Util::node_label($self->cli->node->hostname) . '.' . lc $self->config->load->{base_domain}) }
      sub tls_changed ($self) { push @restarts, 'fleetish'; return ('restarted fleetish (new certificate)') } }
    $INC{'Hearth/Module/Fleetish.pm'} = 1;
    local @ENV{qw(HEARTH_CONF HEARTH_FEATURES_DIR HEARTH_STATE HEARTH_SYSTEMD_ETC HEARTH_LOCK HEARTH_TLS_DIR HEARTH_CA_DIR HEARTH_LETSENCRYPT_DIR)}
        = ("$e/hearth.conf", "$e/features", "$e/state.yml", "$e/etc", "$e/lock", "$e/tls", "$e/ca", "$e/le");
    # the box: every package installed, every unit loaded and running; openssl is real
    my @sys;
    my $box = sub (@cmd) {
        return run_cmd(@cmd) if $cmd[0] eq 'openssl';
        push @sys, "@cmd";
        return (0, "installed 3.0", '') if $cmd[0] eq 'dpkg-query';
        return (0, "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n", '') if $cmd[0] eq 'systemctl' && grep { $_ eq 'show' } @cmd;
        return (0, '', '');
    };
    require Hearth::Node; require Hearth::Systemd; require Hearth::State;
    my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $er, '>', \$err;
    my $cli = Hearth::CLI->new(out => $o, err => $er);
    $cli->{node} = Hearth::Node->new(runner => $box, proc => "$e/proc"); $cli->{systemd} = Hearth::Systemd->new(runner => $box, etc_dir => "$e/etc"); $cli->{state} = Hearth::State->new(path => "$e/state.yml");
    @Hearth::Module::Fleetish::restarts = (); @Hearth::Module::Shopish::restarts = ();
    # three features on one line (gap 22 of the 32-node build: `hearth enable a b c` on the search trio issued three Let's
    # Encrypt certificates per node, 7 then 8 then 9 names, restarting the consumers each time): the modules that collect
    # from the others catch up ONCE, after the last feature -- one reissue with every name on it
    my $rc = $cli->cmd_enable('certificates', 'fleetish', 'shopish');
    close $o; close $er;
    is $rc, 0, 'enable certificates fleetish shopish: ok' or diag $err;
    like $out, qr/^certificates: enabled .*\n  certificates: made the Hearth CA.*issued a certificate for 1 name \(no certificate yet/m, 'certificates first: its own apply issues for base_domain' or diag $out;
    my ($fsec) = $out =~ /^(fleetish: enabled .*?)^shopish: enabled/ms;
    unlike $fsec // $out, qr/issued/, 'fleetish: no reissue of its own -- the catch-up waits for the last feature' or diag $out;
    like $out, qr/^shopish: enabled .*\n(?:.*\n)*?  certificates: issued a certificate for 3 names \(new names: node7\.home\.test, shopish\.home\.test.*fleetish: restarted fleetish \(new certificate\), shopish: reloaded shopish \(new certificate\)/m, 'shopish, the last: the one catch-up reissues with every name and tells every consumer once' or diag $out;
    is scalar(() = $out =~ /issued a certificate/g), 2, 'two issuances in all: the first for base_domain, the last for everything -- not one per feature';
    my $cert = Hearth::Certificates->new(cli => $cli, name => 'certificates', command => 'cert', config => $cli->config, fcfg => { enabled => 1 });
    is_deeply $cert->cert_info("$e/tls/node.crt")->{names}, [ 'home.test', 'node7.home.test', 'shopish.home.test' ], 'the certificate in place carries every name at the end of the one command';
    is_deeply \@Hearth::Module::Fleetish::restarts, ['fleetish'], 'the listener told once, after every name was on'; is_deeply \@Hearth::Module::Shopish::restarts, ['shopish'], 'and the other consumer once';
    is $cert->reason_to_issue, undef, 'and nothing is left for the next apply';
    # one feature alone still catches up at once (hearth enable contacts adds its name on the spot)
    spew_atomic("$e/features/thirdish.yml", "name: thirdish\nsummary: t\nmodule: Hearth::Module::Shopish\nrequires: [certificates]\nunits: []\n");
    { package Hearth::Module::Shopish; no warnings 'redefine'; sub tls_names ($self) { return (($self->name eq 'thirdish' ? 'thirdish.' : 'shopish.') . lc $self->config->load->{base_domain}) } }
    ($out, $err) = ('', ''); open $o, '>', \$out; open $er, '>', \$err; $cli->{out} = $o; $cli->{err} = $er; $cli->reread_config;
    $rc = $cli->cmd_enable('thirdish'); close $o; close $er;
    like $out, qr/^thirdish: enabled .*\n(?:.*\n)*?  certificates: issued a certificate for 4 names \(new name: thirdish\.home\.test/m, 'a single feature: its apply reissues at once, as before' or diag $out;
}

done_testing;
