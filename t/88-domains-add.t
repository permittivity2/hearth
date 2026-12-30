# The domains table as the source of the realm's domain list, and stage 2/3 of docs/domains.md: adding a domain (the zone,
# the mail domain, the DKIM key shared by the mail nodes, the certificate bundle, the one registrar write once the realm
# answers), assigning it (the catch-all with it; no user: refused at RCPT in a sentence), its nameservers both ways, and
# removing it (mail refused at once, the zone dropped once the world no longer asks the realm). On a throwaway PostgreSQL;
# the registrar is the fake driver (its writes recorded in a file), the resolvers and the realm's nameservers a fake probe.
# No network, no real registrar: the Namecheap calls themselves are t/05-registrar.t's, over a mocked HTTP layer.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Config;
use Hearth::CLI;
$ENV{HEARTH_FEATURES_DIR} = "$FindBin::Bin/../features";
use Hearth::Domains::Source;

my $d = tempdir(CLEANUP => 1);
$ENV{HEARTH_DOMAINS_SOURCE} = "$d/domains-source.json";
$ENV{HEARTH_DKIM_DIR} = "$d/dkim";
$ENV{HEARTH_TEXTFILE_DIR} = "$d/prom";
mkdir "$d/prom";

# ---- the lists, from rows -----------------------------------------------------------------------------------------------
{
    my @rows = ({ domain => 'a.example', state => 'active', serves => [qw(mail dns names)] }, { domain => 'b.example', state => 'removing', serves => [qw(mail dns names)] },
                { domain => 'c.example', state => 'glue-pending', serves => ['dns'] }, { domain => 'd.example', state => 'added', serves => [] },
                { domain => 'e.example', state => 'added', serves => ['mail'] });
    is_deeply [ Hearth::Domains::Source::mail(@rows) ], [qw(a.example e.example)], 'mail: the rows that serve mail, not one being removed, not one that serves nothing';
    is_deeply [ Hearth::Domains::Source::dns(@rows) ], [qw(a.example b.example c.example)], 'dns: the zones, one being removed among them (until the world stops asking)';
    is_deeply [ Hearth::Domains::Source::names(@rows) ], [qw(a.example b.example)], 'names: mail.<domain> for the rows that ask for it';
    is_deeply [ Hearth::Domains::Source::certs(@rows) ], [qw(a.example c.example e.example)], 'certificates: never one being removed';
    is_deeply [ Hearth::Domains::Source::removing(@rows) ], ['b.example'], 'removing';
    is_deeply [ Hearth::Domains::Source::rows(cfg => {}) ], [], 'no database block: no rows, the config alone';
}

require Pg; no warnings 'once';
my $pg = Pg::start(modules => [qw(identity fleet mail certificates)]) or do { diag $Pg::why; done_testing; exit };
my $dbh = $pg->{dbh};
my $ID = sub ($d) { scalar $dbh->selectrow_array('SELECT uuid::text FROM identity.domains WHERE domain = ?', undef, lc $d) };     # a domain's id (identity 025): a confirming change carries it
require Hearth::Identity::Store; require Hearth::Domains; require Hearth::Domains::Store; require Hearth::Domains::Manage; require Hearth::Fleet::Requests;
require Hearth::Mail; require Hearth::DNS; require Hearth::Certificates; require Hearth::Registrar::Provider;
my $ids = Hearth::Identity::Store->new(dbh => $dbh);
my $admin = $ids->create(email => 'root@example.com', display_name => 'Root', secret_hash => undef, roles => [qw(user admin)]);
my $ann = $ids->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => undef, roles => ['user']);
my $bob = $ids->create(email => 'bob@example.com', display_name => 'Bob', secret_hash => undef, roles => ['user']);
$dbh->do("INSERT INTO identity.aliases (address, account_id) VALUES ('\@alpha.example', ?), ('\@beta.example', ?)", undef, $ann, $bob);
my $store = Hearth::Domains::Store->new(dbh => $dbh);
my $RQ = Hearth::Fleet::Requests->new(dbh => $dbh);
ok $store->has_022, 'identity 022: the columns are there';

# the realm: mail domains alpha and beta, zones alpha, beta and gamma (a zone that is no mail domain), mail.alpha by hand
mkdir "$d/conf.d";
my $dbblock = "database:\n  host: $pg->{sock}\n  port: $pg->{port}\n  name: postgres\n  user: postgres\n";
spew_atomic("$d/hearth.conf", "base_domain: example.com\ninclude: $d/conf.d/\n$dbblock"
    . "features:\n  mail:\n    enabled: true\n    domains: [alpha.example, beta.example]\n    dkim: false\n"
    . "  dns:\n    enabled: true\n    public_ip: [203.0.113.4, 203.0.113.5]\n    nameservers: [ns1, ns2]\n    zones: [alpha.example, beta.example, gamma.example]\n"
    . "    records:\n      - { zone: alpha.example, name: mail, type: A, content: 203.0.113.4 }\n"
    . "  certificates:\n    enabled: true\n    manager: letsencrypt\n    scope: suite\n"
    . "  domains:\n    enabled: true\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my ($out, $err) = ('', '');
open my $O, '>', \$out; open my $E, '>', \$err;
my $cli = bless { out => $O, err => $E, opt => {}, config => $cfg }, 'Hearth::CLI';
my $mail = sub { Hearth::Mail->new(cli => $cli, name => 'mail', config => $cfg, fcfg => $cfg->feature('mail'), dkim_dir => "$d/dkim", followed_file => "$d/followed", dkim_archive_dir => "$d/archive") };
my $dns = sub { Hearth::DNS->new(cli => $cli, name => 'dns', config => $cfg, fcfg => $cfg->feature('dns'), state_file => "$d/dns-state.json", runner => sub { (0, '', '') }) };
my $certs = sub { my $c = Hearth::Certificates->new(cli => $cli, name => 'certificates', command => 'cert', config => $cfg, fcfg => $cfg->feature('certificates'), migrate => sub { () }); $c };
my $lists = sub {
    delete $cli->{module};
    my $want = $dns->()->desired;
    my %recs = map { my $z = $_; ($z => [ sort map { "$_->{name} $_->{type} $_->{content}" } @{ $want->{$z} } ]) } keys %$want;
    return { mail => [ sort $mail->()->domains ], zones => [ sort $dns->()->zones ], records => \%recs, certs => $certs->()->suite->wanted->{domains} };
};

# ---- the table as the source changes nothing: the lists before the import, after it, and with stage 1's rows ------------
my $before = $lists->();
is_deeply $before->{mail}, [qw(alpha.example beta.example example.com)], 'before: the config\'s mail domains';
is_deeply $before->{zones}, [qw(alpha.example beta.example example.com gamma.example)], 'before: the config\'s zones';
# stage 1's rows: no `serves` -- taken by nobody
$store->add(domain => $_, state => 'active', added_by => 'import') for qw(alpha.example gamma.example);
is_deeply $lists->(), $before, 'rows of stage 1 (serving nothing) change nothing';
$store->delete($_) for qw(alpha.example gamma.example);
my $facts = [ { feature => 'dns', node => 'dns-a', at => 5, facts => { nameservers => [qw(ns1.example.com ns2.example.com)], public_ip => [qw(203.0.113.4 203.0.113.5)], zones => [qw(example.com alpha.example beta.example gamma.example)] } },
              { feature => 'domains', node => 'ops-a', at => 5, facts => { registrars => [ { name => 't', type => 'fake' } ] } } ];
# the fake registrar
my $fakefile = "$d/fake-registrar.json";
my $ymd = sub ($days) { my @t = gmtime(time + $days * 86400); sprintf '%04d-%02d-%02d', $t[5] + 1900, $t[4] + 1, $t[3] };
spew_atomic($fakefile, JSON::PP->new->encode({ domains => {
    'alpha.example' => { expires => $ymd->(400), nameservers => [qw(ns1.example.com ns2.example.com)] },
    'new.example'   => { expires => $ymd->(300), status => 'Ok', nameservers => [qw(dns1.registrar.example dns2.registrar.example)] },
    'gone.example'  => { expires => $ymd->(-5), expired => JSON::PP::true, status => 'Expired' },
    'both.example'  => { expires => $ymd->(300), nameservers => [qw(ns1.example.com ns2.example.com)] },
} }), 0600);
my $fake = Hearth::Registrar::Provider->create('t', { type => 'fake', state_file => $fakefile });
my $writes = sub { [ map { "$_->{call} $_->{domain}" . (@{ $_->{args} } ? ' ' . join(',', @{ $_->{args} }) : '') } @{ JSON::PP->new->decode(slurp($fakefile))->{writes} // [] } ] };
# the fake world: per server (a resolver or one of the realm's nameservers) -> name -> type -> answers
our %W;
my $probe = sub ($server, $name, $type) {
    my $z = $W{$server}{ lc $name };
    return { rcode => 'NXDOMAIN', answers => [] } unless $z;
    return { rcode => 'NOERROR', aa => 1, answers => [ map { { name => lc $name, type => $type, data => $_ } } @{ $z->{$type} // [] } ] };
};
my $world_ours = sub ($dom) { for my $r (qw(8.8.8.8 1.1.1.1)) { $W{$r}{$dom}{NS} = [qw(ns1.example.com ns2.example.com)]; $W{$r}{'ns1.example.com'}{A} = ['203.0.113.4']; $W{$r}{'ns2.example.com'}{A} = ['203.0.113.5'] } };
my $world_theirs = sub ($dom) { for my $r (qw(8.8.8.8 1.1.1.1)) { $W{$r}{$dom}{NS} = [qw(dns1.registrar.example dns2.registrar.example)] } };
my $serve = sub ($dom) { $W{$_}{$dom}{SOA} = ["ns1.example.com hostmaster.example.com 1 10800 3600 604800 3600"] for qw(203.0.113.4 203.0.113.5) };
my @mailed;
my $mailer = bless {}, 'FakeMailer'; { no strict 'refs'; *{'FakeMailer::send'} = sub ($s, %m) { push @mailed, "$m{to}: $m{subject}"; 1 } }
my $NOW = time;
my $dm = sub { Hearth::Domains->new(cli => $cli, name => 'domains', config => $cfg, fcfg => $cfg->feature('domains'), probe => $probe, providers => sub ($n) { $n eq 't' ? $fake : undef }, facts => $facts, now => $NOW, mailer => $mailer) };
{ no warnings 'redefine'; *Hearth::Domains::provider_names = sub { ('t') } }
$world_ours->($_) for qw(example.com alpha.example beta.example gamma.example);
my $r = $dm->()->import_domains(by => 'import');
is_deeply [ sort @{ $r->{added} } ], [qw(alpha.example beta.example example.com gamma.example)], 'the import: base, mail domains, zones';
my %row = map { $_->{domain} => $_ } $store->list;
is_deeply $row{'alpha.example'}{serves}, [qw(mail dns)], 'alpha: mail and dns, as the config has it';
is_deeply $row{'gamma.example'}{serves}, ['dns'], 'gamma: a zone, no mail domain';
my $after = $lists->();
is_deeply $after, $before, 'after the import the mail domains, the zones (every record of them) and the certificate domains are exactly the same' or diag explain [ $before, $after ];
$r = $dm->()->import_domains(by => 'import');
is_deeply $r->{added}, [], 'a second import adds nothing';

# ---- add: the plan (dry run), the refusals ---------------------------------------------------------------------------------
my $ctx = { store => $store, identity => $ids, requests => $RQ, cfg => $cfg->load, facts => $facts, by => 'root@example.com', by_id => $admin, via => 'api' };
is Hearth::Domains::Manage::bundle_for($ctx, 'new.example'), undef, 'no suite bundle made yet: no bundle named';
$dbh->do(q{INSERT INTO certificates.bundles (name, kind) VALUES ('suite', 'suite')});
my $plan = Hearth::Domains::Manage::plan_add($ctx, domain => 'New.Example.', owner => 'ann@example.com');
is_deeply $plan->{problems}, [], 'new.example may be added' or diag explain $plan;
is $plan->{domain}, 'new.example', 'lower case, no trailing dot'; is $plan->{registrar}, 't', 'the only registrar account the realm holds'; is $plan->{owner}, 'ann@example.com';
like join("\n", @{ $plan->{steps} }), qr/check the registrar: the account "t" holds new\.example.*\nmake the row new\.example \(state added\), owner ann\@example\.com with the catch-all \@new\.example.*\nserve the zone new\.example .*NS ns1\.example\.com ns2\.example\.com.*mail\.new\.example\n.*DKIM key made once and shared.*\n.*certificate bundle domains-1.*\nwait until the realm's nameservers answer.*\nthen the one registrar write: set the nameservers of new\.example to ns1\.example\.com, ns2\.example\.com at "t" -- skipped when they are already those/s, 'the steps, in order (a fake account: no registrar call named)';
like join("\n", @{ Hearth::Domains::Manage::plan_add({ %$ctx, registrar_types => { t => 'porkbun' } }, domain => 'new.example')->{steps} }), qr/at "t" \(Porkbun: domain\/updateNs\)/, 'a porkbun account: its call named';
like join("\n", @{ Hearth::Domains::Manage::plan_add({ %$ctx, registrar_types => { t => 'namecheap' } }, domain => 'new.example')->{steps} }), qr/at "t" \(Namecheap: domains\.dns\.setCustom\)/, 'a namecheap account: its call named';
ok !$store->get('new.example'), 'a plan writes nothing';
my $no = sub (%o) { my $p = Hearth::Domains::Manage::plan_add($ctx, %o); join '; ', @{ $p->{problems} } };
like $no->(domain => 'example.com'), qr/the realm's own domain/, 'the base domain is refused';
like $no->(domain => 'shop.example.com'), qr/under the realm's own domain/, 'a name under it too';
like $no->(domain => 'alpha.example'), qr/one of the realm's domains already/, 'one there already';
like $no->(domain => 'x.alpha.example'), qr/under alpha\.example, a domain of the realm/, 'a name under a realm domain';
like $no->(domain => 'new.example', registrar => 'other'), qr/no registrar account named 'other'.*there is t/, 'an unknown registrar account';
like $no->(domain => 'new.example', owner => 'nobody@example.com'), qr/no such account: nobody\@example\.com/, 'an unknown owner';
like $no->(domain => 'not a domain'), qr/is not a domain name/, 'not a domain';

# ---- add: the row, the lists, the registrar write once the realm answers --------------------------------------------------------
$r = Hearth::Domains::Manage::add($ctx, domain => 'new.example', owner => 'ann@example.com');
like $r->{said}, qr/^new\.example is added: the realm serves its zone and takes its mail within a minute\. Once the realm's nameservers answer for it, the node that holds the registrar account "t" points its nameservers here \(request \d+\)/, 'said';
my $new = $store->get('new.example');
is $new->{state}, 'added', 'state added'; is_deeply $new->{serves}, [qw(mail dns names)], 'serves mail, dns and names'; is $new->{owner}, 'ann@example.com', 'the owner';
is $new->{pending}{action}, 'set-glue', 'the registrar write waits'; is $new->{pending}{to}, 'suite'; is $new->{pending}{request_id}, $r->{request_id}, 'with its request';
my ($q) = $RQ->list(kind => 'domains.set-glue');
is_deeply $q->{args}, { domain => 'new.example', to => 'suite' }, 'the fleet request domains.set-glue for the registrar\'s node'; is $q->{asked_by}, 'root@example.com';
is_deeply $dbh->selectcol_arrayref("SELECT account_id FROM identity.aliases WHERE address = '\@new.example'"), [$ann], 'the catch-all to the owner, in the same step';
my $l = $lists->();
ok((grep { $_ eq 'new.example' } @{ $l->{mail} }), 'a mail domain now, no config edit');
ok((grep { $_ eq 'new.example' } @{ $l->{zones} }), 'a zone now');
like join("\n", @{ $l->{records}{'new.example'} }), qr/^new\.example SOA ns1\.example\.com /m, 'its zone: SOA'; like join("\n", @{ $l->{records}{'new.example'} }), qr/^new\.example NS ns2\.example\.com$/m, 'NS';
like join("\n", @{ $l->{records}{'new.example'} }), qr/^new\.example MX 10 mail\.example\.com$/m, 'MX (from the mail feature)';
like join("\n", @{ $l->{records}{'new.example'} }), qr/^_dmarc\.new\.example TXT "v=DMARC1/m, 'DMARC'; like join("\n", @{ $l->{records}{'new.example'} }), qr/^new\.example TXT "v=spf1 mx -all"$/m, 'SPF';
like join("\n", @{ $l->{records}{'new.example'} }), qr/^new\.example CAA 0 issue "letsencrypt\.org"$/m, 'CAA (Let\'s Encrypt signs)';
like join("\n", @{ $l->{records}{'new.example'} }), qr/^mail\.new\.example A 203\.0\.113\.4\nmail\.new\.example A 203\.0\.113\.5$/m, 'mail.new.example at the public addresses';
is_deeply $l->{records}{'alpha.example'}, $before->{records}{'alpha.example'}, 'the other zones untouched';
ok(!(grep { $_ eq 'new.example' } @{ $l->{certs} }), 'but in no certificate bundle while it is not active: Let\'s Encrypt could not validate it yet (identity 023)');
# the glue check does not move it on before the registrar write
my $m = $dm->();
$m->check_glue($store->get('new.example'));
is $store->get('new.example')->{state}, 'added', 'the resolvers do not know it yet: it stays added while the write waits';
# the write: not before the realm answers
my $a = $m->advance($store->get('new.example'));
like $a->{waiting}, qr/^waiting for the realm's nameservers to answer for new\.example: ns1\.example\.com \(203\.0\.113\.4\) /, 'the realm does not answer yet: no registrar call';
is_deeply $writes->(), [], 'nothing written at the registrar';
like $store->get('new.example')->{pending}{waiting}, qr/waiting for the realm's nameservers/, 'the row says what it waits for';
$serve->('new.example');
$a = $m->advance($store->get('new.example'));
like $a->{said}, qr/^the registrar account t now names ns1\.example\.com, ns2\.example\.com for new\.example; waiting for the public resolvers/, 'the realm answers: the one write' or diag explain $a;
is_deeply $writes->(), [ 'set_nameservers new.example ns1.example.com,ns2.example.com' ], 'setCustom with the realm\'s nameservers, recorded by the fake';
$new = $store->get('new.example');
is $new->{state}, 'glue-pending', 'glue-pending'; ok !$new->{pending}, 'nothing waits any more'; ok $new->{reg_ok}, 'the registrar\'s read recorded';
is_deeply $dbh->selectcol_arrayref("SELECT details->>'domain' FROM identity.audit WHERE event = 'domain.glue-set'"), ['new.example'], 'audited: domain.glue-set';
# the request now finds nothing to do
like join(' ', $m->request_set_glue({ domain => 'new.example', to => 'suite' })), qr/nothing waits for the registrar/, 'the request after the minute did it: nothing to do';
# the checker: both resolvers agree -> active, the administrators mailed
$world_ours->('new.example');
$dbh->do("UPDATE identity.domains SET glue_checked_at = now() - interval '6 minutes' WHERE domain = 'new.example'");
$r = $m->run_check;
is_deeply $r->{moved}, [ 'new.example: glue-pending -> active' ], 'the checker: active';
is_deeply \@mailed, [ 'root@example.com: new.example is live in the realm' ], 'a mail to every administrator';
ok((grep { $_ eq 'new.example' } @{ $lists->()->{certs} }), 'active: now a domain of the certificate bundles');
# a domain the registrar names the realm for already: no write
$r = Hearth::Domains::Manage::add($ctx, domain => 'both.example');
$serve->('both.example');
$a = $m->advance($store->get('both.example'));
like $a->{said}, qr/names ns1\.example\.com, ns2\.example\.com for both\.example already: nothing written/, 'already so: no write';
is scalar @{ $writes->() }, 1, 'still the one write';
# an expired registration: refused, stopped, said
Hearth::Domains::Manage::add($ctx, domain => 'gone.example');
$serve->('gone.example');
$a = $m->advance($store->get('gone.example'));
like $a->{error}, qr/the registrar account t cannot be used for gone\.example: the registration has expired/, 'expired: refused';
ok $store->get('gone.example')->{pending}{stopped}, 'the write stops (no retry every minute)';
ok !$m->can_advance($store->get('gone.example')), 'and is not tried again';
like join("\n", @{ $m->check->{problems} }), qr/gone\.example: the registrar write was refused -- the registrar account t cannot be used/, 'the doctor says it';
is scalar @{ $writes->() }, 1, 'no write for it';
# a domain by hand: no registrar call at all
$r = Hearth::Domains::Manage::add($ctx, domain => 'manual.example', registrar => 'none');
is $store->get('manual.example')->{registrar}, '', 'no registrar account'; ok !defined $r->{request_id}, 'no request';
$serve->('manual.example');
$a = $m->advance($store->get('manual.example'));
like $a->{said}, qr/the realm answers for manual\.example; set its nameservers to ns1\.example\.com, ns2\.example\.com at the registrar by hand/, 'by hand: said';
is $store->get('manual.example')->{state}, 'glue-pending', 'and waits for the resolvers';

# ---- the DKIM key: made once, shared by the mail nodes ------------------------------------------------------------------------
{
    my $openssl = sub (@cmd) {
        if ($cmd[0] eq 'openssl' && $cmd[1] eq 'genrsa') { my ($f) = $cmd[3]; spew_atomic($f, "PRIVATE " . rand() . "\n", 0600) }
        if ($cmd[0] eq 'openssl' && $cmd[1] eq 'rsa') { my ($in, $out) = ($cmd[3], $cmd[6]); spew_atomic($out, "PUBLIC of " . slurp($in), 0644) }
        return (0, '', '');
    };
    my $one = Hearth::Mail->new(cli => $cli, name => 'mail', config => $cfg, fcfg => $cfg->feature('mail'), dkim_dir => "$d/dkim-a", runner => $openssl);
    my $two = Hearth::Mail->new(cli => $cli, name => 'mail', config => $cfg, fcfg => $cfg->feature('mail'), dkim_dir => "$d/dkim-b", runner => $openssl);
    like join(' ', $one->_make_dkim_key('new.example', 'hearth1')), qr/made a DKIM key for new\.example \(selector hearth1\) and recorded it for the other mail nodes/, 'the first mail node makes the key and records it';
    like join(' ', $two->_make_dkim_key('new.example', 'hearth1')), qr/took the realm's DKIM key for new\.example \(selector hearth1\) from the database/, 'the second takes the same one';
    is slurp("$d/dkim-b/new.example/hearth1.private"), slurp("$d/dkim-a/new.example/hearth1.private"), 'one key on both nodes';
    is slurp("$d/dkim-b/new.example/hearth1.public"), slurp("$d/dkim-a/new.example/hearth1.public"), 'and one record';
    is_deeply [ $two->_make_dkim_key('new.example', 'hearth1') ], [], 'a key on disk is left alone';
}

# ---- assign: an owner, nobody, refused at RCPT in a sentence ---------------------------------------------------------------------
$r = Hearth::Domains::Manage::assign($ctx, 'new.example', 'bob@example.com');
like $r->{said}, qr/^new\.example belongs to bob\@example\.com now/, 'assigned to bob';
is $store->get('new.example')->{owner}, 'bob@example.com'; is_deeply $dbh->selectcol_arrayref("SELECT account_id FROM identity.aliases WHERE address = '\@new.example'"), [$bob], 'the catch-all moved with it';
my $mm = $mail->();
my $nobody = Hearth::Mail::nobody_query();
my $ask = sub ($sql, $key) { $sql =~ s/%s/$key/g; return [ @{ $dbh->selectcol_arrayref($sql) } ] };
is_deeply $ask->($nobody, 'x@new.example'), [], 'an owner: nothing refused';
$r = Hearth::Domains::Manage::assign($ctx, 'new.example', 'none');
like $r->{said}, qr/belongs to no user now: its catch-all is gone, and mail to an address at it is refused/, 'no user';
is_deeply $dbh->selectcol_arrayref("SELECT count(*) FROM identity.aliases WHERE address = '\@new.example'"), [0], 'no catch-all';
is_deeply $ask->($nobody, 'x@new.example'), [ 'REJECT 5.1.1 Nobody receives mail at new.example here: the domain has no owner in this realm' ], 'refused at RCPT, in a sentence of its own';
$dbh->do("INSERT INTO identity.aliases (address, account_id) VALUES ('shop\@new.example', ?)", undef, $ann);
is_deeply $ask->($nobody, 'shop@new.example'), [], 'an alias row at the exact address still decides for itself';
is_deeply $ask->($nobody, 'x@alpha.example'), [], 'a domain with a catch-all: nothing';
is_deeply $ask->($nobody, 'x@example.com'), [], 'the base domain: never';
like((eval { Hearth::Domains::Manage::assign($ctx, 'example.com', 'ann@example.com') } // $@), qr/the realm's own domain: it belongs to no account/, 'the base domain is assigned to nobody');
ok $mm->can('domains_ready'), 'the mail map asks it once the mail role may read the table';
is $dbh->selectrow_array("SELECT count(*) FROM identity.audit WHERE event = 'domain.assigned'"), 2, 'audited twice';

# ---- set glue: back to the registrar and to the realm again ----------------------------------------------------------------------
like((eval { Hearth::Domains::Manage::set_glue($ctx, 'new.example', 'registrar', confirm => 'new.exampl', id => $ID->('new.example')) } // $@), qr/type the domain's name, new\.example, to confirm/, 'the name typed to confirm');
like((eval { Hearth::Domains::Manage::set_glue($ctx, 'example.com', 'registrar', confirm => 'example.com', id => $ID->('example.com')) } // $@), qr/hearth registrar glue, by hand/, 'the base domain\'s glue is not this');
like((eval { Hearth::Domains::Manage::set_glue($ctx, 'manual.example', 'suite', confirm => 'manual.example', id => $ID->('manual.example')) } // $@), qr/manual\.example was added with no registrar \(TEST\): Hearth makes no registrar call for it/, 'by hand: no call');
$r = Hearth::Domains::Manage::set_glue($ctx, 'new.example', 'registrar', confirm => 'new.example', id => $ID->('new.example'));
like $r->{said}, qr/asked to use its own DNS again \(request \d+\)/, 'queued';
is $store->get('new.example')->{delegate}, 'registrar', 'delegate registrar';
$a = $m->advance($store->get('new.example'));
like $a->{said}, qr/^the registrar account t uses its own DNS for new\.example again$/, 'setDefault made';
is $writes->()->[-1], 'set_default_nameservers new.example', 'recorded by the fake';
$world_theirs->('new.example');
$m->check_glue($store->get('new.example'));
my $w = Hearth::Domains::Check::words($store->get('new.example'));
ok !@{ $w->{problems} }, 'its DNS handed back: no problem' or diag explain $w; like "@{ $w->{notes} }", qr/handed back to the registrar/, 'a note';
Hearth::Domains::Manage::set_glue($ctx, 'new.example', 'suite', confirm => 'new.example', id => $ID->('new.example'));
$a = $m->advance($store->get('new.example'));
like $a->{said}, qr/now names ns1\.example\.com, ns2\.example\.com for new\.example/, 'and back to the realm';
is $store->get('new.example')->{state}, 'glue-pending', 'glue-pending until the resolvers follow';
$world_ours->('new.example');
$m->check_glue($store->get('new.example'));
is $store->get('new.example')->{state}, 'active', 'active again';

# ---- the fleet requests: set-glue only where the registrar account is -------------------------------------------------------------
{
    my %k = $m->admin_requests;
    is $k{'domains.set-glue'}{serves}, 'holds_registrar', 'domains.set-glue: served where a registrar account is configured';
    ok $m->holds_registrar, 'here: yes';
    no warnings 'redefine'; local *Hearth::Domains::provider_names = sub { () };
    ok !$m->holds_registrar, 'a node without one: no';
}

# ---- remove ---------------------------------------------------------------------------------------------------------------------
my $acc = $ids->create(email => 'carol@new.example', display_name => 'Carol', secret_hash => undef, roles => ['user']);
like((eval { Hearth::Domains::Manage::remove($ctx, 'new.example', confirm => 'new.example', id => $ID->('new.example')) } // $@), qr/cannot be removed while an account has its own address at it: carol\@new\.example/, 'an account at it blocks the removal, named');
$ids->purge($acc);
like((eval { Hearth::Domains::Manage::remove($ctx, 'new.example', confirm => 'nope', id => $ID->('new.example')) } // $@), qr/type the domain's name, new\.example, to confirm the removal/, 'the name typed');
like join(' ', @{ Hearth::Domains::Manage::plan_remove($ctx, 'alpha.example')->{words} }), qr/A config names it \(features\.mail\.domains and features\.dns\.zones on dns-a \(dns\)\): the tombstone overrules the config/, 'a config domain may be removed now (identity 023): the words say the tombstone overrules the config (t/90 removes one)';
like((eval { Hearth::Domains::Manage::remove($ctx, 'example.com', confirm => 'example.com', id => $ID->('example.com')) } // $@), qr/the realm's own domain: it cannot be removed/, 'the base domain: never');
$r = Hearth::Domains::Manage::remove($ctx, 'new.example', confirm => 'New.Example', id => $ID->('new.example'));
like $r->{said}, qr/^new\.example is being removed: mail to it is refused from the next minute on \("new\.example was removed from this realm"\) \(1 address at it removed: shop\@new\.example\); mailboxes stay.*The registrar is left alone: it still names the realm's nameservers.*It can be restored until \d{4}-\d\d-\d\d \d\d:\d\d UTC/, 'said, the registrar left alone by default, restorable';
is $store->get('new.example')->{state}, 'removing', 'removing';
is_deeply $dbh->selectcol_arrayref(q{SELECT count(*) FROM identity.aliases WHERE address LIKE '%@new.example'}), [0], 'the addresses at it gone';
$l = $lists->();
ok !(grep { $_ eq 'new.example' } @{ $l->{mail} }), 'no mail domain any more: mail refused';
ok((grep { $_ eq 'new.example' } @{ $l->{zones} }), 'still a zone: the world still asks the realm');
ok !(grep { $_ eq 'new.example' } @{ $l->{certs} }), 'out of the certificate bundles (it falls off at the renewal)';
# the mail node follows: its DKIM keys archived
mkdir "$d/dkim"; mkdir "$d/dkim/new.example"; spew_atomic("$d/dkim/new.example/hearth1.private", "k", 0600);
{
    no warnings 'redefine'; my @did;
    local *Hearth::Mail::prepare = sub ($self) { push @did, 'prepare'; ('rendered') }; local *Hearth::Mail::reconcile = sub ($self) { push @did, 'reconcile'; () };
    my @f = $mail->()->follow_domains;
    like "@f", qr/archived the DKIM keys of new\.example \(being removed\) in \Q$d\E\/archive\/new\.example-\d+/, 'the DKIM keys archived';
    like "@f", qr/the mail domains changed: rendered again/, 'the mail files rendered again (nothing recorded before: no list of what moved)';
    is_deeply \@did, [qw(prepare reconcile)], 'prepare and reconcile, as hearth apply';
    ok !-d "$d/dkim/new.example", 'gone from the signing keys';
    @did = ();
    spew_atomic("$d/followed", $mail->()->_followed_text, 0644);
    is_deeply [ $mail->()->follow_domains ], [], 'nothing changed: nothing done';
    is_deeply \@did, [], 'no render';
    spew_atomic("$d/followed", "example.com\nold.example\n", 0644);
    like join(' ', $mail->()->follow_domains), qr/the mail domains changed \(alpha\.example in, .*old\.example out\): rendered again/, 'what moved, in and out';
}
# the checker: the world still asks the realm -> stays; the world asks elsewhere -> removed (the tombstone)
$r = $m->run_check;
is_deeply $r->{removed}, [], 'the resolvers still send it here: it stays';
$world_theirs->('new.example');
$r = $m->run_check;
like "@{ $r->{removed} }", qr/new\.example: removed: the public resolvers no longer send it here/, 'the world asks elsewhere: removed';
is $store->get('new.example')->{state}, 'removed', 'the row stays as its tombstone: removed (identity 023)';
is $dbh->selectrow_array("SELECT count(*) FROM identity.audit WHERE event = 'domain.removed' AND details->>'domain' = 'new.example'"), 1, 'an audit row keeps the record';
# the dns node drops the zone it served from the table
{
    my %zones = (1 => 'example.com', 2 => 'new.example', 3 => 'alpha.example');
    my @deleted;
    my $fake = bless { zones => \%zones, deleted => \@deleted }, 'FakePdns';
    { no strict 'refs'; no warnings 'redefine';
      *{'FakePdns::selectrow_array'} = sub ($s, $sql, $a, @b) { if ($sql =~ /SELECT id FROM domains WHERE name/) { my ($id) = grep { $s->{zones}{$_} eq $b[0] } keys %{ $s->{zones} }; return $id } return () };
      *{'FakePdns::selectall_arrayref'} = sub { [] };
      *{'FakePdns::do'} = sub ($s, $sql, $a, @b) { push @{ $s->{deleted} }, "$sql @b" if $sql =~ /^DELETE/; if ($sql =~ /^DELETE FROM domains WHERE id/) { delete $s->{zones}{ $b[0] } } 1 };
      *{'FakePdns::begin_work'} = sub { 1 }; *{'FakePdns::commit'} = sub { 1 }; *{'FakePdns::rollback'} = sub { 1 }; }
    spew_atomic("$d/dns-state.json", JSON::PP->new->encode({ nodes => {}, table_zones => [qw(new.example manual.example)] }));
    my $n = $dns->();
    $n->{dbh} = $fake;
    no warnings 'redefine'; local *Hearth::DNS::desired = sub ($self) { return { map { $_ => [] } $self->zones } };
    my @c = $n->sync_zones;
    ok((grep { $_ eq 'dropped zone new.example (removed from the realm\'s domains)' } @c), 'the dns node drops the zone the table no longer has') or diag explain \@c;
    ok !(grep { /manual\.example/ && /dropped/ } @c), 'a table zone still wanted stays';
    ok !(grep { /alpha\.example/ && /dropped/ } @c), 'a config zone is never dropped this way';
    is_deeply [ sort values %zones ], [qw(alpha.example example.com)], 'gone from the database';
}
# remove with restore_registrar_dns, and forced
$world_ours->('both.example');
$r = Hearth::Domains::Manage::remove($ctx, 'both.example', confirm => 'both.example', id => $ID->('both.example'), restore_registrar_dns => 1);
like $r->{said}, qr/The registrar account "t" is asked to use its own DNS again \(request \d+\)/, 'restore_registrar_dns: the write queued';
$m->run_check;
ok $store->get('both.example'), 'the row waits for the resolvers';
is $writes->()->[-1], 'set_default_nameservers both.example', 'setDefault made by the check';
$r = Hearth::Domains::Manage::remove($ctx, 'manual.example', confirm => 'manual.example', id => $ID->('manual.example'), force => 1);
$world_ours->('manual.example');
$r = $m->run_check;
like "@{ $r->{removed} }", qr/manual\.example: removed \(forced\)/, 'forced: gone at the next check though the world still asks the realm';

# ---- the hearth verbs ----------------------------------------------------------------------------------------------------------
{
    my $v = $dm->();
    $out = ''; seek $O, 0, 0;
    is $v->cmd_add('verb.example'), 1, 'not in the registrar account: refused before any row';
    like $out, qr/verb\.example cannot be added: the registrar account t could not be asked: fake registrar \(t\): verb\.example is not in this account/, 'said';
    ok !$store->get('verb.example'), 'no row';
    my $s = JSON::PP->new->decode(slurp($fakefile)); $s->{domains}{'verb.example'} = { expires => $ymd->(100), nameservers => [] }; spew_atomic($fakefile, JSON::PP->new->encode($s), 0600);
    $out = ''; seek $O, 0, 0; $cli->{opt} = { 'dry-run' => 1 };
    is $v->cmd_add('verb.example', '--owner', 'ann@example.com'), 0, 'hearth domains add --dry-run';
    like $out, qr/^domains: adding verb\.example would:\n  check the registrar/m, 'the steps'; like $out, qr/\(the registrar says: good standing, expires \S+; nameservers its own DNS\)/, 'the registrar asked (a read)';
    ok !$store->get('verb.example'), 'a dry run writes nothing'; is_deeply $writes->()->[-1], 'set_default_nameservers both.example', 'and calls no registrar write';
    $cli->{opt} = {};
    $out = ''; seek $O, 0, 0;
    is $v->cmd_add('verb.example'), 0, 'hearth domains add';
    like $out, qr/^domains: verb\.example is added/m, 'added'; like $out, qr/^domains: waiting for the realm's nameservers to answer for verb\.example/m, 'the write tried here at once: waiting';
    is scalar(() = $RQ->list(kind => 'domains.set-glue')), scalar(() = grep { ($_->{args}{domain} // '') ne 'verb.example' } $RQ->list(kind => 'domains.set-glue')), 'no request: this node holds the account';
    $out = ''; seek $O, 0, 0;
    is $v->cmd_assign('verb.example', '--none'), 0, 'hearth domains assign --none'; like $out, qr/belongs to no user now/;
    $out = ''; seek $O, 0, 0;
    like((eval { $v->cmd_remove('verb.example') } // $@), qr/type the domain's name, verb\.example, to confirm the removal/, 'hearth domains remove wants --confirm');
    is $v->cmd_remove('verb.example', '--confirm', 'verb.example', '--id', $ID->('verb.example'), '--force'), 0, 'hearth domains remove --confirm --force'; like $out, qr/verb\.example is being removed/;
}

close $O; close $E;
$pg->{stop}->();
done_testing;
