# The registrar module and its Namecheap provider against canned API answers:
# request parameters, response parsing, the error envelope, account resolution,
# config checks, and the verbs' output. No network, no real key.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Registrar;
use Hearth::Registrar::Provider;
use Hearth::Registrar::Provider::Namecheap;

my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features secrets);
chmod 0700, "$d/secrets";
spew_atomic("$d/secrets/main.key", "not-a-real-key\n", 0600);
spew_atomic("$d/secrets/loose.key", "x\n", 0644);
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets";

# ---- canned Namecheap answers ------------------------------------------------
my $NS = 'xmlns="http://api.namecheap.com/xml.response"';
sub envelope ($cmd, $body, $status = 'OK') {
    return qq{<?xml version="1.0" encoding="utf-8"?>\n<ApiResponse Status="$status" $NS>\n<Errors/>\n<Warnings/>\n<RequestedCommand>$cmd</RequestedCommand>\n<CommandResponse Type="$cmd">$body</CommandResponse>\n<Server>PHX01</Server><GMTTimeDifference>--5:00</GMTTimeDifference><ExecutionTime>0.1</ExecutionTime>\n</ApiResponse>};
}
my %ANSWER = (
    'namecheap.domains.getList' => sub ($p) {
        my $page = $p->{Page} // 1;
        my $body = $page == 1
            ? qq{<DomainGetListResult><Domain ID="1" Name="alpha.test" User="u" Created="01/02/2020" Expires="01/02/2027" IsExpired="false" IsLocked="true" AutoRenew="true" WhoisGuard="ENABLED" IsPremium="false" IsOurDNS="false"/><Domain ID="2" Name="beta.test" User="u" Created="03/04/2021" Expires="03/04/2026" IsExpired="false" IsLocked="false" AutoRenew="false" WhoisGuard="NOTPRESENT" IsPremium="false" IsOurDNS="true"/></DomainGetListResult><Paging><TotalItems>3</TotalItems><CurrentPage>1</CurrentPage><PageSize>2</PageSize></Paging>}
            : qq{<DomainGetListResult><Domain ID="3" Name="gamma.test" User="u" Created="05/06/2019" Expires="05/06/2025" IsExpired="true" IsLocked="false" AutoRenew="false" WhoisGuard="ENABLED" IsPremium="false" IsOurDNS="false"/></DomainGetListResult><Paging><TotalItems>3</TotalItems><CurrentPage>2</CurrentPage><PageSize>2</PageSize></Paging>};
        return $body;
    },
    'namecheap.domains.getInfo' => sub ($p) { qq{<DomainGetInfoResult Status="Ok" ID="1" DomainName="$p->{DomainName}" OwnerName="u" IsOwner="true" IsPremium="false"><DomainDetails><CreatedDate>01/02/2020</CreatedDate><ExpiredDate>01/02/2027</ExpiredDate><NumYears>1</NumYears></DomainDetails><Whoisguard Enabled="True"><ID>1</ID></Whoisguard><DnsDetails ProviderType="CUSTOM" IsUsingOurDNS="false" HostCount="0" EmailType="" DynamicDNSStatus="false" IsFailover="false"><Nameserver>NS1.ALPHA.TEST</Nameserver><Nameserver>ns2.alpha.test</Nameserver></DnsDetails><Modificationrights All="true"/></DomainGetInfoResult>} },
    'namecheap.domains.dns.getList' => sub ($p) { qq{<DomainDNSGetListResult Domain="$p->{SLD}.$p->{TLD}" IsUsingOurDNS="false" IsPremiumDNS="false" IsUsingFreeDNS="false"><Nameserver>ns1.alpha.test</Nameserver><Nameserver>ns2.alpha.test</Nameserver></DomainDNSGetListResult>} },
    'namecheap.domains.dns.setCustom'  => sub ($p) { qq{<DomainDNSSetCustomResult Domain="$p->{SLD}.$p->{TLD}" Updated="true"/>} },
    'namecheap.domains.dns.setDefault' => sub ($p) { qq{<DomainDNSSetDefaultResult Domain="$p->{SLD}.$p->{TLD}" Updated="true"/>} },
    'namecheap.domains.ns.getInfo' => sub ($p) {
        return undef if $p->{Nameserver} eq 'ns9.alpha.test';   # -> API error (no such host)
        qq{<DomainNSInfoResult Domain="$p->{SLD}.$p->{TLD}" Nameserver="$p->{Nameserver}" IP="192.0.2.1"><NameserverStatuses><Status>OK</Status><Status>Linked</Status></NameserverStatuses></DomainNSInfoResult>};
    },
    'namecheap.domains.ns.create' => sub ($p) { qq{<DomainNSCreateResult Domain="$p->{SLD}.$p->{TLD}" Nameserver="$p->{Nameserver}" IP="$p->{IP}" IsSuccess="true"/>} },
    'namecheap.domains.ns.update' => sub ($p) { qq{<DomainNSUpdateResult Domain="$p->{SLD}.$p->{TLD}" Nameserver="$p->{Nameserver}" IsSuccess="true"/>} },
    'namecheap.domains.ns.delete' => sub ($p) { qq{<DomainNSDeleteResult Domain="$p->{SLD}.$p->{TLD}" Nameserver="$p->{Nameserver}" IsSuccess="true"/>} },
    'namecheap.domains.getContacts' => sub ($p) {
        my $c = sub ($role) { qq{<$role ReadOnly="false"><OrganizationName>Org</OrganizationName><JobTitle></JobTitle><FirstName>Ann</FirstName><LastName>Example</LastName><Address1>1 Main St</Address1><Address2></Address2><City>Town</City><StateProvince>TX</StateProvince><StateProvinceChoice>S</StateProvinceChoice><PostalCode>75001</PostalCode><Country>US</Country><Phone>+1.5555550100</Phone><Fax></Fax><EmailAddress>ann\@example.test</EmailAddress><PhoneExt></PhoneExt></$role>} };
        qq{<DomainContactsResult Domain="$p->{DomainName}" domainnameid="1">} . join('', map { $c->($_) } qw(Registrant Tech Admin AuxBilling)) . q{<CurrentAttributes/><WhoisGuardContact/></DomainContactsResult>};
    },
    'namecheap.domains.setContacts' => sub ($p) { qq{<DomainSetContactResult Domain="$p->{DomainName}" IsSuccess="true"/>} },
    'namecheap.domains.check' => sub ($p) { join '', map { qq{<DomainCheckResult Domain="$_" Available="} . ($_ =~ /free/ ? 'true' : 'false') . qq{" ErrorNo="0" Description="" IsPremiumName="false" PremiumRegistrationPrice="0" IcannFee="0" EapFee="0.0"/>} } split /,/, $p->{DomainList} },
);
our $ANWSER_OVERRIDE;
my @requests;
my $http = sub ($url, $form) {
    push @requests, { url => $url, form => {%$form} };
    return { success => 0, status => 599, reason => 'Internal Exception', content => 'connection refused' } if $url =~ /down/;
    my $body = $ANWSER_OVERRIDE // ($ANSWER{ $form->{Command} } // sub { undef })->($form);
    return { success => 1, status => 200, reason => 'OK', content => envelope($form->{Command}, '', 'ERROR') =~ s{<Errors/>}{<Errors><Error Number="2030166">Domain is invalid</Error></Errors>}r }
        unless defined $body;
    return { success => 1, status => 200, reason => 'OK', content => envelope($form->{Command}, $body) };
};

# ---- the provider directly ------------------------------------------------------
my $nc = Hearth::Registrar::Provider->create('main', { type => 'namecheap', api_user => 'u', api_key_file => "$d/secrets/main.key", client_ip => '203.0.113.5' }, http => $http);
isa_ok $nc, 'Hearth::Registrar::Provider::Namecheap';
is $nc->endpoint, 'https://api.namecheap.com/xml.response', 'production endpoint';
is Hearth::Registrar::Provider->create('sb', { type => 'namecheap', api_user => 'u', api_key_file => "$d/secrets/main.key", client_ip => '203.0.113.5', sandbox => 1 })->endpoint,
   'https://api.sandbox.namecheap.com/xml.response', 'sandbox endpoint';

my @dom = $nc->domains;
is scalar @dom, 3, 'paged list collected (2 pages)';
is_deeply [ map { $_->{name} } @dom ], [qw(alpha.test beta.test gamma.test)], 'domain names';
is $dom[0]{expires}, '2027-01-02', 'US date -> ISO';
ok $dom[0]{locked} && $dom[0]{auto_renew} && !$dom[0]{our_dns}, 'flags parsed';
ok $dom[2]{expired}, 'expired flag';
is scalar(grep { $_->{form}{Command} eq 'namecheap.domains.getList' } @requests), 2, 'two getList calls';
my $r0 = $requests[0]{form};
is $r0->{ApiUser}, 'u', 'ApiUser sent'; is $r0->{UserName}, 'u', 'UserName defaults to ApiUser';
is $r0->{ClientIp}, '203.0.113.5', 'ClientIp sent'; is $r0->{ApiKey}, 'not-a-real-key', 'key read from the file';
is $r0->{PageSize}, 100, 'page size 100';

my $i = $nc->info('alpha.test');
is $i->{dns}{provider_type}, 'CUSTOM', 'info dns type';
is_deeply $i->{dns}{nameservers}, [qw(ns1.alpha.test ns2.alpha.test)], 'info nameservers lower-cased';
is $i->{created}, '2020-01-02', 'info created'; ok $i->{whois_guard}, 'whoisguard'; ok $i->{can_modify}, 'modification rights';
# the standing every driver derives from info() and the list's entry (the domains checker's word; docs/domains.md)
{
    require Time::Local;
    my $now = Time::Local::timegm(0, 0, 12, 1, 11, 2026);       # 2026-12-01 12:00 UTC
    my $s = $nc->standing('alpha.test', listed => $dom[0], now => $now);
    ok $s->{ok}, 'standing: Ok, owned, not expired -> good' or diag explain $s;
    is $s->{expires}, '2027-01-02', 'the expiry'; is $s->{days_left}, 31, 'the days left (the expiry date at midnight UTC)';
    ok $s->{locked} && $s->{auto_renew} && $s->{whois_privacy}, 'lock and auto-renew from the list, privacy from the info';
    is_deeply $s->{nameservers}, [qw(ns1.alpha.test ns2.alpha.test)], 'the nameservers the registrar holds';
    $s = $nc->standing('alpha.test', listed => $dom[0], now => Time::Local::timegm(0, 0, 12, 3, 0, 2027));
    ok !$s->{ok} && $s->{expired} && $s->{days_left} == -2, 'two days after the expiry date: expired, not ok';
}

@requests = ();
my $n = $nc->nameservers('alpha.test');
is_deeply $n->{nameservers}, [qw(ns1.alpha.test ns2.alpha.test)], 'dns.getList nameservers';
is $requests[-1]{form}{SLD}, 'alpha', 'SLD'; is $requests[-1]{form}{TLD}, 'test', 'TLD';
is_deeply [ Hearth::Registrar::Provider::Namecheap::_split('example.co.uk') ], [ 'example', 'co.uk' ], 'multi-part TLD split at the first dot';

ok $nc->set_nameservers('alpha.test', 'ns1.alpha.test', 'ns2.alpha.test'), 'setCustom ok';
is $requests[-1]{form}{Nameservers}, 'ns1.alpha.test,ns2.alpha.test', 'Nameservers joined with commas';
like exception(sub { $nc->set_nameservers('alpha.test', 'ns1.alpha.test') }), qr/at least two nameservers/, 'two nameservers required';
ok $nc->set_default_nameservers('alpha.test'), 'setDefault ok';
is $requests[-1]{form}{Command}, 'namecheap.domains.dns.setDefault', 'setDefault command';

my $g = $nc->glue('alpha.test', 'ns1.alpha.test');
is $g->{ip}, '192.0.2.1', 'glue ip'; is_deeply $g->{statuses}, [ 'OK', 'Linked' ], 'glue statuses';
is_deeply $nc->glue_set('alpha.test', 'ns1.alpha.test', '192.0.2.1'), { action => 'unchanged', host => 'ns1.alpha.test', ip => '192.0.2.1' }, 'glue_set unchanged';
my $u = $nc->glue_set('alpha.test', 'ns1.alpha.test', '192.0.2.9');
is $u->{action}, 'updated', 'glue_set updates'; is $requests[-1]{form}{Command}, 'namecheap.domains.ns.update', 'ns.update called';
is $requests[-1]{form}{OldIP}, '192.0.2.1', 'OldIP from the lookup'; is $requests[-1]{form}{IP}, '192.0.2.9', 'new IP';
my $c = $nc->glue_set('alpha.test', 'ns9.alpha.test', '192.0.2.5');
is $c->{action}, 'created', 'glue_set creates when the lookup fails'; is $requests[-1]{form}{Command}, 'namecheap.domains.ns.create', 'ns.create called';
like exception(sub { $nc->glue_set('alpha.test', 'ns1.alpha.test', '2001:db8::1') }), qr/IPv4 glue only/, 'IPv6 glue refused up front';
like exception(sub { $nc->glue_set('alpha.test', 'ns1.other.test', '192.0.2.1') }), qr/must be a host under the domain/, 'glue host must be under the domain';
ok $nc->glue_delete('alpha.test', 'ns1.alpha.test'), 'glue delete';

my $ct = $nc->contacts('alpha.test');
is_deeply [ sort keys %$ct ], [qw(admin billing registrant tech)], 'four roles';
is $ct->{registrant}{first_name}, 'Ann', 'contact field mapped'; ok !exists $ct->{tech}{fax}, 'empty fields dropped';
ok $nc->set_contacts('alpha.test', $ct), 'set_contacts round-trips';
is $requests[-1]{form}{AuxBillingEmailAddress}, 'ann@example.test', 'billing -> AuxBilling param';
is $requests[-1]{form}{TechStateProvince}, 'TX', 'tech state param';
like exception(sub { my %bad = %$ct; delete $bad{admin}; $nc->set_contacts('alpha.test', \%bad) }), qr/missing required fields: admin/, 'all four roles required';
like exception(sub { my %bad = %$ct; $bad{tech} = { %{ $ct->{tech} }, nickname => 'x' }; $nc->set_contacts('alpha.test', \%bad) }), qr/unknown contact field/, 'unknown field refused';

my @av = $nc->check_available('free.test', 'taken.test');
is_deeply [ map { [ $_->{domain}, $_->{available} ] } @av ], [ [ 'free.test', 1 ], [ 'taken.test', 0 ] ], 'availability parsed';
is $requests[-1]{form}{DomainList}, 'free.test,taken.test', 'DomainList joined';

is_deeply $nc->verify, { ok => 1, domains => 3 }, 'verify counts domains';

like exception(sub { $nc->info('alpha.invalid.') }), qr/not a domain name/, 'domain validated before the call';
like exception(sub { $nc->call('namecheap.domains.nothing') }), qr/namecheap \(main\): namecheap\.domains\.nothing failed: 2030166 Domain is invalid/, 'API error envelope -> error number + text';
unlike exception(sub { $nc->call('namecheap.domains.nothing') }), qr/ at \S+ line \d+/, 'errors carry no code location';
SKIP: {
    skip 'root can read anything', 1 if $> == 0;
    mkdir "$d/locked"; spew_atomic("$d/locked/k.key", "x\n", 0600); chmod 0000, "$d/locked";
    is_deeply [ Hearth::Registrar::Provider->validate('x', { type => 'namecheap', api_user => 'u', api_key_file => "$d/locked/k.key", client_ip => '203.0.113.5' }) ], [],
        'a key file this user may not look at is not reported as missing (status runs unprivileged)';
    chmod 0700, "$d/locked";
}
my $down = Hearth::Registrar::Provider->create('down', { type => 'namecheap', api_user => 'u', api_key_file => "$d/secrets/main.key", client_ip => '203.0.113.5', endpoint => 'https://down.example/xml' }, http => $http);
like exception(sub { $down->domains }), qr/HTTP 599 Internal Exception: connection refused/, 'transport failure reported';
{
    local $ANWSER_OVERRIDE = '<nonsense';
    like exception(sub { $nc->domains }), qr/unreadable response/, 'garbage XML reported';
}
ok !(grep { /not-a-real-key/ } map { exception(sub { $down->domains }) // '' } 1), 'the key never appears in an error';

# ---- config validation --------------------------------------------------------
is_deeply [ Hearth::Registrar::Provider->validate('main', { type => 'namecheap', api_user => 'u', api_key_file => "$d/secrets/main.key", client_ip => '203.0.113.5' }) ], [], 'valid provider';
like join("\n", Hearth::Registrar::Provider->validate('x', { type => 'godaddy' })), qr/unknown type 'godaddy'/, 'unknown type';
my @p = Hearth::Registrar::Provider->validate('x', { type => 'namecheap', api_user => 'u', api_key_file => "$d/secrets/missing.key", client_ip => 'nope' });
like "@p", qr/client_ip must be the whitelisted IPv4/, 'bad ip'; like "@p", qr/missing.key does not exist/, 'missing key file';
like join("\n", Hearth::Registrar::Provider->validate('x', { type => 'namecheap', api_user => 'u', api_key_file => "$d/secrets/loose.key", client_ip => '203.0.113.5' })), qr/readable by others/, 'loose key file';

# ---- the module through a CLI-like harness --------------------------------------
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/registrar.yml", slurp("$FindBin::Bin/../features/registrar.yml"));
spew_atomic("$d/features/web.yml", "name: web\nsummary: w\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::CLI;
my $cli_http = $http;
{   # every module the CLI builds gets the fake HTTP
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    *Hearth::CLI::module = sub ($self, $name) { my $m = $orig->($self, $name); $m->{http} = $cli_http if $m->isa('Hearth::Registrar'); $m };
}
sub run (@argv) {
    my ($out, $err) = ('', '');
    open my $o, '>', \$out; open my $e, '>', \$err;
    my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) }
    close $o; close $e;
    return ($rc, $out, $err);
}
spew_atomic("$d/config.d/registrar.yml", "features:\n  registrar:\n    enabled: true\n");

my ($rc, $out, $err) = run('registrar', 'providers');
is $rc, 0, 'providers with none configured'; like $out, qr/no registrar accounts configured/, 'says so';
($rc, $out, $err) = run('status');
like $out, qr/^registrar\s+enabled\s+0 accounts, 0 domains pinned/m, 'status text'; like $out, qr/warning: registrar: no registrar accounts yet/, 'note shown'; is $rc, 0, 'a note is not a problem';

# provider add: key from stdin, never echoed
{
    open my $in, '<', \"stdin-secret-key\n"; local *STDIN = $in;
    ($rc, $out, $err) = run('registrar', 'provider', 'add', 'main', '--type', 'namecheap', '--user', 'u', '--client-ip', '203.0.113.5');
}
is $rc, 0, 'provider add ok' or diag $err;
like $out, qr/account main added \(namecheap, user u, client IP 203\.0\.113\.5\)/, 'add reported';
ok -f "$d/secrets/registrar-main.key", 'key file written';
is((stat "$d/secrets/registrar-main.key")[2] & 0777, 0600, 'key file 0600');
is slurp("$d/secrets/registrar-main.key"), "stdin-secret-key\n", 'key content';
unlike $out . $err, qr/stdin-secret-key/, 'key never printed';
like slurp("$d/config.d/registrar.yml"), qr/api_user: u/, 'config drop-in updated';
like slurp("$d/config.d/registrar.yml"), qr/enabled: true/, 'enabled kept';
($rc, $out, $err) = run('registrar', 'provider', 'add', 'main', '--user', 'u', '--client-ip', '203.0.113.5');
is $rc, 1, 'duplicate account refused'; like $err, qr/already exists/, 'says so';
($rc, $out, $err) = run('registrar', 'provider', 'add', 'Bad', '--user', 'u', '--client-ip', '203.0.113.5');
is $rc, 2, 'bad name is a usage error';
($rc, $out, $err) = run('registrar', 'provider', 'add', 'two', '--user', 'u', '--client-ip', '1.2.3');
is $rc, 2, 'bad client ip is a usage error'; like $err, qr/--client-ip must be the IPv4/, 'explains';

# the account type decides what add takes (Hearth::Registrar::Provider add_spec): namecheap needs --user and --client-ip
($rc, $out, $err) = run('registrar', 'provider', 'add', 'nouser', '--type', 'namecheap', '--client-ip', '203.0.113.5');
is $rc, 2, 'namecheap without --user: a usage error'; like $err, qr/--user <login> is required for type namecheap/, 'says so';
($rc, $out, $err) = run('registrar', 'provider', 'add', 'pb', '--type', 'porkbun', '--user', 'u');
is $rc, 2, 'porkbun takes no --user'; like $err, qr/type porkbun takes no --user .*two lines/, 'says what it takes instead';
($rc, $out, $err) = run('registrar', 'provider', 'add', 'pb', '--type', 'porkbun', '--client-ip', '203.0.113.5');
is $rc, 2, 'porkbun takes no --client-ip';
{
    open my $in, '<', \"pk1_only-one-line\n"; local *STDIN = $in;
    ($rc, $out, $err) = run('registrar', 'provider', 'add', 'pb', '--type', 'porkbun');
}
is $rc, 1, 'one line where two are needed: refused'; ok !-e "$d/secrets/registrar-pb.key", 'and nothing written';
{
    open my $in, '<', \"pk1_fake-public-half\nnot-a-secret-key\n"; local *STDIN = $in;
    ($rc, $out, $err) = run('registrar', 'provider', 'add', 'pb', '--type', 'porkbun');
}
is $rc, 1, 'a second line that is not a secret API key: refused'; like $err, qr/second line is not a secret API key/, 'says which line'; unlike $err, qr/not-a-secret-key|fake-public-half/, 'never the lines themselves';
{
    open my $in, '<', \"pk1_fake-public-half\nsk1_fake-secret-half\n"; local *STDIN = $in;
    ($rc, $out, $err) = run('registrar', 'provider', 'add', 'pb', '--type', 'porkbun');
}
is $rc, 0, 'porkbun added from two lines on stdin' or diag $err;
like $out, qr/account pb added \(porkbun\)/, 'reported';
is slurp("$d/secrets/registrar-pb.key"), "pk1_fake-public-half\nsk1_fake-secret-half\n", 'both lines in the one key file';
is((stat "$d/secrets/registrar-pb.key")[2] & 0777, 0600, 'key file 0600');
unlike $out . $err, qr/sk1_fake|pk1_fake/, 'neither line printed';
{ require YAML::XS; my $y = YAML::XS::Load(slurp("$d/config.d/registrar.yml")); is_deeply [ sort keys %{ $y->{features}{registrar}{providers}{pb} } ], [qw(api_key_file type)], 'its settings: the type and the key file -- no user, no client IP' }
is_deeply [ Hearth::Registrar::Provider->validate('pb', { type => 'porkbun', api_key_file => "$d/secrets/registrar-pb.key" }) ], [], 'a valid porkbun account';
($rc, $out, $err) = run('registrar', 'provider', 'remove', 'pb');
is $rc, 0, 'removed again'; ok !-e "$d/secrets/registrar-pb.key", 'with its key file';
# fake: no key at all, a state file
# its state file only right under /var/lib/hearth (root writes it; the review of 2026-12-30, F3)
for my $bad ('/etc/hearth/hearth.conf', "$d/fake.json", '/var/lib/hearth/../../etc/x.json', '/var/lib/hearth/sub/x.json', '/var/lib/hearth/x.yml') {
    ($rc, $out, $err) = run('registrar', 'provider', 'add', 'fk', '--type', 'fake', '--state-file', $bad);
    isnt $rc, 0, "fake refused with --state-file $bad"; like $err, qr/right under \/var\/lib\/hearth/, '... in words';
}
($rc, $out, $err) = run('registrar', 'provider', 'add', 'fk', '--type', 'fake', '--state-file', '/var/lib/hearth/registrar-fk.json');
is $rc, 0, 'fake added with no key' or diag $err; like slurp("$d/config.d/registrar.yml"), qr/state_file: \/var\/lib\/hearth\/registrar-fk\.json/, 'its state file in the config';
($rc, $out, $err) = run('registrar', 'provider', 'remove', 'fk');

($rc, $out, $err) = run('registrar', 'providers');
is $rc, 0, 'providers lists'; like $out, qr/^main\s+namecheap\s+u\s+203\.0\.113\.5\s+production\s+\S+registrar-main\.key\s+0$/m, 'provider row';

($rc, $out, $err) = run('registrar', 'provider', 'check');
is $rc, 0, 'provider check ok' or diag $err; like $out, qr/^main: ok \(3 domains\)/m, 'check output';

($rc, $out, $err) = run('registrar', 'domains');
is $rc, 0, 'domains ok' or diag $err;
like $out, qr/^alpha\.test\s+main\s+2027-01-02\s+yes\s+yes\s+custom/m, 'alpha row';
like $out, qr/^gamma\.test\s+main\s+2025-05-06 EXPIRED/m, 'expired marked';
($rc, $out, $err) = run('--json', 'registrar', 'domains');
like $out, qr/"name" : "beta\.test"/, 'json domains';

($rc, $out, $err) = run('registrar', 'info', 'alpha.test');
is $rc, 0, 'info ok' or diag $err; like $out, qr/^alpha\.test at main\n  status: Ok · created 2020-01-02 · expires 2027-01-02 \(1 yr\)\n  dns: CUSTOM -- ns1\.alpha\.test ns2\.alpha\.test/m, 'info text';

($rc, $out, $err) = run('registrar', 'ns', 'alpha.test');
like $out, qr/alpha\.test nameservers \(custom\):\n  ns1\.alpha\.test\n  ns2\.alpha\.test/, 'ns text';
($rc, $out, $err) = run('--dry-run', 'registrar', 'ns', 'alpha.test', 'set', 'ns1.x.test', 'ns2.x.test');
like $out, qr/would set alpha\.test nameservers to ns1\.x\.test ns2\.x\.test/, 'ns set dry-run';
@requests = ();
($rc, $out, $err) = run('registrar', 'ns', 'alpha.test', 'set', 'ns1.x.test', 'ns2.x.test');
is $rc, 0, 'ns set'; is $requests[-1]{form}{Nameservers}, 'ns1.x.test,ns2.x.test', 'ns set sent';
($rc, $out, $err) = run('registrar', 'ns', 'alpha.test', 'set', 'only-one.test');
is $rc, 2, 'ns set needs two';

($rc, $out, $err) = run('registrar', 'glue', 'alpha.test', 'ns1.alpha.test');
like $out, qr/^ns1\.alpha\.test -> 192\.0\.2\.1  \(OK, Linked\)/m, 'glue text';
($rc, $out, $err) = run('registrar', 'glue', 'alpha.test', 'NS1');
like $out, qr/^ns1\.alpha\.test -> 192\.0\.2\.1  \(OK, Linked\)/m, 'a bare host is under the domain'; is $requests[-1]{form}{Nameserver}, 'ns1.alpha.test', 'sent as the FQDN';
($rc, $out, $err) = run('registrar', 'glue', 'alpha.test', 'ns1.alpha.test', 'set', '192.0.2.7');
like $out, qr/glue updated 192\.0\.2\.1 -> 192\.0\.2\.7/, 'glue set text';
($rc, $out, $err) = run('registrar', 'glue', 'alpha.test', 'ns1.alpha.test', 'delete');
like $out, qr/glue record deleted/, 'glue delete text';

($rc, $out, $err) = run('registrar', 'contacts', 'alpha.test');
like $out, qr/^registrant:\n(  \S+\s+.*\n)+/m, 'contacts text'; like $out, qr/first_name\s+Ann/, 'contact field';
($rc, $out, $err) = run('registrar', 'contacts', 'alpha.test', '--yaml');
like $out, qr/^# alpha\.test contacts/, 'yaml header'; like $out, qr/^registrant:\n/m, 'yaml body';
spew_atomic("$d/contacts.yml", $out =~ s/^#.*\n//r);
($rc, $out, $err) = run('registrar', 'contacts', 'alpha.test', 'set', "$d/contacts.yml");
is $rc, 0, 'contacts set from the yaml' or diag $err; like $out, qr/contacts updated/, 'contacts set text';

($rc, $out, $err) = run('registrar', 'search', 'free.test', 'taken.test');
like $out, qr/^free\.test\s+yes\s+no/m, 'search row'; like $out, qr/^taken\.test\s+no/m, 'taken row';
($rc, $out, $err) = run('registrar', 'buy', 'free.test');
is $rc, 1, 'registrar buy is not the purchase'; like $err, qr/hearth domains buy <domain> --registrar <account>/, 'it points at the guarded purchase';

# pins and resolution with two accounts
{
    open my $in, '<', \"second-key\n"; local *STDIN = $in;
    ($rc, $out, $err) = run('registrar', 'provider', 'add', 'other', '--user', 'o', '--client-ip', '203.0.113.6');
}
is $rc, 0, 'second account';
($rc, $out, $err) = run('registrar', 'info', 'zeta.test');
is $rc, 1, 'unknown domain with two accounts'; like $err, qr/at none of the configured accounts \(main, other\)/, 'explains the pin';
($rc, $out, $err) = run('registrar', 'info', 'alpha.test');
is $rc, 0, 'found by listing the accounts' or diag $err;
($rc, $out, $err) = run('registrar', 'domain', 'map', 'zeta.test', 'other');
is $rc, 0, 'domain map'; like slurp("$d/config.d/registrar.yml"), qr/zeta\.test: other/, 'pin written';
@requests = ();
($rc, $out, $err) = run('registrar', 'ns', 'zeta.test');
is $requests[0]{form}{ApiUser}, 'o', 'pinned domain goes to its account';
($rc, $out, $err) = run('registrar', 'status') if 0;
($rc, $out, $err) = run('status');
like $out, qr/^registrar\s+enabled\s+2 accounts, 1 domain pinned/m, 'status text with pins';
($rc, $out, $err) = run('registrar', 'domain', 'unmap', 'zeta.test');
is $rc, 0, 'unmap'; unlike slurp("$d/config.d/registrar.yml"), qr/zeta/, 'pin gone';
($rc, $out, $err) = run('registrar', 'domain', 'map', 'zeta.test', 'nope');
is $rc, 1, 'map to unknown account refused';

($rc, $out, $err) = run('registrar', 'provider', 'remove', 'other');
is $rc, 0, 'remove'; ok !-e "$d/secrets/registrar-other.key", 'its key file deleted'; unlike slurp("$d/config.d/registrar.yml"), qr/other/, 'account gone from config';

# a broken config shows in status as a problem
spew_atomic("$d/config.d/registrar.yml", "features:\n  registrar:\n    enabled: true\n    providers:\n      main:\n        type: namecheap\n        api_user: u\n        api_key_file: $d/secrets/none.key\n        client_ip: 203.0.113.5\n    domains:\n      alpha.test: ghost\n");
($rc, $out, $err) = run('status');
is $rc, 1, 'config problems fail status'; like $out, qr/none\.key does not exist/, 'key problem'; like $out, qr/pinned to an unknown account 'ghost'/, 'pin problem';

sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }

# ---- forget: the key files hearth wrote are data; a --key-file of the admin's is never touched
{
    spew_atomic("$d/secrets/registrar-main.key", "k\n", 0600);
    my $cfgr = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $rm = Hearth::Registrar->new(cli => bless({ out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfgr }, 'Hearth::CLI'), name => 'registrar', config => $cfgr,
        fcfg => { enabled => 0, providers => { main => { type => 'namecheap', api_key_file => "$d/secrets/registrar-main.key" }, own => { type => 'namecheap', api_key_file => "$d/secrets/main.key" } } });
    is_deeply [ map { $_->{path} } $rm->data ], ["$d/secrets/registrar-main.key"], 'only the key hearth wrote';
    like "@{[ $rm->forget_data ]}", qr/removed the API key of account main/, '--data removes it';
    ok !-e "$d/secrets/registrar-main.key" && -f "$d/secrets/main.key", "the admin's key file stays";
}

done_testing;
