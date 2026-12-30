# The registrar accounts, administered (docs/domains.md "Registrar accounts: caps and who may buy"; docs/api.md):
#   - the API: registrar-types, registrars and registrar from the domains nodes' facts (never a key), registrar-add (every
#     refusal before anything is queued; the key SEALED in the request, never in the clear, never answered by list-requests;
#     a second account that buys pins the default), registrar-verify and registrar-request, set-registrar-default / -cap /
#     -allow / -deny behind a fresh code (a bad value refused before the code is looked at), the shipped domains-buy-settings
#     answering the default registrar's cap with every field it had, set-domains-buy-settings giving the default's own cap way;
#   - the node: domains.registrar-add opens the sealed key, writes the key file (0600) and the config, checks the account
#     (no network: the drivers' HTTP is a stub), records the check; the sealed copy is scrubbed; a key sealed for another
#     account does not open; domains.registrar-verify; the facts carry settings, the key file's presence, capabilities;
#   - a purchase against the per-account cap: two accounts that buy, no default -> both off; a cap of its own -> within it;
#     the window's spend counts;
#   - `hearth domains registrars ls|types|show|default|cap|allow|deny|verify` as root.
# On a throwaway PostgreSQL; the fake registrar and stubbed HTTP only -- no registrar is ever called.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth::Util qw(spew_atomic slurp);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
require Pg; no warnings "once";
my $pg = Pg::start(modules => [qw(identity fleet)]) or plan skip_all => $Pg::why;
$ENV{MOJO_REVERSE_PROXY} = 1; $ENV{MOJO_LOG_LEVEL} = $ENV{DBG} ? 'error' : 'fatal';
require Hearth::Identity::Store; require Hearth::Domains::Store; require Hearth::Fleet::Requests; require Hearth::Domains::Buy; require Hearth::Domains::Policy;
require Hearth::Registrar::Provider; require Hearth::Registrar::Seal; require Hearth::Identity::TOTP;
sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }
my $dbh = $pg->{dbh};
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(secrets conf.d);
chmod 0700, "$d/secrets";
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets";
spew_atomic("$d/secrets/login.secret", 'L' x 48, 0600);
my $ids = Hearth::Identity::Store->new(dbh => $dbh, key => 'k' x 32);
my $ann = $ids->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => undef, roles => [qw(user admin)]);
my $bob = $ids->create(email => 'bob@example.com', display_name => 'Bob', secret_hash => undef, roles => ['user']);
my @RC = @{ $ids->enrol_totp($ann)->{recovery_codes} };
{ my ($sec) = $ids->pending_totp($ann); $ids->confirm_totp($ann, Hearth::Identity::TOTP::code($sec, time - 90), time => time - 90) or die "the test's factor was not confirmed\n" }
my $RQ = Hearth::Fleet::Requests->new(dbh => $dbh);
my $CAPS = Hearth::Registrar::Provider->capabilities('porkbun');
my $facts = sub (@extra) {
    $RQ->set_facts(feature => 'domains', node => 'dom1', facts => { holder => JSON::PP::true, vip => '198.51.100.243', buy => { max_usd => '20.00', per_day => 1 },
        registrars => [ { name => 'pb', type => 'porkbun', can_buy => JSON::PP::true, settings => {}, key_file => JSON::PP::true, problems => [], capabilities => { map { ($_ => ($CAPS->{$_} ? JSON::PP::true : JSON::PP::false)) } keys %$CAPS } },
                        { name => 'nc', type => 'namecheap', can_buy => JSON::PP::false, settings => { api_user => 'you', client_ip => '203.0.113.5' }, key_file => JSON::PP::true, problems => [] }, @extra ] });
    $RQ->set_facts(feature => 'domains', node => 'dom2', facts => { holder => JSON::PP::false, registrars => [ { name => 'pb', type => 'porkbun', can_buy => JSON::PP::true } ] });
};
$facts->();

# ---- the API ------------------------------------------------------------------------------------------------------------------
require Hearth::API::App;
my $t = Test::Mojo->new('Hearth::API::App');
my $app = $t->app;
$app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } });
$app->identity($ids);
$app->store_for('domains', 'Hearth::Domains::Store', Hearth::Domains::Store->new(dbh => $dbh));
$app->store_for('requests', 'Hearth::Fleet::Requests', $RQ);
my %tok = (ann => 'a' x 48, bob => 'b' x 48);
no warnings 'redefine';
*Hearth::Identity::Store::api_token_resolve = sub ($self, $raw) {
    my $who = ($raw // '') eq $tok{ann} ? $ann : return undef;
    return { account_id => $who, email => 'ann@example.com', display_name => 'Ann', status => 'active', roles => [qw(admin user)], kind => 'admin', scope => 'admin', session_id => undef, expires_at => '2099-01-01 00:00:00+00' };
};
use warnings 'redefine';
my $H = { Authorization => "Bearer $tok{ann}" };
my $code = sub () { shift @RC };
{
    $t->get_ok('/api/v1/admin/registrars/types' => $H)->status_is(200)->json_is('/items/0/type', 'fake');
    my $types = { map { $_->{type} => $_ } @{ $t->tx->res->json->{items} } };
    is $types->{porkbun}{secret_lines}, 2, 'porkbun: two lines of key'; ok $types->{porkbun}{capabilities}{purchase}, 'and it buys';
    ok !$types->{namecheap}{capabilities}{purchase}, 'namecheap does not'; is_deeply [ map { $_->{name} } @{ $types->{namecheap}{fields} } ], [qw(user client_ip sandbox username)], 'what namecheap takes';
    is $types->{fake}{secret_lines}, 0, 'the fake: no key';
    $t->get_ok('/api/v1/admin/registrars' => $H)->status_is(200)->json_is('/default', 'pb')->json_is('/default_from', 'only')->json_is('/stored', JSON::PP::true);
    my %it = map { $_->{name} => $_ } @{ $t->tx->res->json->{items} };
    is_deeply $it{pb}{nodes}, [qw(dom1 dom2)], 'the nodes that hold it'; is $it{pb}{holder}, 'dom1', 'the vip holder';
    is $it{pb}{cap}{from}, 'config', 'the default registrar\'s cap: the older guard (the domains nodes\' config)'; is $it{pb}{cap}{max_usd}, '20.00';
    ok $it{pb}{default}, 'pb is the default'; ok !$it{nc}{default};
    is $it{nc}{cap}{from}, 'default'; ok $it{nc}{cap}{on}, 'nc: the default cap, on'; is $it{nc}{cap}{max_usd}, '100.00'; is $it{nc}{cap}{days}, 7, 'the default cap: $100 in any 7 days'; is $it{nc}{settings}{api_user}, 'you';
    is $it{pb}{allow}, 'none'; is $it{pb}{deny}, 'all'; is $it{pb}{rules_from}{deny}, 'default';
    unlike $t->tx->res->body, qr/key_file"\s*:\s*"/, 'never a key file path or key';
    $t->get_ok('/api/v1/admin/registrars/pb' => $H)->status_is(200)->json_is('/name', 'pb')->json_is('/purchases', []);
    $t->get_ok('/api/v1/admin/registrars/zz' => $H)->status_is(404);
    $t->get_ok('/api/v1/admin/registrars/Bad_Name' => $H)->status_is(400);
    # the shipped guard: every field it had, the default registrar's cap
    $t->get_ok('/api/v1/admin/settings/domains-buy' => $H)->status_is(200)->json_is('/max_usd', '20.00')->json_is('/on', JSON::PP::true)->json_is('/from/max_usd', 'config')
      ->json_is('/registrar', 'pb')->json_is('/cap_from', 'config')->json_is('/days', 1);
    ok exists $t->tx->res->json->{$_}, "domains-buy-settings still answers $_" for qw(max_usd per_day on from config custom updated_at updated_by stored max_usd_max per_day_max);
}
# registrar-add: refusals before anything is queued
{
    my $n0 = $dbh->selectrow_array('SELECT count(*) FROM fleet.requests');
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'pb', type => 'fake', state_file => '/var/lib/hearth/x.json' })->status_is(400)->json_like('/error', qr/exists already \(on dom1, dom2\)/);
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'types', type => 'fake' })->status_is(400)->json_like('/error', qr/not types, default or requests/);
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'x1', type => 'gandi' })->status_is(400)->json_like('/error', qr/unknown type 'gandi'/);
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'x1', type => 'porkbun', user => 'me', key => "pk1_a\nsk1_b" })->status_is(400)->json_like('/error', qr/type porkbun takes no user/);
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'x1', type => 'porkbun', key => 'pk1_a' })->status_is(400)->json_like('/error', qr/needs a key of 2 lines/);
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'x1', type => 'porkbun', key => 'abc', secret => 'def' })->status_is(400)->json_like('/error', qr/not a porkbun key/);
    unlike $t->tx->res->body, qr/abc|def/, 'the refusal never echoes the key';
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'x1', type => 'namecheap', user => 'me', client_ip => 'nope', key => 'k' })->status_is(400)->json_like('/error', qr/client_ip must be the IPv4/);
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'x1', type => 'fake', state_file => '/etc/passwd' })->status_is(400)->json_like('/error', qr/under \/var\/lib\/hearth/);
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'x1', type => 'fake', state_file => '/var/lib/hearth/x.json', key => 'k' })->status_is(400)->json_like('/error', qr/takes no key/);
    # F6 (the review of 2026-12-30): a login at a registrar is a short plain word -- it lands in the config
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'x1', type => 'namecheap', user => "me\nevil: 1", client_ip => '203.0.113.5', key => 'k' })->status_is(400)->json_like('/error', qr/^user is letters, digits/);
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'x1', type => 'namecheap', user => 'u' x 129, client_ip => '203.0.113.5', key => 'k' })->status_is(400)->json_like('/error', qr/1 to 128/);
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'x1', type => 'namecheap', user => 'me', username => 'a b', client_ip => '203.0.113.5', key => 'k' })->status_is(400)->json_like('/error', qr/^username is letters, digits/);
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'x1', type => 'fake', state_file => '/var/lib/hearth/sub/x.json' })->status_is(400)->json_like('/error', qr/under \/var\/lib\/hearth/);
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'x1', type => 'fake', color => 'red' })->status_is(400)->json_like('/error', qr/not a field of registrar-add: color/);
    is $dbh->selectrow_array('SELECT count(*) FROM fleet.requests'), $n0, 'nothing queued by any of them';
}
my ($rid_fake, $rid_pb);
{
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'fk', type => 'fake', state_file => '/var/lib/hearth/registrar-test-none.json' })->status_is(202)->json_is('/default_pinned', 'pb', 'the fake buys too: pb, the only one until now, is pinned as the default')->json_like('/said', qr/pb, the only account that bought by API until now, is now the realm's choice/);
    $rid_fake = $t->tx->res->json->{request_id};
    $t->post_ok('/api/v1/admin/registrars' => $H => json => { name => 'pb2', type => 'porkbun', key => 'pk1_TESTKEY', secret => 'sk1_TESTSECRET' })->status_is(202)->json_is('/type', 'porkbun');
    $rid_pb = $t->tx->res->json->{request_id};
    my $row = $RQ->get($rid_pb);
    is $row->{kind}, 'domains.registrar-add'; like $row->{args}{sealed_key}, qr/^v1:/, 'the key is sealed in the request';
    my ($raw) = $dbh->selectrow_array('SELECT args::text FROM fleet.requests WHERE request_id = ?', undef, $rid_pb);
    unlike $raw, qr/TESTKEY|TESTSECRET/, 'never in the clear in the database';
    is Hearth::Registrar::Seal::open_sealed($row->{args}{sealed_key}, 'L' x 48, 'pb2', $row->{args}{key_ref}), "pk1_TESTKEY\nsk1_TESTSECRET", 'it opens with the login secret, for that account and request';
    like exception(sub { Hearth::Registrar::Seal::open_sealed($row->{args}{sealed_key}, 'L' x 48, 'other', $row->{args}{key_ref}) }), qr/does not open here/, 'not for another account';
    like exception(sub { Hearth::Registrar::Seal::open_sealed($row->{args}{sealed_key}, 'M' x 48, 'pb2', $row->{args}{key_ref}) }), qr/does not open here/, 'not with another secret';
    $t->get_ok('/api/v1/admin/requests?kind=domains.registrar-add' => $H)->status_is(200);
    unlike $t->tx->res->body, qr/sealed_key|key_ref|v1:/, 'list-requests never answers the sealed key';
    like $t->tx->res->body, qr/set up the registrar account pb2 \(porkbun\)/, 'the request in words';
    is_deeply [ Hearth::Domains::Policy::default_registrar($dbh) ], [ 'pb', 'realm' ], 'a second account that buys: the default the realm had (the only one) is pinned';
    $dbh->do(q{DELETE FROM identity.settings WHERE name = 'domains_default_registrar'});      # the facts still say pb is the only one
    $t->get_ok("/api/v1/admin/registrars/requests/$rid_pb" => $H)->status_is(200)->json_is('/state', 'queued')->json_is('/name', 'pb2')->json_is('/ok', JSON::PP::false);
    $t->get_ok('/api/v1/admin/registrars/requests/999999' => $H)->status_is(404);
    my $buy = $RQ->add(kind => 'domains.buy', args => { domain => 'x.example' }, asked_by => 'ann@example.com');
    $t->get_ok("/api/v1/admin/registrars/requests/$buy" => $H)->status_is(404, 'a request of another kind');
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'registrar.add-asked'}), 2, 'audited';
    unlike join(' ', map { $_->[0] } @{ $dbh->selectall_arrayref('SELECT details::text FROM identity.audit') }), qr/TESTKEY|TESTSECRET/, 'never in the audit';
}
# the rules: a fresh code, values first
{
    $t->put_ok('/api/v1/admin/registrars/pb/cap' => $H => json => { max_usd => '25', days => 7 })->status_is(400)->json_is('/reason', 'missing');
    $t->put_ok('/api/v1/admin/registrars/pb/cap' => $H => json => { max_usd => 'lots', code => '000000' })->status_is(400)->json_like('/error', qr/the cap is dollars/);
    is $ids->second_factor_tries($ann, 10), 0, 'a bad value spends no code';
    $t->put_ok('/api/v1/admin/registrars/pb/cap' => $H => json => { max_usd => '25', days => 7, code => '000000' })->status_is(403)->json_is('/reason', 'wrong');
    $t->put_ok('/api/v1/admin/registrars/pb/cap' => $H => json => { max_usd => '25', days => 7, code => $code->() })->status_is(200)->json_is('/cap/max_usd', '25.00')->json_is('/cap/days', 7)->json_is('/cap/from', 'registrar')
      ->json_is('/said', 'The cap of pb: $25.00 in any 7 days.');
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'step_up.confirmed' AND details->>'purpose' = 'registrars.settings'}), 1, 'the code audited with its purpose';
    $t->get_ok('/api/v1/admin/settings/domains-buy' => $H)->status_is(200)->json_is('/max_usd', '25.00')->json_is('/from/max_usd', 'realm')->json_is('/days', 7)->json_is('/cap_from', 'registrar')->json_is('/on', JSON::PP::true);
    $t->put_ok('/api/v1/admin/registrars/pb/cap' => $H => json => { max_usd => '0', code => $code->() })->status_is(200)->json_is('/cap/unlimited', JSON::PP::true);
    $t->get_ok('/api/v1/admin/settings/domains-buy' => $H)->json_is('/max_usd', '0.00')->json_is('/on', JSON::PP::true)->json_is('/unlimited', JSON::PP::true);
    # the shipped set: the default registrar's cap -- its own cap gives way
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { max_usd => '30', code => $code->() })->status_is(200)->json_is('/max_usd', '30.00')->json_is('/cap_from', 'realm')->json_is('/unlimited', JSON::PP::false);
    is Hearth::Domains::Policy::row($dbh, 'pb')->{max_cents}, undef, 'pb\'s own cap unset';
    $t->get_ok('/api/v1/admin/registrars/pb' => $H)->json_is('/cap/max_usd', '30.00')->json_is('/cap/from', 'realm');
    $t->put_ok('/api/v1/admin/settings/domains-buy' => $H => json => { max_usd => '0', code => $code->() })->status_is(200)->json_is('/on', JSON::PP::false, 'the shipped 0: off, never "no limit"');
    $t->get_ok('/api/v1/admin/registrars/pb' => $H)->json_is('/cap/on', JSON::PP::false);
    # allow / deny
    $t->put_ok('/api/v1/admin/registrars/pb/allow' => $H => json => { who => ['nobody'], code => '000000' })->status_is(400)->json_like('/error', qr/'nobody' is neither an address nor an account id/);
    $t->put_ok('/api/v1/admin/registrars/pb/allow' => $H => json => { who => [ 'Bob@example.com', $ann ], code => $code->() })->status_is(200)->json_is('/allow', [ $ann, 'bob@example.com' ])->json_is('/deny', 'all')
      ->json_like('/said', qr/deny wins: nobody but the administrators buys there yet/);
    is_deeply [ Hearth::Domains::Policy::may_purchase($ids, $bob, 'pb') ]->[0], 0, 'bob: allowed but deny all';
    $t->put_ok('/api/v1/admin/registrars/pb/deny' => $H => json => { who => 'none', code => $code->() })->status_is(200)->json_is('/deny', 'none');
    is_deeply [ Hearth::Domains::Policy::may_purchase($ids, $bob, 'pb') ], [1], 'now bob may buy at pb';
    # the default
    $t->put_ok('/api/v1/admin/registrars/default' => $H => json => { name => 'zz', code => '000000' })->status_is(400)->json_like('/error', qr/no domains node holds a registrar account named zz/);
    $t->put_ok('/api/v1/admin/registrars/default' => $H => json => { name => 'nc', code => $code->() })->status_is(200)->json_is('/default', 'nc')->json_is('/default_from', 'realm');
    $t->get_ok('/api/v1/admin/registrars' => $H)->json_is('/default', 'nc');
    $t->get_ok('/api/v1/admin/settings/domains-buy' => $H)->json_is('/registrar', 'nc');
    $t->put_ok('/api/v1/admin/registrars/default' => $H => json => { name => 'none', code => $code->() })->status_is(200)->json_is('/default', 'pb')->json_is('/default_from', 'only');
    # verify
    $t->post_ok('/api/v1/admin/registrars/pb/verify' => $H => json => {})->status_is(202)->json_is('/capabilities/purchase', JSON::PP::true);
    my $vid = $t->tx->res->json->{request_id};
    is $RQ->get($vid)->{kind}, 'domains.registrar-verify';
    $t->post_ok('/api/v1/admin/registrars/zz/verify' => $H => json => {})->status_is(404);
    # the activity, in words
    $t->get_ok('/api/v1/admin/activity' => $H)->status_is(200)->content_like(qr/the spend cap of the registrar account pb set to \$25\.00 in any 7 days/)->content_like(qr/who may buy at the registrar account pb set to/)
      ->content_like(qr/the default registrar for buying set to nc/);
}

# ---- the node: the requests carried out -------------------------------------------------------------------------------------
require Hearth::Domains; require Hearth::Registrar; require Hearth::CLI; require Hearth::Config;
spew_atomic("$d/hearth.conf", "base_domain: example.com\ninclude: $d/conf.d\nfeatures:\n  domains:\n    enabled: true\n    vip: 198.51.100.243\n");
spew_atomic("$d/conf.d/registrar.yml", "features:\n  registrar:\n    enabled: true\n");      # what hearth enable registrar writes
my $hc = Hearth::Config->new(conf_path => "$d/hearth.conf", conf_d => "$d/conf.d");
my ($out, $err) = ('', '');
open my $oh, '>', \$out; open my $eh, '>', \$err;
my $cli = bless { out => $oh, err => $eh, opt => {}, config => $hc }, 'Hearth::CLI';
my @HTTP;
my $reg = Hearth::Registrar->new(cli => $cli, name => 'registrar', config => $hc, fcfg => $hc->feature('registrar'),
                                 http => sub ($url, $req) { push @HTTP, $url; return { success => 0, status => 599, reason => 'Internal Exception', content => 'no network in tests', headers => {} } });
my $dm = Hearth::Domains->new(cli => $cli, name => 'domains', config => $hc, fcfg => $hc->feature('domains'), connect => sub ($c) { $dbh }, holder => 1);
{
    no warnings 'redefine';
    *Hearth::Domains::_registrar_module = sub ($self) { $reg };
    *Hearth::Domains::_host = sub ($self) { 'dom1' };
    *Hearth::Domains::provider_names = sub ($self) { $reg->provider_names };
    *Hearth::Domains::provider = sub ($self, $n) { $reg->providers_cfg->{$n} ? $reg->provider($n) : undef };
}
{
    my $row = $RQ->claim(node => 'dom1', kinds => ['domains.registrar-add']);
    is $row->{request_id}, $rid_fake, 'the first: the fake';
    my @l = $dm->request_registrar_add($row->{args});
    like $l[0], qr/^fk: registrar account added on dom1 \(fake, state in \/var\/lib\/hearth\/registrar-test-none\.json\)/, 'added';
    like "@l", qr/fk: ok \(0 domains\)/, 'and checked'; like "@l", qr/fk can: verify, list, info, nameservers, set_nameservers, search, purchase/, 'what it can do';
    like "@l", qr/sudo hearth export \(here\) \| sudo hearth import \(there\)/, 'a pool: how the others get it';
    is $reg->providers_cfg->{fk}{type}, 'fake', 'in the config';
    my ($fr) = grep { $_->{node} eq 'dom1' } $RQ->facts(feature => 'domains');
    ok((grep { $_->{name} eq 'fk' && $_->{type} eq 'fake' } @{ $fr->{facts}{registrars} }), 'this node\'s facts written at once: the API knows the account');
    $row = $RQ->claim(node => 'dom1', kinds => ['domains.registrar-add']);
    is $row->{request_id}, $rid_pb, 'the second: porkbun';
    @l = $dm->request_registrar_add($row->{args});
    my $kf = "$d/secrets/registrar-pb2.key";
    ok -f $kf, 'the key file'; is sprintf('%04o', (stat $kf)[2] & 07777), '0600', 'root only';
    is slurp($kf) =~ s/\s+$//r, "pk1_TESTKEY\nsk1_TESTSECRET", 'the key as given';
    like "@l", qr/pb2: FAILED -- /, 'the check could not reach the registrar (stubbed): said, not fatal';
    ok scalar(@HTTP), 'the check went to the stub, nowhere else';
    unlike "@l", qr/TESTKEY|TESTSECRET/, 'the words never hold the key';
    is $dbh->selectrow_array(q{SELECT count(*) FROM fleet.requests WHERE kind = 'domains.registrar-add' AND (args -> 'sealed_key') IS NOT NULL}), 0, 'the sealed copies are gone from the queue';
    my $v = Hearth::Domains::Policy::row($dbh, 'pb2');
    ok defined $v->{verified_at}, 'the check recorded'; is $v->{verified_ok}, 0; is $v->{verified_node}, 'dom1';
    # an add whose sealed key was tampered with, or is gone
    my $bad = { name => 'pb3', type => 'porkbun', key_ref => 'aa', sealed_key => Hearth::Registrar::Seal::seal("pk1_x\nsk1_y", 'L' x 48, 'pb2', 'aa') };
    like exception(sub { $dm->request_registrar_add($bad) }), qr/does not open here/, 'a key sealed for another account: refused';
    ok !-f "$d/secrets/registrar-pb3.key", 'nothing written';
    like exception(sub { $dm->request_registrar_add({ name => 'pb3', type => 'porkbun' }) }), qr/the request carries no key for pb3/, 'no key: refused';
    like exception(sub { $dm->request_registrar_add({ name => 'fk', type => 'fake', 'state-file' => '/var/lib/hearth/y.json' }) }), qr/an account named 'fk' already exists/, 'an existing name: refused';
    # verify
    my @vl = $dm->request_registrar_verify({ name => 'fk' });
    like $vl[0], qr/^fk: ok/, 'verify: ok'; like $vl[2], qr/^fk cannot: .*glue/, 'and what it cannot';
    like exception(sub { $dm->request_registrar_verify({ name => 'pb2' }) }), qr/pb2: FAILED/, 'a failed check fails the request (with its words)';
    like exception(sub { $dm->request_registrar_verify({ name => 'zz' }) }), qr/no account named 'zz' on dom1/, 'an account not here';
    # the facts: settings that are no secret, the key file's presence, capabilities
    my $f = $dm->admin_facts;
    my ($pf) = grep { $_->{name} eq 'pb2' } @{ $f->{registrars} };
    ok $pf->{key_file}, 'the key file is there'; ok $pf->{capabilities}{purchase}, 'capabilities'; is_deeply $pf->{settings}, {}, 'porkbun: no settings';
    unlike JSON::PP->new->allow_blessed->convert_blessed->encode($f), qr/TESTKEY|TESTSECRET|registrar-pb2\.key/, 'the facts never hold the key or its path';
    my ($ff) = grep { $_->{name} eq 'fk' } @{ $f->{registrars} };
    is $ff->{settings}{state_file}, '/var/lib/hearth/registrar-test-none.json', 'the fake\'s state file is no secret';
    my %kinds = $dm->admin_requests;
    is $kinds{'domains.registrar-add'}{serves}, 'holder'; is $kinds{'domains.registrar-verify'}{serves}, 'holds_registrar';
}

# ---- a purchase against the per-account cap -----------------------------------------------------------------------------------
{
    $dbh->do(q{DELETE FROM identity.settings WHERE name IN ('domains_buy_max_usd', 'domains_default_registrar')});
    spew_atomic("$d/fa.json", JSON::PP->new->encode({ domains => {}, available => { 'one.example' => { price => '9.73' }, 'two.example' => { price => '9.73' } } }), 0640);
    my $fa = Hearth::Registrar::Provider->create('fa', { type => 'fake', state_file => "$d/fa.json" });
    my $cfg = { features => { domains => { buy => { max_usd => 50, per_day => 9 } } } };
    my $x = { dbh => $dbh, provider => $fa, registrar => 'fa', cfg => $cfg, by => 'ann@example.com', node => 'dom1', registrars => [qw(fa fb)] };
    my $q = Hearth::Domains::Buy::quote($x, 'one.example');
    ok !(grep { /buying is switched off|over the/ } @{ $q->{problems} }), 'two accounts that buy, no default: each its own default cap ($100 in any 7 days), and $9.73 is within it';
    ok $q->{quote_id}, 'a quote';
    like "@{ $q->{words} }", qr/Cap at fa: \$100\.00 in any 7 days \(the default cap\)/, 'the dry run says it';
    Hearth::Domains::Policy::set_default($dbh, 'fa', candidates => [qw(fa fb)]);
    $q = Hearth::Domains::Buy::quote($x, 'one.example');
    is_deeply $q->{problems}, [], 'fa the default: the older guard (max_usd 50) is its cap'; like "@{ $q->{words} }", qr/Cap at fa: \$50\.00 in any day \(features\.domains\.buy\.max_usd\)/;
    Hearth::Domains::Policy::set_cap($dbh, $cfg, 'fa', max_usd => '15', days => 30);
    $q = Hearth::Domains::Buy::quote($x, 'one.example');
    ok $q->{quote_id}, 'its own cap $15 in 30 days: within it'; is $q->{cap}{from}, 'registrar'; is $q->{ceiling_cents}, 1500;
    my $r = Hearth::Domains::Buy::buy($x, 'one.example', confirm => 'one.example', cost => '9.73', quote => $q->{quote_id});
    like $r->{said}, qr/one\.example is bought/, 'bought';
    my $q2 = Hearth::Domains::Buy::quote($x, 'two.example');
    like "@{ $q2->{problems} }", qr/the price, \$9\.73, with \$9\.73 spent at fa in the last 30 days, is over the cap of the registrar account fa \(\$15\.00 in any 30 days\)/, 'the window\'s spend counts';
    my $qid = $dbh->selectrow_array(q{INSERT INTO identity.domain_quotes (domain, registrar, cost_cents) VALUES ('two.example', 'fa', 973) RETURNING quote_id::text});
    like exception(sub { Hearth::Domains::Buy::buy($x, 'two.example', confirm => 'two.example', cost => '9.73', quote => $qid) }), qr/over the cap of the registrar account fa/, 'and the order is refused before anything is sent';
    is scalar(grep { $_->{call} eq 'buy' } @{ JSON::PP->new->decode(slurp("$d/fa.json"))->{writes} }), 1, 'one order at the registrar';
    # a buyer who may not buy there
    Hearth::Domains::Policy::set_cap($dbh, $cfg, 'fa', max_usd => 0);
    like exception(sub { Hearth::Domains::Buy::buy({ %$x, buyer => $bob }, 'two.example', confirm => 'two.example', cost => '9.73', quote => $qid) }), qr/bob\@example\.com may not buy at the registrar account fa/, 'a buyer refused by the rules';
}

# ---- hearth domains registrars, as root ---------------------------------------------------------------------------------------
{
    my $run = sub (@a) { $out = ''; seek $oh, 0, 0; truncate $oh, 0; my $rc = $dm->cmd_registrars(@a); return ($rc, $out) };
    $dm->{facts} = [ $RQ->facts ];
    my ($rc, $o) = $run->('ls');
    is $rc, 0; like $o, qr/^ACCOUNT\s+TYPE/m, 'ls: a table'; like $o, qr/^fk\s+fake\s+dom1/m, 'this node\'s accounts as they are now'; like $o, qr/^pb\s+porkbun\s+dom2\s/m, 'and the others from the facts (this node\'s own facts replaced by what it holds now)';
    like $o, qr/the default registrar for buying: fa/, 'the default';
    ($rc, $o) = $run->('types'); like $o, qr/^porkbun: the key on stdin, 2 lines/m, 'types';
    ($rc, $o) = $run->('show', 'pb'); like $o, qr/^pb: porkbun on dom2/m; like $o, qr/^  can: .*purchase/m; like $o, qr/^  deny: none -- deny wins over allow/m;
    ($rc, $o) = $run->('cap', 'fk', '--max-usd', '12.5', '--days', '3'); like $o, qr/the cap of fk: \$12\.50 in any 3 days/, 'cap set as root';
    is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'settings.changed' AND details->>'name' = 'registrar_cap' AND details->>'registrar' = 'fk' AND details->>'via' = 'cli'}), 1, 'audited';
    ($rc, $o) = $run->('allow', 'fk', 'ann@example.com', 'bob@example.com'); like $o, qr/fk allow ann\@example\.com, bob\@example\.com; deny all \(the default\)/;
    ($rc, $o) = $run->('deny', 'fk', 'default'); like $o, qr/deny all \(the default\)/;
    ($rc, $o) = $run->('default', 'fk'); like $o, qr/the default registrar for buying: fk \(the realm's choice\)/;
    like exception(sub { $run->('default', 'zz') }), qr/no domains node holds a registrar account named 'zz'/;
    ($rc, $o) = $run->('verify', 'fk'); is $rc, 0; like $o, qr/^fk: ok/m;
    like exception(sub { $run->('nonsense', 'x') }), qr/^usage: hearth domains registrars/;
    like exception(sub { $run->('cap', 'Bad Name') }), qr/is not a registrar account's name/;
}
close $oh; close $eh;
$pg->{stop}->();
done_testing;
