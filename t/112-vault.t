# The Vault's availability and the realm settings through the server (docs/vault.md; schema identity 034; V1c + V2a): the
# grants (active, ended, revoked, no end, not yet started, the realm's default), the audit lines in words, the account answer's
# new fields and their JSON TYPES (realm_name, app.entry_code, vault), the four abilities and who may call them, the admin page's
# Vault block, the root verb `hearth account vault ...`. Throwaway PostgreSQL.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use File::Temp qw(tempdir);
use JSON::PP ();
use Hearth::Util qw(slurp spew_atomic);

plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
require Pg; no warnings 'once';
my $pg = Pg::start();
plan skip_all => $Pg::why unless $pg;
$ENV{MOJO_REVERSE_PROXY} = 1; $ENV{MOJO_LOG_LEVEL} = 'fatal';
my $dbh = $pg->{dbh};
require Hearth::Identity::Store; require Hearth::Identity::Password; require Hearth::Identity::Vault; require Hearth::Identity::Admin; require Hearth::Realm;
my $V = 'Hearth::Identity::Vault';
my $store = Hearth::Identity::Store->new(dbh => $dbh, key => 'k' x 32);
my $pw = 'a long test password';
my $mk = sub ($name, @roles) { return $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user', @roles]) };
my ($ann, $bob, $root) = ($mk->('ann'), $mk->('bob'), $mk->('root', 'admin'));
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
my $n = sub ($sql, @b) { my ($v) = $dbh->selectrow_array($sql, undef, @b); return $v // 0 };

# ---- the schema: identity 034 is there, nothing is available, nobody is enrolled
ok $V->can('ready') && $V->can('ready')->($store), 'identity 034 is applied (tables and function)';
is $n->(q{SELECT count(*) FROM identity.vault_grants}), 0, 'no grants'; is $n->(q{SELECT count(*) FROM identity.vault_enrollment}), 0, 'no enrolment';
my $st = $V->can('status')->($store, $ann);
is_deeply { %$st{qw(available available_until enrolled)} }, { available => 0, available_until => undef, enrolled => 0 }, 'not available to begin with';
ok !Hearth::Identity::Vault::available($store, $ann), 'the SQL function says so too';

# ---- the grants: no end, a term, expired, revoked, not yet started, the realm's default
my $g1 = Hearth::Identity::Vault::grant($store, $ann, for => '30d', note => 'alpha friend', by => 'root@example.com', via => 'api');
is $g1->{email}, 'ann@example.com'; is $g1->{source}, 'admin'; ok $g1->{active}, 'active'; is $g1->{granted_by}, 'root@example.com'; is $g1->{note}, 'alpha friend';
my $days = $n->(q{SELECT round(extract(epoch FROM ends_at - starts_at) / 86400)}  . q{ FROM identity.vault_grants WHERE grant_id = ?}, $g1->{grant_id});
is $days, 30, 'thirty days long';
$st = Hearth::Identity::Vault::status($store, $ann);
is $st->{available}, 1, 'available'; like $st->{available_until}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'until an ISO time'; is $st->{source}, 'admin'; is $st->{enrolled}, 0, 'not enrolled';
is Hearth::Identity::Vault::words($st), "available until $st->{available_until}";
is Hearth::Identity::Vault::status($store, $bob)->{available}, 0, 'another account: no';
# the clock: 29 days on still available, 31 days on not; before the start not
ok Hearth::Identity::Vault::status($store, $ann, at => time + 29 * 86400)->{available}, 'in 29 days: still';
ok !Hearth::Identity::Vault::status($store, $ann, at => time + 31 * 86400)->{available}, 'in 31 days: over';
ok !Hearth::Identity::Vault::available($store, $ann, at => time + 31 * 86400), '...and by the SQL function';
ok !Hearth::Identity::Vault::status($store, $ann, at => time - 3600)->{available}, 'an hour ago: it had not started';
# an ended grant
$dbh->do(q{UPDATE identity.vault_grants SET starts_at = now() - interval '10 days', ends_at = now() - interval '1 day' WHERE grant_id = ?}, undef, $g1->{grant_id});
ok !Hearth::Identity::Vault::status($store, $ann)->{available}, 'a term that ended: not available'; is $V->can('list')->($store, account_id => $ann)->{items}[0]{active}, 0, 'in the list: not active';
# no end ("0")
my $g0 = Hearth::Identity::Vault::grant($store, $bob, for => '0', by => 'operator', via => 'cli');
is $g0->{ends_at}, undef, '0 = no end'; $st = Hearth::Identity::Vault::status($store, $bob);
is_deeply { %$st{qw(available available_until)} }, { available => 1, available_until => undef }, 'available, null = no end';
like Hearth::Identity::Vault::words($st), qr/no end/;
ok Hearth::Identity::Vault::status($store, $bob, at => time + 50 * 365 * 86400)->{available}, 'fifty years on: still';
# two grants add up; the later end shows, the one with no end beats it
my $g2 = Hearth::Identity::Vault::grant($store, $ann, for => '2d');
my $g3 = Hearth::Identity::Vault::grant($store, $ann, for => '1w');
my $until = Hearth::Identity::Vault::status($store, $ann)->{available_until};
is $n->(q{SELECT (date_trunc('second', ends_at) = ?::timestamptz)::int FROM identity.vault_grants WHERE grant_id = ?}, $until, $g3->{grant_id}), 1, 'the latest end is the one shown';
# revoked
is Hearth::Identity::Vault::revoke($store, $ann, by => 'root@example.com', via => 'api'), 2, 'two grants ended (the expired one is not touched)';
ok !Hearth::Identity::Vault::status($store, $ann)->{available}, 'revoked: not available'; ok $n->(q{SELECT count(*) FROM identity.vault_grants WHERE account_id = ? AND revoked_at IS NOT NULL}, $ann) == 2, 'the rows stay as history';
is Hearth::Identity::Vault::revoke($store, $ann), 0, 'nothing to revoke: 0'; 
# the realm's default
$st = Hearth::Identity::Vault::status($store, $ann, realm_default => 1);
is_deeply { %$st{qw(available available_until source)} }, { available => 1, available_until => undef, source => 'realm-default' }, 'the realm default: available to all, no end';
ok Hearth::Identity::Vault::available($store, $ann, realm_default => 1), 'by the SQL function';
# a future grant (starts later) is not available yet
$dbh->do(q{INSERT INTO identity.vault_grants (account_id, starts_at, ends_at) VALUES (?, now() + interval '1 day', now() + interval '2 days')}, undef, $ann);
ok !Hearth::Identity::Vault::status($store, $ann)->{available}, 'a grant that starts tomorrow: not yet';
ok Hearth::Identity::Vault::status($store, $ann, at => time + 86400 + 60)->{available}, '...and is then';
$dbh->do('DELETE FROM identity.vault_grants WHERE account_id = ? AND revoked_at IS NULL', undef, $ann);
# years and months (Gardner's wording: days, months, years, 0): y = 365 days, mo = 30 days, m stays minutes
for my $c ([ '1y' => 365 * 1440 ], [ '6mo' => 180 * 1440 ], [ '90d' => 90 * 1440 ], [ '1m' => 1 ]) {
    my $g = Hearth::Identity::Vault::grant($store, $bob, for => $c->[0]);
    is $n->(q{SELECT round(extract(epoch FROM ends_at - starts_at) / 60) FROM identity.vault_grants WHERE grant_id = ?}, $g->{grant_id}), $c->[1], "--for $c->[0] is $c->[1] minutes";
}
$dbh->do('DELETE FROM identity.vault_grants WHERE account_id = ?', undef, $bob);
# refusals
for my $bad ('', 'soon', '1z', '1h2d', '-1', undef) { ok !eval { Hearth::Identity::Vault::grant($store, $ann, for => $bad); 1 }, "for '" . ($bad // 'undef') . "' refused"; }
like $@, qr/say for how long/, 'with the way out';
ok !eval { Hearth::Identity::Vault::grant($store, $ann, for => '100000w'); 1 }, 'longer than 100 years: refused'; like $@, qr/longer than the longest allowed/;
ok !eval { Hearth::Identity::Vault::grant($store, $ann, for => '1d', note => 'x' x 201); 1 }, 'a long note refused';
ok !eval { Hearth::Identity::Vault::grant($store, $ann, for => '1d', source => 'gift'); 1 }, 'a source the table does not know refused';
# an administrator sees enrolled yes/no and nothing else: the table exists, nothing writes it
$dbh->do('INSERT INTO identity.vault_enrollment (account_id) VALUES (?)', undef, $bob);
is Hearth::Identity::Vault::status($store, $bob)->{enrolled}, 1, 'enrolled once a row exists'; is Hearth::Identity::Vault::status($store, $ann)->{enrolled}, 0;
is_deeply [ sort keys %{ Hearth::Identity::Vault::status_out(Hearth::Identity::Vault::status($store, $bob)) } ], [qw(available available_until enrolled)], 'the shape given to clients';
$dbh->do('DELETE FROM identity.vault_enrollment');
# the list
$dbh->do('DELETE FROM identity.vault_grants');
Hearth::Identity::Vault::grant($store, $ann, for => "${_}d") for 1 .. 7;
my $l = Hearth::Identity::Vault::list($store, limit => 3, offset => 2);
is scalar @{ $l->{items} }, 3, 'a page of three'; is $l->{total}, 7, 'of seven'; is $l->{offset}, 2;
is_deeply [ map { $_->{grant_id} } @{ Hearth::Identity::Vault::list($store, limit => 7)->{items} } ], [ sort { $b <=> $a } map { $_->{grant_id} } @{ Hearth::Identity::Vault::list($store, limit => 7)->{items} } ], 'newest first';
is Hearth::Identity::Vault::list($store, account_id => $bob)->{total}, 0, 'one account: its own'; is Hearth::Identity::Vault::list($store, active => 1)->{total}, 7, 'active only';
Hearth::Identity::Vault::revoke($store, $ann);
$dbh->do('DELETE FROM identity.vault_grants');

# ---- the audit lines, in words
{
    $dbh->do('DELETE FROM identity.audit');
    Hearth::Identity::Vault::grant($store, $ann, for => '2d4h5m', note => 'thanks for testing', by => 'root@example.com', via => 'page');
    Hearth::Identity::Vault::grant($store, $bob, for => '0', by => 'operator', via => 'cli');
    Hearth::Identity::Vault::revoke($store, $ann, by => 'root@example.com', via => 'page');
    my @rows = map { Hearth::Identity::Admin::audit_row($_) } $store->audit_rows(email => 'ann@example.com', limit => 20);
    my ($g) = grep { $_->{event} eq 'vault.granted' } @rows; my ($r) = grep { $_->{event} eq 'vault.revoked' } @rows;
    like $g->{words}, qr/^the Vault was made available until \d{4}-\d\d-\d\dT\S+Z \(2 days 4 hours 5 minutes\) by root\@example\.com -- thanks for testing$/, 'granted, in words';
    like $r->{words}, qr/^the Vault was taken away \(no longer available\) by root\@example\.com$/, 'revoked, in words';
    is $g->{detail}{for}, '2 days 4 hours 5 minutes'; is $g->{detail}{via}, 'page';
    my ($b) = map { Hearth::Identity::Admin::audit_row($_) } grep { $_->{event} eq 'vault.granted' } $store->audit_rows(email => 'bob@example.com', limit => 5);
    like $b->{words}, qr/^the Vault was made available with no end by operator$/, 'no end, in words';
    is $n->(q{SELECT count(*) FROM identity.audit WHERE event LIKE 'vault.%'}), 3, 'three lines';
    $dbh->do('DELETE FROM identity.vault_grants');
}

# ---- the API
require Hearth::API::App;
my $cfg = sub (%o) { return { base_domain => 'example.com', features => { api => {}, login => { admin_second_factor => JSON::PP::false, %{ $o{login} // {} } }, identity => {}, web => {} }, %{ $o{top} // {} } } };
my $t = Test::Mojo->new('Hearth::API::App');
$t->app->hearth($cfg->());
$t->app->identity($store);
my $H = sub ($tok) { return { Authorization => "Bearer $tok" } };
my $tok_of = sub ($id, $email) { return $store->api_session({ account_id => $id, email => $email }, ip => '192.0.2.1', ua => 'test')->{token} };
my ($atok, $btok) = ($tok_of->($ann, 'ann@example.com'), $tok_of->($bob, 'bob@example.com'));
my $adm_in = $store->api_session({ account_id => $root, email => 'root@example.com' }, ip => '192.0.2.1', ua => 'test');
my $adm = $store->admin_step_up($root, $store->api_token_resolve($adm_in->{token})->{session_id})->{token};

# the account answer's new fields, and their types
$t->get_ok('/api/v1/account' => $H->($atok))->status_is(200);
my $j = $t->tx->res->json;
is $j->{realm_name}, 'example.com', 'realm_name: the base domain when nothing is set';
ok !ref $j->{realm_name}, 'a string'; ok !JSON::PP::is_bool($j->{realm_name});
is_deeply $j->{vault}, { available => JSON::PP::false, available_until => undef, enrolled => JSON::PP::false }, 'vault: not available, not enrolled';
ok JSON::PP::is_bool($j->{vault}{available}) && JSON::PP::is_bool($j->{vault}{enrolled}), 'booleans are JSON booleans';
is_deeply $j->{app}{entry_code}, { default_timeout_minutes => 15, max_timeout_minutes => 40320 }, 'app.entry_code: 15 and 40320';
like $t->tx->res->body, qr/"default_timeout_minutes":15,"max_timeout_minutes":40320/, 'numbers on the wire, not strings';
ok exists $j->{app}{connect_url} && exists $j->{app}{github_url}, 'the existing app fields are still there';
# the grant shows at once, with an ISO time
Hearth::Identity::Vault::grant($store, $ann, for => '30d');
$t->get_ok('/api/v1/account' => $H->($atok))->json_is('/vault/available' => JSON::PP::true)->json_like('/vault/available_until' => qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/)->json_is('/vault/enrolled' => JSON::PP::false);
like $t->tx->res->body, qr/"available":true/, 'true on the wire';
Hearth::Identity::Vault::grant($store, $bob, for => '0');
$t->get_ok('/api/v1/account' => $H->($btok))->json_is('/vault/available' => JSON::PP::true)->json_is('/vault/available_until' => undef, 'null with available true: no end');
like $t->tx->res->body, qr/"available_until":null/;
$dbh->do('DELETE FROM identity.vault_grants');
# the realm's settings carried to the apps
$t->app->hearth($cfg->(top => { realm_name => 'MailMasker', theme => { product => 'Old' }, vault => { available_to_all => 1 } }, login => { app => { entry_code => { default_timeout => '1h', max_timeout => '7d' } } }));
$t->get_ok('/api/v1/account' => $H->($atok))->json_is('/realm_name' => 'MailMasker')->json_is('/app/entry_code' => { default_timeout_minutes => 60, max_timeout_minutes => 10080 })
  ->json_is('/vault/available' => JSON::PP::true, 'the realm default: available to everyone')->json_is('/vault/available_until' => undef);
# the app block off: no app, but the new top-level fields stay
$t->app->hearth($cfg->(top => { realm_name => 'MailMasker' }, login => { app => { enabled => JSON::PP::false } }));
$t->get_ok('/api/v1/account' => $H->($atok))->json_is('/realm_name' => 'MailMasker')->json_hasnt('/app')->json_has('/vault');
$t->app->hearth($cfg->());

# vault-status
$t->get_ok('/api/v1/vault' => $H->($atok))->status_is(200)->json_is('' => { available => JSON::PP::false, available_until => undef, enrolled => JSON::PP::false });
$t->get_ok('/api/v1/vault')->status_is(401, 'signed in: a token');

# the admin abilities: who may call them
$t->get_ok('/api/v1/admin/vault' => $H->($atok))->status_is(403, 'a plain account: no list');
$t->post_ok('/api/v1/admin/accounts/ann@example.com/vault' => $H->($atok) => json => { for => '30d' })->status_is(403, 'a plain account: no grant');
$t->delete_ok('/api/v1/admin/accounts/ann@example.com/vault' => $H->($atok))->status_is(403, 'a plain account: no revoke');
$t->get_ok('/api/v1/admin/vault')->status_is(401);
$t->post_ok('/api/v1/admin/accounts/ann@example.com/vault' => $H->($adm_in->{token}) => json => { for => '30d' })->status_is(403, 'an administrator\'s ordinary sign-in token: not the admin token');
is $n->('SELECT count(*) FROM identity.vault_grants'), 0, 'nothing was granted by any of that';
# grant
$t->post_ok('/api/v1/admin/accounts/ann@example.com/vault' => $H->($adm) => json => { for => '30d', note => 'alpha friend' })->status_is(201)
  ->json_is('/email' => 'ann@example.com')->json_is('/available' => JSON::PP::true)->json_is('/enrolled' => JSON::PP::false)->json_is('/grant/source' => 'admin')->json_is('/grant/granted_by' => 'root@example.com')
  ->json_is('/grant/note' => 'alpha friend')->json_is('/grant/active' => JSON::PP::true)->json_like('/grant/ends_at' => qr/^\d{4}-\d\d-\d\dT/)->json_like('/said' => qr/^ann\@example\.com: the Vault is available until \d{4}/);
my $gid = $t->tx->res->json->{grant}{id}; ok $gid > 0 && !ref $gid, 'the id a number';
$t->get_ok('/api/v1/vault' => $H->($atok))->json_is('/available' => JSON::PP::true);
$t->post_ok("/api/v1/admin/accounts/$bob/vault" => $H->($adm) => json => { for => '0' })->status_is(201, 'by account id too')->json_is('/available_until' => undef)->json_is('/grant/ends_at' => undef);
$t->post_ok('/api/v1/admin/accounts/bob@example.com/vault' => $H->($adm) => json => { for => '1y' })->status_is(201, 'a year over the API');
$t->post_ok('/api/v1/admin/accounts/bob@example.com/vault' => $H->($adm) => json => { for => 90 })->status_is(201, 'a JSON number is minutes');
is $n->(q{SELECT round(extract(epoch FROM ends_at - starts_at) / 60) FROM identity.vault_grants WHERE grant_id = ?}, $t->tx->res->json->{grant}{id}), 90;
$t->post_ok('/api/v1/admin/accounts/bob@example.com/vault' => $H->($adm) => json => { for => '1z' })->status_is(400)->json_like('/error' => qr/not a length of time/);
$t->post_ok('/api/v1/admin/accounts/bob@example.com/vault' => $H->($adm) => json => {})->status_is(400)->json_like('/error' => qr/say for how long/);
$t->post_ok('/api/v1/admin/accounts/bob@example.com/vault' => $H->($adm) => json => { for => '1d', note => { x => 1 } })->status_is(201, 'a note that is not text is ignored');
$t->post_ok('/api/v1/admin/accounts/nobody@example.com/vault' => $H->($adm) => json => { for => '1d' })->status_is(404);
$t->post_ok('/api/v1/admin/accounts/ann@example.com/vault' => { %{ $H->($adm) }, 'Content-Type' => 'application/json' } => '[1]')->status_is(400);
# list
$t->get_ok('/api/v1/admin/vault' => $H->($adm))->status_is(200)->json_is("/total" => 5)->json_is('/realm_default' => JSON::PP::false)->json_hasnt('/status')->json_is('/limit' => 50);
is scalar @{ $t->tx->res->json->{items} }, 5;
$t->get_ok('/api/v1/admin/vault?account=ann@example.com' => $H->($adm))->json_is('/total' => 1)->json_is('/items/0/email' => 'ann@example.com')->json_is('/status/email' => 'ann@example.com')->json_is('/status/available' => JSON::PP::true)->json_is('/status/enrolled' => JSON::PP::false);
$t->get_ok('/api/v1/admin/vault?limit=2&offset=1' => $H->($adm))->json_is("/total" => 5)->json_is('/offset' => 1); is scalar @{ $t->tx->res->json->{items} }, 2, 'paged';
$t->get_ok('/api/v1/admin/vault?account=nobody@example.com' => $H->($adm))->status_is(404);
# revoke
$t->delete_ok('/api/v1/admin/accounts/ann@example.com/vault?note=term+ended' => $H->($adm))->status_is(200)->json_is('/revoked' => 1)->json_is('/available' => JSON::PP::false)->json_like('/said' => qr/1 grant ended; the Vault is not available/);
$t->get_ok('/api/v1/vault' => $H->($atok))->json_is('/available' => JSON::PP::false);
$t->delete_ok('/api/v1/admin/accounts/ann@example.com/vault' => $H->($adm))->status_is(200)->json_is('/revoked' => 0)->json_like('/said' => qr/no grant was running/);
$t->get_ok('/api/v1/admin/vault?account=ann@example.com' => $H->($adm))->json_is('/total' => 1)->json_like('/items/0/revoked_at' => qr/^\d{4}/)->json_is('/items/0/active' => JSON::PP::false, 'the history stays');
$t->delete_ok('/api/v1/admin/accounts/nobody@example.com/vault' => $H->($adm))->status_is(404);
is $n->(q{SELECT count(*) FROM identity.audit WHERE event = 'vault.granted' AND details->>'by' = 'root@example.com' AND details->>'via' = 'api'}), 5, 'every grant audited with who and how';
is $n->(q{SELECT count(*) FROM identity.audit WHERE event = 'vault.revoked' AND details->>'note' = 'term ended'}), 1, 'the revoke too, with its note';
# a realm without identity 034 answers 503 to the admin abilities and "not available" to the person
{
    Hearth::Identity::Vault->can('ready');
    my $saved = \&Hearth::Identity::Vault::ready;
    no warnings 'redefine';
    local *Hearth::Identity::Vault::ready = sub { 0 };
    $t->get_ok('/api/v1/admin/vault' => $H->($adm))->status_is(503)->json_like('/error' => qr/identity 034/);
    $t->get_ok('/api/v1/account' => $H->($atok))->status_is(200)->json_is('/vault/available' => JSON::PP::false, 'the answer still has its vault block');
}
# the reference is generated from the records: four pages, the index lists them
$t->get_ok('/api/v1' => $H->($adm))->status_is(200);
my %ids = map { $_->{id} => $_ } @{ $t->tx->res->json->{abilities} };
ok $ids{$_}, "$_ is in the index" for qw(vault-status vault-list vault-grant vault-revoke);
is $ids{'vault-grant'}{scope}, 'admin'; is $ids{'vault-status'}{scope}, 'read'; is $ids{'vault-grant'}{path}, '/api/v1/admin/accounts/{id}/vault';
$t->get_ok('/api/v1' => $H->($atok)); my %mine = map { $_->{id} => 1 } @{ $t->tx->res->json->{abilities} };
ok $mine{'vault-status'}, 'a plain account sees vault-status'; ok !grep({ $mine{$_} } qw(vault-list vault-grant vault-revoke)), 'and none of the admin ones';
$dbh->do('DELETE FROM identity.vault_grants');

# ---- the admin page's Vault block
{
    require Hearth::Login::App;
    my $P = Test::Mojo->new('Hearth::Login::App');
    $P->app->hearth({ base_domain => 'example.com', realm_name => 'MailMasker', features => { login => { admin_second_factor => JSON::PP::false }, identity => {}, web => {} } });
    $P->app->store($store); $P->ua->max_redirects(0);
    my %origin = (Origin => 'https://login.example.com', Host => 'login.example.com', 'X-Forwarded-Proto' => 'https');
    $P->post_ok('/login' => form => { email => 'root@example.com', password => $pw })->status_is(302);
    my $page = '/admin/accounts/show?email=ann%40example.com';
    my $vp = sub { my $e = $P->tx->res->dom->at('#vault p'); return $e ? $e->all_text =~ s/\s+/ /gr : '' };
    $P->get_ok($page)->status_is(200)->text_is('#vault .panel__title' => 'MailMasker Vault'); like $vp->(), qr/^The Vault is not available\. Enrolled: no /, 'says so';
    $P->get_ok($page)
      ->element_exists('#vault form[action="/admin/accounts/vault"] input[name=for]')->element_exists('#vault form[action="/admin/accounts/vault"] input[name=note]')->element_exists('#vault form input[name=email][value="ann@example.com"]')->element_exists_not('#vault form[action="/admin/accounts/vault/revoke"]', 'nothing to revoke yet');
    $dbh->do('DELETE FROM identity.audit WHERE event LIKE ?', undef, 'vault.%');
    $P->post_ok('/admin/accounts/vault' => \%origin => form => { email => 'ann@example.com', for => '2d4h5m', note => 'page test' })->status_is(302)->header_is(Location => '/admin/accounts/show?email=ann%40example.com');
    $P->get_ok($page)->status_is(200)->content_like(qr/ann\@example\.com: the Vault is available until/, 'the notice');
    $P->get_ok($page)->status_is(200); like $vp->(), qr/^The Vault is available until \d{4}-\d\d-\d\dT\S+Z\. Enrolled: no /, 'available until';
    $P->get_ok($page)->element_exists('#vault form[action="/admin/accounts/vault/revoke"]', 'Revoke is there')->text_like('#vault li' => qr/active/)->text_like('#vault li' => qr/page test/)
      
    ;
    is $n->(q{SELECT count(*) FROM identity.audit WHERE event = 'vault.granted' AND details->>'via' = 'page' AND details->>'by' = 'root@example.com'}), 1, 'audited as the page, by whom';
    $P->post_ok('/admin/accounts/vault' => \%origin => form => { email => 'ann@example.com', for => 'soon' })->status_is(400)->content_like(qr/not a length of time/, 'a bad length: the page says so');
    $P->post_ok('/admin/accounts/vault' => \%origin => form => { email => 'ann@example.com', for => '0' })->status_is(302);
    $P->get_ok($page); like $vp->(), qr/^The Vault is available, with no end/; $P->get_ok($page)->element_exists('#vault form[action="/admin/accounts/vault/revoke"]');
    $P->post_ok('/admin/accounts/vault/revoke' => \%origin => form => { email => 'ann@example.com' })->status_is(302);
    $P->get_ok($page)->content_like(qr/ann\@example\.com: 2 grants ended/, 'two ended'); like $vp->(), qr/^The Vault is not available/;
    $P->post_ok('/admin/accounts/vault' => { Origin => 'https://evil.example.org' } => form => { email => 'ann@example.com', for => '1d' })->status_is(403, 'another origin: refused');
    is $n->(q{SELECT count(*) FROM identity.vault_grants WHERE revoked_at IS NULL AND account_id = ?}, $ann), 0, 'and nothing was granted';
    $P->post_ok('/admin/accounts/vault' => \%origin => form => { email => 'nobody@example.com', for => '1d' })->status_is(400)->content_like(qr/No such account/);
    $dbh->do('DELETE FROM identity.vault_grants');
    # the realm default says so on the page, and there is nothing to revoke
    $P->app->hearth({ base_domain => 'example.com', vault => { available_to_all => 1 }, features => { login => { admin_second_factor => JSON::PP::false }, identity => {}, web => {} } });
    $P->get_ok($page); like $vp->(), qr/every account \(vault\.available_to_all\)/; $P->get_ok($page)->text_is('#vault .panel__title' => 'example.com Vault', 'the realm name falls back to the base domain')->element_exists_not('#vault form[action="/admin/accounts/vault/revoke"]');
    # a plain account: no page at all
    my $Q = Test::Mojo->new('Hearth::Login::App');
    $Q->app->hearth({ base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, identity => {}, web => {} } }); $Q->app->store($store); $Q->ua->max_redirects(0);
    $Q->post_ok('/login' => form => { email => 'bob@example.com', password => $pw })->status_is(302);
    $Q->get_ok($page)->status_is(403); $Q->post_ok('/admin/accounts/vault' => \%origin => form => { email => 'bob@example.com', for => '0' })->status_is(403, 'a plain account cannot grant itself');
    is $n->(q{SELECT count(*) FROM identity.vault_grants WHERE account_id = ?}, $bob), 0;
}

# ---- the root verb: sudo hearth account vault grant|revoke|list|status
{
    my $d = tempdir(CLEANUP => 1);
    mkdir "$d/$_" for qw(features config.d etc);
    spew_atomic("$d/features/identity.yml", slurp("$FindBin::Bin/../features/identity.yml"));
    spew_atomic("$d/hearth.conf", "base_domain: example.com\ninclude: $d/config.d/\n");
    spew_atomic("$d/config.d/identity.yml", "features:\n  identity:\n    enabled: true\n");
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
    local $ENV{HEARTH_CONF} = "$d/hearth.conf"; local $ENV{HEARTH_FEATURES_DIR} = "$d/features"; local $ENV{HEARTH_STATE} = "$d/state.yml";
    local $ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; local $ENV{HEARTH_PROC} = "$d/noproc"; local $ENV{HEARTH_LOCK} = "$d/lock"; local $ENV{HEARTH_NO_ROOT_CHECK} = 1;
    require Hearth::CLI;
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    local *Hearth::CLI::module = sub ($self, $name) { my $m = $orig->($self, $name); if ($m->isa('Hearth::Identity')) { $m->{dbh} = $dbh } $m };
    my $run = sub (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } return ($rc, $out, $err) };
    $dbh->do('DELETE FROM identity.audit WHERE event LIKE ?', undef, 'vault.%');
    my ($rc, $out, $err) = $run->('account', 'vault', 'status', 'ann@example.com');
    is $rc, 0, 'status' or diag $err; like $out, qr/^identity: ann\@example\.com: the Vault is not available; enrolled: no$/m;
    ($rc, $out, $err) = $run->('account', 'vault', 'grant', 'ann@example.com', '--for', '30d', '--note', 'from the shell');
    is $rc, 0, 'grant' or diag $err; like $out, qr/^identity: ann\@example\.com: the Vault is available until \d{4}-\d\d-\d\dT\S+Z \(grant \d+\)$/m;
    ($rc, $out, $err) = $run->('account', 'vault', 'status', 'ann@example.com', '--json');
    is $rc, 0; my $js = JSON::PP->new->decode($out); is $js->{available}, JSON::PP::true; is $js->{enrolled}, JSON::PP::false; is $js->{email}, 'ann@example.com';
    ($rc, $out, $err) = $run->('account', 'vault', 'grant', 'bob@example.com', '--for', '0');
    is $rc, 0; like $out, qr/with no end/;
    ($rc, $out, $err) = $run->('account', 'vault', 'list');
    is $rc, 0, 'list'; like $out, qr/^\d+\s+ann\@example\.com\s+admin\s+\d{4}-\d\d-\d\dT\S+Z -> \d{4}-\d\d-\d\dT\S+Z · by operator · from the shell · active$/m, 'a line each'; like $out, qr/bob\@example\.com .* -> no end · by operator/;
    ($rc, $out, $err) = $run->('account', 'vault', 'list', 'ann@example.com', '--json');
    is JSON::PP->new->decode($out)->{total}, 1, 'one account';
    ($rc, $out, $err) = $run->('account', 'vault', 'grant', 'ann@example.com');
    isnt $rc, 0, 'no length'; like $err, qr/say for how long/;
    ($rc, $out, $err) = $run->('account', 'vault', 'grant', 'ann@example.com', '--for', '1z');
    isnt $rc, 0, 'a unit that is not one'; like $err, qr/not a length of time/;
    ($rc, $out, $err) = $run->('account', 'vault', 'grant', 'nobody@example.com', '--for', '1d');
    isnt $rc, 0, 'unknown'; like $err, qr/no account with the email/;
    ($rc, $out, $err) = $run->('account', 'vault', 'revoke', 'ann@example.com');
    is $rc, 0, 'revoke'; like $out, qr/1 grant ended; the Vault is not available/;
    ($rc, $out, $err) = $run->('account', 'vault', 'bless');
    isnt $rc, 0; like $err, qr/usage: hearth account vault/;
    is $n->(q{SELECT count(*) FROM identity.audit WHERE event = 'vault.granted' AND details->>'via' = 'cli' AND details->>'by' = 'operator'}), 2, 'audited as the operator';
    $dbh->do('DELETE FROM identity.vault_grants');
}

$pg->{stop}->();
done_testing;
