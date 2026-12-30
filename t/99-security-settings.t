# The realm's sign-in security settings (docs/login.md "Sign-in security settings"; Hearth::Identity::Security), on a
# throwaway PostgreSQL: the values and their sources (identity.settings over features.login over the defaults), the checks
# (bounds, the account's count never below the client's, unknown names), the audit, and what each one changes at the doors
# -- the throttle's numbers and windows, what a forgot-password reset revokes, the password change's default, the shortest
# password and the easy-password check. Then the three ways to set them: the API (security-settings / set-security-settings,
# a fresh second-factor code), the admin page's Sign-in security (the same code) and `hearth account security` (root, none).
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use File::Temp qw(tempdir);
use JSON::PP ();
use Mojo::Cookie::Response ();
use Hearth::Util qw(spew_atomic slurp);

plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
require Pg; no warnings "once";
my $pg = Pg::start();
plan skip_all => $Pg::why unless $pg;
$ENV{MOJO_REVERSE_PROXY} = 1;
my $dbh = $pg->{dbh};
require Hearth::Identity::Store; require Hearth::Identity::Password; require Hearth::Identity::Security; require Hearth::Identity::TOTP;
require Hearth::Identity::Admin; require Hearth::Login::App; require Hearth::API::App;
my $KEY = 'k' x 32;
my $store = Hearth::Identity::Store->new(dbh => $dbh, key => $KEY);
my $pw = 'a long test password';
my $mk = sub ($name, @roles) { return $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user', @roles]) };
my $ann = $mk->('ann'); my $root = $mk->('root', 'admin');
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
my $S = 'Hearth::Identity::Security';
sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }
my $events = sub ($name) { return @{ $dbh->selectcol_arrayref(q{SELECT details::text FROM identity.audit WHERE event = 'settings.changed' AND details->>'name' = ? ORDER BY audit_id}, undef, $name) } };

# ---- the values and their sources --------------------------------------------------------------------------------------------
{
    my $v = Hearth::Identity::Security::current($store, {});
    is_deeply [ @$v{qw(client_failures client_minutes account_failures account_minutes reset_revokes_tokens reset_revokes_apps reset_revokes_browsers revoke_all_default weak_check min_length session_ids_hashed)} ],
              [ 10, 15, 50, 15, 1, 1, 1, 0, 1, 10, 0 ], 'the defaults';
    is $v->{from}{client_failures}, 'default', 'from the defaults'; ok $v->{stored}, 'identity 019 is there'; ok !$v->{custom}, 'nothing set';
    my $c = Hearth::Identity::Security::current($store, { features => { login => { max_failures => 7, max_failures_account => 70 } } });
    is $c->{client_failures}, 7, 'features.login.max_failures'; is $c->{account_failures}, 70, 'features.login.max_failures_account'; is $c->{from}{client_failures}, 'config', 'from the config';
    is Hearth::Identity::Security::current(bless({}, 'NoStore'), {})->{min_length}, 10, 'a store that cannot answer: the defaults';
    like exception(sub { Hearth::Identity::Security::parse('client_failures', 2) }), qr/^client_failures is a whole number, 3 to 1000/, 'below 3 refused';
    like exception(sub { Hearth::Identity::Security::parse('min_length', 7) }), qr/^min_length is a whole number, 8 to 128/, 'a minimum below 8 refused';
    like exception(sub { Hearth::Identity::Security::parse('weak_check', 'maybe') }), qr/^weak_check is true or false/, 'a switch is true or false';
    like exception(sub { Hearth::Identity::Security::parse('nonsense', 1) }), qr/^no such setting: nonsense/, 'an unknown name';
    is Hearth::Identity::Security::parse('weak_check', JSON::PP::false), 0, 'a JSON false'; is Hearth::Identity::Security::parse('min_length', 'default'), undef, 'default';
    like exception(sub { Hearth::Identity::Security::prepare($store, {}, { account_failures => 5 }) }), qr/^failed sign-ins per account \(5\) may not be below the per-client number \(10\)/, 'the account below the client: refused';
    like exception(sub { Hearth::Identity::Security::prepare($store, {}, { client_failures => 60 }) }), qr/may not be below the per-client number \(60\)/, '... whichever is moved';
    ok Hearth::Identity::Security::prepare($store, {}, { client_failures => 60, account_failures => 60 }), 'both together: fine';
    my $r = Hearth::Identity::Security::apply($store, {}, Hearth::Identity::Security::prepare($store, {}, { account_failures => 100, weak_check => 'off' }), by => { account_id => $root, email => 'root@example.com' }, via => 'cli');
    is $r->{account_failures}, 100, 'set'; is $r->{weak_check}, 0, 'off'; is $r->{from}{account_failures}, 'realm', 'from the realm'; ok $r->{custom}, 'custom'; is $r->{updated_by}, 'root@example.com', 'by whom';
    my ($e) = $events->('signin_account_failures');
    is_deeply JSON::PP->new->decode($e), { name => 'signin_account_failures', from => 50, to => 100, via => 'cli', by => 'root@example.com' }, 'audited from and to';
    is Hearth::Identity::Admin::event_words('settings.changed', JSON::PP->new->decode($e)), 'sign-in security: failed sign-ins per account set to 100 (was 50) (by root@example.com)', 'in words';
    my ($w) = $events->('password_weak_check');
    is Hearth::Identity::Admin::event_words('settings.changed', JSON::PP->new->decode($w)), 'sign-in security: easy passwords refused set to off (was on) (by root@example.com)', 'a switch in words';
    $r = Hearth::Identity::Security::apply($store, { features => { login => { max_failures_account => 70 } } }, { account_failures => undef, weak_check => undef }, via => 'cli');
    is $r->{account_failures}, 70, 'default: back to the config file'; is $r->{from}{account_failures}, 'config', '... from it'; is $r->{weak_check}, 1, 'and the switch to its default';
    my $j = Hearth::Identity::Security::json(Hearth::Identity::Security::current($store, {}));
    ok JSON::PP::is_bool($j->{weak_check}) && JSON::PP::is_bool($j->{session_ids_hashed}), 'the JSON\'s switches are booleans';
    is $j->{bounds}{min_length}{min}, 8, 'with their bounds';
}

# ---- what they change at the doors ------------------------------------------------------------------------------------------
my $cfg = { base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, mail => { domains => [] } } };
my $login = sub {
    my $t = Test::Mojo->new('Hearth::Login::App');
    $t->app->hearth($cfg); $t->app->store($store); $t->ua->max_redirects(0);
    $t->app->mailer(Hearth::Mailer->new(from => 'noreply@example.com', transport => sub (@) { 1 }));
    return $t;
};
my %origin = (Origin => 'http://login.example.com');
my $set = sub (%v) { Hearth::Identity::Security::apply($store, {}, Hearth::Identity::Security::prepare($store, {}, \%v), via => 'cli') };
{
    my $t = $login->();
    # the throttle's numbers and windows
    $set->(client_failures => 3, account_failures => 4, client_minutes => 5, account_minutes => 30);
    $store->login_failed('ann@example.com', '203.0.113.1') for 1 .. 3;
    $t->post_ok('/login' => { 'X-Forwarded-For' => '203.0.113.1' } => form => { email => 'ann@example.com', password => $pw })->status_is(429, 'three from one client: refused')->header_is('Retry-After' => 300, 'the client\'s window');
    $t->post_ok('/login' => { 'X-Forwarded-For' => '192.0.2.1' } => form => { email => 'ann@example.com', password => $pw })->status_is(302, 'elsewhere: in (3 of 4 for the account)');
    $t->ua->cookie_jar->empty;
    $store->login_failed('ann@example.com', '203.0.113.2');
    $t->post_ok('/login' => { 'X-Forwarded-For' => '192.0.2.1' } => form => { email => 'ann@example.com', password => $pw })->status_is(429, 'at four for the account: refused')->header_is('Retry-After' => 1800, 'the account\'s window')
      ->text_like('.error' => qr/Wait 30 minutes/);
    $dbh->do("UPDATE identity.audit SET at = now() - interval '10 minutes' WHERE event = 'login.failed'");
    $t->post_ok('/login' => { 'X-Forwarded-For' => '203.0.113.1' } => form => { email => 'root@example.com', password => $pw })->status_is(302, 'ten minutes on, the client\'s 5-minute window is over');
    $t->ua->cookie_jar->empty;
    $t->post_ok('/login' => { 'X-Forwarded-For' => '192.0.2.1' } => form => { email => 'ann@example.com', password => $pw })->status_is(429, '... the account\'s 30 minutes are not');
    $dbh->do("DELETE FROM identity.audit WHERE event IN ('login.failed', 'login.throttled')");
    Hearth::Identity::Security::apply($store, {}, { map { $_ => undef } qw(client_failures account_failures client_minutes account_minutes) }, via => 'cli');
    # the shortest password and the easy-password check
    $set->(min_length => 14);
    my $raw = $store->create_token($ann, 'reset', 2);
    $t->get_ok("/reset/$raw")->element_exists('input[name=password][minlength="14"]', 'the form says the minimum')->content_like(qr/\(14 characters or more\)/);
    $t->post_ok("/reset/$raw" => \%origin => form => { password => 'Quiet harbour', password2 => 'Quiet harbour' })->status_is(400)->text_like('.error' => qr/^The password must be at least 14 characters\.$/, 'thirteen: refused');
    $set->(min_length => 'default', weak_check => 'off');
    $t->post_ok("/reset/$raw" => \%origin => form => { password => 'password1234', password2 => 'password1234' })->status_is(302, 'the easy-password check off: a common one goes through');
    $set->(weak_check => 'default');
    $raw = $store->create_token($ann, 'reset', 2);
    $t->post_ok("/reset/$raw" => \%origin => form => { password => 'password1234', password2 => 'password1234' })->status_is(400, '... on again: refused')->text_like('.error' => qr/too easy to guess/);
    $store->set_password($ann, Hearth::Identity::Password::hash($pw));
    # what a reset revokes
    my $tok = $store->create_personal_token($ann, name => 'laptop', scope => 'write', days => 30);
    my $br = $store->trust_browser($ann, client => '192.0.2.1', user_agent => 'test');
    $set->(reset_revokes_tokens => 'off');
    $t->get_ok("/reset/" . ($raw = $store->create_token($ann, 'reset', 2)))->content_unlike(qr/every personal API token/, 'the page does not promise the tokens')->content_like(qr/every trusted browser/);
    $t->post_ok("/reset/$raw" => \%origin => form => { password => 'Quiet harbour lantern 7', password2 => 'Quiet harbour lantern 7' })->status_is(302);
    ok $store->api_token_resolve($tok), 'tokens off: the personal token survives the reset';
    ok !$store->trusted_browser($br, $ann), 'browsers on: the browser is forgotten';
    $set->(reset_revokes_tokens => 'default');
    $store->set_password($ann, Hearth::Identity::Password::hash($pw));
    # the password change's default
    $t->post_ok('/login' => form => { email => 'ann@example.com', password => $pw, next => '/account' })->status_is(302);
    $t->get_ok('/account')->element_exists_not('input[name=revoke_all][checked]', 'off by default');
    $set->(revoke_all_default => 'on');
    $t->get_ok('/account')->element_exists('input[name=revoke_all][checked]', 'on: the box comes ticked');
    $set->(revoke_all_default => 'default');
    $store->revoke_access($ann, keep => '');
}

# ---- the API: security-settings / set-security-settings ---------------------------------------------------------------------
my $e = $store->enrol_totp($root);
$store->confirm_totp($root, Hearth::Identity::TOTP::code($e->{secret}, time - 90), time => time - 90) or BAIL_OUT('the factor was not confirmed');
my $code_at = sub ($off) { Hearth::Identity::TOTP::code($e->{secret}, time + $off) };
{
    my $api = Test::Mojo->new('Hearth::API::App');
    $api->app->hearth({ base_domain => 'example.com', features => { api => {}, login => { admin_second_factor => JSON::PP::false }, identity => {}, web => {} } });
    $api->app->identity($store);
    my $adm = $store->api_session({ account_id => $root }, ip => '192.0.2.4', ua => 'test', proved => 1);
    my $tok = $store->admin_step_up($root, $store->api_token_resolve($adm->{token})->{session_id})->{token};
    my %H = (Authorization => "Bearer $tok");
    $api->get_ok('/api/v1/admin/settings/security' => \%H)->status_is(200)->json_is('/client_failures' => 10)->json_is('/account_failures' => 50)->json_is('/weak_check' => JSON::PP::true)
        ->json_is('/session_ids_hashed' => JSON::PP::false)->json_is('/from/min_length' => 'default')->json_is('/bounds/min_length/min' => 8);
    my $user = $store->api_session({ account_id => $ann }, ip => '192.0.2.5', ua => 'test');
    $api->get_ok('/api/v1/admin/settings/security' => { Authorization => "Bearer $user->{token}" })->status_is(403, 'not for a plain account');
    $api->put_ok('/api/v1/admin/settings/security' => \%H => json => { min_length => 12 })->status_is(400)->json_is('/reason' => 'missing', 'no code');
    $api->put_ok('/api/v1/admin/settings/security' => \%H => json => { min_length => 7, code => '000000' })->status_is(400)->json_like('/error' => qr/min_length is a whole number, 8 to 128/, 'a bad value: refused before the code is looked at');
    $api->put_ok('/api/v1/admin/settings/security' => \%H => json => { account_failures => 5, code => '000000' })->status_is(400)->json_like('/error' => qr/may not be below the per-client number/);
    $api->put_ok('/api/v1/admin/settings/security' => \%H => json => { session_ids_hashed => JSON::PP::true, code => '000000' })->status_is(400)->json_like('/error' => qr/sessions hash/);
    $api->put_ok('/api/v1/admin/settings/security' => \%H => json => { nonsense => 1, code => '000000' })->status_is(400)->json_like('/error' => qr/no such setting: nonsense/);
    $api->put_ok('/api/v1/admin/settings/security' => \%H => json => { min_length => 12, code => '000000' })->status_is(403)->json_is('/reason' => 'wrong');
    $api->put_ok('/api/v1/admin/settings/security' => \%H => json => { min_length => 12, account_failures => 100, reset_revokes_apps => JSON::PP::false, code => $code_at->(-30) })->status_is(200)
        ->json_is('/min_length' => 12)->json_is('/account_failures' => 100)->json_is('/reset_revokes_apps' => JSON::PP::false)->json_is('/from/min_length' => 'realm')
        ->json_is('/said' => 'Saved: failed sign-ins per account 50 -> 100, the shortest password 10 -> 12, a reset disconnects apps on -> off.');
    my ($c) = $dbh->selectrow_array(q{SELECT details->>'purpose' FROM identity.audit WHERE event = 'step_up.confirmed' ORDER BY audit_id DESC LIMIT 1});
    is $c, 'settings.security', 'the step-up audited with its purpose';
    # the API's own password doors follow the minimum
    $api->post_ok('/api/v1/auth/password' => { Authorization => "Bearer $user->{token}" } => json => { current => $pw, new => 'Quiet harbo' })->status_is(400)->json_is('/error' => 'the new password must be at least 12 characters');
    $api->put_ok('/api/v1/admin/settings/security' => \%H => json => { min_length => 'default', account_failures => undef, reset_revokes_apps => 'default', code => $code_at->(0) })->status_is(200)
        ->json_is('/min_length' => 10)->json_is('/from/min_length' => 'default')->json_is('/custom' => JSON::PP::false);
}

# ---- the admin page: Settings -> Sign-in security ------------------------------------------------------------------------------
{
    my $t = $login->();
    # a trusted browser of root's stands in for the factor at the sign-in (a code is good once: the change needs the next one)
    my $br = $store->trust_browser($root, client => '127.0.0.1', user_agent => 'test');
    $t->ua->cookie_jar->add(Mojo::Cookie::Response->new(name => 'hearth_browser', value => $br, domain => 'localhost', path => '/'));
    $t->post_ok('/login' => { Cookie => "hearth_browser=$br" } => form => { email => 'root@example.com', password => $pw, next => '/admin/settings' })->status_is(302)->header_is(Location => '/admin/settings');
    $t->get_ok('/admin/settings')->status_is(200)->element_exists('section#security form[action="/admin/settings/security"] input[name=client_failures][value="10"]')
      ->element_exists('section#security select[name=weak_check] option[value=on][selected]')->content_like(qr/Session ids stored hashed: <strong>no<\/strong>/);
    $t->post_ok('/admin/settings/security' => \%origin => form => { client_failures => 10, account_failures => 2, code => '000000' })->status_is(400)->text_like('.error' => qr/Account_failures is a whole number, 3 to 100000/i);
    $t->post_ok('/admin/settings/security' => \%origin => form => { client_failures => 10, account_failures => 50, weak_check => 'on' })->status_is(200)->text_like('.notice' => qr/Nothing changed/, 'the same values: nothing to write, no code asked');
    $t->post_ok('/admin/settings/security' => \%origin => form => { client_failures => 12, account_failures => 50, weak_check => 'on', code => '000000' })->status_is(403)->text_like('.error' => qr/needs a fresh code: That code is not right/);
    $t->post_ok('/admin/settings/security' => \%origin => form => { client_failures => 12, account_failures => 50, weak_check => 'on', code => $code_at->(30) })->status_is(302)->header_is(Location => '/admin/settings#security');
    $t->get_ok('/admin/settings')->text_like('.notice' => qr/^Saved: failed sign-ins per client address 10 -> 12\.$/)->element_exists('input[name=client_failures][value="12"]');
    is Hearth::Identity::Security::current($store, {})->{from}{weak_check}, 'default', 'an unchanged field stays the default';
}

# ---- hearth account security (root: no code) ---------------------------------------------------------------------------------
{
    my $d = tempdir(CLEANUP => 1);
    mkdir "$d/$_" for qw(config.d features etc);
    spew_atomic("$d/features/identity.yml", slurp("$FindBin::Bin/../features/identity.yml"));
    spew_atomic("$d/hearth.conf", "base_domain: example.com\ninclude: $d/config.d/\n");
    spew_atomic("$d/config.d/identity.yml", "features:\n  identity:\n    enabled: true\n");
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
    local $ENV{HEARTH_CONF} = "$d/hearth.conf"; local $ENV{HEARTH_FEATURES_DIR} = "$d/features"; local $ENV{HEARTH_STATE} = "$d/state.yml";
    local $ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; local $ENV{HEARTH_PROC} = "$d/noproc"; local $ENV{HEARTH_LOCK} = "$d/lock"; local $ENV{HEARTH_NO_ROOT_CHECK} = 1;
    local $ENV{SUDO_USER} = 'tester';
    require Hearth::CLI;
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    local *Hearth::CLI::module = sub ($self, $name) { my $m = $orig->($self, $name); $m->{dbh} = $dbh if $m->isa('Hearth::Identity'); $m };
    my $run = sub (@argv) {
        my ($out, $err) = ('', '');
        open my $o, '>', \$out; open my $e, '>', \$err;
        my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = eval { Hearth::CLI->run(@argv) } // do { $err .= $@; 1 } }
        return ($rc, $out, $err);
    };
    my ($rc, $out, $err) = $run->('account', 'security');
    is $rc, 0, 'shown' or diag $err;
    like $out, qr/^identity: sign-in refused after 12 failures from one client address in 15 minutes$/m, 'the client\'s number (set on the page)';
    like $out, qr/^identity:   and after 50 failures for one account from every client in 15 minutes \(the default\)$/m, 'the account\'s';
    like $out, qr/^identity: session ids stored hashed: no/m, 'and the hashing';
    ($rc, $out, $err) = $run->('account', 'security', '--set', 'account_failures=200', '--set', 'reset_revokes_browsers=off', '--default', 'client_failures');
    is $rc, 0, 'set' or diag $err;
    like $out, qr/after 10 failures from one client address in 15 minutes \(the default\)/, 'the client back to the default';
    like $out, qr/after 200 failures for one account/, 'the account at 200'; like $out, qr/trusted browsers no/, 'the browsers off';
    my ($e2) = reverse $events->('reset_revokes_browsers');
    is JSON::PP->new->decode($e2)->{by}, 'tester (hearth account)', 'audited as the operator';
    ($rc, $out, $err) = $run->('account', 'security', '--set', 'account_failures=2');
    is $rc, 1, 'a value out of bounds: refused'; like $err, qr/account_failures is a whole number, 3 to 100000/;
    ($rc, $out, $err) = $run->('account', 'security', '--set', 'session_ids_hashed=1');
    is $rc, 1, 'the hashing is not set here'; like $err, qr/sudo hearth account sessions hash/;
    ($rc, $out, $err) = $run->('account', 'security', '--json');
    my $j = JSON::PP->new->decode($out);
    is $j->{account_failures}, 200, '--json'; ok JSON::PP::is_bool($j->{reset_revokes_browsers}) && !$j->{reset_revokes_browsers}, 'a boolean';
}

$pg->{stop}->();
done_testing;
