# The login service (Hearth::Login::App under Test::Mojo with a fake store) and
# its CLI module (prepare: group/user/permissions; reconcile: restart an old
# daemon; http_sites).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic);
use Hearth::Identity::Password;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;   # as hearth-login.service runs it: the client address comes from nginx's X-Forwarded-For
require Hearth::Login::App;
require Hearth::Login;

{
    package FakeStore;
    sub new { my $h = Hearth::Identity::Password::hash('open sesame');
              bless { accounts => { 1 => { account_id => 1, email => 'ann@home.test', display_name => 'Ann', status => 'active', roles => 'admin,user', hash => $h },
                                    2 => { account_id => 2, email => 'off@home.test', display_name => 'Off', status => 'disabled', roles => '', hash => $h } },
                      sessions => {}, audit => [] }, shift }
    sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a }
    sub password_hash ($self, $id) { return $self->{accounts}{$id}{hash} }
    sub create_session ($self, %s) { $self->{sessions}{ $s{session_id} } = { %s, expires_at => '2027-01-01 00:00:00+00', created_at => 'now', last_seen_at => 'now' }; push @{ $self->{audit} }, "login.ok:$s{account_id}"; 1 }
    sub session ($self, $id) { my $s = $self->{sessions}{$id} or return undef; my $a = $self->{accounts}{ $s->{account_id} }; return undef unless $a->{status} eq 'active';
                               return { %$s, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, roles => $a->{roles} } }
    sub touch_session ($self, $id) { $self->{touched}{$id}++; 1 }
    sub delete_session ($self, $id) { return 0 unless delete $self->{sessions}{$id}; push @{ $self->{audit} }, 'logout'; 1 }
    sub login_failed ($self, $email, $client) { push @{ $self->{audit} }, "login.failed:$email"; push @{ $self->{failures} }, [ lc $email, $client ]; 1 }
    sub recent_failures ($self, $email, $client, $minutes = 15) { return scalar grep { $_->[0] eq lc $email || $_->[1] eq ($client // '') } @{ $self->{failures} // [] } }
    sub login_throttled ($self, $email, $client) { push @{ $self->{audit} }, "login.throttled:$email"; 1 }
    sub count_sessions ($self) { return scalar keys %{ $self->{sessions} } }
    sub set_password ($self, $id, $hash) { $self->{accounts}{$id}{hash} = $hash; push @{ $self->{audit} }, "password.set:$id"; 1 }
    sub list ($self, %o) { return [ map { { %$_ } } sort { $a->{email} cmp $b->{email} } grep { $o{all} || $_->{status} ne 'deleted' } values %{ $self->{accounts} } ] }
    sub known_roles ($self) { return ({ role => 'admin', description => 'may administer' }, { role => 'user', description => 'ordinary' }) }
    sub create ($self, %a) { die "duplicate key value violates unique constraint\n" if $self->find($a{email}); my $id = 1 + (sort { $b <=> $a } keys %{ $self->{accounts} })[0];
                             $self->{accounts}{$id} = { account_id => $id, email => $a{email}, display_name => $a{display_name}, status => 'active', roles => join(',', sort @{ $a{roles} // [] }), hash => $a{secret_hash}, created_at => '2026-12-07 00:00:00+00' }; push @{ $self->{audit} }, "account.created:$a{email}"; return $id }
    sub set_status ($self, $id, $status) { $self->{accounts}{$id}{status} = $status; delete $self->{sessions}{$_} for grep { $self->{sessions}{$_}{account_id} == $id } keys %{ $self->{sessions} }; push @{ $self->{audit} }, "account.$status:$id"; 1 }
    sub grant ($self, $id, $role) { my %r = map { $_ => 1 } split /,/, $self->{accounts}{$id}{roles}; $r{$role} = 1; $self->{accounts}{$id}{roles} = join(',', sort keys %r); 1 }
    sub revoke ($self, $id, $role) { $self->{accounts}{$id}{roles} = join(',', sort grep { $_ ne $role } split /,/, $self->{accounts}{$id}{roles}); 1 }
    sub sessions_of ($self, $id) { return map { { %$_ } } sort { $a->{session_id} cmp $b->{session_id} } grep { $_->{account_id} == $id } values %{ $self->{sessions} } }
    sub delete_other_sessions ($self, $id, $keep) { my @gone = grep { $self->{sessions}{$_}{account_id} == $id && $_ ne $keep } keys %{ $self->{sessions} }; delete $self->{sessions}{$_} for @gone; return scalar @gone }
    sub aliases_of ($self, $id) { return map { { %$_ } } sort { $a->{address} cmp $b->{address} } grep { $_->{account_id} == $id } values %{ $self->{aliases} // {} } }
    sub find_alias ($self, $address) { my $a = $self->{aliases}{ lc $address } or return undef; return { %$a, email => $self->{accounts}{ $a->{account_id} }{email} } }
    sub add_alias ($self, $id, $address, $forward_to = undef) { die "duplicate key value\n" if $self->{aliases}{ lc $address }; $self->{aliases}{ lc $address } = { alias_id => ++$self->{next_alias}, address => $address, account_id => $id, forward_to => $forward_to, created_at => 'now' }; push @{ $self->{audit} }, "alias.added:$address"; return $self->{next_alias} }
    sub remove_alias ($self, $address) { return 0 unless delete $self->{aliases}{ lc $address }; push @{ $self->{audit} }, "alias.removed:$address"; 1 }
    sub set_alias_enabled ($self, $address, $on) { my $a = $self->{aliases}{ lc $address } or return 0; $a->{enabled} = $on ? 1 : 0; push @{ $self->{audit} }, ($on ? 'alias.enabled' : 'alias.disabled') . ":$address"; 1 }
}

my $store = FakeStore->new;
my $t = Test::Mojo->new('Hearth::Login::App');
$t->app->hearth({ base_domain => 'home.test', features => { login => { session_days => 7 } } });
$t->app->store($store);
$t->ua->max_redirects(0);

$t->get_ok('/healthz')->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/hearthd' => $Hearth::VERSION)->json_is('/db' => 'ok');
$t->get_ok('/')->status_is(302)->header_is(Location => '/login');
$t->get_ok('/login')->status_is(200)->text_like('h1' => qr/Sign in to home\.test/)->element_exists('input[name=email]')->element_exists('input[name=password]');
$t->get_ok('/whoami')->status_is(401)->json_is('/error' => 'not signed in');

$t->post_ok('/login' => form => { email => 'ann@home.test', password => 'wrong' })->status_is(401)->text_like('.error' => qr/do not match/);
is $store->{audit}[-1], 'login.failed:ann@home.test', 'failed login audited';
$t->post_ok('/login' => form => { email => 'off@home.test', password => 'open sesame' })->status_is(401);
is $store->{audit}[-1], 'login.failed:off@home.test', 'disabled account cannot sign in';
$t->post_ok('/login' => form => { email => 'nobody@home.test', password => 'open sesame' })->status_is(401);
$t->post_ok('/login' => form => { email => 'garbage', password => 'x' })->status_is(401);

$t->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame', next => '/apps/wiki' })->status_is(302)->header_is(Location => '/apps/wiki');
my $cookie = $t->tx->res->cookie('hearth_session');
ok $cookie, 'session cookie set';
like $cookie->value, qr/^[A-Za-z0-9]{48}$/, 'random session id';
ok $cookie->httponly, 'HttpOnly'; is $cookie->samesite, 'Lax', 'SameSite=Lax'; ok !$cookie->secure, 'not Secure over plain http (yet)';
ok !$cookie->domain, 'no Domain attribute when the request host is not under base_domain';
is $store->{sessions}{ $cookie->value }{days}, 7, 'session_days from config';
is $store->{sessions}{ $cookie->value }{account_id}, 1, 'session for ann';
my $sid = $cookie->value;

$t->get_ok('/whoami')->status_is(200)->json_is('/email' => 'ann@home.test')->json_is('/roles' => [qw(admin user)])->json_is('/account_id' => 1);
$t->header_is('X-Hearth-Email' => 'ann@home.test')->header_is('X-Hearth-Account' => 1)->header_is('X-Hearth-Roles' => 'admin,user');   # for nginx auth_request
ok $store->{touched}{$sid}, 'session touched';
$t->get_ok('/')->status_is(302)->header_is(Location => '/account');
$t->get_ok('/account')->status_is(200)->text_like('h1' => qr/Your account/)->content_like(qr/ann\@home\.test/)->content_like(qr/No aliases yet/)->content_like(qr/Sessions <small>\(1\)/);
# bearer token, no cookie
my $t2 = Test::Mojo->new('Hearth::Login::App'); $t2->app->hearth($t->app->hearth); $t2->app->store($store); $t2->ua->max_redirects(0);
$t2->get_ok('/whoami' => { Authorization => "Bearer $sid" })->status_is(200)->json_is('/email' => 'ann@home.test');
$t2->get_ok('/whoami' => { Authorization => 'Bearer nope' })->status_is(401);
# next: only home
for my $case ([ 'https://evil.test/x' => '/' ], [ '//evil.test' => '/' ], [ 'http://wiki.home.test/page' => 'http://wiki.home.test/page' ], [ '' => '/' ]) {
    my $t3 = Test::Mojo->new('Hearth::Login::App'); $t3->app->hearth($t->app->hearth); $t3->app->store($store); $t3->ua->max_redirects(0);
    $t3->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame', next => $case->[0] })->status_is(302)->header_is(Location => $case->[1]);
}
# cookie domain when the request is for a host under base_domain
my $t4 = Test::Mojo->new('Hearth::Login::App'); $t4->app->hearth($t->app->hearth); $t4->app->store($store); $t4->ua->max_redirects(0);
$t4->post_ok('/login' => { Host => 'login.home.test', 'X-Forwarded-Proto' => 'https' } => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(302);
my $c4 = $t4->tx->res->cookie('hearth_session');
is $c4->domain, 'home.test', 'cookie shared across base_domain'; ok $c4->secure, 'Secure behind TLS';

# ---- the account page: aliases, sessions, password (POSTs must come from a page of ours)
my %origin = (Origin => 'http://login.home.test');
$t->post_ok('/account/aliases' => \%origin => form => { address => 'Shop' })->status_is(302)->header_is(Location => '/account');
is_deeply [ map { $_->{address} } $store->aliases_of(1) ], ['shop@home.test'], 'a bare name goes under base_domain, lowercased';
$t->get_ok('/account')->status_is(200)->content_like(qr/shop\@home\.test now delivers to your mailbox/)->content_like(qr/Aliases <small>\(1 of 50\)/);
$t->post_ok('/account/aliases' => \%origin => form => { address => 'shop@home.test' })->status_is(400)->text_like('.error' => qr/shop\@home\.test is taken/);
$t->post_ok('/account/aliases' => \%origin => form => { address => 'ann@home.test' })->status_is(400)->text_like('.error' => qr/is taken/);
$t->post_ok('/account/aliases' => \%origin => form => { address => 'x@evil.test' })->status_is(400)->text_like('.error' => qr/only be under home\.test/);
$t->post_ok('/account/aliases' => \%origin => form => { address => 'bad name!' })->status_is(400)->text_like('.error' => qr/looks like name or name\@home\.test/);
$t->post_ok('/account/aliases' => \%origin => form => { address => 'fwd', forward_to => 'nope' })->status_is(400)->text_like('.error' => qr/forwarding address is not an email address/);
$t->post_ok('/account/aliases' => \%origin => form => { address => 'fwd', forward_to => 'Me@Elsewhere.example' })->status_is(302);
is $store->{aliases}{'fwd@home.test'}{forward_to}, 'me@elsewhere.example', 'forwarding alias stored (lowercased)';
$t->get_ok('/account')->content_like(qr/fwd\@home\.test.*forwards to me\@elsewhere\.example/s);
$t->post_ok('/account/aliases/remove' => \%origin => form => { address => 'fwd@home.test' })->status_is(302);
ok !$store->{aliases}{'fwd@home.test'}, 'alias removed';
# pause and resume; a random alias
$t->post_ok('/account/aliases/toggle' => \%origin => form => { address => 'shop@home.test' })->status_is(302);
is $store->{aliases}{'shop@home.test'}{enabled}, 0, 'paused'; is $store->{audit}[-1], 'alias.disabled:shop@home.test', 'audited';
$t->get_ok('/account')->content_like(qr/shop\@home\.test paused: mail to it is refused/)->content_like(qr/<tr class="paused"><td>shop\@home\.test<\/td><td><small>paused<\/small>/)->content_like(qr/>resume</);
$t->post_ok('/account/aliases/toggle' => \%origin => form => { address => 'shop@home.test' })->status_is(302);
is $store->{aliases}{'shop@home.test'}{enabled}, 1, 'resumed'; $t->get_ok('/account')->content_like(qr/shop\@home\.test resumed/);
$t->post_ok('/account/aliases/toggle' => \%origin => form => { address => 'other@home.test' })->status_is(400)->text_like('.error' => qr/not yours/) if $store->{aliases}{'other@home.test'};
$t->post_ok('/account/aliases' => \%origin => form => { random => 1 })->status_is(302);
my ($rand) = grep { /^[a-z]+-[a-z]+-\d\d\@home\.test$/ } keys %{ $store->{aliases} };
ok $rand, "a random alias was made ($rand)"; is $store->{aliases}{$rand}{account_id}, 1, 'for ann'; ok !$store->{aliases}{$rand}{forward_to}, 'to the mailbox';
$t->get_ok('/account')->content_like(qr/\Q$rand\E now delivers to your mailbox/);
delete $store->{aliases}{$rand};
$store->{aliases}{'other@home.test'} = { alias_id => 99, address => 'other@home.test', account_id => 2, forward_to => undef, created_at => 'now' };
$t->post_ok('/account/aliases/remove' => \%origin => form => { address => 'other@home.test' })->status_is(400)->text_like('.error' => qr/not yours/);
ok $store->{aliases}{'other@home.test'}, 'someone else\'s alias stays';
# the mail feature's extra domains count too; a cap on aliases
$t->app->hearth({ base_domain => 'home.test', features => { login => { session_days => 7, max_aliases => 2 }, mail => { domains => ['Other.Example'] } } });
delete $t->app->{$_} for qw(alias_domains max_aliases);
is_deeply $t->app->alias_domains, ['home.test', 'other.example'], 'alias domains: base_domain plus the mail feature\'s';
$t->post_ok('/account/aliases' => \%origin => form => { address => 'sales@other.example' })->status_is(302);
$t->post_ok('/account/aliases' => \%origin => form => { address => 'third' })->status_is(400)->text_like('.error' => qr/already have 2 aliases/);
$t->app->hearth({ base_domain => 'home.test', features => { login => { session_days => 7 } } }); delete $t->app->{$_} for qw(alias_domains max_aliases);
# not from a page of ours: refused
$t->post_ok('/account/aliases' => form => { address => 'x' })->status_is(403)->content_like(qr/did not come from a page of home\.test/);
$t->post_ok('/account/aliases' => { Origin => 'https://evil.test' } => form => { address => 'x' })->status_is(403);
$t->post_ok('/account/aliases' => { Referer => 'https://wiki.home.test/page' } => form => { address => 'viaref' })->status_is(302);
# sessions: a second one, then sign out everywhere else
$store->create_session(session_id => 'z' x 48, account_id => 1, days => 7, client => '203.0.113.9');
my $nsess = scalar $store->sessions_of(1);   # the logins above left several
$t->get_ok('/account')->content_like(qr/Sessions <small>\(\Q$nsess\E\)/)->content_like(qr/another .{1,3} from 203\.0\.113\.9/)->element_exists('form[action="/account/sessions/clear"]');
$t->post_ok('/account/sessions/clear' => \%origin)->status_is(302);
ok !$store->{sessions}{'z' x 48}, 'the other session is gone'; ok $store->{sessions}{$sid}, 'this one stays';
is scalar $store->sessions_of(1), 1, 'only this session is left';
$t->get_ok('/account')->content_like(qr/Signed out of \d+ other sessions?/)->content_like(qr/Sessions <small>\(1\)/);
# password: wrong current, mismatch, too short, then a real change (which signs out the other sessions)
$t->post_ok('/account/password' => \%origin => form => { current => 'wrong', password => 'new sesame pw!', password2 => 'new sesame pw!' })->status_is(400)->text_like('.error' => qr/current password is not right/);
$t->post_ok('/account/password' => \%origin => form => { current => 'open sesame', password => 'new sesame pw!', password2 => 'other' })->status_is(400)->text_like('.error' => qr/two copies/);
$t->post_ok('/account/password' => \%origin => form => { current => 'open sesame', password => 'short', password2 => 'short' })->status_is(400)->text_like('.error' => qr/at least 10 characters/);
$store->create_session(session_id => 'y' x 48, account_id => 1, days => 7, client => 'elsewhere');
$t->post_ok('/account/password' => \%origin => form => { current => 'open sesame', password => 'new sesame pw!', password2 => 'new sesame pw!' })->status_is(302)->header_is(Location => '/account');
ok Hearth::Identity::Password::verify('new sesame pw!', $store->password_hash(1)), 'password changed'; ok !$store->{sessions}{'y' x 48}, 'other sessions signed out'; ok $store->{sessions}{$sid}, 'this one kept';
$t->get_ok('/account')->content_like(qr/Password changed/);
$store->{accounts}{1}{hash} = Hearth::Identity::Password::hash('open sesame');
# not signed in: the account page sends you to the form, and back afterwards
my $t5 = Test::Mojo->new('Hearth::Login::App'); $t5->app->hearth($t->app->hearth); $t5->app->store($store); $t5->ua->max_redirects(0);
$t5->get_ok('/account')->status_is(302)->header_is(Location => '/login?next=%2Faccount');
$t5->post_ok('/account/aliases' => \%origin => form => { address => 'x' })->status_is(302);

# ---- the admin page: ann has the admin role
$t->get_ok('/account')->content_like(qr/<a href="\/admin">Accounts \(admin\)<\/a>/, 'the account page links to it for admins');
$t->get_ok('/admin')->status_is(200)->text_like('h1' => qr/Accounts/)->content_like(qr/ann\@home\.test/)->content_like(qr/off\@home\.test/)->element_exists('form[action="/admin/accounts"]');
$t5->get_ok('/admin')->status_is(302)->header_is(Location => '/login?next=%2Fadmin');
# add an account
$t->post_ok('/admin/accounts' => \%origin => form => { email => 'Bob@Home.test', name => 'Bob', password => 'bobs password 1' })->status_is(302)->header_is(Location => '/admin');
my ($bob) = grep { $_->{email} eq 'bob@home.test' } values %{ $store->{accounts} };
ok $bob, 'bob created, lowercased'; is $bob->{roles}, 'user', 'a plain user'; ok Hearth::Identity::Password::verify('bobs password 1', $bob->{hash}), 'password hashed';
$t->get_ok('/admin')->content_like(qr/bob\@home\.test added\./)->content_like(qr/bob\@home\.test/);
$t->post_ok('/admin/accounts' => \%origin => form => { email => 'bob@home.test', password => 'another pass 12' })->status_is(400)->text_like('.error' => qr/exists already/);
$t->post_ok('/admin/accounts' => \%origin => form => { email => 'nope', password => 'another pass 12' })->status_is(400)->text_like('.error' => qr/not an email address/);
$t->post_ok('/admin/accounts' => \%origin => form => { email => 'c@home.test', password => 'short' })->status_is(400)->text_like('.error' => qr/at least 10 characters/);
$t->post_ok('/admin/accounts' => \%origin => form => { email => 'carol@home.test', password => 'carols password', admin => 1 })->status_is(302);
my ($carol) = grep { $_->{email} eq 'carol@home.test' } values %{ $store->{accounts} }; is $carol->{roles}, 'admin,user', 'admin role on request';
# a plain user cannot see it
my $tb = Test::Mojo->new('Hearth::Login::App'); $tb->app->hearth($t->app->hearth); $tb->app->store($store); $tb->ua->max_redirects(0);
$tb->post_ok('/login' => form => { email => 'bob@home.test', password => 'bobs password 1' })->status_is(302);
$tb->get_ok('/admin')->status_is(403)->content_like(qr/for accounts with the admin role/);
$tb->post_ok('/admin/accounts/status' => \%origin => form => { email => 'ann@home.test', status => 'disabled' })->status_is(403);
$tb->get_ok('/account')->content_unlike(qr/Accounts \(admin\)/, 'no admin link for a plain user');
# disable / enable bob (his session goes), set his password, roles
$t->post_ok('/admin/accounts/status' => \%origin => form => { email => 'bob@home.test', status => 'disabled' })->status_is(302);
is $bob->{status}, 'disabled', 'disabled'; $tb->get_ok('/whoami')->status_is(401);
$t->post_ok('/admin/accounts/status' => \%origin => form => { email => 'bob@home.test', status => 'active' })->status_is(302); is $bob->{status}, 'active', 'enabled again';
$t->post_ok('/admin/accounts/status' => \%origin => form => { email => 'ann@home.test', status => 'disabled' })->status_is(400)->text_like('.error' => qr/cannot disable your own account/);
$t->post_ok('/admin/accounts/status' => \%origin => form => { email => 'bob@home.test', status => 'deleted' })->status_is(400)->text_like('.error' => qr/status must be active or disabled/);
$t->post_ok('/admin/accounts/status' => \%origin => form => { email => 'nobody@home.test', status => 'disabled' })->status_is(400)->text_like('.error' => qr/No such account/);
$store->create_session(session_id => 'b' x 48, account_id => $bob->{account_id}, days => 7, client => 'x');
$t->post_ok('/admin/accounts/password' => \%origin => form => { email => 'bob@home.test', password => 'reset by admin 1' })->status_is(302);
ok Hearth::Identity::Password::verify('reset by admin 1', $bob->{hash}), 'password reset'; ok !$store->{sessions}{'b' x 48}, 'his sessions signed out';
$t->post_ok('/admin/accounts/password' => \%origin => form => { email => 'bob@home.test', password => 'short' })->status_is(400);
$t->post_ok('/admin/accounts/role' => \%origin => form => { email => 'bob@home.test', role => 'admin', action => 'grant' })->status_is(302); is $bob->{roles}, 'admin,user', 'admin granted';
$t->post_ok('/admin/accounts/role' => \%origin => form => { email => 'bob@home.test', role => 'admin', action => 'revoke' })->status_is(302); is $bob->{roles}, 'user', 'admin revoked';
$t->post_ok('/admin/accounts/role' => \%origin => form => { email => 'bob@home.test', role => 'root', action => 'grant' })->status_is(400)->text_like('.error' => qr/Unknown role/);
$t->post_ok('/admin/accounts/role' => \%origin => form => { email => 'ann@home.test', role => 'admin', action => 'revoke' })->status_is(400)->text_like('.error' => qr/cannot take the admin role from your own account/);
$t->post_ok('/admin/accounts' => form => { email => 'd@home.test', password => 'dddddddddddd' })->status_is(403);   # no Origin: not from a page of ours
delete $store->{accounts}{ $_->{account_id} } for grep { $_->{email} =~ /^(bob|carol)@/ } values %{ $store->{accounts} };
# logout
$t->post_ok('/logout')->status_is(302)->header_is(Location => '/login');
ok !exists $store->{sessions}{$sid}, 'session deleted'; is $store->{audit}[-1], 'logout', 'logout audited';
my $gone = $t->tx->res->cookie('hearth_session'); ok $gone && $gone->value eq '' && $gone->expires <= time, 'cookie cleared';
$t->get_ok('/whoami')->status_is(401);
# healthz when the database is down
{ no warnings 'redefine'; local *FakeStore::count_sessions = sub { die "down\n" }; $t->get_ok('/healthz')->status_is(503)->json_is('/db' => 'error') }
# the throttle: ten failures for an address (or from a client) in 15 minutes, then 429 even with the right password
{
    my $t6 = Test::Mojo->new('Hearth::Login::App'); $t6->app->hearth({ base_domain => 'home.test', features => { login => { max_failures => 3 } } }); $t6->app->store($store); $t6->ua->max_redirects(0);
    $store->{failures} = [];
    $t6->post_ok('/login' => form => { email => 'ann@home.test', password => 'wrong' })->status_is(401) for 1 .. 3;
    $t6->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(429)->header_is('Retry-After' => 900)->text_like('.error' => qr/Too many failed sign-ins/);
    is $store->{audit}[-1], 'login.throttled:ann@home.test', 'throttling audited';
    # another address from the same client is throttled too (the fake counts the client)
    $t6->post_ok('/login' => form => { email => 'off@home.test', password => 'x' })->status_is(429);
    # behind nginx the client is whoever X-Forwarded-For names, not nginx itself: another visitor is not throttled
    $t6->post_ok('/login' => { 'X-Forwarded-For' => '203.0.113.77' } => form => { email => 'off@home.test', password => 'x' })->status_is(401);
    is $store->{failures}[-1][1], '203.0.113.77', 'the failure is recorded against the forwarded address';
    # once the failures age out, sign-in works again
    $store->{failures} = [];
    $t6->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame' })->status_is(302);
}

# ---- the CLI-side module
my $d = tempdir(CLEANUP => 1);
mkdir "$d/secrets"; chmod 0700, "$d/secrets"; spew_atomic("$d/secrets/db.password", "pw\n", 0600);
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets";
my (@cmds, %health);
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @cmds, join ' ', @cmd; return (0, '', '') };
my $http = sub ($url) { return $health{res} // { success => 0, status => 599, reason => 'Internal Exception', content => 'Connection refused' } };
require Hearth::Config;
spew_atomic("$d/hearth.conf", "base_domain: home.test\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
my $mod = Hearth::Login->new(cli => $cli, name => 'login', config => $cfg, fcfg => { enabled => 1 }, runner => $runner, http => $http);
$mod->{wait_tries} = 2;   # tests must not wait 10 s for a daemon that is not there
is_deeply [ $mod->http_sites ], [ { name => 'login', host => 'login', proxy => 'http://127.0.0.1:8081' } ], 'brings the login site';
is $mod->status_text, 'not answering', 'status text when down';
like join("\n", @{ $mod->check->{notes} }), qr/needs the database/, 'note without a database';
SKIP: {
    skip 'the hearth group exists on this machine', 3 if getgrnam('hearth');
    my @ch = $mod->prepare;
    like "@ch", qr/created group hearth/, 'prepare creates the group'; like "@ch", qr/created user hearth-login/, 'and the user';
    like "@cmds", qr/groupadd --system hearth.*useradd --system --gid hearth .* hearth-login/, 'via groupadd/useradd';
}
$health{res} = { success => 1, status => 200, reason => 'OK', content => '{"ok":true,"hearthd":"0.0.1","db":"ok"}' };
@cmds = ();
like join(' ', $mod->reconcile), qr/restarted hearth-login \(ran 0\.0\.1, now \Q$Hearth::VERSION\E\)/, 'an old daemon is restarted (and answers again)';
like "@cmds", qr/systemctl --no-ask-password restart -- hearth-login\.service/, 'restart command';
$health{res}{content} = qq({"ok":true,"hearthd":"$Hearth::VERSION","db":"ok"});
is_deeply [ $mod->reconcile ], [], 'current daemon left alone';
is $mod->status_text, 'answering on 127.0.0.1:8081', 'status text when up';
is_deeply $mod->check->{problems}, [], 'healthy: no problem';
# the daemon answers 503: it lost its database -> a problem, and reconcile restarts it
$health{res} = { success => 0, status => 503, reason => 'Service Unavailable', content => qq({"ok":false,"hearthd":"$Hearth::VERSION","db":"error"}) };
my $h503 = $mod->health;
ok $h503->{answers} && !$h503->{up} && $h503->{db} eq 'error', 'a 503 answers but is not up'; like $h503->{error}, qr/HTTP 503 Service Unavailable \(db error\)/, 'error text';
like join("\n", @{ $mod->check->{problems} }), qr/answers but its database is error/, 'a problem for doctor';
@cmds = ();
like join(' ', $mod->reconcile), qr/^restarted hearth-login \(its database connection was down \(error\)/, 'reconcile restarts it';
like "@cmds", qr/systemctl --no-ask-password restart -- hearth-login\.service/, 'the restart command';
$health{res} = { success => 1, status => 200, reason => 'OK', content => qq({"ok":true,"hearthd":"$Hearth::VERSION","db":"ok"}) };
# the app re-makes its store when the database handle is dead
{
    package DeadDbh; sub new { bless { alive => 1 }, shift } sub ping ($self) { $self->{alive} }
    package StoreWithDbh; sub new ($class, $dbh) { bless { dbh => $dbh }, $class } sub dbh ($self) { $self->{dbh} }
}
{
    my $app = Hearth::Login::App->new;
    my $dbh = DeadDbh->new; my $s1 = StoreWithDbh->new($dbh);
    $app->store($s1);
    is $app->store, $s1, 'a live handle: the same store';
    $dbh->{alive} = 0;
    no warnings 'redefine';
    my $made = 0;
    local *Hearth::DB::Client::connect = sub { $made++; DeadDbh->new };
    $app->hearth({ base_domain => 'home.test', database => {} });
    my $s2 = $app->store;
    isnt $s2, $s1, 'a dead handle: a new store'; is $made, 1, 'reconnected once'; is $app->store, $s2, 'and kept while it pings';
}

done_testing;
