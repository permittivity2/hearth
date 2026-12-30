# The security review of 2026-12-30 (tracker 2026-12-30_infra_security-review-triage, triage-a.md): the login's
# where-to-go-next check, an app's token on the account page, the HTTP Basic cache after a password change, the
# address-wide sign-in throttle and a trusted browser, the time an unknown address takes. Hearth::Login::App under
# Test::Mojo with a small fake store.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Identity::Password;
use Time::HiRes ();

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;   # the client address comes from X-Forwarded-For, as behind nginx
require Hearth::Login::App;

{
    package SecFakeStore;
    sub new ($class) {
        my $h = Hearth::Identity::Password::hash('open sesame 1');
        return bless { accounts => { 1 => { account_id => 1, email => 'ann@home.test', display_name => 'Ann', status => 'active', roles => 'user', hash => $h } },
                       sessions => {}, failures => [], api_tokens => {}, browsers => {}, factor => {}, mails => [] }, $class;
    }
    sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a ? { %$a } : undef }
    sub password_hash ($self, $id) { return $self->{accounts}{$id}{hash} }
    sub set_password ($self, $id, $hash) { $self->{accounts}{$id}{hash} = $hash; 1 }
    sub create_session ($self, %s) { $self->{sessions}{ $s{session_id} } = { %s, expires_at => '2027-01-01 00:00:00+00' }; 1 }
    sub session ($self, $id) { my $s = $self->{sessions}{$id} or return undef; my $a = $self->{accounts}{ $s->{account_id} };
                               return { %$s, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, roles => $a->{roles}, recovery_email => $a->{recovery_email} } }
    sub touch_session ($self, $id) { 1 }
    sub delete_other_sessions ($self, $id, $keep) { my @g = grep { $self->{sessions}{$_}{account_id} == $id && $_ ne $keep } keys %{ $self->{sessions} }; delete @{ $self->{sessions} }{@g}; return scalar @g }
    sub api_token_resolve ($self, $raw) { my $t = $self->{api_tokens}{ $raw // '' } or return undef; my $a = $self->{accounts}{ $t->{account_id} };
                                          return { %$t, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, roles => [ split /,/, $a->{roles} ], expires_at => '2027-06-01 00:00:00+00' } }
    sub login_failed ($self, $email, $client) { push @{ $self->{failures} }, [ lc $email, $client ]; 1 }
    sub recent_failures ($self, $email, $client, $m = 15) { return scalar grep { $_->[0] eq lc $email || $_->[1] eq ($client // '') } @{ $self->{failures} } }
    sub recent_failures_from ($self, $client, $m = 15) { return scalar grep { $_->[1] eq ($client // '') } @{ $self->{failures} } }
    sub login_throttled ($self, @) { 1 }
    sub basic_ok ($self, @) { 1 }
    sub roles_of ($self, $id) { return split /,/, $self->{accounts}{$id}{roles} }
    sub recovery_address ($self, $id) { my $r = $self->{accounts}{$id}{recovery_email}; return defined $r ? { address => $r, confirmed => 0 } : undef }
    sub set_recovery_email ($self, $id, $e) { $self->{accounts}{$id}{recovery_email} = (defined $e && length $e) ? lc $e : undef; 1 }
    sub second_factor_of ($self, $id) { return $self->{factor}{$id} }
    sub trusted_browser ($self, $raw, $id) { my $b = $self->{browsers}{ $raw // '' }; return ($b && $b->{account_id} == $id) ? { %$b } : undef }
    sub audit_rows ($self, %o) { return () }
}
{   package SecFakeMailer; sub new ($c) { bless { sent => [] }, $c } sub send ($self, %m) { push @{ $self->{sent} }, { %m }; 1 } }

my $store = SecFakeStore->new;
my $config = { base_domain => 'home.test', features => { login => { session_days => 7, admin_second_factor => JSON::PP::false() } } };
require JSON::PP;
sub fresh () { my $t = Test::Mojo->new('Hearth::Login::App'); $t->app->hearth($config); $t->app->store($store); $t->app->mailer(SecFakeMailer->new) if $t->app->can('mailer'); $t->ua->max_redirects(0); return $t }

# ---- #4: next= only goes home --------------------------------------------------------------------------------
{
    my @away = ('https://evil.test?.home.test', 'https://evil.test#.home.test', 'https://evil.test\\.home.test', 'https://evil.test\\@login.home.test',
                'https://ann.home.test@evil.test', 'https://evil.test%2F.home.test', '/\\evil.test', '/\\/evil.test', "/\t/evil.test", "/\n/evil.test",
                'https:evil.test', 'https:/evil.test', 'https://evil.test:443?.home.test', 'javascript://login.home.test/%0Aalert(1)', 'HTTPS://evil.test?.home.test',
                'https://home.test.evil.test/', 'https://evilhome.test/', '//evil.test', 'https://evil.test/x');
    for my $next (@away) {
        my $t = fresh();
        (my $shown = $next) =~ s/([\t\n])/sprintf('\\x%02x', ord $1)/ge;
        $t->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame 1', next => $next })->status_is(302)->header_is(Location => '/', "next=$shown stays home");
    }
    my @home = ('/account', '/account?x=1#y', 'https://wiki.home.test/page', 'http://wiki.home.test/page?q=1#f', 'https://home.test', 'https://home.test/', 'https://Wiki.Home.Test:8443/x', 'https://notes.home.test?x=1');
    for my $next (@home) {
        my $t = fresh();
        $t->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame 1', next => $next })->status_is(302)->header_is(Location => $next, "next=$next is followed");
    }
    $store->{sessions} = {};
}

# ---- #1: an app's token is refused on the account page -------------------------------------------------------
{
    $store->{api_tokens}{ 'a' x 48 } = { account_id => 1, kind => 'app', scope => 'write', name => 'Some App', session_id => undef, client_id => 'app_x' };
    $store->{api_tokens}{ 'p' x 48 } = { account_id => 1, kind => 'personal', scope => 'write', name => 'laptop', session_id => undef };
    my $t = fresh();
    my %h = (Authorization => 'Bearer ' . ('a' x 48), Origin => 'https://login.home.test');
    $t->post_ok('/account/recovery' => \%h => form => { recovery_email => 'thief@evil.test' })->status_is(403, 'an app\'s token may not set the recovery address on the account page')
      ->json_like('/error' => qr/app's token may not/);
    is $store->{accounts}{1}{recovery_email}, undef, 'and the recovery address is untouched';
    $t->get_ok('/account' => { Authorization => 'Bearer ' . ('a' x 48) })->status_is(403, 'nor read the account page');
    for my $p (qw(/account/password /account/tokens/revoke /account/apps/revoke /account/second-factor/totp /account/sessions/clear /account/ai/agree)) {
        $t->post_ok($p => \%h => form => {})->status_is(403, "an app's token: 403 on $p");
    }
    # a personal write token stays what it was (the person's own credential, as on the API)
    $t->post_ok('/account/recovery' => { Authorization => 'Bearer ' . ('p' x 48), Origin => 'https://login.home.test' } => form => { recovery_email => 'me@elsewhere.test', current => 'open sesame 1' })->status_is(302, 'a personal write token with the current password: as before');
    is $store->{accounts}{1}{recovery_email}, 'me@elsewhere.test', 'set';
    $store->{accounts}{1}{recovery_email} = undef;
    $t->get_ok('/whoami' => { Authorization => 'Bearer ' . ('a' x 48) })->status_is(200, 'the app\'s token still answers whoami');
    $t->get_ok('/auth' => { Authorization => 'Bearer ' . ('a' x 48) })->status_is(200, 'and opens the realm\'s sites through /auth');
}

# ---- #2 (part): a password change ends the HTTP Basic cache ---------------------------------------------------
{
    my $t = fresh();
    my $basic = sub ($pw) { return { Authorization => 'Basic ' . Mojo::Util::b64_encode("ann\@home.test:$pw", '') } };
    $t->get_ok('/auth' => $basic->('open sesame 1'))->status_is(200)->json_is('/via' => 'basic');
    $t->get_ok('/auth' => $basic->('open sesame 1'))->status_is(200, 'twice: from the cache');
    $store->set_password(1, Hearth::Identity::Password::hash('open sesame 2'));     # changed on another node, or by a reset
    $t->get_ok('/auth' => $basic->('open sesame 1'))->status_is(401, 'the old password is refused at once after a change, not ten minutes later');
    $t->get_ok('/auth' => $basic->('open sesame 2'))->status_is(200, 'the new one works');
    $t->get_ok('/auth' => $basic->('open sesame 2'))->status_is(200, 'and is cached');
    $store->{failures} = [];
    $store->set_password(1, Hearth::Identity::Password::hash('open sesame 1'));
}

# ---- #6: the address-wide throttle lets the owner's trusted browser through ----------------------------------
{
    $store->{failures} = [ map { [ 'ann@home.test', "198.51.100.$_" ] } 1 .. 10 ];      # ten guesses from ten other clients
    $store->{factor}{1} = { confirmed => 1 };
    $store->{browsers}{ 'b' x 48 } = { account_id => 1, id => 'brw1' };
    my $t = fresh();
    my %mine = ('X-Forwarded-For' => '203.0.113.9', Cookie => 'hearth_browser=' . ('b' x 48));
    $t->post_ok('/login' => { 'X-Forwarded-For' => '203.0.113.9' } => form => { email => 'ann@home.test', password => 'open sesame 1' })->status_is(429, 'a stranger browser: throttled by the address-wide count');
    $t->post_ok('/login' => \%mine => form => { email => 'ann@home.test', password => 'open sesame 1' })->status_is(302, 'the owner\'s trusted browser passes the address-wide count')
      ->header_is(Location => '/', 'signed in (the trusted browser stands for the factor)');
    $t->post_ok('/login' => \%mine => form => { email => 'ann@home.test', password => 'wrong password' })->status_is(401, 'a wrong password from it is still wrong');
    $store->{accounts}{3} = { account_id => 3, email => 'bob@home.test', display_name => 'Bob', status => 'active', roles => 'user', hash => $store->{accounts}{1}{hash} };
    push @{ $store->{failures} }, map { [ 'bob@home.test', "198.51.100.$_" ] } 1 .. 10;
    $t->post_ok('/login' => \%mine => form => { email => 'bob@home.test', password => 'open sesame 1' })->status_is(429, 'the cookie is bound to its account: it does not carry another address past the count');
    delete $store->{accounts}{3};
    push @{ $store->{failures} }, map { [ 'x@home.test', '203.0.113.9' ] } 1 .. 10;
    $t->post_ok('/login' => \%mine => form => { email => 'ann@home.test', password => 'open sesame 1' })->status_is(429, 'but not once this client itself has guessed too often');
    $t->post_ok('/login' => { 'X-Forwarded-For' => '203.0.113.10', Cookie => 'hearth_browser=' . ('c' x 48) } => form => { email => 'ann@home.test', password => 'open sesame 1' })->status_is(429, 'an unknown browser token: throttled');
    $store->{failures} = []; delete $store->{factor}{1}; $store->{sessions} = {};
}

# ---- #10: an unknown address costs the same password check as a known one ------------------------------------
{
    my $t = fresh();
    my $time = sub ($email) { my $t0 = Time::HiRes::time; $t->post_ok('/login' => form => { email => $email, password => 'not the password' })->status_is(401); return Time::HiRes::time - $t0 };
    my (@known, @unknown);
    for (1 .. 3) { push @known, $time->('ann@home.test'); push @unknown, $time->('nobody@home.test'); $store->{failures} = [] }
    my ($k) = sort { $a <=> $b } @known; my ($u) = sort { $a <=> $b } @unknown;
    cmp_ok $u, '>', $k * 0.5, sprintf('an unknown address is not answered faster (known %.0f ms, unknown %.0f ms)', $k * 1000, $u * 1000);
    ok !Hearth::Identity::Password::check('anything', undef), 'check: no hash, no match';
    ok Hearth::Identity::Password::check('open sesame 1', $store->password_hash(1)), 'check: the right password';
}

done_testing;
