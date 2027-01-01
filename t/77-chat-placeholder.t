# The chat feature's placeholder: the manifest, the module (its site behind the login), the page
# (Hearth::Chat::App under Test::Mojo with a fake identity store) in the realm's look with the Chat
# tile in the launcher, and the tile derived from the feature anywhere in the realm.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic);
use Hearth::Features;
use Hearth::Theme;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
my $d = tempdir(CLEANUP => 1);
$ENV{HEARTH_THEME_DIR} = "$d/no-built-theme";      # the stock skin, whatever this machine has built
require Hearth::Chat::App;
require Hearth::Chat;
require Hearth::Chat::Web;
require Hearth::Config;
require Hearth::CLI;

my $SOON = 'Coming end of Q1 2027 or before';

# ---- the manifest
my $f = Hearth::Features->new(dir => "$FindBin::Bin/../features");
my $m = $f->get('chat');
is $m->{module}, 'Hearth::Chat', 'the module'; is $m->{command}, 'chat', 'hearth chat ...';
is_deeply $m->{requires}, [qw(identity login web)], 'behind the login like every app';
is_deeply $m->{units}, ['hearth-chat.service'], 'one daemon'; is_deeply $m->{ports}, [8089], 'its port';
is_deeply [ map { $_->{site} } $f->metrics_jobs('chat') ], ['chat'], 'its counters through its site';

# ---- the module: the site chat.<base_domain>, behind the login (the web feature derives the nginx site, the DNS name
# and the certificate name from it, as for every app)
spew_atomic("$d/hearth.conf", "base_domain: example.com\ndatabase: { host: 127.0.0.1 }\nfeatures: { chat: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
my $mod = Hearth::Chat->new(cli => $cli, name => 'chat', config => $cfg, fcfg => { enabled => 1 }, runner => sub { (0, '', '') });
is_deeply [ $mod->http_sites ], [ { name => 'chat', host => 'chat', proxy => 'http://127.0.0.1:8089', metrics => 'http://127.0.0.1:8089', auth => 1, balance => 'hash', websocket => ['/api/live'], daemon_headers => Hearth::Chat::Web::safety_headers('example.com') } ], 'the site, behind the login, shared by the edges sticky per client address; the daemon says its safety headers itself';
is_deeply [ sort keys %{ Hearth::Chat::Web::safety_headers('example.com') } ], [qw(Content-Security-Policy Cross-Origin-Opener-Policy Referrer-Policy X-Content-Type-Options)], 'the four: the policy, the opener, the referrer, nosniff (no X-Frame-Options: frame-ancestors says it)';
is_deeply [ map { $_->{balance} } Hearth::Chat->new(cli => $cli, name => 'chat', config => $cfg, fcfg => { enabled => 1, balance => 'least_conn' })->http_sites ], ['least_conn'], 'features.chat.balance moves it';
like join("\n", @{ Hearth::Chat->new(cli => $cli, name => 'chat', config => $cfg, fcfg => { enabled => 1, balance => 'sticky' }, runner => sub { (0, '', '') })->check->{problems} }), qr/balance must be round_robin, hash or least_conn \(got 'sticky'\)/, 'a bad balance is a problem';
is $mod->unit, 'hearth-chat.service'; is $mod->service_user, 'hearth-chat';
is_deeply [ map { $_->{name} } $mod->verbs ], [qw(status url prune reset-status)], 'the two verbs every daemon has, and the clean-up by hand';
my $other = Hearth::Chat->new(cli => $cli, name => 'chat', config => $cfg, fcfg => { enabled => 1, listen => 'http://127.0.0.1:9999' });
is $other->listen, 'http://127.0.0.1:9999', 'features.chat.listen moves it';

# ---- the page
my $ann = { account_id => 1, email => 'ann@example.com', display_name => 'Ann', roles => 'user', status => 'active' };
{
    package FakeIdentity;
    sub new { bless { sessions => { ('a' x 48) => $ann } }, shift }
    sub session ($self, $id) { my $a = $self->{sessions}{$id} or return undef; return { session_id => $id, %$a, expires_at => '2027-01-01' } }
    sub touch_session ($self, $id) { 1 }
    sub api_token_resolve ($self, $raw) { return undef }
    sub count_sessions ($self) { die "db gone\n" if $self->{dead}; return 1 }
}
my $ids = FakeIdentity->new;
sub fresh (%o) {
    my $t = Test::Mojo->new('Hearth::Chat::App');
    $t->app->hearth({ base_domain => 'example.com', features => { chat => { enabled => 1 }, login => { enabled => 1 }, notes => { enabled => 1 } } });
    $t->app->identity($ids);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->cookie('hearth_session=' . $o{as}) if $o{as}; $tx->req->headers->header(Host => 'chat.example.com') });
    return $t;
}
my $t = fresh();
$t->get_ok('/healthz')->status_is(200)->json_is('/hearthd' => $Hearth::VERSION)->json_is('/db' => 'ok');
$ids->{dead} = 1; $t->get_ok('/healthz')->status_is(503, 'no database: 503'); $ids->{dead} = 0;
$t->get_ok('/')->status_is(302)->header_like(Location => qr{^http://login\.example\.com/login\?next=http%3A%2F%2Fchat\.example\.com%2F$}, 'a stranger goes to sign in and comes back');
my $a = fresh(as => 'a' x 48);
$a->get_ok('/')->status_is(200)->header_is('Cache-Control' => 'no-store')
  ->text_like('title' => qr/^Chat .{1,2} example\.com$/, 'the title in the realm\'s form')
  ->text_is('main p.soon' => $SOON, 'the body says exactly when')
  ->element_exists('header.topbar', 'the shared header')->text_is('header .topbar__app' => 'Chat')
  ->element_exists('link[href="/_theme/theme.css"]', 'the skin\'s stylesheet')
  ->element_exists('a.launcher__tile[href="//chat.example.com/"]', 'a Chat tile in the launcher')
  ->text_is('a.launcher__tile[href="//chat.example.com/"] .launcher__label' => 'Chat')
  ->element_exists('a.launcher__tile[href="//chat.example.com/"] svg.launcher__icon', 'with its icon')
  ->element_exists('a.launcher__tile[href="//notes.example.com/"]', 'beside the other apps')
  ->text_is('#hearth-account-menu .menu-email' => 'ann@example.com', 'the account menu names the visitor');
my $body = $a->tx->res->body;
is scalar(() = $body =~ /\Q$SOON\E/g), 1, 'the sentence once';
like $body, qr/\Q@{[ Hearth::Theme::icon_svg('chat') ]}\E/, 'the chat bubble is the tile\'s drawing';

# ---- the icon and the tile, derived like every app's
ok scalar(grep { $_ eq 'chat' } Hearth::Theme::icon_names()), 'a chat icon';
isnt Hearth::Theme::icon_svg('chat'), Hearth::Theme::icon_svg('generic'), 'its own drawing, not the generic one';
my $labels = sub ($c, %o) { [ map { $_->{label} } @{ Hearth::Theme->new(config => $c, %o)->sites } ] };
is_deeply $labels->({ base_domain => 'example.com', features => { login => { enabled => 1 } } }), ['Account'], 'chat off: no tile';
is_deeply $labels->({ base_domain => 'example.com', features => { login => { enabled => 1 }, chat => { enabled => 1 } } }), [ 'Account', 'Chat' ], 'chat on here: a tile';
is_deeply $labels->({ base_domain => 'example.com', fleet => { nodes => ['192.0.2.7'] }, features => { login => { enabled => 1 } } },
                    overview => sub ($c) { { nodes => [ { reachable => 1, features => { chat => { state => 'ok' } } } ] } }), [ 'Account', 'Chat' ], 'chat on another node of the realm: a tile here too';
is_deeply $labels->({ base_domain => 'example.com', fleet => { nodes => ['192.0.2.7'] }, features => { login => { enabled => 1 } } },
                    overview => sub ($c) { { nodes => [ { reachable => 1, features => { chat => { state => 'off' } } } ] } }), ['Account'], 'off everywhere: none';
my ($tile) = grep { $_->{label} eq 'Chat' } @{ Hearth::Theme->new(config => { base_domain => 'example.com', features => { chat => { enabled => 1 } } })->sites };
is_deeply $tile, { href => '//chat.example.com/', label => 'Chat', icon => 'chat' }, 'the tile';

done_testing;
