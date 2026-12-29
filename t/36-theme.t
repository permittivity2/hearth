# The theme: the stock skin's files, the layers (/etc over the package, a skin over default),
# the merge `hearth apply` serves at /_theme/, the launcher's tiles from the config, the footer
# line, and the page parts rendered through the helpers of a small app.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Theme;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
$ENV{HEARTH_THEME_STOCK} = "$root/share/theme"; $ENV{HEARTH_THEME_ETC} = "$d/etc"; $ENV{HEARTH_THEME_DIR} = "$d/built";

# ---- the stock skin
ok -f "$root/share/theme/default/$_", "stock $_" for Hearth::Theme::parts(), Hearth::Theme::assets();
like slurp("$root/share/theme/default/logo.svg"), qr/NEED LOGO/, 'the stock logo says so';
like slurp("$root/share/theme/default/theme.css"), qr/color-scheme: dark/, 'dark by design';
unlike slurp("$root/share/theme/default/theme.css"), qr/googleapis|\@import|url\(http/, 'nothing fetched from outside';

my $cfg = { base_domain => 'home.test', features => { login => { enabled => 1 }, drive => { enabled => 1 }, notes => { enabled => 1 }, calendar => { enabled => 1 }, search => { enabled => 1 }, webmail => { enabled => 1, host => 'mail' } } };
my $t = Hearth::Theme->new(config => $cfg);
is $t->skin, 'default'; is $t->product, 'home.test', 'the product name is base_domain unless set';
is_deeply [ $t->check ], [], 'no problems';
is_deeply [ map { "$_->{label} $_->{href} $_->{icon}" } @{ $t->sites } ],
    [ 'Account //account.home.test/ account', 'Calendar //calendar.home.test/app/ calendar', 'Drive //drive.home.test/ drive', 'Email //mail.home.test/ mail', 'Notes //notes.home.test/ notes', 'Search //search.home.test/ search' ],
    'the launcher: every enabled app, alphabetical, scheme-relative, webmail under its host; Account is the account site';
is_deeply [ map { $_->{label} } @{ Hearth::Theme->new(config => { base_domain => 'home.test', features => { notes => { enabled => 1 }, drive => { enabled => 0 } } })->sites } ], ['Notes'], 'only what is on';
# the admin tiles: the admin page always, the metrics site once the metrics feature runs somewhere (fleet.metrics, or enabled here)
is_deeply [ map { "$_->{label} $_->{href} $_->{icon} $_->{menu}" } @{ $t->admin_sites } ], [ 'Admin //login.home.test/admin admin Admin page', 'Fleet //login.home.test/admin/fleet fleet Fleet' ], 'admin_sites: the admin page and the fleet screen; no metrics anywhere';
is_deeply [ map { "$_->{label} $_->{href}" } @{ Hearth::Theme->new(config => { %$cfg, fleet => { metrics => '203.0.113.9' } })->admin_sites } ], [ 'Admin //login.home.test/admin', 'Fleet //login.home.test/admin/fleet', 'Metrics //metrics.home.test/' ], 'fleet.metrics names a node: the Metrics tile';
is_deeply [ map { $_->{label} } @{ Hearth::Theme->new(config => { %$cfg, features => { %{ $cfg->{features} }, metrics => { enabled => 1 } } })->admin_sites } ], [ 'Admin', 'Fleet', 'Metrics' ], 'the metrics feature enabled here: the Metrics tile';
ok Hearth::Theme::is_admin('admin,user') && Hearth::Theme::is_admin([ 'user', 'admin' ]) && !Hearth::Theme::is_admin('user') && !Hearth::Theme::is_admin('administrator') && !Hearth::Theme::is_admin(undef), 'is_admin: the admin role in a session row or a list, nothing else';
is_deeply $t->origins, [ map { [ $_, "$root/share/theme/default/$_" ] } sort(Hearth::Theme::parts(), Hearth::Theme::assets()) ], 'every file from the stock skin';
is $t->footer_html, undef, 'no footer set: the skin\'s own line';
is Hearth::Theme->new(config => { theme => { footer => 'Made by <Us> - https://us.example/x?y=1 and more' } })->footer_html,
   'Made by &lt;Us&gt; - <a href="https://us.example/x?y=1">https://us.example/x?y=1</a> and more', 'theme.footer: escaped, links made clickable';
like Hearth::Theme::icon_svg('drive'), qr/^<svg class="launcher__icon"/, 'an icon'; is Hearth::Theme::icon_svg('nope'), Hearth::Theme::icon_svg('generic'), 'unknown: the generic one';
# the file-type icons: sized for a listing, classed by type so theme.css colours them, the type word in any case
is_deeply [ grep { !/^(account|admin|calendar|chat|contacts|drive|fleet|mail|metrics|notes|search|generic)$/ } Hearth::Theme::icon_names() ], [qw(archive audio code document file folder image pdf presentation spreadsheet text video)], 'the file-type icons';
like Hearth::Theme::icon_svg('pdf', size => 18), qr/^<svg class="icon icon--pdf" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor"/, 'a file icon: sized, classed by type';
is Hearth::Theme::icon_svg('Folder', size => 18), Hearth::Theme::icon_svg('folder', size => 18), 'the type word in any case';
like Hearth::Theme::icon_svg('nope', size => 18), qr/^<svg class="icon icon--generic"/, 'an unknown type: the generic drawing, classed as such';
like Hearth::Theme::icon_svg('code', class => 'x'), qr/^<svg class="x" viewBox="0 0 24 24" width="28"/, 'the class named outright';
my %drawn; $drawn{ Hearth::Theme::icon_svg($_, size => 18) }++ for Hearth::Theme::icon_names(); is scalar(keys %drawn), scalar(Hearth::Theme::icon_names()), 'every icon its own drawing';
# the stylesheet carries the shared components of docs/theme.md, so no app has to
my $css = slurp("$root/share/theme/default/theme.css");
like $css, qr/^\Q$_\E\b/m, "theme.css has $_" for '.sidenav--tree', '.sidenav__foot', '.sidenav-btn', '.badge', '.tree__root', '.tree__list', '.tree--full', 'html:not(.js) .tree--lazy', '.tree__row', '.tree__toggle', '.tree__name', '.tree__cut', 'details.pop', '.pop__panel', '.pop--right .pop__panel', '.pop__close', 'summary.no-marker', '.table--sticky th', '.icon', '.icon--folder', '.launcher-btn', '.launcher__group', '.menu-group';
like $css, qr/--container-max-width: min\(1600px, 94vw\);/, 'the container takes most of a wide screen';
like $css, qr/\Q$_->[0]\E \{ display: none !important; \}/, "$_->[0] $_->[1]" for [ '.hide-md', 'under 860px' ], [ '.hide-sm', 'under 480px' ], [ '.only-md', 'above 860px' ], [ '.only-sm', 'above 480px' ];
like $css, qr/^svg \{ display: block; max-width: none; \}/m, 'an svg keeps the size its attributes give it';
like $css, qr/\.sidenav-toggle:checked ~ \.app__body \.sidenav--tree \{ display: flex; \}/, 'the tree nav opens from its checkbox on narrow screens';
like $css, qr/\.sidenav:not\(\.sidenav--tree\)::after \{[^}]*position: sticky; right: 0;[^}]*linear-gradient\(to right, transparent/, 'the row nav fades at its right edge on narrow screens: it scrolls';
like $css, qr/\.menu\.launcher__panel \{ position: fixed; left: auto; right: var\(--space-4\)/, 'the launcher panel hangs from the screen edge on narrow screens';
like slurp("$root/share/theme/default/shell.js"), qr/details\.pop\[open\]/, 'shell.js closes the other popovers';
# the launcher's tiles and the menu's entries are plain links: the shell leaves a modified or non-primary click to the browser (a new tab)
like slurp("$root/share/theme/default/shell.js"), qr/if \(e\.button !== 0 \|\| e\.ctrlKey \|\| e\.metaKey \|\| e\.shiftKey \|\| e\.altKey\) return;/, 'shell.js never touches a modified or middle click';
unlike slurp("$root/share/theme/default/header.html.ep"), qr/onclick|launcher__tile[^>]*data-/, 'the tiles carry no click handler of their own';

# ---- the build and the layers
my @ch = $t->build;
like "@ch", qr/^built the theme \(skin default\): 7 files in \Q$d\E\/built$/, 'built' or diag "@ch";
ok -f "$d/built/theme.css" && -f "$d/built/header.html.ep", 'the files are there';
is_deeply [ $t->build ], [], 'nothing to do the second time';
make_path("$d/etc/default"); spew_atomic("$d/etc/default/logo.svg", "<svg>mine</svg>\n");
is_deeply [ $t->build ], ["built the theme (skin default): 7 files in $d/built"], 'a file under /etc/hearth/theme/default replaces the stock one';
is slurp("$d/built/logo.svg"), "<svg>mine</svg>\n", 'the logo is the installation\'s';
is $t->origins->[ (grep { $t->origins->[$_][0] eq 'logo.svg' } 0 .. 6)[0] ][1], "$d/etc/default/logo.svg", 'origins say so';
# a skin of its own: anything it leaves out comes from default (the installation's default files included)
make_path("$d/etc/blue"); spew_atomic("$d/etc/blue/theme.css", ":root{--x:blue}\n"); spew_atomic("$d/etc/blue/extra.css", "/* more */\n");
my $b = Hearth::Theme->new(config => { %$cfg, theme => { skin => 'blue', product => 'Blue Suite', footer => 'Blue - https://blue.example/' } });
is $b->skin, 'blue'; is $b->product, 'Blue Suite';
is_deeply [ $b->check ], [], 'the skin exists';
like "@{[ $b->build ]}", qr/skin blue\): 8 files/, 'built with the skin\'s extra file';
is slurp("$d/built/theme.css"), ":root{--x:blue}\n", 'the skin\'s stylesheet'; is slurp("$d/built/logo.svg"), "<svg>mine</svg>\n", 'the installation\'s default logo still'; ok -f "$d/built/extra.css", 'the extra file served too';
like join("\n", Hearth::Theme->new(config => { theme => { skin => 'Nope!' } })->check), qr/theme\.skin 'nope!' is not a name/, 'a bad skin name';
like join("\n", Hearth::Theme->new(config => { theme => { skin => 'red' } })->check), qr/theme\.skin 'red': no such skin/, 'a missing skin';
make_path("$d/etc/landing"); spew_atomic("$d/etc/landing/index.html", "<h1>landing</h1>\n");
is_deeply [ Hearth::Theme->new(config => { theme => { skin => 'landing' } })->check ], [ "theme.skin 'landing': $d/etc/landing holds the landing page's files (docs/web.md), it is not a skin" ], 'the landing page\'s directory beside the skins is not a skin';
is_deeply [ $t->check ], [], 'and it bothers the default skin not at all';
like join("\n", Hearth::Theme->new(config => { theme => { sites => [ 'x' ], colour => 1 } })->check), qr/theme\.sites must be a list.*\ntheme: unknown key 'colour'/s, 'sites and keys checked';
is_deeply [ map { $_->{label} } @{ Hearth::Theme->new(config => { theme => { sites => [ { href => '//b.example/', label => 'B' }, { href => '//a.example/', label => 'A', icon => 'notes' } ] } })->sites } ], [ 'A', 'B' ], 'theme.sites replaces the derived tiles';
# the realm's apps (gap 12 of the 32-node build: with one trio per app the drive page offered Drive and Account alone): in a
# fleet the launcher lists what is enabled anywhere, from the fleet overview the masters keep -- the realm's database, else the
# file on this node (docs/fleet.md, "The fleet screen"); this node's own apps when no overview is kept, or it is in no fleet
{
    require Hearth::Fleet::Overview;
    local $ENV{HEARTH_FLEET_OVERVIEW} = "$d/fleet-overview.json";
    my $fleet_cfg = { base_domain => 'home.test', fleet => { nodes => ['10.0.0.5', '10.0.0.6'] }, features => { login => { enabled => 1 }, drive => { enabled => 1 } } };
    is_deeply [ map { $_->{label} } @{ Hearth::Theme->new(config => $fleet_cfg)->sites } ], [ 'Account', 'Drive' ], 'in a fleet, no overview kept anywhere yet: this node\'s own apps';
    my $ov = sub (@nodes) { { features => [qw(login drive notes calendar webmail)], generated_at => time - 30, written_by => 'ops', summary => {}, nodes => \@nodes } };
    Hearth::Fleet::Overview::write($ov->(
        { node => '10.0.0.5', reachable => 1, features => { login => { state => 'ok' }, drive => { state => 'ok' }, notes => { state => 'off' } } },
        { node => '10.0.0.6', reachable => 1, features => { notes => { state => 'ok' }, calendar => { state => 'problem' }, webmail => { state => 'down' } } },
        { node => '10.0.0.7', reachable => 0, error => 'no listener on 10.0.0.7:8470', features => { search => { state => 'ok' } } }), "$d/fleet-overview.json");
    my $ft = Hearth::Theme->new(config => $fleet_cfg);
    is_deeply $ft->suite_features, { login => 1, drive => 1, notes => 1, calendar => 1, webmail => 1 }, 'suite_features: every feature on a node that answered (problem and down count: the app exists; an unreachable node\'s cells do not)';
    is_deeply [ map { "$_->{label} $_->{href}" } @{ $ft->sites } ], [ 'Account //account.home.test/', 'Calendar //calendar.home.test/app/', 'Drive //drive.home.test/', 'Email //webmail.home.test/', 'Notes //notes.home.test/' ], 'the launcher: the realm\'s apps, not this node\'s two' or diag explain $ft->sites;
    Hearth::Fleet::Overview::write($ov->({ node => '10.0.0.5', reachable => 1, features => { login => { state => 'ok' } } }), "$d/fleet-overview.json");
    is scalar @{ $ft->sites }, 5, 'the overview is read at most once a minute (a page renders the header on every request)';
    is_deeply [ map { $_->{label} } @{ Hearth::Theme->new(config => $fleet_cfg)->sites } ], [ 'Account', 'Drive' ], 'a fresh reader: the overview as it is now (login only there) plus this node\'s own drive';
    is_deeply [ map { $_->{label} } @{ Hearth::Theme->new(config => { %$fleet_cfg, fleet => {} })->sites } ], [ 'Account', 'Drive' ], 'no fleet.nodes: this node alone, whatever overview lies about';
    is_deeply [ map { $_->{label} } @{ Hearth::Theme->new(config => $fleet_cfg, overview => sub ($c) { { nodes => [ { reachable => 1, features => { search => { state => 'ok' } } } ] } })->sites } ], [ 'Account', 'Drive', 'Search' ], 'overview => sub: an injected one (what a daemon test does)';
    is_deeply [ map { $_->{label} } @{ Hearth::Theme->new(config => { %$fleet_cfg, theme => { sites => [ { href => '//x.example/', label => 'X' } ] } })->sites } ], ['X'], 'theme.sites still replaces everything';
    unlink "$d/fleet-overview.json";
}
is_deeply [ $t->build ], ["built the theme (skin default): 7 files in $d/built"], 'back to default: rebuilt';

# ---- the parts through the helpers of an app
SKIP: {
    skip 'Mojolicious is not installed', 23 unless eval { require Test::Mojo; require Mojolicious; 1 };
    package ThemeTestApp { use Mojo::Base 'Mojolicious', -signatures; sub startup ($self) {
        Hearth::Theme::install($self, config => sub { $main::cfg }, email => sub ($c) { $c->param('as') // '' }, roles => sub ($c) { $c->param('roles') // '' });
        $self->routes->get('/')->to(cb => sub ($c) { $c->render(inline => "<!doctype html><html><head><%= theme_head 'Things' %></head><body><%= theme_header app => 'Things', links => [ { href => '/new', label => 'New thing' } ], settings => '/settings' %><main>hi</main><%= theme_footer %></body></html>") });
        $self->routes->get('/icon')->to(cb => sub ($c) { $c->render(inline => "<%= theme_icon 'pdf', size => 18 %>") });
    } }
    our $cfg = $cfg;
    my $t = Test::Mojo->new(ThemeTestApp->new);
    $t->get_ok('/')->status_is(200)->content_like(qr/<title>Things \x{b7} home.test<\/title>/)->content_like(qr{<link rel="stylesheet" href="/_theme/theme.css">})
      ->content_like(qr{<img class="topbar__logo" src="/_theme/logo.svg" alt="home.test">})->content_like(qr{<span class="topbar__app">Things</span>})
      ->content_like(qr{<a class="btn btn-ghost btn-sm" href="/new">New thing</a>})->content_unlike(qr/hearth-account-menu/, 'nobody signed in: no account menu')
      ->content_like(qr{<footer class="appfoot">Product of Silver Linings, LLC - <a href="https://projects.silverliningsllc.com/">https://projects.silverliningsllc.com/</a></footer>\n<script src="/_theme/shell.js" defer></script>});
    $t->get_ok('/?as=ann@home.test')->content_like(qr{<span class="avatar" aria-hidden="true">A</span>\s*<span class="who">ann\@home.test</span>})
      ->content_like(qr{<a class="launcher__tile" role="menuitem" href="//drive.home.test/"><svg class="launcher__icon".*?</svg><span class="launcher__label">Drive</span></a>}s)
      ->content_like(qr{<a class="menu-item" role="menuitem" href="/settings">Settings</a>.*<a class="menu-item" role="menuitem" href="http://account.home.test/">Manage your account</a>.*<form method="post" action="http://login.home.test/logout">}s)
      ->content_unlike(qr{launcher__group|menu-group|login\.home\.test/admin}, 'a plain user: nothing admin-like');
    # an admin: the Admin tile (and the Metrics tile once metrics runs somewhere) after the apps, and the same entries in the account menu
    $t->get_ok('/?as=ann@home.test&roles=admin,user')->status_is(200)
      ->content_like(qr{</div>\s*<div class="launcher__group">Admin</div>\s*<div class="launcher__grid launcher__grid--admin">\s*<a class="launcher__tile" role="menuitem" href="//login.home.test/admin"><svg class="launcher__icon".*?</svg><span class="launcher__label">Admin</span></a>\s*<a class="launcher__tile" role="menuitem" href="//login.home.test/admin/fleet"><svg class="launcher__icon".*?</svg><span class="launcher__label">Fleet</span></a>\s*</div>}s, 'the Admin and Fleet tiles, anchors, under their own caption')
      ->content_unlike(qr{metrics\.home\.test}, 'no Metrics tile: no metrics anywhere')
      ->content_like(qr{Manage your account</a>\s*<div class="menu-sep"></div>\s*<div class="menu-group">Admin</div>\s*<a class="menu-item" role="menuitem" href="//login.home.test/admin">Admin page</a>\s*<a class="menu-item" role="menuitem" href="//login.home.test/admin/fleet">Fleet</a>\s*<div class="menu-sep"></div>\s*<form}s, 'the account menu: an Admin heading with the admin page and the fleet screen')
      ->content_unlike(qr{onclick}, 'no click handler on anything');
    { local $main::cfg = { %$cfg, fleet => { metrics => '203.0.113.9' } };
      $t->get_ok('/?as=ann@home.test&roles=admin')->status_is(200)->element_exists('a.launcher__tile[href="//metrics.home.test/"]', 'the Metrics tile once fleet.metrics is set')->element_exists('a.menu-item[href="//metrics.home.test/"]', 'and its menu entry');
      $t->get_ok('/?as=bob@home.test&roles=user')->status_is(200)->element_exists_not('a.launcher__tile[href="//metrics.home.test/"]')->element_exists_not('a.launcher__tile[href="//login.home.test/admin"]', 'a plain user sees neither')->element_exists_not('.menu-group'); }
    $t->get_ok('/_theme/theme.css')->status_is(200)->header_like('Content-Type', qr{text/css})->header_is('Cache-Control', 'public, max-age=300');
    $t->get_ok('/_theme/header.html.ep')->status_is(404, 'the templates are not served');
    $t->get_ok('/_theme/nope.css')->status_is(404);
    $t->get_ok('/icon')->content_like(qr{^<svg class="icon icon--pdf" viewBox="0 0 24 24" width="18" height="18"}, 'theme_icon takes the size');
}

done_testing;
