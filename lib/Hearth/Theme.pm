package Hearth::Theme;
use v5.36;
use utf8;   # the title separator below is a character, not two bytes
use File::Path qw(make_path remove_tree);
use File::Basename qw(basename);
use Hearth::Util qw(slurp spew_atomic bool);
use Hearth::Realm ();

# The look every Hearth web app shares: one stylesheet, one shell script, the logo, the tab icon
# and the three page parts (head, header with the app launcher and the account menu, footer).
# They live in a SKIN, a directory of those files; the package ships the skin "default" in
# /usr/share/hearth/theme/default/. An installation changes the look in one place, for every app:
#
#   /etc/hearth/theme/default/logo.svg       a file here replaces the stock one of the same name
#   /etc/hearth/theme/<skin>/...             a skin of its own (theme.skin names it); anything it
#                                            leaves out comes from "default"
#   /etc/hearth/theme/landing/...            not a skin: the landing page's files (Hearth::Web), kept
#                                            here so `hearth export | import` carries them with the skin
#   theme:                                   in /etc/hearth/hearth.conf
#     skin: default                          # /etc/hearth/theme/<skin>/ over /usr/share/hearth/theme/<skin>/
#     product: Hearth                        # the name the pages carry (default: base_domain)
#     footer: "Product of ..."               # the footer line (links written out are made clickable)
#     sites:                                 # the launcher's tiles instead of the derived ones
#       - { href: "//drive.example.com/", label: Drive, icon: drive }
#
# `hearth apply` merges the layers into /var/lib/hearth/theme/ (the web feature does it, on every
# node that serves pages), nginx serves that directory at /_theme/ on every site, and the daemons
# read their page parts from it. Nothing is fetched from anywhere else: no web fonts, no CDN.

# the stock skins: the package's /usr/share/hearth/theme; from a checkout, its share/theme
sub stock_dir {
    return $ENV{HEARTH_THEME_STOCK} if defined $ENV{HEARTH_THEME_STOCK};
    my $here = __FILE__ =~ s{/Hearth/Theme\.pm$}{}r;
    my $src = "$here/../share/theme";
    return -d '/usr/share/hearth/theme' ? '/usr/share/hearth/theme' : -d $src ? $src : '/usr/share/hearth/theme';
}
sub etc_dir   { return $ENV{HEARTH_THEME_ETC}   // '/etc/hearth/theme' }
sub built_dir { return $ENV{HEARTH_THEME_DIR}   // '/var/lib/hearth/theme' }
sub web_path  { return '/_theme' }
sub parts     { return qw(head.html.ep header.html.ep footer.html.ep) }
sub assets    { return qw(theme.css shell.js logo.svg favicon.svg) }

sub new ($class, %o) { return bless { cfg => $o{config} // {}, dir => $o{dir}, overview => $o{overview} }, $class }

sub cfg      ($self) { return ref $self->{cfg} eq 'CODE' ? $self->{cfg}->() : $self->{cfg} }

# The apps of the REALM, from the fleet overview the masters keep (docs/fleet.md, "The fleet screen": the realm's
# database, else the file on this node): { feature => 1 } for every feature enabled on any node that answered, or undef
# when this node is in no fleet (no fleet.nodes) or no overview is kept anywhere -- the launcher then shows this node's
# own apps, as a node on its own always did. With one trio per app the drive node offered Drive and Account alone until
# this (the realm's seven apps had to be listed in theme.sites on every node by hand). The overview is read at most every
# SUITE_TTL seconds: a daemon renders the header on every page. `overview => sub ($cfg) { ... }` injects one (tests).
use constant SUITE_TTL => 60;
sub suite_features ($self) {
    my $cfg = $self->cfg;
    my $fl = ref $cfg->{fleet} eq 'HASH' ? $cfg->{fleet}{nodes} : undef;
    return undef unless ref $fl eq 'ARRAY' ? @$fl : defined $fl && length $fl;
    my $c = $self->{suite};
    return $c->{on} if $c && $c->{at} > time - SUITE_TTL;
    my $ov = $self->{overview} ? $self->{overview}->($cfg) : do { require Hearth::Fleet::Overview; eval { Hearth::Fleet::Overview::load(cfg => $cfg) } };
    my $on;
    if (ref $ov eq 'HASH' && ref $ov->{nodes} eq 'ARRAY') {
        $on = {};
        for my $n (grep { ref $_ eq 'HASH' && $_->{reachable} && ref $_->{features} eq 'HASH' } @{ $ov->{nodes} }) {
            $on->{$_} = 1 for grep { ref $n->{features}{$_} eq 'HASH' && ($n->{features}{$_}{state} // 'off') ne 'off' } keys %{ $n->{features} };
        }
    }
    $self->{suite} = { at => time, on => $on };
    return $on;
}
sub settings ($self) { my $t = $self->cfg->{theme}; return ref $t eq 'HASH' ? $t : {} }
sub skin     ($self) { return lc($self->settings->{skin} // 'default') }
sub product  ($self) { return Hearth::Realm::name($self->cfg) }    # realm_name, else theme.product, else the base domain (docs/vault.md "The realm's name")

sub check ($self) {
    my @problems;
    my $skin = $self->skin;
    push @problems, "theme.skin '$skin' is not a name (lower-case letters, digits, dashes)" unless $skin =~ /^[a-z][a-z0-9-]*$/;
    push @problems, "theme.skin 'landing': " . etc_dir() . "/landing holds the landing page's files (docs/web.md), it is not a skin" if $skin eq 'landing';
    push @problems, "theme.skin '$skin': no such skin (" . etc_dir() . "/$skin or " . stock_dir() . "/$skin)" if $skin =~ /^[a-z][a-z0-9-]*$/ && $skin ne 'default' && $skin ne 'landing' && !grep { -d } $self->skin_dirs($skin);
    my $s = $self->settings;
    push @problems, 'theme.sites must be a list of { href, label, icon }' if exists $s->{sites} && (ref $s->{sites} ne 'ARRAY' || grep { ref $_ ne 'HASH' || !defined $_->{href} || !defined $_->{label} } @{ $s->{sites} });
    for my $k (sort keys %$s) { push @problems, "theme: unknown key '$k'" unless $k =~ /^(skin|product|footer|sites)$/ }
    return @problems;
}

# where a skin's files may be, most specific first
sub skin_dirs ($self, $skin) { return (etc_dir() . "/$skin", stock_dir() . "/$skin") }
# the layers of this theme, highest precedence first: the chosen skin's two dirs, then default's
sub layers ($self) {
    my $skin = $self->skin;
    my @l = $self->skin_dirs($skin);
    push @l, $self->skin_dirs('default') if $skin ne 'default';
    return @l;
}
# every file any layer has, with the path that wins: { name => path }
sub resolved ($self) {
    my %r;
    for my $dir (reverse $self->layers) {
        next unless -d $dir;
        opendir(my $dh, $dir) or next;
        for my $f (sort readdir $dh) { next if $f =~ /^\./ || !-f "$dir/$f"; $r{$f} = "$dir/$f" }
    }
    return \%r;
}
# which layer each file comes from, for `hearth web theme`: [ [name, path], ... ]
sub origins ($self) { my $r = $self->resolved; return [ map { [ $_, $r->{$_} ] } sort keys %$r ] }

# merge the layers into the served directory; returns the change made, if any
sub build ($self, %o) {
    my $dir = built_dir();
    my $r = $self->resolved;
    my @missing = grep { !$r->{$_} } ($self->parts, $self->assets);
    die "theme: the skin has no $missing[0] and neither has the stock skin (" . stock_dir() . "/default)\n" if @missing;
    my $same = -d $dir;
    if ($same) {
        opendir(my $dh, $dir) or die "$dir: $!\n";
        my @have = grep { !/^\./ && -f "$dir/$_" } readdir $dh;
        $same = @have == keys %$r && !grep { !$r->{$_} || slurp("$dir/$_") ne slurp($r->{$_}) } @have;
    }
    return () if $same;
    return ("would build the theme (skin " . $self->skin . ") into $dir") if $o{dry_run};
    my $new = "$dir.new";
    remove_tree($new) if -d $new;
    make_path($new, { mode => 0755 });
    spew_atomic("$new/$_", slurp($r->{$_}), 0644) for sort keys %$r;
    my $old = "$dir.old";
    remove_tree($old) if -d $old;
    rename $dir, $old if -d $dir;
    rename $new, $dir or die "rename $new -> $dir: $!\n";
    remove_tree($old) if -d $old;
    return ("built the theme (skin " . $self->skin . "): " . scalar(keys %$r) . " files in $dir");
}

# ---- what the daemons use -----------------------------------------------------------------------

# the directory a page's parts are read from: the built one; before the first apply, the stock skin
sub dir  ($self) { return $self->{dir} // (-d built_dir() ? built_dir() : stock_dir() . '/default') }
sub file ($self, $name) { return $self->dir . "/$name" }
# a part's text, re-read when the file changes (an apply swaps the directory)
sub text ($self, $name) {
    my $p = $self->file($name);
    my $m = (stat $p)[9] // return '';
    my $c = $self->{text}{$name};
    return $c->{text} if $c && $c->{mtime} == $m && $c->{path} eq $p;
    my $t = slurp($p);
    $self->{text}{$name} = { mtime => $m, path => $p, text => $t };
    return $t;
}

# the footer line as HTML: theme.footer with its links made clickable, else the skin's own
sub footer_html ($self) {
    my $f = $self->settings->{footer};
    return undef unless defined $f && length $f;
    my $esc = sub ($t) { $t =~ s/&/&amp;/g; $t =~ s/</&lt;/g; $t =~ s/>/&gt;/g; $t =~ s/"/&quot;/g; $t };
    return join '', map { m{^https?://} ? '<a href="' . $esc->($_) . '">' . $esc->($_) . '</a>' : $esc->($_) } split m{(https?://[^\s<>"]+)}, $f;
}

# the launcher's tiles: the realm's apps -- enabled anywhere in the fleet (suite_features) or in this config
# (scheme-relative, so http and https alike) -- or theme.sites; alphabetical by label
sub sites ($self) {
    my $s = $self->settings->{sites};
    my @l;
    if (ref $s eq 'ARRAY') { @l = map { { href => $_->{href}, label => $_->{label}, icon => $_->{icon} // 'generic' } } grep { ref $_ eq 'HASH' } @$s }
    else {
        my $cfg = $self->cfg;
        my $bd = $cfg->{base_domain} // 'localhost';
        my $f = $cfg->{features};
        $f = {} unless ref $f eq 'HASH';
        my $suite = $self->suite_features // {};
        my $on = sub ($n) { $suite->{$n} || (ref $f->{$n} eq 'HASH' && bool($f->{$n}{enabled})) };
        my $host = sub ($n, $default) { my $h = ref $f->{$n} eq 'HASH' ? $f->{$n}{host} : undef; $h = $default unless defined $h && length $h; lc($h) =~ /\./ ? lc $h : lc($h) . ".$bd" };
        push @l, { href => '//' . $host->('webmail', 'webmail') . '/', label => 'Email', icon => 'mail' } if $on->('webmail');
        push @l, { href => "//drive.$bd/", label => 'Drive', icon => 'drive' } if $on->('drive');
        push @l, { href => "//notes.$bd/", label => 'Notes', icon => 'notes' } if $on->('notes');
        push @l, { href => "//calendar.$bd/app/", label => 'Calendar', icon => 'calendar' } if $on->('calendar');
        push @l, { href => "//contacts.$bd/", label => 'Contacts', icon => 'contacts' } if $on->('contacts');
        push @l, { href => "//search.$bd/", label => 'Search', icon => 'search' } if $on->('search');
        push @l, { href => "//chat.$bd/", label => 'Chat', icon => 'chat' } if $on->('chat');
        push @l, { href => "//account.$bd/", label => 'Account', icon => 'account' } if $on->('login');   # the login's second site (docs/login.md)
    }
    return [ sort { lc($a->{label}) cmp lc($b->{label}) } @l ];
}

# the tiles only an account with the admin role sees, after the apps: the admin page (the login's), the fleet
# screen (the admin page's grid of every node and feature, docs/fleet.md), and the metrics site when the
# metrics feature runs somewhere in the fleet (fleet.metrics names its node, or it is enabled here). Not
# part of theme.sites: an installation's own tile list is about apps, and a plain user must never see
# these. `menu` is the entry's name in the account menu, under its Admin heading.
sub admin_sites ($self) {
    my $bd = $self->cfg->{base_domain} // 'localhost';
    my @l = ({ href => "//login.$bd/admin", label => 'Admin', menu => 'Admin page', icon => 'admin' },
             { href => "//login.$bd/admin/fleet", label => 'Fleet', menu => 'Fleet', icon => 'fleet' });
    push @l, { href => "//metrics.$bd/", label => 'Metrics', menu => 'Metrics', icon => 'metrics' } if $self->metrics_anywhere;
    return \@l;
}
sub metrics_anywhere ($self) {
    my $cfg = $self->cfg;
    return 1 if defined Hearth::Util::metrics_node($cfg);
    my $f = ref $cfg->{features} eq 'HASH' ? $cfg->{features}{metrics} : undef;
    return (ref $f eq 'HASH' && bool($f->{enabled})) ? 1 : 0;
}
# does this roles value (a session row's 'admin,user', or a list) carry the admin role?
sub is_admin ($roles) {
    my @r = ref $roles eq 'ARRAY' ? @$roles : split /,/, ($roles // '');
    return (grep { ($_ // '') =~ /^\s*admin\s*$/ } @r) ? 1 : 0;
}

# the icons: small line drawings in the text colour, inline (24x24 boxes stroked with currentColor). The
# launcher's tiles (account admin calendar chat contacts drive fleet mail metrics notes search; an unknown name gets the generic one) and
# the file types a listing shows (folder file image video audio text document spreadsheet presentation
# archive pdf code: one per type word, lower-cased)
my $FILE = '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/>';
my %ICON = (
    account  => '<circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-6 8-6s8 2 8 6"/>',
    chat     => '<path d="M4 5h16v11H9l-5 4z"/><path d="M8 9h8M8 12h5"/>',   # a speech bubble: the chat app
    calendar => '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
    contacts => '<rect x="5" y="3" width="15" height="18" rx="2"/><path d="M3 8h2M3 12h2M3 16h2"/><circle cx="12.5" cy="10" r="2.5"/><path d="M8.5 17c0-2.2 1.8-3.5 4-3.5s4 1.3 4 3.5"/>',
    drive    => '<path d="M9 4h6l6 10-3 6H6l-3-6z"/><path d="M3 14h18M9 4l-3 10M15 4l3 10"/>',
    mail     => '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>',
    notes    => '<path d="M6 3h9l5 5v13H6z"/><path d="M14 3v6h6M9 13h6M9 17h6"/>',
    search   => '<circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/>',
    admin    => '<path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6z"/><path d="M9 12l2 2 4-4"/>',   # a shield with a tick: the admin page
    metrics  => '<path d="M4 20h16"/><path d="M7 16v-5M12 16V7M17 16v-8"/>',                       # bars rising: the metrics site
    fleet    => '<rect x="3" y="4" width="18" height="5" rx="1"/><rect x="3" y="11" width="18" height="5" rx="1"/><path d="M6 6.5h.01M6 13.5h.01M3 20h18"/>',   # a rack of nodes: the fleet screen
    generic  => '<circle cx="12" cy="12" r="8"/><path d="M4 12h16M12 4c3 3 3 13 0 16M12 4c-3 3-3 13 0 16"/>',
    folder       => '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    file         => $FILE,
    image        => '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="8.5" cy="10" r="1.5"/><path d="M3 17l5-5 4 4 3-3 6 6"/>',
    video        => '<rect x="3" y="6" width="13" height="12" rx="2"/><path d="M16 10l5-3v10l-5-3z"/>',
    audio        => '<path d="M9 18V6l10-2v12"/><circle cx="6.5" cy="18" r="2.5"/><circle cx="16.5" cy="16" r="2.5"/>',
    text         => $FILE . '<path d="M9 13h6M9 16h6M9 19h3"/>',
    document     => $FILE . '<path d="M9 12h6M9 15h6M9 18h4"/>',
    spreadsheet  => '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 10h18M3 15h18M10 4v16"/>',
    presentation => '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M12 16v4M8 20h8"/>',
    archive      => '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M12 3v4M12 9v2M12 13v2M10 17h4"/>',
    pdf          => $FILE . '<path d="M9 13h6M9 17h3"/>',
    code         => '<path d="M8 8l-4 4 4 4M16 8l4 4-4 4M14 5l-4 14"/>',
);
sub icon_names { my @n = sort keys %ICON; return @n }
# icon_svg('drive') is a launcher tile's icon (class launcher__icon, 28px); icon_svg('pdf', size => 18) is a
# file icon for a listing (class "icon icon--pdf", which theme.css colours); class => '...' names the class outright
sub icon_svg ($name = '', %o) {
    $name = lc($name // '');
    my $d = $ICON{$name} // $ICON{generic};
    my $size = $o{size} // 28;
    my $class = $o{class} // ($o{size} ? 'icon icon--' . ($ICON{$name} ? $name : 'generic') : 'launcher__icon');
    return qq{<svg class="$class" viewBox="0 0 24 24" width="$size" height="$size" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">$d</svg>};
}

# ---- the Mojolicious side -------------------------------------------------------------------------
# install($app, config => sub { the loaded hearth config }, login_base => sub ($c) { 'https://login...' },
#         email => sub ($c) { the signed-in address or '' }, roles => sub ($c) { their roles: 'admin,user', or a list },
#         invite => sub ($c) { the invite box's facts: { open, left, opens_in_days, reason } or undef })
# gives the app the helpers its templates use:
#   %= theme_head 'Title'                       the <head> parts (charset, viewport, title, icon, stylesheet)
#   %= theme_header app => 'Drive', links => [{href,label}], settings => '/settings', home => '/'
#                                                (email => ..., roles => ... name the visitor outright; by default both
#                                                come from the app's `current`; the admin tiles need the roles; invite => {...}
#                                                or undef sets the invite box outright, else install's `invite` asks)
#   %= theme_footer
#   theme_base                                   '/_theme'
#   theme_icon('drive')                          a launcher icon; theme_icon('pdf', size => 18) a file icon (class icon icon--pdf)
# and the route GET /_theme/<file> serving the theme's files (nginx serves them in production; the
# route is for a daemon reached directly, as in the tests).
sub install ($app, %o) {
    require Mojo::ByteStream;
    my $theme = Hearth::Theme->new(config => $o{config});
    my $login_base = $o{login_base} // sub ($c) { ($c->req->url->to_abs->scheme // 'http') . '://login.' . ($theme->cfg->{base_domain} // 'localhost') };
    # the signed-in address: the app's `current` helper (helpers are not methods, so no can(): just ask);
    # the roles the same way (a session row carries them as 'admin,user'; an app behind auth_request reads
    # X-Hearth-Roles into its `current`), asked only once somebody is signed in: the sign-in page has no menu
    my $email = $o{email} // sub ($c) { my $s = eval { $c->current }; return ref $s eq 'HASH' ? ($s->{email} // '') : '' };
    my $roles = $o{roles} // sub ($c) { my $s = eval { $c->current }; return ref $s eq 'HASH' ? ($s->{roles} // '') : '' };
    # the invite box (docs/invites.md): sub ($c) { { open, left, opens_in_days, reason } or undef } -- the app asks the realm's
    # database; undef (nobody signed in, no such table yet) shows no box
    my $invite = $o{invite} // sub ($c) { undef };
    $app->helper(theme => sub ($c) { $theme });
    $app->helper(theme_base => sub ($c) { web_path() });
    $app->helper(theme_icon => sub ($c, $name = '', %o) { Mojo::ByteStream->new(icon_svg($name, %o)) });
    $app->helper(theme_head => sub ($c, $title = '') {
        my $t = length $title ? "$title · " . $theme->product : $theme->product;
        return Mojo::ByteStream->new($c->render_to_string(inline => $theme->text('head.html.ep'), theme_title => $t, theme_base => web_path(), theme_product => $theme->product));
    });
    $app->helper(theme_header => sub ($c, %p) {
        my $lb = $login_base->($c);
        my $who = $p{email} // $email->($c);
        # the admin tiles and menu entries: only for a signed-in account with the admin role
        my $admin = length $who ? is_admin($p{roles} // $roles->($c)) : 0;
        # the account page is the login's second site, reached on the same scheme as the login
        my $account = ($lb =~ m{^(https?)://} ? $1 : 'http') . '://account.' . ($theme->cfg->{base_domain} // 'localhost') . '/';
        # the invite box: only for the signed-in account the page is for (a page that names nobody, a sign-in form, shows none)
        my $inv = (length $who && !exists $p{invite}) ? scalar eval { $invite->($c) } : $p{invite};
        $inv = undef unless ref $inv eq 'HASH';
        return Mojo::ByteStream->new($c->render_to_string(inline => $theme->text('header.html.ep'),
            theme_invite => $inv, theme_invite_action => "$lb/invites/send", theme_back => $c->req->url->to_abs->to_string,
            theme_base => web_path(), theme_home => $p{home} // '/', theme_app => $p{app} // '', theme_email => $who,
            theme_links => $p{links} // [], theme_sites => $theme->sites, theme_admin_sites => ($admin ? $theme->admin_sites : []),
            theme_settings_url => $p{settings} // '',
            theme_account_url => $account, theme_signout_url => "$lb/logout", theme_product => $theme->product));
    });
    $app->helper(theme_footer => sub ($c) {
        my $html = $theme->footer_html;
        return Mojo::ByteStream->new($c->render_to_string(inline => $theme->text('footer.html.ep'), theme_base => web_path(), theme_footer => $html, theme_product => $theme->product));
    });
    $app->routes->get(web_path() . '/:file' => [ file => qr/[A-Za-z0-9][A-Za-z0-9_.-]*/ ])->to(cb => sub ($c) {
        my $f = $c->param('file');
        my $p = $theme->file($f);
        return $c->reply->not_found if $f =~ /\.ep$/ || !-f $p;
        $c->res->headers->cache_control('public, max-age=300');
        return $c->reply->file($p);
    });
    return $theme;
}

1;
