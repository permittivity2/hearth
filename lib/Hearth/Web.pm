package Hearth::Web;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path remove_tree);
use File::Basename qw(dirname);
use POSIX ();
use Hearth;
use Hearth::Util qw(run_cmd table slurp spew_atomic valid_hostname errmsg bool);
use Hearth::DNS::Records ();
use Hearth::Theme;
use Hearth::Exporters ();
use Hearth::Edge ();         # balance_mode: a site's balance (docs/edge.md "Balance")

# Feature module `web`: nginx, with its sites generated from the config and from
# base_domain. Every file hearth writes is /etc/nginx/sites-available/hearth-<name>.conf
# (linked from sites-enabled); anything else in there is yours and left alone.
#
#   features:
#     web:
#       enabled: true
#       landing: true           # a landing site at <base_domain> and www.<base_domain> (default true)
#       default_server: true    # the landing answers for unknown hosts too and replaces nginx's
#                               # stock "default" site (default true)
#       landing_redirect: www   # the landing answers <base_domain> with a 301 to www.<base_domain> (apex:
#                               # the other way round; default off: both names serve the page)
#       listen: [127.0.0.1, 192.0.2.10, "::"]   # the addresses the sites answer on (default: every address,
#                               # `listen 80` + `listen [::]:80`); for a machine where another program holds
#                               # :443 or :80 on one address of its own, which keeps nginx off the wildcard
#       sites:
#         wiki:                 # -> hearth-wiki.conf
#           host: wiki          # a bare word is a name under base_domain; a dotted name is used as is
#           root: /srv/wiki     # static files ...
#           autoindex: [/apt/]  # a directory listing under these paths (true: the whole site)
#           headers:            # response headers per path ("/" for the whole site), static sites only
#             /theme/: { Cache-Control: "public, max-age=10" }
#         app:
#           host: app.example.net
#           proxy: http://127.0.0.1:3000   # ... or a reverse proxy to a local service
#
# The landing page's files are the realm's, like the skin: the admin's own page (index.html, css/,
# images/, anything) goes under /etc/hearth/theme/landing/, and `hearth apply` builds the served root
# /var/lib/hearth/landing/ from it over the stock page (the stock page alone when the directory is
# absent) -- the same way the skin is merged into /var/lib/hearth/theme/. Under /etc/hearth/theme the
# files travel with `hearth export | hearth import` (Hearth::Join), so every web node of a realm serves
# the same page. Earlier versions had the page edited in place in /var/www/hearth/landing/ on each node: a
# node with files of its own there (anything but the stock page hearth wrote) and nothing under
# /etc/hearth/theme/landing/ still serves them from there, and the doctor says to move them.
#
# Other feature modules can bring their own sites: a module method http_sites()
# returning { name, host, root|proxy } entries (a login service, a web app). A proxied
# site may ask for a request-rate limit per client address (limit => { zone, rate,
# burst, paths }; docs/web.md "Rate limits"): the zones every site names are written
# into nginx's http context as conf.d/hearth-limits.conf, and the site answers 429 as
# JSON when a client is over its rate -- the API's site asks for one.
# TLS: when the certificates feature is enabled and has issued the node
# certificate, every site also listens on :443 with it. features.web.https_redirect
# makes :80 answer only "go to https" (default: on with Let's Encrypt, off with the
# internal CA, whose certificate not every device trusts yet).

sub reconcile_after_others { 1 }     # re-collect sites when another feature was enabled or disabled

sub nginx_dir ($self) { return $self->{nginx_dir} // $ENV{HEARTH_NGINX_DIR} // '/etc/nginx' }
sub www_dir   ($self) { return $self->{www_dir}   // $ENV{HEARTH_WWW_DIR}   // '/var/www/hearth' }     # the landing's old home (the fallback)
sub landing_dir ($self) { return $self->{landing_dir} // $ENV{HEARTH_LANDING_DIR} // '/var/lib/hearth/landing' }   # the served root, built by apply
sub landing_etc ($self) { return Hearth::Theme::etc_dir() . '/landing' }                                          # the admin's files, carried by export | import
sub runner    ($self) { return $self->{runner} // \&run_cmd }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(nginx_dir www_dir landing_dir runner http) }

sub verbs ($self) {
    return (
        { name => 'sites', summary => 'the sites hearth manages here and whether each is in place', code => 'cmd_sites', read => 1 },
        { name => 'render', args => '<name>', summary => 'print the nginx config hearth writes for a site', code => 'cmd_render', read => 1 },
        { name => 'test', summary => 'nginx -t', code => 'cmd_test', root => 1, read => 1 },
        { name => 'theme', summary => 'the skin in use and where each of its files comes from; where the landing page comes from', code => 'cmd_theme', read => 1 },
    );
}

# ---- the desired site set --------------------------------------------------------

sub base_domain ($self) { return $self->config->load->{base_domain} }

sub host_for ($self, $h) {
    return $h =~ /\./ ? lc $h : lc($h) . '.' . $self->base_domain;
}

# [ { name, hosts => [...], kind => root|proxy|redirect, root|proxy|redirect, default => 0|1, source => config|landing|<module> } ]
# A site with yield => 1 (a module's convenience name, like mail.<base_domain> for webmail) steps aside for
# any other site that claims one of its hosts instead of reporting a conflict.
sub sites ($self) {
    my $f = $self->fcfg;
    my (@s, @problems);
    my $landing = !exists $f->{landing} || bool($f->{landing});
    my $default = !exists $f->{default_server} || bool($f->{default_server});
    # landing_redirect: www -- the apex answers only with a 301 to www.<base_domain> (apex: the other way round);
    # off (the default), both names serve the page. The hosts stay the same: certificate and DNS do not change.
    my $lr = _landing_redirect($f->{landing_redirect});
    push @problems, "landing_redirect must be www, apex or off (got '$f->{landing_redirect}')" unless defined $lr;
    push @problems, "landing_redirect: there is no landing to redirect (landing: false)" if $lr && !$landing;
    if ($landing) {
        my $bd = $self->base_domain;
        push @s, { name => 'landing', hosts => [ $bd, "www.$bd" ], kind => 'root', root => $self->landing_source->{root},
                   default => ($default ? 1 : 0), source => 'landing',
                   ($lr ? (name_redirect => ($lr eq 'www' ? { from => $bd, to => "www.$bd" } : { from => "www.$bd", to => $bd })) : ()) };
    }
    my $sites = $f->{sites};
    if (defined $sites && ref $sites ne 'HASH') { push @problems, 'sites must be a mapping: name -> { host, root | proxy }' }
    for my $name (sort keys %{ ref $sites eq 'HASH' ? $sites : {} }) {
        my $c = $sites->{$name};
        if ($name !~ /^[a-z][a-z0-9-]*$/) { push @problems, "site name '$name' must be lower-case letters, digits and dashes"; next }
        if ($name eq 'landing') { push @problems, "site name 'landing' is hearth's own"; next }
        if (ref $c ne 'HASH') { push @problems, "site $name must be a mapping { host, root | proxy }"; next }
        my @hosts = map { $self->host_for($_) } (ref $c->{host} eq 'ARRAY' ? @{ $c->{host} } : defined $c->{host} ? ($c->{host}) : ($name));
        push @problems, "site $name: '$_' is not a host name" for grep { !valid_hostname($_) } @hosts;
        my @kinds = grep { defined $c->{$_} } qw(root proxy redirect);
        if (!@kinds) { push @problems, "site $name needs root: <directory>, proxy: http://host:port or redirect: https://host"; next }
        if (@kinds > 1) { push @problems, "site $name: root, proxy and redirect are alternatives"; next }
        my $kind = $kinds[0];
        if ($kind eq 'root' && $c->{root} !~ m{^/}) { push @problems, "site $name: root must be an absolute path"; next }
        if ($kind eq 'proxy' && $c->{proxy} !~ m{^https?://[A-Za-z0-9.\[\]:_-]+(?::\d+)?(?:/\S*)?$}) { push @problems, "site $name: proxy must be a URL like http://127.0.0.1:3000"; next }
        if ($kind eq 'redirect' && $c->{redirect} !~ m{^https?://[A-Za-z0-9.\[\]:_-]+(?::\d+)?(?:/\S*)?$}) { push @problems, "site $name: redirect must be a URL like https://webmail.example.com"; next }
        for my $k (sort keys %$c) { push @problems, "site $name: unknown key '$k'" unless $k =~ /^(host|root|proxy|redirect|auth|autoindex|headers)$/ }
        my $auth = _auth($c->{auth});
        if (!defined $auth) { push @problems, "site $name: auth must be true, false or basic (got '$c->{auth}')"; next }
        # autoindex and headers shape the static site's locations; a proxied or redirected site has none to shape
        if ($kind ne 'root' && grep { defined $c->{$_} } qw(autoindex headers)) { push @problems, "site $name: autoindex and headers are for a static site (root:)"; next }
        my ($autoindex, $ai_paths) = _autoindex($c->{autoindex});
        if (!defined $autoindex) { push @problems, "site $name: autoindex must be true, false or a list of paths like [/apt/]"; next }
        push @problems, "site $name: autoindex: '$_' is not a path (a path starts with / and has no spaces or quotes)" for grep { !_valid_path($_) } @$ai_paths;
        my $headers = $c->{headers};
        if (defined $headers) {
            if (ref $headers ne 'HASH') { push @problems, "site $name: headers must be a mapping: path -> { Header-Name: value }"; next }
            for my $path (sort keys %$headers) {
                push @problems, "site $name: headers: '$path' is not a path (a path starts with / and has no spaces or quotes)" unless _valid_path($path);
                my $h = $headers->{$path};
                if (ref $h ne 'HASH') { push @problems, "site $name: headers $path must be a mapping Header-Name: value"; next }
                for my $hn (sort keys %$h) {
                    push @problems, "site $name: headers $path: '$hn' is not a header name" unless $hn =~ /^[A-Za-z][A-Za-z0-9-]*$/;
                    my $v = $h->{$hn};
                    push @problems, "site $name: headers $path: $hn must be one line without quotes or backslashes" if !defined $v || ref $v || $v =~ /["\\\x00-\x1f\x7f]/;
                }
            }
        }
        push @s, { name => $name, hosts => \@hosts, kind => $kind, $kind => $c->{$kind}, default => 0, source => 'config', auth => $auth,
                   ($autoindex ? (autoindex => 1) : ()), (@$ai_paths ? (autoindex_paths => $ai_paths) : ()), (defined $headers ? (headers => $headers) : ()) };
    }
    # sites other enabled modules bring
    if (my $cli = $self->cli) {
        for my $n (grep { $_ ne 'web' } $cli->features->names) {
            my $m = eval { $cli->features->get($n) } or next;
            next unless $m->{module} && $cli->config->is_enabled($n);
            my $mod = eval { $cli->module($n) } or next;
            next unless $mod->can('http_sites');
            for my $hs ($mod->http_sites) {
                push @problems, "site $hs->{name}: role must be a lower-case word" if defined $hs->{role} && $hs->{role} !~ /^[a-z][a-z0-9_-]*$/;
                my @hosts = map { $self->host_for($_) } (ref $hs->{host} eq 'ARRAY' ? @{ $hs->{host} } : ($hs->{host}));
                my $kind = defined $hs->{proxy} ? 'proxy' : defined $hs->{redirect} ? 'redirect' : 'root';
                # metrics: the daemon behind the site has /metrics (a Hearth daemon's own counters); the default server
                # serves it to the metrics node as /_hearth/metrics/<name>/ (metrics_locations)
                push @problems, "site $hs->{name}: metrics must be an http://host:port URL" if defined $hs->{metrics} && $hs->{metrics} !~ m{^http://[A-Za-z0-9.\[\]:_-]+(?::\d+)?/?$};
                # limit: a request-rate limit per client address on a proxied site (_limit_problems; rendered by render, the
                # zones by reconcile into conf.d/hearth-limits.conf)
                my @lp = defined $hs->{limit} ? _limit_problems($hs->{name}, $hs->{limit}) : ();
                push @problems, @lp;
                push @problems, "site $hs->{name}: limit is for a proxied site (proxy:)" if defined $hs->{limit} && !@lp && $kind ne 'proxy';
                # balance: how the edges share the site's pool of nodes (docs/edge.md "Balance"; reported in status_extra)
                push @problems, "site $hs->{name}: balance must be round_robin, hash or least_conn" if defined $hs->{balance} && !defined Hearth::Edge::balance_mode($hs->{balance});
                push @s, { name => $hs->{name}, hosts => \@hosts, kind => $kind, $kind => $hs->{$kind}, default => 0, source => $n, auth => (_auth($hs->{auth}) // 0),
                           (defined $hs->{php} ? (php => $hs->{php}) : ()), (defined $hs->{extra} ? (extra => $hs->{extra}) : ()), (defined $hs->{role} ? (role => $hs->{role}) : ()), ($hs->{yield} ? (yield => 1) : ()), (defined $hs->{service} && $hs->{service} =~ /^[a-z]+$/ ? (service => $hs->{service}) : ()),
                           ($kind eq 'redirect' && exists $hs->{keep_path} && !$hs->{keep_path} ? (keep_path => 0) : ()),
                           (ref $hs->{proxy_headers} eq 'HASH' && $kind eq 'proxy' ? (proxy_headers => $hs->{proxy_headers}) : ()),
                           (ref $hs->{websocket} eq 'ARRAY' && $kind eq 'proxy' ? (websocket => [ grep { defined && m{^/[A-Za-z0-9/_.-]*$} } @{ $hs->{websocket} } ]) : ()),
                           # daemon_headers: the safety headers the daemon sets on every answer itself (render: nginx adds none of its
                           # own there, and these on the answers it makes itself); a name a header name, a value nothing nginx would read
                           (ref $hs->{daemon_headers} eq 'HASH' && $kind eq 'proxy'
                                ? (daemon_headers => { map { $_ => $hs->{daemon_headers}{$_} } grep { /^[A-Za-z][A-Za-z0-9-]*$/ && defined $hs->{daemon_headers}{$_} && $hs->{daemon_headers}{$_} =~ /^[^"\$\\\x00-\x1f]*\z/ } keys %{ $hs->{daemon_headers} } }) : ()),
                           (defined $hs->{metrics} && $kind eq 'proxy' ? (metrics => $hs->{metrics} =~ s{/+$}{}r) : ()),
                           (defined $hs->{limit} && !@lp && $kind eq 'proxy' ? (limit => $hs->{limit}) : ()),
                           (defined $hs->{balance} ? (balance => $hs->{balance}) : ()) };
            }
        }
    }
    # a removed domain (docs/domains.md "Removing"): the names under it are served by no site -- a site whose names are all
    # under one is left out whole (no nginx site, no certificate name, no A record, no probe), one that mixes names keeps
    # the others. The landing (base_domain) never. `hearth domains restore` brings them back at the next run.
    @s = $self->without_removed(@s);
    # one zone, one rate: two sites asking different rates of one limit zone is a problem (limit_zones)
    push @problems, @{ (limit_zones(\@s))[1] };
    # sites behind the login need the login service
    if (my @auth = grep { $_->{auth} } @s) {
        my $login_on = $self->cli && $self->cli->config->is_enabled('login');
        push @problems, "site $_->{name}: auth needs the login feature (sudo hearth enable login)" for grep { !$login_on } @auth;
        for (@auth) { $_->{login_url} = $self->login_url; $_->{login_listen} = $self->login_listen }
    }
    if (my $tls = $self->tls) { my $redirect = $self->https_redirect; for (@s) { $_->{tls} = $self->tls_for($_, $tls); $_->{https_redirect} = $redirect } }
    my %seen;
    for my $site (@s) { push @problems, "two sites are named '$site->{name}'" if $seen{ $site->{name} }++ }
    push @problems, $self->listen_problems;
    my %host;
    for my $site (grep { !$_->{yield} } @s) { for (@{ $site->{hosts} }) { push @problems, "host $_ is claimed by both $host{$_} and $site->{name}" if $host{$_} && $host{$_} ne $site->{name}; $host{$_} //= $site->{name} } }
    # a yielding site steps aside for whoever claimed one of its hosts
    my @kept;
    for my $site (@s) {
        if ($site->{yield}) { next if grep { $host{$_} } @{ $site->{hosts} }; $host{$_} = $site->{name} for @{ $site->{hosts} } }
        push @kept, $site;
    }
    # The daemons' metrics paths (/_hearth/metrics/<site>/, Hearth::Exporters::web_path) live on the default
    # server: the metrics node asks this node by its address, so the Host it sends matches no site's name and
    # lands there -- and it has to, since Prometheus cannot send a Host of its own. One place for all of them.
    my @apps = map { { name => $_->{name}, upstream => $_->{metrics} } } grep { defined $_->{metrics} } @kept;
    if (my ($def) = grep { $_->{default} } @kept) { $def->{metrics_apps} = \@apps if @apps }
    return (\@kept, \@problems);
}

# the sites less the names under a tombstoned domain (Hearth::Domains::Source::gone); what went is kept in
# $self->{left_out} = [ { name, hosts => [ the names left out ], whole => 0|1 } ] for `hearth web sites`
sub without_removed ($self, @s) {
    require Hearth::Domains::Source;
    my @gone = Hearth::Domains::Source::gone($self);
    $self->{left_out} = [];
    return @s unless @gone;
    my @kept;
    for my $site (@s) {
        if ($site->{source} eq 'landing') { push @kept, $site; next }
        my (@in, @out);
        for my $h (@{ $site->{hosts} }) { if (defined Hearth::Domains::Source::under_any($h, @gone)) { push @out, $h } else { push @in, $h } }
        if (!@out) { push @kept, $site; next }
        push @{ $self->{left_out} }, { name => $site->{name}, hosts => \@out, whole => (@in ? 0 : 1) };
        next unless @in;
        push @kept, { %$site, hosts => \@in };
    }
    return @kept;
}

# ---- following the domains table (docs/domains.md "Removing") -----------------------------------------------------------------
# hearth-fleet-requests.timer calls follow_domains() every minute on every node with a database block (Hearth::Fleet's
# requests_run): when the sites' names differ from the ones this node last rendered -- a domain removed or restored -- the
# sites are rendered again and nginx reloaded, as `hearth apply` would. Nothing changed: one query and nothing else.
sub followed_file ($self) { return $self->{followed_file} // $ENV{HEARTH_WEB_FOLLOWED} // '/var/lib/hearth/web-sites-followed' }
sub _followed_text ($self, $sites = undef) { ($sites) = $self->sites unless $sites; return join('', map { "$_->{name} " . join(' ', @{ $_->{hosts} }) . "\n" } sort { $a->{name} cmp $b->{name} } @$sites) }
sub follow_domains ($self) {
    my $text = $self->_followed_text;
    my $f = $self->followed_file;
    my $had = -f $f ? (eval { slurp($f) } // '') : undef;
    return () if defined $had && $had eq $text;
    return ('would render the sites again: their names changed') if $self->dry_run;
    my @changed = $self->reconcile;     # writes the followed file
    return defined $had ? ('the sites\' names changed (a domain removed or restored): rendered again', @changed) : @changed;
}

# a site's logs, one pair per site named after it (the landing's is nginx's default server's: every request for
# a name that is no site's lands there too)
sub access_log ($self, $name) { return "/var/log/nginx/hearth-$name.access.log" }
sub error_log  ($self, $name) { return "/var/log/nginx/hearth-$name.error.log" }
# every site's access log for whoever reads them (the badips feature's rules): name, path, whether the site is
# nginx's default server (the catch-all: requests for names that are no site's land in its log)
sub site_logs ($self) {
    my ($sites) = $self->sites;
    return map { { name => $_->{name}, log => $self->access_log($_->{name}), default => ($_->{default} ? 1 : 0) } } @$sites;
}

# auth: true (1) -- the session cookie, strangers sent to the login page; basic -- the cookie
# or HTTP Basic (email + password, checked by the login service), strangers get a 401 with
# WWW-Authenticate, as a phone's calendar client expects; false (0) -- open. undef: not a value.
sub _auth ($v) {
    return 0 unless defined $v;
    return 'basic' if !ref $v && lc($v) eq 'basic';
    return bool($v) ? 1 : 0 if ref $v || $v =~ /^\s*(1|0|true|false|yes|no|on|off)\s*$/i;
    return undef;
}
# landing_redirect: 'www' | 'apex' -- which name the landing lives at (the other one redirects there); 0 -- off
# (unset, false, none); undef: not a value
sub _landing_redirect ($v) {
    return 0 unless defined $v;
    return lc $v if !ref $v && $v =~ /^\s*(www|apex)\s*$/i;
    return 0 if ref $v ? !bool($v) : $v =~ /^\s*(0|false|no|off|none)\s*$/i;
    return undef;
}
# autoindex: true -- the whole site lists directories (1, []); a list of paths -- those paths do (0, [paths]);
# false or unset -- nothing (0, []); (undef) -- not a value. The paths come back as given, each once (rendered sorted).
sub _autoindex ($v) {
    return (0, []) unless defined $v;
    if (ref $v eq 'ARRAY') { my %seen; return (0, [ grep { defined && !$seen{$_}++ } @$v ]) }
    return (bool($v) ? 1 : 0, []) if ref $v ? ref $v ne q(HASH) : $v =~ /^\s*(1|0|true|false|yes|no|on|off)\s*$/i;   # a boolean object, or the words
    return (undef, []);
}
# a path for a location block: absolute, plain characters only (no spaces, quotes, braces or variables)
sub _valid_path ($p) { return defined $p && !ref $p && $p =~ m{^/[A-Za-z0-9._~/-]*$} ? 1 : 0 }

# limit: { zone, rate, burst, paths => { <path> => { zone, rate, burst } } } -- a request-rate limit per client address on a
# proxied site (nginx's limit_req; docs/web.md "Rate limits"): the zone's name and rate (20r/s, 5r/m), how many requests over
# the rate are let through at once (burst; none when unset), and the same for exact paths that want a limit of their own on
# top of the site's (a sign-in path). { paths => { ... } } alone limits those paths and nothing else of the site (the login's
# token endpoint, say, on a site whose pages want no limit). The problems with it, none when it is well-formed.
sub _limit_problems ($site, $l) {
    return ("site $site: limit must be a mapping { zone, rate, burst, paths }") unless ref $l eq 'HASH';
    my $one = sub ($what, $h, $nested) {
        return ("site $site: $what must be a mapping { zone, rate, burst }") unless ref $h eq 'HASH';
        my @q;
        push @q, "site $site: $what: zone must be a word of lower-case letters, digits and underscores" unless defined $h->{zone} && !ref $h->{zone} && $h->{zone} =~ /^[a-z][a-z0-9_]*$/;
        push @q, "site $site: $what: rate must be requests a second or a minute, like 20r/s or 5r/m" unless defined $h->{rate} && !ref $h->{rate} && $h->{rate} =~ m{^[1-9]\d*r/[sm]$};
        push @q, "site $site: $what: burst must be a whole number" if defined $h->{burst} && (ref $h->{burst} || $h->{burst} !~ /^\d+$/);
        push @q, "site $site: $what: unknown key '$_'" for grep { $nested ? !/^(?:zone|rate|burst|log)$/ : !/^(?:zone|rate|burst|paths)$/ } sort keys %$h;
        push @q, "site $site: $what: log is off or absent (off: the path writes no access log)" if $nested && exists $h->{log} && ($h->{log} // q()) ne q(off);
        return @q;
    };
    my @p = _site_wide($l) ? $one->('limit', $l, 0) : map { "site $site: limit: unknown key '$_' (paths alone: nothing else)" } grep { $_ ne 'paths' } sort keys %$l;
    if (defined $l->{paths}) {
        return (@p, "site $site: limit paths must be a mapping: path -> { zone, rate, burst }") unless ref $l->{paths} eq 'HASH';
        for my $path (sort keys %{ $l->{paths} }) {
            push @p, "site $site: limit paths: '$path' is not a path (a path starts with / and has no spaces or quotes)" unless _valid_path($path);
            push @p, $one->("limit $path", $l->{paths}{$path}, 1);
        }
    }
    return @p;
}
# the request-rate zones the sites ask for ({ name => rate }, for conf.d/hearth-limits.conf), and the problems: a zone is one
# rate, so two sites asking different rates of one zone is one
# does the limit cover the whole site (a zone of its own), or its paths alone
sub _site_wide ($l) { return (defined $l->{zone} || defined $l->{rate} || !ref $l->{paths}) ? 1 : 0 }
sub limit_zones ($sites) {
    my (%zone, @problems);
    for my $s (@$sites) {
        my $l = $s->{limit} or next;
        for my $z ((_site_wide($l) ? $l : ()), map { $l->{paths}{$_} } sort keys %{ $l->{paths} // {} }) {
            push @problems, "site $s->{name}: the limit zone $z->{zone} is $z->{rate} here and $zone{ $z->{zone} }{rate} on site $zone{ $z->{zone} }{site}: one zone, one rate" if $zone{ $z->{zone} } && $zone{ $z->{zone} }{rate} ne $z->{rate};
            $zone{ $z->{zone} } //= { rate => $z->{rate}, site => $s->{name} };
        }
    }
    return ({ map { $_ => $zone{$_}{rate} } keys %zone }, \@problems);
}
# the zones in nginx's http context (a limit_req_zone cannot live in a server block), keyed by the client's address -- behind
# the edges the real one, the PROXY protocol gives nginx $remote_addr; '' when no site asks for one (the file goes)
sub limits_file ($self) { return $self->nginx_dir . '/conf.d/hearth-limits.conf' }
sub limits_text ($self, $zones) {
    return '' unless %$zones;
    return "# Managed by hearth (web feature) -- do not edit. The request-rate zones the sites ask for (a module's http_sites\n"
         . "# entry's limit; docs/web.md \"Rate limits\"), keyed by the client's address; it goes when no site asks for one.\n"
         . join('', map { "limit_req_zone \$binary_remote_addr zone=$_:10m rate=$zones->{$_};\n" } sort keys %$zones);
}

# where the login service listens / signs people in (for sites with auth: true)
sub login_listen ($self) {
    my $f = $self->config->load->{features}{login};
    return (ref $f eq 'HASH' ? $f->{listen} : undef) // 'http://127.0.0.1:8081';
}
# fleet.edges: the edge nodes in front of this one (their fleet addresses). The TLS sites then also
# listen on :8443 with the PROXY protocol, so the edge passes the client's address along and the
# logs, the login's throttle and bad-ips see the client, not the edge.
sub edges ($self) { return $self->config->edges }

# features.web.listen: the addresses nginx answers on. Unset, every address (`listen 80` and `listen [::]:80`: the
# IPv4 wildcard and IPv6's own). Linux refuses the IPv4 wildcard of a port while any program listens on one address
# of that port -- a GitHub runner's egress proxy on 127.0.0.2:443 is one -- and nginx then keeps its previous
# configuration; naming the addresses sidesteps it. IPv6 addresses with or without brackets; "::" = every IPv6 one.
sub listen_addrs ($self) {
    my $l = $self->fcfg->{listen};
    my @l = ref $l eq 'ARRAY' ? @$l : (defined $l && !ref $l && length $l) ? ($l) : ();
    return map { defined $_ ? s/^\[(.*)\]$/$1/r : '' } @l;
}
sub listen_problems ($self) {
    my $l = $self->fcfg->{listen};
    return ('listen must be a list of addresses') if ref $l && ref $l ne 'ARRAY';
    return map { "listen: '$_' is not an IPv4 or IPv6 address" } grep { !Hearth::Util::valid_ipv4($_) && !_valid_ipv6($_) } $self->listen_addrs;
}
sub _valid_ipv6 ($a) { return $a =~ /:/ && $a =~ /^[0-9A-Fa-f:.]+$/ && $a !~ /:::/ && ($a =~ tr/:// ) <= 7 ? 1 : 0 }
# the listen lines of a server block for one port (params: " ssl default_server" and the like)
sub listen_lines ($self, $port, $params = '') {
    my @a = $self->listen_addrs;
    return "    listen $port$params;\n    listen [::]:$port$params;\n" unless @a;
    return join '', map { /:/ ? "    listen [$_]:$port$params;\n" : "    listen $_:$port$params;\n" } @a;
}
sub edge_port { 8443 }

sub login_url ($self) { return ($self->tls ? 'https' : 'http') . '://login.' . $self->base_domain . '/login' }

# the node certificate, when the certificates feature is enabled and has one
sub tls_dir ($self) { return $self->{tls_dir} // $ENV{HEARTH_TLS_DIR} // '/etc/hearth/tls' }
sub tls ($self) {
    my $cli = $self->cli or return undef;
    return undef unless $cli->config->is_enabled('certificates');
    my ($crt, $key) = ($self->tls_dir . '/node-fullchain.crt', $self->tls_dir . '/node.key');
    return (-f $crt && -f $key) ? { crt => $crt, key => $key } : undef;
}
# the certificate a site is served with: the node certificate -- under scope suite of the certificates feature, the bundle that holds
# the site's host when that is not the realm bundle (suite; a site of another domain; docs/certificates.md "Bundles for the whole realm"). The
# realm bundle is what node.crt links to, so those sites keep the paths they always had.
sub certs_suite ($self) {
    my $cli = $self->cli or return undef;
    return undef unless $cli->config->is_enabled('certificates');
    my $m = eval { $cli->module('certificates') } or return undef;
    return $m->can('suite_scope') && $m->suite_scope ? $m : undef;
}
sub tls_for ($self, $site, $tls) {
    my $certs = $self->certs_suite or return $tls;
    for my $h (@{ $site->{hosts} }) {
        my $f = $certs->files_for($h) or next;
        return $f->{bundle} eq 'suite' ? $tls : { crt => $f->{crt}, key => $f->{key} };
    }
    return $tls;
}
sub https_redirect ($self) {
    my $f = $self->fcfg;
    return bool($f->{https_redirect}) if exists $f->{https_redirect};
    my $c = $self->config->feature('certificates');
    return (($c->{manager} // 'internal') eq 'letsencrypt') ? 1 : 0;
}
# the names the certificate must cover (for the certificates feature): every site's hosts
sub tls_names ($self) { my ($sites) = $self->sites; return map { @{ $_->{hosts} } } @$sites }
# what the dns feature publishes for the sites served here (docs/dns.md): an A record for every host, at the public
# address(es) -- content undef, resolved by the dns node from features.dns.public_ip. A host under base_domain is in
# that zone; a dotted host elsewhere (www.other.example) travels under its parent domain as a guess, and the dns
# node files it by name under the longest zone it serves (base_domain or features.dns.zones) -- or leaves it out with
# a doctor note when the realm serves no zone for it (Hearth::DNS::Records::home). Every node answers these in
# `hearth --json status`, so the dns node of a fleet has the sites of the web pool too.
sub dns_records ($self) {
    my $bd = lc $self->base_domain;
    my ($sites) = eval { $self->sites };
    my %seen;
    return map { { zone => Hearth::DNS::Records::home($_, $bd), name => $_, type => 'A', content => undef } } grep { !$seen{$_}++ } map { @{ $_->{hosts} // [] } } @{ $sites // [] };
}
# a web vip claims no site: the sites are multi-active and the edge pools them over every node that serves them
# (docs/edge.md); a feature whose site is one writer at a time behind its own vip (calendar) claims its hosts itself
sub vip_hosts ($self) { return () }

sub render ($self, $site) {
    my $name = $site->{name};
    my ($access_log, $error_log) = ($self->access_log($name), $self->error_log($name));
    my $server_name = join ' ', @{ $site->{hosts} };
    my $default = $site->{default} ? ' default_server' : '';
    # behind the login: nginx asks the login service who this is (auth_request),
    # passes the answer to the app in X-Hearth-* headers (and X-Remote-User, what stock
    # apps read), and sends strangers to sign in -- or, auth basic, asks them for email
    # and password the HTTP way (a phone's calendar client has no cookie)
    # (auth basic: the login service's 401 carries WWW-Authenticate, and nginx's auth_request
    # passes that header on to the client by itself -- no error_page needed)
    my $basic = ($site->{auth} // '') eq 'basic';
    my $role = defined $site->{role} ? "?role=$site->{role}" : '';   # a site for one role (role => 'admin'): the login answers 403 to everyone else
    # which service a password is for (a module's service => 'calendar'): the login takes an app password of that scope there
    # and applies the account's app-password rule (docs/login.md "App passwords"); empty for every other site -- nginx then
    # sends no such header, so a client cannot claim one
    my $svc = $site->{service} // '';
    # a daemon that sets the site's safety headers itself (daemon_headers: the chat): nginx adds none of its own to what the
    # daemon answers -- two Referrer-Policy headers that disagree, nosniff twice, X-Frame-Options beside frame-ancestors --
    # and says the daemon's own on the answers nginx makes itself (the sign-in redirect, the 429, a 502 while the daemon is
    # away, the theme's files), so every answer of the site carries exactly one of each
    my $dh = $site->{kind} eq 'proxy' && ref $site->{daemon_headers} eq 'HASH' && %{ $site->{daemon_headers} } ? $site->{daemon_headers} : undef;
    my $hsts = $site->{tls} && $site->{https_redirect} ? qq(add_header Strict-Transport-Security "max-age=15552000" always;) : undef;
    my $own_answer = !$dh ? '' : join '', map { "        $_\n" } (map { qq(add_header $_ "$dh->{$_}" always;) } sort keys %$dh), ($hsts // ());
    my $auth_pre = !$site->{auth} ? '' : $basic ? <<"EOT" : <<"EOT";
    location = /_hearth/auth {
        internal;
        proxy_pass $site->{login_listen}/auth$role;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Original-URI \$request_uri;
        proxy_set_header X-Hearth-Service "$svc";
    }
EOT
    location = /_hearth/auth {
        internal;
        proxy_pass $site->{login_listen}/whoami$role;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Original-URI \$request_uri;
    }
    location \@hearth_signin {
$own_answer        if (\$request_uri ~ ^/api/) { return 401; }
        return 302 $site->{login_url}?next=\$scheme://\$host\$request_uri;
    }
EOT
    my $on401 = $basic ? '' : "        error_page 401 = \@hearth_signin;\n";
    my $auth_in = !$site->{auth} ? '' : <<"EOT" . $on401;
        auth_request /_hearth/auth;
        auth_request_set \$hearth_account \$upstream_http_x_hearth_account;
        auth_request_set \$hearth_email \$upstream_http_x_hearth_email;
        auth_request_set \$hearth_roles \$upstream_http_x_hearth_roles;
EOT
    my $auth_hdr = !$site->{auth} ? '' : <<"EOT";
        proxy_set_header X-Hearth-Account \$hearth_account;
        proxy_set_header X-Hearth-Email \$hearth_email;
        proxy_set_header X-Hearth-Roles \$hearth_roles;
        proxy_set_header X-Remote-User \$hearth_email;
EOT
    # a module's own nginx lines for its site (a DAV server's .well-known redirects)
    my $extra = defined $site->{extra} ? ($site->{extra} =~ s/\n?\z/\n/r) : '';
    # the daemons' metrics for the metrics node alone (fleet.metrics; nobody at all until it is named), on the
    # default server only: no login, nothing logged -- first, so none of the site's guards is in its way, and
    # in the plain-HTTP server when that one only redirects (the metrics node scrapes over plain http)
    my $metrics = $self->metrics_locations($site);
    # a daemon's own site shows no counters: /metrics there would pass straight to the daemon, to anyone the site
    # admits (the login's admits everyone) -- they are read on the default server, by the metrics node alone
    my $own = defined $site->{metrics} ? "    location = /metrics { return 404; }\n" : '';
    # a PHP application: static files from the root, .php through php-fpm
    # PHP learns the port the public sees: behind an edge the request arrives on the :8443 listener, and an
    # application building its own URLs (Roundcube's OAuth callback) would otherwise name that port
    my $php = !$site->{php} ? '' : <<"EOT";
    location ~ \\.php(/|\$) {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:$site->{php};
        fastcgi_param SERVER_PORT @{[ $site->{tls} ? 443 : 80 ]};
    }
    location ~ ^/(config|temp|logs|SQL|bin|installer)(/|\$) { deny all; }
    location ~ /\\. { deny all; }
    client_max_body_size 50m;
EOT
    my $try = $site->{php} ? '$uri $uri/ /index.php?$query_string' : '$uri $uri/ =404';
    my $index = $site->{php} ? 'index.php index.html' : 'index.html index.htm';
    my $tls = $site->{tls};
    # the same few safety headers on every site (proxied answers included); HSTS once plain HTTP only redirects
    my @safety = ('add_header X-Content-Type-Options nosniff always;', 'add_header X-Frame-Options SAMEORIGIN always;', 'add_header Referrer-Policy strict-origin-when-cross-origin always;');
    push @safety, $hsts if $hsts;
    # a static site's paths (autoindex: [paths], headers: { path => {...} }) are locations nested in location /,
    # so they inherit its try_files and the login check. nginx's add_header rule: a location with headers of its
    # own gets none from above, so the safety headers are said again wherever a header of the site's is set.
    # "/" sets location / itself: a directory listing or headers for the whole site.
    my $autoindex_all = $site->{autoindex} ? "    autoindex on;\n" : '';
    my %path;
    $path{$_}{autoindex} = 1 for @{ $site->{autoindex_paths} // [] };
    $path{$_}{headers} = $site->{headers}{$_} for keys %{ $site->{headers} // {} };
    my $path_lines = sub ($p, $ind) {
        my $t = $path{$p};
        my @l = ($t->{autoindex} && !$site->{autoindex} ? ('autoindex on;') : ());
        if (my $h = $t->{headers}) { push @l, @safety, map { qq(add_header $_ "$h->{$_}";) } sort keys %$h }
        return join '', map { "$ind$_\n" } @l;
    };
    my $root_lines = exists $path{'/'} ? $path_lines->('/', '        ') : '';
    my $nested = join '', map { "        location $_ {\n" . $path_lines->($_, '            ') . "        }\n" } grep { $_ ne '/' } sort keys %path;
    # a redirect site: one answer, on plain HTTP and TLS alike -- the same path at the other name, or (keep_path 0, a
    # module's site whose old paths mean nothing there) the target as given, whatever was asked for
    my $to = $site->{kind} ne 'redirect' ? '' : (exists $site->{keep_path} && !$site->{keep_path}) ? $site->{redirect} : ($site->{redirect} =~ s{/+\z}{}r) . '$request_uri';
    # the pass to the daemon, as location / has it and every location of the site's own that passes too (a limited path); a
    # module's own request headers for its daemon (proxy_headers: the drive tells its daemon the request came through nginx)
    my $own_hdr = join '', map { "        proxy_set_header $_ \"$site->{proxy_headers}{$_}\";\n" } sort keys %{ $site->{proxy_headers} // {} };
    my $proxy = $site->{kind} ne 'proxy' ? '' : "        proxy_pass $site->{proxy};\n$auth_hdr\n        proxy_http_version 1.1;\n        proxy_set_header Host \$host;\n        proxy_set_header X-Real-IP \$remote_addr;\n"
              . "        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto \$scheme;\n        proxy_set_header X-Forwarded-Host \$host;\n$own_hdr"
              # the daemon away (nginx's own 502/504): an answer with the daemon's headers -- in every location that passes, as a
              # location's own error_page (location /'s sign-in one) hides the server's
              . ($dh ? "        error_page 502 504 = \@hearth_unavailable;\n" : '');
    my $unavailable = !$dh ? '' : "    location \@hearth_unavailable {\n$own_answer        default_type text/plain;\n        return 502 \"not answering just now: try again in a minute\\n\";\n    }\n";
    # a request-rate limit (limit): the site's zone on every request, a client over it answered 429 as JSON by nginx itself (the
    # sites that ask are the daemons' APIs), and a location of its own for each path with a limit on top -- nginx takes a
    # location's own limit_req in place of the server's, so the site's is said again there; the location passes to the daemon
    # exactly as location / does. The zones themselves live in conf.d/hearth-limits.conf (limits_text).
    my ($limit_pre, $limit_paths) = ('', '');
    if (my $l = $site->{limit}) {
        my $req = sub ($z) { return "limit_req zone=$z->{zone}" . ($z->{burst} ? " burst=$z->{burst} nodelay" : '') . ';' };
        my $wide = _site_wide($l);      # paths alone: no limit_req on the server, only the 429 handler the paths' locations share
        $limit_pre = ($wide ? '    ' . $req->($l) . "\n" : '') . "    limit_req_status 429;\n    error_page 429 = \@hearth_too_many;\n    location \@hearth_too_many {\n$own_answer        default_type application/json;\n        return 429 '{\"error\": \"too many requests\"}';\n    }\n";
        $limit_paths .= "    location = $_ {\n" . ($wide ? '        ' . $req->($l) . "\n" : '') . '        ' . $req->($l->{paths}{$_}) . "\n" . (($l->{paths}{$_}{log} // q()) eq q(off) ? "        access_log off;\n" : q()) . "$auth_in$proxy    }\n" for sort keys %{ $l->{paths} // {} };
    }
    # a module's WebSocket paths (websocket: [paths], the chat's /api/live): a location each that passes like location / and
    # carries the upgrade -- HTTP/1.1 with the client's Upgrade and Connection headers, no buffering, a read timeout well
    # past the daemon's heartbeat (a socket quiet longer than proxy_read_timeout is closed by nginx)
    my $ws_paths = $site->{kind} ne 'proxy' ? '' : join '', map {
        "    location = $_ {\n$auth_in$proxy        proxy_set_header Upgrade \$http_upgrade;\n        proxy_set_header Connection \$http_connection;\n"
      . "        proxy_buffering off;\n        proxy_read_timeout " . ($site->{websocket_timeout} // 120) . "s;\n        proxy_send_timeout " . ($site->{websocket_timeout} // 120) . "s;\n    }\n"
    } @{ $site->{websocket} // [] };
    my $body = $site->{kind} eq 'redirect' ? "    location / {\n        return 301 $to;\n    }\n$extra" : $site->{kind} eq 'proxy' ? <<"EOT" : <<"EOT";
$metrics$own$auth_pre$limit_pre    location / {
$auth_in$proxy    }
$ws_paths$limit_paths$unavailable$extra
EOT
$metrics$auth_pre    root $site->{root};
    index $index;
$autoindex_all    location / {
$auth_in        try_files $try;
$root_lines$nested    }
$php$extra
EOT
    my $listen = $self->listen_lines(80, $default);
    my ($ssl, $redirect) = ('', '');
    my $headers = $dh ? '' : join '', map { "    $_\n" } @safety[0..2];
    my $safety_lines = join '', map { "    $_\n" } @safety;   # for the landing's one-name redirect block: it answers on 443 too, so HSTS rides with it
    # the shared look (stylesheet, logo, shell script) on every site, open to all, from the merged theme
    $headers .= "    location ^~ /_theme/ { alias " . Hearth::Theme::built_dir() . "/; expires 5m; access_log off;" . ($dh ? "\n$own_answer    }\n" : " }\n");
    # a redirect to a path stays a path: behind an edge the request arrives on :8443, and an absolute
    # Location built from that listener would send the browser to a port only the edge may reach
    $headers .= "    absolute_redirect off;\n";
    $headers .= "    $safety[3]\n" if @safety > 3;
    if ($tls) {
        my @edges = $self->edges;
        my $port = $self->edge_port;
        # behind an edge: a second TLS listener the edge talks to with the PROXY protocol (the client's
        # address rides in front of the bytes); only the edges may claim a client address that way
        my $edge = !@edges ? '' : $self->listen_lines($port, " ssl proxy_protocol$default")
                 . join('', map { "    set_real_ip_from $_;\n" } @edges) . "    real_ip_header proxy_protocol;\n";
        $ssl = $self->listen_lines(443, " ssl$default") . "$edge    ssl_certificate $tls->{crt};\n    ssl_certificate_key $tls->{key};\n"
             . "    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_prefer_server_ciphers off;\n    ssl_session_cache shared:hearth_ssl:10m;\n    ssl_session_timeout 1d;\n";
        if ($site->{https_redirect} && $site->{kind} ne 'redirect') {     # plain HTTP only says "go to https"
            $redirect = "server {\n$listen    server_name $server_name;\n" . ($metrics ? "$metrics    location / {\n        return 301 https://\$host\$request_uri;\n    }\n" : "    return 301 https://\$host\$request_uri;\n") . "}\n";
            $listen = '';
        }
    }
    # the landing with landing_redirect: one of its two names only answers "go to the other" (the same path), on
    # plain HTTP and TLS alike -- straight to https when plain HTTP otherwise only redirects there, one hop not two.
    # The default server (unknown hosts, the daemons' metrics paths) stays the block that serves the page.
    if (my $nr = $site->{name_redirect}) {
        $server_name = $nr->{to};
        $redirect =~ s/^(    server_name) .*;$/$1 $nr->{to};/m;
        my $scheme = $tls && $site->{https_redirect} ? 'https' : '$scheme';
        my $plain = $self->listen_lines(80) . ($ssl =~ s/ default_server;/;/gr);
        $redirect = "server {\n$plain    server_name $nr->{from};\n    access_log $access_log;\n    error_log  $error_log;\n$safety_lines    return 301 $scheme://$nr->{to}\$request_uri;\n}\n$redirect";
    }
    return <<"EOT";
# Managed by hearth (web feature) -- do not edit. Change features.web.sites.$name
# in /etc/hearth/config.d/ and run \`hearth apply\`; \`hearth web render $name\` shows the result.
${redirect}server {
$listen$ssl    server_name $server_name;
    access_log $access_log;
    error_log  $error_log;
$headers$body}
EOT
}

# the daemons' metrics locations, on the default server ('' for every other site): one per proxied site with a
# Hearth daemon behind it, /_hearth/metrics/<site>/ passed to the daemon's /metrics. ^~ so no regex location of
# the site's own (a PHP one) can take the request; the Host the scraper sent (an address) is passed as it came.
sub metrics_locations ($self, $site) {
    my @apps = @{ $site->{metrics_apps} // [] } or return '';
    my $node = $self->config->metrics_node;
    my $allow = defined $node ? "        allow $node;\n" : "        # fleet.metrics is not set: nobody\n";
    return join '', map { "    location ^~ " . Hearth::Exporters::web_path($_->{name}) . " {\n$allow        deny all;\n        access_log off;\n        proxy_pass $_->{upstream}/metrics;\n        proxy_http_version 1.1;\n        proxy_set_header Host \$host;\n    }\n" } @apps;
}

# the stock landing page; STOCK_MARK is the sentence that tells it from a page of the admin's (unchanged since 0.5.0,
# so an index.html an older hearthd wrote into /var/www/hearth/landing is known for what it is)
use constant STOCK_MARK => 'This machine is run by <strong>Hearth</strong>.';
sub landing_html ($self) {
    my ($bd, $etc, $mark) = ($self->base_domain, $self->landing_etc, STOCK_MARK);
    return <<"EOT";
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>$bd</title>
<style>body{font:18px/1.5 system-ui,sans-serif;max-width:40em;margin:12vh auto;padding:0 1em;color:#222}h1{font-weight:600}small{color:#666}</style>
</head><body>
<h1>$bd</h1>
<p>$mark Nothing is published here yet.</p>
<p><small>Replace this page: put your own files (index.html, css, images, ...) in <code>$etc/</code> and run
<code>hearth apply</code> -- they travel to the other nodes with <code>hearth export | hearth import</code> -- or turn
the landing site off with <code>features.web.landing: false</code>.</small></p>
</body></html>
EOT
}

# every regular file under $dir by relative path: { 'css/x.css' => "$dir/css/x.css" }; dotfiles and anything that is
# not a plain file or directory are left out (what Hearth::Join carries, no more)
sub _tree ($dir) {
    my %f;
    return \%f unless -d $dir;
    my @todo = ('');
    while (defined(my $rel = shift @todo)) {
        my $p = length $rel ? "$dir/$rel" : $dir;
        opendir(my $dh, $p) or next;
        for my $e (sort grep { !/^\./ } readdir $dh) {
            my $r = length $rel ? "$rel/$e" : $e;
            if (-d "$p/$e") { push @todo, $r } elsif (-f _) { $f{$r} = "$p/$e" }
        }
        closedir $dh;
    }
    return \%f;
}

# Where the landing page comes from and the root nginx serves:
#   theme  the admin's files under /etc/hearth/theme/landing (over the stock page), built into landing_dir
#   stock  nothing of the admin's anywhere: the stock page, built into landing_dir
#   www    the fallback: files of the admin's in /var/www/hearth/landing (the old place -- anything there but
#          the stock page hearth wrote) and none under /etc/hearth/theme/landing: served from there, as before
# { source, root, from (the directory the files come from, theme and www), files (how many of the admin's),
#   www_stale (theme wins, but the old directory still holds files of the admin's: they are not served) }
sub landing_source ($self) {
    my ($etc, $www) = ($self->landing_etc, $self->www_dir . '/landing');
    my $theme = _tree($etc);
    my $old = _tree($www);
    my $mark = STOCK_MARK;
    my @own = grep { $_ ne 'index.html' || slurp($old->{$_}) !~ /\Q$mark\E/ } sort keys %$old;   # the admin's, not hearth's page
    return { source => 'theme', root => $self->landing_dir, from => $etc, files => scalar(keys %$theme), www_stale => (@own ? 1 : 0) } if %$theme;
    return { source => 'www', root => $www, from => $www, files => scalar(@own), www_stale => 0 } if @own;
    return { source => 'stock', root => $self->landing_dir, from => undef, files => 0, www_stale => 0 };
}

# build the served landing root from the stock page and the admin's files (theme and stock sources; the www fallback
# is served in place). Like Hearth::Theme::build: nothing when the directory already holds exactly these files,
# else a new tree swapped in whole, files 0644 and directories 0755 whatever the umask (nginx reads them as www-data).
sub build_landing ($self) {
    my $src = $self->landing_source;
    return () if $src->{source} eq 'www';
    my $dir = $self->landing_dir;
    my $stock = $self->landing_html;
    my %want = ('index.html' => \$stock);                                          # a reference: the text itself
    my $theme = _tree($self->landing_etc);
    $want{$_} = $theme->{$_} for keys %$theme;                                     # a path: the admin's file
    my $bytes = sub ($v) { ref $v ? $$v : slurp($v) };
    my $have = _tree($dir);
    my $same = keys %$have == keys %want && !grep { !$have->{$_} || slurp($have->{$_}) ne $bytes->($want{$_}) } keys %want;
    return () if $same;
    my $what = $src->{source} eq 'theme' ? "$src->{files} file" . ($src->{files} == 1 ? '' : 's') . " from $src->{from} over the stock page" : 'the stock page';
    return ("would build the landing page ($what) in $dir") if $self->dry_run;
    my $new = "$dir.new";
    remove_tree($new) if -d $new;
    chmod 0755, make_path($new);
    for my $rel (sort keys %want) {
        my $d = dirname("$new/$rel");
        chmod 0755, make_path($d) unless -d $d;
        spew_atomic("$new/$rel", $bytes->($want{$rel}), 0644);
    }
    my $old = "$dir.old";
    remove_tree($old) if -d $old;
    rename $dir, $old if -d $dir;
    rename $new, $dir or die "rename $new -> $dir: $!\n";
    remove_tree($old) if -d $old;
    return ("built the landing page ($what) in $dir");
}

# ---- reconcile ----------------------------------------------------------------------

sub theme ($self) { return Hearth::Theme->new(config => $self->config->load) }

sub reconcile ($self) {
    my ($sites, $problems) = $self->sites;
    push @$problems, $self->theme->check;
    die join('; ', @$problems) . "\n" if @$problems;
    my @changed = $self->theme->build(dry_run => $self->dry_run);   # the merged skin the sites serve at /_theme/
    my $dir = $self->nginx_dir;
    my ($avail, $enabled) = ("$dir/sites-available", "$dir/sites-enabled");
    die "nginx is not installed here ($avail missing)\n" unless -d $avail;
    make_path($enabled) unless -d $enabled;
    my (%backup, $touched);
    # the landing page: the stock page with the admin's files from /etc/hearth/theme/landing over it, built into the
    # served root (landing_source; a node still serving its own files from /var/www/hearth/landing is left as it is)
    push @changed, $self->build_landing if grep { $_->{source} eq 'landing' } @$sites;
    # the request-rate zones the sites ask for, in nginx's http context (conf.d/hearth-limits.conf): written before the sites, so
    # nginx -t sees every zone a site names; gone when no site asks for one. Put back with the sites when nginx says no.
    my ($zones) = limit_zones($sites);
    my ($lf, $lt) = ($self->limits_file, $self->limits_text($zones));
    my $lold = -f $lf ? slurp($lf) : undef;
    if (($lold // '') ne $lt) {
        $backup{$lf} = $lold;
        unless ($self->dry_run) {
            if ($lt eq '') { unlink $lf }
            else { make_path(dirname($lf)) unless -d dirname($lf); spew_atomic($lf, $lt, 0644) }
        }
        push @changed, ($lt eq '' ? 'removed' : defined $lold ? 'updated' : 'wrote') . " $lf (the request-rate zones" . (%$zones ? ': ' . join(', ', sort keys %$zones) : ', none asked for now') . ')';
        $touched++;
    }
    my %want = map { ("hearth-$_->{name}.conf" => $_) } @$sites;
    for my $file (sort keys %want) {
        my $text = $self->render($want{$file});
        my $path = "$avail/$file";
        my $old = -f $path ? slurp($path) : undef;
        if (!defined $old || $old ne $text) {
            $backup{$path} = $old;
            spew_atomic($path, $text) unless $self->dry_run;
            push @changed, (defined $old ? 'updated' : 'wrote') . " site $want{$file}{name} (" . join(', ', @{ $want{$file}{hosts} }) . ')';
            $touched++;
        }
        my $link = "$enabled/$file";
        if (!-l $link || (readlink($link) // '') ne $path) {
            unless ($self->dry_run) { unlink $link; symlink $path, $link or die "cannot link $link: $!\n" }
            push @changed, "enabled site $want{$file}{name}" if defined $old && $old eq $text;   # file was fine, link was missing
            $touched++;
        }
    }
    for my $d ($avail, $enabled) {
        opendir my $dh, $d or next;
        for my $f (sort grep { /^hearth-[a-z][a-z0-9-]*\.conf$/ && !$want{$_} } readdir $dh) {
            $backup{"$d/$f"} = -l "$d/$f" ? undef : slurp("$d/$f");
            unlink "$d/$f" unless $self->dry_run;
            push @changed, "removed site " . ($f =~ s/^hearth-(.*)\.conf$/$1/r) if $d eq $avail;
            $touched++;
        }
        closedir $dh;
    }
    # the nginx exporter's two needs, while metrics are wanted here (gone otherwise)
    if (my @m = Hearth::Exporters::stub_status($self)) { push @changed, @m; $touched++ }
    push @changed, Hearth::Exporters::nginx_exporter_dropin($self);
    if (my ($landing) = grep { $_->{default} } @$sites) {
        if (-e "$enabled/default") {
            unlink "$enabled/default" unless $self->dry_run;
            push @changed, "disabled nginx's stock default site (the landing site answers for unknown hosts now)";
            $touched++;
        }
    }
    my $pending = delete $self->{reload_pending};    # a certificate change that waited for this turn
    delete $self->{reconcile_ahead};
    if ($touched && !$self->dry_run) {
        my ($rc, $out, $err) = $self->runner->('nginx', '-t');
        if ($rc != 0) {
            for my $p (sort keys %backup) { defined $backup{$p} ? spew_atomic($p, $backup{$p}) : unlink $p }
            die "nginx rejected the new configuration; the previous files were put back: " . errmsg($err || $out) . "\n";
        }
        my @r = eval { $self->_reload_nginx };
        if (my $e = $@) {           # nginx kept its previous configuration: the files go back to what it serves, so the next apply tries again
            for my $p (sort keys %backup) { defined $backup{$p} ? spew_atomic($p, $backup{$p}) : unlink $p }
            die $e =~ s/\n\z//r . "; the previous files were put back\n";
        }
        push @changed, @r;
    }
    elsif ($pending && !$self->dry_run) { push @changed, $self->_reload_nginx }
    unless ($self->dry_run) { my $f = $self->followed_file; eval { make_path(dirname($f)); spew_atomic($f, $self->_followed_text($sites), 0644) } }   # what follow_domains compares
    return @changed;
}

# reload nginx when it runs. A reload is asynchronous: the master re-reads the
# config and swaps its workers; wait for the old workers to go, so the new sites
# answer the moment this returns (and `hearth apply && curl` means something).
# ---- forget: hearth's sites go, nginx's stock default site comes back -------------------------

sub forget ($self) {
    my @changed;
    my $dir = $self->nginx_dir;
    my ($avail, $enabled) = ("$dir/sites-available", "$dir/sites-enabled");
    for my $d ($enabled, $avail) {
        opendir my $dh, $d or next;
        my @f = sort grep { /^hearth-[a-z][a-z0-9-]*\.conf$/ } readdir $dh;
        closedir $dh;
        for my $f (@f) {
            unlink "$d/$f" unless $self->dry_run;
            push @changed, 'removed site ' . ($f =~ s/^hearth-(.*)\.conf$/$1/r) . " ($d/$f)" if $d eq $avail;
        }
    }
    if (-f "$avail/default" && !-e "$enabled/default" && !-l "$enabled/default") {
        symlink "$avail/default", "$enabled/default" unless $self->dry_run;
        push @changed, "put nginx's stock default site back";
    }
    if (-f $self->limits_file) {
        unlink $self->limits_file unless $self->dry_run;
        push @changed, 'removed the request-rate zones (' . $self->limits_file . ')';
    }
    if (-d $self->landing_dir) {                      # built from the stock page and /etc/hearth/theme/landing: apply makes it again
        remove_tree($self->landing_dir) unless $self->dry_run;
        push @changed, 'removed the built landing page (' . $self->landing_dir . ')';
    }
    push @changed, Hearth::Exporters::remove_nginx_bits($self);
    return @changed;
}

# for `hearth status --json` (an edge node asks every node this): the host names served here
sub status_extra ($self) {
    my ($sites) = eval { $self->sites };
    my %h; $h{$_} = 1 for map { @{ $_->{hosts} // [] } } @{ $sites // [] };
    # balance: the sites a feature asks the edges to share otherwise than round robin (chat: hash), host -> mode
    my %b; for my $site (grep { defined $_->{balance} } @{ $sites // [] }) { my $m = Hearth::Edge::balance_mode($site->{balance}) // next; next if $m eq 'round_robin'; $b{$_} = $m for @{ $site->{hosts} } }
    return { hosts => [ sort keys %h ], ($self->tls && $self->edges ? (edge_port => $self->edge_port) : ()), (%b ? (balance => \%b) : ()) };
}
# the firewall feature: 80 and 443 to the world, the edge listener only from the edges
sub firewall_ports ($self) {
    my @edges = $self->edges;
    return ({ port => 80, proto => 'tcp' }, { port => 443, proto => 'tcp' },
            (@edges && $self->tls ? ({ port => $self->edge_port, proto => 'tcp', from => [ map { /\// ? $_ : "$_/32" } @edges ] }) : ()));
}

# the landing's old home: whatever the admin put there is theirs, so it is data (the built root is derived and forget
# removes it; the files under /etc/hearth/theme/landing are config, like the skin's, and stay)
sub data ($self) { return -d $self->www_dir ? ({ what => 'the landing site files', path => $self->www_dir }) : () }

sub _reload_nginx ($self) {
    my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', 'nginx.service');
    return () unless $arc == 0;
    my %old = map { $_ => 1 } $self->_workers;
    my $since = POSIX::strftime('%Y/%m/%d %H:%M:%S', localtime(time - 1));   # nginx's error log stamps, local time: what this reload logged
    my ($rrc, $rout, $rerr) = $self->runner->('systemctl', '--no-ask-password', 'reload', '--', 'nginx.service');
    die "nginx reload failed: " . errmsg($rerr || $rout) . "\n" if $rrc != 0;
    return 'reloaded nginx' unless %old;        # no worker in sight to watch (a /proc not ours): nothing to wait on
    # The master, told to reload, parses the config, opens the new listen sockets, spawns new workers
    # and then asks the old ones to quit once their requests are done. The new sites (and a new :443)
    # are live the moment a new worker exists -- its sockets were opened before it -- so that is what
    # is waited for, up to reload_wait seconds (a loaded machine takes its time: CI saw more than 5 s),
    # and then for the old workers to go, so a request made the moment this returns is the new
    # config's for sure. Either wait running out is said, not hidden.
    my ($live, $settled) = $self->_swap_wait(\%old);
    return 'reloaded nginx' if $settled;
    return 'reloaded nginx (old workers still finishing requests)' if $live;
    # A port nginx could not open is no lost signal: the master refused the whole new configuration and serves the old
    # one; another reload cannot change that (_bind_refused restarts nginx or fails).
    if (defined(my $r = $self->_bind_refused($since))) { return $r }
    # No new worker in the whole wait. A SIGHUP that lands while the master is still busy with the
    # previous one is lost (signals do not queue), and systemd folds a reload asked while one is
    # running into it: either way the new sites sit unserved (CI met it right after the certificates
    # feature's own reload). Ask once more before giving up, and say what nginx logged if that fails too.
    ($rrc, $rout, $rerr) = $self->runner->('systemctl', '--no-ask-password', 'reload', '--', 'nginx.service');
    die "nginx reload failed: " . errmsg($rerr || $rout) . "\n" if $rrc != 0;
    ($live, $settled) = $self->_swap_wait(\%old);
    return 'reloaded nginx (asked twice: the first reload spawned no workers)' if $settled;
    return 'reloaded nginx (asked twice; old workers still finishing requests)' if $live;
    if (defined(my $r = $self->_bind_refused($since))) { return $r }
    return 'reloaded nginx (its workers have not swapped yet after two reloads: the new sites answer once they have; nginx said: ' . $self->_nginx_emerg($since) . ')';
}

# wait up to reload_wait seconds for a worker that is not in %$old (the new config is live from then),
# then for the old ones to go; (live, settled)
sub _swap_wait ($self, $old) {
    my ($live, $settled) = (0, 0);
    my $until = time + ($self->{reload_wait} // 15);
    while (1) {
        my @now = $self->_workers;
        $live ||= grep { !$old->{$_} } @now;
        $settled = $live && !grep { $old->{$_} } @now;
        last if $settled || time >= $until;
        select(undef, undef, undef, 0.1);
    }
    return ($live, $settled);
}

# the last [emerg] line of nginx's error log (stamped at or after $since when given: this reload's), or a word saying
# there is none. nginx tries a busy port five times and ends with "still could not bind()": the bind() line before it
# names the address. Who holds the port is asked of ss right then (the holder may be gone later).
sub _nginx_emerg ($self, $since = undef) {
    my ($msg, $port) = $self->_emerg_line($since);
    return $msg unless defined $port;
    return $msg . '; held by: ' . $self->_port_holders($port);
}
sub _emerg_line ($self, $since = undef) {
    my $log = $self->{nginx_error_log} // '/var/log/nginx/error.log';
    open my $fh, '<', $log or return ('nothing (no readable error log)');
    my ($last, $bind);
    while (my $l = <$fh>) {
        next unless $l =~ /\[emerg\]/;
        next if defined $since && (($l =~ m{^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)})[0] // '') lt $since;
        $last = $l;
        $bind = $l if $l =~ /bind\(\) to \S+:\d+ failed/;
    }
    return ('nothing (no emerg line in the error log' . (defined $since ? ' since the reload' : '') . ')') unless defined $last;
    $last = $bind if defined $bind && $last =~ /still could not bind\(\)/;
    my $msg = $last =~ s/^.*\[emerg\]\s*//r =~ s/\s+$//r;
    my ($port) = $msg =~ /bind\(\) to \S+:(\d+) failed/;
    return ($msg, $port);
}
sub _port_holders ($self, $port) {
    my ($rc, $out) = $self->runner->('ss', '-ltnpH', "sport = :$port");
    return wantarray ? (undef) : 'unknown (ss failed)' if $rc != 0;
    my @held = map { s/^\s+|\s+$//gr } grep { /\S/ } split /\n/, $out // '';
    return @held if wantarray;
    return @held ? join(' | ', @held) : 'nobody now';
}
# this reload's last word in the error log is a port nginx could not open: undef when it is not. Held by another
# program: fail, naming it. Held by nginx alone: its own old listener is in the way -- a reload cannot move a
# listener between the wildcard and named addresses (features.web.listen changed, or the package's stock site still
# held the wildcard), as the old socket stays open while the new one is bound -- so nginx is restarted, a moment
# without answers, and what the restart says is the answer.
sub _bind_refused ($self, $since) {
    my ($msg, $port) = $self->_emerg_line($since);
    return undef unless defined $port;
    my @held = $self->_port_holders($port);
    my $who = !@held ? 'nobody now' : !defined $held[0] ? 'unknown (ss failed)' : join(' | ', @held);
    if (!grep { defined && !/"nginx"/ } @held) {
        my $t = POSIX::strftime('%Y/%m/%d %H:%M:%S', localtime(time - 1));
        my ($rc, $out, $err) = $self->runner->('systemctl', '--no-ask-password', 'restart', '--', 'nginx.service');
        return "restarted nginx (a reload could not open $port: $msg, held by its own old listener; a reload cannot move a listener between addresses)" if $rc == 0;
        my ($m2, $p2) = $self->_emerg_line($t);
        die "nginx did not start again after a restart: " . (defined $p2 ? "$m2; held by: " . $self->_port_holders($p2) : errmsg($err || $out) . "; nginx said: $m2") . "\n";
    }
    die "nginx refused the new configuration and still serves the previous one: $msg; held by: $who"
      . ' -- free the port, or name the addresses the sites answer on (features.web.listen, docs/web.md)' . "\n";
}

# the certificates feature (re)issued the node certificate: nginx must re-read it. Inside an apply
# that reconciles this module later (apply says so with reconcile_ahead), the reload waits for that
# turn: the sites may change too, and nginx is reloaded once, not twice a second apart.
sub tls_changed ($self) {
    return $self->_reload_nginx unless $self->{reconcile_ahead} || $self->certs_suite;
    $self->{reload_pending} = 1;
    return ('the certificate changed: nginx reloads when the web feature is applied') if $self->{reconcile_ahead};
    # scope suite: a bundle may have come that holds a site's host, and the site then names that bundle's files -- the
    # sites are rendered again (reconcile reloads nginx, for the pending change too)
    return $self->reconcile;
}

# PIDs of the nginx worker processes (from /proc; HEARTH_PROC points tests elsewhere)
sub _workers ($self) {
    my $proc = $ENV{HEARTH_PROC} // '/proc';
    opendir my $dh, $proc or return ();
    my @w;
    for my $pid (grep { /^\d+$/ } readdir $dh) {
        open my $fh, '<', "$proc/$pid/cmdline" or next;
        my $cmd = <$fh> // '';
        close $fh;
        push @w, $pid if $cmd =~ /^nginx: worker process/;
    }
    closedir $dh;
    return @w;
}

sub check ($self) {
    my ($sites, $problems) = eval { $self->sites };
    return { problems => [ errmsg($@) ], notes => [] } if $@;
    my @notes;
    push @$problems, $self->theme->check;
    push @$problems, "fleet.edges: '$_' is not an IPv4 address" for grep { !Hearth::Util::valid_ipv4($_) } $self->edges;
    push @notes, 'fleet.edges is set but this node has no TLS yet (hearth enable certificates): the edge listener needs it' if $self->edges && !$self->tls;
    if (my $certs = $self->certs_suite) {         # scope suite: one certificate per server block, the first host's bundle
        for my $s (@$sites) {
            my %b = map { ((($certs->files_for($_) // {})->{bundle} // '(none)') => 1) } @{ $s->{hosts} };
            push @notes, "site $s->{name}: its hosts are in different bundles (" . join(', ', sort keys %b) . '): it is served with the first host\'s -- split the site by domain' if keys %b > 1;
        }
    }
    for my $s (grep { $_->{kind} eq 'root' && $_->{source} ne 'landing' } @$sites) {
        push @notes, "site $s->{name}: root $s->{root} does not exist yet" unless -d $s->{root};
    }
    # the landing's files on this node only (the old place), or left behind there once moved
    if (grep { $_->{source} eq 'landing' } @$sites) {
        my $ls = $self->landing_source;
        push @notes, "the landing's files live in $ls->{from} on this node only: move them to " . $self->landing_etc . ' so hearth export | import carries them' if $ls->{source} eq 'www';
        push @notes, 'the landing page comes from ' . $self->landing_etc . '; the files left in ' . $self->www_dir . '/landing are not served any more (remove them)' if $ls->{www_stale};
    }
    # the daemons' metrics paths are served by the default server; with no hearth site as the default the metrics
    # node's scrapes by address land in whatever answers unknown hosts here, and find nothing
    if (my @m = grep { defined $_->{metrics} } @$sites) {
        push @notes, 'the metrics node scrapes ' . join(', ', map { $_->{name} } @m) . ' at /_hearth/metrics/<site>/ on the default server, and no hearth site is the default here (features.web.landing, default_server): it will find nothing'
            if Hearth::Exporters::on($self) && defined Hearth::Exporters::node($self) && !grep { $_->{default} } @$sites;
    }
    # nginx running but not answering (or failing) for base_domain is a problem a unit check misses
    my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', 'nginx.service');
    if ($arc == 0) {
        my $res = $self->{http} ? $self->{http}->($self->base_domain) : Hearth::Util::http_get(host => $self->base_domain, path => '/', peer => '127.0.0.1', port => 80);
        push @$problems, q(nginx is running but ) . ($res->{status} == 599 ? q(not answering on 127.0.0.1:80) : "answers HTTP $res->{status} for " . $self->base_domain) if !$res->{success} && $res->{status} >= 500;
        # a port the sites need, held by another program and not by nginx: nginx could not open it and kept an older
        # configuration (a reload never says so to systemd). Only when ss lists someone: nobody at all is the probe's to say.
        for my $port (80, ($self->tls ? 443 : ())) {
            my ($rc, $out) = $self->runner->('ss', '-ltnpH', "sport = :$port");
            next if $rc != 0;
            my @held = grep { /\S/ } split /\n/, $out // '';
            next if !@held || grep { /"nginx"/ } @held;
            next if grep { !/users:\(/ } @held;     # not root (hearth status as a user): ss names no process, so nobody can be told apart
            push @$problems, "nginx does not listen on :$port: " . join(' | ', map { s/^\s+|\s+$//gr } @held)
              . ' holds it -- free the port, or name the addresses the sites answer on (features.web.listen, docs/web.md)';
        }
    }
    return Hearth::Exporters::merge_check($self, { problems => $problems, notes => \@notes });
}

sub status_text ($self) {
    my ($sites, $problems) = eval { $self->sites };
    return 'sites: config error' if $@ || @$problems;
    my $avail = $self->nginx_dir . '/sites-available';
    my $missing = grep { !-f "$avail/hearth-$_->{name}.conf" } @$sites;
    my $n = @$sites;
    return sprintf('%d site%s%s', $n, $n == 1 ? '' : 's', $missing ? " ($missing not written yet: hearth apply)" : '');
}

# ---- verbs ---------------------------------------------------------------------------

sub cmd_sites ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth web sites [--json]\n" if @args;
    my ($sites, $problems) = $self->sites;
    my $dir = $self->nginx_dir;
    my @rows = map { {
        %$_, file => "$dir/sites-available/hearth-$_->{name}.conf",
        written => (-f "$dir/sites-available/hearth-$_->{name}.conf" ? 1 : 0), enabled => (-l "$dir/sites-enabled/hearth-$_->{name}.conf" ? 1 : 0),
    } } @$sites;
    if ($self->opt('json')) { $self->json({ sites => \@rows, problems => $problems }); return @$problems ? 1 : 0 }
    $self->say(table([ 'SITE', 'HOSTS', 'SERVES', 'FROM', 'STATE' ],
        map { [ $_->{name} . ($_->{default} ? ' (default)' : ''), join(' ', @{ $_->{hosts} }), ($_->{kind} eq 'proxy' ? "proxy $_->{proxy}" : $_->{kind} eq 'redirect' ? "redirect $_->{redirect}" : $_->{root}) . ($_->{name_redirect} ? " ($_->{name_redirect}{from} -> $_->{name_redirect}{to})" : ''), $_->{source},
                $_->{written} && $_->{enabled} ? 'in place' : $_->{written} ? 'written, not enabled' : 'not written (hearth apply)' ] } @rows)) if @rows;
    $self->say('no sites') unless @rows;
    $self->say(($_->{whole} ? "site $_->{name} left out" : "site $_->{name}: left out " . join(' ', @{ $_->{hosts} })) . ' (under a removed domain: hearth domains list)') for @{ $self->{left_out} // [] };
    $self->say_err("problem: $_") for @$problems;
    return @$problems ? 1 : 0;
}

sub cmd_theme ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth web theme [--json]\n" if @args;
    my $t = $self->theme;
    my @problems = $t->check;
    my $rows = $t->origins;
    my $built = Hearth::Theme::built_dir();
    my $ls = $self->landing_source;
    if ($self->opt('json')) { $self->json({ skin => $t->skin, product => $t->product, built => $built, files => [ map { { name => $_->[0], from => $_->[1] } } @$rows ], landing => $ls, problems => \@problems }); return @problems ? 1 : 0 }
    $self->say('skin: ' . $t->skin . '   product: ' . $t->product . '   served from ' . $built . (-d $built ? '' : ' (not built yet: hearth apply)'));
    $self->say(table([ 'FILE', 'FROM' ], map { [ $_->[0], $_->[1] ] } @$rows));
    $self->say('change the look: put a file of the same name in ' . Hearth::Theme::etc_dir() . '/' . $t->skin . '/ and run hearth apply (docs/theme.md)');
    $self->say('landing: ' . $self->landing_text($ls));
    $self->say_err("problem: $_") for @problems;
    return @problems ? 1 : 0;
}

# one line on where the landing page comes from, for `hearth web theme`
sub landing_text ($self, $ls = $self->landing_source) {
    my $built = $self->landing_dir . (-d $self->landing_dir ? '' : ' (not built yet: hearth apply)');
    return "$ls->{files} file" . ($ls->{files} == 1 ? '' : 's') . " from $ls->{from}/ over the stock page, served from $built" . ($ls->{www_stale} ? ' (the files left in ' . $self->www_dir . '/landing are not served: remove them)' : '') if $ls->{source} eq 'theme';
    return "$ls->{from}/, this node's own files (move them to " . $self->landing_etc . '/ so hearth export | import carries them)' if $ls->{source} eq 'www';
    return "the stock page, served from $built (your own page: files in " . $self->landing_etc . '/, then hearth apply)';
}

sub cmd_render ($self, @args) {
    $self->getopts(\@args);
    my $name = shift @args;
    die "usage: hearth web render <name>\n" if !defined $name || @args;
    my ($sites, $problems) = $self->sites;
    my ($s) = grep { $_->{name} eq $name } @$sites;
    die "web: no site named '$name' (hearth web sites)\n" unless $s;
    print { $self->{cli}{out} } $self->render($s);
    return 0;
}

sub cmd_test ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth web test\n" if @args;
    my ($rc, $out, $err) = $self->runner->('nginx', '-t');
    $self->say(errmsg($err || $out) || ($rc == 0 ? 'nginx: configuration ok' : 'nginx -t failed'));
    return $rc == 0 ? 0 : 1;
}

1;
