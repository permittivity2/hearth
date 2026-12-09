package Hearth::Search::App;
use Mojo::Base 'Mojolicious', -signatures;
use Mojo::Util ();
use Hearth;
use Hearth::Config;
use Hearth::DB::Client;
use Hearth::Identity::Store;
use Hearth::Search::Sources;
use Hearth::Util qw(bool);

# The search page: one box, every app the node runs, the signed-in account's
# own things -- asked live (Hearth::Search::Sources), nothing indexed or copied.
# Runs as hearth-search behind nginx (search.<base_domain>, a web site with
# auth); reads the session cookie itself and sends strangers to sign in.
#
#   GET  /healthz           {"ok":true,"hearthd":"0.40.0","db":"ok","sources":["notes","files","calendar","contacts"]}
#   GET  /?q=words[&in=notes&in=files...]  the page
#   GET  /api/search?q=words[&in=...]      the same as JSON (cookie or Authorization: Bearer)
#
# Which sources exist here comes from the config: notes when its table is in the
# database, files when the drive feature is enabled on this node (its root is
# read in group www-data), calendar and contacts when the calendar feature is
# here. Mail is not searched here: webmail and IMAP clients do that with the
# person's own sign-in.

has hearth      => sub ($self) { Hearth::Config->new->load };
has cookie_name => 'hearth_session';
sub base_domain ($self) { return $self->hearth->{base_domain} }
sub fcfg ($self) { my $f = $self->hearth->{features}{search}; return ref $f eq 'HASH' ? $f : {} }
sub on ($self, $feature) { my $f = $self->hearth->{features}{$feature}; return ref $f eq 'HASH' && bool($f->{enabled}) ? $f : undef }

sub identity ($self, @set) {
    if (@set) { $self->{identity} = $set[0]; return $self }
    if (my $s = $self->{identity}) {
        return $s unless $s->can('dbh') && $s->dbh && $s->dbh->can('ping');
        return $s if eval { $s->dbh->ping };
        delete $self->{identity};
    }
    return $self->{identity} = Hearth::Identity::Store->new(dbh => Hearth::DB::Client->connect($self->hearth));
}

# the sources for this request's scheme (links into the other apps carry it); a fake in tests
sub sources ($self, $scheme = 'https', @set) {
    if (@set) { $self->{sources} = $set[0]; return $self }
    return $self->{sources} if $self->{sources};
    my $bd = $self->base_domain;
    my %urls = map { $_->[0] => "$scheme://$_->[1].$bd" } grep { $self->on($_->[0]) } ([ notes => 'notes' ], [ drive => 'drive' ], [ calendar => 'calendar' ]);
    my $dbh = eval { $self->identity->dbh };
    my $notes_ok = $dbh && eval { my ($ok) = $dbh->selectrow_array("SELECT to_regclass('notes.notes') IS NOT NULL"); $ok };
    my $drive = $self->on('drive');
    my $cal = $self->on('calendar');
    return Hearth::Search::Sources->new(
        dbh => ($notes_ok ? $dbh : undef), urls => \%urls,
        drive_root => ($drive ? ($ENV{HEARTH_DRIVE_ROOT} // $drive->{root} // '/srv/hearth/drive') : undef),
        radicale => ($cal ? ($cal->{listen} // 'http://127.0.0.1:5232') =~ s{/+$}{}r : undef),
    );
}

sub startup ($self) {
    $self->secrets([ _random(32) ]);
    $self->mode('production') unless $ENV{MOJO_MODE};
    push @{ $self->renderer->classes }, __PACKAGE__;
    $self->helper(current => sub ($c) {
        return $c->stash->{current} if exists $c->stash->{current};
        my $id = $c->cookie($self->cookie_name);
        if (!$id && (my $auth = $c->req->headers->authorization)) { ($id) = $auth =~ /^Bearer\s+([A-Za-z0-9]+)$/ }
        my $s = ($id && $id =~ /^[A-Za-z0-9]{32,128}$/) ? eval { $self->identity->session($id) } : undef;
        eval { $self->identity->touch_session($id) } if $s;
        return $c->stash->{current} = $s;
    });
    $self->helper(login_base => sub ($c) { ($c->req->url->to_abs->scheme // 'http') . '://login.' . $self->base_domain });
    $self->helper(human_size => sub ($c, $n) { return _human($n) });
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    my $me = $r->under('/')->to('main#signed_in');
    $me->get('/')->to('main#index');
    $me->get('/api/search')->to('main#api');
}

sub _human ($n) {
    return '' unless defined $n;
    return sprintf('%.1f GB', $n / 1073741824) if $n >= 1073741824;
    return sprintf('%.1f MB', $n / 1048576) if $n >= 1048576;
    return sprintf('%.0f KB', $n / 1024) if $n >= 1024;
    return "$n B";
}
sub _random ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

package Hearth::Search::App::Controller::Main;
use Mojo::Base 'Mojolicious::Controller', -signatures;
use Mojo::Util ();
use Hearth;

my %LABEL = (notes => 'Notes', files => 'Files', calendar => 'Calendar', contacts => 'Contacts');

sub healthz ($c) {
    my $db = eval { $c->app->identity->count_sessions; 'ok' } // 'error';
    $c->res->headers->cache_control('no-store');
    my @k = eval { $c->app->sources('https')->kinds };
    $c->render(json => { ok => ($db eq 'ok' ? \1 : \0), hearthd => $Hearth::VERSION, db => $db, sources => \@k }, status => ($db eq 'ok' ? 200 : 503));
}
sub signed_in ($c) {
    $c->res->headers->cache_control('no-store');
    return 1 if $c->current;
    return $c->render(json => { error => 'not signed in' }, status => 401) && undef if $c->req->url->path->to_string =~ m{^/api/};
    $c->redirect_to($c->login_base . '/login?next=' . Mojo::Util::url_escape($c->req->url->to_abs->to_string));
    return undef;
}

# the question, the sources asked, the answers
sub ask ($c) {
    my $q = $c->param('q') // '';
    $q =~ s/\s+/ /g; $q =~ s/^\s+|\s+$//g;
    $q = substr($q, 0, 200) if length $q > 200;
    my $src = $c->app->sources($c->req->url->to_abs->scheme // 'https');
    my @avail = $src->kinds;
    my %want = map { $_ => 1 } grep { $LABEL{$_} } @{ $c->every_param('in') };
    my @kinds = %want ? grep { $want{$_} } @avail : @avail;
    my $results = length $q ? $src->all($c->current, $q, @kinds) : {};
    return ($q, \@avail, \@kinds, $results);
}
sub index ($c) {
    my ($q, $avail, $kinds, $results) = $c->ask;
    my $total = 0; $total += $_->{total} for values %$results;
    $c->stash(q => $q, avail => $avail, kinds => $kinds, results => $results, total => $total, labels => \%LABEL, order => [ grep { exists $results->{$_} } qw(notes files calendar contacts) ]);
    return $c->render('index');
}
sub api ($c) {
    my ($q, $avail, $kinds, $results) = $c->ask;
    return $c->render(json => { error => 'q is required' }, status => 400) unless length $q;
    return $c->render(json => { q => $q, sources => $kinds, results => $results });
}

1;

package Hearth::Search::App;   # the templates below belong to the app class, not the controller

__DATA__

@@ layouts/search.html.ep
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title><%= title %> - Search</title>
<style>
body{font:17px/1.5 system-ui,sans-serif;max-width:48em;margin:0 auto;padding:0 1em 3em;color:#222}
header{padding:1em 0 .4em}header h1{font-size:1.2em;font-weight:600;margin:0 0 .5em}header h1 a{color:inherit;text-decoration:none}
form.q{display:flex;gap:.5em}form.q input[type=search]{flex:1;font:inherit;padding:.55em .8em;border:1px solid #bbb;border-radius:4px}
button{font:inherit;padding:.5em 1.1em;border:0;border-radius:4px;background:#333;color:#fff;cursor:pointer}
.in{margin:.5em 0 1em;color:#555;font-size:.9em}.in label{margin-right:.9em;white-space:nowrap}.in input{vertical-align:middle}
h2{font-size:1.05em;margin:1.6em 0 .3em;border-bottom:1px solid #eee;padding-bottom:.2em}h2 small{color:#888;font-weight:400}
ul.hits{list-style:none;padding:0;margin:0}ul.hits li{padding:.45em 0;border-bottom:1px solid #f2f2f2}
ul.hits .t a{color:inherit;text-decoration:none;font-weight:500}ul.hits .t a:hover{text-decoration:underline}
ul.hits .s{color:#555;font-size:.92em}ul.hits .s b{background:#fff3b0;font-weight:600}ul.hits .m{color:#999;font-size:.8em}
p.none{color:#666}p.err{color:#a33;font-size:.9em}footer{margin-top:2.5em;color:#666;font-size:.85em}footer a{color:#666}
</style></head><body>
<header><h1><a href="/">Search</a></h1>
<form class="q" method="get" action="/"><input type="search" name="q" placeholder="Notes, files, calendar, contacts" value="<%= $q %>" autofocus aria-label="Search"><button type="submit">Search</button>
<div class="in" style="width:100%">
% for my $k (@$avail) {
<label><input type="checkbox" name="in" value="<%= $k %>"<%== (grep { $_ eq $k } @$kinds) ? ' checked' : '' %>> <%= $labels->{$k} %></label>
% }
</div></form></header>
<%= content %>
<footer><%= app->base_domain %> · <a href="<%= login_base %>/account">Account</a> · <a href="<%= login_base %>/logout">Sign out</a></footer>
</body></html>

@@ index.html.ep
% layout 'search', title => (length $q ? "$q" : 'Search');
% if (!length $q) {
<p class="none">Everything of yours, in one box: <%= join ', ', map { lc $labels->{$_} } @$avail %>. Nothing is indexed or copied; each app is asked when you search.</p>
% } elsif (!@$order) {
<p class="none">Nothing to search here yet.</p>
% } else {
<p class="none"><%= $total == 1 ? '1 result' : "$total results" %> for "<%= $q %>"</p>
%   for my $k (@$order) {
%     my $r = $results->{$k};
<h2><%= $labels->{$k} %> <small><%= $r->{error} ? '' : $r->{total} . ($r->{more} ? ', the newest ' . scalar(@{ $r->{hits} }) . ' shown' : '') %></small></h2>
%     if ($r->{error}) {
<p class="err">Could not ask: <%= $r->{error} %></p>
%     } elsif (!@{ $r->{hits} }) {
<p class="none">Nothing.</p>
%     } else {
<ul class="hits">
%       for my $h (@{ $r->{hits} }) {
  <li><div class="t"><% if ($h->{url}) { %><a href="<%= $h->{url} %>"><%= $h->{title} %></a><% } else { %><%= $h->{title} %><% } %>
%         if ($h->{kind} eq 'folder') {
  <small>(folder)</small>
%         }
  </div>
%         if (length($h->{snippet} // '')) {
  <div class="s"><% if ($h->{snippet_html}) { %><%== $h->{snippet} %><% } else { %><%= $h->{snippet} %><% } %></div>
%         }
  <div class="m"><%= join ' · ', grep { length } $h->{when}, $h->{calendar}, $h->{book}, (defined $h->{size} ? human_size($h->{size}) : '') %></div></li>
%       }
</ul>
%     }
%   }
% }
