package Hearth::Search::App;
use Mojo::Base 'Hearth::App', -signatures;
use Hearth;
use Hearth::Search::Sources;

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

has config_ttl => 60;      # which apps are here changes with `hearth enable`: look again every minute
sub fcfg ($self) { return $self->feature('search') }

# the sources for this request: built every time (the database handle is the checked one, the
# links into the other apps carry the request's scheme, the set of apps follows the config); a fake in tests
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
    $self->hearth_startup(__PACKAGE__);
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    my $me = $r->under('/')->to('main#signed_in');
    $me->get('/')->to('main#index');
    $me->get('/api/search')->to('main#api');
}

package Hearth::Search::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;
use Hearth;

my %LABEL = (notes => 'Notes', files => 'Files', calendar => 'Calendar', contacts => 'Contacts');

sub healthz ($c) { my @k = eval { $c->app->sources('https')->kinds }; return $c->health(1, sources => \@k) }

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
<html lang="en"><head><%= theme_head(title()) %>
<style>
.search-wrap{max-width:52rem}
form.q{display:flex;gap:var(--space-2);flex-wrap:wrap}form.q .form-input{flex:1 1 14rem;min-width:0;font-size:var(--app-md);padding:var(--space-3) var(--space-4)}
.in{display:flex;flex-wrap:wrap;gap:0 var(--space-4);width:100%;margin:var(--space-2) 0 var(--space-4);color:var(--text-secondary);font-size:var(--app-sm)}.in .check{min-height:40px}
h2{margin:var(--space-6) 0 var(--space-2);padding-bottom:var(--space-1);border-bottom:1px solid var(--border)}h2 small{color:var(--text-muted);font-weight:var(--weight-normal);font-size:var(--app-sm)}
ul.hits{list-style:none}ul.hits li{padding:var(--space-3) 0;border-bottom:1px solid var(--border);overflow-wrap:anywhere}ul.hits li:last-child{border-bottom:none}
ul.hits .t a{color:var(--text-primary);font-weight:var(--weight-medium)}ul.hits .t a:hover{color:var(--silver-bright);text-decoration:underline}ul.hits .t small{color:var(--text-muted)}
ul.hits .s{color:var(--text-secondary);font-size:var(--app-sm)}ul.hits .s b{color:var(--silver-bright);background:var(--black-tertiary);font-weight:var(--weight-semibold);padding:0 2px;border-radius:var(--radius-sm)}
ul.hits .m{color:var(--text-muted);font-size:var(--app-xs)}
p.none{color:var(--text-secondary)}p.err{color:var(--error);font-size:var(--app-sm)}
.app__main .btn{min-height:40px}
@media (max-width:480px){.topbar__app{display:none}}
</style></head><body class="app">
% my $me = current();
<%= theme_header app => 'Search', email => ($me ? $me->{email} // '' : ''), home => '/' %>
<div class="app__body"><main class="app__main"><div class="search-wrap">
<form class="q" method="get" action="/" role="search"><input class="form-input" type="search" name="q" placeholder="Notes, files, calendar, contacts" value="<%= $q %>" autofocus aria-label="Search"><button type="submit" class="btn btn-primary">Search</button>
<div class="in">
% for my $k (@$avail) {
<label class="check"><input type="checkbox" name="in" value="<%= $k %>"<%== (grep { $_ eq $k } @$kinds) ? ' checked' : '' %>> <%= $labels->{$k} %></label>
% }
</div></form>
<%= content %>
</div></main></div>
<%= theme_footer %>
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
