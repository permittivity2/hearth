package Hearth::Notes::App;
use Mojo::Base 'Mojolicious', -signatures;
use Hearth;
use Hearth::Config;
use Hearth::DB::Client;
use Hearth::Identity::Store;
use Hearth::Notes::Store;

# The notes app: one person's notes, behind the login. Runs as hearth-notes
# behind nginx (notes.<base_domain>, a web site with auth: nginx asks the login
# service who the visitor is before anything reaches us). The app does not
# trust that alone: it reads the session cookie itself (identity.sessions,
# the same table the login service writes) and sends strangers to sign in.
#
#   GET  /healthz           {"ok":true,"hearthd":"0.36.0","db":"ok"}
#   GET  /                  the list, pinned first (?q=words searches title and body)
#   GET  /new  POST /new    a new note
#   GET  /n/<id>            the editor; POST /n/<id> saves title + body + revision
#                           (an older revision is refused with the newer text shown: nothing is merged, nothing lost)
#   POST /n/<id>/pin        on=1|0;  POST /n/<id>/trash, /n/<id>/restore, /n/<id>/destroy (from the trash only)
#   GET  /n/<id>/text       the note as text/plain
#   GET  /trash             what is in the trash; POST /trash/empty
#   GET  /export            every note (trash included) as JSON, to keep or take elsewhere
#
# The same as JSON, for a cookie or `Authorization: Bearer <session id>`:
#   GET  /api/notes[?q=]    POST /api/notes {title, body, pinned}
#   GET  /api/notes/<id>    PUT /api/notes/<id> {title, body, revision} (409 with the current note when stale)
#   DELETE /api/notes/<id>  (to the trash)   POST /api/notes/<id>/restore
# POSTs must come from a page of ours (Origin or Referer under base_domain), or
# carry a bearer token.

has hearth      => sub ($self) { Hearth::Config->new->load };
has base_domain => sub ($self) { $self->hearth->{base_domain} };
has cookie_name => 'hearth_session';
sub fcfg ($self) { my $f = $self->hearth->{features}{notes}; return ref $f eq 'HASH' ? $f : {} }
has max_note_kb => sub ($self) { $self->fcfg->{max_note_kb} // 1024 };    # a body's size limit
has trash_days  => sub ($self) { $self->fcfg->{trash_days} // 30 };

# the two stores -- notes, and identity for the session -- on one database handle
# that is checked before use: a restart of postgres must not leave us answering
# 503 until someone restarts the daemon
sub store    ($self, @set) { return $self->_store('store', 'Hearth::Notes::Store', @set) }
sub identity ($self, @set) { return $self->_store('identity', 'Hearth::Identity::Store', @set) }
sub _store ($self, $key, $class, @set) {
    if (@set) { $self->{$key} = $set[0]; return $self }
    if (my $s = $self->{$key}) {
        return $s unless $s->can('dbh') && $s->dbh && $s->dbh->can('ping');     # a fake store in tests
        return $s if eval { $s->dbh->ping };
        delete $self->{store}; delete $self->{identity};                        # one handle under both: remake both
    }
    my $other = $self->{ $key eq 'store' ? 'identity' : 'store' };
    my $dbh = ($other && $other->can('dbh') && $other->dbh) ? $other->dbh : Hearth::DB::Client->connect($self->hearth);
    return $self->{$key} = $class->new(dbh => $dbh);
}

sub startup ($self) {
    $self->secrets([ _random(32) ]);          # only for Mojolicious' own flash cookie; sessions live in the database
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
    # the login service's addresses, with the scheme this request came in on
    $self->helper(login_base => sub ($c) { ($c->req->url->to_abs->scheme // 'http') . '://login.' . $self->base_domain });
    $self->helper(note_title => sub ($c, $n) { return _title_of($n) });
    $self->helper(preview => sub ($c, $n) { return _preview_of($n) });
    $self->helper(stamp => sub ($c, $ts) { return defined $ts ? substr("$ts", 0, 16) : '' });
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    my $me = $r->under('/')->to('main#signed_in');
    $me->get('/')->to('main#index');
    $me->get('/new')->to('main#new_form');
    $me->get('/trash')->to('main#trash_list');
    $me->get('/export')->to('main#export');
    $me->get('/n/:id' => [id => qr/\d+/])->to('main#edit');
    $me->get('/n/:id/text' => [id => qr/\d+/])->to('main#text');
    my $act = $me->under('/')->to('main#same_origin');
    $act->post('/new')->to('main#create');
    $act->post('/n/:id' => [id => qr/\d+/])->to('main#save');
    $act->post('/n/:id/pin' => [id => qr/\d+/])->to('main#pin');
    $act->post('/n/:id/trash' => [id => qr/\d+/])->to('main#trash');
    $act->post('/n/:id/restore' => [id => qr/\d+/])->to('main#restore');
    $act->post('/n/:id/destroy' => [id => qr/\d+/])->to('main#destroy');
    $act->post('/trash/empty')->to('main#empty_trash');
    # the JSON API
    my $api = $me->under('/api');
    $api->get('/notes')->to('main#api_list');
    $api->get('/notes/:id' => [id => qr/\d+/])->to('main#api_get');
    my $apiw = $api->under('/')->to('main#same_origin');
    $apiw->post('/notes')->to('main#api_create');
    $apiw->put('/notes/:id' => [id => qr/\d+/])->to('main#api_save');
    $apiw->delete('/notes/:id' => [id => qr/\d+/])->to('main#api_trash');
    $apiw->post('/notes/:id/restore' => [id => qr/\d+/])->to('main#api_restore');
}

# a note's title for a list or a tab: the title, else the first line of the body, else Untitled
sub _title_of ($n) {
    my $t = $n->{title} // '';
    $t =~ s/^\s+|\s+$//g;
    return $t if length $t;
    my $body = $n->{body} // $n->{preview} // '';
    my ($first) = grep { /\S/ } split /\n/, $body;
    $first //= '';
    $first =~ s/^\s+|\s+$//g;
    $first = substr($first, 0, 77) . '...' if length($first) > 80;
    return length $first ? $first : 'Untitled';
}
# the start of the body for a list row -- after the line that stands in for the title
sub _preview_of ($n) {
    my $body = $n->{preview} // $n->{body} // '';
    my @lines = grep { /\S/ } split /\n/, $body;
    shift @lines if @lines && !length($n->{title} // '' =~ s/^\s+|\s+$//gr);
    my $p = join ' ', @lines;
    $p =~ s/\s+/ /g; $p =~ s/^\s+|\s+$//g;
    $p = substr($p, 0, 117) . '...' if length($p) > 120;
    return $p;
}

sub _random ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

package Hearth::Notes::App::Controller::Main;
use Mojo::Base 'Mojolicious::Controller', -signatures;
use Mojo::Util ();
use Hearth;

sub healthz ($c) {
    my $db = eval { $c->app->store->count_all; 'ok' } // 'error';
    $c->res->headers->cache_control('no-store');
    $c->render(json => { ok => ($db eq 'ok' ? \1 : \0), hearthd => $Hearth::VERSION, db => $db }, status => ($db eq 'ok' ? 200 : 503));
}

sub is_api ($c) { return $c->req->url->path->to_string =~ m{^/api(?:/|$)} ? 1 : 0 }

# under('/'): a session, or off to the login (and back here afterwards); the API gets a 401
sub signed_in ($c) {
    $c->res->headers->cache_control('no-store');
    return 1 if $c->current;
    return $c->render(json => { error => 'not signed in' }, status => 401) && undef if $c->is_api;
    $c->redirect_to($c->login_base . '/login?next=' . Mojo::Util::url_escape($c->req->url->to_abs->to_string));
    return undef;
}

# a POST must come from a page under base_domain -- or carry a bearer token (no browser, no CSRF)
sub same_origin ($c) {
    return 1 if ($c->req->headers->authorization // '') =~ /^Bearer\s/;
    my $src = $c->req->headers->origin // $c->req->headers->referrer // '';
    my ($host) = $src =~ m{^https?://([^/:]+)} ? lc $1 : ('');
    my $bd = $c->app->base_domain;
    return 1 if length $host && ($host eq $bd || $host =~ /\.\Q$bd\E$/ || $host eq lc($c->req->url->to_abs->host // ''));
    return $c->render(json => { error => "this request did not come from a page of $bd" }, status => 403) && undef if $c->is_api;
    $c->render(text => "This request did not come from a page of $bd.\n", status => 403);
    return undef;
}

sub acct ($c) { return $c->current->{account_id} }

# title and body from the form or the JSON body, cleaned; an error message when they will not do
sub fields ($c) {
    my $j = $c->is_api ? ($c->req->json // {}) : {};
    my $title = $j->{title} // $c->param('title') // '';
    my $body  = $j->{body}  // $c->param('body')  // '';
    for ($title, $body) { s/\r\n?/\n/g }
    $title =~ s/\s+/ /g; $title =~ s/^\s+|\s+$//g;
    my $max = $c->app->max_note_kb * 1024;
    my $err = length($title) > 200 ? 'The title is too long (200 characters at most).'
            : length($body) > $max ? sprintf('The note is too big (%d KB at most).', $c->app->max_note_kb) : undef;
    return (title => $title, body => $body, revision => $j->{revision} // $c->param('revision'), pinned => $j->{pinned} // $c->param('pinned'), error => $err);
}

# ---- pages -----------------------------------------------------------------------------

sub index ($c) {
    my $q = $c->param('q');
    my @notes = eval { $c->app->store->list($c->acct, q => $q) };
    my $count = eval { $c->app->store->count($c->acct) } // { notes => 0, trash => 0 };
    $c->stash(notes => \@notes, q => $q, count => $count, notice => $c->flash('notice'));
    return $c->render('index');
}

sub new_form ($c) {
    $c->stash(note => undef, title => '', body => '', revision => undef, error => undef, notice => undef);
    return $c->render('edit');
}

sub create ($c) {
    my %f = $c->fields;
    if ($f{error}) { $c->stash(note => undef, title => $f{title}, body => $f{body}, revision => undef, error => $f{error}, notice => undef); return $c->render('edit', status => 400) }
    my $n = $c->app->store->create($c->acct, title => $f{title}, body => $f{body});
    $c->flash(notice => 'Saved.');
    return $c->redirect_to("/n/$n->{note_id}");
}

sub _note ($c) {
    my $n = eval { $c->app->store->get($c->acct, $c->param('id')) };
    return $n if $n;
    $c->is_api ? $c->render(json => { error => 'no such note' }, status => 404) : $c->render(text => "No such note.\n", status => 404);
    return undef;
}

sub edit ($c) {
    my $n = $c->_note or return;
    $c->stash(note => $n, title => $n->{title}, body => $n->{body}, revision => $n->{revision}, error => undef, notice => $c->flash('notice'));
    return $c->render('edit');
}

sub save ($c) {
    my $n = $c->_note or return;
    my %f = $c->fields;
    my $err = $f{error} // ($n->{deleted_at} ? 'This note is in the trash; restore it first.' : undef);
    my $saved = $err ? undef : $c->app->store->save($c->acct, $n->{note_id}, title => $f{title}, body => $f{body}, revision => $f{revision} // -1);
    if ($saved) { $c->flash(notice => 'Saved.'); return $c->redirect_to("/n/$n->{note_id}") }
    # a stale revision: show what is there now next to what was typed, and let the next save decide
    my $cur = $err ? $n : $c->app->store->get($c->acct, $n->{note_id});
    $err //= 'This note was saved somewhere else after you opened it. Your text is below, unsaved; the saved version is further down. Save again to keep yours.';
    $c->stash(note => $cur, title => $f{title}, body => $f{body}, revision => $cur->{revision}, error => $err, notice => undef, conflict => ($f{error} || $n->{deleted_at}) ? undef : $cur);
    return $c->render('edit', status => $f{error} ? 400 : 409);
}

sub _done ($c, $n, $what, $to) {
    return $c->render(text => "No such note.\n", status => 404) unless $n;
    $c->flash(notice => $what) if $what;
    return $c->redirect_to($to);
}
sub pin ($c) {
    my $on = $c->param('on') ? 1 : 0;
    my $n = $c->app->store->set_pinned($c->acct, $c->param('id'), $on);
    return $c->_done($n, ($on ? 'Pinned.' : 'Unpinned.'), '/n/' . $c->param('id'));
}
sub trash   ($c) { return $c->_done($c->app->store->trash($c->acct, $c->param('id')), 'Moved to the trash.', '/') }
sub restore ($c) { return $c->_done($c->app->store->restore($c->acct, $c->param('id')), 'Restored.', '/n/' . $c->param('id')) }
sub destroy ($c) { return $c->_done($c->app->store->destroy($c->acct, $c->param('id')), 'Deleted for good.', '/trash') }
sub empty_trash ($c) {
    my $n = $c->app->store->empty_trash($c->acct);
    $c->flash(notice => $n == 1 ? '1 note deleted for good.' : "$n notes deleted for good.");
    return $c->redirect_to('/trash');
}

sub trash_list ($c) {
    my @notes = eval { $c->app->store->list($c->acct, trash => 1) };
    $c->stash(notes => \@notes, notice => $c->flash('notice'), q => undef);
    return $c->render('trash');
}

sub text ($c) {
    my $n = $c->_note or return;
    my $name = (_safe_name(Hearth::Notes::App::_title_of($n)) || "note-$n->{note_id}") . '.txt';
    $c->res->headers->content_disposition(qq{inline; filename="$name"});
    return $c->render(text => (length $n->{title} ? "$n->{title}\n\n" : '') . $n->{body} . ($n->{body} =~ /\n\z/ ? '' : "\n"), format => 'txt');
}
sub _safe_name ($t) { $t = lc $t; $t =~ s/[^a-z0-9]+/-/g; $t =~ s/^-+|-+$//g; return substr($t, 0, 60) }

sub export ($c) {
    my @all = $c->app->store->all_of($c->acct);
    my @d = (localtime)[5, 4, 3];
    $c->res->headers->content_disposition(sprintf('attachment; filename="notes-%04d-%02d-%02d.json"', $d[0] + 1900, $d[1] + 1, $d[2]));
    return $c->render(json => [ map { _json_note($_) } @all ]);
}
sub _json_note ($n) { return Hearth::Notes::Store::as_json($n) }

# ---- the JSON API -----------------------------------------------------------------------

sub api_list ($c) {
    my @notes = $c->app->store->list($c->acct, q => $c->param('q'), trash => ($c->param('trash') ? 1 : 0));
    return $c->render(json => { notes => [ map { _json_note($_) } @notes ] });
}
sub api_get ($c) { my $n = $c->_note or return; return $c->render(json => _json_note($n)) }
sub api_create ($c) {
    my %f = $c->fields;
    return $c->render(json => { error => $f{error} }, status => 400) if $f{error};
    my $n = $c->app->store->create($c->acct, title => $f{title}, body => $f{body}, pinned => $f{pinned});
    return $c->render(json => _json_note($n), status => 201);
}
sub api_save ($c) {
    my $n = $c->_note or return;
    my %f = $c->fields;
    return $c->render(json => { error => $f{error} }, status => 400) if $f{error};
    return $c->render(json => { error => 'revision is required (the one you read)' }, status => 400) unless defined $f{revision} && $f{revision} =~ /^\d+$/;
    return $c->render(json => { error => 'the note is in the trash' }, status => 409) if $n->{deleted_at};
    my $saved = $c->app->store->save($c->acct, $n->{note_id}, title => $f{title}, body => $f{body}, revision => $f{revision});
    return $c->render(json => { error => 'stale revision', current => _json_note($c->app->store->get($c->acct, $n->{note_id})) }, status => 409) unless $saved;
    $c->app->store->set_pinned($c->acct, $n->{note_id}, $f{pinned}) if defined $f{pinned};
    return $c->render(json => _json_note($c->app->store->get($c->acct, $n->{note_id})));
}
sub api_trash ($c) {
    my $n = $c->_note or return;
    $c->app->store->trash($c->acct, $n->{note_id});
    return $c->render(json => { ok => \1, trashed => $n->{note_id} + 0 });
}
sub api_restore ($c) {
    my $n = $c->_note or return;
    return $c->render(json => { error => 'the note is not in the trash' }, status => 409) unless $n->{deleted_at};
    $c->app->store->restore($c->acct, $n->{note_id});
    return $c->render(json => _json_note($c->app->store->get($c->acct, $n->{note_id})));
}

1;

package Hearth::Notes::App;   # the templates below belong to the app class, not the controller

__DATA__

@@ layouts/notes.html.ep
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title><%= title %> - Notes</title>
<style>
body{font:17px/1.5 system-ui,sans-serif;max-width:48em;margin:0 auto;padding:0 1em 3em;color:#222}
header{display:flex;flex-wrap:wrap;gap:.6em 1em;align-items:center;padding:.8em 0;border-bottom:1px solid #eee}
header h1{font-size:1.2em;font-weight:600;margin:0}header h1 a{color:inherit;text-decoration:none}
header form.search{flex:1;display:flex;gap:.4em;min-width:12em}header form.search input{flex:1;padding:.35em .6em}
a.button,button{font:inherit;padding:.5em 1em;border:0;border-radius:4px;background:#333;color:#fff;cursor:pointer;text-decoration:none;display:inline-block}
button.small,a.small{padding:.3em .7em;background:#777;font-size:.9em}button.danger{background:#a33}
input,textarea{font:inherit;width:100%;padding:.5em;border:1px solid #bbb;border-radius:4px;box-sizing:border-box}
textarea{min-height:60vh;resize:vertical;line-height:1.45;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:15px;margin-top:.6em}
input.title{font-size:1.25em;font-weight:600;border:0;border-bottom:1px solid #ddd;border-radius:0;padding:.3em 0;margin-top:.8em}
ul.notes{list-style:none;padding:0;margin:0}ul.notes li{border-bottom:1px solid #eee}ul.notes li a{color:inherit;text-decoration:none;display:block;padding:.7em 0}
ul.notes .t{font-weight:600}ul.notes .p{color:#555;font-size:.92em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}ul.notes .m{color:#999;font-size:.8em}
.pin::before{content:"\1F4CC\00a0";font-weight:400}
.error{background:#fde8e8;border:1px solid #f5b5b5;padding:.6em .8em;border-radius:4px;margin:.8em 0}
.notice{background:#e6f4ea;border:1px solid #a8d5b5;padding:.6em .8em;border-radius:4px;margin:.8em 0}
.bar{display:flex;flex-wrap:wrap;gap:.5em;align-items:center;margin:.8em 0}.bar form{display:inline;margin:0}.bar .sp{flex:1}
pre.body{white-space:pre-wrap;word-wrap:break-word;font:15px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#f6f6f6;padding:.8em;border-radius:4px}
footer{margin-top:2.5em;color:#666;font-size:.85em}footer a{color:#666}small{color:#666}h2{font-size:1.1em;margin-top:1.6em}
</style></head><body>
<header><h1><a href="/">Notes</a></h1>
<form class="search" method="get" action="/"><input type="search" name="q" placeholder="Search" aria-label="Search" value="<%= stash('q') // '' %>"><button type="submit" class="small">Search</button></form>
<a class="button small" href="/new">New note</a></header>
<%= content %>
<footer><%= app->base_domain %> · <a href="/trash">Trash</a> · <a href="/export">Export</a> · <a href="<%= login_base %>/account">Account</a> · <a href="<%= login_base %>/logout">Sign out</a></footer>
</body></html>

@@ index.html.ep
% layout 'notes', title => (defined $q && length $q ? "Search: $q" : 'Notes');
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
% if (defined $q && length $q) {
<p><small><%= @$notes == 1 ? '1 note' : scalar(@$notes) . ' notes' %> matching "<%= $q %>" · <a href="/">all notes</a></small></p>
% }
% if (@$notes) {
<ul class="notes">
% for my $n (@$notes) {
  <li><a href="/n/<%= $n->{note_id} %>"><div class="t<%= $n->{pinned} ? ' pin' : '' %>"><%= note_title($n) %></div>
% if (length(my $p = preview($n))) {
  <div class="p"><%= $p %></div>
% }
  <div class="m"><%= stamp($n->{updated_at}) %></div></a></li>
% }
</ul>
% } elsif (defined $q && length $q) {
<p>Nothing matches. Searches look at every word of the title and the body.</p>
% } else {
<p>No notes yet. <a href="/new">Write the first one.</a></p>
% }
% if ($count->{trash}) {
<p><small><a href="/trash"><%= $count->{trash} == 1 ? '1 note' : "$count->{trash} notes" %> in the trash</a></small></p>
% }

@@ edit.html.ep
% layout 'notes', title => ($note ? note_title($note) : 'New note');
% if ($error) {
<p class="error"><%= $error %></p>
% }
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
% if ($note && $note->{deleted_at}) {
<p class="notice">This note is in the trash since <%= stamp($note->{deleted_at}) %>. It goes for good after <%= app->trash_days %> days.</p>
<h2><%= note_title($note) %></h2>
<pre class="body"><%= $note->{body} %></pre>
<div class="bar">
  <form method="post" action="/n/<%= $note->{note_id} %>/restore"><button type="submit">Restore</button></form>
  <form method="post" action="/n/<%= $note->{note_id} %>/destroy"><button type="submit" class="small danger">Delete for good</button></form>
</div>
% } else {
<form method="post" action="<%= $note ? "/n/$note->{note_id}" : '/new' %>" id="note">
% if ($note) {
  <input type="hidden" name="revision" value="<%= $revision %>">
% }
  <input class="title" name="title" placeholder="Title" maxlength="200" autocomplete="off" value="<%= $title %>"<%== $note ? '' : ' autofocus' %>>
  <textarea name="body" placeholder="Write here. Plain text; the first line stands in for a missing title." spellcheck="true"<%== $note ? ' autofocus' : '' %>><%= $body %></textarea>
  <div class="bar"><button type="submit">Save</button>
% if ($note) {
  <small>saved <%= stamp($note->{updated_at}) %> · <a href="/n/<%= $note->{note_id} %>/text">plain text</a></small>
% }
  <span class="sp"></span><small>Ctrl+S saves</small></div>
</form>
% if ($note) {
<div class="bar">
  <form method="post" action="/n/<%= $note->{note_id} %>/pin"><input type="hidden" name="on" value="<%= $note->{pinned} ? 0 : 1 %>"><button type="submit" class="small"><%= $note->{pinned} ? 'Unpin' : 'Pin to the top' %></button></form>
  <form method="post" action="/n/<%= $note->{note_id} %>/trash"><button type="submit" class="small danger">Move to the trash</button></form>
</div>
% }
% if (stash('conflict')) {
<h2>The saved version (revision <%= stash('conflict')->{revision} %>, <%= stamp(stash('conflict')->{updated_at}) %>)</h2>
% if (length stash('conflict')->{title}) {
<p><strong><%= stash('conflict')->{title} %></strong></p>
% }
<pre class="body"><%= stash('conflict')->{body} %></pre>
% }
<script>
(function () {
  var f = document.getElementById('note'); if (!f) return;
  var dirty = false;
  f.addEventListener('input', function () { dirty = true; });
  f.addEventListener('submit', function () { dirty = false; });
  window.addEventListener('beforeunload', function (e) { if (dirty) { e.preventDefault(); e.returnValue = ''; } });
  document.addEventListener('keydown', function (e) { if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); dirty = false; f.requestSubmit ? f.requestSubmit() : f.submit(); } });
})();
</script>
% }

@@ trash.html.ep
% layout 'notes', title => 'Trash';
<h2>Trash</h2>
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
<p><small>A note in the trash is deleted for good after <%= app->trash_days %> days, or when you say so here.</small></p>
% if (@$notes) {
<ul class="notes">
% for my $n (@$notes) {
  <li><a href="/n/<%= $n->{note_id} %>"><div class="t"><%= note_title($n) %></div>
% if (length(my $p = preview($n))) {
  <div class="p"><%= $p %></div>
% }
  <div class="m">in the trash since <%= stamp($n->{deleted_at}) %></div></a>
  <div class="bar"><form method="post" action="/n/<%= $n->{note_id} %>/restore"><button type="submit" class="small">Restore</button></form>
  <form method="post" action="/n/<%= $n->{note_id} %>/destroy"><button type="submit" class="small danger">Delete for good</button></form></div></li>
% }
</ul>
<form method="post" action="/trash/empty" class="bar"><button type="submit" class="danger">Empty the trash</button></form>
% } else {
<p>The trash is empty.</p>
% }
