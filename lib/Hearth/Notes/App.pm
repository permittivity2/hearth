package Hearth::Notes::App;
use Mojo::Base 'Hearth::App', -signatures;
use Hearth;
use Hearth::Markdown qw(markdown);
use Hearth::Notes::Store;

# The notes app: one person's notes, behind the login. Runs as hearth-notes
# behind nginx (notes.<base_domain>, a web site with auth: nginx asks the login
# service who the visitor is before anything reaches us). The app does not
# trust that alone: it reads the session cookie itself (identity.sessions,
# the same table the login service writes) and sends strangers to sign in.
#
#   GET  /healthz           {"ok":true,"hearthd":"0.36.0","db":"ok"}
#   GET  /                  the list, pinned first (?q=words searches title and body;
#                           ?notebook=<name> one notebook; ?pinned=1 the pinned ones)
#   GET  /new  POST /new    a new note (?notebook=<name> prefills the notebook)
#   GET  /n/<id>            the note, its Markdown rendered; the share link if it has one
#   GET  /n/<id>/edit       the editor; POST /n/<id> saves title + notebook + body + revision
#                           (an older revision is refused with the newer text shown: nothing is merged, nothing lost)
#   POST /n/<id>/pin        on=1|0;  POST /n/<id>/trash, /n/<id>/restore, /n/<id>/destroy (from the trash only)
#   POST /n/<id>/share      days=0|1|7|30 (0: never expires): a public read-only link, replacing any older one
#   POST /n/<id>/unshare    the link stops working
#   GET  /n/<id>/text       the note as text/plain
#   POST /notebooks/rename  from=<name> to=<name> (to empty: the notes leave the notebook)
#   GET  /trash             what is in the trash; POST /trash/empty
#   GET  /export            every note (trash included) as JSON, to keep or take elsewhere
#   GET  /s/<token>         PUBLIC: the shared note, rendered, for anyone with the link; 404 once it is
#                           unshared, expired or trashed. nginx lets /s/ through without a session; this
#                           handler reads no cookie and no identity header.
#
# The same as JSON, for a cookie or `Authorization: Bearer <session id>`:
#   GET  /api/notes[?q=&notebook=&pinned=1&trash=1]    POST /api/notes {title, body, notebook, pinned}
#   GET  /api/notes/<id>    PUT /api/notes/<id> {title, body, revision[, notebook, pinned]} (409 with the current note when stale)
#   DELETE /api/notes/<id>  (to the trash)   POST /api/notes/<id>/restore
#   GET  /api/notebooks     {"notebooks":[{"name":"Work","notes":3}]}
# POSTs must come from a page of ours (Origin or Referer under base_domain), or
# carry a bearer token.

sub fcfg ($self) { return $self->feature('notes') }
has max_note_kb => sub ($self) { $self->fcfg->{max_note_kb} // 1024 };    # a body's size limit
has trash_days  => sub ($self) { $self->fcfg->{trash_days} // 30 };
sub store ($self, @set) { return $self->store_for('store', 'Hearth::Notes::Store', @set) }

sub startup ($self) {
    $self->hearth_startup(__PACKAGE__);
    $self->helper(note_title => sub ($c, $n) { return _title_of($n) });
    $self->helper(preview => sub ($c, $n) { return _preview_of($n) });
    $self->helper(markdown => sub ($c, $text) { return markdown($text) });
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    $r->get('/s/:token' => [token => qr/[A-Za-z0-9_-]{16,128}/])->to('main#shared');     # public: before (outside) signed_in
    my $me = $r->under('/')->to('main#signed_in');
    $me->get('/')->to('main#index');
    $me->get('/new')->to('main#new_form');
    $me->get('/trash')->to('main#trash_list');
    $me->get('/export')->to('main#export');
    $me->get('/n/:id' => [id => qr/\d+/])->to('main#view');
    $me->get('/n/:id/edit' => [id => qr/\d+/])->to('main#edit');
    $me->get('/n/:id/text' => [id => qr/\d+/])->to('main#text');
    my $act = $me->under('/')->to('main#same_origin');
    $act->post('/new')->to('main#create');
    $act->post('/n/:id' => [id => qr/\d+/])->to('main#save');
    $act->post('/n/:id/pin' => [id => qr/\d+/])->to('main#pin');
    $act->post('/n/:id/trash' => [id => qr/\d+/])->to('main#trash');
    $act->post('/n/:id/restore' => [id => qr/\d+/])->to('main#restore');
    $act->post('/n/:id/destroy' => [id => qr/\d+/])->to('main#destroy');
    $act->post('/n/:id/share' => [id => qr/\d+/])->to('main#share');
    $act->post('/n/:id/unshare' => [id => qr/\d+/])->to('main#unshare');
    $act->post('/notebooks/rename')->to('main#rename_notebook');
    $act->post('/trash/empty')->to('main#empty_trash');
    # the JSON API
    my $api = $me->under('/api');
    $api->get('/notes')->to('main#api_list');
    $api->get('/notes/:id' => [id => qr/\d+/])->to('main#api_get');
    $api->get('/notebooks')->to('main#api_notebooks');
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
    $first =~ s/^#{1,6}\s+//;                 # a Markdown heading stands in without its marks
    $first = substr($first, 0, 77) . '...' if length($first) > 80;
    return length $first ? $first : 'Untitled';
}
# the start of the body for a list row -- after the line that stands in for the title
sub _preview_of ($n) {
    my $body = $n->{preview} // $n->{body} // '';
    my @lines = grep { /\S/ } split /\n/, $body;
    shift @lines if @lines && !length(($n->{title} // '') =~ s/^\s+|\s+$//gr);
    my $p = join ' ', @lines;
    $p =~ s/\s+/ /g; $p =~ s/^\s+|\s+$//g;
    $p = substr($p, 0, 117) . '...' if length($p) > 120;
    return $p;
}

package Hearth::Notes::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;
use Mojo::Util ();
use Hearth;

sub healthz ($c) { my $ok = eval { $c->app->store->count_all; 1 } ? 1 : 0; return $c->health($ok, notes => ($ok ? 'ok' : 'error')) }

sub acct ($c) { return $c->current->{account_id} }

# title, notebook and body from the form or the JSON body, cleaned; an error message when
# they will not do. notebook is undef when the request did not mention one (the API keeps
# the note's), '' when it was given empty (no notebook)
sub fields ($c) {
    my $j = $c->is_api ? ($c->req->json // {}) : {};
    my $title = $j->{title} // $c->param('title') // '';
    my $body  = $j->{body}  // $c->param('body')  // '';
    my $nb    = $j->{notebook} // $c->param('notebook');
    for ($title, $body) { s/\r\n?/\n/g }
    for ($title, $nb) { next unless defined; s/\s+/ /g; s/^\s+|\s+$//g }
    my $max = $c->app->max_note_kb * 1024;
    my $err = length($title) > 200 ? 'The title is too long (200 characters at most).'
            : defined $nb && length($nb) > 100 ? 'The notebook name is too long (100 characters at most).'
            : length($body) > $max ? sprintf('The note is too big (%d KB at most).', $c->app->max_note_kb) : undef;
    return (title => $title, body => $body, notebook => $nb, revision => $j->{revision} // $c->param('revision'), pinned => $j->{pinned} // $c->param('pinned'), error => $err);
}

# ---- pages -----------------------------------------------------------------------------

sub index ($c) {
    my ($q, $nb, $pinned) = ($c->param('q'), $c->param('notebook'), ($c->param('pinned') ? 1 : 0));
    $nb = undef unless defined $nb && length $nb;
    my @notes = eval { $c->app->store->list($c->acct, q => $q, notebook => $nb, pinned => $pinned) };
    my $count = eval { $c->app->store->count($c->acct) } // { notes => 0, trash => 0, pinned => 0 };
    my @books = eval { $c->app->store->notebooks($c->acct) };
    $c->stash(notes => \@notes, q => $q, nb => $nb, pinned_only => $pinned, count => $count, notebooks => \@books, notice => $c->flash('notice'), error => $c->flash('error'));
    return $c->render('index');
}

sub _editor ($c, %s) {
    my @books = eval { $c->app->store->notebooks($c->acct) };
    $c->stash(note => undef, title => '', body => '', notebook => '', revision => undef, error => undef, notice => undef, notebooks => \@books, %s);
}
sub new_form ($c) {
    $c->_editor(notebook => (($c->param('notebook') // '') =~ s/\s+/ /gr =~ s/^\s+|\s+$//gr));
    return $c->render('edit');
}

sub create ($c) {
    my %f = $c->fields;
    if ($f{error}) { $c->_editor(title => $f{title}, body => $f{body}, notebook => $f{notebook} // '', error => $f{error}); return $c->render('edit', status => 400) }
    my $n = $c->app->store->create($c->acct, title => $f{title}, body => $f{body}, notebook => $f{notebook});
    $c->flash(notice => 'Saved.');
    return $c->redirect_to("/n/$n->{note_id}");
}

sub _note ($c) {
    my $n = eval { $c->app->store->get($c->acct, $c->param('id')) };
    return $n if $n;
    $c->is_api ? $c->render(json => { error => 'no such note' }, status => 404) : $c->render(text => "No such note.\n", status => 404);
    return undef;
}

sub view ($c) {
    my $n = $c->_note or return;
    my $share = $n->{deleted_at} ? undef : eval { $c->app->store->share_of($c->acct, $n->{note_id}) };
    $c->stash(note => $n, share => $share, share_url => ($share ? $c->_share_url($share->{token}) : undef), notice => $c->flash('notice'), error => $c->flash('error'));
    return $c->render('view');
}
# the public address of a share: the scheme and host this request came in on (behind nginx: X-Forwarded-*)
sub _share_url ($c, $token) { my $u = $c->req->url->to_abs; return ($u->scheme // 'http') . '://' . $u->host_port . "/s/$token" }

sub edit ($c) {
    my $n = $c->_note or return;
    return $c->redirect_to("/n/$n->{note_id}") if $n->{deleted_at};     # the trash is read-only: the page says so
    $c->_editor(note => $n, title => $n->{title}, body => $n->{body}, notebook => $n->{notebook} // '', revision => $n->{revision});
    return $c->render('edit');
}

sub save ($c) {
    my $n = $c->_note or return;
    my %f = $c->fields;
    my $err = $f{error} // ($n->{deleted_at} ? 'This note is in the trash; restore it first.' : undef);
    my $saved = $err ? undef : $c->app->store->save($c->acct, $n->{note_id}, title => $f{title}, body => $f{body}, notebook => $f{notebook} // $n->{notebook}, revision => $f{revision} // -1);
    if ($saved) { $c->flash(notice => 'Saved.'); return $c->redirect_to("/n/$n->{note_id}") }
    # a stale revision: show what is there now next to what was typed, and let the next save decide
    my $cur = $err ? $n : $c->app->store->get($c->acct, $n->{note_id});
    $err //= 'This note was saved somewhere else after you opened it. Your text is below, unsaved; the saved version is further down. Save again to keep yours.';
    $c->_editor(note => $cur, title => $f{title}, body => $f{body}, notebook => $f{notebook} // $cur->{notebook} // '', revision => $cur->{revision}, error => $err,
                conflict => ($f{error} || $n->{deleted_at}) ? undef : $cur);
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

# a public read-only link to the note; days 0 never expires
sub share ($c) {
    my $n = $c->_note or return;
    my $days = $c->param('days') // '0';
    return $c->render(text => "days must be 0, 1, 7 or 30.\n", status => 400) unless $days =~ /^(0|1|7|30)$/;
    return $c->render(text => "A note in the trash cannot be shared.\n", status => 409) if $n->{deleted_at};
    my $s = $c->app->store->share($c->acct, $n->{note_id}, $days);
    return $c->_done($s, 'Shared by link. Anyone with the link can read this note' . ($days ? " for $days day" . ($days == 1 ? '' : 's') : '') . '.', "/n/$n->{note_id}");
}
sub unshare ($c) {
    my $n = $c->_note or return;
    my $k = $c->app->store->unshare_note($c->acct, $n->{note_id});
    return $c->_done(1, ($k ? 'Not shared any more; the link no longer works.' : 'This note was not shared.'), "/n/$n->{note_id}");
}

# every note of the notebook takes the new name; an empty name takes them out of any notebook
sub rename_notebook ($c) {
    my ($from, $to) = map { ($c->param($_) // '') =~ s/\s+/ /gr =~ s/^\s+|\s+$//gr } qw(from to);
    return $c->render(text => "from is required.\n", status => 400) unless length $from;
    return $c->render(text => "The notebook name is too long (100 characters at most).\n", status => 400) if length($to) > 100;
    my $k = $c->app->store->rename_notebook($c->acct, $from, $to);
    my $what = $k == 1 ? '1 note' : "$k notes";
    $c->flash(notice => length $to ? "Renamed the notebook \"$from\" to \"$to\" ($what)." : "Removed the notebook \"$from\" ($what kept, no notebook).");
    return $c->redirect_to(length $to ? '/?notebook=' . Mojo::Util::url_escape($to) : '/');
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

# ---- the public share page --------------------------------------------------------------
# Who asks is of no interest here: no cookie is read, no X-Hearth-* header looked at (nginx
# clears them on /s/ anyway). The token is the whole key.
sub shared ($c) {
    my $h = $c->res->headers;
    $h->cache_control('no-store');
    $h->header('X-Robots-Tag' => 'noindex');
    my $n = eval { $c->app->store->shared($c->param('token')) };
    return $c->render('gone', status => 404) unless $n;
    $c->stash(note => $n);
    return $c->render('shared');
}

# ---- the JSON API -----------------------------------------------------------------------

sub api_list ($c) {
    my @notes = $c->app->store->list($c->acct, q => $c->param('q'), trash => ($c->param('trash') ? 1 : 0), notebook => $c->param('notebook'), pinned => ($c->param('pinned') ? 1 : 0));
    return $c->render(json => { notes => [ map { _json_note($_) } @notes ] });
}
sub api_get ($c) { my $n = $c->_note or return; return $c->render(json => _json_note($n)) }
sub api_notebooks ($c) {
    return $c->render(json => { notebooks => [ map { { name => $_->{notebook}, notes => $_->{notes} + 0 } } $c->app->store->notebooks($c->acct) ] });
}
sub api_create ($c) {
    my %f = $c->fields;
    return $c->render(json => { error => $f{error} }, status => 400) if $f{error};
    my $n = $c->app->store->create($c->acct, title => $f{title}, body => $f{body}, notebook => $f{notebook}, pinned => $f{pinned});
    return $c->render(json => _json_note($n), status => 201);
}
sub api_save ($c) {
    my $n = $c->_note or return;
    my %f = $c->fields;
    return $c->render(json => { error => $f{error} }, status => 400) if $f{error};
    return $c->render(json => { error => 'revision is required (the one you read)' }, status => 400) unless defined $f{revision} && $f{revision} =~ /^\d+$/;
    return $c->render(json => { error => 'the note is in the trash' }, status => 409) if $n->{deleted_at};
    my $saved = $c->app->store->save($c->acct, $n->{note_id}, title => $f{title}, body => $f{body}, notebook => $f{notebook} // $n->{notebook}, revision => $f{revision});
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
body{font:17px/1.5 system-ui,sans-serif;max-width:60em;margin:0 auto;padding:0 1em 3em;color:#222}
header{display:flex;flex-wrap:wrap;gap:.6em 1em;align-items:center;padding:.8em 0;border-bottom:1px solid #eee}
header h1{font-size:1.2em;font-weight:600;margin:0}header h1 a{color:inherit;text-decoration:none}
header form.search{flex:1;display:flex;gap:.4em;min-width:12em}header form.search input{flex:1;padding:.35em .6em}
a.button,button{font:inherit;padding:.5em 1em;border:0;border-radius:4px;background:#333;color:#fff;cursor:pointer;text-decoration:none;display:inline-block}
button.small,a.small{padding:.3em .7em;background:#777;font-size:.9em}button.danger{background:#a33}
input,textarea,select{font:inherit;padding:.5em;border:1px solid #bbb;border-radius:4px;box-sizing:border-box}
input,textarea{width:100%}
textarea{min-height:60vh;resize:vertical;line-height:1.45;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:15px;margin-top:.6em}
input.title{font-size:1.25em;font-weight:600;border:0;border-bottom:1px solid #ddd;border-radius:0;padding:.3em 0;margin-top:.8em}
input.nb{max-width:18em;padding:.3em .5em;font-size:.95em}
.wrap{display:flex;gap:2em;align-items:flex-start}.wrap main{flex:1;min-width:0}
nav.side{flex:0 0 12em;font-size:.95em}nav.side ul{list-style:none;padding:0;margin:.8em 0}nav.side li a{display:flex;justify-content:space-between;gap:.5em;padding:.3em .5em;border-radius:4px;color:inherit;text-decoration:none}
nav.side li a:hover{background:#f3f3f3}nav.side li.on a{background:#eee;font-weight:600}nav.side .n{color:#888;font-weight:400}nav.side h3{font-size:.8em;text-transform:uppercase;letter-spacing:.05em;color:#888;margin:1.2em .5em .2em}
@media (max-width:44em){.wrap{display:block}nav.side ul{display:flex;flex-wrap:wrap;gap:.2em .4em}nav.side h3{margin:.8em .5em .1em}}
ul.notes{list-style:none;padding:0;margin:0}ul.notes li{border-bottom:1px solid #eee}ul.notes li a{color:inherit;text-decoration:none;display:block;padding:.7em 0}
ul.notes .t{font-weight:600}ul.notes .p{color:#555;font-size:.92em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}ul.notes .m{color:#999;font-size:.8em}
.pin::before{content:"\1F4CC\00a0";font-weight:400}
.error{background:#fde8e8;border:1px solid #f5b5b5;padding:.6em .8em;border-radius:4px;margin:.8em 0}
.notice{background:#e6f4ea;border:1px solid #a8d5b5;padding:.6em .8em;border-radius:4px;margin:.8em 0}
.bar{display:flex;flex-wrap:wrap;gap:.5em;align-items:center;margin:.8em 0}.bar form{display:inline;margin:0}.bar .sp{flex:1}
pre.body{white-space:pre-wrap;word-wrap:break-word;font:15px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#f6f6f6;padding:.8em;border-radius:4px}
h2.note{font-size:1.5em;margin:.8em 0 .2em}.meta{color:#777;font-size:.85em}.meta a{color:#555}
.md{overflow-wrap:anywhere;margin:1em 0}.md h1{font-size:1.4em}.md h2{font-size:1.25em;margin-top:1.2em}.md h3{font-size:1.1em}.md h4,.md h5,.md h6{font-size:1em}
.md pre{background:#f6f6f6;padding:.8em;border-radius:4px;overflow:auto;font-size:14px;line-height:1.45}.md code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.92em;background:#f3f3f3;padding:0 .25em;border-radius:3px}
.md pre code{background:none;padding:0;font-size:inherit}.md blockquote{margin:.8em 0;padding:.1em 1em;border-left:3px solid #ddd;color:#555}.md hr{border:0;border-top:1px solid #ddd;margin:1.5em 0}
.md ul,.md ol{padding-left:1.6em}.md li>p{margin:.3em 0}
.share{border:1px solid #eee;border-radius:4px;padding:.8em 1em;margin:1.2em 0;background:#fafafa}.share h3{font-size:1em;margin:0 0 .4em}.share input.link{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.9em}
footer{margin-top:2.5em;color:#666;font-size:.85em}footer a{color:#666}small{color:#666}h2{font-size:1.1em;margin-top:1.6em}
</style></head><body>
<header><h1><a href="/">Notes</a></h1>
<form class="search" method="get" action="/"><input type="search" name="q" placeholder="Search" aria-label="Search" value="<%= stash('q') // '' %>"><button type="submit" class="small">Search</button></form>
<a class="button small" href="/new<%= stash('nb') ? '?notebook=' . Mojo::Util::url_escape(stash('nb')) : '' %>">New note</a></header>
<%= content %>
<footer><%= app->base_domain %> · <a href="/trash">Trash</a> · <a href="/export">Export</a> · <a href="<%= login_base %>/account">Account</a> · <a href="<%= login_base %>/logout">Sign out</a></footer>
</body></html>

@@ index.html.ep
% my $heading = defined $q && length $q ? "Search: $q" : $nb ? $nb : $pinned_only ? 'Pinned' : 'Notes';
% layout 'notes', title => $heading;
<div class="wrap">
<nav class="side" aria-label="Notebooks">
<ul>
  <li<%== !$nb && !$pinned_only ? ' class="on"' : '' %>><a href="/">All <span class="n"><%= $count->{notes} %></span></a></li>
  <li<%== $pinned_only ? ' class="on"' : '' %>><a href="/?pinned=1">Pinned <span class="n"><%= $count->{pinned} %></span></a></li>
</ul>
% if (@$notebooks) {
<h3>Notebooks</h3>
<ul class="books">
% for my $b (@$notebooks) {
  <li<%== $nb && $nb eq $b->{notebook} ? ' class="on"' : '' %>><a href="/?notebook=<%= Mojo::Util::url_escape($b->{notebook}) %>"><%= $b->{notebook} %> <span class="n"><%= $b->{notes} %></span></a></li>
% }
</ul>
% }
<ul><li><a href="/trash">Trash <span class="n"><%= $count->{trash} %></span></a></li></ul>
</nav>
<main>
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
% if ($error) {
<p class="error"><%= $error %></p>
% }
% if (defined $q && length $q) {
<p><small><%= @$notes == 1 ? '1 note' : scalar(@$notes) . ' notes' %> matching "<%= $q %>"<% if ($nb) { %> in "<%= $nb %>"<% } %> · <a href="<%= $nb ? '/?notebook=' . Mojo::Util::url_escape($nb) : '/' %>">clear the search</a></small></p>
% }
% if ($nb) {
<div class="bar"><h2 style="margin:0">Notebook: <%= $nb %></h2><span class="sp"></span>
  <form method="post" action="/notebooks/rename" class="bar" style="margin:0"><input type="hidden" name="from" value="<%= $nb %>"><input class="nb" name="to" value="<%= $nb %>" maxlength="100" aria-label="New name" required>
  <button type="submit" class="small">Rename</button></form>
  <form method="post" action="/notebooks/rename" style="margin:0"><input type="hidden" name="from" value="<%= $nb %>"><input type="hidden" name="to" value=""><button type="submit" class="small" title="The notes stay, without a notebook">Remove notebook</button></form></div>
% }
% if (@$notes) {
<ul class="notes">
% for my $n (@$notes) {
  <li><a href="/n/<%= $n->{note_id} %>"><div class="t<%= $n->{pinned} ? ' pin' : '' %>"><%= note_title($n) %></div>
% if (length(my $p = preview($n))) {
  <div class="p"><%= $p %></div>
% }
  <div class="m"><%= stamp($n->{updated_at}) %><% if (defined $n->{notebook} && !$nb) { %> in <span class="nb"><%= $n->{notebook} %></span><% } %></div></a></li>
% }
</ul>
% } elsif (defined $q && length $q) {
<p>Nothing matches. Searches look at every word of the title and the body.</p>
% } elsif ($nb) {
<p>This notebook is empty now. It is gone once no note names it.</p>
% } elsif ($pinned_only) {
<p>No pinned notes. Pin one from its page and it sorts first.</p>
% } else {
<p>No notes yet. <a href="/new">Write the first one.</a></p>
% }
</main>
</div>

@@ view.html.ep
% layout 'notes', title => note_title($note);
% if ($error) {
<p class="error"><%= $error %></p>
% }
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
% if ($note->{deleted_at}) {
<p class="notice">This note is in the trash since <%= stamp($note->{deleted_at}) %>. It goes for good after <%= app->trash_days %> days.</p>
% }
<h2 class="note<%= $note->{pinned} ? ' pin' : '' %>"><%= note_title($note) %></h2>
<p class="meta">saved <%= stamp($note->{updated_at}) %><%= $note->{revision} > 1 ? ' (revision ' . $note->{revision} . ')' : '' %>
% if (defined $note->{notebook}) {
 · in <a href="/?notebook=<%= Mojo::Util::url_escape($note->{notebook}) %>"><%= $note->{notebook} %></a>
% }
 · <a href="/n/<%= $note->{note_id} %>/text">plain text</a></p>
<div class="md"><%== markdown($note->{body}) %></div>
% if ($note->{deleted_at}) {
<div class="bar">
  <form method="post" action="/n/<%= $note->{note_id} %>/restore"><button type="submit">Restore</button></form>
  <form method="post" action="/n/<%= $note->{note_id} %>/destroy"><button type="submit" class="small danger">Delete for good</button></form>
</div>
% } else {
<div class="bar">
  <a class="button" href="/n/<%= $note->{note_id} %>/edit">Edit</a>
  <form method="post" action="/n/<%= $note->{note_id} %>/pin"><input type="hidden" name="on" value="<%= $note->{pinned} ? 0 : 1 %>"><button type="submit" class="small"><%= $note->{pinned} ? 'Unpin' : 'Pin to the top' %></button></form>
  <form method="post" action="/n/<%= $note->{note_id} %>/trash"><button type="submit" class="small danger">Move to the trash</button></form>
</div>
<div class="share">
% if ($share) {
<h3>Shared by link<%= $share->{expired} ? ' (expired)' : '' %></h3>
<p><small>Anyone with this link can read the current text of this note<%= defined $share->{expires_at} ? ($share->{expired} ? ' -- it expired ' : ' until ') . stamp($share->{expires_at}) : '; it does not expire' %>. Edits show up there too.</small></p>
<div class="bar"><input class="link" type="text" readonly value="<%= $share_url %>" onclick="this.select()" aria-label="Share link" id="sharelink">
  <button type="button" class="small" onclick="navigator.clipboard&&navigator.clipboard.writeText(document.getElementById('sharelink').value).then(function(){document.getElementById('copied').textContent='copied'})">Copy</button><small id="copied"></small></div>
<div class="bar">
  <form method="post" action="/n/<%= $note->{note_id} %>/unshare"><button type="submit" class="small danger">Stop sharing</button></form>
  <form method="post" action="/n/<%= $note->{note_id} %>/share" class="bar" style="margin:0"><small>new link:</small><select name="days" aria-label="Expiry"><option value="7">7 days</option><option value="1">1 day</option><option value="30">30 days</option><option value="0">never expires</option></select><button type="submit" class="small">Replace</button></form>
</div>
% } else {
<h3>Share by link</h3>
<p><small>A public, read-only link to the current text. Nobody needs an account; the link is the key. You can stop sharing any time.</small></p>
<form method="post" action="/n/<%= $note->{note_id} %>/share" class="bar"><select name="days" aria-label="Expiry"><option value="7">for 7 days</option><option value="1">for 1 day</option><option value="30">for 30 days</option><option value="0">until I stop sharing</option></select><button type="submit" class="small">Share by link</button></form>
% }
</div>
% }

@@ edit.html.ep
% layout 'notes', title => ($note ? note_title($note) : 'New note');
% if ($error) {
<p class="error"><%= $error %></p>
% }
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
<form method="post" action="<%= $note ? "/n/$note->{note_id}" : '/new' %>" id="note">
% if ($note) {
  <input type="hidden" name="revision" value="<%= $revision %>">
% }
  <input class="title" name="title" placeholder="Title" maxlength="200" autocomplete="off" value="<%= $title %>"<%== $note ? '' : ' autofocus' %>>
  <div class="bar" style="margin:.5em 0 0"><label for="nb"><small>Notebook</small></label><input class="nb" id="nb" name="notebook" list="notebooks" placeholder="none" maxlength="100" autocomplete="off" value="<%= $notebook %>">
  <datalist id="notebooks">
% for my $b (@$notebooks) {
    <option value="<%= $b->{notebook} %>">
% }
  </datalist></div>
  <textarea name="body" placeholder="Write here. Markdown works: # headings, *emphasis*, lists, `code`, links. The first line stands in for a missing title." spellcheck="true"<%== $note ? ' autofocus' : '' %>><%= $body %></textarea>
  <div class="bar"><button type="submit">Save</button>
% if ($note) {
  <a class="button small" href="/n/<%= $note->{note_id} %>">Cancel</a><small>saved <%= stamp($note->{updated_at}) %></small>
% }
  <span class="sp"></span><small>Ctrl+S saves · Markdown</small></div>
</form>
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

@@ layouts/public.html.ep
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">
<title><%= title %></title>
<style>
body{font:17px/1.5 system-ui,sans-serif;max-width:44em;margin:0 auto;padding:0 1em 3em;color:#222}
h1.note{font-size:1.6em;margin:1.2em 0 .2em}.meta{color:#777;font-size:.85em}
.md{overflow-wrap:anywhere;margin:1em 0}.md h1{font-size:1.4em}.md h2{font-size:1.25em;margin-top:1.2em}.md h3{font-size:1.1em}.md h4,.md h5,.md h6{font-size:1em}
.md pre{background:#f6f6f6;padding:.8em;border-radius:4px;overflow:auto;font-size:14px;line-height:1.45}.md code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.92em;background:#f3f3f3;padding:0 .25em;border-radius:3px}
.md pre code{background:none;padding:0;font-size:inherit}.md blockquote{margin:.8em 0;padding:.1em 1em;border-left:3px solid #ddd;color:#555}.md hr{border:0;border-top:1px solid #ddd;margin:1.5em 0}
.md ul,.md ol{padding-left:1.6em}.md li>p{margin:.3em 0}
footer{margin-top:2.5em;color:#888;font-size:.85em;border-top:1px solid #eee;padding-top:.8em}
</style></head><body>
<%= content %>
<footer>A note shared read-only from Notes at <%= app->base_domain %>.</footer>
</body></html>

@@ shared.html.ep
% layout 'public', title => note_title($note);
<h1 class="note"><%= note_title($note) %></h1>
<p class="meta">last updated <%= stamp($note->{updated_at}) %></p>
<div class="md"><%== markdown($note->{body}) %></div>

@@ gone.html.ep
% layout 'public', title => 'No such note';
<h1 class="note">This link does not work</h1>
<p>The note behind it is no longer shared, the link has expired, or there never was one.</p>
