package Hearth::Notes::App;
use Mojo::Base 'Hearth::App', -signatures;
use Hearth;
use Hearth::Notes::Store;
use Hearth::Notes::Render qw(render_note clean_format excerpt);

# The notes app: one person's notes, behind the login. Runs as hearth-notes
# behind nginx (notes.<base_domain>, a web site with auth: nginx asks the login
# service who the visitor is before anything reaches us). The app does not
# trust that alone: it reads the session cookie itself (identity.sessions,
# the same table the login service writes) and sends strangers to sign in.
#
# Every page but the public share page carries THE PANE: a search box, the
# notebooks as tabs (All, Pinned, each notebook, with counts), the folders of
# the open notebook, then the notes of what is open, the one on the page marked.
# Opening a note never loses the list. On a phone the pane is the list page
# itself and a drawer on a note's page (the "Notebooks" button; no script
# needed), with a "Notes" button back to the list. Keys: Esc back to the list,
# j/k the next/previous note, / the search box, n a new note, e edit.
# The list's context travels in the query string (?notebook=<name>[&folder=<path>],
# ?pinned=1, ?q=words; notebook= empty is All): a note opened from a list keeps it.
#
#   GET  /healthz           {"ok":true,"hearthd":"0.36.0","db":"ok"}
#   GET  /                  the list (?q=words searches title and body; ?notebook=<name> one notebook,
#                           &folder=<path> one folder of it and what is under it; ?pinned=1 the pinned ones)
#   GET  /new  POST /new    a new note (?notebook=, ?folder=, ?title= prefill)
#   GET  /n/<id>            the note, rendered in its format; the share link if it has one
#   GET  /n/<id>/edit       the editor; POST /n/<id> saves title + notebook + folder + format + body + revision
#                           (an older revision is refused with the newer text shown: nothing is merged, nothing lost)
#   GET  /n/<id>/versions   the earlier versions; GET /n/<id>/versions/<vid> one of them, rendered;
#                           POST /n/<id>/versions/<vid>/restore brings it back (the current text becomes a version)
#   POST /n/<id>/pin        on=1|0;  POST /n/<id>/trash, /n/<id>/restore, /n/<id>/destroy (from the trash only)
#   POST /n/<id>/share      days=0|1|7|30 (0: never expires): a public read-only link, replacing any older one
#   POST /n/<id>/unshare    the link stops working
#   GET  /n/<id>/text       the note as text/plain (the source)
#   POST /notebooks/rename  from=<name> to=<name> (to empty: the notes leave the notebook)
#   POST /folders/rename    notebook=<name> from=<path> to=<path> (to empty: the notes go to the notebook's root)
#   GET  /trash             what is in the trash; POST /trash/empty
#   GET  /export            every note (trash included) as JSON, to keep or take elsewhere
#   GET  /s/<token>         PUBLIC: the shared note, rendered, for anyone with the link; 404 once it is
#                           unshared, expired or trashed. nginx lets /s/ through without a session; this
#                           handler reads no cookie and no identity header.
#
# The same as JSON, for a cookie or `Authorization: Bearer <session id>`:
#   GET  /api/notes[?q=&notebook=&folder=&pinned=1&trash=1]    POST /api/notes {title, body, format, notebook, folder, pinned}
#   GET  /api/notes/<id>    PUT /api/notes/<id> {title, body, revision[, format, notebook, folder, pinned]} (409 with the current note when stale)
#   DELETE /api/notes/<id>  (to the trash)   POST /api/notes/<id>/restore   GET /api/notes/<id>/versions
#   GET  /api/notebooks     {"notebooks":[{"name":"Work","notes":3,"folders":["Taxes","Taxes/2025"]}]}
# POSTs must come from a page of ours (Origin or Referer under base_domain), or
# carry a bearer token.

sub fcfg ($self) { return $self->feature('notes') }
has max_note_kb   => sub ($self) { $self->fcfg->{max_note_kb} // 1024 };    # a body's size limit
has trash_days    => sub ($self) { $self->fcfg->{trash_days} // 30 };
has versions_kept => sub ($self) { $self->fcfg->{versions_kept} // 20 };
sub store ($self, @set) {
    my $s = $self->store_for('store', 'Hearth::Notes::Store', @set);
    $s->{versions_kept} = $self->versions_kept if !@set && ref $s eq 'Hearth::Notes::Store';
    return $s;
}

sub startup ($self) {
    $self->hearth_startup(__PACKAGE__);
    $self->helper(note_title => sub ($c, $n) { return _title_of($n) });
    $self->helper(preview => sub ($c, $n) { return _preview_of($n) });
    $self->helper(render_note => sub ($c, $n, $resolver = undef) { return render_note($n->{format}, $n->{body}, $resolver) });
    $self->helper(format_name => sub ($c, $f) { return _format_name($f) });
    $self->helper(qs => sub ($c, %more) { return _qs({ %{ $c->stash('ctx') // {} }, %more }) });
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
    $me->get('/n/:id/versions' => [id => qr/\d+/])->to('main#versions');
    $me->get('/n/:id/versions/:vid' => [id => qr/\d+/, vid => qr/\d+/])->to('main#version');
    my $act = $me->under('/')->to('main#same_origin');
    $act->post('/new')->to('main#create');
    $act->post('/n/:id' => [id => qr/\d+/])->to('main#save');
    $act->post('/n/:id/pin' => [id => qr/\d+/])->to('main#pin');
    $act->post('/n/:id/trash' => [id => qr/\d+/])->to('main#trash');
    $act->post('/n/:id/restore' => [id => qr/\d+/])->to('main#restore');
    $act->post('/n/:id/destroy' => [id => qr/\d+/])->to('main#destroy');
    $act->post('/n/:id/share' => [id => qr/\d+/])->to('main#share');
    $act->post('/n/:id/unshare' => [id => qr/\d+/])->to('main#unshare');
    $act->post('/n/:id/versions/:vid/restore' => [id => qr/\d+/, vid => qr/\d+/])->to('main#restore_version');
    $act->post('/notebooks/rename')->to('main#rename_notebook');
    $act->post('/folders/rename')->to('main#rename_folder');
    $act->post('/trash/empty')->to('main#empty_trash');
    # the JSON API
    my $api = $me->under('/api');
    $api->get('/notes')->to('main#api_list');
    $api->get('/notes/:id' => [id => qr/\d+/])->to('main#api_get');
    $api->get('/notes/:id/versions' => [id => qr/\d+/])->to('main#api_versions');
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
    $first =~ s/^=+\s*(.*?)\s*=+$/$1/;        # a wiki heading too
    $first =~ s/<[^>]+>//g if ($n->{format} // '') eq 'html';
    $first = substr($first, 0, 77) . '...' if length($first) > 80;
    return length $first ? $first : 'Untitled';
}
# the start of the body for a list row -- after the line that stands in for the title, the
# markup of the format taken off for html and wiki notes
sub _preview_of ($n) {
    my $body = $n->{preview} // $n->{body} // '';
    my $fmt = $n->{format} // 'markdown';
    return excerpt($fmt, $body, 120) if $fmt eq 'html';
    my @lines = grep { /\S/ } split /\n/, $body;
    shift @lines if @lines && !length(($n->{title} // '') =~ s/^\s+|\s+$//gr);
    my $p = join ' ', @lines;
    $p = excerpt($fmt, $p, 120) if $fmt eq 'wiki';
    $p =~ s/\s+/ /g; $p =~ s/^\s+|\s+$//g;
    $p = substr($p, 0, 117) . '...' if length($p) > 120;
    return $p;
}
my %FORMAT_NAME = (markdown => 'Markdown', text => 'Plain text', html => 'HTML', wiki => 'Wiki');
sub _format_name ($f) { return $FORMAT_NAME{ $f // '' } // 'Markdown' }
# the list's context as a query string: ?notebook=<name>[&folder=<path>] | ?notebook= (All, said
# so) | ?pinned=1, plus &q=words; '' when there is nothing to say
sub _qs ($ctx) {
    my @p;
    push @p, 'notebook=' . Mojo::Util::url_escape($ctx->{notebook} // '') if $ctx->{all} || (defined $ctx->{notebook} && length $ctx->{notebook});
    push @p, 'folder=' . Mojo::Util::url_escape($ctx->{folder}) if defined $ctx->{folder} && length $ctx->{folder} && defined $ctx->{notebook} && length $ctx->{notebook};
    push @p, 'pinned=1' if $ctx->{pinned};
    push @p, 'q=' . Mojo::Util::url_escape($ctx->{q}) if defined $ctx->{q} && length $ctx->{q};
    return @p ? '?' . join('&', @p) : '';
}

package Hearth::Notes::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;
use Mojo::Util ();
use Hearth;
use Hearth::Notes::Render qw(clean_format);

sub healthz ($c) { my $ok = eval { $c->app->store->count_all; 1 } ? 1 : 0; return $c->health($ok, notes => ($ok ? 'ok' : 'error')) }

sub acct ($c) { return $c->current->{account_id} }

sub _clean ($s) { $s //= ''; $s =~ s/\s+/ /g; $s =~ s/^\s+|\s+$//g; return $s }
# a folder path as typed: segments split on /, each trimmed, empty ones dropped; '' when none
sub _clean_folder ($s) { return join '/', grep { length } map { _clean($_) } split m{[/\\]+}, $s // '' }

# title, notebook, folder, format and body from the form or the JSON body, cleaned; an error
# message when they will not do. notebook/folder/format are undef when the request did not
# mention them (the API keeps the note's), '' (format: undef) when given empty
sub fields ($c) {
    my $j = $c->is_api ? ($c->req->json // {}) : {};
    my $title = $j->{title} // $c->param('title') // '';
    my $body  = $j->{body}  // $c->param('body')  // '';
    my $nb    = $j->{notebook} // $c->param('notebook') // ($c->is_api ? undef : '');     # a form without the field: none (the API: keep the note's)
    my $fold  = $j->{folder} // $c->param('folder') // ($c->is_api ? undef : '');
    my $fmt   = $j->{format} // $c->param('format');
    for ($title, $body) { s/\r\n?/\n/g }
    $title = _clean($title);
    $nb = _clean($nb) if defined $nb;
    $fold = _clean_folder($fold) if defined $fold;
    my $max = $c->app->max_note_kb * 1024;
    my $err = length($title) > 200 ? 'The title is too long (200 characters at most).'
            : defined $nb && length($nb) > 100 ? 'The notebook name is too long (100 characters at most).'
            : defined $fold && length($fold) > 200 ? 'The folder path is too long (200 characters at most).'
            : defined $fold && length($fold) && defined $nb && !length($nb) ? 'A folder needs a notebook: name one, or leave the folder empty.'
            : defined $fmt && length($fmt) && !clean_format($fmt) ? 'The format must be markdown, text, html or wiki.'
            : length($body) > $max ? sprintf('The note is too big (%d KB at most).', $c->app->max_note_kb) : undef;
    return (title => $title, body => $body, notebook => $nb, folder => $fold, format => (defined $fmt && length $fmt ? clean_format($fmt) : undef),
            revision => $j->{revision} // $c->param('revision'), pinned => $j->{pinned} // $c->param('pinned'), error => $err);
}

# ---- the pane: what every signed-in page shows on the left -------------------------------------

# the list's context from the query string, else from the note on the page (its notebook)
sub _ctx ($c, $n = undef) {
    my %x;
    if (grep { defined $c->param($_) } qw(notebook folder pinned q)) {
        my $nb = _clean($c->param('notebook'));
        $x{notebook} = length $nb ? $nb : undef;
        $x{all} = defined $c->param('notebook') && !length $nb ? 1 : 0;
        $x{folder} = length $nb ? (_clean_folder($c->param('folder')) || undef) : undef;
        $x{pinned} = $c->param('pinned') ? 1 : 0;
        my $q = $c->param('q'); $x{q} = defined $q && $q =~ /\S/ ? $q : undef;
    }
    elsif ($n && defined $n->{notebook}) { $x{notebook} = $n->{notebook} }
    return \%x;
}
# the pane's rows for this context, and the page's: ctx, qs (the context as a query string),
# notebooks, folders, notes, count, the id of the note on the page
sub _pane ($c, $ctx, $current = undef) {
    my $store = $c->app->store;
    my @notes = eval { $store->list($c->acct, q => $ctx->{q}, notebook => $ctx->{notebook}, folder => $ctx->{folder}, pinned => $ctx->{pinned}) };
    my $count = eval { $store->count($c->acct) } // { notes => 0, trash => 0, pinned => 0 };
    my @books = eval { $store->notebooks($c->acct) };
    my @folders = defined $ctx->{notebook} ? eval { $store->folders($c->acct, $ctx->{notebook}) } : ();
    $c->stash(ctx => $ctx, qs => Hearth::Notes::App::_qs($ctx), notes => \@notes, count => $count, notebooks => \@books, folders => \@folders,
              current_id => $current, nb => $ctx->{notebook}, folder => $ctx->{folder}, q => $ctx->{q}, pinned_only => $ctx->{pinned});
}
# the [[Title]] resolver for a note's page: a live note of this account with that title (the
# note's own notebook first), else the address that makes one; one lookup per distinct title
sub _resolver ($c, $n) {
    my %seen;
    return sub ($title) {
        return $seen{ lc $title } //= do {
            my $hit = eval { $c->app->store->by_title($c->acct, $title, $n->{notebook}) };
            $hit ? { href => "/n/$hit->{note_id}" }
                 : { href => '/new?title=' . Mojo::Util::url_escape($title) . (defined $n->{notebook} ? '&notebook=' . Mojo::Util::url_escape($n->{notebook}) : '')
                             . (defined $n->{folder} ? '&folder=' . Mojo::Util::url_escape($n->{folder}) : ''), missing => 1 };
        };
    };
}

# ---- pages -----------------------------------------------------------------------------

sub index ($c) {
    $c->_pane($c->_ctx);
    $c->stash(notice => $c->flash('notice'), error => $c->flash('error'));
    return $c->render('index');
}

sub _editor ($c, %s) {
    my $ctx = $c->_ctx($s{note});
    $c->_pane($ctx, $s{note} ? $s{note}{note_id} : undef);
    my $nb = $s{notebook} // ($s{note} ? $s{note}{notebook} : $ctx->{notebook}) // '';
    my @folders = length $nb ? eval { $c->app->store->folders($c->acct, $nb) } : ();
    $c->stash(note => undef, title => '', body => '', notebook => $nb, fold => '', fmt => 'markdown', revision => undef, error => undef, notice => undef, nb_folders => \@folders, %s);
}
sub new_form ($c) {
    $c->_editor(title => _clean($c->param('title')), notebook => _clean($c->param('notebook')), fold => _clean_folder($c->param('folder')));
    return $c->render('edit');
}

sub create ($c) {
    my %f = $c->fields;
    if ($f{error}) { $c->_editor(title => $f{title}, body => $f{body}, notebook => $f{notebook} // '', fold => $f{folder} // '', fmt => $f{format} // 'markdown', error => $f{error}); return $c->render('edit', status => 400) }
    my $n = $c->app->store->create($c->acct, title => $f{title}, body => $f{body}, notebook => $f{notebook}, folder => $f{folder}, format => $f{format});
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
    $c->_pane($c->_ctx($n), $n->{note_id});
    my $share = $n->{deleted_at} ? undef : eval { $c->app->store->share_of($c->acct, $n->{note_id}) };
    my $versions = eval { scalar(my @v = $c->app->store->versions($c->acct, $n->{note_id})) } // 0;
    $c->stash(note => $n, html => render_note_html($c, $n), share => $share, share_url => ($share ? $c->_share_url($share->{token}) : undef), versions => $versions,
              notice => $c->flash('notice'), error => $c->flash('error'));
    return $c->render('view');
}
sub render_note_html ($c, $n) { return Hearth::Notes::Render::render_note($n->{format}, $n->{body}, $c->_resolver($n)) }
# the public address of a share: the scheme and host this request came in on (behind nginx: X-Forwarded-*)
sub _share_url ($c, $token) { my $u = $c->req->url->to_abs; return ($u->scheme // 'http') . '://' . $u->host_port . "/s/$token" }

sub edit ($c) {
    my $n = $c->_note or return;
    return $c->redirect_to("/n/$n->{note_id}") if $n->{deleted_at};     # the trash is read-only: the page says so
    $c->_editor(note => $n, title => $n->{title}, body => $n->{body}, notebook => $n->{notebook} // '', fold => $n->{folder} // '', fmt => $n->{format} // 'markdown', revision => $n->{revision});
    return $c->render('edit');
}

sub save ($c) {
    my $n = $c->_note or return;
    my %f = $c->fields;
    my $err = $f{error} // ($n->{deleted_at} ? 'This note is in the trash; restore it first.' : undef);
    my $saved = $err ? undef : $c->app->store->save($c->acct, $n->{note_id}, title => $f{title}, body => $f{body}, notebook => $f{notebook} // $n->{notebook}, folder => $f{folder} // $n->{folder},
                                                   format => $f{format} // $n->{format}, revision => $f{revision} // -1);
    if ($saved) { $c->flash(notice => 'Saved.'); return $c->redirect_to("/n/$n->{note_id}") }
    # a stale revision: show what is there now next to what was typed, and let the next save decide
    my $cur = $err ? $n : $c->app->store->get($c->acct, $n->{note_id});
    $err //= 'This note was saved somewhere else after you opened it. Your text is below, unsaved; the saved version is further down. Save again to keep yours.';
    $c->_editor(note => $cur, title => $f{title}, body => $f{body}, notebook => $f{notebook} // $cur->{notebook} // '', fold => $f{folder} // $cur->{folder} // '', fmt => $f{format} // $cur->{format} // 'markdown',
                revision => $cur->{revision}, error => $err, conflict => ($f{error} || $n->{deleted_at}) ? undef : $cur);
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
# to the trash, and back to the list the note was in
sub trash ($c) {
    my $n = eval { $c->app->store->get($c->acct, $c->param('id')) };
    my $k = $n ? $c->app->store->trash($c->acct, $n->{note_id}) : 0;
    return $c->_done($k, 'Moved to the trash.', '/' . Hearth::Notes::App::_qs({ notebook => ($n ? $n->{notebook} : undef) }));
}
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

# ---- versions ----------------------------------------------------------------------------

sub versions ($c) {
    my $n = $c->_note or return;
    $c->_pane($c->_ctx($n), $n->{note_id});
    my @v = eval { $c->app->store->versions($c->acct, $n->{note_id}) };
    $c->stash(note => $n, versions => \@v, notice => $c->flash('notice'), error => $c->flash('error'));
    return $c->render('versions');
}
sub _version ($c, $n) {
    my $v = eval { $c->app->store->version($c->acct, $n->{note_id}, $c->param('vid')) };
    return $v if $v;
    $c->render(text => "No such version.\n", status => 404);
    return undef;
}
sub version ($c) {
    my $n = $c->_note or return;
    my $v = $c->_version($n) or return;
    $c->_pane($c->_ctx($n), $n->{note_id});
    $c->stash(note => $n, version => $v, html => Hearth::Notes::Render::render_note($v->{format}, $v->{body}, $c->_resolver($n)), notice => undef, error => undef);
    return $c->render('version');
}
# the version's title, format and body become the note's; what was current is kept as a version
sub restore_version ($c) {
    my $n = $c->_note or return;
    my $v = $c->_version($n) or return;
    return $c->render(text => "This note is in the trash; restore it first.\n", status => 409) if $n->{deleted_at};
    my $saved = $c->app->store->save($c->acct, $n->{note_id}, title => $v->{title}, body => $v->{body}, format => $v->{format}, notebook => $n->{notebook}, folder => $n->{folder}, revision => $n->{revision});
    return $c->_done($saved, "Restored the version of " . Hearth::App::stamp($v->{saved_at}) . " (revision $v->{revision}). What was there before it is kept as a version.", "/n/$n->{note_id}");
}

# ---- notebooks and folders --------------------------------------------------------------

# every note of the notebook takes the new name; an empty name takes them out of any notebook
sub rename_notebook ($c) {
    my ($from, $to) = map { _clean($c->param($_)) } qw(from to);
    return $c->render(text => "from is required.\n", status => 400) unless length $from;
    return $c->render(text => "The notebook name is too long (100 characters at most).\n", status => 400) if length($to) > 100;
    my $k = $c->app->store->rename_notebook($c->acct, $from, $to);
    my $what = $k == 1 ? '1 note' : "$k notes";
    $c->flash(notice => length $to ? "Renamed the notebook \"$from\" to \"$to\" ($what)." : "Removed the notebook \"$from\" ($what kept, no notebook).");
    return $c->redirect_to(length $to ? '/?notebook=' . Mojo::Util::url_escape($to) : '/');
}
# every note in the folder (and under it) takes the new path; an empty one puts them at the notebook's root
sub rename_folder ($c) {
    my $nb = _clean($c->param('notebook'));
    my ($from, $to) = map { _clean_folder($c->param($_)) } qw(from to);
    return $c->render(text => "notebook and from are required.\n", status => 400) unless length $nb && length $from;
    return $c->render(text => "The folder path is too long (200 characters at most).\n", status => 400) if length($to) > 200;
    my $k = $c->app->store->rename_folder($c->acct, $nb, $from, $to);
    my $what = $k == 1 ? '1 note' : "$k notes";
    $c->flash(notice => length $to ? "Renamed the folder \"$from\" to \"$to\" ($what)." : "Removed the folder \"$from\" ($what kept, in \"$nb\").");
    return $c->redirect_to('/?notebook=' . Mojo::Util::url_escape($nb) . (length $to ? '&folder=' . Mojo::Util::url_escape($to) : ''));
}

sub trash_list ($c) {
    $c->_pane({});
    my @notes = eval { $c->app->store->list($c->acct, trash => 1) };
    $c->stash(trashed => \@notes, notice => $c->flash('notice'), error => undef);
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
# clears them on /s/ anyway). The token is the whole key. A [[link]] in the note is plain
# text here: nothing of the owner's is reachable from outside.
sub shared ($c) {
    my $h = $c->res->headers;
    $h->cache_control('no-store');
    $h->header('X-Robots-Tag' => 'noindex');
    my $n = eval { $c->app->store->shared($c->param('token')) };
    return $c->render('gone', status => 404) unless $n;
    # the owner's account is limited or banned (docs/invites.md): the link is paused, not gone
    return $c->render('paused', status => 403) if $c->app->link_paused($n->{account_id});
    $c->stash(note => $n, html => Hearth::Notes::Render::render_note($n->{format}, $n->{body}, undef));
    return $c->render('shared');
}

# ---- the JSON API -----------------------------------------------------------------------

sub api_list ($c) {
    my @notes = $c->app->store->list($c->acct, q => $c->param('q'), trash => ($c->param('trash') ? 1 : 0), notebook => $c->param('notebook'), folder => _clean_folder($c->param('folder')), pinned => ($c->param('pinned') ? 1 : 0));
    return $c->render(json => { notes => [ map { _json_note($_) } @notes ] });
}
sub api_get ($c) { my $n = $c->_note or return; return $c->render(json => _json_note($n)) }
sub api_versions ($c) {
    my $n = $c->_note or return;
    return $c->render(json => { versions => [ map { { version_id => $_->{version_id} + 0, revision => $_->{revision} + 0, title => $_->{title}, format => $_->{format}, size => $_->{size} + 0, saved_at => Hearth::Notes::Store::stamp_iso($_->{saved_at}) } } $c->app->store->versions($c->acct, $n->{note_id}) ] });
}
sub api_notebooks ($c) {
    return $c->render(json => { notebooks => [ map { { name => $_->{notebook}, notes => $_->{notes} + 0, folders => [ map { $_->{folder} } $c->app->store->folders($c->acct, $_->{notebook}) ] } } $c->app->store->notebooks($c->acct) ] });
}
sub api_create ($c) {
    my %f = $c->fields;
    return $c->render(json => { error => $f{error} }, status => 400) if $f{error};
    my $n = $c->app->store->create($c->acct, title => $f{title}, body => $f{body}, notebook => $f{notebook}, folder => $f{folder}, format => $f{format}, pinned => $f{pinned});
    return $c->render(json => _json_note($n), status => 201);
}
sub api_save ($c) {
    my $n = $c->_note or return;
    my %f = $c->fields;
    return $c->render(json => { error => $f{error} }, status => 400) if $f{error};
    return $c->render(json => { error => 'revision is required (the one you read)' }, status => 400) unless defined $f{revision} && $f{revision} =~ /^\d+$/;
    return $c->render(json => { error => 'the note is in the trash' }, status => 409) if $n->{deleted_at};
    my $saved = $c->app->store->save($c->acct, $n->{note_id}, title => $f{title}, body => $f{body}, notebook => $f{notebook} // $n->{notebook}, folder => $f{folder} // $n->{folder}, format => $f{format} // $n->{format}, revision => $f{revision});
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

@@ _style.html.ep
.banner{margin-bottom:var(--space-4);overflow-wrap:anywhere}
.reading{max-width:52rem}.editing{max-width:64rem}
h2.note{font-size:var(--app-xl);margin:var(--space-2) 0 var(--space-1);overflow-wrap:anywhere}h1.note{margin:var(--space-2) 0 var(--space-1);overflow-wrap:anywhere}
.meta{color:var(--text-muted);font-size:var(--app-sm)}.meta a{color:var(--text-secondary)}
.md{overflow-wrap:anywhere;margin:var(--space-4) 0;line-height:var(--leading-relaxed)}
.md h1,.md h2,.md h3,.md h4,.md h5,.md h6{margin:var(--space-6) 0 var(--space-2)}.md h1{font-size:var(--app-xl)}.md h2{font-size:var(--app-lg)}.md h3{font-size:var(--app-md)}.md h4,.md h5,.md h6{font-size:var(--app-base)}
.md p,.md ul,.md ol,.md dl,.md blockquote,.md pre,.md table{margin:var(--space-3) 0}.md ul,.md ol{padding-left:1.6em}.md li>p{margin:var(--space-1) 0}.md dt{font-weight:var(--weight-medium)}.md dd{margin:0 0 var(--space-1) 1.6em}
.md pre{background:var(--black-secondary);border:1px solid var(--border);padding:var(--space-3);border-radius:var(--radius-md);overflow:auto;font-size:var(--app-sm);line-height:1.45}.md pre.text{white-space:pre-wrap;font-size:var(--app-base);background:none;border:0;padding:0;font-family:inherit;line-height:var(--leading-relaxed)}
.md code{font-family:var(--font-mono);font-size:.92em;background:var(--black-secondary);padding:0 var(--space-1);border-radius:var(--radius-sm)}.md pre code{background:none;padding:0;font-size:inherit}
.md blockquote{padding:var(--space-1) var(--space-4);border-left:3px solid var(--border-strong);color:var(--text-secondary)}.md hr{border:0;border-top:1px solid var(--border);margin:var(--space-6) 0}
.md a{color:var(--silver-bright);text-decoration:underline;text-decoration-color:var(--border-strong)}.md img{max-width:100%;height:auto}
.md a.wikilink{text-decoration:none;border-bottom:1px dashed var(--border-strong)}.md a.wikilink--missing{color:var(--text-muted);border-bottom-style:dotted}.md span.wikilink{border-bottom:1px dashed var(--border)}
.md table{border-collapse:collapse;display:block;overflow-x:auto}.md th,.md td{border:1px solid var(--border);padding:var(--space-1) var(--space-2)}.md th{text-align:left}.md .align-left{text-align:left}.md .align-center{text-align:center}.md .align-right{text-align:right}.md caption{color:var(--text-muted);font-size:var(--app-sm);caption-side:top}
.md input[type=checkbox]{margin-right:.4em}
.app__main .btn{min-height:40px}.app__main .btn-sm{min-height:30px;padding-top:var(--space-1);padding-bottom:var(--space-1)}.bar--top{margin:var(--space-2) 0 var(--space-1)}

@@ layouts/notes.html.ep
<!doctype html>
<html lang="en"><head><%= theme_head(title()) %>
<style>
%= include '_style'
.bar{display:flex;flex-wrap:wrap;gap:var(--space-2);align-items:center;margin:var(--space-4) 0}.bar form{display:contents}.bar form.inline{display:flex;gap:var(--space-2);align-items:center;flex-wrap:wrap}.bar form.inline .form-input{flex:1 1 10rem;width:auto;min-width:0}.bar .sp{flex:1 1 auto}.bar h2{margin-right:var(--space-2)}
.bar small,.toolbar small{color:var(--text-muted)}
.notices{padding:0 var(--space-6)}.notices .banner{margin:var(--space-3) 0 0}
/* the pane: search, the notebooks as tabs, the folders, the notes */
.pane{--pane-w:clamp(17rem,27vw,24rem);flex:0 0 var(--pane-w);width:var(--pane-w);gap:0;padding:var(--space-3) var(--space-2);position:sticky;top:var(--topbar-height);max-height:calc(100vh - var(--topbar-height));overflow-y:auto;align-self:flex-start}
.pane form.search{display:flex;gap:var(--space-2);margin:0 var(--space-1) var(--space-3)}.pane form.search .form-input{flex:1 1 auto;min-width:0}
.pane__books{display:flex;flex-wrap:wrap;gap:var(--space-1);margin:0 var(--space-1) var(--space-2)}
.pane__books .sidenav__item{display:inline-flex;width:auto;min-height:32px;padding:var(--space-1) var(--space-2);font-size:var(--app-sm);gap:var(--space-2);white-space:nowrap}
.pane__books .sidenav__item.is-active{box-shadow:inset 0 -2px 0 var(--silver-medium)}
.pane__folders{margin:0 var(--space-1) var(--space-2);border-top:1px solid var(--border);padding-top:var(--space-2)}
.pane__folders .sidenav__item{min-height:32px;padding:var(--space-1) var(--space-2);padding-left:calc(var(--space-2) + var(--d,0) * 1rem);font-size:var(--app-sm)}
.pane__folders .sidenav__item::before{content:"\25B8";color:var(--text-muted);font-size:var(--app-xs)}.pane__folders .sidenav__item.root::before{content:"\25A3"}
.pane__list{border-top:1px solid var(--border);padding-top:var(--space-2)}
.pane__head{display:flex;align-items:baseline;gap:var(--space-2);padding:0 var(--space-2) var(--space-1);color:var(--text-muted);font-size:var(--app-xs);text-transform:uppercase;letter-spacing:var(--tracking-wider)}.pane__head b{color:var(--text-secondary);font-weight:var(--weight-medium);overflow-wrap:anywhere;text-transform:none;letter-spacing:0;font-size:var(--app-sm)}.pane__head .sp{flex:1 1 auto}.pane__head a{text-transform:none;letter-spacing:0}
ul.notes{list-style:none;margin:0;padding:0}ul.notes li>a{display:block;padding:var(--space-2);border-radius:var(--radius-md);color:inherit}
ul.notes li>a:hover{background:var(--surface-hover)}ul.notes li>a.is-active{background:var(--surface);box-shadow:inset 2px 0 0 var(--silver-medium)}ul.notes li>a:hover .t,ul.notes li>a.is-active .t{color:var(--silver-bright)}
ul.notes .t{font-weight:var(--weight-medium);color:var(--text-primary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}ul.notes .p{color:var(--text-secondary);font-size:var(--app-sm);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}ul.notes .m{color:var(--text-muted);font-size:var(--app-xs);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pane .empty{padding:var(--space-4) var(--space-2)}.pane .empty__title{margin:0 0 var(--space-1)}
.pin::before{content:"\1F4CC\00a0";font-weight:400}
.pane .sidenav__foot{padding-top:var(--space-2);margin-top:var(--space-3)}.pane .sidenav__foot .sidenav__item{min-height:36px}
.keys{color:var(--text-muted);font-size:var(--app-xs);padding:var(--space-2)}
/* the trash's own list (the pane shows the live notes beside it) */
ul.trashed{list-style:none}ul.trashed li{border-bottom:1px solid var(--border);padding:var(--space-3) 0}ul.trashed li:last-child{border-bottom:none}ul.trashed .t{font-weight:var(--weight-medium);color:var(--text-primary);overflow-wrap:anywhere}ul.trashed .p{color:var(--text-secondary);font-size:var(--app-sm)}ul.trashed .m{color:var(--text-muted);font-size:var(--app-xs)}ul.trashed .bar{margin:var(--space-2) 0 0}
pre.body{white-space:pre-wrap;overflow-wrap:anywhere;font-family:var(--font-mono);font-size:var(--app-sm);background:var(--black-secondary);border:1px solid var(--border);padding:var(--space-3);border-radius:var(--radius-md)}
form#note .title{font-size:var(--app-lg);font-weight:var(--weight-semibold);background:transparent;border:0;border-bottom:1px solid var(--border-strong);border-radius:0;padding:var(--space-2) 0}
form#note .nb,form#note .fd{max-width:16rem}form#note label{color:var(--text-muted);font-size:var(--app-sm)}form#note .form-select{width:auto}
form#note textarea{min-height:60vh;font-family:var(--font-mono);font-size:var(--app-base);line-height:1.5;margin-top:var(--space-3)}
.share{margin-top:var(--space-6)}.share .bar{margin:var(--space-3) 0 0}.share input.link{font-family:var(--font-mono);font-size:var(--app-sm);flex:1 1 12rem;min-width:0}.share p{color:var(--text-secondary);font-size:var(--app-sm)}
.form-select{width:auto}
.pane-bar,.pane-backdrop{display:none}
.versions td.num{text-align:right}
@media (max-width:860px){
  form#note textarea{min-height:50vh}
  .notices{padding:0 var(--space-4)}
  /* the pane is the list page itself; on a note's page a drawer, opened by the Notebooks button, closed by a tap beside it */
  .pane{--pane-w:auto;width:auto;position:static;max-height:none;border-right:0;border-bottom:1px solid var(--border)}
  body.is-list .pane{display:flex}body.is-list .app__main{padding-top:var(--space-2)}
  body.is-note .sidenav-toggle:checked ~ .app__body .pane{display:flex;position:fixed;top:0;bottom:0;left:0;width:min(86vw,24rem);z-index:var(--z-overlay);overflow-y:auto;background:var(--surface-raised);border-right:1px solid var(--border-strong);box-shadow:var(--shadow-lg)}
  body.is-note .sidenav-toggle:checked ~ .app__body .pane-backdrop{display:block;position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:calc(var(--z-overlay) - 1)}
  body.is-note .pane-bar{display:flex;gap:var(--space-2);margin:0 0 var(--space-3)}
  .pane__books .sidenav__item,.pane__folders .sidenav__item{min-height:40px}
}
</style></head><body class="app notes <%= stash('page_kind') // 'is-note' %>">
% my $me = current();
<%= theme_header app => 'Notes', email => ($me ? $me->{email} // '' : ''), home => '/', links => [ { href => '/new' . qs(q => undef, pinned => 0), label => 'New note' } ] %>
% if (stash('notice') || stash('error')) {
<div class="notices">
% if (stash('error')) {
<p class="banner banner--error error"><%= stash('error') %></p>
% }
% if (stash('notice')) {
<p class="banner banner--ok notice"><%= stash('notice') %></p>
% }
</div>
% }
<input type="checkbox" id="pane-toggle" class="sidenav-toggle sr-only" aria-label="Show the notebooks and notes">
<div class="app__body">
%= include '_pane'
<label for="pane-toggle" class="pane-backdrop" aria-hidden="true"></label>
<main class="app__main">
<div class="pane-bar"><label for="pane-toggle" class="btn btn-ghost btn-sm">&#9776; Notebooks</label><a class="btn btn-ghost btn-sm back" href="/<%= qs() %>">&lsaquo; Notes</a></div>
<%= content %>
</main>
</div>
<%= theme_footer %>
<script>
(function () {
  var pane = document.getElementById('pane'); if (!pane) return;
  var back = pane.getAttribute('data-back') || '/';
  function inField(e) { var t = e.target; return t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable); }
  function go(a) { if (a) location.href = a.href; }
  document.addEventListener('keydown', function (e) {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    var toggle = document.getElementById('pane-toggle');
    if (e.key === 'Escape') {
      if (toggle && toggle.checked) { toggle.checked = false; return; }
      if (inField(e) || document.getElementById('note')) return;      /* the editor keeps its text */
      if (document.body.classList.contains('is-note')) location.href = back;
      return;
    }
    if (inField(e)) return;
    if (e.key === 'j' || e.key === 'k') {
      var links = [].slice.call(pane.querySelectorAll('ul.notes a')); if (!links.length) return;
      var i = -1; links.forEach(function (a, n) { if (a.classList.contains('is-active')) i = n; });
      var n = e.key === 'j' ? (i < 0 ? 0 : Math.min(i + 1, links.length - 1)) : (i < 0 ? 0 : Math.max(i - 1, 0));
      if (n !== i) { e.preventDefault(); go(links[n]); }
    }
    else if (e.key === '/') { var q = pane.querySelector('input[name=q]'); if (q) { e.preventDefault(); if (toggle && window.matchMedia('(max-width: 860px)').matches) toggle.checked = true; q.focus(); } }
    else if (e.key === 'n') { e.preventDefault(); go(document.querySelector('header a[href^="/new"]')); }
    else if (e.key === 'e') { var a = document.querySelector('a.btn.edit'); if (a) { e.preventDefault(); go(a); } }
  });
})();
</script>
</body></html>

@@ _pane.html.ep
% my $listing = defined $q && length $q ? 'Search' : $folder ? $nb : $nb ? $nb : $pinned_only ? 'Pinned' : 'All notes';
<nav class="sidenav sidenav--tree pane" id="pane" aria-label="Notebooks and notes" data-back="/<%= qs() %>">
  <form class="search" method="get" action="/" role="search">
% if ($nb) {
    <input type="hidden" name="notebook" value="<%= $nb %>">
% }
% if ($folder) {
    <input type="hidden" name="folder" value="<%= $folder %>">
% }
    <input class="form-input" type="search" name="q" placeholder="Search<%= $nb ? " in $nb" : ' notes' %>" aria-label="Search" value="<%= $q // '' %>"><button type="submit" class="btn btn-sm">Go</button>
  </form>
  <div class="pane__books" role="tablist" aria-label="Notebooks">
    <a class="sidenav__item<%= !$nb && !$pinned_only ? ' is-active' : '' %>" href="/">All <span class="badge"><%= $count->{notes} %></span></a>
    <a class="sidenav__item<%= $pinned_only ? ' is-active' : '' %>" href="/?pinned=1">Pinned <span class="badge"><%= $count->{pinned} %></span></a>
% for my $b (@$notebooks) {
    <a class="sidenav__item book<%= $nb && $nb eq $b->{notebook} ? ' is-active' : '' %>" href="/?notebook=<%= Mojo::Util::url_escape($b->{notebook}) %>"><%= $b->{notebook} %> <span class="badge"><%= $b->{notes} %></span></a>
% }
  </div>
% if ($nb && @$folders) {
  <div class="pane__folders" aria-label="Folders of <%= $nb %>">
    <a class="sidenav__item root<%= !$folder ? ' is-active' : '' %>" href="/?notebook=<%= Mojo::Util::url_escape($nb) %>">All of <%= $nb %></a>
% for my $f (@$folders) {
    <a class="sidenav__item folder<%= $folder && $folder eq $f->{folder} ? ' is-active' : '' %>" style="--d:<%= $f->{depth} %>" href="/?notebook=<%= Mojo::Util::url_escape($nb) %>&amp;folder=<%= Mojo::Util::url_escape($f->{folder}) %>" title="<%= $f->{folder} %>"><%= $f->{name} %><% if ($f->{notes}) { %> <span class="badge"><%= $f->{notes} %></span><% } %></a>
% }
  </div>
% }
  <div class="pane__list">
    <div class="pane__head"><span><%= $listing %></span><% if ($folder) { %><b>/ <%= $folder %></b><% } %><% if (defined $q && length $q) { %><b>"<%= $q %>"</b><% } %><span class="sp"></span>
% if (defined $q && length $q) {
    <a href="/<%= qs(q => undef) %>">clear</a>
% } else {
    <span><%= @$notes == 1 ? '1 note' : scalar(@$notes) . ' notes' %></span>
% }
    </div>
% if (@$notes) {
    <ul class="notes">
% for my $n (@$notes) {
      <li><a href="/n/<%= $n->{note_id} %><%= qs() %>"<%== $current_id && $current_id == $n->{note_id} ? ' class="is-active" aria-current="page"' : '' %>><div class="t<%= $n->{pinned} ? ' pin' : '' %>"><%= note_title($n) %></div>
% if (length(my $p = preview($n))) {
      <div class="p"><%= $p %></div>
% }
      <div class="m"><%= stamp($n->{updated_at}) %><% if (defined $n->{notebook} && !$nb) { %> in <span class="nb"><%= $n->{notebook} %></span><% } %><% if (defined $n->{folder} && $nb && (!$folder || $folder ne $n->{folder})) { %> in <span class="fd"><%= $n->{folder} %></span><% } %><% if (($n->{format} // 'markdown') ne 'markdown') { %> · <%= format_name($n->{format}) %><% } %></div></a></li>
% }
    </ul>
% } elsif (defined $q && length $q) {
    <div class="empty"><p class="empty__title">Nothing matches.</p><p>Searches look at every word of the title and the body.</p></div>
% } elsif ($folder) {
    <div class="empty"><p class="empty__title">This folder is empty now.</p><p>It is gone once no note names it.</p></div>
% } elsif ($nb) {
    <div class="empty"><p class="empty__title">This notebook is empty now.</p><p>It is gone once no note names it.</p></div>
% } elsif ($pinned_only) {
    <div class="empty"><p class="empty__title">No pinned notes.</p><p>Pin one from its page and it sorts first.</p></div>
% } else {
    <div class="empty"><p class="empty__title">No notes yet.</p><p><a href="/new">Write the first one.</a></p></div>
% }
  </div>
  <div class="sidenav__foot">
    <a class="sidenav__item<%= (stash('page') // '') eq 'trash' ? ' is-active' : '' %>" href="/trash">Trash <span class="badge"><%= $count->{trash} %></span></a>
    <a class="sidenav__item" href="/export">Export</a>
    <div class="keys hide-md">Keys: j/k next and previous note · Esc back to the list · / search · n new · e edit</div>
  </div>
</nav>

@@ index.html.ep
% my $heading = defined $q && length $q ? "Search: $q" : $folder ? "$nb / $folder" : $nb ? $nb : $pinned_only ? 'Pinned' : 'Notes';
% layout 'notes', title => $heading, page_kind => 'is-list';
% if (defined $q && length $q) {
<p class="meta"><%= @$notes == 1 ? '1 note' : scalar(@$notes) . ' notes' %> matching "<%= $q %>"<% if ($nb) { %> in "<%= $nb %>"<% } %> · <a href="/<%= qs(q => undef) %>">clear the search</a></p>
% }
% if ($nb) {
<div class="bar"><h2>Notebook: <%= $nb %></h2><span class="sp"></span>
  <form method="post" action="/notebooks/rename" class="inline"><input type="hidden" name="from" value="<%= $nb %>"><input class="form-input nb" name="to" value="<%= $nb %>" maxlength="100" aria-label="New name" required>
  <button type="submit" class="btn btn-sm">Rename</button></form>
  <form method="post" action="/notebooks/rename"><input type="hidden" name="from" value="<%= $nb %>"><input type="hidden" name="to" value=""><button type="submit" class="btn btn-sm btn-danger" title="The notes stay, without a notebook">Remove notebook</button></form></div>
% if ($folder) {
<div class="bar"><h2>Folder: <%= $folder %></h2><span class="sp"></span>
  <form method="post" action="/folders/rename" class="inline"><input type="hidden" name="notebook" value="<%= $nb %>"><input type="hidden" name="from" value="<%= $folder %>"><input class="form-input nb" name="to" value="<%= $folder %>" maxlength="200" aria-label="New path" required>
  <button type="submit" class="btn btn-sm">Rename</button></form>
  <form method="post" action="/folders/rename"><input type="hidden" name="notebook" value="<%= $nb %>"><input type="hidden" name="from" value="<%= $folder %>"><input type="hidden" name="to" value=""><button type="submit" class="btn btn-sm btn-danger" title="The notes stay, at the notebook's root">Remove folder</button></form></div>
% }
% }
<div class="empty hide-md"><p class="empty__title"><%= @$notes ? 'Pick a note on the left, or write a new one.' : ($nb || $pinned_only || (defined $q && length $q)) ? '' : 'No notes yet.' %></p><p><a class="btn btn-primary" href="/new<%= qs(q => undef, pinned => 0) %>">New note</a></p></div>

@@ view.html.ep
% layout 'notes', title => note_title($note);
<div class="reading">
% if ($note->{deleted_at}) {
<p class="banner banner--warn notice">This note is in the trash since <%= stamp($note->{deleted_at}) %>. It goes for good after <%= app->trash_days %> days.</p>
% }
<h2 class="note<%= $note->{pinned} ? ' pin' : '' %>"><%= note_title($note) %></h2>
% unless ($note->{deleted_at}) {
<div class="bar bar--top">
  <a class="btn btn-sm btn-primary edit" href="/n/<%= $note->{note_id} %>/edit<%= qs() %>">Edit</a>
  <form method="post" action="/n/<%= $note->{note_id} %>/pin"><input type="hidden" name="on" value="<%= $note->{pinned} ? 0 : 1 %>"><button type="submit" class="btn btn-sm"><%= $note->{pinned} ? 'Unpin' : 'Pin to the top' %></button></form>
  <form method="post" action="/n/<%= $note->{note_id} %>/trash"><button type="submit" class="btn btn-sm btn-danger">Move to the trash</button></form>
  <span class="sp"></span><a class="btn btn-sm btn-ghost hide-md" href="/<%= qs() %>">Back to the notes</a>
</div>
% }
<p class="meta">saved <%= stamp($note->{updated_at}) %><%= $note->{revision} > 1 ? ' (revision ' . $note->{revision} . ')' : '' %>
% if (defined $note->{notebook}) {
 · in <a href="/?notebook=<%= Mojo::Util::url_escape($note->{notebook}) %>"><%= $note->{notebook} %></a><% if (defined $note->{folder}) { %> / <a href="/?notebook=<%= Mojo::Util::url_escape($note->{notebook}) %>&amp;folder=<%= Mojo::Util::url_escape($note->{folder}) %>"><%= $note->{folder} %></a><% } %>
% }
 · <span class="fmt"><%= format_name($note->{format}) %></span>
 · <a href="/n/<%= $note->{note_id} %>/text">plain text</a>
% if ($versions) {
 · <a href="/n/<%= $note->{note_id} %>/versions<%= qs() %>"><%= $versions == 1 ? '1 earlier version' : "$versions earlier versions" %></a>
% }
</p>
<div class="md"><%== $html %></div>
% if ($note->{deleted_at}) {
<div class="bar">
  <form method="post" action="/n/<%= $note->{note_id} %>/restore"><button type="submit" class="btn btn-primary">Restore</button></form>
  <form method="post" action="/n/<%= $note->{note_id} %>/destroy"><button type="submit" class="btn btn-danger">Delete for good</button></form>
  <span class="sp"></span><a class="btn btn-ghost" href="/trash">Trash</a>
</div>
% } else {
<section class="share panel">
% if ($share) {
<div class="panel__head"><h3 class="panel__title">Shared by link<%= $share->{expired} ? ' (expired)' : '' %></h3></div><div class="panel__body">
<p>Anyone with this link can read the current text of this note<%= defined $share->{expires_at} ? ($share->{expired} ? ' -- it expired ' : ' until ') . stamp($share->{expires_at}) : '; it does not expire' %>. Edits show up there too.</p>
<div class="bar"><input class="form-input link" type="text" readonly value="<%= $share_url %>" onclick="this.select()" aria-label="Share link" id="sharelink">
  <button type="button" class="btn" onclick="navigator.clipboard&&navigator.clipboard.writeText(document.getElementById('sharelink').value).then(function(){document.getElementById('copied').textContent='copied'})">Copy</button><small id="copied"></small></div>
<div class="bar">
  <form method="post" action="/n/<%= $note->{note_id} %>/unshare"><button type="submit" class="btn btn-danger">Stop sharing</button></form>
  <form method="post" action="/n/<%= $note->{note_id} %>/share" class="inline"><small>new link:</small><select class="form-select" name="days" aria-label="Expiry"><option value="7">7 days</option><option value="1">1 day</option><option value="30">30 days</option><option value="0">never expires</option></select><button type="submit" class="btn">Replace</button></form>
</div>
</div>
% } else {
<div class="panel__head"><h3 class="panel__title">Share by link</h3></div><div class="panel__body">
<p>A public, read-only link to the current text. Nobody needs an account; the link is the key. You can stop sharing any time.</p>
<form method="post" action="/n/<%= $note->{note_id} %>/share" class="bar inline"><select class="form-select" name="days" aria-label="Expiry"><option value="7">for 7 days</option><option value="1">for 1 day</option><option value="30">for 30 days</option><option value="0">until I stop sharing</option></select><button type="submit" class="btn">Share by link</button></form>
</div>
% }
</section>
% }
</div>

@@ edit.html.ep
% layout 'notes', title => ($note ? note_title($note) : 'New note');
<div class="editing">
<form method="post" action="<%= $note ? "/n/$note->{note_id}" : '/new' %>" id="note">
% if ($note) {
  <input type="hidden" name="revision" value="<%= $revision %>">
% }
  <input class="form-input title" name="title" placeholder="Title" maxlength="200" autocomplete="off" value="<%= $title %>" aria-label="Title"<%== $note ? '' : ' autofocus' %>>
  <div class="bar" style="margin:var(--space-3) 0 0"><label for="nb">Notebook</label><input class="form-input nb" id="nb" name="notebook" list="notebooks" placeholder="none" maxlength="100" autocomplete="off" value="<%= $notebook %>">
  <datalist id="notebooks">
% for my $b (@$notebooks) {
    <option value="<%= $b->{notebook} %>"></option>
% }
  </datalist>
  <label for="fd">Folder</label><input class="form-input fd" id="fd" name="folder" list="nbfolders" placeholder="none (or a path like Taxes/2025)" maxlength="200" autocomplete="off" value="<%= $fold %>">
  <datalist id="nbfolders">
% for my $f (@$nb_folders) {
    <option value="<%= $f->{folder} %>"></option>
% }
  </datalist>
  <label for="fmt">Format</label><select class="form-select" id="fmt" name="format" aria-label="Format">
% for my $f (qw(markdown text html wiki)) {
    <option value="<%= $f %>"<%== $fmt eq $f ? ' selected' : '' %>><%= format_name($f) %></option>
% }
  </select></div>
  <textarea class="form-textarea" name="body" aria-label="Note" placeholder="Write here. Markdown: # headings, *emphasis*, lists, `code`, links, [[Another note]]. Plain text is shown as typed; HTML keeps its tags (scripts and styles never); Wiki is MediaWiki markup. The first line stands in for a missing title." spellcheck="true"<%== $note ? ' autofocus' : '' %>><%= $body %></textarea>
  <div class="bar"><button type="submit" class="btn btn-primary">Save</button>
% if ($note) {
  <a class="btn btn-ghost" href="/n/<%= $note->{note_id} %><%= qs() %>">Cancel</a><small>saved <%= stamp($note->{updated_at}) %></small>
% } else {
  <a class="btn btn-ghost" href="/<%= qs() %>">Cancel</a>
% }
  <span class="sp"></span><small>Ctrl+S saves · [[Title]] links to another note</small></div>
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
</div>

@@ versions.html.ep
% layout 'notes', title => 'Versions of ' . note_title($note);
<div class="reading">
<h2 class="note"><%= note_title($note) %></h2>
<p class="meta">the saved version is revision <%= $note->{revision} %>, <%= stamp($note->{updated_at}) %> · <a href="/n/<%= $note->{note_id} %><%= qs() %>">back to the note</a></p>
% if (@$versions) {
<p>Every save that changed the title, the body or the format kept what was there. The last <%= app->versions_kept %> are here, newest first; restoring one keeps the current text as a version too.</p>
<div class="table-wrap"><table class="table table--compact versions">
<thead><tr><th>Saved</th><th>Revision</th><th>Title</th><th>Format</th><th class="num">Size</th><th></th></tr></thead>
<tbody>
% for my $v (@$versions) {
<tr><td><%= stamp($v->{saved_at}) %></td><td class="num"><%= $v->{revision} %></td><td><%= length $v->{title} ? $v->{title} : '(no title)' %></td><td><%= format_name($v->{format}) %></td><td class="num"><%= human_size($v->{size}) %></td>
<td><a class="btn btn-sm" href="/n/<%= $note->{note_id} %>/versions/<%= $v->{version_id} %><%= qs() %>">Show</a></td></tr>
% }
</tbody></table></div>
% } else {
<div class="empty"><p class="empty__title">No earlier versions.</p><p>A save that changes the title, the body or the format keeps what was there.</p></div>
% }
</div>

@@ version.html.ep
% layout 'notes', title => 'Version of ' . note_title($note);
<div class="reading">
<p class="banner banner--info">An earlier version of this note: revision <%= $version->{revision} %>, saved <%= stamp($version->{saved_at}) %>, <%= format_name($version->{format}) %>. The note itself is at revision <%= $note->{revision} %>.</p>
<h2 class="note"><%= note_title($version) %></h2>
<div class="md"><%== $html %></div>
<div class="bar">
% unless ($note->{deleted_at}) {
  <form method="post" action="/n/<%= $note->{note_id} %>/versions/<%= $version->{version_id} %>/restore"><button type="submit" class="btn btn-primary">Restore this version</button></form>
% }
  <a class="btn btn-ghost" href="/n/<%= $note->{note_id} %>/versions<%= qs() %>">All versions</a>
  <a class="btn btn-ghost" href="/n/<%= $note->{note_id} %><%= qs() %>">Back to the note</a>
</div>
</div>

@@ trash.html.ep
% layout 'notes', title => 'Trash', page => 'trash';
<div class="reading">
<h2>Trash</h2>
<p class="meta">A note in the trash is deleted for good after <%= app->trash_days %> days, or when you say so here.</p>
% if (@$trashed) {
<ul class="trashed">
% for my $n (@$trashed) {
  <li><a href="/n/<%= $n->{note_id} %>"><div class="t"><%= note_title($n) %></div>
% if (length(my $p = preview($n))) {
  <div class="p"><%= $p %></div>
% }
  <div class="m">in the trash since <%= stamp($n->{deleted_at}) %></div></a>
  <div class="bar"><form method="post" action="/n/<%= $n->{note_id} %>/restore"><button type="submit" class="btn btn-sm">Restore</button></form>
  <form method="post" action="/n/<%= $n->{note_id} %>/destroy"><button type="submit" class="btn btn-sm btn-danger">Delete for good</button></form></div></li>
% }
</ul>
<div class="bar"><form method="post" action="/trash/empty"><button type="submit" class="btn btn-danger">Empty the trash</button></form><span class="sp"></span><a class="btn btn-ghost" href="/">Back to the notes</a></div>
% } else {
<div class="empty"><p class="empty__title">The trash is empty.</p><p><a href="/">Back to the notes.</a></p></div>
% }
</div>

@@ layouts/public.html.ep
<!doctype html>
<html lang="en"><head><%= theme_head(title()) %><meta name="robots" content="noindex">
<style>
%= include '_style'
</style></head><body class="app">
<%= theme_header app => 'Notes', email => '', home => '/' %>
<div class="app__body"><main class="app__main"><article class="reading">
<%= content %>
<p class="meta">A note shared read-only from Notes at <%= app->base_domain %>.</p>
</article></main></div>
<%= theme_footer %>
</body></html>

@@ shared.html.ep
% layout 'public', title => note_title($note);
<h1 class="note"><%= note_title($note) %></h1>
<p class="meta">last updated <%= stamp($note->{updated_at}) %></p>
<div class="md"><%== $html %></div>

@@ gone.html.ep
% layout 'public', title => 'No such note';
<h1 class="note">This link does not work</h1>
<p>The note behind it is no longer shared, the link has expired, or there never was one.</p>

@@ paused.html.ep
% layout 'public', title => 'Paused';
<h1 class="note">This link is paused</h1>
<p>The account that shared this note is limited for now, so its links do not open. It may work again later.</p>
