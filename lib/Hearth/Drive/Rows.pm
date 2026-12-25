package Hearth::Drive::Rows;
use v5.36;
use Mojo::Util qw(encode url_escape);
use Mojo::Asset::File;
use Mojo::Date;
use Hearth::Drive::Store;
use Hearth::Drive::Zip;
use Hearth::Drive::Find;
use Hearth::Drive::Extract ();
use Hearth::App ();
use Hearth::Util qw(size_text);
sub iso_time ($t) { return Hearth::Util::iso_time($t) }

# The drive page over the row model (docs/drive.md, "The layout on disk"): an account in the blobs-v1 layout has no names
# on the disk -- its folders and files are rows of drive.items, its bytes blobs under ids -- so every handler of
# Hearth::Drive::App::Controller::Main that touches the folder has a twin here, reached by one line at its top:
#     return Hearth::Drive::Rows::browse($c) if $c->rows;
# The tree-layout code stays as it is (release 3 removes it); what is shared -- the templates, the frame, the paging,
# the share panel's payload, the many-items answer, the type words -- is the controller's and is called back through
# $c. Each function here takes the controller and renders; names are characters throughout (nothing of a name touches
# the filesystem: Hearth::Drive::Store). Paths in the URLs stay paths (/f/Work/Reports) and resolve to rows; ids
# come in as `id=` and are turned into paths before the handler runs (Hearth::Drive::App::Controller::Main::ids_to_paths),
# so every door takes both.
#
# What differs from the tree page, on purpose: a name starting with a dot (macOS's ._* and .DS_Store, anything a WebDAV
# client wrote hidden) is stored and served (/d/, an exact path) but left out of the listings unless ?all=1 asks; the
# trash is rows (Restore and Delete-for-good take the item's id, or its name when the trash holds one of it); a share
# or a grant names its row, so it follows a rename or a move; a download is handed to nginx (X-Accel-Redirect to the
# internal location over the blobs, when the request came through nginx -- it says so with X-Hearth-Accel: 1) with
# the name in Content-Disposition, the type from the name and ETag "<uuid>-<mtime>", or streamed here when there is no
# nginx (tests). WebDAV (nginx's dav module on the tree) cannot serve blobs: /dav-auth says the door is closed on a
# converted account until the webdav feature (the next release) takes /dav/ over.

sub store ($c) { return $c->app->store }
sub me ($c) { return $c->current->{account_id} }
sub hidden ($name) { return ($name // '') =~ /^\./ ? 1 : 0 }
sub show_all ($c) { return (($c->param('all') // '') eq '1') ? 1 : 0 }
sub app_mod ($name) { return Hearth::Drive::App->can($name) }   # the App's own functions (type_word, viewable, page_window ...)

# a row as the listing's item: what _rows.html.ep and list_json read (name, rel, is_dir, size, mtime, type, view), plus the row's
# id, parent_id and created (epoch) for the JSON answers
sub item_of ($r, %o) {
    my $name = $r->{name};
    return { id => $r->{item_id}, parent_id => $r->{parent_id}, name => $name, rel => $r->{rel}, is_dir => $r->{is_dir}, size => ($r->{is_dir} ? undef : $r->{size} // 0), mtime => $r->{mtime} // 0, created => $r->{created_at},
             type => Hearth::Drive::App::type_word($name, $r->{is_dir}), view => ($r->{is_dir} ? undef : Hearth::Drive::App::viewable($name)), (defined $o{parent} ? (parent => $o{parent}) : ()) };
}
# the live children of a folder as items, folders first then files (the Store's order); the dot names left out unless all => 1
sub list_rows ($c, $folder, %o) {
    return [ map { item_of($_) } grep { $o{all} || !hidden($_->{name}) } @{ store($c)->children($folder) } ];
}
# a path from the request -> ($rel, $row): $rel undef when the path will not do, $row undef when nothing lives there.
# account => another account's folder (a share's owner); the trash is never reached this way (a trashed item's rel is not a path)
sub resolve ($c, $path, %o) {
    my $p = ($path // '') =~ s{\\}{/}gr;
    my $parts = Hearth::Drive::Store::path_parts($p) // return (undef, undef);
    return (undef, undef) if @$parts && $parts->[0] eq '.Trash';
    my $row = store($c)->resolve($o{account} // me($c), $p);
    return (join('/', @$parts), ($row && Hearth::Drive::Store::is_live($row) ? $row : undef));
}
# the rel the request named, or the row's own (canonical case) when it is there
sub rel_of ($rel, $row) { return $row ? $row->{rel} : $rel }
sub crumbs ($rel) { return Hearth::Drive::App::Controller::Main::crumbs($rel) }
sub parent_rel ($rel) { return $rel =~ s{/?[^/]+$}{}r }

# ---- the frame: the folder tree from the rows -------------------------------------------------------------------------------
# the nodes the App's tree_html and tree_rels read: [ { name, rel, children, kids? } ]
sub subnodes ($c, $folder) { return [ map { { name => $_->{name}, rel => $_->{rel}, children => $_->{children}, id => $_->{item_id} } } grep { !hidden($_->{name}) } @{ store($c)->subfolders($folder) } ] }
sub tree_path ($c, $root, $rel) {
    my @parts = grep { length } split m{/}, $rel // '';
    my $along; $along = sub ($folder, $depth) {
        my $list = subnodes($c, $folder);
        return $list if $depth >= @parts;
        for my $f (@$list) { $f->{kids} = $along->($f->{id}, $depth + 1) if lc $f->{name} eq lc $parts[$depth] }
        return $list;
    };
    return $along->($root, 0);
}
sub tree_full ($c, $root, $budget = 500) {
    my $left = $budget;
    my $all; $all = sub ($folder) {
        my $list = subnodes($c, $folder);
        for my $f (@$list) { last if $left <= 0; $left--; $f->{kids} = $f->{children} ? $all->($f->{id}) : [] }
        return $list;
    };
    my $t = $all->($root);
    return ($t, $left <= 0 ? 1 : 0);
}
sub frame ($c, $rel = undef) {
    my $id = me($c);
    my $store = store($c);
    my $root = $store->root_of($id);
    my ($full, $cut) = tree_full($c, $root);
    $c->stash(tree => Hearth::Drive::App::tree_html(tree_path($c, $root, $rel), $rel),
              tree_full => Hearth::Drive::App::tree_html($full, $rel, full => 1), tree_cut => $cut, folders => [ Hearth::Drive::App::tree_rels($full) ], rel => $rel,
              used => $c->app->usage($id), limit => $c->app->limit_bytes($id), trashed => $store->count_trash($id), shared_count => scalar @{ $c->grants_for_me },
              notice => $c->flash('notice'), error => $c->flash('error'), dav_off => 1);
    return $c;
}

# ---- browse, the lists, the tree, search, facts ---------------------------------------------------------------------------
sub browse ($c) {
    my ($rel, $row) = resolve($c, $c->stash('rel'));
    return $c->bad unless defined $rel;
    return $c->missing('folder') unless $row && $row->{is_dir};
    $rel = $row->{rel};
    my $all = list_rows($c, $row, all => show_all($c));
    my $pg = Hearth::Drive::App::page_window(scalar @$all, scalar $c->param('from'), $c->app->page_rows, ($c->param('show') // '') eq 'all');
    my @page = @$all[ $pg->{from} .. $pg->{end} - 1 ];
    frame($c, $rel);
    $c->stash(crumbs => crumbs($rel), items => \@page, pg => $pg, pager_base => Hearth::Drive::App::folder_url($rel), total => scalar @$all,
              list_url => '/api/list?path=' . Hearth::Drive::App::qs($rel) . '&viewable=1', dl_base => '/d/', links => $c->links_by_rel, people => $c->people_by_rel,
              name => (length $rel ? $row->{name} : 'My Drive'), back => $rel, q => '');
    return $c->render('browse');
}
# the folder's entries as JSON: the App's list_json shape with the rows' id, parent_id and created beside; ?all=1 shows the dot names
sub list_json ($items, %o) {
    my @f = $o{viewable} ? grep { !$_->{is_dir} && $_->{view} } @$items : @$items;
    my $total = @f;
    splice @f, Hearth::Drive::App::LIST_CAP() if @f > Hearth::Drive::App::LIST_CAP();
    return { total => $total, truncated => ($total > @f ? \1 : \0),
             items => [ map { { id => $_->{id} + 0, parent_id => (defined $_->{parent_id} ? $_->{parent_id} + 0 : undef), name => $_->{name}, rel => $_->{rel}, kind => ($_->{is_dir} ? 'folder' : $_->{view}), size => ($_->{is_dir} ? undef : $_->{size} + 0),
                                is_dir => ($_->{is_dir} ? \1 : \0), modified => iso_time($_->{mtime}), created => iso_time($_->{created}) } } @f ] };
}
sub api_list ($c) {
    $c->res->headers->cache_control('no-store');
    my ($rel, $row) = resolve($c, $c->param('path'));
    return $c->render(json => { error => 'that path will not do' }, status => 400) unless defined $rel;
    return $c->render(json => { error => 'no such folder' }, status => 404) unless $row && $row->{is_dir};
    return $c->render(json => list_json(list_rows($c, $row, all => show_all($c)), viewable => $c->param('viewable')));
}
sub api_tree ($c) {
    $c->res->headers->cache_control('no-store');
    my ($rel, $row) = resolve($c, $c->param('dir'));
    return $c->render(json => { error => 'that path will not do' }, status => 400) unless defined $rel;
    return $c->render(json => { error => 'no such folder' }, status => 404) unless $row && $row->{is_dir};
    return $c->render(json => { dir => $row->{rel}, folders => [ map { { id => $_->{item_id} + 0, parent_id => $_->{parent_id} + 0, name => $_->{name}, rel => $_->{rel}, children => ($_->{children} ? \1 : \0), is_dir => \1, kind => 'folder', modified => iso_time($_->{mtime}), created => iso_time($_->{created_at}) } }
                                                                      grep { show_all($c) || !hidden($_->{name}) } @{ store($c)->subfolders($row) } ] });
}
sub search ($c) {
    my $q = ($c->param('q') // '') =~ s/^\s+|\s+$//gr;
    my (@items, $more);
    if (length $q) {
        my $cap = Hearth::Drive::App::Controller::Main::SEARCH_CAP();
        my $rows = store($c)->find(me($c), $q, limit => $cap + 1);
        $more = @$rows > $cap ? 1 : 0;
        splice @$rows, $cap if $more;
        @items = map { item_of($_, parent => parent_rel($_->{rel})) } grep { !hidden($_->{name}) } @$rows;
    }
    frame($c, undef);
    $c->stash(q => $q, items => \@items, more => ($more ? 1 : 0), links => $c->links_by_rel, people => $c->people_by_rel, name => 'Search');
    return $c->render('search');
}
# /api/find: the rows are the truth, so the index answers whether or not the account was swept (the haystack holds every path
# from the first row on; the facts come as the extractor reaches the files)
sub api_find ($c, %f) {
    my $id = me($c);
    my $r = $c->app->with_index(sub ($ix) { Hearth::Drive::Find::from_index($ix, $id, $c->home, $f{q}, %{ $f{o} }) });
    return $c->render(json => $r // { total => 0, more => 0, truncated => 0, indexed => 0, hits => [], layout => 'blobs-v1', error => 'the index is not there' });
}
sub api_item ($c) {
    $c->res->headers->cache_control('no-store');
    my ($rel, $row) = resolve($c, $c->param('path'));
    return $c->render(json => { error => 'that path will not do' }, status => 400) unless defined $rel && length $rel;
    return $c->render(json => { error => 'no such file or folder' }, status => 404) unless $row;
    my $name = $row->{name};
    my %out = (id => $row->{item_id} + 0, parent_id => $row->{parent_id} + 0, path => $row->{rel}, name => $name, is_dir => ($row->{is_dir} ? \1 : \0), kind => ($row->{is_dir} ? undef : Hearth::Drive::Extract::kind_of($name)),
               size => ($row->{is_dir} ? undef : $row->{size} + 0), mtime => $row->{mtime} + 0, modified => iso_time($row->{mtime}), created => iso_time($row->{created_at}),
               mime => ($row->{is_dir} ? undef : Hearth::Drive::Extract::mime_of($name)), indexed => \0, taken => undef, bar => '', rows => [], people => [], tags => []);
    return $c->render(json => \%out) if $row->{is_dir};
    my $id = me($c);
    my $f = $c->app->with_index(sub ($ix) {
        my $f = $ix->facts($id, $row->{rel}, owner => 1);
        if (!$f || !defined $f->{extractor_version} || $f->{mtime} != $row->{mtime} || ($f->{size} // -1) != $row->{size}) {
            my $blob = store($c)->blob_path($row);
            $ix->record_row($row, $blob) if defined $blob && -f $blob;
            $f = $ix->facts($id, $row->{rel}, owner => 1);
        }
        return $f;
    });
    if ($f) {
        @out{qw(indexed taken people tags)} = (\1, $f->{taken}, $f->{people}, $f->{tags});
        $out{rows} = Hearth::Drive::Extract::rows($f->{facts}, owner => 1);
        $out{bar} = Hearth::Drive::Extract::bar_line($f->{facts});
        $out{mime} //= $f->{mime};
    }
    return $c->render(json => \%out);
}

# ---- downloads: the blob, by nginx or by hand ---------------------------------------------------------------------------------
# the internal nginx location over the drive's root (Hearth::Drive::http_sites renders it)
use constant ACCEL_PREFIX => '/_hearth/drive_blob';
sub accel_uri ($row) { my ($ab) = $row->{blob} =~ /^([0-9a-f]{2})/; return ACCEL_PREFIX . "/$row->{account_id}/blobs/$ab/$row->{blob}" }
# the file's bytes with their name and type (inline for the kinds the quick view knows, with the same sandboxing policy as the
# tree page), ETag "<uuid>-<mtime>" and Last-Modified; 304 to a fresh client; Range requests (206) as reply->file answers them.
# Through nginx (X-Hearth-Accel: 1 on the request, set by the drive site) the answer is the headers and X-Accel-Redirect: nginx
# serves the blob itself (sendfile, ranges) and keeps the headers that matter (Content-Type, Content-Disposition, ETag, the policy).
sub send_row ($c, $row, $inline = 0) {
    my $path = store($c)->blob_path($row);
    return $c->missing('file') unless defined $path && -f $path;
    my $name = $row->{name};
    my $safe = $name =~ s/["\r\n\\]/_/gr;
    my $kind = $inline ? Hearth::Drive::App::viewable($name) : undef;
    my $h = $c->res->headers;
    $h->content_disposition(($kind ? 'inline' : 'attachment') . qq{; filename="$safe"; filename*=UTF-8''} . url_escape(encode('UTF-8', $name)));
    $h->content_type($kind ? Hearth::Drive::App::view_mime($name) : ((defined $row->{mime_type} && defined $row->{mime_subtype} ? "$row->{mime_type}/$row->{mime_subtype}" : undef) // $c->app->types->file_type($name) // 'application/octet-stream'));
    $h->header('X-Content-Type-Options' => 'nosniff');
    $h->header('Content-Security-Policy' => q{sandbox; default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'}) if $kind && $kind ne 'pdf';
    $h->etag(qq{"$row->{blob}-$row->{mtime}"});
    $h->last_modified(Mojo::Date->new($row->{mtime})->to_string);
    $h->cache_control('private, no-cache');
    if ($c->req->headers->header('X-Hearth-Accel')) {
        $h->header('X-Accel-Redirect' => accel_uri($row));
        return $c->rendered(200);
    }
    return $c->rendered(304) if $c->app->static->is_fresh($c, {});
    my $res = $c->res;
    $res->code(200)->headers->accept_ranges('bytes');
    my $asset = Mojo::Asset::File->new(path => $path);
    if (my $range = $c->req->headers->range) {
        my $size = $asset->size;
        return $c->rendered(416) unless $size && $range =~ /^bytes=(\d+)?-(\d+)?/;
        my ($start, $end) = ($1 // 0, defined $2 && $2 < $size ? $2 : $size - 1);
        return $c->rendered(416) if $start > $end;
        $res->code(206)->headers->content_length($end - $start + 1)->content_range("bytes $start-$end/$size");
        $res->content->asset($asset->start_range($start)->end_range($end));
    }
    else { $res->content->asset($asset) }
    return $c->rendered;
}
sub download ($c) {
    my ($rel, $row) = resolve($c, $c->stash('rel'));
    return $c->bad unless defined $rel && length $rel;
    return $c->missing('file') unless $row && !$row->{is_dir};
    return send_row($c, $row, $c->param('inline'));
}

# ---- writes: upload, mkdir, rename, delete, move -----------------------------------------------------------------------------
sub _name_ok ($n) { return Hearth::Drive::Trash::ok_name($n) }
sub _exists_err ($e) { return ($e // '') =~ /^exists$/m ? 1 : 0 }
# the row made or kept for one uploaded file: new_file (+ replace), the bytes moved into tmp/, the commit; dies with a sentence
sub _store_upload ($c, $folder, $name, $upload) {
    my $store = store($c);
    my $row = eval { $store->new_file($folder, $name, replace => 1) };
    if (!$row) { my $e = $@ // ''; die "a folder stands where the file would go\n" if _exists_err($e); die "cannot make the file: " . ($e =~ s/\s+$//r) . "\n" }
    my $tmp = $store->tmp_path($row->{account_id}, $row->{blob});
    unless (eval { $upload->move_to($tmp); 1 }) { my $e = $@; eval { $store->abandon_blob($row) }; die "cannot write the file: " . ($e =~ s/\s+$//r) . "\n" }
    chmod 0660, $tmp;
    my $done = eval { $store->commit_blob($row) };
    unless ($done) { my $e = $@; eval { $store->abandon_blob($row) }; die "cannot place the file: " . ($e =~ s/\s+$//r) . "\n" }
    return $done;
}
sub upload ($c) {
    my ($rel, $dir) = resolve($c, $c->param('dir'));
    return $c->bad unless defined $rel;
    return $c->missing('folder') unless $dir && $dir->{is_dir};
    $rel = $dir->{rel};
    my $tree = $c->param('tree') ? 1 : 0;
    my @ups = @{ $c->req->every_upload('file') };
    my @folders = $tree ? grep { length } @{ $c->every_param('folder') } : ();
    return $c->bad('Nothing was uploaded.') unless @ups || @folders;
    my $max = $c->app->max_file_mb * 1048576;
    my $id = me($c);
    my $store = store($c);
    my ($limit, $used) = ($c->app->limit_bytes($id), $c->app->usage($id));
    my ($n, $made, @skipped, %placed, %under) = (0, 0);
    my @rows;
    # the folder row for a path inside $dir, every folder of it made on the way; undef when a part of it will not do
    my $place = sub ($path) {
        return $placed{$path} if exists $placed{$path};
        my ($f, $so_far) = ($dir, '');
        for my $part (split m{/+}, $path) {
            $so_far .= (length $so_far ? '/' : '') . $part;
            if (exists $placed{$so_far} && !defined $placed{$so_far}) { return $placed{$path} = undef }
            if (!_name_ok($part)) { push @skipped, $so_far; $under{$so_far} = 0; return $placed{$so_far} = $placed{$path} = undef }
            my $have = $store->child($f, $part);
            if ($have && !$have->{is_dir}) { push @skipped, "$so_far (a file stands where the folder would go)"; return $placed{$so_far} = $placed{$path} = undef }
            if (!$have) {
                $have = eval { $store->make_folder($f, $part) } or do { push @skipped, "$so_far (cannot create the folder)"; return $placed{$so_far} = $placed{$path} = undef };
                $made++;
            }
            $placed{$so_far} = $f = $have;
        }
        return $placed{$path} = $f;
    };
    my $bad_parent = sub ($path) { my @p = split m{/+}, $path; while (@p) { my $k = join '/', @p; return $k if exists $under{$k}; pop @p } return undef };
    $place->($_) for @folders;
    for my $u (@ups) {
        my $name = $u->filename // '';
        my $sub = '';
        if ($tree) { ($sub, $name) = $name =~ m{^(?:(.*)/)?([^/]*)\z}s; $sub //= '' }
        else       { $name =~ s{.*[/\\]}{} }
        my $into = length $sub ? $place->($sub) : $dir;
        if (!defined $into) { my $k = $bad_parent->($sub); $under{$k}++ if defined $k; next }
        my $shown = length $sub ? "$sub/$name" : $name;
        if (!_name_ok($name)) { push @skipped, ($shown || 'a file') . ' (not a usable name)'; next }
        if ($u->size > $max) { push @skipped, "$shown (bigger than " . $c->app->max_file_mb . ' MB)'; next }
        my $have = $store->child($into, $name);
        my $was = $have && !$have->{is_dir} ? $have->{size} : undef;
        if ($limit && $used - ($was // 0) + $u->size > $limit) { push @skipped, "$shown (over your quota of " . size_text($limit / 1048576) . ')'; next }
        my $row = eval { _store_upload($c, $into, $name, $u) };
        unless ($row) { push @skipped, "$shown (" . ($@ =~ s/\.?\s*$//r) . ')'; next }
        $used += $u->size - ($was // 0);
        $c->app->add_usage($id, $u->size - ($was // 0), defined $was ? 0 : 1);
        $n++;
        push @rows, $row;
        # the new file's own facts, now (best effort: the nightly sweep catches whatever this misses)
        my $blob = $store->blob_path($row);
        $c->app->with_index(sub ($ix) { $ix->record_row($row, $blob) });
    }
    for (@skipped) { next unless exists $under{$_}; my $k = $under{$_}; $_ .= ' (not a usable name' . ($k ? ", $k file" . ($k == 1 ? '' : 's') . ' in it' : '') . ')' }
    my $notice = ($n == 1 ? '1 file uploaded.' : "$n files uploaded.") . ($made ? ($made == 1 ? ' 1 folder created.' : " $made folders created.") : '') . (@skipped ? ' Skipped: ' . join(', ', @skipped) : '');
    $c->flash(notice => $notice) if ($n || $made || @skipped) && !$tree;
    return $c->_done($rel, uploaded => $n, folders => $made, skipped => \@skipped, notice => $notice, items => [ map { { id => $_->{item_id} + 0, path => $_->{rel}, name => $_->{name}, size => $_->{size} + 0 } } @rows ]);
}
sub mkdir ($c) {
    my ($rel, $dir) = resolve($c, $c->param('dir'));
    return $c->bad unless defined $rel;
    return $c->missing('folder') unless $dir && $dir->{is_dir};
    $rel = $dir->{rel};
    my $name = ($c->param('name') // '') =~ s/^\s+|\s+$//gr;
    return $c->bad('That folder name will not do.') unless _name_ok($name);
    my $new = eval { store($c)->make_folder($dir, $name) };
    unless ($new) {
        my $e = $@;
        if (_exists_err($e)) { return $c->refuse(409, "There is already something called $name here.") if $c->wants_json; $c->flash(error => "There is already something called $name here."); return $c->_back($rel) }
        return $c->refuse(500, 'Cannot create the folder: ' . ($e =~ s/\s+$//r));
    }
    $c->flash(notice => "Folder $name created.") unless $c->wants_json;
    return $c->_done($rel, path => $new->{rel}, id => $new->{item_id} + 0, parent_id => $new->{parent_id} + 0, notice => "Folder $name created.");
}
sub rename ($c) {
    my ($rel, $row) = resolve($c, $c->param('path'));
    return $c->bad unless defined $rel && length $rel;
    return $c->missing unless $row;
    my $name = ($c->param('name') // '') =~ s/^\s+|\s+$//gr;
    return $c->bad('That name will not do.') unless _name_ok($name);
    my $parent = parent_rel($row->{rel});
    my $new = eval { store($c)->rename($row, $name) };
    unless ($new) {
        my $e = $@;
        if (_exists_err($e)) { return $c->refuse(409, "There is already something called $name here.") if $c->wants_json; $c->flash(error => "There is already something called $name here."); return $c->_back($parent) }
        return $c->refuse(500, 'Cannot rename: ' . ($e =~ s/\s+$//r));
    }
    $c->flash(notice => 'Renamed to ' . $name . '.') unless $c->wants_json;
    return $c->_done($parent, path => $new->{rel}, id => $new->{item_id} + 0, notice => 'Renamed to ' . $name . '.');
}
# the paths an action is about: the `path`s (ids were turned into paths before this), or all=1 + folder=<rel>: every entry of
# that folder as the page lists it
sub paths_of ($c) {
    return @{ $c->every_param('path') } unless $c->all_mode;
    my ($rel, $row) = resolve($c, $c->param('folder'));
    return () unless $row && $row->{is_dir};
    return map { $_->{rel} } @{ list_rows($c, $row) };
}
# each path resolved to its row and acted on by $do->($row) (dying with a sentence when it cannot); returns (\@done, \@failed)
# as the controller's _each does, so _many_done answers alike
sub _each ($c, $paths, $do) {
    my (@done, @failed);
    for my $p (@$paths) {
        my $name = ($p // '') =~ s{.*/}{}r;
        my ($rel, $row) = resolve($c, $p);
        if (!defined $rel || !length $rel) { push @failed, { rel => ($p // ''), name => $name, why => 'that path will not do', status => 400 }; next }
        if (!$row) { push @failed, { rel => $rel, name => $name, why => 'no such file or folder', status => 404 }; next }
        if (eval { $do->($row); 1 }) { push @done, { rel => $row->{rel}, name => $row->{name}, dir => $row->{is_dir}, id => $row->{item_id} }; next }
        my $e = $@ =~ s/\n$//r;
        $e = "There is already something called $row->{name} there." if $e eq 'exists';
        push @failed, { rel => $row->{rel}, name => $row->{name}, why => lcfirst($e =~ s/\.$//r), status => ($e =~ /will not do/ ? 400 : $e =~ /^No such/ ? 404 : $e =~ /already/ ? 409 : 500) };
    }
    return (\@done, \@failed);
}
sub _one_failed ($c, $f) { return $f->{status} == 400 ? $c->bad : $f->{status} == 404 ? $c->missing : $c->refuse($f->{status}, ucfirst($f->{why}) . '.') }
sub _back_folder ($c, $paths) {
    for my $cand ($c->param('back'), parent_rel($paths->[0] // '')) {
        next unless defined $cand;
        my ($rel, $row) = resolve($c, $cand);
        return $row->{rel} if $row && $row->{is_dir};
    }
    return '';
}
sub _count ($n) { return Hearth::Drive::App::Controller::Main::_count($n) }
sub delete ($c) {
    my @paths = paths_of($c);
    return $c->bad unless @paths;
    my ($done, $failed) = _each($c, \@paths, sub ($row) { store($c)->trash($row) });
    return _one_failed($c, $failed->[0]) if @paths == 1 && @$failed;
    my $said = !@$done ? '' : (@$done == 1 ? ($done->[0]{dir} ? "Folder $done->[0]{name}" : $done->[0]{name}) : _count(scalar @$done)) . ' moved to the trash.';
    return $c->_many_done(_back_folder($c, \@paths), $done, $failed, $said, trashed => store($c)->count_trash(me($c)), ids => [ map { $_->{id} + 0 } @$done ]);
}
sub move ($c) {
    my @paths = paths_of($c);
    return $c->bad unless @paths;
    my $to = ($c->param('to') // '') =~ s/^\s+|\s+$//gr;
    if (!length $to) {
        return $c->render(json => { ok => \0, done => [], failed => [], notice => 'Say which folder to move to (/ is My Drive).' }) if $c->wants_json;
        $c->flash(error => 'Say which folder to move to (/ is My Drive).');
        return $c->_back(_back_folder($c, \@paths));
    }
    $to = '' if $to eq '/';
    my ($trel, $target) = resolve($c, $to);
    return $c->bad('That folder will not do.') unless defined $trel;
    return $c->missing('folder') unless $target && $target->{is_dir};
    $trel = $target->{rel};
    my ($done, $failed) = _each($c, \@paths, sub ($row) {
        die "It is there already.\n" if ($row->{parent_id} // -1) == $target->{item_id};
        my $r = eval { store($c)->move($row, $target) };
        return $r if $r;
        my $e = $@ // '';
        die "A folder cannot be moved into itself.\n" if $e =~ /into itself/;
        die "There is already something called $row->{name} there.\n" if _exists_err($e);
        die 'Cannot move it: ' . ($e =~ s/\s+$//r) . "\n";
    });
    return _one_failed($c, $failed->[0]) if @paths == 1 && @$failed;
    my $said = @$done ? (@$done == 1 ? $done->[0]{name} : _count(scalar @$done)) . ' moved to ' . (length $trel ? $trel : 'the top folder') . '.' : '';
    return $c->_many_done(_back_folder($c, \@paths), $done, $failed, $said, ids => [ map { $_->{id} + 0 } @$done ]);
}

# ---- the zip: the rows walked, the blobs streamed under the rows' names ------------------------------------------------------------
# the zip's entries for an item: a file, or a folder and everything live under it (dot names left out, as the page leaves them out)
sub zip_entries ($c, $row, $name) {
    my $store = store($c);
    return ({ path => $store->blob_path($row), name => encode('UTF-8', $name), size => $row->{size} // 0, mtime => $row->{mtime} }) unless $row->{is_dir};
    my @e = ({ name => encode('UTF-8', "$name/"), dir => 1, mtime => $row->{mtime} });
    push @e, zip_entries($c, $_, "$name/$_->{name}") for grep { !hidden($_->{name}) } @{ $store->children($row) };
    return @e;
}
sub zip ($c) {
    my @paths = paths_of($c);
    my ($drel, $dir) = resolve($c, $c->all_mode ? $c->param('folder') : $c->param('back'));
    return $c->bad unless defined $drel && $dir && $dir->{is_dir};
    $drel = $dir->{rel};
    my $refuse = sub ($why) { return $c->refuse(400, $why) if $c->wants_json; $c->flash(error => $why); return $c->_back($drel) };
    return $refuse->('Nothing was ticked.') unless @paths;
    my (@items, @gone);
    for my $p (@paths) {
        my ($rel, $row) = resolve($c, $p);
        if (!defined $rel || !length $rel || !$row) { push @gone, ($p // '') =~ s{.*/}{}r; next }
        # entries are named from the folder being looked at; from the search page (no folder) by their whole path, so two a.txt stay apart
        push @items, { row => $row, name => (length $drel && index($row->{rel}, "$drel/") == 0 ? substr($row->{rel}, length($drel) + 1) : $row->{rel}) };
    }
    return $refuse->(join(', ', @gone) . (@gone == 1 ? ' is' : ' are') . ' not there any more.') if @gone;
    return send_row($c, $items[0]{row}) if @items == 1 && !$items[0]{row}{is_dir};
    my @entries = map { zip_entries($c, $_->{row}, $_->{name}) } @items;
    my $z = Hearth::Drive::Zip->new(entries => \@entries, stored => sub ($name) { Hearth::Drive::App::type_word($name) =~ /^(Image|Video|Audio|Archive)$/ ? 1 : 0 });
    my (undef, $bytes) = $z->plan;
    my $max_mb = $c->app->max_zip_mb;
    return $refuse->('That is ' . Hearth::App::human_size($bytes) . ' together; one download is limited to ' . size_text($max_mb) . '. Tick fewer items.') if $max_mb && $bytes > $max_mb * 1048576;
    my @t = localtime;
    my $name = (length $drel ? $dir->{name} : 'Drive') . sprintf('-%04d-%02d-%02d.zip', $t[5] + 1900, $t[4] + 1, $t[3]);
    my $safe = $name =~ s/["\r\n\\]/_/gr;
    $c->res->headers->content_type('application/zip');
    $c->res->headers->content_disposition(qq{attachment; filename="$safe"; filename*=UTF-8''} . url_escape(encode('UTF-8', $name)));
    $c->inactivity_timeout(600);
    my $step;
    $step = sub ($c, @) {
        my $piece = $z->next_chunk;
        return $c->write_chunk($piece, $step) if defined $piece;
        undef $step;
        return $c->finish;
    };
    $c->on(finish => sub { undef $step });
    return $step->($c);
}

# ---- the trash: rows with deleted_at --------------------------------------------------------------------------------------------
# a trashed row as the trash page and GET /trash show it: name, orig, from (the folder's path, '' when gone or the top), at, kind, size, id
sub trash_item ($c, $r) {
    my $from = defined $r->{deleted_from} ? store($c)->item($r->{deleted_from}) : undef;
    my $from_rel = ($from && $from->{is_dir} && Hearth::Drive::Store::is_live($from)) ? $from->{rel} : '';
    return { id => $r->{item_id}, parent_id => undef, name => $r->{name}, orig => $r->{name}, from => $from_rel, deleted_from => (length $from_rel ? $r->{deleted_from} : undef), at => $r->{deleted_at}, kind => ($r->{is_dir} ? 'folder' : 'file'),
             is_dir => $r->{is_dir}, size => ($r->{is_dir} ? undef : $r->{size} // 0), mtime => $r->{mtime}, created => $r->{created_at} };
}
sub trash_list ($c) {
    my @items = map { trash_item($c, $_) } @{ store($c)->children(me($c), trashed => 1) };
    if ($c->wants_json) {
        $c->res->headers->cache_control('no-store');
        return $c->render(json => { items => [ map { { id => $_->{id} + 0, name => $_->{name}, original_name => $_->{orig}, from => $_->{from}, deleted_from => (defined $_->{deleted_from} ? $_->{deleted_from} + 0 : undef), at => $_->{at} + 0, deleted_at => iso_time($_->{at}),
                                                      kind => $_->{kind}, is_dir => ($_->{is_dir} ? \1 : \0), size => (defined $_->{size} ? $_->{size} + 0 : undef), modified => iso_time($_->{mtime}), created => iso_time($_->{created}) } } @items ], total => scalar @items });
    }
    frame($c, undef);
    $c->stash(items => \@items, name => 'Trash');
    return $c->render('trash');
}
# the trashed item an action names: by id (the form's hidden field, the API's id=), else by name -- one of that name in the trash;
# several answer 409 (say which by id). Renders the refusal and returns undef when there is none.
sub _trash_target ($c) {
    my $store = store($c);
    my $id = $c->param('id');
    if (defined $id && length $id) {
        return $c->bad('That item will not do.') && undef unless $id =~ /^\d{1,18}$/;
        my $r = $store->item($id);
        return $c->missing('item in the trash') && undef unless $r && $r->{account_id} == me($c) && defined $r->{deleted_at};
        return $r;
    }
    my $name = $c->param('name') // '';
    return $c->bad('That name will not do.') && undef unless Hearth::Drive::Trash::ok_name($name) || $name =~ /^\.[^\/\\\x00-\x1f\x7f]+$/;
    my $rows = $store->trashed_by_name(me($c), $name);
    return $c->missing('item in the trash') && undef unless @$rows;
    return $c->refuse(409, "The trash holds " . scalar(@$rows) . " items called $name; say which by its id.") && undef if @$rows > 1;
    return $rows->[0];
}
sub trash_restore ($c) {
    my $r = _trash_target($c) // return;
    my $back = eval { store($c)->restore($r) };
    return $c->refuse(500, ($@ // 'Cannot restore it.') =~ s/\s+$//r) unless $back;
    my $dir = parent_rel($back->{rel});
    return $c->render(json => { ok => \1, id => $back->{item_id} + 0, name => $back->{name}, restored_to => $dir, path => $back->{rel} }) if $c->wants_json;
    $c->flash(notice => "$back->{name} restored to " . (length $dir ? $dir : 'the top folder') . '.');
    return $c->redirect_to('/trash');
}
sub trash_destroy ($c) {
    my $r = _trash_target($c) // return;
    my ($files, $bytes) = eval { store($c)->destroy($r) };
    return $c->refuse(500, ($@ // 'Cannot delete it.') =~ s/\s+$//r) if $@;
    $c->app->add_usage(me($c), -$bytes, -$files);
    return $c->render(json => { ok => \1, id => $r->{item_id} + 0, name => $r->{name}, files => $files + 0, bytes => $bytes + 0 }) if $c->wants_json;
    $c->flash(notice => "$r->{name} deleted for good.");
    return $c->redirect_to('/trash');
}
sub trash_empty ($c) {
    my $store = store($c);
    my ($items, $files, $bytes) = (0, 0, 0);
    for my $r (@{ $store->children(me($c), trashed => 1) }) { my ($f, $b) = $store->destroy($r); $items++; $files += $f; $bytes += $b }
    $c->app->add_usage(me($c), -$bytes, -$files);
    return $c->render(json => { ok => \1, items => $items + 0, files => $files + 0, bytes => $bytes + 0 }) if $c->wants_json;
    $c->flash(notice => $items ? 'The trash is empty.' : 'The trash was empty already.');
    return $c->redirect_to('/trash');
}

# ---- sharing: a share or a grant names its row -------------------------------------------------------------------------------------
sub share_panel ($c) {
    return $c->render(text => "Sharing needs the drive schema (sudo hearth apply).\n", status => 503) unless $c->app->schema_ok;
    my ($rel, $row) = resolve($c, $c->param('path'));
    return $c->bad unless defined $rel && length $rel;
    return $c->missing unless $row;
    $rel = $row->{rel};
    $c->res->headers->cache_control('no-store');
    return $c->render(json => { %{ $c->share_payload($rel) }, id => $row->{item_id} + 0 }) if $c->wants_json;
    my ($links, $people) = ($c->links_by_rel, $c->people_by_rel);
    my ($brel, $bdir) = defined $c->param('back') ? resolve($c, $c->param('back')) : ();
    $brel = $bdir && $bdir->{is_dir} ? $bdir->{rel} : parent_rel($rel);
    frame($c, $brel);
    $c->stash(rel => $brel, crumbs => crumbs($brel), item => $rel, name => $row->{name}, is_dir => $row->{is_dir}, view => ($row->{is_dir} ? undef : Hearth::Drive::App::viewable($row->{name})),
              back => $brel, links => $links->{$rel} // [], people => $people->{$rel} // [], q => '');
    return $c->render('share_panel');
}
sub share ($c) {
    return $c->render(text => "Sharing needs the drive schema (sudo hearth apply).\n", status => 503) unless $c->app->schema_ok;
    my ($rel, $row) = resolve($c, $c->param('path'));
    return $c->bad unless defined $rel && length $rel;
    return $c->missing unless $row;
    my $days = $c->param('expires') // 7;
    return $c->bad('That expiry will not do.') unless $days =~ /^(0|1|7|30)$/;
    my $token = store($c)->create_share(me($c), $row->{rel}, ($row->{is_dir} ? 'folder' : 'file'), $days, item_id => $row->{item_id});
    my $notice = 'Link made for ' . $row->{name} . ($days ? ", good for $days day" . ($days == 1 ? '' : 's') : ', with no expiry') . '.';
    return $c->render(json => { %{ $c->share_payload($row->{rel}, $notice) }, id => $row->{item_id} + 0, token => $token, url => $c->share_url($token) }) if $c->wants_json;
    $c->flash(notice => "$notice Copy it below.", new => $token);
    return $c->_back_to;
}
sub grant ($c) {
    return $c->render(text => "Sharing needs the drive schema (sudo hearth apply).\n", status => 503) unless $c->app->schema_ok;
    my @paths = paths_of($c);
    return grant_many($c, \@paths) if @paths > 1 || $c->all_mode;
    my ($rel, $row) = resolve($c, $c->param('path'));
    return $c->bad unless defined $rel && length $rel;
    return $c->missing unless $row;
    my $name = $row->{name};
    my ($notice, $ok) = ('', 0);
    if (my $who = $c->account_by_address($c->param('email'))) {
        if ($who->{account_id} == me($c)) { $notice = 'That is your own address.' }
        else {
            my $gid = store($c)->create_grant(me($c), $row->{rel}, ($row->{is_dir} ? 'folder' : 'file'), $who->{account_id}, $who->{address}, item_id => $row->{item_id});
            ($notice, $ok) = $gid ? ("$name is now shared with $who->{address}.", 1) : ("$name was shared with $who->{address} already.", 0);
        }
    }
    else { $notice = 'No account with that address.' }
    return $c->render(json => { %{ $c->share_payload($row->{rel}, $notice, $ok) }, id => $row->{item_id} + 0 }) if $c->wants_json;
    $c->flash($ok ? 'notice' : 'error', $notice);
    return $c->_back_to;
}
sub grant_many ($c, $paths) {
    my $who = $c->account_by_address($c->param('email'));
    my $notice = !$who ? 'No account with that address.' : $who->{account_id} == me($c) ? 'That is your own address.' : undef;
    if (defined $notice) {
        return $c->render(json => { ok => \0, done => [], failed => [], notice => $notice }) if $c->wants_json;
        $c->flash(error => $notice);
        return $c->_back(_back_folder($c, $paths));
    }
    my $already = 0;
    my ($done, $failed) = _each($c, $paths, sub ($row) { store($c)->create_grant(me($c), $row->{rel}, ($row->{is_dir} ? 'folder' : 'file'), $who->{account_id}, $who->{address}, item_id => $row->{item_id}) or $already++ });
    my $said = !@$done ? ''
             : $already == @$done ? _count($already) . ($already == 1 ? ' was' : ' were') . " shared with $who->{address} already."
             : _count(scalar @$done) . (@$done == 1 ? ' is' : ' are') . " now shared with $who->{address}" . ($already ? " ($already of them already)" : '') . '.';
    my ($links, $people) = ($c->links_by_rel, $c->people_by_rel);
    return $c->_many_done(_back_folder($c, $paths), $done, $failed, $said,
                          items => { map { $_->{rel} => $c->share_payload($_->{rel}, undef, 1, $links->{ $_->{rel} } // [], $people->{ $_->{rel} } // []) } ($c->all_mode ? () : @$done) });
}
# what others shared with me: a grant that names its row is there while the row lives; one by path (made before the owner's
# conversion and not matched) resolves by path
sub shared_list ($c) {
    my $list = $c->grants_for_me;
    my $store = store($c);
    for my $g (@$list) {
        my $row = defined $g->{item_id} ? $store->item($g->{item_id}) : undef;
        if ($store->layout_of($g->{account_id}) eq 'blobs-v1') {
            $row //= $store->resolve($g->{account_id}, $g->{rel});
            $g->{gone} = ($row && Hearth::Drive::Store::is_live($row) && $row->{account_id} == $g->{account_id}) ? 0 : 1;
            $g->{rel} = $row->{rel} if $row && !$g->{gone};
        }
        else {       # the owner's folder is still a tree (an owner may be converted before or after this account): the disk says
            my $home = $c->app->root . "/$g->{account_id}";
            my ($rel, $path) = -d $home ? $c->resolve($g->{rel}, home => $home) : ();
            $g->{gone} = defined $rel && -e $path && !-l $path ? 0 : 1;
        }
        $g->{name} = $g->{rel} =~ s{.*/}{}r;
        $g->{type} = Hearth::Drive::App::type_word($g->{name}, $g->{kind} eq 'folder');
    }
    if ($c->wants_json) {
        $c->res->headers->cache_control('no-store');
        return $c->render(json => { items => [ map { { grant_id => $_->{grant_id} + 0, id => (defined $_->{item_id} ? $_->{item_id} + 0 : undef), name => $_->{name}, path => $_->{rel}, kind => $_->{kind}, is_dir => ($_->{kind} eq 'folder' ? \1 : \0), owner => $_->{owner}, since => Hearth::App::stamp($_->{created_at}), gone => ($_->{gone} ? \1 : \0), url => "/shared/$_->{grant_id}" } } @$list ], total => scalar @$list });
    }
    $c->frame_any(undef);     # the reader's own tree, from the disk or from the rows
    $c->stash(items => $list, name => 'Shared with me');
    return $c->render('shared_list');
}
# a shared thing of a converted owner (a link's or a grant's row) under <base>: the row by item_id (else by its path), confined to
# it -- <rel> (the request's) goes inside a shared folder by walking rows from it, never anywhere else
sub serve_shared ($c, $s, $base, %o) {
    my $gone = $o{gone};
    my $store = store($c);
    my $top = defined $s->{item_id} ? $store->item($s->{item_id}) : $store->resolve($s->{account_id}, $s->{rel});
    return $gone->() unless $top && $top->{account_id} == $s->{account_id} && Hearth::Drive::Store::is_live($top) && defined $top->{parent_id};
    my $sub = $c->stash('rel') // '';
    if ($s->{kind} eq 'file' || !$top->{is_dir}) {
        return $gone->() if length $sub || $top->{is_dir};
        $o{count}->() if $o{count};
        return send_row($c, $top, $c->param('inline'));
    }
    my $row = $top;
    my $parts = Hearth::Drive::Store::path_parts($sub) // return $gone->();
    for my $n (@$parts) { $row = $store->child($row, $n) or return $gone->() }
    if (!$row->{is_dir}) { $o{count}->() if $o{count}; return send_row($c, $row, $c->param('inline')) }
    my $inside = join '/', map { $_->{name} } @{ _chain($store, $top, $row) };
    my $all = list_rows($c, $row, all => show_all($c));
    $_->{rel} = length $inside ? "$inside/$_->{name}" : $_->{name} for @$all;     # rel inside the share, as the tree page gives it
    return $c->render(json => list_json($all, viewable => $c->param('viewable'))) if $c->param('list');
    my $pg = Hearth::Drive::App::page_window(scalar @$all, scalar $c->param('from'), $c->app->page_rows, ($c->param('show') // '') eq 'all');
    my $items = [ @$all[ $pg->{from} .. $pg->{end} - 1 ] ];
    $_->{href} = "$base/" . Hearth::Drive::App::rel_url($_->{rel}) for @$items;
    my $here = length $inside ? "$base/" . Hearth::Drive::App::rel_url($inside) : $base;
    my $crumbs = crumbs($inside);
    $_->{href} = "$base/" . Hearth::Drive::App::rel_url($_->{rel}) for @$crumbs;
    $c->frame_any(undef) if $o{grant};     # the grantee's own frame, from its own layout (never a root row made for a tree-layout grantee)
    $c->stash(share => $s, grant => $o{grant}, base => $base, name => $top->{name}, inside => $inside, crumbs => $crumbs, items => $items, pg => $pg, pager_base => $here, total => scalar @$all,
              list_url => "$here?list=1&viewable=1", dl_base => "$base/", token => ($o{token} // ''));
    return $c->render('shared');
}
# the rows from under $top down to $row (not $top itself): the path inside the share
sub _chain ($store, $top, $row) {
    my @up;
    my $r = $row;
    for (1 .. 1000) { last if !$r || $r->{item_id} == $top->{item_id}; unshift @up, $r; $r = defined $r->{parent_id} ? $store->item($r->{parent_id}) : undef }
    return \@up;
}

# ---- WebDAV's door: closed on a converted account this release ------------------------------------------------------------------
use constant DAV_OFF_TEXT => 'WebDAV for this account comes back with the webdav feature';
# nginx's auth_request turns a 403 into the answer @hearth_quota renders: with X-Hearth-Dav: off that is 503 with this text (a 503
# from the subrequest itself would be a 500 to the client and an error line in nginx's log for every request)
sub dav_off ($c) {
    $c->res->headers->header('X-Hearth-Dav' => 'off');
    return $c->render(json => { error => DAV_OFF_TEXT, dav => 'off' }, status => 403);
}

1;
