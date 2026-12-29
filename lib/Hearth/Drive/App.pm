package Hearth::Drive::App;
use Mojo::Base 'Hearth::App', -signatures;
use Mojo::IOLoop ();
use Mojo::Util qw(xml_escape url_escape encode);
use Mojolicious::Types;
use Hearth;
use Hearth::Theme;
use Hearth::Drive::Store;
use Hearth::Drive::Index;
use Hearth::Drive::Extract ();
use Hearth::Drive::Zip;
use Hearth::Drive::Stream;
use Hearth::Util qw(parse_size size_text DEFAULT_QUOTA);

# The drive page: the account's files, behind the login. Runs as hearth-drive behind nginx (drive.<base_domain>, a
# web site with auth); reads the session cookie itself (identity.sessions) and sends strangers to sign in.
#
# Everything the page shows is rows (docs/drive.md, "The layout on disk"): an account's folders and files are rows of
# drive.items, its bytes blobs under <root>/<account id>/blobs/<ab>/<uuid>, and Hearth::Drive::Store is the one way
# to them. Names are characters throughout -- nothing of a name touches the filesystem. **The page addresses an item by
# its id, never by its name** (docs/drive.md "Addresses"): a file downloads at /d/<id>, a folder opens at /f/<id>, a row's
# panel is /share?id=, a share's contents are /s/<token>/<id> and a grant's /shared/<gid>/<id>, the forms post id= -- so no
# character of a name has to survive a URL, and a link outlives a rename or a move. The path forms (/d/Work/q3.pdf,
# /f/Work, ?path=, /s/<token>/Sub/a.jpg) keep answering for what was bookmarked or scripted: a bare number is tried as an
# id first (the account's own live item; inside a share, one under the shared folder) and as a name when it is none.
# `id=` on any door is turned into `path` before the handler runs (ids_to_paths), so every door takes both. A name
# starting with a dot (macOS's ._* and .DS_Store, anything a WebDAV
# client wrote hidden) is stored and served (/d/, an exact path) but left out of the listings unless ?all=1 asks; the
# trash is rows (Restore and Delete-for-good take the item's id, or its name when the trash holds one of it); a share or
# a grant names its row, so it follows a rename or a move; a download is handed to nginx (X-Accel-Redirect to the
# internal location over the blobs, Hearth::Drive::Store::ACCEL_PREFIX, when the request came through nginx -- the
# site says so with X-Hearth-Accel: 1) with the name in Content-Disposition, the type from the name and ETag
# "<uuid>-<mtime>", or streamed here when there is no nginx (tests). An account whose folder is still in the old tree
# layout (a realm upgraded from 0.98 that never ran `hearth drive convert`) is answered 503 everywhere but the health
# check, with the words to run.
#
# The page is laid out like a desktop file manager, on the realm's shared look (Hearth::Theme): the folder tree down
# the left (opened along the current path, the rest fetched by /api/tree when an arrow is clicked), Shared with me,
# Sharing, Trash and Storage under it, and the current folder's sub-folders and files on the right -- Name, Size,
# Shared (who the item is shared with: people and public links, made and taken back from the row), Uploaded, Type.
#
# A folder is shown a page at a time (features.drive.page_rows, 200): a folder of thirty thousand files is a page of
# 200 rows and a pager (1-200 of 30,371, Previous/Next as plain links on ?from=, Show all on ?show=all for a folder of
# at most SHOW_ALL_MAX entries), because a page of every row is tens of megabytes and its scripts (the selection bar,
# the quick view) would run seconds late or never. The rows are light too: the Shared column and the row menu are one
# link each, and ONE popup of each kind per page is moved into the row that asked and filled then (without scripts the
# links go to GET /share?id=, which renders the same panel). The quick view steps through the whole folder, not the
# page: GET /api/list (a light JSON of the folder's files) is fetched the first time the overlay opens. The select-all
# box in the head is three-state: the page's rows, then every entry of the folder (the bar's form carries
# all=1&folder=<rel>), then none; Trash, Move, Download and Share act on all of them server-side.
#
#   GET  /healthz             {"ok":true,"hearthd":"0.99.0","db":"ok","root":"ok"}
#   GET  /                    the top folder;  GET /f/<id>  a folder (GET /f/<path> as well)
#   GET  /d/<id>              download a file (?inline=1 shows a viewable kind: the quick view; see viewable()); GET /d/<path> as well
#                             (the placeholder is *rel: 'path' is Mojolicious' own; a bare number is an id first, a name second)
#   GET  /i/<id>              download a file by its id (the older spelling, kept: the API's drive-download relays to it)
#   GET  /search?q=           files and folders whose name contains q, anywhere in the folder (capped)
#   GET  /api/tree?dir=<path> JSON: the sub-folders of a folder { dir, folders: [ { id, parent_id, name, rel, children, ... } ] } (the tree's arrows); id= names the folder too
#   GET  /api/list?id=<id>    JSON: a folder's entries, listing order (folders first): { total, truncated, items: [ { id, parent_id,
#                             name, rel, kind, size, is_dir, modified, created } ] } (kind: folder|image|video|pdf|text|null; size null
#                             for a folder; ISO 8601 UTC; ?viewable=1 keeps only the files the quick view shows; at most LIST_CAP
#                             items; ?path=<path> as well); a shared folder answers the same on ?list=1 (rel inside the share)
#   GET  /api/item?id=<id>    JSON: what the file says about itself (the details pane); ?path= as well
#   GET  /api/find?q=         the search page's files source (a session, or the search daemon's own token)
#   GET  /share?id=<id>       the sharing panel (and the item's rename/move/trash) as a page; as JSON the row's share_payload; ?path= as well
#   POST /upload              dir (or id) + file(s) [tree=1: names carry paths, folder=path] [on_conflict=replace|rename|fail]   POST /mkdir    dir (or id) + name
#   POST /uploads             dir (or id) + name + size [+ sha256, on_conflict] -> 201 { upload_id, part_size, parts, expires }: an upload in parts (the API's
#                             drive-upload-start); GET /uploads/<id> -> where it stands (received, missing: a client resuming); PUT /uploads/<id>/<n>
#                             the bytes of part n -> { received, missing }; POST /uploads/<id>/finish [on_conflict] -> the
#                             file's row; DELETE /uploads/<id>. Parts live a day under the account's tmp/uploads/ (Hearth::Drive::Store)
#   POST /rename              id (or path) + name      POST /delete   id... (to the trash)  [all=1 folder=<rel> instead of id...: every entry of that folder]
#   POST /move                id... + to (a folder; '' or '/' is the top) or to_id (the folder's id) [+ on_conflict=rename]: each on its
#                             own, whole or not at all; a name taken there fails that item unless on_conflict=rename ("name (2).ext")
#   POST /copy                id... + to or to_id: a copy of each (a folder with everything in it) in that folder, new ids and new
#                             blobs; a name taken there (the same folder too) becomes "name (2).ext", (3) ... (renamed: true); the
#                             quota and the size cap (features.drive.max_copy_mb, 2048; max_copy_items, 10000) checked before anything is copied
#   POST /zip                 id... + back: the ticked items as one zip, streamed as it is made (Hearth::Drive::Zip);
#                             a file alone is sent as itself; a selection over max_zip_mb (2048) is refused with a word
#   GET  /trash               what is in the trash;    POST /trash/restore | /trash/destroy  id (or name);  POST /trash/empty
#   POST /share               id (or path) + expires (1|7|30|0 days) [+ back]: a public link;  POST /shares/revoke  token [+ id, back]
#   POST /grant               id (or path) + email [+ back]: share with the account that address belongs to (its own or an alias);
#                             POST /grants/revoke  grant_id [+ id, back];  GET /shares  everything shared: people and links
#   GET  /shared              what others shared with me;  GET /shared/<grant_id>  a shared folder's listing (a shared
#                             file: the download);  GET /shared/<grant_id>/<id>  inside the folder, by the row's id -- confined to it
#                             (an id outside the shared folder, trashed or another account's is a 404); /shared/<grant_id>/<path> as well.
#                             Only the account it was shared with gets anything here; everyone else a 404. Read-only.
#   GET  /s/<token>           PUBLIC, no account: the shared file, or a folder's listing;  GET /s/<token>/<id>  inside it, the
#                             same confinement (and /s/<token>/<path>)
#   GET  /sync                how to mount the folder as WebDAV (the webdav feature's address)
# POSTs must come from a page of ours (Origin or Referer under base_domain), or carry a bearer token (a session id, or
# an API token: docs/api.md). A request sent with "Accept: application/json" (the page's own script, the API's relay)
# is answered in JSON instead of a redirect or a page: /upload { ok, uploaded, folders, skipped, notice, items },
# /mkdir and /rename { ok, path, id, notice }, /share, /shares/revoke, /grant and /grants/revoke { ok, links, people,
# summary, notice } (ok false when nothing changed: no account with that address, say), /trash/restore { ok, id, name,
# restored_to, path }, /trash/destroy { ok, id, name, files, bytes }, /trash/empty { ok, items, files, bytes };
# GET /trash { items, total }, GET /shares { links, people }, GET /shared { items, total }; and what will not do is
# { error } with its status (400 a bad path or name, 404 nothing there, 409 a name taken) in place of the plain-text line.
# /delete, /move, /zip and /grant take one item (a row's menu) or several (the selection bar: a checkbox per row belongs
# to the bar's form, so the ticked ids post together, script or no script), or all=1 with folder=<rel> for every entry
# of that folder (the head box's third state); with several, each item is done or reported on its own and the answer is
# { ok, done, failed: [ { path, why } ], notice, ids, ... } in JSON, or the notice in the flash and back to the folder.
# Sharing with a person (drive.grants) keeps the two ends' account ids and the address the owner typed; the shared
# row is served from the owner's rows, confined to it like a link's. The quota: features.drive.quota for everyone (0:
# unlimited), drive.quotas per account; what a folder uses is the sum of its file rows, the trash included. The
# public handlers never look at who is asking: the token is the whole credential, and nginx strips the identity
# headers on /s/.

sub fcfg ($self) { return $self->feature('drive') }
sub root        ($self) { return $ENV{HEARTH_DRIVE_ROOT} // $self->fcfg->{root} // '/srv/hearth/drive' }
sub max_file_mb ($self) { return $self->fcfg->{max_file_mb} // 2048 }
sub max_zip_mb  ($self) { return $self->fcfg->{max_zip_mb} // 2048 }     # the most a Download of several items may add up to (uploads are capped alike)
# the most one Copy may add up to: it is done while the request waits (the daemon reads and writes every byte), so a bigger one is
# refused with the words to copy the folders inside it one at a time
sub max_copy_mb    ($self) { my $n = $self->fcfg->{max_copy_mb};    return defined $n && $n =~ /^[1-9]\d*$/ ? $n + 0 : 2048 }
sub max_copy_items ($self) { my $n = $self->fcfg->{max_copy_items}; return defined $n && $n =~ /^[1-9]\d*$/ ? $n + 0 : 10000 }
sub trash_days  ($self) { return $self->fcfg->{trash_days} // 30 }
sub upload_part_mb ($self) { my $n = $self->fcfg->{upload_part_mb}; return defined $n && $n =~ /^[1-9]\d*$/ ? $n + 0 : 32 }   # a part of an upload in parts (the API's drive-upload-start)
sub page_rows   ($self) { my $n = $self->fcfg->{page_rows}; return defined $n && $n =~ /^[1-9]\d*$/ ? $n + 0 : 200 }   # rows of a folder on one page
use constant SHOW_ALL_MAX => 2000;      # a folder up to this many entries may be shown whole (Show all)
use constant LIST_CAP => 20000;         # the most files /api/list names
use constant LAYOUT_TTL => 5;           # seconds an account's layout is remembered (one SELECT otherwise, per request)
sub quota_mb    ($self) { my $q = $self->fcfg->{quota} // DEFAULT_QUOTA; return 0 if $q =~ /^(0|unlimited|none)$/i; return parse_size($q) // parse_size(DEFAULT_QUOTA) }   # 100 GB unless set (Hearth::Util)
sub store ($self, @set) {
    return $self->store_for('store', 'Hearth::Drive::Store', @set) if @set;
    my $s = $self->store_for('store', 'Hearth::Drive::Store');
    $s->root($self->root) if ref $s && $s->can('root') && !defined $s->root;    # the blobs live under the root
    $s->encrypt(Hearth::Util::bool($self->fcfg->{encrypt})) if ref $s && $s->can('encrypt');      # features.drive.encrypt: new blobs encrypted
    return $s;
}
sub schema_ok ($self) { return $self->{schema_ok} ||= eval { $self->store->table_ok } ? 1 : 0 }    # once there, it stays
sub tree_ok   ($self) { return $self->{tree_ok}   ||= eval { $self->store->tree_ok } ? 1 : 0 }     # the row model (007) likewise
# the layout of an account's folder (Hearth::Drive::Store::layout_of): 'blobs-v1' is what this page serves, 'tree' a folder a
# realm upgraded from 0.98 never converted (every request about it is answered 503), 'unknown' before the schema is in place
sub layout ($self, $id) {
    return 'unknown' unless defined $id && $self->schema_ok && $self->tree_ok;
    my $c = $self->{layouts} //= {};
    my $e = $c->{$id};
    return $e->{layout} if $e && $e->{until} > time;
    my $l = eval { $self->store->layout_of($id) } // 'tree';
    $c->{$id} = { layout => $l, until => time + LAYOUT_TTL };
    return $l;
}
sub converted ($self, $id) { return $self->layout($id) eq 'blobs-v1' ? 1 : 0 }
# the facts of the account's files (Hearth::Drive::Index): undef until its tables are there (the daemon may start before the
# first apply migrated them); every use of it is best effort -- the page works without it
sub file_index ($self, @set) { return $self->store_for('index', 'Hearth::Drive::Index', @set) }
sub index_ok ($self) { return $self->{index_ok} ||= eval { $self->file_index->ok } ? 1 : 0 }
sub with_index ($self, $do) { return undef unless $self->index_ok; my @r = eval { $do->($self->file_index) }; $self->log->warn("drive index: $@") if $@; return $r[0] }

# the account's limit in bytes (0: none), and what it uses: the sum of its file rows, the trash included (nothing walked)
sub limit_bytes ($self, $id) {
    my $mb = eval { $self->schema_ok ? $self->store->quota_for($id) : undef } // $self->quota_mb;
    return $mb * 1048576;
}
sub usage ($self, $id) {
    my ($bytes) = eval { $self->store->usage($id) };
    $self->log->warn("usage of account $id: $@") if $@;
    return $bytes // 0;
}

# ---- names, links, types ---------------------------------------------------------------------
# a relative path in a URL: every segment percent-encoded (UTF-8), the slashes kept
sub rel_url ($rel) { return join '/', map { url_escape(encode('UTF-8', $_), '^A-Za-z0-9\-._~') } split m{/}, ($rel // '') }
sub folder_url ($rel) { return length($rel // '') ? '/f/' . rel_url($rel) : '/' }
# a value in a query string (UTF-8, percent-encoded)
sub qs ($v) { return url_escape(encode('UTF-8', $v // ''), '^A-Za-z0-9\-._~/') }
# 30371 -> 30,371
sub commas ($n) { my $t = reverse int($n // 0); $t =~ s/(\d{3})(?=\d)/$1,/g; return scalar reverse $t }
sub iso_time ($t) { return Hearth::Util::iso_time($t) }
# the window of a listing of $total entries shown $size at a time from offset $from (anything but a whole number: 0;
# past the end: the last page): { from, end (one past the last shown), total, size, prev, next (offsets, or undef),
# paged (more than one page), all (shown whole), show_all (the Show all link is offered) }
sub page_window ($total, $from, $size, $all = 0) {
    $size = 200 unless $size && $size > 0;
    if ($all && $total <= SHOW_ALL_MAX) {
        return { from => 0, end => $total, total => $total, size => $size, prev => undef, next => undef, paged => ($total > $size ? 1 : 0), all => 1, show_all => 0 };
    }
    $from = (defined $from && $from =~ /^\d{1,12}$/) ? $from + 0 : 0;
    $from = $total ? int(($total - 1) / $size) * $size : 0 if $from >= $total;
    my $end = $from + $size < $total ? $from + $size : $total;
    return { from => $from, end => $end, total => $total, size => $size, prev => ($from > 0 ? ($from - $size > 0 ? $from - $size : 0) : undef), next => ($end < $total ? $end : undef),
             paged => ($total > $size ? 1 : 0), all => 0, show_all => ($total > $size && $total <= SHOW_ALL_MAX ? 1 : 0) };
}

# a friendly word for what a file is, from its extension (Mojolicious' MIME table for the rest)
my %TYPE = (
    (map { $_ => 'Image' } qw(jpg jpeg png gif webp svg bmp tif tiff heic heif avif ico psd raw cr2 nef dng)),
    (map { $_ => 'Video' } qw(mp4 m4v mkv mov avi webm mpg mpeg wmv flv 3gp ogv)),
    (map { $_ => 'Audio' } qw(mp3 wav flac ogg oga m4a aac wma opus aiff aif mid midi)),
    pdf => 'PDF',
    (map { $_ => 'Document' } qw(doc docx odt rtf pages epub tex wpd abw)),
    (map { $_ => 'Spreadsheet' } qw(xls xlsx xlsm ods csv tsv numbers)),
    (map { $_ => 'Presentation' } qw(ppt pptx pps ppsx odp key)),
    (map { $_ => 'Text' } qw(txt text md markdown rst log nfo asc srt vtt)),
    (map { $_ => 'Archive' } qw(zip tar gz tgz bz2 tbz2 xz txz 7z rar zst iso dmg deb rpm jar war)),
    (map { $_ => 'Code' } qw(html htm css js mjs ts tsx jsx json xml yaml yml toml ini cfg conf py pl pm t rb php java c h cc cpp hpp cs go rs sh bash zsh fish sql swift kt lua r scala vue dart ex exs hs erl el vim diff patch)),
);
my $TYPES = Mojolicious::Types->new;
sub type_word ($name, $is_dir = 0) {
    return 'Folder' if $is_dir;
    my $n = lc($name // '');
    return 'Text' if $n =~ /^(readme|license|licence|changelog|authors|copying|todo|notice)$/;
    return 'Code' if $n =~ /^(makefile|dockerfile|rakefile|gemfile|vagrantfile|justfile)$/;
    my ($ext) = $n =~ /\.([a-z0-9]+)$/;
    return 'File' unless defined $ext;
    return $TYPE{$ext} if $TYPE{$ext};
    my $mime = $TYPES->type($ext) // '';
    return $mime =~ m{^image/} ? 'Image' : $mime =~ m{^video/} ? 'Video' : $mime =~ m{^audio/} ? 'Audio' : $mime =~ m{^text/} ? 'Text' : 'File';
}

# What the quick view can show, from the extension -- the one table (the route, the rows and the viewer's script all
# follow it): image | video | pdf | text, undef for anything else (that one is only ever downloaded). A text kind is
# always sent as text/plain (a .md or .log shown inline is never markup); an image or video the browser may not know
# (heic, mov) is the browser's to try: its error shows the download link.
my %VIEW = (
    (map { $_ => [ image => undef ] } qw(jpg jpeg png gif webp svg bmp ico avif heic heif)),
    (map { $_ => [ video => undef ] } qw(mp4 m4v webm mov ogv)),
    pdf => [ pdf => 'application/pdf' ],
    (map { $_ => [ text => 'text/plain; charset=utf-8' ] } qw(txt text md markdown log nfo rst srt vtt csv tsv json yaml yml ini conf)),
);
my %VIEW_MIME = (heic => 'image/heic', heif => 'image/heif', avif => 'image/avif', mov => 'video/quicktime', m4v => 'video/mp4', ogv => 'video/ogg', svg => 'image/svg+xml', ico => 'image/x-icon');
# the Content-Disposition of a download: the plain filename= is ASCII (every other character, a quote or a backslash
# becomes _ -- a header is bytes, and a wide character in it killed the response write, so a name with a curly
# apostrophe answered 502 through nginx), the real name in filename*= per RFC 6266/8187
sub disposition ($kind, $name) {
    my $safe = $name =~ s/[^\x20-\x7e]|["\\]/_/gr;
    return qq{$kind; filename="$safe"; filename*=UTF-8''} . Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', $name));
}
sub viewable ($name) {
    my ($ext) = lc($name // '') =~ /\.([a-z0-9]+)$/;
    my $v = defined $ext ? $VIEW{$ext} : undef;
    return $v ? $v->[0] : undef;
}
# the Content-Type of an inline answer for a viewable name (undef: not viewable)
sub view_mime ($name) {
    my ($ext) = lc($name // '') =~ /\.([a-z0-9]+)$/;
    my $v = defined $ext ? $VIEW{$ext} : undef;
    return undef unless $v;
    return $v->[1] // $VIEW_MIME{$ext} // $TYPES->type($ext) // 'application/octet-stream';
}

# The icons are the theme's: Hearth::Theme::icon_svg draws one per type word (theme_icon in the templates;
# the words above are its names, in any case). The tree's arrow is not a file type and has no icon of its
# own there; the page's script draws the same glyph for the folders it adds.
my $CHEVRON = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6"/></svg>';

# ---- the folder tree, as HTML ------------------------------------------------------------------
# the nodes come from the rows (the controller's subnodes: [ { id, name, rel, children => 0|1, kids? } ])
# every folder of a tree, depth first (a folder, then what is under it): the Move box's suggestions
sub tree_rels ($nodes) { return map { ($_->{rel}, tree_rels($_->{kids} // [])) } @$nodes }
# the tree as HTML: nested lists; a folder with children gets an arrow (a link to the folder, which
# the page's script turns into expand-in-place), the current folder is marked. full => 1 draws the
# whole tree with no arrows.
sub tree_html ($nodes, $current, %o) {
    return '' unless @$nodes;
    my $h = '<ul class="tree__list">';
    for my $n (@$nodes) {
        my $url = "/f/$n->{id}";     # the folder by its id (docs/drive.md "Addresses"); data-rel is for the page's script (drops, the tree's own requests)
        my $open = $n->{kids} && @{ $n->{kids} } ? 1 : 0;
        my $active = defined $current && $n->{rel} eq $current;
        $h .= '<li><div class="tree__row' . ($active ? ' is-active' : '') . '" data-rel="' . xml_escape($n->{rel}) . '" data-id="' . $n->{id} . '">';
        if ($n->{children} && !$o{full}) {
            $h .= qq{<a class="tree__toggle" href="$url" data-children="1" aria-expanded="} . ($open ? 'true' : 'false') . '" aria-label="' . ($open ? 'Collapse ' : 'Expand ') . xml_escape($n->{name}) . qq{">$CHEVRON</a>};
        }
        else { $h .= '<span class="tree__toggle is-leaf"></span>' }
        $h .= qq{<a class="tree__name" href="$url"} . ($active ? ' aria-current="page"' : '') . '>' . Hearth::Theme::icon_svg('folder', size => 18) . '<span>' . xml_escape($n->{name}) . '</span></a></div>';
        $h .= tree_html($n->{kids}, $current, %o) if $open;
        $h .= '</li>';
    }
    return $h . '</ul>';
}

# what an item's Shared column says: "no", or who it is shared with -- each person's address, then
# its live public links as a count ("ann@example.com, 2 links"); the panel has the detail
sub share_summary ($links, $people = []) {
    my @who = ((map { $_->{address} } @$people), (@$links ? (@$links == 1 ? '1 link' : @$links . ' links') : ()));
    return @who ? join(', ', @who) : 'no';
}
sub link_expiry ($l) { return $l->{expires_at} ? 'expires ' . Hearth::App::stamp($l->{expires_at}) : 'never expires' }

sub startup ($self) {
    $self->hearth_startup(__PACKAGE__);
    $self->max_request_size(($self->max_file_mb + 1) * 1048576);
    # maintenance (hearth drive maintenance on, docs/drive.md "The layout on disk"): while the store is being converted every
    # request but the daemon's own health and metrics answers 503 with a Retry-After -- in words on a page, in JSON for the API's
    # relay. The switch is a row in drive.settings every node reads; it is looked at once every five seconds, not per request.
    $self->hook(before_dispatch => sub ($c) {
        my $path = $c->req->url->path->to_string;
        return if $path eq '/healthz' || $path eq '/metrics';
        if (($self->{maintenance_at} // 0) < time - 5) { $self->{maintenance} = eval { $self->store->maintenance_on } ? 1 : 0; $self->{maintenance_at} = time }
        return unless $self->{maintenance};
        $c->res->headers->header('Retry-After' => Hearth::Drive::Store::MAINTENANCE_RETRY);
        $c->res->headers->cache_control('no-store');
        return $c->render(json => { error => Hearth::Drive::Store::MAINTENANCE_TEXT }, status => 503) if ($c->req->headers->accept // '') =~ m{application/json} || $path =~ m{^/api/};
        $c->render(text => Hearth::Drive::Store::MAINTENANCE_TEXT . "\n", status => 503);
    });
    $self->helper(rel_url => sub ($c, $rel) { rel_url($rel) });
    $self->helper(qs => sub ($c, $v) { qs($v) });
    $self->helper(commas => sub ($c, $n) { commas($n) });
    $self->helper(folder_url => sub ($c, $rel) { folder_url($rel) });
    $self->helper(type_word => sub ($c, $name, $is_dir = 0) { type_word($name, $is_dir) });
    $self->helper(viewable => sub ($c, $name) { viewable($name) });
    $self->helper(share_summary => sub ($c, $links, $people = []) { share_summary($links, $people) });
    $self->helper(link_expiry => sub ($c, $l) { link_expiry($l) });
    # the daemon's own gauges beside the counters Hearth::App::Metrics keeps: what the last `hearth drive fsck` found (docs/drive.md)
    $self->{hearth_metrics}{extra} = sub {
        my $r = eval { $self->schema_ok ? $self->store->fsck_result : undef } // {};
        return join '', "# HELP hearth_drive_orphans Blobs without a row at the last hearth drive fsck (0 when it never ran).\n", "# TYPE hearth_drive_orphans gauge\n", sprintf("hearth_drive_orphans{app=\"drive\"} %d\n", $r->{orphans} // 0),
                        "# HELP hearth_drive_tmp_stale Writes in progress older than a day at the last hearth drive fsck (0 when it never ran).\n", "# TYPE hearth_drive_tmp_stale gauge\n", sprintf("hearth_drive_tmp_stale{app=\"drive\"} %d\n", $r->{tmp_stale} // 0),
                        "# HELP hearth_drive_fsck_timestamp_seconds When hearth drive fsck last ran (unix time; 0 never).\n", "# TYPE hearth_drive_fsck_timestamp_seconds gauge\n", sprintf("hearth_drive_fsck_timestamp_seconds{app=\"drive\"} %d\n", $r->{at} // 0);
    };
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    # public: the token is the credential (never a session, never an identity header)
    $r->get('/s/:token' => [token => qr/[A-Za-z0-9_-]{22,128}/])->to('main#shared', rel => '');
    $r->get('/s/:token/*rel' => [token => qr/[A-Za-z0-9_-]{22,128}/])->to('main#shared');
    $r->any('/s/*whatever')->to('main#gone');
    # the search page's files source: a session (cookie or bearer), or the short-lived OAuth access token the search
    # daemon minted for the person's session (client hearth-search only)
    $r->under('/')->to('main#find_auth')->get('/api/find')->to('main#api_find');
    # every signed-in route is about a converted folder (503 otherwise) and takes ids beside paths (id= -> path, ids_to_paths;
    # docs/api.md "Drive")
    my $me = $r->under('/')->to('main#signed_in')->under('/')->to('main#converted')->under('/')->to('main#ids_to_paths');
    $me->get('/')->to('main#browse', rel => '');
    $me->get('/f/*rel')->to('main#browse');
    $me->get('/d/*rel')->to('main#download');
    $me->get('/i/:id' => [id => qr/\d{1,18}/])->to('main#download_id');
    $me->get('/search')->to('main#search');
    $me->get('/api/tree')->to('main#api_tree');
    $me->get('/api/list')->to('main#api_list');
    $me->get('/api/item')->to('main#api_item');
    $me->get('/uploads/:uid' => [ uid => qr/[A-Za-z0-9]{24}/ ])->to('main#upload_status');     # where an upload in parts stands (the API's drive-upload-status)
    $me->get('/share')->to('main#share_panel');
    $me->get('/sync')->to('main#sync');
    $me->get('/trash')->to('main#trash_list');
    $me->get('/shares')->to('main#shares');
    # what others shared with me: the grant's id names it, and only its grantee gets anything
    $me->get('/shared')->to('main#shared_list');
    $me->get('/shared/:gid' => [gid => qr/\d{1,18}/])->to('main#shared_item', rel => '');
    $me->get('/shared/:gid/*rel' => [gid => qr/\d{1,18}/])->to('main#shared_item');
    my $act = $me->under('/')->to('main#same_origin');
    $act->post('/upload')->to('main#upload');
    $act->post('/mkdir')->to('main#mkdir');
    $act->post('/rename')->to('main#rename');
    $act->post('/delete')->to('main#delete');
    $act->post('/move')->to('main#move');
    $act->post('/copy')->to('main#copy');
    $act->post('/zip')->to('main#zip');
    $act->post('/trash/restore')->to('main#trash_restore');
    $act->post('/trash/destroy')->to('main#trash_destroy');
    $act->post('/trash/empty')->to('main#trash_empty');
    $act->post('/share')->to('main#share');
    $act->post('/shares/revoke')->to('main#share_revoke');
    $act->post('/grant')->to('main#grant');
    $act->post('/grants/revoke')->to('main#grant_revoke');
    # an upload in parts (the API's drive-upload-start|part|finish|cancel; Hearth::Drive::Store "uploads in parts"): a file too
    # big for one request comes as parts of upload_part_mb each, kept a day under the account's tmp/uploads/
    $act->post('/uploads')->to('main#upload_start');
    $act->put('/uploads/:uid/:n' => [ uid => qr/[A-Za-z0-9]{24}/, n => qr/\d{1,6}/ ])->to('main#upload_part');
    $act->post('/uploads/:uid/finish' => [ uid => qr/[A-Za-z0-9]{24}/ ])->to('main#upload_finish');
    $act->delete('/uploads/:uid' => [ uid => qr/[A-Za-z0-9]{24}/ ])->to('main#upload_cancel');
    # the uploads in parts that were never finished go after a day: every hour, as the daemon (the owner of every folder)
    Mojo::IOLoop->recurring(3600 => sub { my $n = eval { $self->schema_ok ? $self->store->sweep_uploads : 0 }; $self->log->warn("drive: the sweep of unfinished uploads failed: $@") if $@; $self->log->info("drive: dropped $n unfinished upload" . ($n == 1 ? '' : 's') . ' older than a day') if $n });
}

package Hearth::Drive::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;
use Mojo::Util qw(encode url_escape);
use Mojo::Asset::File;
use Mojo::Date;
use Hearth;
use Hearth::Drive::Store;
use Hearth::Drive::Zip;
use Hearth::Drive::Stream;
use Hearth::Drive::Extract ();
use Hearth::App ();
use Hearth::Util qw(size_text);

use constant SEARCH_CAP => 200;
use constant NOT_CONVERTED => 'this folder has not been converted yet: sudo hearth drive convert';
use constant NO_SCHEMA     => 'the drive schema is not in place yet (sudo hearth apply)';
sub iso_time ($t) { return Hearth::Util::iso_time($t) }

sub healthz ($c) {
    my $root = -d $c->app->root && -w _ ? 'ok' : 'not writable';
    return $c->health($root eq 'ok', root => $root);
}
sub store ($c) { return $c->app->store }
sub me ($c) { return $c->current->{account_id} }
sub hidden ($name) { return ($name // '') =~ /^\./ ? 1 : 0 }
sub show_all ($c) { return (($c->param('all') // '') eq '1') ? 1 : 0 }
sub bad ($c, $msg = 'That path will not do.') { return $c->refuse(400, $msg) }
sub missing ($c, $what = 'file or folder') { return $c->refuse(404, "No such $what.") }
# what will not do, as a plain line -- or, for a caller that asked for JSON, { error } in the API's lower-case words
sub refuse ($c, $status, $msg) {
    return $c->render(json => { error => lcfirst($msg =~ s/\.\s*$//r) }, status => $status) if $c->wants_json;
    return $c->render(text => "$msg\n", status => $status);
}
sub wants_json ($c) { return ($c->req->headers->accept // '') =~ m{application/json} ? 1 : 0 }

# under every signed-in route: the account's folder is in the blobs-v1 layout, or every answer is 503 with the words to run
# (a folder a realm upgraded from 0.98 never converted); the webdav daemon and the API say the same
sub converted ($c) {
    return 1 if $c->app->converted($c->current->{account_id});
    $c->not_converted;
    return undef;
}
sub not_converted ($c, $id = undef) {
    my $text = $c->app->layout($id // $c->current->{account_id}) eq 'unknown' ? NO_SCHEMA : NOT_CONVERTED;
    $c->res->headers->header('Retry-After' => 600);
    $c->res->headers->cache_control('no-store');
    return $c->render(json => { error => $text }, status => 503) if $c->wants_json || $c->req->url->path->to_string =~ m{^/api/};
    return $c->render(text => "$text\n", status => 503);
}

# under every signed-in route: `id=` (one or several) names items by their ids and becomes `path` before the handler runs,
# beside any path given, so every door takes both (the trash's restore and destroy read their own id: a trashed item). An id
# that is not one of the account's live items is a 404, never a 403: another account's ids say nothing.
sub ids_to_paths ($c) {
    my @ids = grep { defined && length } @{ $c->every_param('id') };
    return 1 unless @ids;
    return 1 if $c->req->url->path->to_string =~ m{^/trash/(?:restore|destroy)$};
    my $rel = $c->rels_of_ids(\@ids);
    if (my @missing = grep { !defined $rel->{$_} } @ids) { $c->missing(@missing == 1 ? 'file or folder' : 'files or folders'); return undef }
    # appended to the request's own parameters (`path` is a reserved stash name: a capture of that name is never read)
    $c->req->params->append(path => $rel->{$_}) for @ids;
    return 1;
}
# the live paths of the account's items by id: { id => rel } for those that are its; an id that is nobody's, another
# account's, or in the trash is simply absent (the root row is the account's too: its rel is '')
sub rels_of_ids ($c, $ids) {
    my %rel;
    for my $i (@$ids) { my $r = own_item($c, $i); $rel{$i} = $r->{rel} if $r }
    return \%rel;
}
# one of the account's own live items by its id, or undef (another account's, trashed, unknown, not a number: all the same)
sub own_item ($c, $id) {
    my $r = (defined $id && $id =~ /^\d{1,18}$/) ? store($c)->item($id) : undef;
    return $r && $r->{account_id} == me($c) && Hearth::Drive::Store::is_live($r) ? $r : undef;
}
# the id a URL segment carries, or undef: a bare number ('/d/57', '/s/<token>/57') is tried as an id before it is a name
sub as_id ($seg) { return (($seg // '') =~ m{^/*(\d{1,18})/*$}) ? $1 : undef }
# the folder a form names: `dir` (a path), or `id` (turned into `path` by ids_to_paths), the id winning when both are given
sub dir_param ($c) { return @{ $c->every_param('id') } ? $c->param('path') : $c->param('dir') }
# GET /i/<id>: the file by its id (the route's own capture, so it is looked up here)
sub download_id ($c) {
    my $r = own_item($c, $c->stash('id'));
    return $c->missing('file') unless $r && !$r->{is_dir};
    return send_row($c, $r, $c->param('inline'));
}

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
sub parent_rel ($rel) { return $rel =~ s{/?[^/]+$}{}r }
# the breadcrumbs down to a folder (not the root, not the folder's name alone): [ { name, rel, id, href => '/f/<id>' } ], from the
# rows up the parent chain -- so every crumb is a link by id
sub crumb_rows ($c, $row) {
    my $store = store($c);
    my @up;
    my $r = $row;
    for (1 .. 1000) { last if !$r || !defined $r->{parent_id}; unshift @up, { name => $r->{name}, rel => $r->{rel}, id => $r->{item_id}, href => "/f/$r->{item_id}" }; $r = $store->item($r->{parent_id}) }
    return \@up;
}

# ---- the frame: what every signed-in page carries -- the folder tree opened along $rel (undef: no folder is current), the
# whole tree for a browser without scripts, the trash's count, how many things others shared with me, the use against the
# quota, and the flash from the last action; all of it from the rows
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
    # the folder being looked at, as a row: its id goes on the page (data-dir-id) so the script addresses it by id
    my $cur = defined $rel ? (length $rel ? $store->resolve($id, $rel) : $root) : undef;
    $c->stash(tree => Hearth::Drive::App::tree_html(tree_path($c, $root, $rel), $rel),
              tree_full => Hearth::Drive::App::tree_html($full, $rel, full => 1), tree_cut => $cut, folders => [ Hearth::Drive::App::tree_rels($full) ], rel => $rel, dir_id => ($cur ? $cur->{item_id} : undef), root_id => $root->{item_id},
              used => $c->app->usage($id), limit => $c->app->limit_bytes($id), trashed => $store->count_trash($id), shared_count => scalar @{ $c->grants_for_me },
              notice => $c->flash('notice'), error => $c->flash('error'));
    return $c;
}
# the owner's live links by path: { rel => [ { token, url, kind, expires_at, downloads }, ... ] }
sub links_by_rel ($c) {
    my $links = eval { $c->app->schema_ok ? store($c)->shares_of(me($c)) : [] } // [];
    my %by;
    push @{ $by{ $_->{rel} } }, { %$_, url => $c->share_url($_->{token}) } for grep { !$_->{expired} } @$links;
    return \%by;
}
# the people the owner shared with, by path: { rel => [ { grant_id, address, grantee_id, created_at }, ... ] }
sub people_by_rel ($c) {
    my $grants = eval { $c->app->schema_ok ? store($c)->grants_of(me($c)) : [] } // [];
    my %by;
    push @{ $by{ $_->{rel} } }, $_ for reverse @$grants;      # oldest first in a row: the list reads in the order they were added
    return \%by;
}
# what others shared with me (the owners active), newest first; nothing before the schema is there
sub grants_for_me ($c) { return eval { $c->app->schema_ok ? store($c)->grants_for(me($c)) : [] } // [] }

# ---- browse, the lists, the tree, search, facts ---------------------------------------------------------------------------
# GET /f/<id> (the page's own links) or /f/<path>: a bare number is the account's folder of that id first, a folder of that
# name second (own_row); the page is the same either way, its pager on the address it was asked by
sub own_row ($c, $seg) {
    if (defined(my $id = as_id($seg))) { my $r = own_item($c, $id); return ($r->{rel}, $r) if $r }
    return resolve($c, $seg);
}
sub browse ($c) {
    my ($rel, $row) = own_row($c, $c->stash('rel'));
    return $c->bad unless defined $rel;
    return $c->missing('folder') unless $row && $row->{is_dir};
    $rel = $row->{rel};
    my $all = list_rows($c, $row, all => show_all($c));
    my $pg = Hearth::Drive::App::page_window(scalar @$all, scalar $c->param('from'), $c->app->page_rows, ($c->param('show') // '') eq 'all');
    my @page = @$all[ $pg->{from} .. $pg->{end} - 1 ];
    frame($c, $rel);
    $c->stash(crumbs => crumb_rows($c, $row), items => \@page, pg => $pg, pager_base => (length $rel ? "/f/$row->{item_id}" : '/'), total => scalar @$all,
              list_url => "/api/list?id=$row->{item_id}&viewable=1", dl_base => '/d/', links => $c->links_by_rel, people => $c->people_by_rel,
              name => (length $rel ? $row->{name} : 'My Drive'), back => $rel, q => '');
    return $c->render('browse');
}
# the folder's entries as JSON: folders first then files (the listing order), each with its kind (folder, or what the quick
# view knows: image video pdf text, else null), its size (null for a folder), is_dir, modified and created, and the row's
# id and parent_id; viewable=1 is the quick view's own filter -- the files it can show, no folders. The API's drive-list
# and hearth-cli's `drive ls` read this. ?all=1 shows the dot names.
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
# the tree's arrows: a folder's sub-folders as JSON
sub api_tree ($c) {
    $c->res->headers->cache_control('no-store');
    my ($rel, $row) = resolve($c, dir_param($c));
    return $c->render(json => { error => 'that path will not do' }, status => 400) unless defined $rel;
    return $c->render(json => { error => 'no such folder' }, status => 404) unless $row && $row->{is_dir};
    return $c->render(json => { dir => $row->{rel}, folders => [ map { { id => $_->{item_id} + 0, parent_id => $_->{parent_id} + 0, name => $_->{name}, rel => $_->{rel}, children => ($_->{children} ? \1 : \0), is_dir => \1, kind => 'folder', modified => iso_time($_->{mtime}), created => iso_time($_->{created_at}) } }
                                                                      grep { show_all($c) || !hidden($_->{name}) } @{ store($c)->subfolders($row) } ] });
}
# the names containing q anywhere in the folder (Store::find: folders first, then files, by name), with where each one is
sub search ($c) {
    my $q = ($c->param('q') // '') =~ s/^\s+|\s+$//gr;
    my (@items, $more);
    if (length $q) {
        my $rows = store($c)->find(me($c), $q, limit => SEARCH_CAP + 1);
        $more = @$rows > SEARCH_CAP ? 1 : 0;
        splice @$rows, SEARCH_CAP if $more;
        @items = map { item_of($_, parent => parent_rel($_->{rel})) } grep { !hidden($_->{name}) } @$rows;
    }
    frame($c, undef);
    $c->stash(q => $q, items => \@items, more => ($more ? 1 : 0), links => $c->links_by_rel, people => $c->people_by_rel, name => 'Search');
    return $c->render('search');
}
sub find_auth ($c) {
    $c->res->headers->cache_control('no-store');
    return 1 if $c->current;
    my ($raw) = ($c->req->headers->authorization // '') =~ /^Bearer\s+([A-Za-z0-9._~+\/=-]+)$/;
    my $t = (defined $raw && length $raw) ? eval { $c->app->identity->oauth_token($raw, 'access') } : undef;
    if ($t && ($t->{client_id} // '') eq 'hearth-search') {
        $c->stash(current => { account_id => $t->{account_id}, email => $t->{email}, display_name => $t->{display_name}, session_id => $t->{session_id}, roles => '' });
        return 1;
    }
    $c->render(json => { error => 'not signed in' }, status => 401);
    return undef;
}
# GET /api/find?q=words[&limit=N][&since=epoch][&until=epoch][&kind=][&camera=][&person=][&tag=] -- the search page's files
# source asks here as the signed-in person (cookie or Authorization: Bearer), because this daemon owns the rows and the
# blobs. The rows are the truth, so the index answers whether or not the account was swept (the haystack holds every path
# from the first row on; the facts come as the extractor reaches the files).
sub api_find ($c) {
    $c->res->headers->cache_control('no-store');
    my $id = me($c);
    return $c->not_converted($id) unless $c->app->converted($id);
    my $q = $c->param('q') // '';
    my $limit = $c->param('limit') // 20;
    $limit = 20 unless $limit =~ /^\d+$/ && $limit > 0;
    $limit = 200 if $limit > 200;
    my %t = map { my $v = $c->param($_); (defined $v && $v =~ /^\d{1,12}$/) ? ($_ => $v + 0) : () } qw(since until taken_from taken_to);
    my %f = map { my $v = $c->param($_); (defined $v && length $v) ? ($_ => substr($v, 0, 200)) : () } qw(camera person tag);
    my $kind = $c->param('kind');
    $f{kind} = $kind if defined $kind && $kind =~ /^(?:image|video|audio|pdf|doc|archive)$/;
    my $r = $c->app->with_index(sub ($ix) { $ix->answer($id, $q, limit => $limit + 0, %t, %f) });
    return $c->render(json => $r // { total => 0, more => 0, truncated => 0, indexed => 0, hits => [], error => 'the index is not there' });
}
# GET /api/item?path=<rel> -- what the file says about itself, for the details pane and the quick view's bar:
# { id, parent_id, path, name, is_dir, kind, size, mtime, modified, created, mime, indexed, taken, bar, rows: [ { label, text,
# sensitive } ], people, tags }. As the owner: the place (GPS) is among the rows, here and nowhere else. A file the index has not
# read yet (or has read before it changed) is read now, so the pane works before the first sweep.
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
            $ix->record_row($row, store($c));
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
# the file's bytes with their name and type (inline for the kinds the quick view knows, with a sandboxing policy so even a
# direct visit to its address runs nothing; a .html or .js asked for inline is still a download), ETag "<uuid>-<mtime>" and
# Last-Modified; 304 to a fresh client; Range requests (206). Through nginx (X-Hearth-Accel: 1 on the request, set by the
# drive site) the answer is the headers and X-Accel-Redirect: nginx serves the blob itself (sendfile, ranges) and keeps the
# headers that matter (Content-Type, Content-Disposition, ETag, the policy).
sub send_row ($c, $row, $inline = 0) {
    my $store = store($c);
    my $path = $store->blob_path($row);
    return $c->missing('file') unless defined $path && -f $path;
    my $enc = $store->can('blob_encrypted') ? $store->blob_encrypted($row) : 0;      # an encrypted blob is the daemon's to send (nginx cannot decrypt)
    my $name = $row->{name};
    my $kind = $inline ? Hearth::Drive::App::viewable($name) : undef;
    my $h = $c->res->headers;
    $h->content_disposition(Hearth::Drive::App::disposition($kind ? 'inline' : 'attachment', $name));
    $h->content_type($kind ? Hearth::Drive::App::view_mime($name) : ((defined $row->{mime_type} && defined $row->{mime_subtype} ? "$row->{mime_type}/$row->{mime_subtype}" : undef) // $c->app->types->file_type($name) // 'application/octet-stream'));
    $h->header('X-Content-Type-Options' => 'nosniff');
    $h->header('Content-Security-Policy' => q{sandbox; default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'}) if $kind && $kind ne 'pdf';
    $h->etag(qq{"$row->{blob}-$row->{mtime}"});
    $h->last_modified(Mojo::Date->new($row->{mtime})->to_string);
    $h->cache_control('private, no-cache');
    if ($c->req->headers->header('X-Hearth-Accel') && !$enc) {
        $h->header('X-Accel-Redirect' => Hearth::Drive::Store::accel_uri($row));
        return $c->rendered(200);
    }
    return $c->rendered(304) if $c->app->static->is_fresh($c, {});
    if ($enc) {
        my $reader = eval { $store->open_blob($row) };
        unless ($reader) { my $e = $@ =~ s/\s+$//r; $c->app->log->error("drive: $e"); $h->remove($_) for qw(Content-Disposition ETag Last-Modified Content-Security-Policy); return $c->refuse(500, ucfirst($e) . '.') }
        $c->inactivity_timeout(600);
        return Hearth::Drive::Stream::serve($c, $reader, name => $row->{blob});
    }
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
# GET /d/<id> (what the page links) or /d/<path>: a bare number is the account's file of that id first, a file of that name second
sub download ($c) {
    my $seg = $c->stash('rel');
    if (defined(my $id = as_id($seg))) { my $r = own_item($c, $id); return send_row($c, $r, $c->param('inline')) if $r && !$r->{is_dir} }
    my ($rel, $row) = resolve($c, $seg);
    return $c->bad unless defined $rel && length $rel;
    return $c->missing('file') unless $row && !$row->{is_dir};
    return send_row($c, $row, $c->param('inline'));
}

# ---- writes: upload, mkdir, rename, delete, move -----------------------------------------------------------------------------
sub _back ($c, $rel) { return $c->redirect_to(Hearth::Drive::App::folder_url($rel)) }
# after an action: JSON for the page's script, else back to the folder
sub _done ($c, $rel, %json) { return $c->wants_json ? $c->render(json => { ok => \1, %json }) : $c->_back($rel) }
sub _name_ok ($n) { return Hearth::Drive::Store::user_name_ok($n) }
sub _exists_err ($e) { return ($e // '') =~ /^exists$/m ? 1 : 0 }
# the row made or kept for one uploaded file: new_file (+ replace), the bytes moved into tmp/, the commit; dies with a sentence
sub _store_upload ($c, $folder, $name, $upload) {
    my $store = store($c);
    my $row = eval { $store->new_file($folder, $name, replace => 1) };
    if (!$row) { my $e = $@ // ''; die "a folder stands where the file would go\n" if _exists_err($e); die "cannot make the file: " . ($e =~ s/\s+$//r) . "\n" }
    my $ok = $store->can('write_blob') ? eval { $store->write_blob($row, $upload); 1 }           # (encrypted on the way in when the store encrypts)
                                       : eval { $upload->move_to($store->tmp_path($row->{account_id}, $row->{blob})); 1 };
    unless ($ok) { my $e = $@; eval { $store->abandon_blob($row) }; die "cannot write the file: " . ($e =~ s/\s+$//r) . "\n" }
    my $done = eval { $store->commit_blob($row) };
    unless ($done) { my $e = $@; eval { $store->abandon_blob($row) }; die "cannot place the file: " . ($e =~ s/\s+$//r) . "\n" }
    return $done;
}
# on_conflict for an upload: replace (the default: a file of the name keeps its row and takes the new bytes), rename ("name (2).ext",
# the numbering drive-copy uses) or fail (409, nothing written); undef for anything else
sub _upload_conflict ($c, $v = $c->param('on_conflict')) {
    return 'replace' unless defined $v && length $v;
    $v = lc $v;
    return (grep { $_ eq $v } qw(replace rename fail)) ? $v : undef;
}
sub upload ($c) {
    my ($rel, $dir) = resolve($c, dir_param($c));
    return $c->bad unless defined $rel;
    return $c->missing('folder') unless $dir && $dir->{is_dir};
    my $mode = _upload_conflict($c) // return $c->bad('on_conflict is replace, rename or fail.');
    $rel = $dir->{rel};
    # tree=1 comes from the page's script with a dropped (or picked) folder: every file's name carries its path inside the drop
    # ("Trip/Day 1/a.jpg"), folders may come alone (folder=Trip/Empty), and the script sends a big folder in several requests and
    # tells the sum itself -- so no flash notice for these.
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
    # the folder row for a path inside $dir, every folder of it made on the way; undef when a part of it will not do (recorded
    # once in @skipped, the files under it counted in %under)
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
    # each file's folder (inside the drop) and its name, as it came
    my $split = sub ($u) {
        my $name = $u->filename // '';
        my $sub = '';
        if ($tree) { ($sub, $name) = $name =~ m{^(?:(.*)/)?([^/]*)\z}s; $sub //= '' }
        else       { $name =~ s{.*[/\\]}{} }
        return ($sub, $name);
    };
    # on_conflict=fail: a name taken anywhere the files would go refuses the whole upload before anything is written
    if ($mode eq 'fail') {
        my @taken;
        for my $u (@ups) {
            my ($sub, $name) = $split->($u);
            my $f = $dir;
            for my $part (grep { length } split m{/+}, $sub) { $f = $store->child($f, $part); last unless $f && $f->{is_dir} }
            next unless $f && $f->{is_dir} && length $name;
            push @taken, (length $sub ? "$sub/$name" : $name) if $store->child($f, $name);
        }
        return $c->refuse(409, 'There is already something called ' . join(', ', @taken) . ' there (on_conflict=fail): nothing was uploaded.') if @taken;
    }
    $place->($_) for @folders;
    for my $u (@ups) {
        my ($sub, $name) = $split->($u);
        my $into = length $sub ? $place->($sub) : $dir;
        if (!defined $into) { my $k = $bad_parent->($sub); $under{$k}++ if defined $k; next }
        my $shown = length $sub ? "$sub/$name" : $name;
        if (!_name_ok($name)) { push @skipped, ($shown || 'a file') . ' (not a usable name)'; next }
        if ($u->size > $max) { push @skipped, "$shown (bigger than " . $c->app->max_file_mb . ' MB)'; next }
        my $asked = $name;
        $name = $store->free_name($into, $name) if $mode eq 'rename';
        my $have = $store->child($into, $name);
        my $was = $have && !$have->{is_dir} ? $have->{size} : undef;
        if ($limit && $used - ($was // 0) + $u->size > $limit) { push @skipped, "$shown (over your quota of " . size_text($limit / 1048576) . ')'; next }
        my $row = eval { _store_upload($c, $into, $name, $u) };
        unless ($row) { push @skipped, "$shown (" . ($@ =~ s/\.?\s*$//r) . ')'; next }
        $used += $u->size - ($was // 0);
        $n++;
        push @rows, { %$row, _asked => $asked };
        # the new file's own facts, now: ExifTool reads headers in milliseconds, so a photo shows its camera and date the moment it
        # is there (best effort: the nightly sweep catches whatever this misses)
        $c->app->with_index(sub ($ix) { $ix->record_row($row, $store) });
    }
    for (@skipped) { next unless exists $under{$_}; my $k = $under{$_}; $_ .= ' (not a usable name' . ($k ? ", $k file" . ($k == 1 ? '' : 's') . ' in it' : '') . ')' }
    my $notice = ($n == 1 ? '1 file uploaded.' : "$n files uploaded.") . ($made ? ($made == 1 ? ' 1 folder created.' : " $made folders created.") : '') . (@skipped ? ' Skipped: ' . join(', ', @skipped) : '');
    $c->flash(notice => $notice) if ($n || $made || @skipped) && !$tree;
    return $c->_done($rel, uploaded => $n, folders => $made, skipped => \@skipped, notice => $notice, items => [ map { { id => $_->{item_id} + 0, path => $_->{rel}, name => $_->{name}, size => $_->{size} + 0, renamed => ($_->{name} ne $_->{_asked} ? \1 : \0), requested_name => $_->{_asked} } } @rows ], on_conflict => $mode);
}
# ---- an upload in parts (the API's drive-upload-start|part|finish|cancel): the manifest, the parts, the file ---------------------
# a row as one JSON item (what finish answers, the shape drive-list's items have): id, parent_id, name, path (and rel), kind, size,
# is_dir, modified, created
sub row_json ($r) {
    my $i = item_of($r);
    return { id => $i->{id} + 0, parent_id => (defined $i->{parent_id} ? $i->{parent_id} + 0 : undef), name => $i->{name}, path => $i->{rel}, rel => $i->{rel}, kind => ($i->{is_dir} ? 'folder' : $i->{view}),
             size => ($i->{is_dir} ? undef : $i->{size} + 0), is_dir => ($i->{is_dir} ? \1 : \0), modified => iso_time($i->{mtime}), created => iso_time($i->{created}) };
}
# the upload named in the path, the account's own and not run out; else the refusal rendered (another account's, a cancelled one
# and an unknown one are all 404: nothing about anyone's uploads is given away)
sub _upload ($c, %o) {
    my $m = store($c)->upload(me($c), $c->stash('uid'));
    unless ($m) { $c->refuse(404, 'No such upload.'); return undef }
    if ($m->{expired} && !$o{expired_ok}) { $c->refuse(410, 'This upload has run out (a day since it started): start it again.'); return undef }
    return $m;
}
sub _upload_json ($c, $m) {
    my $have = store($c)->upload_received($m);
    my %h = map { $_ => 1 } @$have;
    return { upload_id => $m->{upload_id}, part_size => $m->{part_size} + 0, parts => $m->{parts} + 0, size => $m->{size} + 0, name => $m->{name}, parent_id => $m->{parent_id} + 0, expires => iso_time($m->{expires}),
             received => [ map { $_ + 0 } @$have ], missing => [ grep { !$h{$_} } 1 .. $m->{parts} ] };
}
# POST /uploads: dir (or id), name, size, sha256 -> 201 with the upload's id and the part size the client must send
sub upload_start ($c) {
    my ($rel, $dir) = resolve($c, dir_param($c));
    return $c->bad unless defined $rel;
    return $c->missing('folder') unless $dir && $dir->{is_dir};
    (my $name = ($c->param('name') // '') =~ s/^\s+|\s+$//gr) =~ s{.*[/\\]}{};
    return $c->bad('That file name will not do.') unless _name_ok($name);
    my $size = $c->param('size') // '';
    return $c->bad('The size is the file\'s length in bytes, a whole number from 1.') unless $size =~ /^[1-9]\d{0,15}$/;
    return $c->refuse(413, 'That file is bigger than the drive allows (' . $c->app->max_file_mb . ' MB).') if $size > $c->app->max_file_mb * 1048576;
    my $sha = $c->param('sha256'); $sha = undef unless defined $sha && length $sha;
    return $c->bad('sha256 is the file\'s SHA-256 as 64 hexadecimal characters.') if defined $sha && $sha !~ /^[0-9a-fA-F]{64}$/;
    # on_conflict given here is what finish does when it is given none there (finish may still say otherwise)
    my $given = $c->param('on_conflict');
    my $mode = _upload_conflict($c) // return $c->bad('on_conflict is replace, rename or fail.');
    my ($id, $store) = (me($c), store($c));
    my $have = $store->child($dir, $name);
    return $c->refuse(409, "There is already something called $name there (on_conflict=fail).") if $have && $mode eq 'fail';
    return $c->refuse(409, "A folder called $name is there already.") if $have && $have->{is_dir} && $mode ne 'rename';
    $have = undef if $mode eq 'rename';
    my ($limit, $used) = ($c->app->limit_bytes($id), $c->app->usage($id));
    return $c->refuse(413, 'That file would take you over your quota of ' . size_text($limit / 1048576) . '.') if $limit && $used - ($have ? $have->{size} // 0 : 0) + $size > $limit;
    my $m = eval { $store->upload_start($dir, $name, $size, sha256 => $sha, part_size => $c->app->upload_part_mb * 1048576, (defined $given && length $given ? (on_conflict => $mode) : ())) };
    return $c->refuse(500, 'Cannot start the upload: ' . ($@ =~ s/\s+$//r) . '.') unless $m;
    $c->res->headers->cache_control('no-store');
    return $c->render(json => { upload_id => $m->{upload_id}, part_size => $m->{part_size} + 0, parts => $m->{parts} + 0, expires => iso_time($m->{expires}), name => $m->{name}, size => $m->{size} + 0, parent_id => $m->{parent_id} + 0,
                                path => (length $dir->{rel} ? "$dir->{rel}/$m->{name}" : $m->{name}), (defined $sha ? (sha256 => lc $sha) : ()) }, status => 201);
}
# GET /uploads/<id>: where the upload stands -- the parts there and the ones missing, with the size and sha256 start was told, so a
# client that lost its connection (or its process) sends the missing parts alone and finishes
sub upload_status ($c) {
    my $m = $c->_upload or return;
    $c->res->headers->cache_control('no-store');
    return $c->render(json => { %{ _upload_json($c, $m) }, sha256 => $m->{sha256} });
}
# PUT /uploads/<id>/<n>: the raw bytes of part n (every part part_size bytes, the last what is left); a part sent twice is the same part
sub upload_part ($c) {
    my $m = $c->_upload or return;
    return $c->bad('The part is the raw bytes of the body (Content-Type application/octet-stream), not a form.') if $c->req->content->is_multipart;
    unless (eval { store($c)->upload_part($m, $c->stash('n'), $c->req->content->asset); 1 }) {
        my $e = $@ =~ s/\s+$//r;
        return $c->refuse(($e =~ /^(?:no part|part \d+ is)/ ? 400 : 500), ucfirst($e) . '.');
    }
    $c->res->headers->cache_control('no-store');
    return $c->render(json => _upload_json($c, $m));
}
# POST /uploads/<id>/finish: every part there -> the file, as one upload makes it (the row, the blob, the index), the parts gone
sub upload_finish ($c) {
    my $m = $c->_upload or return;
    my ($id, $store) = (me($c), store($c));
    my $missing = $store->upload_missing($m);
    return $c->refuse(409, 'Missing parts: ' . join(', ', @$missing) . " (of $m->{parts}).") if @$missing;
    # on_conflict: finish's own, else the one start was given, else replace; a refusal here keeps the parts (finish again with another)
    my $given = $c->param('on_conflict');
    my $mode = _upload_conflict($c, (defined $given && length $given) ? $given : $m->{on_conflict}) // return $c->bad('on_conflict is replace, rename or fail.');
    my $parent = $store->item($m->{parent_id});
    return $c->missing('folder') unless $parent && $parent->{is_dir} && Hearth::Drive::Store::is_live($parent) && $parent->{account_id} == $id;
    my $name = $m->{name};
    my $have = $store->child($parent, $name);
    return $c->refuse(409, "There is already something called $name there (on_conflict=fail): the parts are kept, finish again with on_conflict=rename or replace.") if $have && $mode eq 'fail';
    if ($have && $mode eq 'rename') { $name = $store->free_name($parent, $name); $have = undef }
    my ($limit, $used) = ($c->app->limit_bytes($id), $c->app->usage($id));
    return $c->refuse(413, 'That file would take you over your quota of ' . size_text($limit / 1048576) . '.') if $limit && $used - ($have && !$have->{is_dir} ? $have->{size} // 0 : 0) + $m->{size} > $limit;
    my $row = eval { $store->upload_finish($m, name => $name) };
    unless ($row) {
        my $e = $@ =~ s/\s+$//r;
        return $c->refuse(409, ucfirst($e) . '.') if $e =~ /^(?:missing parts|the bytes do not match|the parts add up)/;
        return $c->missing('folder') if $e =~ /^(?:the folder is gone|no such folder)/;
        return $c->refuse(409, 'A folder stands where the file would go.') if _exists_err($e);
        return $c->refuse(500, "Cannot finish the upload: $e.");
    }
    $c->app->with_index(sub ($ix) { $ix->record_row($row, $store) });
    $c->res->headers->cache_control('no-store');
    return $c->render(json => { ok => \1, upload_id => $m->{upload_id}, %{ row_json($row) }, sha256 => $row->{sha256}, renamed => ($row->{name} ne $m->{name} ? \1 : \0), requested_name => $m->{name}, on_conflict => $mode });
}
# DELETE /uploads/<id>: the parts go now (a run-out upload too)
sub upload_cancel ($c) {
    my $m = $c->_upload(expired_ok => 1) or return;
    store($c)->upload_cancel($m);
    $c->res->headers->cache_control('no-store');
    return $c->render(json => { ok => \1, upload_id => $m->{upload_id} });
}

sub mkdir ($c) {
    my ($rel, $dir) = resolve($c, dir_param($c));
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

# ---- one item or several: the row's menu sends one path, the selection bar every ticked one --------
# the items an action is about: the `path`s (ids were turned into paths before this), or -- all=1 with folder=<rel>, the head
# box's third state -- every entry of that folder as the page lists it (dot names left out), whatever page it was ticked on
sub all_mode ($c) { return (($c->param('all') // '') eq '1' && defined $c->param('folder')) ? 1 : 0 }
sub paths_of ($c) {
    return @{ $c->every_param('path') } unless $c->all_mode;
    my ($rel, $row) = resolve($c, $c->param('folder'));
    return () unless $row && $row->{is_dir};
    return map { $_->{rel} } @{ list_rows($c, $row) };
}
# each path resolved to its row and acted on by $do->($row) (dying with a sentence when it cannot), so an item that fails --
# gone meanwhile, a name taken -- is reported and the rest proceed. Returns (\@done, \@failed): done [ { rel, name, dir, id } ],
# failed [ { rel, name, why, status } ] (status: what one path alone answers)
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
        push @failed, { rel => $row->{rel}, name => $row->{name}, why => lcfirst($e =~ s/\.$//r), status => ($e =~ /will not do/ ? 400 : $e =~ /^No such/ ? 404 : $e =~ /already|copied into itself/ ? 409 : 500) };
    }
    return (\@done, \@failed);
}
# the answer after acting on several: JSON for the page's script ({ ok, done, failed, notice, %more }), else the notice in
# the flash and back to the folder. ok: at least one item was done.
sub _many_done ($c, $back, $done, $failed, $said, %more) {
    my @shown = @$failed > 12 ? @$failed[0 .. 11] : @$failed;
    my $notice = join ' ', grep { length } $said, (@$failed ? 'Could not: ' . join(', ', map { (length $_->{name} ? $_->{name} : 'the top folder') . " ($_->{why})" } @shown) . (@$failed > @shown ? ' and ' . (@$failed - @shown) . ' more' : '') . '.' : ());
    # all of a folder: the page reloads, so the answer is the count, not thirty thousand paths
    return $c->render(json => { ok => (@$done ? \1 : \0), done => ($c->all_mode ? [] : [ map { $_->{rel} } @$done ]), count => scalar(@$done), failed => [ map { { path => $_->{rel}, why => $_->{why} } } @shown ], notice => $notice, %more }) if $c->wants_json;
    $c->flash((@$done ? 'notice' : 'error') => $notice);
    return $c->_back($back);
}
sub _one_failed ($c, $f) { return $f->{status} == 400 ? $c->bad : $f->{status} == 404 ? $c->missing : $c->refuse($f->{status}, ucfirst($f->{why}) . '.') }
sub _count ($n) { return $n == 1 ? '1 item' : "$n items" }
# where to come back to: the folder the form names (`back`: the one being looked at), else the first path's own
sub _back_folder ($c, $paths) {
    for my $cand ($c->param('back'), parent_rel($paths->[0] // '')) {
        next unless defined $cand;
        my ($rel, $row) = resolve($c, $cand);
        return $row->{rel} if $row && $row->{is_dir};
    }
    return '';
}
# to the trash (a row with deleted_at, still counted); the trash page deletes for good. One path answers as it always has
# (400, 404); several are each reported, and the trash's new count comes back for the badge
sub delete ($c) {
    my @paths = paths_of($c);
    return $c->bad unless @paths;
    my ($done, $failed) = _each($c, \@paths, sub ($row) { store($c)->trash($row) });
    return _one_failed($c, $failed->[0]) if @paths == 1 && @$failed;
    my $said = !@$done ? '' : (@$done == 1 ? ($done->[0]{dir} ? "Folder $done->[0]{name}" : $done->[0]{name}) : _count(scalar @$done)) . ' moved to the trash.';
    return $c->_many_done(_back_folder($c, \@paths), $done, $failed, $said, trashed => store($c)->count_trash(me($c)), ids => [ map { $_->{id} + 0 } @$done ]);
}
# the folder a move or a copy goes to: `to_id` (the folder's id; wins when both are given) or `to` (a path; '' or '/' is the top;
# `to_path` the same) -> its row, or undef with the refusal rendered. An empty `to` and no `to_id`: nothing to do -- for a move the
# answer it always gave (ok false, the words; the page's bar), for a copy a 400.
sub _target ($c, $verb, $paths) {
    my $tid = $c->param('to_id') // '';
    if (length $tid) {
        my $t = own_item($c, $tid);
        unless ($t && $t->{is_dir}) { $c->missing('folder'); return undef }
        return $t;
    }
    my $to = ($c->param('to') // $c->param('to_path') // '') =~ s/^\s+|\s+$//gr;
    if (!length $to) {                             # the box left empty (Enter in the bar's address box lands here): nothing happens
        my $say = "Say which folder to $verb to (/ is My Drive).";
        if ($verb eq 'copy') { $c->bad($say); return undef }
        if ($c->wants_json) { $c->render(json => { ok => \0, done => [], failed => [], notice => $say }); return undef }
        $c->flash(error => $say);
        $c->_back(_back_folder($c, $paths));
        return undef;
    }
    $to = '' if $to eq '/';
    my ($trel, $target) = resolve($c, $to);
    unless (defined $trel) { $c->bad('That folder will not do.'); return undef }
    unless ($target && $target->{is_dir}) { $c->missing('folder'); return undef }
    return $target;
}
# what a move or a copy made, as the answer's items: the row (row_json) with renamed (true when it took another name there) and,
# for a copy, source_id (the item it is a copy of)
sub _made_json ($row, $renamed, %o) { return { %{ row_json($row) }, renamed => ($renamed ? \1 : \0), (defined $o{source} ? (source_id => $o{source} + 0) : ()) } }
sub _on_conflict ($c) { my $v = lc($c->param('on_conflict') // 'fail'); return $v eq 'rename' ? 'rename' : $v eq 'fail' ? 'fail' : undef }

# into another folder (`to`: a path, or `to_id`), one item or several, each a row update. A name already there (unless
# on_conflict=rename: then it takes "name (2).ext"), a folder into itself, an item already there: said, the rest go. Links and
# grants name their rows and follow.
sub move ($c) {
    my @paths = paths_of($c);
    return $c->bad unless @paths;
    my $mode = _on_conflict($c) // return $c->bad('on_conflict is fail or rename.');
    my $target = $c->_target('move', \@paths) // return;
    my $trel = $target->{rel};
    my @made;
    my ($done, $failed) = _each($c, \@paths, sub ($row) {
        die "It is there already.\n" if ($row->{parent_id} // -1) == $target->{item_id};
        die "A folder cannot be moved into itself.\n" if $row->{is_dir} && store($c)->within($row, $target);
        my $name = $mode eq 'rename' ? store($c)->free_name($target, $row->{name}) : $row->{name};
        my $r = eval { store($c)->move($row, $target, name => $name) };
        if ($r) { push @made, _made_json($r, $name ne $row->{name}); return $r }
        my $e = $@ // '';
        die "A folder cannot be moved into itself.\n" if $e =~ /into itself/;
        die "There is already something called $row->{name} there.\n" if _exists_err($e);
        die 'Cannot move it: ' . ($e =~ s/\s+$//r) . "\n";
    });
    return _one_failed($c, $failed->[0]) if @paths == 1 && @$failed;
    my $said = @$done ? (@$done == 1 ? $done->[0]{name} : _count(scalar @$done)) . ' moved to ' . (length $trel ? $trel : 'the top folder') . '.' : '';
    return $c->_many_done(_back_folder($c, \@paths), $done, $failed, $said, ids => [ map { $_->{id} + 0 } @$done ], items => ($c->all_mode ? [] : \@made), to => $trel, to_id => $target->{item_id} + 0);
}

# a copy of each item (a folder whole) into another folder (`to` or `to_id`; the folder it is in is allowed: the copy takes the next
# free name). Everything asked for is weighed first -- the account's quota and the size one copy may have (max_copy_mb, max_copy_items)
# -- and nothing is copied when it does not fit. Each item is then copied on its own (Hearth::Drive::Store::copy: a new blob per
# file, re-encrypted under its own key, whole or not at all); one that cannot be is in failed with why, the rest go. The copies are
# fresh: no links, no grants, no locks; a file keeps its modified time.
sub copy ($c) {
    my @paths = paths_of($c);
    return $c->bad unless @paths;
    my $target = $c->_target('copy', \@paths) // return;
    my $trel = $target->{rel};
    my ($id, $store) = (me($c), store($c));
    my ($bytes, $files, $items) = (0, 0, 0);
    for my $p (@paths) {
        my (undef, $row) = resolve($c, $p);
        next unless $row && length $row->{rel};     # what will not do is said per item below
        my ($b, $f, $i) = $store->subtree_size($row);
        $bytes += $b; $files += $f; $items += $i;
    }
    my ($cap, $capn) = ($c->app->max_copy_mb, $c->app->max_copy_items);
    return $c->refuse(413, 'That is ' . size_text($bytes / 1048576) . ' in ' . Hearth::Drive::App::commas($files) . ($files == 1 ? ' file' : ' files') . ', more than one copy may hold (' . size_text($cap) . ', ' . Hearth::Drive::App::commas($capn) . ' items): copy the folders inside it one at a time.')
        if $bytes > $cap * 1048576 || $items > $capn;
    my ($limit, $used) = ($c->app->limit_bytes($id), $c->app->usage($id));
    return $c->refuse(507, 'The copy (' . size_text($bytes / 1048576) . ') would take you over your quota of ' . size_text($limit / 1048576) . ': ' . size_text(($limit > $used ? $limit - $used : 0) / 1048576) . ' left.')
        if $limit && $used + $bytes > $limit;
    my (@made, @new_ids);
    ($bytes, $files) = (0, 0);                     # from here: what was copied
    my ($done, $failed) = _each($c, \@paths, sub ($row) {
        die "The top folder cannot be copied: copy the folders inside it.\n" unless length $row->{rel};
        die "A folder cannot be copied into itself.\n" if $row->{is_dir} && $store->within($row, $target);
        my $name = $store->free_name($target, $row->{name});
        my ($b, $f) = $store->subtree_size($row);
        my $r = eval { $store->copy($row, $target, $name) };
        unless ($r) {
            my $e = $@ // '';
            die "A folder cannot be copied into itself.\n" if $e =~ /into itself/;
            die "There is already something called $name there.\n" if _exists_err($e);
            die 'Cannot copy it: ' . ($e =~ s/\s+$//r) . "\n";
        }
        push @made, _made_json($r, $name ne $row->{name}, source => $row->{item_id});
        push @new_ids, $r->{item_id} + 0;
        $bytes += $b; $files += $f;
        $c->app->with_index(sub ($ix) { $ix->record_row($r, $store) }) unless $r->{is_dir};     # a file's facts at once, as an upload's (a folder's: the nightly sweep)
        return $r;
    });
    return _one_failed($c, $failed->[0]) if @paths == 1 && @$failed;
    my $said = @$done ? (@$done == 1 ? $done->[0]{name} : _count(scalar @$done)) . ' copied to ' . (length $trel ? $trel : 'the top folder') . '.' : '';
    return $c->_many_done(_back_folder($c, \@paths), $done, $failed, $said, ids => \@new_ids, source_ids => [ map { $_->{id} + 0 } @$done ], items => \@made, to => $trel, to_id => $target->{item_id} + 0,
                          files => $files, bytes => $bytes);
}

# ---- the zip: the rows walked, the blobs streamed under the rows' names ------------------------------------------------------------
# the zip's entries for an item: a file, or a folder and everything live under it (dot names left out, as the page leaves them out)
sub zip_entries ($c, $row, $name) {
    my $store = store($c);
    return ({ path => $store->blob_path($row), name => encode('UTF-8', $name), size => $row->{size} // 0, mtime => $row->{mtime}, ($store->can('open_blob') ? (open => sub { $store->open_blob($row) }) : ()) }) unless $row->{is_dir};
    my @e = ({ name => encode('UTF-8', "$name/"), dir => 1, mtime => $row->{mtime} });
    push @e, zip_entries($c, $_, "$name/$_->{name}") for grep { !hidden($_->{name}) } @{ $store->children($row) };
    return @e;
}
# the ticked items as one zip, streamed as it is made (Hearth::Drive::Zip: pieces, never the whole), named after the folder and
# the day. Folders go in whole; a selection over max_zip_mb is refused with a word, an item that is not there any more stops
# it (nothing half sent); one file alone is simply the file.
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
    $c->res->headers->content_type('application/zip');
    $c->res->headers->content_disposition(Hearth::Drive::App::disposition('attachment', $name));
    $c->inactivity_timeout(600);                 # a big zip to a slow line
    # one piece per turn of the event loop: the next is made when the last has gone out, so memory stays flat
    my $step;
    $step = sub ($c, @) {                    # the drain callback gets the controller and more
        my $piece = eval { $z->next_chunk };
        if ($@) {                                # a file that will not read (a damaged blob): logged, and the zip cut off -- never a quiet wrong file
            $c->app->log->error('drive: the zip stopped: ' . ($@ =~ s/\s+$//r));
            undef $step;
            if (my $s = Mojo::IOLoop->stream($c->tx->connection // '')) { $s->close }
            return;
        }
        return $c->write_chunk($piece, $step) if defined $piece;
        undef $step;
        return $c->finish;
    };
    $c->on(finish => sub { undef $step });       # the browser went away, or the end: let go of the file under way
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
    return $c->bad('That name will not do.') && undef unless Hearth::Drive::Store::user_name_ok($name) || $name =~ /^\.[^\/\\\x00-\x1f\x7f]+$/;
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
    return $c->render(json => { ok => \1, id => $r->{item_id} + 0, name => $r->{name}, files => $files + 0, bytes => $bytes + 0 }) if $c->wants_json;
    $c->flash(notice => "$r->{name} deleted for good.");
    return $c->redirect_to('/trash');
}
sub trash_empty ($c) {
    my $store = store($c);
    my ($items, $files, $bytes) = (0, 0, 0);
    for my $r (@{ $store->children(me($c), trashed => 1) }) { my ($f, $b) = $store->destroy($r); $items++; $files += $f; $bytes += $b }
    return $c->render(json => { ok => \1, items => $items + 0, files => $files + 0, bytes => $bytes + 0 }) if $c->wants_json;
    $c->flash(notice => $items ? 'The trash is empty.' : 'The trash was empty already.');
    return $c->redirect_to('/trash');
}

# ---- sharing: by link, and with a person; a share or a grant names its row -----------------------------------------------------
sub share_url ($c, $token) { my $u = $c->req->url->to_abs; return ($u->scheme // 'https') . '://' . $u->host . "/s/$token" }
# what an item is shared as, for the row's panel and the API: { ok, people => [ person_json ], links => [ link_json ], summary,
# notice }; ok => 0 when the action changed nothing
# a link and a grant as one JSON row each -- the same rows wherever they are answered (the item's panel, /shares, the API's
# drive-share and drive-shares): the token and the address, the item's current path and id, when it expires (ISO 8601 UTC, null
# for never; `expires` the words the page shows), since when
sub link_json ($c, $l) {
    return { token => $l->{token}, url => ($l->{url} // $c->share_url($l->{token})), path => $l->{rel}, id => (defined $l->{item_id} ? $l->{item_id} + 0 : undef), kind => $l->{kind},
             expires => Hearth::Drive::App::link_expiry($l), expires_at => (defined $l->{expires_at} ? iso_time($l->{expires_at}) : undef), expired => ($l->{expired} ? \1 : \0),
             downloads => ($l->{downloads} // 0) + 0, since => Hearth::App::stamp($l->{created_at}), created_at => iso_time($l->{created_at}) };
}
sub person_json ($g) {
    return { grant_id => $g->{grant_id} + 0, path => $g->{rel}, id => (defined $g->{item_id} ? $g->{item_id} + 0 : undef), kind => $g->{kind}, address => $g->{address},
             since => Hearth::App::stamp($g->{created_at}), created_at => iso_time($g->{created_at}) };
}
sub share_payload ($c, $rel, $notice = undef, $ok = 1, $links = undef, $people = undef) {
    $links //= $c->links_by_rel->{$rel} // [];
    $people //= $c->people_by_rel->{$rel} // [];
    return { ok => ($ok ? \1 : \0), summary => Hearth::Drive::App::share_summary($links, $people), (defined $notice ? (notice => $notice) : ()),
             people => [ map { person_json($_) } @$people ], links => [ map { $c->link_json($_) } @$links ] };
}
# an address as a person: the active account it belongs to (its own address, or an alias of its that is
# not paused), with the address as given (trimmed, lower-cased) -- or undef, and nothing about why
sub account_by_address ($c, $address) {
    my $addr = lc(($address // '') =~ s/^\s+|\s+$//gr);
    return undef unless $addr =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    my $ids = $c->app->identity;
    my $a = eval { $ids->find($addr) };
    if (!$a) { my $l = eval { $ids->find_alias($addr) }; $a = $l && $l->{enabled} ? eval { $ids->find($l->{email}) } : undef }
    return $a && $a->{status} eq 'active' ? { %$a, address => $addr } : undef;
}
# where a share action returns to: the folder named by `back` when it is one of the account's, else the links page
sub _back_to ($c) {
    if (defined(my $b = $c->param('back'))) {
        my ($rel, $row) = resolve($c, $b);
        return $c->_back($row->{rel}) if $row && $row->{is_dir};
    }
    return $c->redirect_to('/shares');
}
# the sharing panel of one item as a page (what the row's Shared link and its menu go to without scripts), and as JSON
# (share_payload) for the page's one popup, filled when it opens. Below the panel: the item's own rename, move and trash.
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
    $bdir = store($c)->item($row->{parent_id}) unless $bdir && $bdir->{is_dir};      # the item's own folder otherwise
    $brel = $bdir->{rel};
    frame($c, $brel);
    $c->stash(rel => $brel, crumbs => crumb_rows($c, $bdir), item => $rel, item_id => $row->{item_id}, name => $row->{name}, is_dir => $row->{is_dir}, view => ($row->{is_dir} ? undef : Hearth::Drive::App::viewable($row->{name})),
              back => $brel, back_href => (length $brel ? "/f/$bdir->{item_id}" : '/'), links => $links->{$rel} // [], people => $people->{$rel} // [], q => '');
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
# everything the account shares: with whom (people) and by link
sub shares ($c) {
    my @links = $c->app->schema_ok ? @{ store($c)->shares_of(me($c)) } : ();
    $_->{url} = $c->share_url($_->{token}) for @links;
    my @people = $c->app->schema_ok ? @{ store($c)->grants_of(me($c)) } : ();
    if ($c->wants_json) {
        $c->res->headers->cache_control('no-store');
        return $c->render(json => { links => [ map { $c->link_json($_) } @links ], people => [ map { person_json($_) } @people ] });
    }
    frame($c, undef);
    $c->stash(links => \@links, people => \@people, new => $c->flash('new'), name => 'Sharing');
    return $c->render('shares');
}
sub share_revoke ($c) {
    my $token = $c->param('token') // '';
    return $c->bad('That link will not do.') unless $token =~ /^[A-Za-z0-9_-]{22,128}$/;
    my $n = $c->app->schema_ok ? store($c)->revoke_share($token, me($c)) : 0;
    my $notice = $n ? 'The link is gone; it will not work any more.' : 'That link was not yours or was gone already.';
    if ($c->wants_json) { my ($rel) = resolve($c, $c->param('path')); return $c->render(json => $c->share_payload($rel // '', $notice, $n)) }
    $c->flash($n ? 'notice' : 'error', $notice);
    return $c->_back_to;
}
# share with a person: the address names an account (its own or an alias); an unknown address, a paused
# alias or an account that is not active all get the same answer, so nothing about anyone is given away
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
# the same person for every ticked item (the selection bar): one answer about the address -- the same one
# whatever is wrong with it -- then each item on its own. What was shared with them already is no failure.
# JSON carries each item's people and links (items: { rel => { summary, people, links } }) for its row's panel.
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
                          items => { map { $_->{rel} => { %{ $c->share_payload($_->{rel}, undef, 1, $links->{ $_->{rel} } // [], $people->{ $_->{rel} } // []) }, id => $_->{id} + 0 } } ($c->all_mode ? () : @$done) });
}
sub grant_revoke ($c) {
    my $gid = $c->param('grant_id') // '';
    return $c->bad('That grant will not do.') unless $gid =~ /^\d{1,18}$/;
    my $g = $c->app->schema_ok ? store($c)->grant($gid) : undef;
    my $n = $g && $g->{account_id} == me($c) ? store($c)->revoke_grant($gid, me($c)) : 0;
    my $notice = $n ? "$g->{address} no longer sees " . ($g->{rel} =~ s{.*/}{}r) . '.' : 'That was not yours or was gone already.';
    if ($c->wants_json) { my ($rel) = resolve($c, $c->param('path')); return $c->render(json => $c->share_payload($rel // '', $notice, $n)) }
    $c->flash($n ? 'notice' : 'error', $notice);
    return $c->_back_to;
}

# ---- what others shared with me: the list, and each one served read-only out of its owner's rows -----------------------------
# a grant names its row and is there while the row lives; one made by path (before the owner's conversion) and never matched
# resolves by path. An owner whose folder is not converted shows as gone (its rows are not the truth yet).
sub shared_list ($c) {
    my $list = $c->grants_for_me;
    my $store = store($c);
    for my $g (@$list) {
        my $row = $c->app->converted($g->{account_id}) ? (defined $g->{item_id} ? $store->item($g->{item_id}) : undef) // $store->resolve($g->{account_id}, $g->{rel}) : undef;
        $g->{gone} = ($row && Hearth::Drive::Store::is_live($row) && $row->{account_id} == $g->{account_id}) ? 0 : 1;
        $g->{rel} = $row->{rel} if $row && !$g->{gone};
        $g->{name} = $g->{rel} =~ s{.*/}{}r;
        $g->{type} = Hearth::Drive::App::type_word($g->{name}, $g->{kind} eq 'folder');
    }
    if ($c->wants_json) {
        $c->res->headers->cache_control('no-store');
        return $c->render(json => { items => [ map { { grant_id => $_->{grant_id} + 0, id => (defined $_->{item_id} ? $_->{item_id} + 0 : undef), name => $_->{name}, path => $_->{rel}, kind => $_->{kind}, is_dir => ($_->{kind} eq 'folder' ? \1 : \0), owner => $_->{owner}, since => Hearth::App::stamp($_->{created_at}), gone => ($_->{gone} ? \1 : \0), url => "/shared/$_->{grant_id}" } } @$list ], total => scalar @$list });
    }
    frame($c, undef);
    $c->stash(items => $list, name => 'Shared with me');
    return $c->render('shared_list');
}
sub not_shared ($c) {
    frame($c, undef);
    return $c->render('not_shared', status => 404, name => 'Shared with me');   # the sidenav keeps Shared with me marked
}
sub shared_item ($c) {
    my $g = $c->app->schema_ok ? eval { store($c)->grant($c->stash('gid')) } : undef;
    return $c->not_shared unless $g && $g->{grantee_id} == me($c);
    return $c->_serve_shared($g, "/shared/$g->{grant_id}", gone => sub { $c->not_shared }, grant => $g);
}

# PUBLIC: what a link shows. Nothing here reads the session or the identity headers: the token is looked up, the owner
# comes from the row, and every path is confined to the shared file or folder (rows are walked from it, never from the top).
sub gone ($c) {
    $c->res->headers->header('X-Robots-Tag' => 'noindex, nofollow');
    return $c->render('gone', status => 404, token => '');
}
sub shared ($c) {
    $c->res->headers->header('X-Robots-Tag' => 'noindex, nofollow');
    my $token = $c->stash('token');
    my $s = $c->app->schema_ok ? eval { store($c)->share($token) } : undef;
    return $c->gone unless $s;
    # the owner's account is limited or banned (docs/invites.md): the link is paused, not gone
    return $c->render('paused', status => 403) if $c->app->link_paused($s->{account_id});
    return $c->_serve_shared($s, "/s/$token", gone => sub { $c->gone }, count => sub { store($c)->count_download($token) }, token => $token);
}
# a shared thing (a link's or a grant's row: account_id, rel, item_id, kind) under <base> in the URL: a file is sent; a
# folder lists, and <rel> (the request's) goes inside it by walking rows from it -- never anywhere else, whatever the path
# says. gone => what to answer when there is nothing to show; count => called for every file sent (links count)
sub _serve_shared ($c, $s, $base, %o) {
    return $c->not_converted($s->{account_id}) unless $c->app->converted($s->{account_id});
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
    # what is under the shared folder is addressed by id (<base>/<id>: the listing's links): the row must be the owner's, live,
    # and under the shared folder -- the parent chain is walked to prove it, a bare id proves nothing. A bare number that is no
    # such row, and any other path, is walked by name from the shared folder (the older form, still answered). Nothing outside
    # the share is reachable either way: a 404 is all it gets.
    my $row;
    if (defined(my $id = as_id($sub))) {
        my $r = $store->item($id);
        $row = $r if $r && $r->{account_id} == $s->{account_id} && Hearth::Drive::Store::is_live($r) && $store->within($top, $r);
    }
    unless ($row) {
        $row = $top;
        my $parts = Hearth::Drive::Store::path_parts($sub) // return $gone->();
        for my $n (@$parts) { $row = $store->child($row, $n) or return $gone->() }
    }
    if (!$row->{is_dir}) { $o{count}->() if $o{count}; return send_row($c, $row, $c->param('inline')) }
    my $chain = _chain($store, $top, $row);
    my $inside = join '/', map { $_->{name} } @$chain;
    my $all = list_rows($c, $row, all => show_all($c));
    $_->{rel} = length $inside ? "$inside/$_->{name}" : $_->{name} for @$all;     # rel inside the share
    return $c->render(json => list_json($all, viewable => $c->param('viewable'))) if $c->param('list');     # the quick view's list
    my $pg = Hearth::Drive::App::page_window(scalar @$all, scalar $c->param('from'), $c->app->page_rows, ($c->param('show') // '') eq 'all');
    my $items = [ @$all[ $pg->{from} .. $pg->{end} - 1 ] ];
    $_->{href} = "$base/$_->{id}" for @$items;                                     # every file and sub-folder by its id: no name in a URL
    my $here = $row->{item_id} == $top->{item_id} ? $base : "$base/$row->{item_id}";
    my $crumbs = [ map { { name => $_->{name}, href => "$base/$_->{item_id}" } } @$chain ];
    frame($c, undef) if $o{grant};     # the grantee's own page around it (the public page has none)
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

# how to mount the folder: the webdav feature's address (docs/webdav.md) when the feature runs here; without it the page
# says the share is not on and what turns it on
sub sync ($c) {
    my $url = $c->req->url->to_abs;
    frame($c, undef);
    my $webdav = $c->app->on('webdav') ? 1 : 0;
    my ($label) = split /\./, $c->app->base_domain;      # the mount point's name on a Linux box: /mnt/<the realm's first label>
    $c->stash(dav => ($url->scheme // 'https') . '://webdav.' . $c->app->base_domain . '/', webdav => $webdav, email => $c->current->{email}, mount => '/mnt/' . ($label // 'drive'), name => 'Sync to a device');
    return $c->render('sync');
}

1;

package Hearth::Drive::App;   # the templates below belong to the app class, not the controller

__DATA__

@@ _css.html.ep
<script>document.documentElement.classList.add('js')</script>
<style>
/* Drive-only rules. The look is theme.css's (docs/theme.md): the side nav and its tree, the popovers, the
   file icons, the badge, the sticky table head, the column helpers .hide-md/.only-md. What is here is the
   layout of a file manager and the states only the drive has -- a drop target, an upload under way, the
   Shared column -- written on the theme's variables so a skin's palette carries through. */
/* the quota, at the foot of the side nav */
.storage { padding: var(--space-3); }
.storage__label { font-size: var(--app-xs); text-transform: uppercase; letter-spacing: var(--tracking-wider); color: var(--text-muted); margin-bottom: var(--space-2); }
.storage__text { font-size: var(--app-sm); color: var(--text-secondary); margin-top: var(--space-2); }
/* the page: search on top, the folder's name and actions, the listing */
.drive-main { display: flex; flex-direction: column; gap: var(--space-4); }
.drive-top { display: flex; align-items: center; gap: var(--space-3); }
.drive-search { flex: 1 1 auto; display: flex; gap: var(--space-2); max-width: 640px; }
.drive-search .form-input { flex: 1 1 auto; min-height: 40px; }
.drive-head { display: flex; align-items: center; gap: var(--space-3); flex-wrap: wrap; }
.drive-head h1 { flex: 1 1 auto; min-width: 0; overflow-wrap: anywhere; }
.drive-actions { display: flex; gap: var(--space-2); flex-wrap: wrap; align-items: center; }
.drive-actions form { display: flex; gap: var(--space-2); align-items: center; flex-wrap: wrap; }
/* the upload: a file input and a button without scripts; with them, one button opening the picker, and a bar */
.upload__input { max-width: 240px; font-size: var(--app-sm); }
.upload__pick { display: none; }
.js .upload__pick { display: inline-flex; }
.js .upload__input, .js .upload__go, .upload__dirinput { position: absolute; width: 1px; height: 1px; opacity: 0; overflow: hidden; pointer-events: none; }
.upload__pickdir[hidden] { display: none; }
.upload__progress { width: 100%; }
.upload__progress[hidden] { display: none; }
/* the listing's columns: n name, s size, sh shared, m when, t type, f from, a actions */
.files { width: 100%; }
.files td { vertical-align: middle; }
.files td.n .name { display: inline-flex; align-items: center; gap: var(--space-2); max-width: 100%; color: var(--text-primary); overflow-wrap: anywhere; }
.files td.n a.name:hover { color: var(--silver-bright); }
.files .path { font-size: var(--app-xs); color: var(--text-muted); margin-top: 2px; padding-left: calc(18px + var(--space-2)); }
.files td.s, .files td.m, .files td.t, .files td.f { white-space: nowrap; color: var(--text-secondary); }
.files td.a { text-align: right; white-space: nowrap; }
.files td.sh { white-space: nowrap; }
/* the Shared column: the summary is the row's word on it, the panel the people and the links */
details.share .pop__panel { min-width: 340px; }   /* the link field with its Copy and Revoke needs more room than the theme's 300px panel */
.share__sum { color: var(--text-secondary); }
a.share__sum { text-decoration: none; cursor: pointer; }
a.share__sum:hover { color: var(--silver-bright); }
.share__sum[hidden], details.pop[hidden], .rowmenu [hidden], .if-file[hidden], .if-dir[hidden] { display: none !important; }
/* the row menu's button is three dots drawn by the page (no icon in every row); the page's one menu uses the same */
.rowact::before { content: "\22EE"; font-size: 18px; line-height: 1; }
.drive-count { margin-left: var(--space-3); font-size: var(--app-sm); font-weight: normal; color: var(--text-muted); white-space: nowrap; }
/* the pager above and below a paged listing */
.pager { display: flex; align-items: center; gap: var(--space-2); flex-wrap: wrap; }
.pager__range { color: var(--text-secondary); margin-right: var(--space-2); }
.pager .is-disabled { opacity: 0.45; pointer-events: none; }
.pager__all { margin-left: var(--space-2); }
.selbar__allrow { flex: 1 0 100%; font-size: var(--app-sm); color: var(--text-secondary); }
.js .selbar__allrow { display: none; }
.share-page { display: flex; flex-direction: column; gap: var(--space-2); max-width: 520px; }
.share__sum.is-shared { color: var(--silver-medium); text-decoration: underline dotted; }
.share__label { font-size: var(--app-xs); text-transform: uppercase; letter-spacing: var(--tracking-wider); color: var(--text-muted); margin-top: var(--space-1); }
.share__people, .share__links { display: flex; flex-direction: column; gap: var(--space-2); }
.share__people:empty, .share__links:empty { display: none; }
.share__person { display: grid; grid-template-columns: minmax(0, 1fr) auto; column-gap: var(--space-2); align-items: center; }
.share__person .who { min-width: 0; overflow-wrap: anywhere; color: var(--text-primary); }
.share__person .since { grid-column: 1; font-size: var(--app-xs); color: var(--text-muted); }
.share__person form { grid-column: 2; grid-row: 1 / span 2; }
.share__link { display: flex; gap: var(--space-2); align-items: center; flex-wrap: wrap; }
.share__link .form-input { font-family: var(--font-mono); font-size: var(--app-xs); }
.share__meta { font-size: var(--app-xs); color: var(--text-muted); }
.files td.sh .share__sum { display: inline-block; max-width: 26em; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; vertical-align: bottom; }
.shared-by { color: var(--text-muted); font-size: var(--app-sm); margin-top: calc(-1 * var(--space-2)); }
.files td.gone { color: var(--text-muted); }
html:not(.js) .copy { display: none; }   /* a Copy button is nothing without a script */
/* the selection: a checkbox per row (form=sel: the bar's form) and the bar above the table. Without scripts the bar is
   always there (the one way to post what is ticked); with them it shows once something is ticked, with the count */
.files th.col-sel, .files td.c { width: 2em; padding-right: 0; }
.files td.c input, .files th.col-sel input { accent-color: var(--silver-bright); width: 16px; height: 16px; margin: 0; vertical-align: middle; cursor: pointer; }
.files tbody tr:has(.sel:checked) td { background: rgba(192,192,192,0.07); }   /* a ticked row, no script needed */
.selbar { display: flex; align-items: center; gap: var(--space-2); flex-wrap: wrap; padding: var(--space-2) var(--space-3); border: 1px solid var(--border-strong); border-radius: var(--radius-md); background: var(--surface-raised); }
.js .selbar:not(.is-on) { visibility: hidden; }   /* the bar keeps its place while nothing is ticked: appearing on the first click moved the rows, and the second click of a double click landed on the next row */
html:not(.js) .sel-all { display: none; }   /* select-all is nothing without a script */
.selbar__count { flex: 1 1 auto; font-weight: 600; color: var(--text-primary); }
.selbar__field { display: flex; gap: var(--space-2); align-items: center; flex-wrap: wrap; }
.selbar__field .form-input { min-width: 0; flex: 1 1 10em; width: auto; }
.drive-foot { font-size: var(--app-sm); color: var(--text-muted); }
.dav { background: var(--black-secondary); border: 1px solid var(--border); border-radius: var(--radius-md); padding: var(--space-4); white-space: pre-wrap; }
.sync-list { padding-left: var(--space-6); display: flex; flex-direction: column; gap: var(--space-2); }
.shares tr.new td { background: rgba(92,158,124,0.08); }   /* the link just made */
.actions { display: flex; gap: var(--space-2); flex-wrap: nowrap; justify-content: flex-end; }
.actions form { display: inline; }
@media (max-width: 860px) {
  .btn { min-height: 40px; }   /* a thumb-sized target on every narrow screen; the theme grows them for a coarse pointer only */
  /* the listing in fixed columns: the name takes half, the hidden ones (.hide-md) give their room to the rest */
  .files { table-layout: fixed; }
  .files th.col-sel { width: 9%; } .files th.col-name { width: 43%; } .files th.col-size { width: 18%; } .files th.col-shared { width: 18%; } .files th.col-act { width: 12%; }
  .files td.c input, .files th.col-sel input { width: 20px; height: 20px; }   /* a thumb-sized box */
  .files.trash th.col-name { width: 42%; } .files.trash th.col-size { width: 18%; } .files.trash th.col-act { width: 40%; }
  .files th, .files td { padding: var(--space-2) var(--space-1); }
  .files td.sh { white-space: normal; }
  .files td.sh > details { display: block; max-width: 100%; }
  .files td.sh > details > summary { display: flex; align-items: center; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-height: 40px; }
  .files td.sh .share__sum { max-width: 100%; }
  .files td.a { white-space: normal; }
  .actions { flex-direction: column; align-items: stretch; }
}
</style>

@@ _js.html.ep
<script>
(function () {
  'use strict';
  var main = document.querySelector('.drive-main');
  if (!main) return;
  var CHEV = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6"/></svg>';
  var FOLDER = document.querySelector('.tree__root .icon') ? document.querySelector('.tree__root .icon').outerHTML : '';
  /* a folder is addressed by its id (/f/<id>; the top is /): t = { rel, id } -- rel for the requests that name a folder (dir=), id for the address */
  function folderUrl(t) { return t && t.rel ? '/f/' + t.id : '/'; }
  function here() { return { rel: main.dataset.dir || '', id: main.dataset.dirId || '' }; }   /* the folder being looked at */
  function node(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function toast(msg, kind) { if (window.HearthShell) HearthShell.toast(msg, kind); }

  /* --- the tree: an arrow fetches the folder's sub-folders once, then shows and hides them --- */
  function item(f) {
    var li = node('li'), row = node('div', 'tree__row'); row.dataset.rel = f.rel; row.dataset.id = f.id;
    var t;
    if (f.children) { t = node('a', 'tree__toggle'); t.href = folderUrl(f); t.dataset.children = '1'; t.setAttribute('aria-expanded', 'false'); t.setAttribute('aria-label', 'Expand ' + f.name); t.innerHTML = CHEV; }
    else t = node('span', 'tree__toggle is-leaf');
    var a = node('a', 'tree__name'); a.href = folderUrl(f); a.innerHTML = FOLDER; a.appendChild(node('span', null, f.name));
    row.appendChild(t); row.appendChild(a); li.appendChild(row);
    return li;
  }
  function list(folders) { var ul = node('ul', 'tree__list'); folders.forEach(function (f) { ul.appendChild(item(f)); }); return ul; }
  function childList(li) { for (var i = 0; i < li.children.length; i++) if (li.children[i].tagName === 'UL') return li.children[i]; return null; }
  document.addEventListener('click', function (e) {
    var t = e.target.closest('.tree--lazy .tree__toggle[data-children]');
    if (!t) return;
    e.preventDefault();
    var li = t.closest('li'), ul = childList(li), name = li.querySelector('.tree__name span').textContent;
    function setOpen(open) { t.setAttribute('aria-expanded', open ? 'true' : 'false'); t.setAttribute('aria-label', (open ? 'Collapse ' : 'Expand ') + name); }
    if (ul) { ul.hidden = !ul.hidden; setOpen(!ul.hidden); return; }
    t.setAttribute('aria-busy', 'true');
    fetch('/api/tree?id=' + encodeURIComponent(li.querySelector('.tree__row').dataset.id), { headers: { Accept: 'application/json' }, credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (d) { li.appendChild(list(d.folders)); setOpen(true); t.removeAttribute('aria-busy'); })
      .catch(function () { location.href = t.href; });
  });

  /* --- uploads: the file picker sends at once; files dropped on the page go to this folder, on a folder in
     the tree to that one. A dropped (or picked) folder is walked and its files sent with their paths inside
     it, in requests of at most the biggest single upload each; the server makes the folders. --- */
  var MAX_MB = parseInt(main.dataset.maxMb, 10) || 2048, BATCH_FILES = 200;
  var bar = document.querySelector('.upload__progress'), fill = bar ? bar.querySelector('.progress__bar') : null;
  try { var said = sessionStorage.getItem('hearth-drive-notice'); if (said) { sessionStorage.removeItem('hearth-drive-notice'); toast(said, /^0 files/.test(said) ? 'error' : 'ok'); } } catch (e) { /* no storage: no notice */ }
  function post(fd, before, total) {   /* one request; resolves with the JSON answer, rejects with a message */
    return new Promise(function (resolve, reject) {
      var xhr = new XMLHttpRequest();
      xhr.open('POST', '/upload');
      xhr.setRequestHeader('Accept', 'application/json');
      xhr.upload.onprogress = function (ev) { if (fill && ev.lengthComputable && total) fill.style.width = Math.min(100, Math.round((before + ev.loaded) * 100 / total)) + '%'; };
      xhr.onload = function () {
        if (xhr.status === 200) { try { resolve(JSON.parse(xhr.responseText)); } catch (e) { resolve({}); } return; }
        var msg = (xhr.responseText || '').trim();
        reject(xhr.status >= 400 && msg && msg.length < 300 && msg[0] !== '<' && msg[0] !== '{' ? msg : '');
      };
      xhr.onerror = function () { reject('The upload did not go through. Try again.'); };
      xhr.send(fd);
    });
  }
  function upload(files, dir) {   /* plain files: one request, the server's notice waits for the folder; dir = { rel, id } */
    if (!files || !files.length) return;
    var fd = new FormData(); fd.append('dir', dir.rel);
    var total = 0;
    for (var i = 0; i < files.length; i++) { fd.append('file', files[i], files[i].name); total += files[i].size; }
    if (bar) { bar.hidden = false; fill.style.width = '0%'; }
    toast(files.length === 1 ? 'Uploading ' + files[0].name : 'Uploading ' + files.length + ' files');
    post(fd, 0, total).then(function () { location.href = folderUrl(dir); }, function (msg) { if (bar) bar.hidden = true; if (msg) toast(msg, 'error'); else location.href = folderUrl(dir); });
  }
  function plural(n, w) { return n + ' ' + w + (n === 1 ? '' : 's'); }
  function uploadTree(tree, dir) {   /* tree = { files: [{ file, path }], folders: [path], hidden: n }; dir = { rel, id } */
    var files = tree.files.filter(function (f) { return f.file.size <= MAX_MB * 1048576; });
    var tooBig = tree.files.length - files.length, total = 0;
    files.forEach(function (f) { total += f.file.size; });
    if (!files.length && !tree.folders.length) { toast(tooBig ? plural(tooBig, 'file') + ' bigger than ' + MAX_MB + ' MB: not uploaded.' : 'Nothing to upload in that folder.', 'error'); return; }
    var batches = [], cur = null, curBytes = 0;
    files.forEach(function (f) {
      if (!cur || cur.length >= BATCH_FILES || curBytes + f.file.size > MAX_MB * 1048576) { cur = []; curBytes = 0; batches.push(cur); }
      cur.push(f); curBytes += f.file.size;
    });
    if (!batches.length) batches.push([]);
    if (bar) { bar.hidden = false; fill.style.width = '0%'; }
    toast('Uploading ' + plural(files.length, 'file') + (tree.folders.length ? ' in ' + plural(tree.folders.length, 'folder') : ''));
    var sum = { uploaded: 0, folders: 0, skipped: [] }, sent = 0;
    var chain = Promise.resolve();
    batches.forEach(function (b, i) {
      chain = chain.then(function () {
        var fd = new FormData(); fd.append('dir', dir.rel); fd.append('tree', '1');
        if (i === 0) tree.folders.forEach(function (p) { fd.append('folder', p); });
        var bytes = 0;
        b.forEach(function (f) { fd.append('file', f.file, f.path); bytes += f.file.size; });
        return post(fd, sent, total).then(function (d) {
          sent += bytes;
          sum.uploaded += d.uploaded || 0; sum.folders += d.folders || 0; if (d.skipped) sum.skipped = sum.skipped.concat(d.skipped);
        });
      });
    });
    chain.then(function () {
      var parts = [plural(sum.uploaded, 'file') + ' uploaded.'];
      if (sum.folders) parts.push(plural(sum.folders, 'folder') + ' created.');
      if (tooBig) sum.skipped.push(plural(tooBig, 'file') + ' bigger than ' + MAX_MB + ' MB');
      if (tree.hidden) sum.skipped.push(plural(tree.hidden, 'hidden item'));
      if (sum.skipped.length) parts.push('Skipped: ' + sum.skipped.slice(0, 12).join(', ') + (sum.skipped.length > 12 ? ' and ' + (sum.skipped.length - 12) + ' more' : ''));
      try { sessionStorage.setItem('hearth-drive-notice', parts.join(' ')); } catch (e) { /* the folder will show what arrived */ }
      location.href = folderUrl(dir);
    }, function (msg) {
      if (bar) bar.hidden = true;
      var so_far = sum.uploaded ? ' ' + plural(sum.uploaded, 'file') + ' arrived before that; the folder shows them.' : '';
      toast((msg || 'The upload stopped part way.') + so_far, 'error');
    });
  }
  /* the dropped items as a tree: entries are read in the drop handler itself (they are gone after it) */
  function entriesOf(dt) {
    var out = [];
    if (!dt.items || !dt.items.length || !dt.items[0].webkitGetAsEntry) return null;
    for (var i = 0; i < dt.items.length; i++) { var e = dt.items[i].kind === 'file' ? dt.items[i].webkitGetAsEntry() : null; if (e) out.push(e); }
    return out;
  }
  function walk(entries) {
    var tree = { files: [], folders: [], hidden: 0 };
    function readAll(reader) {   /* readEntries gives at most 100 at a time */
      return new Promise(function (resolve) {
        var all = [];
        (function more() { reader.readEntries(function (ents) { if (!ents.length) { resolve(all); return; } all.push.apply(all, ents); more(); }, function () { resolve(all); }); })();
      });
    }
    function one(entry, prefix) {
      if (entry.name.charAt(0) === '.') { tree.hidden++; return Promise.resolve(); }
      if (entry.isFile) return new Promise(function (resolve) { entry.file(function (f) { tree.files.push({ file: f, path: prefix + entry.name }); resolve(); }, function () { resolve(); }); });
      if (!entry.isDirectory) return Promise.resolve();
      var path = prefix + entry.name;
      tree.folders.push(path);
      return readAll(entry.createReader()).then(function (ents) {
        return ents.reduce(function (p, e) { return p.then(function () { return one(e, path + '/'); }); }, Promise.resolve());
      });
    }
    return entries.reduce(function (p, e) { return p.then(function () { return one(e, ''); }); }, Promise.resolve()).then(function () { return tree; });
  }
  var form = document.querySelector('form.upload');
  if (form) {
    var input = form.querySelector('.upload__input'), pick = form.querySelector('.upload__pick');
    if (pick) pick.addEventListener('click', function () { input.click(); });
    input.addEventListener('change', function () { if (input.files.length) upload(input.files, here()); });
    var dirInput = document.querySelector('.upload__dirinput'), pickDir = document.querySelector('.upload__pickdir');
    if (dirInput && pickDir && 'webkitdirectory' in dirInput) {
      pickDir.hidden = false;
      pickDir.addEventListener('click', function () { dirInput.click(); });
      dirInput.addEventListener('change', function () {   /* the picker gives files with their path inside the chosen folder; no empty folders */
        var tree = { files: [], folders: [], hidden: 0 }, seen = {};
        for (var i = 0; i < dirInput.files.length; i++) {
          var f = dirInput.files[i], path = f.webkitRelativePath || f.name, parts = path.split('/');
          if (parts.some(function (p) { return p.charAt(0) === '.'; })) { tree.hidden++; continue; }
          for (var k = 1; k < parts.length; k++) { var d = parts.slice(0, k).join('/'); if (!seen[d]) { seen[d] = 1; tree.folders.push(d); } }
          tree.files.push({ file: f, path: path });
        }
        dirInput.value = '';
        uploadTree(tree, here());
      });
    }
  }
  function dropTarget(e) {
    var t = e.target.closest('.tree--lazy .tree__row, .tree__root');
    if (t) return t;
    return e.target.closest('.drive-main') && main.dataset.dir !== undefined ? main : null;
  }
  function clearDrop(except) { document.querySelectorAll('.is-drop').forEach(function (x) { if (x !== except) x.classList.remove('is-drop'); }); }
  function hasFiles(e) { return e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types, 'Files') >= 0; }
  ['dragenter', 'dragover'].forEach(function (ev) {
    document.addEventListener(ev, function (e) {
      if (!hasFiles(e)) return;
      var t = dropTarget(e);
      if (!t) { clearDrop(null); return; }
      e.preventDefault(); e.dataTransfer.dropEffect = 'copy';
      clearDrop(t); t.classList.add('is-drop');
    });
  });
  document.addEventListener('dragleave', function (e) { if (!e.relatedTarget || !document.documentElement.contains(e.relatedTarget)) clearDrop(null); });
  document.addEventListener('drop', function (e) {
    var t = dropTarget(e);
    clearDrop(null);
    if (!hasFiles(e)) return;
    e.preventDefault();
    if (!t) return;
    var dir = t === main ? here() : { rel: t.dataset.rel || '', id: t.dataset.id || '' };
    var entries = entriesOf(e.dataTransfer);
    if (entries === null) { if (e.dataTransfer.files.length) upload(e.dataTransfer.files, dir); return; }   /* no entry API: files only, as before */
    if (!entries.length) return;
    var plain = entries.every(function (en) { return en.isFile; });
    if (plain && e.dataTransfer.files.length === entries.length) { upload(e.dataTransfer.files, dir); return; }
    walk(entries).then(function (tree) { uploadTree(tree, dir); }, function () { toast('Could not read what was dropped.', 'error'); });
  });

  /* --- the Shared column: share with a person, make and revoke links, all in the row, no page load --- */
  function copyText(s, btn) {
    var done = function () { btn.textContent = 'Copied'; setTimeout(function () { btn.textContent = 'Copy'; }, 1500); };
    if (navigator.clipboard) navigator.clipboard.writeText(s).then(done, function () { toast('Could not copy; select the address and copy it.', 'error'); });
    else { var inp = btn.previousElementSibling; if (inp && inp.select) { inp.select(); try { document.execCommand('copy'); done(); } catch (x) {} } }
  }
  document.addEventListener('click', function (e) {
    var b = e.target.closest('.copy');
    if (b) { e.preventDefault(); copyText(b.dataset.copy, b); }
  });
  function hidden(name, value) { var h = node('input'); h.type = 'hidden'; h.name = name; h.value = value; return h; }
  function renderShare(panel, d) {
    var sum = panel.querySelector('.share__sum'), box = panel.querySelector('.share__links'), ppl = panel.querySelector('.share__people');
    sum.textContent = d.summary; sum.classList.toggle('is-shared', d.links.length > 0 || d.people.length > 0);
    if (panel._link) { panel._link.textContent = d.summary; panel._link.classList.toggle('is-shared', d.links.length > 0 || d.people.length > 0); }   /* the row's own link, hidden while the popup sits there */
    ppl.textContent = '';
    d.people.forEach(function (p) {
      var row = node('div', 'share__person');
      row.appendChild(node('span', 'who', p.address)); row.appendChild(node('span', 'since', 'since ' + p.since));
      var f = node('form'); f.method = 'post'; f.action = '/grants/revoke';
      f.appendChild(hidden('grant_id', p.grant_id)); f.appendChild(hidden('id', panel.dataset.id)); f.appendChild(hidden('back', panel.dataset.back));
      var rm = node('button', 'btn btn-sm btn-danger', 'Remove'); rm.type = 'submit'; f.appendChild(rm);
      row.appendChild(f);
      ppl.appendChild(row);
    });
    box.textContent = '';
    d.links.forEach(function (l) {
      var row = node('div', 'share__link');
      var inp = node('input', 'form-input'); inp.type = 'url'; inp.readOnly = true; inp.value = l.url; inp.setAttribute('aria-label', 'Link address'); inp.addEventListener('focus', function () { inp.select(); });
      var copy = node('button', 'btn btn-sm copy', 'Copy'); copy.type = 'button'; copy.dataset.copy = l.url;
      var f = node('form'); f.method = 'post'; f.action = '/shares/revoke';
      f.appendChild(hidden('token', l.token)); f.appendChild(hidden('id', panel.dataset.id)); f.appendChild(hidden('back', panel.dataset.back));
      var rv = node('button', 'btn btn-sm btn-danger', 'Revoke'); rv.type = 'submit'; f.appendChild(rv);
      row.appendChild(inp); row.appendChild(copy); row.appendChild(f);
      box.appendChild(row);
      box.appendChild(node('div', 'share__meta', l.expires + ' · ' + (l.downloads === 1 ? '1 download' : l.downloads + ' downloads')));
    });
  }
  /* --- the page's ONE share popup and ONE row menu (hidden, below the table): moved into the row that asked, filled then.
     Without scripts the row's Shared and actions links are pages (/share?id=) with the same panel. A row is known by its id
     (data-id, the checkbox's value); its name is data-name. --- */
  var sharePop = document.getElementById('sharepop'), rowPop = document.getElementById('rowpop');
  function idOfRow(tr) { if (!tr) return ''; if (tr.dataset.id) return tr.dataset.id; var b = tr.querySelector('input.sel'); return b ? b.value : ''; }
  function dock(pop, a) {   /* the popup sits in the cell of the link that asked; the link it left shows again */
    if (pop._link && pop._link !== a) pop._link.hidden = false;
    pop._link = a; pop.open = false; pop.hidden = false; a.hidden = true;
    a.parentNode.insertBefore(pop, a.nextSibling);
  }
  function setAll(pop, name, value) { pop.querySelectorAll('input[name="' + name + '"]').forEach(function (i) { i.value = value; }); }
  function plain(e) { return !(e.ctrlKey || e.metaKey || e.shiftKey || e.altKey || e.button > 0); }   /* a modified click is the browser's: the link opens elsewhere */
  document.addEventListener('click', function (e) {
    var a = e.target.closest('td.sh a.share__sum');
    if (!a || !sharePop || !plain(e)) return;
    e.preventDefault();
    var tr = a.closest('tr'), id = idOfRow(tr), dir = tr.classList.contains('is-folder');
    dock(sharePop, a);
    sharePop.dataset.id = id; sharePop.dataset.back = main.dataset.dir || '';
    var sum = sharePop.querySelector('summary'); sum.textContent = a.textContent; sum.classList.toggle('is-shared', a.classList.contains('is-shared'));
    setAll(sharePop, 'id', id); setAll(sharePop, 'back', main.dataset.dir || '');
    sharePop.querySelectorAll('.if-dir').forEach(function (x) { x.hidden = !dir; });
    sharePop.querySelectorAll('.if-file').forEach(function (x) { x.hidden = dir; });
    sharePop.querySelector('.share__people').textContent = ''; sharePop.querySelector('.share__links').textContent = '';
    sharePop.open = true;
    fetch('/share?id=' + encodeURIComponent(id), { headers: { Accept: 'application/json' }, credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (d) { if (sharePop._link === a) renderShare(sharePop, d); })
      .catch(function () { location.href = a.href; });
  });
  document.addEventListener('click', function (e) {
    var a = e.target.closest('td.a a.rowact');
    if (!a || !rowPop || !plain(e)) return;
    e.preventDefault();
    var tr = a.closest('tr'), id = idOfRow(tr), name = tr.dataset.name || '', dir = tr.classList.contains('is-folder'), view = tr.dataset.view;
    dock(rowPop, a);
    setAll(rowPop, 'id', id); setAll(rowPop, 'name', name);
    var file = '/d/' + id;
    var o = rowPop.querySelector('.rp-open'), dl = rowPop.querySelector('.rp-dl'), tab = rowPop.querySelector('.rp-tab');
    o.hidden = !dir; dl.hidden = dir; tab.hidden = dir || !view;
    o.href = '/f/' + id; dl.href = file; tab.href = file + '?inline=1';
    rowPop.open = true;
  });
  document.addEventListener('submit', function (e) {
    var f = e.target, panel = f.closest('details.share');
    if (!panel) return;
    e.preventDefault();
    var btn = f.querySelector('button[type=submit]');
    if (btn) btn.classList.add('is-loading');
    fetch(f.action, { method: 'POST', body: new FormData(f), credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (d) {
        renderShare(panel, d); if (d.notice) toast(d.notice, d.ok ? 'ok' : 'error'); if (btn) btn.classList.remove('is-loading');
        var who = f.querySelector('input[name=email]'); if (who && d.ok) who.value = '';
      })
      .catch(function () { f.submit(); });
  });

  /* --- the selection: a checkbox per row belongs to the bar's form (form=sel); the bar shows the count and acts on what is ticked.
     The box in the head cycles: nothing -> the rows of THIS page (the line through it) -> every entry of the whole folder when the
     folder has more than the page (the check mark: the bar's form then carries all=1 + folder=<rel>, and the server acts on the
     lot) -> nothing. Ticking or clearing a single box drops back from the whole folder to the page. --- */
  var sel = document.getElementById('sel');
  if (sel) {
    var all = document.querySelector('.sel-all'), count = sel.querySelector('.selbar__count'), allIn = sel.querySelector('input[name="all"]');
    var tbl = document.querySelector('table.files'), folderTotal = tbl ? parseInt(tbl.dataset.total, 10) || 0 : 0, wide = false;
    function fmt(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','); }
    function boxes() { return Array.prototype.slice.call(document.querySelectorAll('input.sel')); }
    function update() {
      var bx = boxes(), total = bx.length, n = bx.filter(function (b) { return b.checked; }).length;
      var more = !!allIn && folderTotal > total, P = fmt(total), N = fmt(folderTotal);
      if (wide && !(total > 0 && n === total)) wide = false;
      if (allIn) allIn.disabled = !wide;
      sel.classList.toggle('is-on', n > 0);
      count.textContent = wide ? 'All ' + N + ' in this folder selected' : more && n === total && n > 0 ? P + ' on this page selected' : n === 1 ? '1 selected' : n + ' selected';
      if (all) {
        var t;
        if (more) t = wide ? 'Selected: all ' + N + ' in this folder -- click to clear' : n === 0 ? 'Select the ' + P + ' on this page' : n === total ? 'Selected: the ' + P + ' on this page -- click for all ' + N + ' in this folder' : n + ' selected -- click to select the ' + P + ' on this page';
        else t = n === 0 ? 'Select everything here' : n === total ? 'Everything here is selected -- click to clear' : n + ' selected -- click to select everything here';
        all.checked = wide || (!more && n > 0 && n === total);
        all.indeterminate = !wide && n > 0 && (more || n < total);
        all.title = t; all.setAttribute('aria-label', t);
      }
    }
    if (all) all.addEventListener('click', function () {
      var bx = boxes(), total = bx.length, n = bx.filter(function (b) { return b.checked; }).length, more = !!allIn && folderTotal > total;
      var state = wide ? 2 : n === 0 ? 0 : n === total ? 1 : 3, next;       /* empty, the page, the whole folder, some of the page */
      if (more) next = state === 0 || state === 3 ? 1 : state === 1 ? 2 : 0;
      else next = state === 1 || state === 2 ? 0 : 1;
      wide = next === 2;
      bx.forEach(function (b) { b.checked = next > 0; var tr = b.closest('tr'); if (tr) tr.classList.toggle('is-selected', next > 0); });
      update();
    });
    document.addEventListener('change', function (e) {
      if (e.target.classList && e.target.classList.contains('sel')) update();
    });
    sel.addEventListener('reset', function () { wide = false; setTimeout(update, 0); });   /* the boxes are cleared after the event */
    update();
    /* Enter in a box of the bar means its own button, not the form's first one */
    sel.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter') return;
      var b = e.target.name === 'email' ? sel.querySelector('.selbar__share') : e.target.name === 'to' ? sel.querySelector('.selbar__move') : null;
      if (b) { e.preventDefault(); b.click(); }
    });
    function rowOf(id) { id = String(id); var b = boxes().filter(function (x) { return x.value === id; })[0]; return b ? b.closest('tr') : null; }
    function trashBadge(n) {
      var a = document.querySelector('.sidenav__foot a[href="/trash"]'); if (!a) return;
      var badge = a.querySelector('.badge');
      if (!n) { if (badge) badge.remove(); return; }
      if (!badge) { badge = node('span', 'badge'); a.appendChild(document.createTextNode(' ')); a.appendChild(badge); }
      badge.textContent = n; badge.title = (n === 1 ? '1 item' : n + ' items') + ' in the trash';
    }
    /* Trash, Move, Copy and Share go by fetch and change the page in place (rows gone, the Shared column and its panel
       redrawn); Download is left to the browser, which saves the zip without leaving the page */
    sel.addEventListener('submit', function (e) {
      var btn = e.submitter; if (!btn) return;
      var action = btn.getAttribute('formaction') || sel.action;
      if (/\/zip$/.test(action)) return;
      e.preventDefault();
      var fd = new FormData(sel), ids = fd.getAll('id');
      if (!ids.length) return;
      btn.classList.add('is-loading');
      fetch(action, { method: 'POST', body: fd, credentials: 'same-origin', headers: { Accept: 'application/json' } })
        .then(function (r) {
          if (!r.ok && /\/copy$/.test(action) && /json/.test(r.headers.get('Content-Type') || '')) return r.json().then(function (d) { return { ok: false, notice: d.error ? d.error.charAt(0).toUpperCase() + d.error.slice(1) + '.' : 'The copy failed.' }; });   /* over the quota, too big: said, not a reload */
          if (!r.ok) throw new Error(r.status); return r.json();
        })
        .then(function (d) {
          btn.classList.remove('is-loading');
          if (wide && d.ok) {                       /* the whole folder: the page is made again, with what the server said as the notice */
            try { sessionStorage.setItem('hearth-drive-notice', d.notice || ''); } catch (x) { /* the page shows the result anyway */ }
            location.reload(); return;
          }
          if (/\/copy$/.test(action)) {           /* a copy leaves the rows where they are; one into the folder on screen: the page again */
            if (d.ok && (d.to || '') === (main.dataset.dir || '')) { try { sessionStorage.setItem('hearth-drive-notice', d.notice || ''); } catch (x) { /* the page shows the copies anyway */ } location.reload(); return; }
            if (d.notice) toast(d.notice, d.ok ? 'ok' : 'error');
            sel.querySelectorAll('details.pop[open]').forEach(function (o) { o.open = false; });
            if (d.ok) sel.reset(); else update();
            return;
          }
          var done = d.ids ? d.ids.map(String) : (d.ok ? ids : []);   /* the rows that were done, by id */
          if (/\/grant$/.test(action)) {
            var items = d.items || {}; if (d.people && ids.length === 1) items[ids[0]] = d;   /* one item: the single answer (it carries its id) */
            Object.keys(items).forEach(function (p) {
              var it = items[p], tr = rowOf(it.id != null ? it.id : p), a = tr && tr.querySelector('td.sh a.share__sum');
              if (!a) return;
              if (sharePop && sharePop._link === a) renderShare(sharePop, it);     /* the popup is open on that row: it redraws the link too */
              else { a.textContent = it.summary; a.classList.toggle('is-shared', it.links.length > 0 || it.people.length > 0); }
            });
            var who = sel.querySelector('input[name=email]'); if (who && d.ok) who.value = '';
          }
          else { done.forEach(function (id) { var tr = rowOf(id); if (tr) tr.remove(); }); if (d.trashed != null) trashBadge(d.trashed); }
          if (d.notice) toast(d.notice, d.ok ? 'ok' : 'error');
          sel.querySelectorAll('details.pop[open]').forEach(function (o) { o.open = false; });
          if (done.length && !/\/grant$/.test(action)) { sel.reset(); if (!boxes().length) location.reload(); }
          else update();
        })
        .catch(function () { btn.classList.remove('is-loading'); sel.action = action; sel.submit(); });
    });
  }

  /* the popovers (details.pop) -- one open at a time, Escape, the Close button -- are the theme's shell.js's */
})();
</script>

@@ layouts/drive.html.ep
<!doctype html>
<html lang="en"><head><%= theme_head(stash('title') // 'Drive') %>
%= include '_css'
</head><body class="app drive">
<%= theme_header app => 'Drive', email => ((current() // {})->{email} // '') %>
<input type="checkbox" id="nav" class="sidenav-toggle sr-only" aria-label="Show the folders">
<div class="app__body">
<nav class="sidenav sidenav--tree" aria-label="Folders">
  <a class="sidenav__item tree__root<%= defined(stash('rel')) && stash('rel') eq '' ? ' is-active' : '' %>" href="/" data-rel="" data-id="<%= stash('root_id') // '' %>"><%= theme_icon('folder', size => 18) %>My Drive</a>
  <div class="tree tree--lazy"><%== $tree %></div>
  <div class="tree tree--full"><%== $tree_full %><% if ($tree_cut) { %><p class="tree__cut">Only the first folders are shown here; open one to see what is under it.</p><% } %></div>
  <div class="sidenav__foot">
    <a class="sidenav__item<%= stash('grant') || (stash('name') // '') eq 'Shared with me' ? ' is-active' : '' %>" href="/shared">Shared with me<% if ($shared_count) { %> <span class="badge" title="<%= $shared_count == 1 ? '1 item' : "$shared_count items" %> shared with you"><%= $shared_count %></span><% } %></a>
    <a class="sidenav__item<%= (stash('name') // '') eq 'Sharing' ? ' is-active' : '' %>" href="/shares">Sharing</a>
    <a class="sidenav__item<%= (stash('name') // '') eq 'Sync to a device' ? ' is-active' : '' %>" href="/sync">Sync to a device</a>
    <a class="sidenav__item<%= (stash('name') // '') eq 'Trash' ? ' is-active' : '' %>" href="/trash">Trash<% if ($trashed) { %> <span class="badge" title="<%= $trashed == 1 ? '1 item' : "$trashed items" %> in the trash"><%= $trashed %></span><% } %></a>
    <div class="storage">
      <div class="storage__label">Storage</div>
      <div class="progress" role="progressbar" aria-label="Storage used" aria-valuemin="0" aria-valuemax="100" aria-valuenow="<%= $limit ? int(100 * $used / $limit + 0.5) : 0 %>"><div class="progress__bar" style="width: <%= $limit ? ($used >= $limit ? 100 : int(100 * $used / $limit + 0.5)) : 0 %>%"></div></div>
      <div class="storage__text"><%= human_size($used) %><%= $limit ? ' of ' . size_text($limit / 1048576) : '' %> used</div>
    </div>
  </div>
</nav>
<main class="app__main drive-main" data-max-mb="<%= app->max_file_mb %>"<%== defined(stash('rel')) ? ' data-dir="' . Mojo::Util::xml_escape(stash('rel')) . '" data-dir-id="' . (stash('dir_id') // '') . '"' : '' %>>
<div class="drive-top">
  <label for="nav" class="btn btn-ghost sidenav-btn">Folders</label>
  <form class="drive-search" method="get" action="/search" role="search"><input class="form-input" type="search" name="q" placeholder="Search in Drive" aria-label="Search in Drive" value="<%= stash('q') // '' %>" maxlength="200"><button type="submit" class="btn btn-ghost" aria-label="Search"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/></svg></button></form>
</div>
% if (stash('error')) {
<div class="banner banner--error" role="alert"><%= stash('error') %></div>
% }
% if (stash('notice')) {
<div class="banner banner--ok" role="status"><%= stash('notice') %></div>
% }
<%= content %>
</main>
</div>
<%= theme_footer %>
%= include '_js'
</body></html>

@@ layouts/public.html.ep
<!doctype html>
<html lang="en"><head><%= theme_head(stash('title') // 'Drive') %><meta name="robots" content="noindex, nofollow">
%= include '_css'
</head><body class="app drive">
<%= theme_header app => 'Drive', email => '', home => (length(stash('token') // '') ? '/s/' . stash('token') : '/') %>
<div class="app__body"><main class="app__main drive-main" data-max-mb="<%= app->max_file_mb %>">
<%= content %>
</main></div>
<%= theme_footer %>
</body></html>

@@ _rows.html.ep
%# the listing: items [ { name, rel, is_dir, size, mtime, type, parent? } ] (one page of the folder), links { rel => [...] }, people { rel => [...] }, back (the folder to return to), path => 1 to show where each item is
%# total: how many entries the folder has (more than the items when the listing is paged); list_url + dl_base: where the quick view asks for the whole folder's files and where a file is served
%# A checkbox per row belongs (form="sel") to the selection bar's form above the table, so the ticked ids post together: as a
%# plain form without scripts (the bar is always there then), in place with them (it shows once something is ticked, with the
%# count). Each button names its endpoint (formaction); Move and Copy need their folder (/ is My Drive), the rest skip that check. A link
%# is per item, so the bar has no "Add a link". The folder list for Move is one datalist, shared by the bar and the row menus.
%# The rows are light: the Shared column and the row menu are one link each (to /share?id=, a page without scripts); the page's ONE
%# share popup and ONE row menu (below the table, hidden) are moved into the row that asked and filled then, by the page's script.
%# Every address on a row is the item's id (docs/drive.md "Addresses"): /d/<id>, /f/<id>, /share?id=; the row carries data-id and
%# data-name for the script, and its name is text, never part of a URL.
% my $full = !stash('path') && ($total // 0) > @$items;
<form id="sel" class="selbar" method="post" action="/delete" aria-label="What to do with the ticked items">
  <input type="hidden" name="back" value="<%= $back %>">
% unless (stash('path')) {
  <input type="hidden" name="folder" value="<%= $back %>"><input type="hidden" name="all" value="1" disabled>
% }
  <span class="selbar__count" aria-live="polite">Tick items to act on several at once.</span>
  <details class="pop"><summary class="btn btn-sm">Move or copy</summary><div class="pop__panel"><div class="selbar__field"><input class="form-input" type="text" name="to" list="drive-folders" placeholder="Folder (/ is My Drive)" aria-label="The folder to move or copy the ticked items to" required maxlength="4096"><button type="submit" class="btn btn-sm selbar__move" formaction="/move">Move</button><button type="submit" class="btn btn-sm selbar__copy" formaction="/copy">Copy</button></div><div class="share__meta">Type a folder's path, or pick one from the list. A copy into a folder that has the name already is called "name (2)".</div><button type="button" class="btn btn-ghost btn-sm pop__close">Close</button></div></details>
  <details class="pop"><summary class="btn btn-sm">Share</summary><div class="pop__panel"><div class="selbar__field"><input class="form-input" type="email" name="email" placeholder="Someone's address" aria-label="Share the ticked items with the account at this address" maxlength="254"><button type="submit" class="btn btn-sm selbar__share" formaction="/grant" formnovalidate>Share</button></div><div class="share__meta">They see each item under <em>Shared with me</em>, read-only. A link is made one item at a time, in its Shared column.</div><button type="button" class="btn btn-ghost btn-sm pop__close">Close</button></div></details>
  <button type="submit" class="btn btn-sm" formaction="/zip" formnovalidate>Download</button>
  <button type="submit" class="btn btn-sm btn-danger" formaction="/delete" formnovalidate>Trash</button>
  <button type="reset" class="btn btn-ghost btn-sm">Clear</button>
% if ($full) {
  <span class="selbar__allrow">The whole folder, <%= commas($total) %> items: <button type="submit" class="btn btn-sm" name="all" value="1" formaction="/zip" formnovalidate>Download all</button> <button type="submit" class="btn btn-sm btn-danger" name="all" value="1" formaction="/delete" formnovalidate>Trash all</button></span>
% }
</form>
<datalist id="drive-folders"><option value="/">My Drive</option><% for my $f (@{ stash('folders') // [] }) { %><option value="<%= $f %>"></option><% } %></datalist>
<table class="table table--sticky files" data-quick data-info="/api/item" data-total="<%= $total // scalar @$items %>"<%== defined(stash('list_url')) ? ' data-folder="' . Mojo::Util::xml_escape($back) . '" data-list="' . Mojo::Util::xml_escape(stash('list_url')) . '" data-dl="' . stash('dl_base') . '"' : '' %>>
<thead><tr><th class="col-sel"><input type="checkbox" class="sel-all" aria-label="Select everything here" title="Select everything here"></th><th class="col-name">Name</th><th class="num col-size">Size</th><th class="col-shared">Shared</th><th class="hide-md">Uploaded</th><th class="hide-md">Type</th><th class="col-act"><span class="sr-only">Actions</span></th></tr></thead>
<tbody>
% for my $it (@$items) {
% my $ls = $links->{ $it->{rel} } // []; my $ps = $people->{ $it->{rel} } // []; my $sh = @$ls || @$ps;
<tr class="<%= $it->{is_dir} ? 'is-folder' : 'is-file' %>" data-id="<%= $it->{id} %>" data-name="<%= $it->{name} %>"<%== $it->{view} ? ' data-view="' . $it->{view} . '"' : '' %>>
  <td class="c"><input type="checkbox" class="sel" name="id" value="<%= $it->{id} %>" form="sel" aria-label="Select <%= $it->{name} %>"></td>
  <td class="n"><a class="name <%= $it->{is_dir} ? 'dir' : 'file' %>" href="<%= ($it->{is_dir} ? '/f/' : '/d/') . $it->{id} %>"><%= theme_icon($it->{type}, size => 18) %><%= $it->{name} %></a><% if (stash('path')) { %><div class="path">in <a href="<%= length $it->{parent} ? "/f/$it->{parent_id}" : '/' %>"><%= length $it->{parent} ? $it->{parent} : 'My Drive' %></a></div><% } %></td>
  <td class="s num"><%= $it->{is_dir} ? '—' : human_size($it->{size}) %></td>
  <td class="sh"><a class="share__sum<%= $sh ? ' is-shared' : '' %>" href="/share?id=<%= $it->{id} %>"<%== $sh ? ' title="' . Mojo::Util::xml_escape(share_summary($ls, $ps)) . '"' : '' %>><%= share_summary($ls, $ps) %></a></td>
  <td class="m hide-md"><%= stamp($it->{mtime}) %></td>
  <td class="t hide-md"><%= $it->{type} %></td>
  <td class="a"><a class="btn btn-ghost btn-sm rowact" href="/share?id=<%= $it->{id} %>#item" aria-label="Actions for <%= $it->{name} %>" title="Actions"></a></td>
</tr>
% }
</tbody>
</table>
<details class="pop share" id="sharepop" hidden><summary class="share__sum"></summary><div class="pop__panel">
%= include '_sharepanel', id => '', back => $back, is_dir => undef, people => [], links => []
  <button type="button" class="btn btn-ghost btn-sm pop__close">Close</button>
</div></details>
<details class="pop pop--right rowmenu" id="rowpop" hidden><summary class="btn btn-ghost btn-sm rowact" aria-label="Actions" title="Actions"></summary><div class="pop__panel">
  <a class="menu-item rp-open" href="#">Open</a><a class="menu-item rp-dl" href="#">Download</a><a class="menu-item rp-tab" href="#" target="_blank" rel="noopener">Open in a new tab</a><a class="menu-item rp-info" href="#">Details</a>
%= include '_itemmenu', id => '', name => ''
  <button type="button" class="btn btn-ghost btn-sm pop__close">Close</button>
</div></details>

@@ _sharepanel.html.ep
%# the sharing panel of one item: people, a person to add, links, a link to add. id (the item's)/back go in the forms' hidden fields (the
%# page's popup sets them when it opens); is_dir (undef: not known yet, both sentences are there and the script shows one).
<div class="share__label">People</div>
<div class="share__people">
% for my $p (@$people) {
  <div class="share__person"><span class="who"><%= $p->{address} %></span><span class="since">since <%= stamp($p->{created_at}) %></span><form method="post" action="/grants/revoke"><input type="hidden" name="grant_id" value="<%= $p->{grant_id} %>"><input type="hidden" name="id" value="<%= $id %>"><input type="hidden" name="back" value="<%= $back %>"><button type="submit" class="btn btn-sm btn-danger">Remove</button></form></div>
% }
</div>
<form method="post" action="/grant" class="share__grant"><input type="hidden" name="id" value="<%= $id %>"><input type="hidden" name="back" value="<%= $back %>"><input class="form-input" type="email" name="email" placeholder="Someone's address" aria-label="Share with the account at this address" required maxlength="254"><button type="submit" class="btn btn-sm">Share</button></form>
<div class="share__meta">They see it under <em>Shared with me</em> on their drive, read-only.</div>
<div class="share__label">Links</div>
<div class="share__links">
% for my $l (@$links) {
  <div class="share__link"><input class="form-input" type="url" readonly value="<%= $l->{url} %>" aria-label="Link address" onfocus="this.select()"><button type="button" class="btn btn-sm copy" data-copy="<%= $l->{url} %>">Copy</button><form method="post" action="/shares/revoke"><input type="hidden" name="token" value="<%= $l->{token} %>"><input type="hidden" name="id" value="<%= $id %>"><input type="hidden" name="back" value="<%= $back %>"><button type="submit" class="btn btn-sm btn-danger">Revoke</button></form></div>
  <div class="share__meta"><%= link_expiry($l) %> · <%= $l->{downloads} == 1 ? '1 download' : "$l->{downloads} downloads" %></div>
% }
</div>
<form method="post" action="/share" class="share__add"><input type="hidden" name="id" value="<%= $id %>"><input type="hidden" name="back" value="<%= $back %>"><select class="form-select" name="expires" aria-label="How long the link works"><option value="1">1 day</option><option value="7" selected>7 days</option><option value="30">30 days</option><option value="0">no expiry</option></select><button type="submit" class="btn btn-sm">Add a link</button></form>
<div class="share__meta">Anyone with the link can <% if (!defined $is_dir || $is_dir) { %><span class="if-dir">see and download what is in the folder</span><% } %><% if (!defined $is_dir) { %><span class="if-file" hidden>download the file</span><% } elsif (!$is_dir) { %><span class="if-file">download the file</span><% } %>, no account needed.</div>

@@ _itemmenu.html.ep
%# an item's own rename, move or copy, and trash, by its id (the row menu's forms; the page's one row menu has them empty and fills them when it opens)
<form method="post" action="/rename"><input type="hidden" name="id" value="<%= $id %>"><input class="form-input" type="text" name="name" value="<%= $name %>" required maxlength="255" aria-label="New name"><button type="submit" class="btn btn-sm">Rename</button></form>
<form method="post" action="/move"><input type="hidden" name="id" value="<%= $id %>"><input class="form-input" type="text" name="to" list="drive-folders" placeholder="Folder (/ is My Drive)" required maxlength="4096" aria-label="The folder to move or copy it to"><button type="submit" class="btn btn-sm">Move</button><button type="submit" class="btn btn-sm" formaction="/copy">Copy</button></form>
<form method="post" action="/delete"><input type="hidden" name="id" value="<%= $id %>"><button type="submit" class="menu-item danger" title="To the trash">Move to trash</button></form>

@@ _pager.html.ep
%# the pager of a paged listing: "1-200 of 30,371", Previous and Next as plain links (?from=), Show all when the folder is small enough (?show=all)
% if ($pg->{paged}) {
<nav class="pager" aria-label="Pages of this folder"><span class="pager__range"><%= $pg->{all} ? 'All ' . commas($pg->{total}) : commas($pg->{from} + 1) . '-' . commas($pg->{end}) . ' of ' . commas($pg->{total}) %></span>
% if ($pg->{all}) {
  <a class="btn btn-sm pager__pages" href="<%= $pager_base %>">Show pages</a>
% } else {
% if (defined $pg->{prev}) {
  <a class="btn btn-sm pager__prev" rel="prev" href="<%= $pager_base %><%= $pg->{prev} ? '?from=' . $pg->{prev} : '' %>">&lsaquo; Previous</a>
% } else {
  <span class="btn btn-sm pager__prev is-disabled" aria-disabled="true">&lsaquo; Previous</span>
% }
% if (defined $pg->{next}) {
  <a class="btn btn-sm pager__next" rel="next" href="<%= $pager_base %>?from=<%= $pg->{next} %>">Next &rsaquo;</a>
% } else {
  <span class="btn btn-sm pager__next is-disabled" aria-disabled="true">Next &rsaquo;</span>
% }
% if ($pg->{show_all}) {
  <a class="pager__all" href="<%= $pager_base %>?show=all">Show all</a>
% }
% }
</nav>
% }

@@ share_panel.html.ep
% layout 'drive', title => "Sharing: $name";
<nav class="breadcrumb" aria-label="Where you are"><a href="/">Home</a><% for my $cr (@{ $crumbs }) { %><span class="breadcrumb__sep">/</span><a href="<%= $cr->{href} %>"><%= $cr->{name} %></a><% } %><span class="breadcrumb__sep">/</span><span aria-current="page"><%= $name %></span></nav>
<div class="drive-head"><h1><%= $name %></h1></div>
<datalist id="drive-folders"><option value="/">My Drive</option><% for my $f (@{ stash('folders') // [] }) { %><option value="<%= $f %>"></option><% } %></datalist>
<section class="share-page" aria-label="Sharing">
%= include '_sharepanel', id => $item_id, back => $back, is_dir => $is_dir, people => $people, links => $links
</section>
<section class="share-page" id="item" aria-label="This <%= $is_dir ? 'folder' : 'file' %>">
  <h2>This <%= $is_dir ? 'folder' : 'file' %></h2>
% if ($is_dir) {
  <a class="menu-item" href="/f/<%= $item_id %>">Open</a>
% } else {
  <a class="menu-item" href="/d/<%= $item_id %>">Download</a>
% if ($view) {
  <a class="menu-item" href="/d/<%= $item_id %>?inline=1" target="_blank" rel="noopener">Open in a new tab</a>
% }
% }
%= include '_itemmenu', id => $item_id, name => $name
</section>
<p class="drive-foot"><a href="<%= $back_href %>">Back to <%= length $back ? $back =~ s{.*/}{}r : 'My Drive' %></a></p>

@@ _view.html.ep
%# The quick view and the row selection of a listing (a table.files[data-quick]: the drive's own, search results, a shared folder).
%# Without scripts none of this is there: the name is a link that opens a folder or downloads a file, the checkboxes post to the bar.
%# With them: a click selects the row (shift: a range, ctrl/cmd: one more), a double click opens it -- a folder goes in, a viewable
%# file (the row's data-view: image, video, pdf, text; Hearth::Drive::App::viewable) shows here over the dimmed page, any other file
%# downloads -- and a tap (a touch screen, or Enter on the link) opens at once, the checkboxes being the way to select there.
<style>
/* the selection: a ticked row is tinted (the checkbox does it itself with :has; a listing without boxes, a shared folder, uses the class) */
.files tbody tr.is-selected td { background: rgba(192,192,192,0.07); }
/* the quick view: an overlay over the dimmed page; the bar on top, the file in the middle, the chevrons at the sides */
.qv[hidden] { display: none; }
.qv { position: fixed; inset: 0; z-index: var(--z-modal); display: flex; flex-direction: column; background: color-mix(in srgb, var(--black-primary) 90%, transparent); color: var(--text-primary); }
html.qv-open { overflow: hidden; }
.qv__bar { flex: 0 0 auto; display: flex; align-items: center; gap: var(--space-3); padding: var(--space-2) var(--space-4); }
.qv__name { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: var(--weight-semibold); color: var(--silver-bright); }
.qv__size, .qv__pos { flex: 0 0 auto; font-size: var(--app-sm); color: var(--text-muted); white-space: nowrap; }
.qv__gap { flex: 1 1 auto; }
.qv__stage { flex: 1 1 auto; min-height: 0; display: flex; align-items: center; justify-content: center; padding: var(--space-4) var(--space-16); }
.qv__img, .qv__video { display: block; max-width: 100%; max-height: 100%; object-fit: contain; border-radius: var(--radius-md); box-shadow: var(--shadow-lg); }
.qv__pdf { width: min(1100px, 100%); height: 100%; border: 0; border-radius: var(--radius-md); background: var(--surface-raised); }
.qv__text { width: min(960px, 100%); max-height: 100%; overflow: auto; margin: 0; padding: var(--space-4); background: var(--surface-raised); border: 1px solid var(--border-strong); border-radius: var(--radius-md); font-family: var(--font-mono); font-size: var(--app-sm); line-height: var(--leading-normal); white-space: pre-wrap; overflow-wrap: anywhere; color: var(--text-primary); }
.qv__fail { max-width: min(480px, 100%); padding: var(--space-6); text-align: center; background: var(--surface-raised); border: 1px solid var(--border-strong); border-radius: var(--radius-md); display: flex; flex-direction: column; gap: var(--space-3); align-items: center; }
.qv__nav { position: absolute; top: 50%; z-index: var(--z-base); transform: translateY(-50%); width: 44px; height: 44px; padding: 0; display: flex; align-items: center; justify-content: center; cursor: pointer; color: var(--silver-bright); background: var(--surface-raised); border: 1px solid var(--border-strong); border-radius: var(--radius-pill); box-shadow: var(--shadow-md); }
.qv__nav:hover { background: var(--surface-hover); }
.qv__nav[disabled] { display: none; }
.qv__prev { left: var(--space-4); } .qv__prev svg { transform: rotate(180deg); }
.qv__next { right: var(--space-4); }
.qv__facts { flex: 0 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: var(--app-sm); color: var(--text-muted); }
.qv__facts:empty { display: none; }
/* the details pane: a panel on the right, over the page and over the quick view; what the file says about itself */
.info[hidden] { display: none; }
.info { position: fixed; top: 0; right: 0; bottom: 0; width: min(360px, 100%); z-index: calc(var(--z-modal) + 1); display: flex; flex-direction: column; background: var(--surface-raised); color: var(--text-primary); border-left: 1px solid var(--border-strong); box-shadow: var(--shadow-lg); }
.info__head { flex: 0 0 auto; display: flex; align-items: center; gap: var(--space-2); padding: var(--space-3) var(--space-4); border-bottom: 1px solid var(--border-strong); }
.info__title { flex: 1 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: var(--weight-semibold); color: var(--silver-bright); }
.info__body { flex: 1 1 auto; overflow: auto; padding: var(--space-3) var(--space-4); }
.info__list { margin: 0; display: grid; grid-template-columns: max-content 1fr; gap: var(--space-1) var(--space-3); font-size: var(--app-sm); }
.info__list dt { color: var(--text-muted); }
.info__list dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
.info__only { margin-left: var(--space-2); font-size: var(--app-xs, var(--app-sm)); color: var(--text-muted); }
.info__h { margin: var(--space-4) 0 var(--space-1); font-size: var(--app-sm); font-weight: var(--weight-semibold); color: var(--text-muted); }
.info__chips { display: flex; flex-wrap: wrap; gap: var(--space-1); margin: 0; padding: 0; list-style: none; }
.info__chips li { padding: 0 var(--space-2); border: 1px solid var(--border-strong); border-radius: var(--radius-pill); font-size: var(--app-sm); }
.info__none { color: var(--text-muted); font-size: var(--app-sm); }
@media (max-width: 860px) {
  /* a phone: the whole screen, the file edge to edge; the arrows are swipes */
  .qv__stage { padding: 0; }
  .qv__img, .qv__video, .qv__pdf, .qv__text { border-radius: 0; box-shadow: none; }
  .qv__nav { display: none; }
  .qv__size { display: none; }
}
</style>
<div class="qv" id="qv" role="dialog" aria-modal="true" aria-label="Preview" hidden>
  <div class="qv__bar"><span class="qv__name"></span><span class="qv__size"></span><span class="qv__facts"></span><span class="qv__gap"></span><span class="qv__pos" aria-live="polite"></span><button type="button" class="btn btn-sm qv__info" hidden title="What this file says about itself (i)">Details</button><a class="btn btn-sm qv__dl" href="#" download>Download</a><button type="button" class="btn btn-ghost btn-sm qv__close" aria-label="Close preview" title="Close (Esc)"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button></div>
  <div class="qv__stage"></div>
  <button type="button" class="qv__nav qv__prev" aria-label="Previous file" title="Previous (left arrow)"><svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6"/></svg></button>
  <button type="button" class="qv__nav qv__next" aria-label="Next file" title="Next (right arrow)"><svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6"/></svg></button>
</div>
<aside class="info" id="info" aria-label="Details" hidden>
  <div class="info__head"><span class="info__title"></span><button type="button" class="btn btn-ghost btn-sm info__close" aria-label="Close details" title="Close (Esc)"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button></div>
  <div class="info__body"></div>
</aside>
<script>
(function () {
  'use strict';
  var table = document.querySelector('table.files[data-quick]'), ov = document.getElementById('qv');
  if (!table || !ov) return;
  var tbody = table.querySelector('tbody'); if (!tbody) return;
  var stage = ov.querySelector('.qv__stage'), nameEl = ov.querySelector('.qv__name'), sizeEl = ov.querySelector('.qv__size'), posEl = ov.querySelector('.qv__pos');
  var dl = ov.querySelector('.qv__dl'), closeBtn = ov.querySelector('.qv__close'), prevBtn = ov.querySelector('.qv__prev'), nextBtn = ov.querySelector('.qv__next');
  var coarse = !!(window.matchMedia && window.matchMedia('(pointer: coarse)').matches);   /* a touch screen: a tap opens, the boxes select */
  var TEXT_BYTES = 262144, SWIPE = 50;
  var anchor = null, cur = null, seq = 0, opener = null;
  function node(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function rows() { return Array.prototype.slice.call(tbody.querySelectorAll('tr')); }
  function linkOf(tr) { return tr.querySelector('td.n a.name'); }
  function boxOf(tr) { return tr.querySelector('input.sel'); }

  /* --- the details pane: what the file says about itself (GET /api/item as the owner; only where the table says so) --- */
  var infoUrl = table.dataset.info || '', pane = document.getElementById('info'), infoBtn = ov.querySelector('.qv__info'), factsEl = ov.querySelector('.qv__facts');
  var infoCache = {}, infoRef = null, infoSeq = 0;
  /* what names an entry to /api/item: its id (every row carries data-id, every list item an id), else its path (an older row) -- { id | rel, name } */
  function refOf(en) {
    var tr = en.tr;
    if (en.id != null && en.id !== '') return { id: String(en.id), name: en.name };
    if (tr && tr.dataset.id) return { id: tr.dataset.id, name: en.name };
    if (en.rel) return { rel: en.rel, name: en.name };
    return { name: en.name };
  }
  function itemQuery(ref) { return !ref ? '' : ref.id ? '?id=' + encodeURIComponent(ref.id) : ref.rel ? '?path=' + encodeURIComponent(ref.rel) : ''; }
  function getItem(ref) {
    var q = itemQuery(ref);
    if (!infoUrl || !q) return Promise.resolve(null);
    if (infoCache[q]) return infoCache[q];
    return infoCache[q] = fetch(infoUrl + q, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .catch(function () { delete infoCache[q]; return null; });
  }
  function fillPane(d, ref) {
    var body = pane.querySelector('.info__body'); body.textContent = '';
    pane.querySelector('.info__title').textContent = d ? d.name : (ref.name || '');
    if (!d) { body.appendChild(node('div', 'info__none', 'No details are available for this item.')); return; }
    var dl = node('dl', 'info__list');
    function row(k, v, only) { var dd = node('dd', null, v); if (only) dd.appendChild(node('span', 'info__only', 'only you see this')); dl.appendChild(node('dt', null, k)); dl.appendChild(dd); }
    row('Name', d.name);
    if (d.size != null) row('Size', humanSize(d.size));
    if (d.mime) row('Type', d.mime);
    row('Modified', new Date(d.mtime * 1000).toLocaleString());
    (d.rows || []).forEach(function (r) { row(r.label, r.text, r.sensitive); });
    body.appendChild(dl);
    if (d.people && d.people.length) { body.appendChild(node('div', 'info__h', 'People')); var ul = node('ul', 'info__chips'); d.people.forEach(function (p) { ul.appendChild(node('li', null, p)); }); body.appendChild(ul); }
    if (d.tags && d.tags.length) { body.appendChild(node('div', 'info__h', 'Tags')); var tl = node('ul', 'info__chips'); d.tags.forEach(function (t) { tl.appendChild(node('li', null, t.replace(/\|/g, ' / '))); }); body.appendChild(tl); }
    if (!d.indexed) body.appendChild(node('div', 'info__none', 'This file has not been read yet; its details appear after the next sweep.'));
  }
  function openInfo(ref) {
    if (!pane || !itemQuery(ref)) return;
    infoRef = ref; var token = ++infoSeq;
    pane.hidden = false; pane.querySelector('.info__title').textContent = ref.name || ''; pane.querySelector('.info__body').textContent = '';
    getItem(ref).then(function (d) { if (token === infoSeq && !pane.hidden) fillPane(d, ref); });
  }
  function closeInfo() { if (pane) { pane.hidden = true; infoRef = null; ++infoSeq; } }
  function barFacts(en) {                              /* "taken 2026-08-03 - Camera" in the quick view's bar, once the facts are there */
    if (!infoUrl || !factsEl) return;
    factsEl.textContent = '';
    var ref = refOf(en);
    getItem(ref).then(function (d) { if (cur === en && d && d.bar) factsEl.textContent = d.bar; });
    if (pane && !pane.hidden) openInfo(ref);          /* an open pane follows the file */
  }
  if (pane) {
    pane.querySelector('.info__close').addEventListener('click', closeInfo);
    if (infoUrl && infoBtn) {
      infoBtn.hidden = false;
      infoBtn.addEventListener('click', function () { if (!pane.hidden) closeInfo(); else if (cur) openInfo(refOf(cur)); });
      document.addEventListener('click', function (e) {
        var a = e.target.closest('.rp-info'); if (!a) return;
        e.preventDefault();
        var pop = a.closest('.pop'), inp = pop && (pop.querySelector('input[name="id"]') || pop.querySelector('input[name="path"]'));   /* the row menu's item: its id (its path on an older page) */
        if (inp && inp.value) {
          var det = a.closest('details'); if (det) det.open = false;
          var nm = pop.querySelector('input[name="name"]');
          openInfo(inp.name === 'id' ? { id: inp.value, name: nm ? nm.value : '' } : { rel: inp.value, name: inp.value.replace(/.*\//, '') });
        }
      });
      document.addEventListener('keydown', function (e) {
        if (e.ctrlKey || e.metaKey || e.altKey) return;
        if (e.key === 'Escape' && !pane.hidden) { e.preventDefault(); e.stopImmediatePropagation(); closeInfo(); }
        else if (e.key === 'i' && !ov.hidden && !(e.target && /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName))) { e.preventDefault(); infoBtn.click(); }
      }, true);
    } else { document.querySelectorAll('.rp-info').forEach(function (a) { a.hidden = true; }); }
  }

  /* --- the selection: a ticked checkbox where a row has one (so the bar's actions see it), else the row's own class --- */
  function isOn(tr) { var b = boxOf(tr); return b ? b.checked : tr.classList.contains('is-selected'); }
  function setOn(tr, on) {
    var b = boxOf(tr);
    if (b && b.checked !== on) { b.checked = on; b.dispatchEvent(new Event('change', { bubbles: true })); }   /* the bar's count follows */
    tr.classList.toggle('is-selected', on);
  }
  function only(tr) { rows().forEach(function (r) { setOn(r, r === tr); }); anchor = tr; }
  function pick(tr, e) {
    var all = rows(), i = all.indexOf(tr), a = anchor ? all.indexOf(anchor) : -1;
    if (e.shiftKey && a >= 0) {                       /* the range from the last click; with ctrl/cmd it is added to what is there */
      var lo = Math.min(a, i), hi = Math.max(a, i), keep = e.ctrlKey || e.metaKey;
      all.forEach(function (r, k) { if (k >= lo && k <= hi) setOn(r, true); else if (!keep) setOn(r, false); });
    } else if (e.ctrlKey || e.metaKey) { setOn(tr, !isOn(tr)); anchor = tr; }
    else only(tr);
  }
  var OWN = 'a, button, input, summary, details, select, label, form, textarea';   /* a row's own controls do their own thing */
  tbody.addEventListener('mousedown', function (e) { if (e.shiftKey && !e.target.closest('input')) e.preventDefault(); });   /* no text selected by a shift-click */
  tbody.addEventListener('click', function (e) {
    var tr = e.target.closest('tr'); if (!tr || !tbody.contains(tr) || e.defaultPrevented) return;
    var own = e.target.closest(OWN), link = linkOf(tr);
    if (own && own.matches('input.sel')) {            /* a box: its own toggle, and shift extends from the last one (as in a mail list) */
      if (e.shiftKey && anchor && anchor !== tr) { var all = rows(), a = all.indexOf(anchor), i = all.indexOf(tr); all.forEach(function (r, k) { if (k >= Math.min(a, i) && k <= Math.max(a, i)) setOn(r, own.checked); }); }
      anchor = tr; tr.classList.toggle('is-selected', own.checked); return;
    }
    if (own && own !== link) return;
    if (!own && coarse) return;                       /* a touch screen selects by the boxes only */
    if (own && (coarse || e.detail === 0)) {          /* a tap, or Enter on the link: open */
      if (tr.dataset.view) { e.preventDefault(); show(entryOfRow(tr)); }
      return;                                         /* a folder or a download goes by the link */
    }
    if (own) e.preventDefault();                      /* a mouse click on a name selects; the double click opens */
    pick(tr, e);
  });
  tbody.addEventListener('dblclick', function (e) {
    var tr = e.target.closest('tr'); if (!tr || !tbody.contains(tr)) return;
    var own = e.target.closest(OWN), link = linkOf(tr);
    if (own && own !== link) return;
    if (tr.dataset.view) show(entryOfRow(tr));
    else if (link) location.href = link.href;         /* a folder opens, any other file downloads, as the link would */
  });
  document.addEventListener('change', function (e) {  /* a box ticked or cleared by the bar (select-all, Clear): the row follows */
    var b = e.target; if (!b.classList || !b.classList.contains('sel')) return;
    var tr = b.closest('tr'); if (tr) tr.classList.toggle('is-selected', b.checked);
  });

  /* --- the quick view --- */
  function viewRows() { return rows().filter(function (r) { return r.dataset.view; }); }
  function sizeOf(tr) { var s = tr.querySelector('td.s'); return s ? s.textContent.trim() : ''; }
  /* An entry is what the overlay shows: { name, kind, href, size, id, tr? }. Without a list it is the page's rows; with one (the table has
     data-list: a folder) the whole folder's viewable files are fetched the first time the overlay opens, once per page, and
     Previous/Next step through those -- a folder of thousands is browsable end to end, not only the rows on this page. The bytes
     of an entry are at <data-dl><id> (/d/<id>, or a share's /s/<token>/<id>): the id, never the name, is what goes in the address. */
  var listUrl = table.dataset.list || '', dlBase = table.dataset.dl || '/d/', full = null, asked = null, truncated = false;
  function fmtN(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','); }
  function humanSize(b) {
    if (b < 1024) return b + ' B';
    var u = ['KB', 'MB', 'GB', 'TB'], i = -1;
    do { b /= 1024; i++; } while (b >= 1024 && i < u.length - 1);
    return (b >= 10 ? Math.round(b) : Math.round(b * 10) / 10) + ' ' + u[i];
  }
  function entryOfRow(tr) { var l = linkOf(tr); return { name: tr.dataset.name || l.textContent.trim(), kind: tr.dataset.view, href: l.getAttribute('href'), size: sizeOf(tr), id: tr.dataset.id || null, tr: tr }; }
  function entries() { return full || viewRows().map(entryOfRow); }
  function indexOfName(list, name) { for (var i = 0; i < list.length; i++) if (list[i].name === name) return i; return -1; }
  function rowOfName(name) { return viewRows().filter(function (r) { return r.dataset.name === name; })[0] || null; }
  function loadList() {
    if (!listUrl) return Promise.resolve(null);
    if (asked) return asked;
    asked = fetch(listUrl, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (d) {
        full = (d.items || []).filter(function (i) { return i.kind; }).map(function (i) { return { name: i.name, kind: i.kind, rel: i.rel, id: i.id != null ? i.id : null, href: dlBase + (i.id != null ? i.id : i.rel.split('/').map(encodeURIComponent).join('/')), size: humanSize(i.size) }; });
        truncated = !!d.truncated;
        return full;
      })
      .catch(function () { return null; });                /* no list: the page's rows it is */
    return asked;
  }
  function where() {                                    /* "3 of 6,934" and the arrows, from the list in use */
    var list = entries(), i = cur ? indexOfName(list, cur.name) : -1;
    posEl.textContent = list.length > 1 ? fmtN(i + 1) + ' of ' + fmtN(list.length) + (full && truncated ? '+' : '') : '';
    prevBtn.disabled = i <= 0; nextBtn.disabled = i < 0 || i >= list.length - 1;
    return [list, i];
  }
  function fail(name, href, token) {
    if (token !== seq) return;
    stage.textContent = '';
    var box = node('div', 'qv__fail'), a = node('a', 'btn btn-primary', 'Download'); a.href = href; a.setAttribute('download', name);
    box.appendChild(node('div', null, 'This browser cannot show ' + name + ' here.')); box.appendChild(a); stage.appendChild(box);
  }
  function build(kind, src, name, href, token) {
    stage.textContent = '';
    if (kind === 'image') { var img = node('img', 'qv__img'); img.alt = name; img.onerror = function () { fail(name, href, token); }; img.src = src; stage.appendChild(img); }
    else if (kind === 'video') { var v = node('video', 'qv__video'); v.controls = true; v.autoplay = true; v.setAttribute('playsinline', ''); v.onerror = function () { fail(name, href, token); }; v.src = src; stage.appendChild(v); }
    else if (kind === 'pdf') { var f = node('iframe', 'qv__pdf'); f.title = name; f.src = src; stage.appendChild(f); }
    else {                                            /* text: the first bytes, as plain text */
      var pre = node('pre', 'qv__text'); stage.appendChild(pre);
      fetch(src, { credentials: 'same-origin', headers: { Range: 'bytes=0-' + (TEXT_BYTES - 1) } })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.text().then(function (t) { return [t, r.status === 206 && /\/(\d+)$/.test(r.headers.get('Content-Range') || '') && parseInt(RegExp.$1, 10) > TEXT_BYTES]; }); })
        .then(function (d) { if (token === seq) pre.textContent = d[0] + (d[1] ? '\n\n[Shown up to ' + (TEXT_BYTES / 1024) + ' KB; download the file for the rest.]' : ''); })
        .catch(function () { fail(name, href, token); });
    }
  }
  function show(en) {
    if (!en || !en.kind) return;
    var token = ++seq, tr = en.tr || rowOfName(en.name), name = en.name, href = en.href;
    if (ov.hidden) opener = tr ? linkOf(tr) : null;
    cur = en;
    nameEl.textContent = name; nameEl.title = name; sizeEl.textContent = en.size;
    var w = where(), list = w[0], i = w[1];
    dl.href = href; dl.setAttribute('download', name);
    ov.hidden = false; document.documentElement.classList.add('qv-open');
    build(en.kind, href + (href.indexOf('?') < 0 ? '?' : '&') + 'inline=1', name, href, token);
    if (!coarse) only(tr);                            /* the list underneath follows when the file is on this page (not on a touch screen: opening is not selecting) */
    if (tr && tr.scrollIntoView) tr.scrollIntoView({ block: 'nearest' });
    try { history.replaceState(null, '', location.pathname + location.search + '#view=' + encodeURIComponent(name)); } catch (e) { /* the address stays as it was */ }
    barFacts(en);
    if (list[i + 1] && list[i + 1].kind === 'image') { var n = new Image(); n.src = list[i + 1].href + '?inline=1'; }   /* the next picture is fetched while this one is looked at */
    if (!ov.contains(document.activeElement)) closeBtn.focus();
    if (!asked) loadList().then(function () { if (cur === en) where(); });   /* the whole folder, once: the position and the arrows catch up */
  }
  function step(d) {
    if (!cur) return;
    var w = where(), list = w[0], j = w[1] + d;
    if (w[1] < 0 || j < 0 || j >= list.length) return;
    show(list[j]);
  }
  function close() {
    if (ov.hidden) return;
    ++seq; ov.hidden = true; stage.textContent = ''; cur = null; if (factsEl) factsEl.textContent = '';   /* an emptied stage stops a playing video */
    document.documentElement.classList.remove('qv-open');
    try { history.replaceState(null, '', location.pathname + location.search); } catch (e) { /* as it was */ }
    if (opener && opener.focus) opener.focus({ preventScroll: true });
  }
  closeBtn.addEventListener('click', close);
  prevBtn.addEventListener('click', function () { step(-1); });
  nextBtn.addEventListener('click', function () { step(1); });
  ov.addEventListener('click', function (e) { if (e.target === ov || e.target === stage) close(); });   /* the dimmed backdrop, not the file */
  document.addEventListener('keydown', function (e) {
    if (ov.hidden || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === 'Escape') { e.preventDefault(); close(); }
    else if ((e.key === 'ArrowLeft' || e.key === 'ArrowRight') && !(e.target && /^(VIDEO|AUDIO|INPUT|TEXTAREA)$/.test(e.target.tagName))) { e.preventDefault(); step(e.key === 'ArrowLeft' ? -1 : 1); }
    else if (e.key === 'Tab') {                       /* the focus stays in the overlay */
      var f = Array.prototype.slice.call(ov.querySelectorAll('a[href], button')).filter(function (x) { return !x.disabled && !x.hidden; });
      if (!f.length) return;
      var k = f.indexOf(document.activeElement);
      if (e.shiftKey && k <= 0) { e.preventDefault(); f[f.length - 1].focus(); }
      else if (!e.shiftKey && k === f.length - 1) { e.preventDefault(); f[0].focus(); }
    }
  });
  var t0 = null;                                      /* a swipe: left for the next file, right for the previous, down closes */
  ov.addEventListener('touchstart', function (e) { var t = e.changedTouches && e.changedTouches[0]; t0 = t && e.touches.length === 1 && !e.target.closest('video, .qv__text') ? { x: t.clientX, y: t.clientY } : null; }, { passive: true });
  ov.addEventListener('touchend', function (e) {
    var t = e.changedTouches && e.changedTouches[0]; if (!t0 || !t) return;
    var dx = t.clientX - t0.x, dy = t.clientY - t0.y; t0 = null;
    if (Math.abs(dx) > SWIPE && Math.abs(dx) > 1.5 * Math.abs(dy)) step(dx < 0 ? 1 : -1);
    else if (dy > 2 * SWIPE && dy > 1.5 * Math.abs(dx)) close();
  }, { passive: true });
  function fromHash() {                               /* #view=<name> reopens the file after a reload */
    var m = /^#view=(.+)$/.exec(location.hash || '');
    if (!m) { close(); return; }
    var name; try { name = decodeURIComponent(m[1]); } catch (e) { return; }
    var tr = rowOfName(name);
    if (tr) show(entryOfRow(tr));
    else if (listUrl) loadList().then(function (l) { var i = l ? indexOfName(l, name) : -1; if (i >= 0 && !cur && /^#view=/.test(location.hash || '')) show(l[i]); });   /* a file on another page */
  }
  window.addEventListener('hashchange', fromHash);
  fromHash();
})();
</script>

@@ browse.html.ep
% layout 'drive', title => $name;
<nav class="breadcrumb" aria-label="Where you are"><a href="/"<%== @$crumbs ? '' : ' aria-current="page"' %>>Home</a><% for my $i (0 .. $#$crumbs) { my $cr = $crumbs->[$i]; %><span class="breadcrumb__sep">/</span><a href="<%= $cr->{href} %>"<%== $i == $#$crumbs ? ' aria-current="page"' : '' %>><%= $cr->{name} %></a><% } %></nav>
<div class="drive-head">
  <h1><%= $name %><span class="drive-count"><%= $total == 1 ? '1 item' : commas($total) . ' items' %></span></h1>
  <div class="drive-actions">
    <form class="upload" method="post" action="/upload" enctype="multipart/form-data"><input type="hidden" name="dir" value="<%= $rel %>"><input class="upload__input" type="file" name="file" multiple required aria-label="Files to upload"><button type="submit" class="btn btn-primary upload__go">Upload</button><button type="button" class="btn btn-primary upload__pick">Upload</button></form>
    <input class="upload__dirinput" type="file" webkitdirectory multiple aria-label="A folder to upload" tabindex="-1"><button type="button" class="btn upload__pickdir" hidden>Upload folder</button>
    <details class="pop pop--right"><summary class="btn">New folder</summary><form class="pop__panel" method="post" action="/mkdir"><input type="hidden" name="dir" value="<%= $rel %>"><input class="form-input" type="text" name="name" placeholder="Folder name" aria-label="Folder name" required maxlength="255"><button type="submit" class="btn btn-sm">Create</button></form></details>
  </div>
</div>
<div class="upload__progress progress" hidden aria-hidden="true"><div class="progress__bar" style="width:0"></div></div>
% if (@$items) {
%= include '_pager', pg => $pg, pager_base => $pager_base
%= include '_rows', items => $items, links => $links, people => $people, back => $rel, total => $total
%= include '_pager', pg => $pg, pager_base => $pager_base
% } else {
<div class="empty"><div class="empty__title">This folder is empty</div>Upload something, drop files here, or <a href="/sync">sync it to a device</a> and put files there.</div>
% }
<p class="drive-foot">Files up to <%= app->max_file_mb %> MB each · drop files or folders on this page to upload them here, or on a folder in the tree to put them there.</p>
%= include '_view'

@@ search.html.ep
% layout 'drive', title => (length $q ? "Search: $q" : 'Search');
<nav class="breadcrumb" aria-label="Where you are"><a href="/">Home</a><span class="breadcrumb__sep">/</span><span aria-current="page">Search</span></nav>
% if (length $q) {
<h1>Results for "<%= $q %>"</h1>
% } else {
<h1>Search</h1>
% }
% if (!length $q) {
<div class="empty"><div class="empty__title">Type a name above</div>Files and folders whose name contains what you type, anywhere in your drive.</div>
% } elsif (@$items) {
%= include '_rows', items => $items, links => $links, people => $people, back => '', path => 1
%= include '_view'
<p class="drive-foot"><%= @$items == 1 ? '1 result' : scalar(@$items) . ' results' %><%= $more ? ' (the first ' . scalar(@$items) . '; try a longer name)' : '' %> · <a href="/">back to My Drive</a></p>
% } else {
<div class="empty"><div class="empty__title">Nothing called that</div>No file or folder has "<%= $q %>" in its name. <a href="/">Back to My Drive</a>.</div>
% }

@@ trash.html.ep
% layout 'drive', title => 'Trash';
<nav class="breadcrumb" aria-label="Where you are"><a href="/">Home</a><span class="breadcrumb__sep">/</span><span aria-current="page">Trash</span></nav>
<div class="drive-head"><h1>Trash</h1>
% if (@$items) {
<form method="post" action="/trash/empty"><button type="submit" class="btn btn-danger">Empty the trash</button></form>
% }
</div>
<p class="drive-foot">What you delete on the page lands here and still counts towards your space. It is deleted for good after <%= app->trash_days %> days, or when you say so here. (A file deleted from a synced device is gone at once.)</p>
% if (@$items) {
<table class="table table--sticky files trash">
<thead><tr><th class="col-name">Name</th><th class="num col-size">Size</th><th class="hide-md">From</th><th class="hide-md">Deleted</th><th class="col-act"><span class="sr-only">Actions</span></th></tr></thead>
<tbody>
% for my $i (@$items) {
  <tr><td class="n"><span class="name <%= $i->{kind} eq 'folder' ? 'dir' : 'file' %>"><%= theme_icon($i->{kind} eq 'folder' ? 'Folder' : type_word($i->{name}), size => 18) %><%= $i->{name} %></span><div class="path only-md">from <%= length $i->{from} ? $i->{from} : 'the top folder' %>, deleted <%= stamp($i->{at}) %></div></td><td class="s num"><%= defined $i->{size} ? human_size($i->{size}) : '—' %></td>
  <td class="f hide-md"><%= length $i->{from} ? $i->{from} : 'the top folder' %></td><td class="m hide-md"><%= stamp($i->{at}) %></td>
  <td class="a"><div class="actions"><form method="post" action="/trash/restore"><input type="hidden" name="id" value="<%= $i->{id} %>"><button type="submit" class="btn btn-sm">Restore</button></form>
  <form method="post" action="/trash/destroy"><input type="hidden" name="id" value="<%= $i->{id} %>"><button type="submit" class="btn btn-sm btn-danger">Delete for good</button></form></div></td></tr>
% }
</tbody>
</table>
% } else {
<div class="empty"><div class="empty__title">The trash is empty</div><a href="/">Back to My Drive</a></div>
% }

@@ shares.html.ep
% layout 'drive', title => 'Sharing';
<nav class="breadcrumb" aria-label="Where you are"><a href="/">Home</a><span class="breadcrumb__sep">/</span><span aria-current="page">Sharing</span></nav>
<h1>Sharing</h1>
<p class="drive-foot">What you share, with whom. Both are made from a file's or folder's <em>Shared</em> column; take one back here or there and it stops at once. What others share with you is under <a href="/shared">Shared with me</a>.</p>
<h2>People</h2>
% if (@$people) {
<table class="table table--sticky files people">
<thead><tr><th>What</th><th>With</th><th class="hide-md">Kind</th><th class="hide-md">Since</th><th><span class="sr-only">Actions</span></th></tr></thead>
<tbody>
% for my $p (@$people) {
  <tr><td class="n"><a class="name <%= $p->{kind} eq 'folder' ? 'dir' : 'file' %>" href="<%= defined $p->{item_id} ? ($p->{kind} eq 'folder' ? '/f/' : '/d/') . $p->{item_id} : $p->{kind} eq 'folder' ? folder_url($p->{rel}) : '/d/' . rel_url($p->{rel}) %>"><%= theme_icon($p->{kind} eq 'folder' ? 'Folder' : type_word($p->{rel}), size => 18) %><%= $p->{rel} %></a></td>
  <td class="w"><%= $p->{address} %></td>
  <td class="t hide-md"><%= $p->{kind} eq 'folder' ? 'Folder' : type_word($p->{rel}) %></td>
  <td class="m hide-md"><%= stamp($p->{created_at}) %></td>
  <td class="a"><form method="post" action="/grants/revoke"><input type="hidden" name="grant_id" value="<%= $p->{grant_id} %>"><button type="submit" class="btn btn-sm btn-danger">Remove</button></form></td></tr>
% }
</tbody>
</table>
% } else {
<p class="drive-foot">Nothing is shared with anyone yet. In a folder, open an item's <em>Shared</em> column, type their address and choose <em>Share</em>; they see it read-only under <em>Shared with me</em>.</p>
% }
<h2>Links</h2>
<p class="drive-foot">Anyone with one of these links can download the file, or see and download what is in the folder, without an account.</p>
% if (@$links) {
<table class="table table--sticky files shares">
<thead><tr><th>What</th><th>Link</th><th class="hide-md">Made</th><th>Expires</th><th class="num">Fetched</th><th><span class="sr-only">Actions</span></th></tr></thead>
<tbody>
% for my $l (@$links) {
  <tr<%== ($new // '') eq $l->{token} ? ' class="new"' : '' %>><td class="n"><a class="name <%= $l->{kind} eq 'folder' ? 'dir' : 'file' %>" href="<%= defined $l->{item_id} ? ($l->{kind} eq 'folder' ? '/f/' : '/d/') . $l->{item_id} : $l->{kind} eq 'folder' ? folder_url($l->{rel}) : '/d/' . rel_url($l->{rel}) %>"><%= theme_icon($l->{kind} eq 'folder' ? 'Folder' : type_word($l->{rel}), size => 18) %><%= $l->{rel} %></a></td>
  <td class="u"><div class="share__link"><input class="form-input url" type="url" readonly value="<%= $l->{url} %>" aria-label="Link address" onfocus="this.select()"><button type="button" class="btn btn-sm copy" data-copy="<%= $l->{url} %>">Copy</button></div></td>
  <td class="m hide-md"><%= stamp($l->{created_at}) %></td>
  <td class="e"><%= $l->{expired} ? 'expired ' . stamp($l->{expires_at}) : $l->{expires_at} ? 'expires ' . stamp($l->{expires_at}) : 'never expires' %></td>
  <td class="num"><%= $l->{downloads} == 1 ? '1 download' : "$l->{downloads} downloads" %></td>
  <td class="a"><form method="post" action="/shares/revoke"><input type="hidden" name="token" value="<%= $l->{token} %>"><button type="submit" class="btn btn-sm btn-danger"><%= $l->{expired} ? 'Remove' : 'Revoke' %></button></form></td></tr>
% }
</tbody>
</table>
% } else {
<p class="drive-foot">No links yet. In a folder, open an item's <em>Shared</em> column and choose <em>Add a link</em>.</p>
% }

@@ shared.html.ep
%# a shared folder's listing: the public page of a link (no account around it), or -- with a grant -- the grantee's own drive page
% layout $grant ? 'drive' : 'public', title => $name;
% if ($grant) {
<nav class="breadcrumb" aria-label="Where you are"><a href="/shared">Shared with me</a><span class="breadcrumb__sep">/</span><a href="<%= $base %>"<%== @$crumbs ? '' : ' aria-current="page"' %>><%= $name %></a><% for my $i (0 .. $#$crumbs) { my $cr = $crumbs->[$i]; %><span class="breadcrumb__sep">/</span><a href="<%= $cr->{href} %>"<%== $i == $#$crumbs ? ' aria-current="page"' : '' %>><%= $cr->{name} %></a><% } %></nav>
<h1><%= length $inside ? $inside =~ s{.*/}{}r : $name %></h1>
<p class="shared-by">Shared with you by <%= $grant->{owner} %> on <%= stamp($grant->{created_at}) %> · read-only</p>
% } else {
<nav class="breadcrumb" aria-label="Where you are"><a href="<%= $base %>"><%= $name %></a><% for my $cr (@$crumbs) { %><span class="breadcrumb__sep">/</span><a href="<%= $cr->{href} %>"><%= $cr->{name} %></a><% } %></nav>
<h1>Shared with you: <%= length $inside ? $inside =~ s{.*/}{}r : $name %></h1>
% }
% if (@$items) {
%= include '_pager', pg => $pg, pager_base => $pager_base
<table class="table table--sticky files" data-quick data-total="<%= $total %>" data-folder="<%= $inside %>" data-list="<%= $list_url %>" data-dl="<%= $dl_base %>">
<thead><tr><th>Name</th><th class="num">Size</th><th class="hide-md">Uploaded</th><th class="hide-md">Type</th></tr></thead>
<tbody>
% for my $it (@$items) {
  <tr class="<%= $it->{is_dir} ? 'is-folder' : 'is-file' %>" data-id="<%= $it->{id} %>" data-name="<%= $it->{name} %>"<%== $it->{view} ? ' data-view="' . $it->{view} . '"' : '' %>><td class="n"><a class="name <%= $it->{is_dir} ? 'dir' : 'file' %>" href="<%= $it->{href} %>"><%= theme_icon($it->{type}, size => 18) %><%= $it->{name} %></a></td><td class="s num"><%= $it->{is_dir} ? '—' : human_size($it->{size}) %></td><td class="m hide-md"><%= stamp($it->{mtime}) %></td><td class="t hide-md"><%= $it->{type} %></td></tr>
% }
</tbody>
</table>
%= include '_pager', pg => $pg, pager_base => $pager_base
% } else {
<div class="empty"><div class="empty__title">This folder is empty</div></div>
% }
%= include '_view'
% if ($grant) {
<p class="drive-foot">Double-click a picture, video, PDF or text file to look at it here; any file can be downloaded. Only <%= $grant->{owner} %> can change what is here.</p>
% } else {
<p class="drive-foot">Double-click a picture, video, PDF or text file to look at it here; any file can be downloaded.<% if ($share->{expires_at}) { %> This link works until <%= stamp($share->{expires_at}) %>.<% } %></p>
% }

@@ shared_list.html.ep
% layout 'drive', title => 'Shared with me';
<nav class="breadcrumb" aria-label="Where you are"><a href="/">Home</a><span class="breadcrumb__sep">/</span><span aria-current="page">Shared with me</span></nav>
<h1>Shared with me</h1>
% if (@$items) {
<table class="table table--sticky files shared-list">
<thead><tr><th class="col-name">Name</th><th class="hide-sm">Shared by</th><th class="hide-md">Kind</th><th class="hide-md">Since</th></tr></thead>
<tbody>
% for my $g (@$items) {
  <tr class="<%= $g->{kind} eq 'folder' ? 'is-folder' : 'is-file' %><%= $g->{gone} ? ' is-gone' : '' %>"><td class="n<%= $g->{gone} ? ' gone' : '' %>"><% if ($g->{gone}) { %><span class="name <%= $g->{kind} eq 'folder' ? 'dir' : 'file' %>"><%= theme_icon($g->{type}, size => 18) %><%= $g->{name} %></span><div class="path">not there any more: <%= $g->{owner} %> moved or removed it</div><% } else { %><a class="name <%= $g->{kind} eq 'folder' ? 'dir' : 'file' %>" href="/shared/<%= $g->{grant_id} %>"><%= theme_icon($g->{type}, size => 18) %><%= $g->{name} %></a><% } %><div class="path only-md">by <%= $g->{owner} %>, <%= stamp($g->{created_at}) %></div></td>
  <td class="f hide-sm"><%= $g->{owner} %></td><td class="t hide-md"><%= $g->{type} %></td><td class="m hide-md"><%= stamp($g->{created_at}) %></td></tr>
% }
</tbody>
</table>
<p class="drive-foot">A folder opens here, read-only; a file downloads. What you share with others is under <a href="/shares">Sharing</a>.</p>
% } else {
<div class="empty"><div class="empty__title">Nothing is shared with you yet</div>When someone shares a file or folder with your address, it appears here. What you share with others is under <a href="/shares">Sharing</a>.</div>
% }

@@ not_shared.html.ep
% layout 'drive', title => 'Not shared with you';
<nav class="breadcrumb" aria-label="Where you are"><a href="/">Home</a><span class="breadcrumb__sep">/</span><a href="/shared">Shared with me</a></nav>
<div class="empty"><div class="empty__title">This is not shared with you.</div>Whoever shared it may have taken it back, moved it, or deleted it. <a href="/shared">Back to Shared with me</a>.</div>

@@ gone.html.ep
% layout 'public', title => 'Not here';
<div class="empty"><div class="empty__title">This link is not here.</div>It may have expired, or whoever shared it took it back. Ask them for a new one.</div>

@@ paused.html.ep
% layout 'public', title => 'Paused';
<div class="empty"><div class="empty__title">This link is paused.</div>The account that shared it is limited for now, so its links do not open. It may work again later.</div>

@@ sync.html.ep
% layout 'drive', title => 'Sync to a device';
<nav class="breadcrumb" aria-label="Where you are"><a href="/">Home</a><span class="breadcrumb__sep">/</span><span aria-current="page">Sync to a device</span></nav>
<h1>Sync to a device</h1>
% if ($webdav) {
<p>Your folder is also a WebDAV share. Phones, laptops and file managers mount it with your account:</p>
<pre class="dav">Address:   <%= $dav %>
Username:  <%= $email %>
Password:  your account password, or a personal API token (the account page's Tokens)</pre>
<ul class="sync-list">
<li><strong>Windows</strong>: File Explorer, This PC, "Map network drive", the address above.</li>
<li><strong>macOS</strong>: Finder, Go, "Connect to Server", the address above.</li>
<li><strong>GNOME Files / KDE Dolphin</strong>: Other Locations, <code><%= $dav =~ s/^https/davs/r %></code>.</li>
<li><strong>Linux, from the command line</strong> (a mount any program can use):
<pre class="dav">sudo apt install davfs2          # dnf install davfs2 on Fedora/RHEL
sudo mkdir -p <%= $mount %>
sudo mount -t davfs <%= $dav %> <%= $mount %> -o uid=$(id -u),gid=$(id -g)</pre>
The mount asks for the username and password above; to mount without a prompt, put the three on one line in <code>/etc/davfs2/secrets</code> (mode 0600): the address, your address, the password.</li>
<li><strong>Android / iOS</strong>: a file manager with WebDAV (Solid Explorer, Documents, Cx File Explorer, ...), the address above.</li>
</ul>
<p class="drive-foot">Everything you see on this page is in that share, and the other way round. The share speaks WebDAV with locks, so programs that open files in place work too. What you delete there goes to the trash, like here. A token of its own for a phone means the phone never holds your password, and a read-only token means it can only read.</p>
% } else {
<div class="banner banner--error" role="status">Syncing this folder to a device is not switched on here: the WebDAV share is the <code>webdav</code> feature, which your administrator turns on with <code>sudo hearth enable webdav</code>. The page, the links and the API work as before.</div>
% }
