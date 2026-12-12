package Hearth::Drive::App;
use Mojo::Base 'Hearth::App', -signatures;
use Mojo::UserAgent;
use Mojo::ByteStream;
use Mojo::Util qw(xml_escape url_escape encode decode);
use Mojolicious::Types;
use Hearth;
use Hearth::Drive::Store;
use Hearth::Drive::Trash;
use Hearth::Util qw(parse_size size_text);

# The drive page: the account's files, behind the login. Runs as hearth-drive
# behind nginx (drive.<base_domain>, a web site with auth); reads the session
# cookie itself (identity.sessions) and sends strangers to sign in. The folder
# is <root>/<account id>/, the same one nginx serves as WebDAV under /dav/.
#
# The page is laid out like a desktop file manager, on the suite's shared look
# (Hearth::Theme): the folder tree down the left (opened along the current path,
# the rest fetched when an arrow is clicked), Shared with me, Sharing, Trash and
# Storage under it, and the current folder's sub-folders and files on the right --
# Name, Size, Shared (who the item is shared with: people and public links, made
# and taken back from the row), Uploaded, Type.
#
#   GET  /healthz             {"ok":true,"hearthd":"0.38.0","db":"ok","root":"ok"}
#   GET  /                    the top folder;  GET /f/<path>  a folder
#   GET  /d/<path>            download a file (?inline=1 to show it)   (the placeholder is *rel: 'path' is Mojolicious' own)
#   GET  /search?q=           files and folders whose name contains q, anywhere in the folder (capped)
#   GET  /api/tree?dir=<path> JSON: the sub-folders of a folder { dir, folders: [ { name, rel, children } ] } (the tree's arrows)
#   POST /upload              dir + file(s)            POST /mkdir    dir + name
#   POST /rename              path + name              POST /delete   path (to the trash: <folder>/.Trash/)
#   GET  /trash               what is in the trash;    POST /trash/restore | /trash/destroy  name;  POST /trash/empty
#   POST /share               path + expires (1|7|30|0 days) [+ back]: a public link;  POST /shares/revoke  token [+ path, back]
#   POST /grant               path + email [+ back]: share with the account that address belongs to (its own or an alias);
#                             POST /grants/revoke  grant_id [+ path, back];  GET /shares  everything shared: people and links
#   GET  /shared              what others shared with me;  GET /shared/<grant_id>  a shared folder's listing (a shared
#                             file: the download);  GET /shared/<grant_id>/<path>  inside the folder (a file downloads).
#                             Only the account it was shared with gets anything here; everyone else a 404. Read-only.
#   GET  /s/<token>           PUBLIC, no account: the shared file (streamed), or a folder's listing;  GET /s/<token>/<path>  inside it
#   GET  /sync                how to mount the folder as WebDAV
#   GET  /dav-auth            for nginx's auth_request on /dav/: asks the login service who this is (the
#                             request's Authorization or cookie, passed on), answers 200 with X-Hearth-* and
#                             X-Remote-User, 401 with the login's WWW-Authenticate, or 403 when a PUT would
#                             take the folder over its quota (nginx turns that into 507)
# POSTs must come from a page of ours (Origin or Referer under base_domain). A POST sent with
# "Accept: application/json" (the page's own script) is answered in JSON instead of a redirect:
# /upload { ok, uploaded, skipped }, /share, /shares/revoke, /grant and /grants/revoke { ok, links,
# people, summary, notice } (ok false when nothing changed: no account with that address, say).
# Sharing with a person (drive.grants) keeps the two ends' account ids and the address the owner
# typed; the shared path is served from the owner's folder, confined to it like a link's. A path
# that was renamed or trashed is simply not there any more (404), for a link and a grant alike.
# The quota: features.drive.quota for everyone (0: unlimited), drive.quotas per account.
# What a folder uses is drive.usage, a running total (Hearth::Drive::Store::fresh_usage).
# Paths are relative to the folder: no empty, '.', '..' or control-character
# components, never under .Trash, and the real path must stay under the folder
# (a symlink cannot lead out). The public handlers never look at who is asking:
# the token is the whole credential, and nginx strips the identity headers on /s/.
# Names on disk are bytes (UTF-8 as the uploads wrote them); they are decoded for the
# page (dname) and encoded again in the links (rel_url), so "Café.jpg" reads as such.

sub fcfg ($self) { return $self->feature('drive') }
sub root        ($self) { return $ENV{HEARTH_DRIVE_ROOT} // $self->fcfg->{root} // '/srv/hearth/drive' }
sub max_file_mb ($self) { return $self->fcfg->{max_file_mb} // 2048 }
sub trash_days  ($self) { return $self->fcfg->{trash_days} // 30 }
sub quota_mb    ($self) { my $q = $self->fcfg->{quota} // 0; return 0 if $q =~ /^(0|unlimited|none)$/i; return parse_size($q) // 0 }
sub login_listen ($self) { return ($self->feature('login')->{listen} // 'http://127.0.0.1:8081') =~ s{/+$}{}r }
sub store ($self, @set) { return $self->store_for('store', 'Hearth::Drive::Store', @set) }
sub schema_ok ($self) { return $self->{schema_ok} ||= eval { $self->store->table_ok } ? 1 : 0 }    # once there, it stays
# who is this, for /dav-auth: the login service's /auth with the request's credentials, as
# { status, headers => { 'X-Hearth-Account' => ..., 'WWW-Authenticate' => ... } } (a fake in tests)
has auth_check => sub ($self) {
    my $ua = Mojo::UserAgent->new(connect_timeout => 3, request_timeout => 5);
    return sub ($authorization, $cookie) {
        my %h = (defined $authorization ? (Authorization => $authorization) : (), defined $cookie ? (Cookie => $cookie) : ());
        my $res = $ua->get($self->login_listen . '/auth' => \%h)->result;
        return { status => $res->code, headers => { map { $_ => $res->headers->header($_) } grep { defined $res->headers->header($_) } qw(X-Hearth-Account X-Hearth-Email X-Hearth-Roles X-Remote-User WWW-Authenticate) } };
    };
};

# the account's limit in bytes (0: none), and what it uses: the running total in drive.usage,
# recounted once when missing, stale or old (never on every request); without the table yet, a count
sub limit_bytes ($self, $id) {
    my $mb = eval { $self->schema_ok ? $self->store->quota_for($id) : undef } // $self->quota_mb;
    return $mb * 1048576;
}
sub usage ($self, $id) {
    my $dir = $self->root . "/$id";
    my $u = eval { $self->schema_ok ? $self->store->fresh_usage($id, $dir) : undef };
    $self->log->warn("usage of account $id: $@") if $@;
    return $u->{bytes} if $u;
    my (undef, $bytes) = Hearth::Drive::Store::count_folder($dir);
    return $bytes;
}
# what we wrote or removed ourselves, or let WebDAV write with a known size
sub add_usage ($self, $id, $bytes, $files = 0) {
    return unless $bytes || $files;
    eval { $self->store->add_usage($id, $bytes, $files) } or $self->log->warn("usage of account $id: $@") if $self->schema_ok;
    return;
}
# WebDAV did something whose effect we cannot know: the next use recounts
sub stale_usage ($self, $id) {
    eval { $self->store->mark_stale($id) } or $self->log->warn("usage of account $id: $@") if $self->schema_ok;
    return;
}

# ---- names, links, types ---------------------------------------------------------------------
# a name from the disk (bytes), as the page shows it
sub dname ($n) { return decode('UTF-8', $n) // $n }
# a relative path in a URL: every segment percent-encoded (UTF-8), the slashes kept
sub rel_url ($rel) { return join '/', map { url_escape(encode('UTF-8', $_), '^A-Za-z0-9\-._~') } split m{/}, ($rel // '') }
sub folder_url ($rel) { return length($rel // '') ? '/f/' . rel_url($rel) : '/' }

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

# small line icons in the text colour, one per type word (and the folder)
my $FILE = '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/>';
my %ICON = (
    Folder       => '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    Image        => '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="8.5" cy="10" r="1.5"/><path d="M3 17l5-5 4 4 3-3 6 6"/>',
    Video        => '<rect x="3" y="6" width="13" height="12" rx="2"/><path d="M16 10l5-3v10l-5-3z"/>',
    Audio        => '<path d="M9 18V6l10-2v12"/><circle cx="6.5" cy="18" r="2.5"/><circle cx="16.5" cy="16" r="2.5"/>',
    PDF          => $FILE . '<path d="M9 13h6M9 17h3"/>',
    Document     => $FILE . '<path d="M9 12h6M9 15h6M9 18h4"/>',
    Spreadsheet  => '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 10h18M3 15h18M10 4v16"/>',
    Presentation => '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M12 16v4M8 20h8"/>',
    Text         => $FILE . '<path d="M9 13h6M9 16h6M9 19h3"/>',
    Archive      => '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M12 3v4M12 9v2M12 13v2M10 17h4"/>',
    Code         => '<path d="M8 8l-4 4 4 4M16 8l4 4-4 4M14 5l-4 14"/>',
    File         => $FILE,
);
sub icon_svg ($type) {
    my $d = $ICON{$type} // $ICON{File};
    return '<svg class="icon icon--' . lc($type) . qq{" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">$d</svg>};
}
my $CHEVRON = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6"/></svg>';

# ---- the folder tree ---------------------------------------------------------------------------
# the sub-folders of a folder, alphabetical (case-insensitive); dot entries and symlinks left out:
# [ { name, rel, children => 0|1 } ]  (children: has it sub-folders of its own, for the arrow)
sub subfolders ($dir, $rel) {
    opendir my $dh, $dir or return [];
    my @out;
    for my $n (sort { lc $a cmp lc $b || $a cmp $b } grep { !/^\./ } readdir $dh) {
        lstat "$dir/$n" or next;
        next unless -d _;
        my $dn = dname($n);
        push @out, { name => $dn, rel => (length $rel ? "$rel/$dn" : $dn), children => has_subfolder("$dir/$n") };
    }
    closedir $dh;
    return \@out;
}
sub has_subfolder ($dir) {
    opendir my $dh, $dir or return 0;
    while (defined(my $n = readdir $dh)) { next if $n =~ /^\./; lstat "$dir/$n" or next; return 1 if -d _ }
    return 0;
}
# the tree opened along <rel>: the top level, and the sub-folders (kids) of every folder on the way
sub tree_path ($home, $rel) { return _tree_along($home, '', [ grep { length } split m{/}, $rel // '' ], 0) }
sub _tree_along ($dir, $prel, $parts, $depth) {
    my $list = subfolders($dir, $prel);
    return $list if $depth >= @$parts;
    for my $f (@$list) { $f->{kids} = _tree_along("$dir/" . encode('UTF-8', $f->{name}), $f->{rel}, $parts, $depth + 1) if $f->{name} eq $parts->[$depth] }
    return $list;
}
# the whole tree (for a browser without scripts), up to a budget of folders: ($tree, $cut_short)
sub tree_full ($home, $budget = 500) {
    my $left = $budget;
    my $t = _tree_all($home, '', \$left);
    return ($t, $left <= 0 ? 1 : 0);
}
sub _tree_all ($dir, $prel, $left) {
    my $list = subfolders($dir, $prel);
    for my $f (@$list) {
        last if $$left <= 0;
        $$left--;
        $f->{kids} = $f->{children} ? _tree_all("$dir/" . encode('UTF-8', $f->{name}), $f->{rel}, $left) : [];
    }
    return $list;
}
# the tree as HTML: nested lists; a folder with children gets an arrow (a link to the folder, which
# the page's script turns into expand-in-place), the current folder is marked. full => 1 draws the
# whole tree with no arrows.
sub tree_html ($nodes, $current, %o) {
    return '' unless @$nodes;
    my $h = '<ul class="tree__list">';
    for my $n (@$nodes) {
        my $url = xml_escape(folder_url($n->{rel}));
        my $open = $n->{kids} && @{ $n->{kids} } ? 1 : 0;
        my $active = defined $current && $n->{rel} eq $current;
        $h .= '<li><div class="tree__row' . ($active ? ' is-active' : '') . '" data-rel="' . xml_escape($n->{rel}) . '">';
        if ($n->{children} && !$o{full}) {
            $h .= qq{<a class="tree__toggle" href="$url" data-children="1" aria-expanded="} . ($open ? 'true' : 'false') . '" aria-label="' . ($open ? 'Collapse ' : 'Expand ') . xml_escape($n->{name}) . qq{">$CHEVRON</a>};
        }
        else { $h .= '<span class="tree__toggle is-leaf"></span>' }
        $h .= qq{<a class="tree__name" href="$url"} . ($active ? ' aria-current="page"' : '') . '>' . icon_svg('Folder') . '<span>' . xml_escape($n->{name}) . '</span></a></div>';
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
    $self->helper(rel_url => sub ($c, $rel) { rel_url($rel) });
    $self->helper(folder_url => sub ($c, $rel) { folder_url($rel) });
    $self->helper(type_word => sub ($c, $name, $is_dir = 0) { type_word($name, $is_dir) });
    $self->helper(drive_icon => sub ($c, $type) { Mojo::ByteStream->new(icon_svg($type)) });
    $self->helper(share_summary => sub ($c, $links, $people = []) { share_summary($links, $people) });
    $self->helper(link_expiry => sub ($c, $l) { link_expiry($l) });
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    $r->get('/dav-auth')->to('main#dav_auth');
    # public: the token is the credential (never a session, never an identity header)
    $r->get('/s/:token' => [token => qr/[A-Za-z0-9_-]{22,128}/])->to('main#shared', rel => '');
    $r->get('/s/:token/*rel' => [token => qr/[A-Za-z0-9_-]{22,128}/])->to('main#shared');
    $r->any('/s/*whatever')->to('main#gone');
    my $me = $r->under('/')->to('main#signed_in');
    $me->get('/')->to('main#browse', rel => '');
    $me->get('/f/*rel')->to('main#browse');
    $me->get('/d/*rel')->to('main#download');
    $me->get('/search')->to('main#search');
    $me->get('/api/tree')->to('main#api_tree');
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
    $act->post('/trash/restore')->to('main#trash_restore');
    $act->post('/trash/destroy')->to('main#trash_destroy');
    $act->post('/trash/empty')->to('main#trash_empty');
    $act->post('/share')->to('main#share');
    $act->post('/shares/revoke')->to('main#share_revoke');
    $act->post('/grant')->to('main#grant');
    $act->post('/grants/revoke')->to('main#grant_revoke');
}

package Hearth::Drive::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;
use Mojo::Util qw(encode);
use Cwd ();
use Hearth;
use Hearth::Drive::Trash;
use Hearth::Util qw(size_text);

use constant { SEARCH_CAP => 200, SEARCH_DIRS => 5000 };

sub healthz ($c) {
    my $root = -d $c->app->root && -w _ ? 'ok' : 'not writable';
    return $c->health($root eq 'ok', root => $root);
}

# the account's folder, made on first use. A new directory inherits the root's setgid bit
# and group (www-data, so nginx's door shares it) from its parent; the unit's RestrictSUIDSGID
# forbids asking for the bit, so it is never asked for (mkdir 0770, no chmod).
sub home ($c) {
    my $dir = $c->app->root . '/' . $c->current->{account_id};
    unless (-d $dir) { mkdir $dir, 0770 or die "cannot create $dir: $!\n" }
    return $dir;
}
sub trash ($c) { return Hearth::Drive::Trash->new(home => $c->home) }

# a relative path from the request, cleaned: ('a/b', '/home/a/b') or () when it will not do.
# home => another folder than the visitor's (a share's owner); the trash is never reached this way.
# The path is bytes (UTF-8), as the disk has it; the rel stays characters, as the page shows it.
sub resolve ($c, $rel, %o) {
    $rel //= '';
    $rel =~ s{\\}{/}g;
    my @parts = grep { length } split m{/+}, $rel;
    for (@parts) { return () if $_ eq '.' || $_ eq '..' || /[\x00-\x1f\x7f]/ }
    return () if @parts && $parts[0] eq '.Trash';
    my $home = $o{home} // $c->home;
    my $path = join '/', $home, map { encode('UTF-8', $_) } @parts;
    # the real path (of the deepest existing part) stays under the folder: no symlink leads out
    my $probe = $path;
    $probe =~ s{/[^/]+$}{} while !-e $probe && $probe ne $home;
    my $real = Cwd::realpath($probe) // return ();
    my $rhome = Cwd::realpath($home) // return ();
    return () unless $real eq $rhome || index($real, "$rhome/") == 0;
    return (join('/', @parts), $path);
}
sub bad ($c, $msg = 'That path will not do.') { return $c->render(text => "$msg\n", status => 400) }
sub missing ($c, $what = 'file or folder') { return $c->render(text => "No such $what.\n", status => 404) }
sub wants_json ($c) { return ($c->req->headers->accept // '') =~ m{application/json} ? 1 : 0 }

# what every signed-in page carries: the folder tree opened along $rel (undef: no folder is
# current), the whole tree for a browser without scripts, the trash's count, how many things others
# shared with me, the use against the quota, and the flash from the last action
sub frame ($c, $rel = undef) {
    my $home = $c->home;
    my $id = $c->current->{account_id};
    my ($full, $cut) = Hearth::Drive::App::tree_full($home);
    $c->stash(tree => Hearth::Drive::App::tree_html(Hearth::Drive::App::tree_path($home, $rel), $rel),
              tree_full => Hearth::Drive::App::tree_html($full, $rel, full => 1), tree_cut => $cut, rel => $rel,
              used => $c->app->usage($id), limit => $c->app->limit_bytes($id), trashed => $c->trash->count, shared_count => scalar @{ $c->grants_for_me },
              notice => $c->flash('notice'), error => $c->flash('error'));
    return $c;
}
# the owner's live links by path: { rel => [ { token, url, kind, expires_at, downloads }, ... ] }
sub links_by_rel ($c) {
    my $links = eval { $c->app->schema_ok ? $c->app->store->shares_of($c->current->{account_id}) : [] } // [];
    my %by;
    push @{ $by{ $_->{rel} } }, { %$_, url => $c->share_url($_->{token}) } for grep { !$_->{expired} } @$links;
    return \%by;
}
# the people the owner shared with, by path: { rel => [ { grant_id, address, grantee_id, created_at }, ... ] }
sub people_by_rel ($c) {
    my $grants = eval { $c->app->schema_ok ? $c->app->store->grants_of($c->current->{account_id}) : [] } // [];
    my %by;
    push @{ $by{ $_->{rel} } }, $_ for reverse @$grants;      # oldest first in a row: the list reads in the order they were added
    return \%by;
}
# what others shared with me (the owners active), newest first; nothing before the schema is there
sub grants_for_me ($c) { return eval { $c->app->schema_ok ? $c->app->store->grants_for($c->current->{account_id}) : [] } // [] }
# what is in a folder, sub-folders first then files, each alphabetical (case-insensitive); dot
# entries (the trash among them) and symlinks are not shown (nor followed)
sub list_dir ($c, $path, $rel) {
    opendir my $dh, $path or return undef;
    my (@dirs, @files);
    for my $n (sort { lc $a cmp lc $b || $a cmp $b } grep { !/^\./ } readdir $dh) {
        my @st = lstat "$path/$n" or next;
        next if -l _;
        my $is_dir = -d _ ? 1 : 0;
        my $dn = Hearth::Drive::App::dname($n);
        push @{ $is_dir ? \@dirs : \@files }, { name => $dn, rel => (length $rel ? "$rel/$dn" : $dn), is_dir => $is_dir, size => $st[7], mtime => $st[9], type => Hearth::Drive::App::type_word($n, $is_dir) };
    }
    closedir $dh;
    return [ @dirs, @files ];
}
sub crumbs ($rel) {
    my (@c, $acc);
    for my $p (grep { length } split m{/}, $rel // '') { $acc = defined $acc ? "$acc/$p" : $p; push @c, { name => $p, rel => $acc } }
    return \@c;
}

sub browse ($c) {
    my ($rel, $path) = $c->resolve($c->stash('rel'));
    return $c->bad unless defined $rel;
    return $c->missing('folder') unless -d $path;
    my $items = $c->list_dir($path, $rel) // return $c->render(text => "Cannot read that folder.\n", status => 500);
    $c->frame($rel);
    $c->stash(crumbs => crumbs($rel), items => $items, links => $c->links_by_rel, people => $c->people_by_rel, name => (length $rel ? $rel =~ s{.*/}{}r : 'My Drive'), back => $rel, q => '');
    return $c->render('browse');
}

# the names under the folder that contain q (case-insensitive), breadth first so the shallow
# ones come first, SEARCH_CAP results from at most SEARCH_DIRS folders: fast on any drive
sub search ($c) {
    my $q = $c->param('q') // '';
    $q =~ s/^\s+|\s+$//g;
    my (@dirs, @files, $more);
    if (length $q) {
        my $needle = lc encode('UTF-8', $q);          # the names on disk are bytes
        my @queue = ([ $c->home, '' ]);
        my $seen = 0;
      WALK: while (my $next = shift @queue) {
            my ($dir, $rel) = @$next;
            last if ++$seen > SEARCH_DIRS;
            opendir my $dh, $dir or next;
            for my $n (grep { !/^\./ } readdir $dh) {
                my @st = lstat "$dir/$n" or next;
                next if -l _;
                my $is_dir = -d _ ? 1 : 0;
                my $dn = Hearth::Drive::App::dname($n);
                my $r = length $rel ? "$rel/$dn" : $dn;
                push @queue, [ "$dir/$n", $r ] if $is_dir;
                next if index(lc $n, $needle) < 0;
                if (@dirs + @files >= SEARCH_CAP) { $more = 1; last WALK }
                push @{ $is_dir ? \@dirs : \@files }, { name => $dn, rel => $r, parent => $rel, is_dir => $is_dir, size => $st[7], mtime => $st[9], type => Hearth::Drive::App::type_word($n, $is_dir) };
            }
            closedir $dh;
        }
    }
    my $by = sub { lc $a->{name} cmp lc $b->{name} || $a->{rel} cmp $b->{rel} };
    $c->frame(undef);
    $c->stash(q => $q, items => [ (sort $by @dirs), (sort $by @files) ], more => ($more ? 1 : 0), links => $c->links_by_rel, people => $c->people_by_rel, name => 'Search');
    return $c->render('search');
}

# the tree's arrows: a folder's sub-folders as JSON
sub api_tree ($c) {
    $c->res->headers->cache_control('no-store');
    my ($rel, $path) = $c->resolve($c->param('dir'));
    return $c->render(json => { error => 'that path will not do' }, status => 400) unless defined $rel;
    return $c->render(json => { error => 'no such folder' }, status => 404) unless -d $path;
    return $c->render(json => { dir => $rel, folders => [ map { { name => $_->{name}, rel => $_->{rel}, children => ($_->{children} ? \1 : \0) } } @{ Hearth::Drive::App::subfolders($path, $rel) } ] });
}

# a file, as a download (or inline) with its type and size
sub _send ($c, $path, $name, $inline = 0) {
    my $safe = $name =~ s/["\r\n\\]/_/gr;
    $c->res->headers->content_disposition(($inline ? 'inline' : 'attachment') . qq{; filename="$safe"; filename*=UTF-8''} . Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', $name)));
    $c->res->headers->content_type($c->app->types->file_type($name) // 'application/octet-stream');
    return $c->reply->file($path);
}
sub download ($c) {
    my ($rel, $path) = $c->resolve($c->stash('rel'));
    return $c->bad unless defined $rel && length $rel;
    return $c->missing('file') unless -f $path && !-l $path;
    return $c->_send($path, $rel =~ s{.*/}{}r, $c->param('inline'));
}

sub _back ($c, $rel) { return $c->redirect_to(Hearth::Drive::App::folder_url($rel)) }
# after an action: JSON for the page's script, else back to the folder
sub _done ($c, $rel, %json) { return $c->wants_json ? $c->render(json => { ok => \1, %json }) : $c->_back($rel) }
sub _name_ok ($n) { return Hearth::Drive::Trash::ok_name($n) }

sub upload ($c) {
    my ($rel, $dir) = $c->resolve($c->param('dir'));
    return $c->bad unless defined $rel;
    return $c->missing('folder') unless -d $dir;
    my @ups = @{ $c->req->every_upload('file') };
    return $c->bad('Nothing was uploaded.') unless @ups;
    my $max = $c->app->max_file_mb * 1048576;
    my $id = $c->current->{account_id};
    my ($limit, $used) = ($c->app->limit_bytes($id), $c->app->usage($id));
    my ($n, @skipped) = (0);
    for my $u (@ups) {
        my $name = $u->filename // '';
        $name =~ s{.*[/\\]}{};
        if (!_name_ok($name)) { push @skipped, ($name || 'a file') . ' (not a usable name)'; next }
        if ($u->size > $max) { push @skipped, "$name (bigger than " . $c->app->max_file_mb . ' MB)'; next }
        my $file = "$dir/" . encode('UTF-8', $name);
        my $was = -f $file ? -s _ : undef;
        if ($limit && $used - ($was // 0) + $u->size > $limit) { push @skipped, "$name (over your quota of " . size_text($limit / 1048576) . ')'; next }
        $u->move_to($file);
        chmod 0660, $file;
        $used += $u->size - ($was // 0);
        $c->app->add_usage($id, $u->size - ($was // 0), defined $was ? 0 : 1);
        $n++;
    }
    $c->flash(notice => ($n == 1 ? '1 file uploaded.' : "$n files uploaded.") . (@skipped ? ' Skipped: ' . join(', ', @skipped) : '')) if $n || @skipped;
    return $c->_done($rel, uploaded => $n, skipped => \@skipped);
}

sub mkdir ($c) {
    my ($rel, $dir) = $c->resolve($c->param('dir'));
    return $c->bad unless defined $rel;
    my $name = $c->param('name') // '';
    $name =~ s/^\s+|\s+$//g;
    return $c->bad('That folder name will not do.') unless _name_ok($name);
    my $new = "$dir/" . encode('UTF-8', $name);
    if (-e $new) { $c->flash(error => "There is already something called $name here."); return $c->_back($rel) }
    mkdir $new, 0770 or return $c->render(text => "Cannot create the folder: $!\n", status => 500);   # setgid inherited from the parent
    $c->flash(notice => "Folder $name created.");
    return $c->_back($rel);
}

sub rename ($c) {
    my ($rel, $path) = $c->resolve($c->param('path'));
    return $c->bad unless defined $rel && length $rel;
    return $c->missing unless -e $path && !-l $path;
    my $name = $c->param('name') // '';
    $name =~ s/^\s+|\s+$//g;
    return $c->bad('That name will not do.') unless _name_ok($name);
    my $parent = $rel =~ s{/?[^/]+$}{}r;
    my $to = ($path =~ s{/[^/]+$}{}r) . '/' . encode('UTF-8', $name);
    if (-e $to) { $c->flash(error => "There is already something called $name here."); return $c->_back($parent) }
    rename $path, $to or return $c->render(text => "Cannot rename: $!\n", status => 500);
    $c->flash(notice => 'Renamed to ' . $name . '.');
    return $c->_back($parent);
}

# to the trash (still on disk, still counted); the trash page deletes for good
sub delete ($c) {
    my ($rel, $path) = $c->resolve($c->param('path'));
    return $c->bad unless defined $rel && length $rel;
    return $c->missing unless -e $path || -l $path;
    my $parent = $rel =~ s{/?[^/]+$}{}r;
    my $name = $rel =~ s{.*/}{}r;
    my $is_dir = -d $path && !-l $path;
    my $ok = eval { $c->trash->add($rel); 1 };
    unless ($ok) { my $e = $@ =~ s/\n$//r; return $e =~ /will not do/ ? $c->bad($e) : $c->render(text => "$e\n", status => 500) }
    $c->flash(notice => ($is_dir ? "Folder $name" : $name) . ' moved to the trash.');
    return $c->_back($parent);
}

sub trash_list ($c) {
    $c->frame(undef);
    $c->stash(items => $c->trash->list, name => 'Trash');
    return $c->render('trash');
}
sub _trash_name ($c) { my $n = $c->param('name') // ''; return Hearth::Drive::Trash::ok_name($n) ? $n : undef }
sub trash_restore ($c) {
    my $name = $c->_trash_name // return $c->bad('That name will not do.');
    my $to = eval { $c->trash->restore($name) };
    if (!defined $to) { my $e = $@ =~ s/\n$//r; return $e =~ /not in the trash/ ? $c->missing('item in the trash') : $c->render(text => "$e\n", status => 500) }
    my $dir = $to =~ m{(.*)/} ? $1 : '';
    $c->flash(notice => "$name restored to " . (length $dir ? $dir : 'the top folder') . '.');
    return $c->redirect_to('/trash');
}
sub trash_destroy ($c) {
    my $name = $c->_trash_name // return $c->bad('That name will not do.');
    my ($files, $bytes) = eval { $c->trash->destroy($name) };
    if ($@) { my $e = $@ =~ s/\n$//r; return $e =~ /not in the trash/ ? $c->missing('item in the trash') : $c->render(text => "$e\n", status => 500) }
    $c->app->add_usage($c->current->{account_id}, -$bytes, -$files);
    $c->flash(notice => "$name deleted for good.");
    return $c->redirect_to('/trash');
}
sub trash_empty ($c) {
    my ($items, $files, $bytes) = $c->trash->empty;
    $c->app->add_usage($c->current->{account_id}, -$bytes, -$files);
    $c->flash(notice => $items ? 'The trash is empty.' : 'The trash was empty already.');
    return $c->redirect_to('/trash');
}

# ---- sharing: by link, and with a person --------------------------------------------------------
sub share_url ($c, $token) { my $u = $c->req->url->to_abs; return ($u->scheme // 'https') . '://' . $u->host . "/s/$token" }
# what an item is shared as, for the row's panel: { ok, people => [ { grant_id, address, since } ],
# links => [ { token, url, expires, downloads } ], summary, notice }; ok => 0 when the action changed nothing
sub share_payload ($c, $rel, $notice = undef, $ok = 1) {
    my $links = $c->links_by_rel->{$rel} // [];
    my $people = $c->people_by_rel->{$rel} // [];
    return { ok => ($ok ? \1 : \0), summary => Hearth::Drive::App::share_summary($links, $people), (defined $notice ? (notice => $notice) : ()),
             people => [ map { { grant_id => $_->{grant_id} + 0, address => $_->{address}, since => Hearth::App::stamp($_->{created_at}) } } @$people ],
             links => [ map { { token => $_->{token}, url => $_->{url}, expires => Hearth::Drive::App::link_expiry($_), downloads => $_->{downloads} + 0 } } @$links ] };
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
        my ($rel, $path) = $c->resolve($b);
        return $c->_back($rel) if defined $rel && -d $path;
    }
    return $c->redirect_to('/shares');
}
sub share ($c) {
    return $c->render(text => "Sharing needs the drive schema (sudo hearth apply).\n", status => 503) unless $c->app->schema_ok;
    my ($rel, $path) = $c->resolve($c->param('path'));
    return $c->bad unless defined $rel && length $rel;
    return $c->missing unless -e $path && !-l $path;
    my $days = $c->param('expires') // 7;
    return $c->bad('That expiry will not do.') unless $days =~ /^(0|1|7|30)$/;
    my $token = $c->app->store->create_share($c->current->{account_id}, $rel, (-d $path ? 'folder' : 'file'), $days);
    my $notice = 'Link made for ' . ($rel =~ s{.*/}{}r) . ($days ? ", good for $days day" . ($days == 1 ? '' : 's') : ', with no expiry') . '.';
    return $c->render(json => { %{ $c->share_payload($rel, $notice) }, token => $token, url => $c->share_url($token) }) if $c->wants_json;
    $c->flash(notice => "$notice Copy it below.", new => $token);
    return $c->_back_to;
}
# everything the account shares: with whom (people) and by link
sub shares ($c) {
    my @links = $c->app->schema_ok ? @{ $c->app->store->shares_of($c->current->{account_id}) } : ();
    $_->{url} = $c->share_url($_->{token}) for @links;
    my @people = $c->app->schema_ok ? @{ $c->app->store->grants_of($c->current->{account_id}) } : ();
    $c->frame(undef);
    $c->stash(links => \@links, people => \@people, new => $c->flash('new'), name => 'Sharing');
    return $c->render('shares');
}
sub share_revoke ($c) {
    my $token = $c->param('token') // '';
    return $c->bad('That link will not do.') unless $token =~ /^[A-Za-z0-9_-]{22,128}$/;
    my $n = $c->app->schema_ok ? $c->app->store->revoke_share($token, $c->current->{account_id}) : 0;
    my $notice = $n ? 'The link is gone; it will not work any more.' : 'That link was not yours or was gone already.';
    if ($c->wants_json) { my ($rel) = $c->resolve($c->param('path')); return $c->render(json => $c->share_payload($rel // '', $notice, $n)) }
    $c->flash($n ? 'notice' : 'error', $notice);
    return $c->_back_to;
}
# share with a person: the address names an account (its own or an alias); an unknown address, a paused
# alias or an account that is not active all get the same answer, so nothing about anyone is given away
sub grant ($c) {
    return $c->render(text => "Sharing needs the drive schema (sudo hearth apply).\n", status => 503) unless $c->app->schema_ok;
    my ($rel, $path) = $c->resolve($c->param('path'));
    return $c->bad unless defined $rel && length $rel;
    return $c->missing unless -e $path && !-l $path;
    my $name = $rel =~ s{.*/}{}r;
    my ($notice, $ok) = ('', 0);
    if (my $who = $c->account_by_address($c->param('email'))) {
        if ($who->{account_id} == $c->current->{account_id}) { $notice = 'That is your own address.' }
        else {
            my $gid = $c->app->store->create_grant($c->current->{account_id}, $rel, (-d $path ? 'folder' : 'file'), $who->{account_id}, $who->{address});
            ($notice, $ok) = $gid ? ("$name is now shared with $who->{address}.", 1) : ("$name was shared with $who->{address} already.", 0);
        }
    }
    else { $notice = 'No account with that address.' }
    return $c->render(json => $c->share_payload($rel, $notice, $ok)) if $c->wants_json;
    $c->flash($ok ? 'notice' : 'error', $notice);
    return $c->_back_to;
}
sub grant_revoke ($c) {
    my $gid = $c->param('grant_id') // '';
    return $c->bad('That grant will not do.') unless $gid =~ /^\d{1,18}$/;
    my $g = $c->app->schema_ok ? $c->app->store->grant($gid) : undef;
    my $n = $g && $g->{account_id} == $c->current->{account_id} ? $c->app->store->revoke_grant($gid, $c->current->{account_id}) : 0;
    my $notice = $n ? "$g->{address} no longer sees " . ($g->{rel} =~ s{.*/}{}r) . '.' : 'That was not yours or was gone already.';
    if ($c->wants_json) { my ($rel) = $c->resolve($c->param('path')); return $c->render(json => $c->share_payload($rel // '', $notice, $n)) }
    $c->flash($n ? 'notice' : 'error', $notice);
    return $c->_back_to;
}

# what others shared with me: the list, and each one served read-only out of its owner's folder
sub shared_list ($c) {
    my $list = $c->grants_for_me;
    for my $g (@$list) {                           # a path the owner renamed or trashed since is not there any more; say so instead of a dead link
        my $home = $c->app->root . "/$g->{account_id}";
        my ($rel, $path) = -d $home ? $c->resolve($g->{rel}, home => $home) : ();
        $g->{gone} = defined $rel && -e $path && !-l $path ? 0 : 1;
        $g->{name} = $g->{rel} =~ s{.*/}{}r;
        $g->{type} = Hearth::Drive::App::type_word($g->{name}, $g->{kind} eq 'folder');
    }
    $c->frame(undef);
    $c->stash(items => $list, name => 'Shared with me');
    return $c->render('shared_list');
}
sub not_shared ($c) {
    $c->frame(undef);
    return $c->render('not_shared', status => 404, name => 'Shared with me');   # the sidenav keeps Shared with me marked
}
sub shared_item ($c) {
    my $g = $c->app->schema_ok ? eval { $c->app->store->grant($c->stash('gid')) } : undef;
    return $c->not_shared unless $g && $g->{grantee_id} == $c->current->{account_id};
    return $c->_serve_shared($g, "/shared/$g->{grant_id}", gone => sub { $c->not_shared }, grant => $g);
}

# PUBLIC: what a link shows. Nothing here reads the session or the identity headers: the
# token is looked up, the owner's folder comes from the row, and every path is confined to
# the shared file or folder (the real path must stay inside it: no symlink leads out).
sub gone ($c) {
    $c->res->headers->header('X-Robots-Tag' => 'noindex, nofollow');
    return $c->render('gone', status => 404, token => '');
}
sub shared ($c) {
    $c->res->headers->header('X-Robots-Tag' => 'noindex, nofollow');
    my $token = $c->stash('token');
    my $s = $c->app->schema_ok ? eval { $c->app->store->share($token) } : undef;
    return $c->gone unless $s;
    return $c->_serve_shared($s, "/s/$token", gone => sub { $c->gone }, count => sub { $c->app->store->count_download($token) }, token => $token);
}
# a shared thing (a link's or a grant's row: account_id, rel, kind) under <base> in the URL: a file is
# sent; a folder lists, and <rel> (the request's) goes inside it -- never outside, whatever the path says.
# gone => what to answer when there is nothing to show; count => called for every file sent (links count)
sub _serve_shared ($c, $s, $base, %o) {
    my $gone = $o{gone};
    my $home = $c->app->root . "/$s->{account_id}";
    return $gone->() unless -d $home;
    my ($srel, $spath) = $c->resolve($s->{rel}, home => $home);
    return $gone->() unless defined $srel && length $srel && -e $spath && !-l $spath;
    my $sub = $c->stash('rel') // '';
    if ($s->{kind} eq 'file') {
        return $gone->() if length $sub || !-f $spath;
        $o{count}->() if $o{count};
        return $c->_send($spath, $srel =~ s{.*/}{}r);
    }
    return $gone->() unless -d $spath;
    my ($rel, $path) = length $sub ? $c->resolve("$srel/$sub", home => $home) : ($srel, $spath);
    return $gone->() unless defined $rel && (-e $path && !-l $path);
    my ($real, $rshare) = (Cwd::realpath($path), Cwd::realpath($spath));
    return $gone->() unless defined $real && defined $rshare && ($real eq $rshare || index($real, "$rshare/") == 0);
    if (-f $path) { $o{count}->() if $o{count}; return $c->_send($path, $rel =~ s{.*/}{}r) }
    return $gone->() unless -d $path;
    my $inside = substr($rel, length $srel) =~ s{^/}{}r;     # where we are inside the share
    my $items = $c->list_dir($path, $inside) // return $gone->();
    $_->{href} = "$base/" . Hearth::Drive::App::rel_url($_->{rel}) for @$items;
    my $crumbs = crumbs($inside);
    $_->{href} = "$base/" . Hearth::Drive::App::rel_url($_->{rel}) for @$crumbs;
    $c->frame(undef) if $o{grant};                           # the grantee's own page around it (the public page has none)
    $c->stash(share => $s, grant => $o{grant}, base => $base, name => ($srel =~ s{.*/}{}r), inside => $inside, crumbs => $crumbs, items => $items, token => ($o{token} // ''));
    return $c->render('shared');
}

# nginx's auth_request for /dav/ (internal). The login service decides who this is; we
# add the quota: a PUT (or COPY) whose bytes would not fit is a 403, which nginx turns
# into 507 Insufficient Storage. Everything else of the login's answer is passed on.
# The usage total learns what it can: a PUT of known size is added (less the file it
# replaces); a DELETE, MOVE, COPY or a PUT of unknown size marks it stale for a recount.
sub dav_auth ($c) {
    $c->res->headers->cache_control('no-store');
    my $h = $c->req->headers;
    my $r = eval { $c->app->auth_check->($h->authorization, $h->cookie) } // { status => 503, headers => {} };
    if ($r->{status} != 200) {
        $c->res->headers->www_authenticate($r->{headers}{'WWW-Authenticate'}) if $r->{headers}{'WWW-Authenticate'};
        return $c->render(json => { error => ($r->{status} == 401 ? 'not signed in' : 'the login service did not answer') }, status => ($r->{status} == 401 ? 401 : 503));
    }
    my $id = $r->{headers}{'X-Hearth-Account'};
    return $c->render(json => { error => 'no account in the answer' }, status => 503) unless defined $id && $id =~ /^\d+$/;
    my $method = uc($h->header('X-Original-Method') // 'GET');
    if ($method =~ /^(PUT|COPY)$/) {
        my $len = ($h->header('X-Original-Content-Length') // '') =~ /^(\d+)$/ ? $1 : undef;    # undef: chunked, the size is not known yet
        # a PUT over an existing file replaces it: its size comes off first
        my $was;
        if ($method eq 'PUT' && ($h->header('X-Original-URI') // '') =~ m{^/dav/(.+)$}) {
            my $rel = Mojo::Util::url_unescape($1);
            my $path = $c->app->root . "/$id/$rel";
            $was = -f $path && !-l $path ? -s _ : undef if $rel !~ m{(^|/)\.\.(/|$)};
        }
        if (my $limit = $c->app->limit_bytes($id)) {
            my $used = $c->app->usage($id);
            my $over = defined $len ? ($used - ($was // 0) + $len > $limit) : ($used >= $limit);
            if ($over) { $c->res->headers->header('X-Hearth-Quota' => 'over'); return $c->render(json => { error => 'over quota', used => $used, limit => $limit }, status => 403) }
        }
        defined $len && $method eq 'PUT' ? $c->app->add_usage($id, $len - ($was // 0), defined $was ? 0 : 1) : $c->app->stale_usage($id);
    }
    $c->app->stale_usage($id) if $method eq 'DELETE' || $method eq 'MOVE';
    $c->res->headers->header($_ => $r->{headers}{$_}) for grep { defined $r->{headers}{$_} } qw(X-Hearth-Account X-Hearth-Email X-Hearth-Roles X-Remote-User);
    return $c->render(json => { ok => \1, account_id => $id + 0 });
}

sub sync ($c) {
    my $url = $c->req->url->to_abs;
    $c->frame(undef);
    $c->stash(dav => ($url->scheme // 'https') . '://' . $url->host . '/dav/', email => $c->current->{email}, name => 'Sync to a device');
    return $c->render('sync');
}

1;

package Hearth::Drive::App;   # the templates below belong to the app class, not the controller

__DATA__

@@ _css.html.ep
<script>document.documentElement.classList.add('js')</script>
<style>
/* the drive's own rules, on the theme's variables (theme.css is the look; this is the layout of a file manager) */
.drive-nav { padding: var(--space-3) var(--space-2); gap: 0; }
.drive-nav .sidenav__item { min-height: 40px; }
.tree__root { font-weight: var(--weight-medium); }
.tree__list { list-style: none; margin: 0; padding: 0; }
.tree__list .tree__list { padding-left: var(--space-4); }
.tree__list ul[hidden] { display: none; }
.tree--full { display: none; }
html:not(.js) .tree--lazy { display: none; }
html:not(.js) .tree--full { display: block; }
.tree__row { display: flex; align-items: center; min-height: 36px; border-radius: var(--radius-md); color: var(--text-secondary); }
.tree__row:hover { background: var(--surface-hover); }
.tree__row.is-active { background: var(--surface); color: var(--silver-bright); box-shadow: inset 2px 0 0 var(--silver-medium); }
.tree__row.is-drop, .tree__root.is-drop { background: var(--surface-hover); outline: 2px dashed var(--silver-medium); outline-offset: -2px; }
.drive-main.is-drop { outline: 2px dashed var(--silver-medium); outline-offset: -8px; }
.tree__toggle { flex: 0 0 28px; width: 28px; height: 36px; display: grid; place-items: center; color: var(--text-muted); border-radius: var(--radius-md); }
a.tree__toggle:hover { color: var(--silver-bright); background: var(--surface-hover); }
.tree__toggle svg { transition: transform var(--transition-fast); }
.tree__toggle[aria-expanded="true"] svg { transform: rotate(90deg); }
.tree__toggle[aria-busy="true"] { opacity: 0.5; }
.tree__name { flex: 1 1 auto; min-width: 0; display: flex; align-items: center; gap: var(--space-2); padding: var(--space-1) var(--space-2) var(--space-1) 0; color: inherit; }
.tree__name span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.tree__cut { font-size: var(--app-xs); color: var(--text-muted); padding: var(--space-2) var(--space-3); }
.icon { flex: none; color: var(--text-muted); }
.icon--folder { color: var(--silver-medium); }
.sidenav__foot { margin-top: auto; padding-top: var(--space-4); border-top: 1px solid var(--border); display: flex; flex-direction: column; gap: var(--space-1); }
.count { margin-left: auto; min-width: 1.6em; padding: 0 var(--space-2); border-radius: var(--radius-pill); background: var(--black-tertiary); color: var(--text-secondary); font-size: var(--app-xs); text-align: center; }
.storage { padding: var(--space-3); }
.storage__label { font-size: var(--app-xs); text-transform: uppercase; letter-spacing: var(--tracking-wider); color: var(--text-muted); margin-bottom: var(--space-2); }
.storage__text { font-size: var(--app-sm); color: var(--text-secondary); margin-top: var(--space-2); }
.drive-main { display: flex; flex-direction: column; gap: var(--space-4); }
.drive-top { display: flex; align-items: center; gap: var(--space-3); }
.drive-search { flex: 1 1 auto; display: flex; gap: var(--space-2); max-width: 640px; }
.drive-search .form-input { flex: 1 1 auto; min-height: 40px; }
.drive-nav-btn { display: none; }
.drive-head { display: flex; align-items: center; gap: var(--space-3); flex-wrap: wrap; }
.drive-head h1 { flex: 1 1 auto; min-width: 0; overflow-wrap: anywhere; }
.drive-actions { display: flex; gap: var(--space-2); flex-wrap: wrap; align-items: center; }
.drive-actions form { display: flex; gap: var(--space-2); align-items: center; flex-wrap: wrap; }
.upload__input { max-width: 240px; font-size: var(--app-sm); }
.upload__pick { display: none; }
.js .upload__pick { display: inline-flex; }
.js .upload__input, .js .upload__go { position: absolute; width: 1px; height: 1px; opacity: 0; overflow: hidden; pointer-events: none; }
.upload__progress { width: 100%; }
.upload__progress[hidden] { display: none; }
.files { width: 100%; }
.files th { top: var(--topbar-height); }
.files td { vertical-align: middle; }
.files td.n .name { display: inline-flex; align-items: center; gap: var(--space-2); max-width: 100%; color: var(--text-primary); overflow-wrap: anywhere; }
.files td.n a.name:hover { color: var(--silver-bright); }
.files .icon, .files td.a svg { max-width: none; }
.files .path { font-size: var(--app-xs); color: var(--text-muted); margin-top: 2px; padding-left: calc(18px + var(--space-2)); }
.files td.s, .files td.m, .files td.t, .files td.f { white-space: nowrap; color: var(--text-secondary); }
.files td.a { text-align: right; white-space: nowrap; }
.files td.sh { white-space: nowrap; }
.only-sm { display: none; }
.pop__close { display: none; }
details.pop { position: relative; display: inline-block; }
details.pop > summary { list-style: none; cursor: pointer; }
details.pop > summary::-webkit-details-marker { display: none; }
.pop__panel { position: absolute; top: calc(100% + var(--space-1)); left: 0; z-index: var(--z-dropdown); min-width: 340px; max-width: min(460px, calc(100vw - 2 * var(--space-4))); padding: var(--space-3); background: var(--surface-raised); border: 1px solid var(--border-strong); border-radius: var(--radius-md); box-shadow: var(--shadow-md); display: flex; flex-direction: column; gap: var(--space-2); text-align: left; white-space: normal; }
.pop--right .pop__panel { left: auto; right: 0; }
.pop__panel form { display: flex; gap: var(--space-2); align-items: center; flex-wrap: wrap; }
.pop__panel .form-input, .pop__panel .form-select { min-width: 0; flex: 1 1 10em; width: auto; }
.pop__panel .menu-item { padding: var(--space-2) var(--space-3); border-radius: var(--radius-md); }
.pop__panel form.inline { display: contents; }
.share__sum { color: var(--text-secondary); }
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
.files td.sh summary.share__sum { display: inline-block; max-width: 26em; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; vertical-align: bottom; }
.shared-by { color: var(--text-muted); font-size: var(--app-sm); margin-top: calc(-1 * var(--space-2)); }
.files td.gone { color: var(--text-muted); }
html:not(.js) .copy { display: none; }
.drive-foot { font-size: var(--app-sm); color: var(--text-muted); }
.dav { background: var(--black-secondary); border: 1px solid var(--border); border-radius: var(--radius-md); padding: var(--space-4); white-space: pre-wrap; }
.sync-list { padding-left: var(--space-6); display: flex; flex-direction: column; gap: var(--space-2); }
.shares tr.new td { background: rgba(92,158,124,0.08); }
.actions { display: flex; gap: var(--space-2); flex-wrap: nowrap; justify-content: flex-end; }
.actions form { display: inline; }
@media (max-width: 860px) {
  .drive-nav { display: none; flex-direction: column; overflow: visible; }
  .drive-nav-toggle:checked ~ .app__body .drive-nav { display: flex; }
  .drive-nav-btn { display: inline-flex; min-height: 40px; }
  .files { table-layout: fixed; }
  .files th.col-name { width: 50%; } .files th.col-size { width: 19%; } .files th.col-shared { width: 19%; } .files th.col-act { width: 12%; }
  .files.trash th.col-name { width: 42%; } .files.trash th.col-size { width: 18%; } .files.trash th.col-act { width: 40%; }
  .files .col-when, .files .col-type, .files .col-from, .files .col-kind { display: none; }
  .files td.sh summary.share__sum { max-width: 100%; }
  .only-sm { display: block; }
  .files th, .files td { padding: var(--space-2) var(--space-1); }
  .files td.n .name { overflow-wrap: anywhere; }
  .files td.sh { white-space: normal; }
  .files td.sh > details { display: block; max-width: 100%; }
  .files td.sh > details > summary { display: flex; align-items: center; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-height: 40px; }
  .files td.a { white-space: normal; }
  .actions { flex-direction: column; align-items: stretch; }
  .btn, .tree__row, .sidenav__item, details.pop > summary.btn { min-height: 40px; }
  .pop__panel { position: fixed; top: auto; left: var(--space-3); right: var(--space-3); bottom: var(--space-3); z-index: var(--z-modal); min-width: 0; max-width: none; max-height: 75vh; overflow: auto; box-shadow: var(--shadow-lg); }
  .pop__close { display: inline-flex; align-self: flex-end; }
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
  function relUrl(rel) { return rel ? '/f/' + rel.split('/').map(encodeURIComponent).join('/') : '/'; }
  function node(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function toast(msg, kind) { if (window.HearthShell) HearthShell.toast(msg, kind); }

  /* --- the tree: an arrow fetches the folder's sub-folders once, then shows and hides them --- */
  function item(f) {
    var li = node('li'), row = node('div', 'tree__row'); row.dataset.rel = f.rel;
    var t;
    if (f.children) { t = node('a', 'tree__toggle'); t.href = relUrl(f.rel); t.dataset.children = '1'; t.setAttribute('aria-expanded', 'false'); t.setAttribute('aria-label', 'Expand ' + f.name); t.innerHTML = CHEV; }
    else t = node('span', 'tree__toggle is-leaf');
    var a = node('a', 'tree__name'); a.href = relUrl(f.rel); a.innerHTML = FOLDER; a.appendChild(node('span', null, f.name));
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
    fetch('/api/tree?dir=' + encodeURIComponent(li.querySelector('.tree__row').dataset.rel), { headers: { Accept: 'application/json' }, credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (d) { li.appendChild(list(d.folders)); setOpen(true); t.removeAttribute('aria-busy'); })
      .catch(function () { location.href = t.href; });
  });

  /* --- uploads: the file picker sends at once; files dropped on the page go to this folder, on a folder in the tree to that one --- */
  function upload(files, dir) {
    if (!files || !files.length) return;
    var fd = new FormData(); fd.append('dir', dir);
    for (var i = 0; i < files.length; i++) fd.append('file', files[i], files[i].name);
    var bar = document.querySelector('.upload__progress'), fill = bar ? bar.querySelector('.progress__bar') : null;
    if (bar) { bar.hidden = false; fill.style.width = '0%'; }
    toast(files.length === 1 ? 'Uploading ' + files[0].name : 'Uploading ' + files.length + ' files');
    var xhr = new XMLHttpRequest();
    xhr.open('POST', '/upload');
    xhr.setRequestHeader('Accept', 'application/json');
    xhr.upload.onprogress = function (ev) { if (fill && ev.lengthComputable) fill.style.width = Math.round(ev.loaded * 100 / ev.total) + '%'; };
    xhr.onload = function () {
      if (xhr.status === 200) { location.href = relUrl(dir); return; }
      if (bar) bar.hidden = true;
      var msg = (xhr.responseText || '').trim();
      if (xhr.status >= 400 && msg && msg.length < 300 && msg[0] !== '<' && msg[0] !== '{') toast(msg, 'error'); else location.href = relUrl(dir);
    };
    xhr.onerror = function () { if (bar) bar.hidden = true; toast('The upload did not go through. Try again.', 'error'); };
    xhr.send(fd);
  }
  var form = document.querySelector('form.upload');
  if (form) {
    var input = form.querySelector('.upload__input'), pick = form.querySelector('.upload__pick');
    if (pick) pick.addEventListener('click', function () { input.click(); });
    input.addEventListener('change', function () { if (input.files.length) upload(input.files, form.elements.dir.value); });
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
    if (!t || !e.dataTransfer.files.length) return;
    upload(e.dataTransfer.files, t === main ? main.dataset.dir : t.dataset.rel);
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
    ppl.textContent = '';
    d.people.forEach(function (p) {
      var row = node('div', 'share__person');
      row.appendChild(node('span', 'who', p.address)); row.appendChild(node('span', 'since', 'since ' + p.since));
      var f = node('form'); f.method = 'post'; f.action = '/grants/revoke';
      f.appendChild(hidden('grant_id', p.grant_id)); f.appendChild(hidden('path', panel.dataset.rel)); f.appendChild(hidden('back', panel.dataset.back));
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
      f.appendChild(hidden('token', l.token)); f.appendChild(hidden('path', panel.dataset.rel)); f.appendChild(hidden('back', panel.dataset.back));
      var rv = node('button', 'btn btn-sm btn-danger', 'Revoke'); rv.type = 'submit'; f.appendChild(rv);
      row.appendChild(inp); row.appendChild(copy); row.appendChild(f);
      box.appendChild(row);
      box.appendChild(node('div', 'share__meta', l.expires + ' · ' + (l.downloads === 1 ? '1 download' : l.downloads + ' downloads')));
    });
  }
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

  /* --- one open menu at a time --- */
  document.addEventListener('toggle', function (e) {
    var d = e.target;
    if (!(d instanceof HTMLDetailsElement) || !d.open || !d.classList.contains('pop')) return;
    document.querySelectorAll('details.pop[open]').forEach(function (o) { if (o !== d) o.open = false; });
    var first = d.querySelector('.pop__panel input:not([type=hidden]), .pop__panel a, .pop__panel button');
    if (first && first.focus) first.focus();
  }, true);
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') document.querySelectorAll('details.pop[open]').forEach(function (o) { o.open = false; }); });
  document.addEventListener('click', function (e) { var b = e.target.closest('.pop__close'); if (b) { var d = b.closest('details'); if (d) d.open = false; } });
})();
</script>

@@ layouts/drive.html.ep
<!doctype html>
<html lang="en"><head><%= theme_head(stash('title') // 'Drive') %>
%= include '_css'
</head><body class="app drive">
<%= theme_header app => 'Drive', email => ((current() // {})->{email} // '') %>
<input type="checkbox" id="drive-nav" class="drive-nav-toggle sr-only" aria-label="Show the folders">
<div class="app__body">
<nav class="sidenav drive-nav" aria-label="Folders">
  <a class="sidenav__item tree__root<%= defined(stash('rel')) && stash('rel') eq '' ? ' is-active' : '' %>" href="/" data-rel=""><%= drive_icon('Folder') %>My Drive</a>
  <div class="tree tree--lazy"><%== $tree %></div>
  <div class="tree tree--full"><%== $tree_full %><% if ($tree_cut) { %><p class="tree__cut">Only the first folders are shown here; open one to see what is under it.</p><% } %></div>
  <div class="sidenav__foot">
    <a class="sidenav__item<%= stash('grant') || (stash('name') // '') eq 'Shared with me' ? ' is-active' : '' %>" href="/shared">Shared with me<% if ($shared_count) { %> <span class="count" title="<%= $shared_count == 1 ? '1 item' : "$shared_count items" %> shared with you"><%= $shared_count %></span><% } %></a>
    <a class="sidenav__item<%= (stash('name') // '') eq 'Sharing' ? ' is-active' : '' %>" href="/shares">Sharing</a>
    <a class="sidenav__item<%= (stash('name') // '') eq 'Sync to a device' ? ' is-active' : '' %>" href="/sync">Sync to a device</a>
    <a class="sidenav__item<%= (stash('name') // '') eq 'Trash' ? ' is-active' : '' %>" href="/trash">Trash<% if ($trashed) { %> <span class="count" title="<%= $trashed == 1 ? '1 item' : "$trashed items" %> in the trash"><%= $trashed %></span><% } %></a>
    <div class="storage">
      <div class="storage__label">Storage</div>
      <div class="progress" role="progressbar" aria-label="Storage used" aria-valuemin="0" aria-valuemax="100" aria-valuenow="<%= $limit ? int(100 * $used / $limit + 0.5) : 0 %>"><div class="progress__bar" style="width: <%= $limit ? ($used >= $limit ? 100 : int(100 * $used / $limit + 0.5)) : 0 %>%"></div></div>
      <div class="storage__text"><%= human_size($used) %><%= $limit ? ' of ' . size_text($limit / 1048576) : '' %> used</div>
    </div>
  </div>
</nav>
<main class="app__main drive-main"<%== defined(stash('rel')) ? ' data-dir="' . Mojo::Util::xml_escape(stash('rel')) . '"' : '' %>>
<div class="drive-top">
  <label for="drive-nav" class="btn btn-ghost drive-nav-btn">Folders</label>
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
<div class="app__body"><main class="app__main drive-main">
<%= content %>
</main></div>
<%= theme_footer %>
</body></html>

@@ _rows.html.ep
%# the listing: items [ { name, rel, is_dir, size, mtime, type, parent? } ], links { rel => [...] }, people { rel => [...] }, back (the folder to return to), path => 1 to show where each item is
<table class="table files">
<thead><tr><th class="col-name">Name</th><th class="num col-size">Size</th><th class="col-shared">Shared</th><th class="col-when">Uploaded</th><th class="col-type">Type</th><th class="col-act"><span class="sr-only">Actions</span></th></tr></thead>
<tbody>
% for my $it (@$items) {
% my $ls = $links->{ $it->{rel} } // []; my $ps = $people->{ $it->{rel} } // [];
<tr class="<%= $it->{is_dir} ? 'is-folder' : 'is-file' %>">
  <td class="n"><a class="name <%= $it->{is_dir} ? 'dir' : 'file' %>" href="<%= $it->{is_dir} ? folder_url($it->{rel}) : '/d/' . rel_url($it->{rel}) %>"><%= drive_icon($it->{type}) %><%= $it->{name} %></a><% if (stash('path')) { %><div class="path">in <a href="<%= folder_url($it->{parent}) %>"><%= length $it->{parent} ? $it->{parent} : 'My Drive' %></a></div><% } %></td>
  <td class="s num"><%= $it->{is_dir} ? '—' : human_size($it->{size}) %></td>
  <td class="sh"><details class="pop share" data-rel="<%= $it->{rel} %>" data-back="<%= $back %>"><summary class="share__sum<%= @$ls || @$ps ? ' is-shared' : '' %>" title="<%= share_summary($ls, $ps) %>"><%= share_summary($ls, $ps) %></summary>
    <div class="pop__panel">
      <div class="share__label">People</div>
      <div class="share__people">
% for my $p (@$ps) {
        <div class="share__person"><span class="who"><%= $p->{address} %></span><span class="since">since <%= stamp($p->{created_at}) %></span><form method="post" action="/grants/revoke"><input type="hidden" name="grant_id" value="<%= $p->{grant_id} %>"><input type="hidden" name="path" value="<%= $it->{rel} %>"><input type="hidden" name="back" value="<%= $back %>"><button type="submit" class="btn btn-sm btn-danger">Remove</button></form></div>
% }
      </div>
      <form method="post" action="/grant" class="share__grant"><input type="hidden" name="path" value="<%= $it->{rel} %>"><input type="hidden" name="back" value="<%= $back %>"><input class="form-input" type="email" name="email" placeholder="Someone's address" aria-label="Share with the account at this address" required maxlength="254"><button type="submit" class="btn btn-sm">Share</button></form>
      <div class="share__meta">They see it under <em>Shared with me</em> on their drive, read-only.</div>
      <div class="share__label">Links</div>
      <div class="share__links">
% for my $l (@$ls) {
        <div class="share__link"><input class="form-input" type="url" readonly value="<%= $l->{url} %>" aria-label="Link address" onfocus="this.select()"><button type="button" class="btn btn-sm copy" data-copy="<%= $l->{url} %>">Copy</button><form method="post" action="/shares/revoke"><input type="hidden" name="token" value="<%= $l->{token} %>"><input type="hidden" name="path" value="<%= $it->{rel} %>"><input type="hidden" name="back" value="<%= $back %>"><button type="submit" class="btn btn-sm btn-danger">Revoke</button></form></div>
        <div class="share__meta"><%= link_expiry($l) %> · <%= $l->{downloads} == 1 ? '1 download' : "$l->{downloads} downloads" %></div>
% }
      </div>
      <form method="post" action="/share" class="share__add"><input type="hidden" name="path" value="<%= $it->{rel} %>"><input type="hidden" name="back" value="<%= $back %>"><select class="form-select" name="expires" aria-label="How long the link works"><option value="1">1 day</option><option value="7" selected>7 days</option><option value="30">30 days</option><option value="0">no expiry</option></select><button type="submit" class="btn btn-sm">Add a link</button></form>
      <div class="share__meta">Anyone with the link can <%= $it->{is_dir} ? 'see and download what is in the folder' : 'download the file' %>, no account needed.</div>
      <button type="button" class="btn btn-ghost btn-sm pop__close">Close</button>
    </div></details></td>
  <td class="m col-when"><%= stamp($it->{mtime}) %></td>
  <td class="t col-type"><%= $it->{type} %></td>
  <td class="a"><details class="pop pop--right rowmenu"><summary class="btn btn-ghost btn-sm" aria-label="Actions for <%= $it->{name} %>" title="Actions"><svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true"><circle cx="12" cy="5" r="2"/><circle cx="12" cy="12" r="2"/><circle cx="12" cy="19" r="2"/></svg></summary>
    <div class="pop__panel">
% if ($it->{is_dir}) {
      <a class="menu-item" href="<%= folder_url($it->{rel}) %>">Open</a>
% } else {
      <a class="menu-item" href="/d/<%= rel_url($it->{rel}) %>">Download</a>
% if ($it->{type} =~ /^(Image|PDF|Text|Video|Audio)$/) {
      <a class="menu-item" href="/d/<%= rel_url($it->{rel}) %>?inline=1" target="_blank" rel="noopener">Open in a new tab</a>
% }
% }
      <form method="post" action="/rename"><input type="hidden" name="path" value="<%= $it->{rel} %>"><input class="form-input" type="text" name="name" value="<%= $it->{name} %>" required maxlength="255" aria-label="New name"><button type="submit" class="btn btn-sm">Rename</button></form>
      <form method="post" action="/delete"><input type="hidden" name="path" value="<%= $it->{rel} %>"><button type="submit" class="menu-item danger" title="To the trash">Move to trash</button></form>
      <button type="button" class="btn btn-ghost btn-sm pop__close">Close</button>
    </div></details></td>
</tr>
% }
</tbody>
</table>

@@ browse.html.ep
% layout 'drive', title => $name;
<nav class="breadcrumb" aria-label="Where you are"><a href="/"<%== @$crumbs ? '' : ' aria-current="page"' %>>Home</a><% for my $i (0 .. $#$crumbs) { my $cr = $crumbs->[$i]; %><span class="breadcrumb__sep">/</span><a href="<%= folder_url($cr->{rel}) %>"<%== $i == $#$crumbs ? ' aria-current="page"' : '' %>><%= $cr->{name} %></a><% } %></nav>
<div class="drive-head">
  <h1><%= $name %></h1>
  <div class="drive-actions">
    <form class="upload" method="post" action="/upload" enctype="multipart/form-data"><input type="hidden" name="dir" value="<%= $rel %>"><input class="upload__input" type="file" name="file" multiple required aria-label="Files to upload"><button type="submit" class="btn btn-primary upload__go">Upload</button><button type="button" class="btn btn-primary upload__pick">Upload</button></form>
    <details class="pop pop--right"><summary class="btn">New folder</summary><form class="pop__panel" method="post" action="/mkdir"><input type="hidden" name="dir" value="<%= $rel %>"><input class="form-input" type="text" name="name" placeholder="Folder name" aria-label="Folder name" required maxlength="255"><button type="submit" class="btn btn-sm">Create</button></form></details>
  </div>
</div>
<div class="upload__progress progress" hidden aria-hidden="true"><div class="progress__bar" style="width:0"></div></div>
% if (@$items) {
%= include '_rows', items => $items, links => $links, people => $people, back => $rel
% } else {
<div class="empty"><div class="empty__title">This folder is empty</div>Upload something, drop files here, or <a href="/sync">sync it to a device</a> and put files there.</div>
% }
<p class="drive-foot">Files up to <%= app->max_file_mb %> MB each · drop files on this page to upload them here, or on a folder in the tree to put them there.</p>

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
<table class="table files trash">
<thead><tr><th class="col-name">Name</th><th class="num col-size">Size</th><th class="col-from">From</th><th class="col-when">Deleted</th><th class="col-act"><span class="sr-only">Actions</span></th></tr></thead>
<tbody>
% for my $i (@$items) {
  <tr><td class="n"><span class="name <%= $i->{kind} eq 'folder' ? 'dir' : 'file' %>"><%= drive_icon($i->{kind} eq 'folder' ? 'Folder' : type_word($i->{name})) %><%= $i->{name} %></span><div class="path only-sm">from <%= length $i->{from} ? $i->{from} : 'the top folder' %>, deleted <%= stamp($i->{at}) %></div></td><td class="s num"><%= defined $i->{size} ? human_size($i->{size}) : '—' %></td>
  <td class="f col-from"><%= length $i->{from} ? $i->{from} : 'the top folder' %></td><td class="m col-when"><%= stamp($i->{at}) %></td>
  <td class="a"><div class="actions"><form method="post" action="/trash/restore"><input type="hidden" name="name" value="<%= $i->{name} %>"><button type="submit" class="btn btn-sm">Restore</button></form>
  <form method="post" action="/trash/destroy"><input type="hidden" name="name" value="<%= $i->{name} %>"><button type="submit" class="btn btn-sm btn-danger">Delete for good</button></form></div></td></tr>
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
<table class="table files people">
<thead><tr><th>What</th><th>With</th><th class="col-kind">Kind</th><th class="col-when">Since</th><th><span class="sr-only">Actions</span></th></tr></thead>
<tbody>
% for my $p (@$people) {
  <tr><td class="n"><a class="name <%= $p->{kind} eq 'folder' ? 'dir' : 'file' %>" href="<%= $p->{kind} eq 'folder' ? folder_url($p->{rel}) : '/d/' . rel_url($p->{rel}) %>"><%= drive_icon($p->{kind} eq 'folder' ? 'Folder' : type_word($p->{rel})) %><%= $p->{rel} %></a></td>
  <td class="w"><%= $p->{address} %></td>
  <td class="t col-kind"><%= $p->{kind} eq 'folder' ? 'Folder' : type_word($p->{rel}) %></td>
  <td class="m col-when"><%= stamp($p->{created_at}) %></td>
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
<table class="table files shares">
<thead><tr><th>What</th><th>Link</th><th class="col-when">Made</th><th>Expires</th><th class="num">Fetched</th><th><span class="sr-only">Actions</span></th></tr></thead>
<tbody>
% for my $l (@$links) {
  <tr<%== ($new // '') eq $l->{token} ? ' class="new"' : '' %>><td class="n"><a class="name <%= $l->{kind} eq 'folder' ? 'dir' : 'file' %>" href="<%= $l->{kind} eq 'folder' ? folder_url($l->{rel}) : '/d/' . rel_url($l->{rel}) %>"><%= drive_icon($l->{kind} eq 'folder' ? 'Folder' : type_word($l->{rel})) %><%= $l->{rel} %></a></td>
  <td class="u"><div class="share__link"><input class="form-input url" type="url" readonly value="<%= $l->{url} %>" aria-label="Link address" onfocus="this.select()"><button type="button" class="btn btn-sm copy" data-copy="<%= $l->{url} %>">Copy</button></div></td>
  <td class="m col-when"><%= stamp($l->{created_at}) %></td>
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
<table class="table files">
<thead><tr><th>Name</th><th class="num">Size</th><th class="col-when">Uploaded</th><th class="col-type">Type</th></tr></thead>
<tbody>
% for my $it (@$items) {
  <tr class="<%= $it->{is_dir} ? 'is-folder' : 'is-file' %>"><td class="n"><a class="name <%= $it->{is_dir} ? 'dir' : 'file' %>" href="<%= $it->{href} %>"><%= drive_icon($it->{type}) %><%= $it->{name} %></a></td><td class="s num"><%= $it->{is_dir} ? '—' : human_size($it->{size}) %></td><td class="m col-when"><%= stamp($it->{mtime}) %></td><td class="t col-type"><%= $it->{type} %></td></tr>
% }
</tbody>
</table>
% } else {
<div class="empty"><div class="empty__title">This folder is empty</div></div>
% }
% if ($grant) {
<p class="drive-foot">Every file here is a download. Only <%= $grant->{owner} %> can change what is here.</p>
% } else {
<p class="drive-foot">Every file here is a download.<% if ($share->{expires_at}) { %> This link works until <%= stamp($share->{expires_at}) %>.<% } %></p>
% }

@@ shared_list.html.ep
% layout 'drive', title => 'Shared with me';
<nav class="breadcrumb" aria-label="Where you are"><a href="/">Home</a><span class="breadcrumb__sep">/</span><span aria-current="page">Shared with me</span></nav>
<h1>Shared with me</h1>
% if (@$items) {
<table class="table files shared-list">
<thead><tr><th class="col-name">Name</th><th class="hide-sm">Shared by</th><th class="col-kind">Kind</th><th class="col-when">Since</th></tr></thead>
<tbody>
% for my $g (@$items) {
  <tr class="<%= $g->{kind} eq 'folder' ? 'is-folder' : 'is-file' %><%= $g->{gone} ? ' is-gone' : '' %>"><td class="n<%= $g->{gone} ? ' gone' : '' %>"><% if ($g->{gone}) { %><span class="name <%= $g->{kind} eq 'folder' ? 'dir' : 'file' %>"><%= drive_icon($g->{type}) %><%= $g->{name} %></span><div class="path">not there any more: <%= $g->{owner} %> moved or removed it</div><% } else { %><a class="name <%= $g->{kind} eq 'folder' ? 'dir' : 'file' %>" href="/shared/<%= $g->{grant_id} %>"><%= drive_icon($g->{type}) %><%= $g->{name} %></a><% } %><div class="path only-sm">by <%= $g->{owner} %>, <%= stamp($g->{created_at}) %></div></td>
  <td class="f hide-sm"><%= $g->{owner} %></td><td class="t col-kind"><%= $g->{type} %></td><td class="m col-when"><%= stamp($g->{created_at}) %></td></tr>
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

@@ sync.html.ep
% layout 'drive', title => 'Sync to a device';
<nav class="breadcrumb" aria-label="Where you are"><a href="/">Home</a><span class="breadcrumb__sep">/</span><span aria-current="page">Sync to a device</span></nav>
<h1>Sync to a device</h1>
<p>Your folder is also a WebDAV share. Phones, laptops and file managers mount it with your account:</p>
<pre class="dav">Address:   <%= $dav %>
Username:  <%= $email %>
Password:  your account password</pre>
<ul class="sync-list">
<li><strong>Windows</strong>: File Explorer, This PC, "Map network drive", the address above.</li>
<li><strong>macOS</strong>: Finder, Go, "Connect to Server", the address above.</li>
<li><strong>GNOME Files / KDE Dolphin</strong>: Other Locations, <code><%= $dav =~ s/^https/davs/r %></code>.</li>
<li><strong>Android / iOS</strong>: a file manager with WebDAV (Solid Explorer, Documents, Cx File Explorer, ...), the address above.</li>
</ul>
<p class="drive-foot">Everything you see on this page is in that share, and the other way round. The share speaks WebDAV with locks, so programs that open files in place work too. Deleting there is for good; the page's trash (the <code>.Trash</code> folder) is the page's.</p>
