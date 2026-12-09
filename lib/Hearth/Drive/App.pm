package Hearth::Drive::App;
use Mojo::Base 'Hearth::App', -signatures;
use Mojo::UserAgent;
use Hearth;
use Hearth::Drive::Store;
use Hearth::Drive::Trash;
use Hearth::Util qw(parse_size size_text);

# The drive page: the account's files, behind the login. Runs as hearth-drive
# behind nginx (drive.<base_domain>, a web site with auth); reads the session
# cookie itself (identity.sessions) and sends strangers to sign in. The folder
# is <root>/<account id>/, the same one nginx serves as WebDAV under /dav/.
#
#   GET  /healthz             {"ok":true,"hearthd":"0.38.0","db":"ok","root":"ok"}
#   GET  /                    the top folder;  GET /f/<path>  a folder
#   GET  /d/<path>            download a file (?inline=1 to show it)   (the placeholder is *rel: 'path' is Mojolicious' own)
#   POST /upload              dir + file(s)            POST /mkdir    dir + name
#   POST /rename              path + name              POST /delete   path (to the trash: <folder>/.Trash/)
#   GET  /trash               what is in the trash;    POST /trash/restore | /trash/destroy  name;  POST /trash/empty
#   POST /share               path + expires (1|7|30|0 days): a public link;  GET /shares  the links;  POST /shares/revoke  token
#   GET  /s/<token>           PUBLIC, no account: the shared file (streamed), or a folder's listing;  GET /s/<token>/<path>  inside it
#   GET  /sync                how to mount the folder as WebDAV
#   GET  /dav-auth            for nginx's auth_request on /dav/: asks the login service who this is (the
#                             request's Authorization or cookie, passed on), answers 200 with X-Hearth-* and
#                             X-Remote-User, 401 with the login's WWW-Authenticate, or 403 when a PUT would
#                             take the folder over its quota (nginx turns that into 507)
# POSTs must come from a page of ours (Origin or Referer under base_domain).
# The quota: features.drive.quota for everyone (0: unlimited), drive.quotas per account.
# What a folder uses is drive.usage, a running total (Hearth::Drive::Store::fresh_usage).
# Paths are relative to the folder: no empty, '.', '..' or control-character
# components, never under .Trash, and the real path must stay under the folder
# (a symlink cannot lead out). The public handlers never look at who is asking:
# the token is the whole credential, and nginx strips the identity headers on /s/.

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

sub startup ($self) {
    $self->hearth_startup(__PACKAGE__);
    $self->max_request_size(($self->max_file_mb + 1) * 1048576);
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
    $me->get('/sync')->to('main#sync');
    $me->get('/trash')->to('main#trash_list');
    $me->get('/shares')->to('main#shares');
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
}

package Hearth::Drive::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;
use Mojo::Util ();
use Cwd ();
use Hearth;
use Hearth::Drive::Trash;
use Hearth::Util qw(size_text);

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
# home => another folder than the visitor's (a share's owner); the trash is never reached this way
sub resolve ($c, $rel, %o) {
    $rel //= '';
    $rel =~ s{\\}{/}g;
    my @parts = grep { length } split m{/+}, $rel;
    for (@parts) { return () if $_ eq '.' || $_ eq '..' || /[\x00-\x1f\x7f]/ }
    return () if @parts && $parts[0] eq '.Trash';
    my $home = $o{home} // $c->home;
    my $path = join '/', $home, @parts;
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

sub browse ($c) {
    my ($rel, $path) = $c->resolve($c->stash('rel'));
    return $c->bad unless defined $rel;
    return $c->missing('folder') unless -d $path;
    opendir my $dh, $path or return $c->render(text => "Cannot read that folder.\n", status => 500);
    my (@dirs, @files);
    for my $n (sort { lc $a cmp lc $b } grep { !/^\./ } readdir $dh) {    # dot entries (the trash among them) are not shown
        my @st = lstat "$path/$n";
        next if -l _;                                                   # symlinks are not shown (nor followed)
        push @{ -d _ ? \@dirs : \@files }, { name => $n, rel => (length $rel ? "$rel/$n" : $n), size => $st[7], mtime => $st[9] };
    }
    my @crumbs;
    my $acc = '';
    for my $p (split m{/}, $rel) { $acc = length $acc ? "$acc/$p" : $p; push @crumbs, { name => $p, rel => $acc } }
    my $id = $c->current->{account_id};
    my $links = eval { $c->app->schema_ok ? $c->app->store->shares_of($id) : [] } // [];
    my %shared = map { $_->{rel} => 1 } grep { !$_->{expired} } @$links;
    $c->stash(rel => $rel, crumbs => \@crumbs, dirs => \@dirs, files => \@files, shared => \%shared, notice => $c->flash('notice'), error => $c->flash('error'),
              used => $c->app->usage($id), limit => $c->app->limit_bytes($id), trashed => $c->trash->count);
    return $c->render('browse');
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

sub _back ($c, $rel) { return $c->redirect_to(length $rel ? "/f/$rel" : '/') }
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
        my $was = -f "$dir/$name" ? -s _ : undef;
        if ($limit && $used - ($was // 0) + $u->size > $limit) { push @skipped, "$name (over your quota of " . size_text($limit / 1048576) . ')'; next }
        $u->move_to("$dir/$name");
        chmod 0660, "$dir/$name";
        $used += $u->size - ($was // 0);
        $c->app->add_usage($id, $u->size - ($was // 0), defined $was ? 0 : 1);
        $n++;
    }
    $c->flash(notice => ($n == 1 ? '1 file uploaded.' : "$n files uploaded.") . (@skipped ? ' Skipped: ' . join(', ', @skipped) : '')) if $n || @skipped;
    return $c->_back($rel);
}

sub mkdir ($c) {
    my ($rel, $dir) = $c->resolve($c->param('dir'));
    return $c->bad unless defined $rel;
    my $name = $c->param('name') // '';
    $name =~ s/^\s+|\s+$//g;
    return $c->bad('That folder name will not do.') unless _name_ok($name);
    if (-e "$dir/$name") { $c->flash(error => "There is already something called $name here."); return $c->_back($rel) }
    mkdir "$dir/$name", 0770 or return $c->render(text => "Cannot create the folder: $!\n", status => 500);   # setgid inherited from the parent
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
    my $to = ($path =~ s{/[^/]+$}{}r) . "/$name";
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
    $c->stash(items => $c->trash->list, notice => $c->flash('notice'), error => $c->flash('error'));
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

# ---- sharing by link ------------------------------------------------------------------------
sub share_url ($c, $token) { my $u = $c->req->url->to_abs; return ($u->scheme // 'https') . '://' . $u->host . "/s/$token" }
sub share ($c) {
    return $c->render(text => "Sharing needs the drive schema (sudo hearth apply).\n", status => 503) unless $c->app->schema_ok;
    my ($rel, $path) = $c->resolve($c->param('path'));
    return $c->bad unless defined $rel && length $rel;
    return $c->missing unless -e $path && !-l $path;
    my $days = $c->param('expires') // 7;
    return $c->bad('That expiry will not do.') unless $days =~ /^(0|1|7|30)$/;
    my $token = $c->app->store->create_share($c->current->{account_id}, $rel, (-d $path ? 'folder' : 'file'), $days);
    $c->flash(notice => 'Link made for ' . ($rel =~ s{.*/}{}r) . ($days ? ", good for $days day" . ($days == 1 ? '' : 's') : ', with no expiry') . '. Copy it below.', new => $token);
    return $c->redirect_to('/shares');
}
sub shares ($c) {
    my @links = $c->app->schema_ok ? @{ $c->app->store->shares_of($c->current->{account_id}) } : ();
    $_->{url} = $c->share_url($_->{token}) for @links;
    $c->stash(links => \@links, notice => $c->flash('notice'), new => $c->flash('new'));
    return $c->render('shares');
}
sub share_revoke ($c) {
    my $token = $c->param('token') // '';
    return $c->bad('That link will not do.') unless $token =~ /^[A-Za-z0-9_-]{22,128}$/;
    my $n = $c->app->schema_ok ? $c->app->store->revoke_share($token, $c->current->{account_id}) : 0;
    $c->flash(notice => $n ? 'The link is gone; it will not work any more.' : 'That link was not yours or was gone already.');
    return $c->redirect_to('/shares');
}

# PUBLIC: what a link shows. Nothing here reads the session or the identity headers: the
# token is looked up, the owner's folder comes from the row, and every path is confined to
# the shared file or folder (the real path must stay inside it: no symlink leads out).
sub gone ($c) {
    $c->res->headers->header('X-Robots-Tag' => 'noindex, nofollow');
    return $c->render('gone', status => 404);
}
sub shared ($c) {
    $c->res->headers->header('X-Robots-Tag' => 'noindex, nofollow');
    my $token = $c->stash('token');
    my $s = $c->app->schema_ok ? eval { $c->app->store->share($token) } : undef;
    return $c->gone unless $s;
    my $home = $c->app->root . "/$s->{account_id}";
    return $c->gone unless -d $home;
    my ($srel, $spath) = $c->resolve($s->{rel}, home => $home);
    return $c->gone unless defined $srel && length $srel && -e $spath && !-l $spath;
    my $sub = $c->stash('rel') // '';
    if ($s->{kind} eq 'file') {
        return $c->gone if length $sub || !-f $spath;
        $c->app->store->count_download($token);
        return $c->_send($spath, $srel =~ s{.*/}{}r);
    }
    return $c->gone unless -d $spath;
    my ($rel, $path) = length $sub ? $c->resolve("$srel/$sub", home => $home) : ($srel, $spath);
    return $c->gone unless defined $rel && (-e $path && !-l $path);
    my ($real, $rshare) = (Cwd::realpath($path), Cwd::realpath($spath));
    return $c->gone unless defined $real && defined $rshare && ($real eq $rshare || index($real, "$rshare/") == 0);
    if (-f $path) { $c->app->store->count_download($token); return $c->_send($path, $rel =~ s{.*/}{}r) }
    return $c->gone unless -d $path;
    opendir my $dh, $path or return $c->gone;
    my (@dirs, @files);
    my $inside = substr($rel, length $srel) =~ s{^/}{}r;     # where we are inside the share
    for my $n (sort { lc $a cmp lc $b } grep { !/^\./ } readdir $dh) {
        my @st = lstat "$path/$n";
        next if -l _;
        push @{ -d _ ? \@dirs : \@files }, { name => $n, href => "/s/$token/" . join('/', map { Mojo::Util::url_escape($_) } grep { length } split(m{/}, $inside), $n), size => $st[7], mtime => $st[9] };
    }
    closedir $dh;
    my (@crumbs, $acc);
    for my $p (split m{/}, $inside) { $acc = defined $acc ? "$acc/$p" : $p; push @crumbs, { name => $p, href => "/s/$token/" . join('/', map { Mojo::Util::url_escape($_) } split m{/}, $acc) } }
    $c->stash(share => $s, name => ($srel =~ s{.*/}{}r), inside => $inside, crumbs => \@crumbs, dirs => \@dirs, files => \@files, token => $token);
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
    $c->stash(dav => ($url->scheme // 'https') . '://' . $url->host . '/dav/', email => $c->current->{email});
    return $c->render('sync');
}

1;

package Hearth::Drive::App;   # the templates below belong to the app class, not the controller

__DATA__

@@ _css.html.ep
<style>
body{font:17px/1.5 system-ui,sans-serif;max-width:52em;margin:0 auto;padding:0 1em 3em;color:#222}
header{display:flex;flex-wrap:wrap;gap:.6em 1em;align-items:center;padding:.8em 0;border-bottom:1px solid #eee}
header h1{font-size:1.2em;font-weight:600;margin:0}header h1 a{color:inherit;text-decoration:none}header .sp{flex:1}
a.button,button{font:inherit;padding:.5em 1em;border:0;border-radius:4px;background:#333;color:#fff;cursor:pointer;text-decoration:none;display:inline-block}
button.small,a.small{padding:.25em .7em;background:#777;font-size:.9em}button.danger{background:#a33}button.link{background:none;color:#555;padding:.2em .4em;text-decoration:underline}
a.tag{font-size:.8em;color:#2a6;text-decoration:none;margin-left:.5em}a.tag:hover{text-decoration:underline}
input[type=text],input[type=url],select{font:inherit;padding:.4em .6em;border:1px solid #bbb;border-radius:4px;box-sizing:border-box}
.crumbs{margin:.8em 0;color:#666}.crumbs a{color:#333;text-decoration:none}.crumbs a:hover{text-decoration:underline}
table.files{width:100%;border-collapse:collapse}table.files td{padding:.5em .3em;border-bottom:1px solid #eee;vertical-align:middle}
table.files td.n a{color:inherit;text-decoration:none;font-weight:500}table.files td.n a.dir::before{content:"\1F4C1\00a0"}table.files td.n a.file::before{content:"\1F4C4\00a0"}
table.files td.s,table.files td.m{color:#777;font-size:.9em;white-space:nowrap;text-align:right}table.files td.a{text-align:right;white-space:nowrap}
table.files form{display:inline}table.files details{display:inline}table.files details form{display:inline}table.files details input{width:12em}
table.files tr.new td{background:#f3fbf5}table.files input.url{width:100%;max-width:28em;font-size:.85em;color:#444}
.error{background:#fde8e8;border:1px solid #f5b5b5;padding:.6em .8em;border-radius:4px;margin:.8em 0}
.notice{background:#e6f4ea;border:1px solid #a8d5b5;padding:.6em .8em;border-radius:4px;margin:.8em 0}
.bar{display:flex;flex-wrap:wrap;gap:.6em;align-items:center;margin:1em 0}.bar form{display:flex;gap:.4em;align-items:center;margin:0}
footer{margin-top:2.5em;color:#666;font-size:.85em}footer a{color:#666}small{color:#666}h2{font-size:1.1em;margin-top:1.6em}
pre{background:#f6f6f6;padding:.8em;border-radius:4px;white-space:pre-wrap}
</style>

@@ layouts/drive.html.ep
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title><%= title %> - Drive</title>
%= include '_css'
</head><body>
<header><h1><a href="/">Drive</a></h1><span class="sp"></span><a class="button small" href="/shares">Shared links</a><a class="button small" href="/trash">Trash</a><a class="button small" href="/sync">Sync to a device</a></header>
<%= content %>
<footer><%= app->base_domain %> · <a href="<%= login_base %>/account">Account</a> · <a href="<%= login_base %>/logout">Sign out</a></footer>
</body></html>

@@ layouts/public.html.ep
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex, nofollow">
<title><%= title %> - Drive</title>
%= include '_css'
</head><body>
<header><h1>Shared with you</h1><span class="sp"></span></header>
<%= content %>
<footer>Drive at <%= app->base_domain %></footer>
</body></html>

@@ browse.html.ep
% layout 'drive', title => (length $rel ? $rel =~ s{.*/}{}r : 'Drive');
<p class="crumbs"><a href="/">Drive</a><% for my $cr (@$crumbs) { %> / <a href="/f/<%= $cr->{rel} %>"><%= $cr->{name} %></a><% } %></p>
% if ($error) {
<p class="error"><%= $error %></p>
% }
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
<div class="bar">
  <form method="post" action="/upload" enctype="multipart/form-data"><input type="hidden" name="dir" value="<%= $rel %>"><input type="file" name="file" multiple required><button type="submit" class="small">Upload</button></form>
  <form method="post" action="/mkdir"><input type="hidden" name="dir" value="<%= $rel %>"><input type="text" name="name" placeholder="New folder" required maxlength="255"><button type="submit" class="small">Create</button></form>
</div>
% my $share_form = begin
% my ($item) = @_;
  <details><summary class="small">share</summary><form method="post" action="/share"><input type="hidden" name="path" value="<%= $item->{rel} %>"><select name="expires"><option value="1">1 day</option><option value="7" selected>7 days</option><option value="30">30 days</option><option value="0">never expires</option></select><button type="submit" class="small">Make a link</button></form></details>
% end
% if (@$dirs || @$files) {
<table class="files">
% for my $d (@$dirs) {
  <tr><td class="n"><a class="dir" href="/f/<%= $d->{rel} %>"><%= $d->{name} %></a><% if ($shared->{ $d->{rel} }) { %><a class="tag" href="/shares" title="This folder has a public link">shared</a><% } %></td><td class="s"></td><td class="m"><%= stamp($d->{mtime}) %></td>
  <td class="a"><%= $share_form->($d) %><details><summary class="small">rename</summary><form method="post" action="/rename"><input type="hidden" name="path" value="<%= $d->{rel} %>"><input type="text" name="name" value="<%= $d->{name} %>" required><button type="submit" class="small">OK</button></form></details>
  <form method="post" action="/delete"><input type="hidden" name="path" value="<%= $d->{rel} %>"><button type="submit" class="small danger" title="To the trash">delete</button></form></td></tr>
% }
% for my $f (@$files) {
  <tr><td class="n"><a class="file" href="/d/<%= $f->{rel} %>"><%= $f->{name} %></a><% if ($shared->{ $f->{rel} }) { %><a class="tag" href="/shares" title="This file has a public link">shared</a><% } %></td><td class="s"><%= human_size($f->{size}) %></td><td class="m"><%= stamp($f->{mtime}) %></td>
  <td class="a"><%= $share_form->($f) %><details><summary class="small">rename</summary><form method="post" action="/rename"><input type="hidden" name="path" value="<%= $f->{rel} %>"><input type="text" name="name" value="<%= $f->{name} %>" required><button type="submit" class="small">OK</button></form></details>
  <form method="post" action="/delete"><input type="hidden" name="path" value="<%= $f->{rel} %>"><button type="submit" class="small danger" title="To the trash">delete</button></form></td></tr>
% }
</table>
% } else {
<p>This folder is empty. Upload something, or <a href="/sync">sync it to a device</a> and drop files there.</p>
% }
<p><small>Using <%= human_size($used) %><%= $limit ? ' of ' . size_text($limit / 1048576) : '' %> · files up to <%= app->max_file_mb %> MB each<% if ($trashed) { %> · <a href="/trash"><%= $trashed == 1 ? '1 item' : "$trashed items" %> in the trash</a><% } %>.</small></p>

@@ trash.html.ep
% layout 'drive', title => 'Trash';
<h2>Trash</h2>
% if ($error) {
<p class="error"><%= $error %></p>
% }
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
<p><small>What you delete on this page lands here and still counts towards your space. It is deleted for good after <%= app->trash_days %> days, or when you say so here. (A file deleted from a synced device is gone at once.)</small></p>
% if (@$items) {
<table class="files">
% for my $i (@$items) {
  <tr><td class="n"><span class="<%= $i->{kind} eq 'folder' ? 'dir' : 'file' %>"><%= $i->{name} %></span><br><small>from <%= length $i->{from} ? $i->{from} : 'the top folder' %>, deleted <%= stamp($i->{at}) %></small></td><td class="s"><%= defined $i->{size} ? human_size($i->{size}) : '' %></td>
  <td class="a"><form method="post" action="/trash/restore"><input type="hidden" name="name" value="<%= $i->{name} %>"><button type="submit" class="small">Restore</button></form>
  <form method="post" action="/trash/destroy"><input type="hidden" name="name" value="<%= $i->{name} %>"><button type="submit" class="small danger">Delete for good</button></form></td></tr>
% }
</table>
<form method="post" action="/trash/empty" class="bar"><button type="submit" class="danger">Empty the trash</button></form>
% } else {
<p>The trash is empty.</p>
% }
<p><a href="/">Back to the files</a></p>

@@ shares.html.ep
% layout 'drive', title => 'Shared links';
<h2>Shared links</h2>
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
<p><small>Anyone with one of these links can download the file, or see and download what is in the folder, without an account. Take a link back here and it stops working at once.</small></p>
% if (@$links) {
<table class="files">
% for my $l (@$links) {
  <tr<%== ($new // '') eq $l->{token} ? ' class="new"' : '' %>><td class="n"><a class="<%= $l->{kind} eq 'folder' ? 'dir' : 'file' %>" href="/<%= $l->{kind} eq 'folder' ? 'f' : 'd' %>/<%= $l->{rel} %>"><%= $l->{rel} %></a><br>
  <input class="url" type="url" readonly value="<%= $l->{url} %>" onfocus="this.select()"> <button type="button" class="small" onclick="navigator.clipboard.writeText(this.previousElementSibling.value).then(()=>{this.textContent='copied'})">copy</button><br>
  <small>made <%= stamp($l->{created_at}) %> · <%= $l->{expired} ? 'expired ' . stamp($l->{expires_at}) : $l->{expires_at} ? 'expires ' . stamp($l->{expires_at}) : 'never expires' %> · <%= $l->{downloads} == 1 ? '1 download' : "$l->{downloads} downloads" %></small></td>
  <td class="a"><form method="post" action="/shares/revoke"><input type="hidden" name="token" value="<%= $l->{token} %>"><button type="submit" class="small danger"><%= $l->{expired} ? 'Remove' : 'Revoke' %></button></form></td></tr>
% }
</table>
% } else {
<p>No links yet. On a file or folder, choose <em>share</em> to make one.</p>
% }
<p><a href="/">Back to the files</a></p>

@@ shared.html.ep
% layout 'public', title => $name;
<p class="crumbs"><a href="/s/<%= $token %>"><%= $name %></a><% for my $cr (@$crumbs) { %> / <a href="<%= $cr->{href} %>"><%= $cr->{name} %></a><% } %></p>
% if (@$dirs || @$files) {
<table class="files">
% for my $d (@$dirs) {
  <tr><td class="n"><a class="dir" href="<%= $d->{href} %>"><%= $d->{name} %></a></td><td class="s"></td><td class="m"><%= stamp($d->{mtime}) %></td></tr>
% }
% for my $f (@$files) {
  <tr><td class="n"><a class="file" href="<%= $f->{href} %>"><%= $f->{name} %></a></td><td class="s"><%= human_size($f->{size}) %></td><td class="m"><%= stamp($f->{mtime}) %></td></tr>
% }
</table>
% } else {
<p>This folder is empty.</p>
% }
% if ($share->{expires_at}) {
<p><small>This link works until <%= stamp($share->{expires_at}) %>.</small></p>
% }

@@ gone.html.ep
% layout 'public', title => 'Not here';
<h2>This link is not here.</h2>
<p>It may have expired, or whoever shared it took it back. Ask them for a new one.</p>

@@ sync.html.ep
% layout 'drive', title => 'Sync to a device';
<h2>Sync to a device</h2>
<p>Your folder is also a WebDAV share. Phones, laptops and file managers mount it with your account:</p>
<pre>Address:   <%= $dav %>
Username:  <%= $email %>
Password:  your account password</pre>
<ul>
<li><strong>Windows</strong>: File Explorer, This PC, "Map network drive", the address above.</li>
<li><strong>macOS</strong>: Finder, Go, "Connect to Server", the address above.</li>
<li><strong>GNOME Files / KDE Dolphin</strong>: Other Locations, <code><%= $dav =~ s/^https/davs/r %></code>.</li>
<li><strong>Android / iOS</strong>: a file manager with WebDAV (Solid Explorer, Documents, Cx File Explorer, ...), the address above.</li>
</ul>
<p><small>Everything you see on this page is in that share, and the other way round. The share speaks WebDAV with locks, so programs that open files in place work too. Deleting there is for good; the page's trash (the <code>.Trash</code> folder) is the page's.</small></p>
<p><a href="/">Back to the files</a></p>
