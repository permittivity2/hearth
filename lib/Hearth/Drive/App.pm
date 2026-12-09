package Hearth::Drive::App;
use Mojo::Base 'Mojolicious', -signatures;
use Mojo::File ();
use Mojo::Util ();
use Cwd ();
use File::Path qw(remove_tree);
use Mojo::UserAgent;
use File::Find ();
use Hearth;
use Hearth::Config;
use Hearth::DB::Client;
use Hearth::Identity::Store;
use Hearth::Drive::Store;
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
#   POST /rename              path + name              POST /delete   path (a file, or a folder and everything in it)
#   GET  /sync                how to mount the folder as WebDAV
#   GET  /dav-auth            for nginx's auth_request on /dav/: asks the login service who this is (the
#                             request's Authorization or cookie, passed on), answers 200 with X-Hearth-* and
#                             X-Remote-User, 401 with the login's WWW-Authenticate, or 403 when a PUT would
#                             take the folder over its quota (nginx turns that into 507)
# POSTs must come from a page of ours (Origin or Referer under base_domain).
# The quota: features.drive.quota for everyone (0: unlimited), drive.quotas per account.
# Paths are relative to the folder: no empty, '.', '..' or control-character
# components, and the real path must stay under the folder (a symlink cannot
# lead out).

has hearth      => sub ($self) { Hearth::Config->new->load };
has cookie_name => 'hearth_session';
sub base_domain ($self) { return $self->hearth->{base_domain} }
sub fcfg ($self) { my $f = $self->hearth->{features}{drive}; return ref $f eq 'HASH' ? $f : {} }
sub root        ($self) { return $ENV{HEARTH_DRIVE_ROOT} // $self->fcfg->{root} // '/srv/hearth/drive' }
sub max_file_mb ($self) { return $self->fcfg->{max_file_mb} // 2048 }
sub quota_mb    ($self) { my $q = $self->fcfg->{quota} // 0; return 0 if $q =~ /^(0|unlimited|none)$/i; return parse_size($q) // 0 }
sub login_listen ($self) { my $f = $self->hearth->{features}{login}; return ((ref $f eq 'HASH' ? $f->{listen} : undef) // 'http://127.0.0.1:8081') =~ s{/+$}{}r }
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

sub identity ($self, @set) { return $self->_store('identity', 'Hearth::Identity::Store', @set) }
sub store    ($self, @set) { return $self->_store('store', 'Hearth::Drive::Store', @set) }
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

# the account's limit in bytes (0: none), and what it uses -- a walk of its folder, remembered
# for a minute and bumped by what we write ourselves or let WebDAV write
sub limit_bytes ($self, $id) {
    my $mb = eval { $self->store->table_ok ? $self->store->quota_for($id) : undef } // $self->quota_mb;
    return $mb * 1048576;
}
sub usage ($self, $id) {
    my $u = $self->{usage}{$id};
    return $u->{bytes} if $u && $u->{at} > time - 60;
    my $bytes = 0;
    my $dir = $self->root . "/$id";
    File::Find::find({ wanted => sub { return if -l $_; return unless -f $_; $bytes += -s _ }, no_chdir => 1 }, $dir) if -d $dir;
    $self->{usage}{$id} = { bytes => $bytes, at => time };
    return $bytes;
}
sub bump_usage ($self, $id, $delta) { $self->{usage}{$id}{bytes} += $delta if $self->{usage}{$id}; return }
sub forget_usage ($self, $id) { delete $self->{usage}{$id}; return }

sub startup ($self) {
    $self->secrets([ _random(32) ]);
    $self->mode('production') unless $ENV{MOJO_MODE};
    $self->max_request_size(($self->max_file_mb + 1) * 1048576);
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
    $self->helper(size_text => sub ($c, $mb) { return size_text($mb) });
    $self->helper(stamp => sub ($c, $t) { my @t = localtime $t; return sprintf('%04d-%02d-%02d %02d:%02d', $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1]) });
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    my $me = $r->under('/')->to('main#signed_in');
    $me->get('/')->to('main#browse', rel => '');
    $me->get('/f/*rel')->to('main#browse');
    $me->get('/d/*rel')->to('main#download');
    $me->get('/sync')->to('main#sync');
    $r->get('/dav-auth')->to('main#dav_auth');
    my $act = $me->under('/')->to('main#same_origin');
    $act->post('/upload')->to('main#upload');
    $act->post('/mkdir')->to('main#mkdir');
    $act->post('/rename')->to('main#rename');
    $act->post('/delete')->to('main#delete');
}

sub _human ($n) {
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

package Hearth::Drive::App::Controller::Main;
use Mojo::Base 'Mojolicious::Controller', -signatures;
use Mojo::Util ();
use Mojo::File ();
use Cwd ();
use File::Path qw(remove_tree);
use Hearth;
use Hearth::Util qw(size_text);

sub healthz ($c) {
    my $db = eval { $c->app->identity->count_sessions; 'ok' } // 'error';
    my $root = -d $c->app->root && -w _ ? 'ok' : 'not writable';
    my $ok = $db eq 'ok' && $root eq 'ok';
    $c->res->headers->cache_control('no-store');
    $c->render(json => { ok => ($ok ? \1 : \0), hearthd => $Hearth::VERSION, db => $db, root => $root }, status => ($ok ? 200 : 503));
}

sub signed_in ($c) {
    $c->res->headers->cache_control('no-store');
    return 1 if $c->current;
    $c->redirect_to($c->login_base . '/login?next=' . Mojo::Util::url_escape($c->req->url->to_abs->to_string));
    return undef;
}
sub same_origin ($c) {
    my $src = $c->req->headers->origin // $c->req->headers->referrer // '';
    my ($host) = $src =~ m{^https?://([^/:]+)} ? lc $1 : ('');
    my $bd = $c->app->base_domain;
    return 1 if length $host && ($host eq $bd || $host =~ /\.\Q$bd\E$/ || $host eq lc($c->req->url->to_abs->host // ''));
    $c->render(text => "This request did not come from a page of $bd.\n", status => 403);
    return undef;
}

# the account's folder, made on first use. A new directory inherits the root's setgid bit
# and group (www-data, so nginx's door shares it) from its parent; the unit's RestrictSUIDSGID
# forbids asking for the bit, so it is never asked for (mkdir 0770, no chmod).
sub home ($c) {
    my $dir = $c->app->root . '/' . $c->current->{account_id};
    unless (-d $dir) { mkdir $dir, 0770 or die "cannot create $dir: $!\n" }
    return $dir;
}

# a relative path from the request, cleaned: ('a/b', '/home/a/b') or () when it will not do
sub resolve ($c, $rel, %o) {
    $rel //= '';
    $rel =~ s{\\}{/}g;
    my @parts = grep { length } split m{/+}, $rel;
    for (@parts) { return () if $_ eq '.' || $_ eq '..' || /[\x00-\x1f\x7f]/ }
    my $home = $c->home;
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

sub browse ($c) {
    my ($rel, $path) = $c->resolve($c->stash('rel'));
    return $c->bad unless defined $rel;
    return $c->render(text => "No such folder.\n", status => 404) unless -d $path;
    opendir my $dh, $path or return $c->render(text => "Cannot read that folder.\n", status => 500);
    my (@dirs, @files);
    for my $n (sort { lc $a cmp lc $b } grep { !/^\./ } readdir $dh) {
        my @st = lstat "$path/$n";
        next if -l _;                                                   # symlinks are not shown (nor followed)
        push @{ -d _ ? \@dirs : \@files }, { name => $n, rel => (length $rel ? "$rel/$n" : $n), size => $st[7], mtime => $st[9] };
    }
    my @crumbs;
    my $acc = '';
    for my $p (split m{/}, $rel) { $acc = length $acc ? "$acc/$p" : $p; push @crumbs, { name => $p, rel => $acc } }
    my $id = $c->current->{account_id};
    $c->stash(rel => $rel, crumbs => \@crumbs, dirs => \@dirs, files => \@files, notice => $c->flash('notice'), error => $c->flash('error'),
              used => $c->app->usage($id), limit => $c->app->limit_bytes($id));
    return $c->render('browse');
}

sub download ($c) {
    my ($rel, $path) = $c->resolve($c->stash('rel'));
    return $c->bad unless defined $rel && length $rel;
    return $c->render(text => "No such file.\n", status => 404) unless -f $path && !-l $path;
    my $name = $rel =~ s{.*/}{}r;
    my $safe = $name =~ s/["\r\n\\]/_/gr;
    $c->res->headers->content_disposition(($c->param('inline') ? 'inline' : 'attachment') . qq{; filename="$safe"; filename*=UTF-8''} . Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', $name)));
    $c->res->headers->content_type($c->app->types->file_type($name) // 'application/octet-stream');
    return $c->reply->file($path);
}

sub _back ($c, $rel) { return $c->redirect_to(length $rel ? "/f/$rel" : '/') }
sub _name_ok ($n) { return defined $n && length $n && $n !~ m{[/\\\x00-\x1f\x7f]} && $n ne '.' && $n ne '..' && $n !~ /^\./ && length($n) <= 255 }

sub upload ($c) {
    my ($rel, $dir) = $c->resolve($c->param('dir'));
    return $c->bad unless defined $rel;
    return $c->render(text => "No such folder.\n", status => 404) unless -d $dir;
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
        my $was = -f "$dir/$name" ? -s _ : 0;
        if ($limit && $used - $was + $u->size > $limit) { push @skipped, "$name (over your quota of " . size_text($limit / 1048576) . ')'; next }
        $u->move_to("$dir/$name");
        chmod 0660, "$dir/$name";
        $used += $u->size - $was;
        $c->app->bump_usage($id, $u->size - $was);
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
    return $c->render(text => "No such file or folder.\n", status => 404) unless -e $path && !-l $path;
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

sub delete ($c) {
    my ($rel, $path) = $c->resolve($c->param('path'));
    return $c->bad unless defined $rel && length $rel;
    return $c->render(text => "No such file or folder.\n", status => 404) unless -e $path || -l $path;
    my $parent = $rel =~ s{/?[^/]+$}{}r;
    my $name = $rel =~ s{.*/}{}r;
    if (-d $path && !-l $path) { remove_tree($path); return $c->render(text => "Cannot remove the folder.\n", status => 500) if -d $path; $c->flash(notice => "Folder $name and everything in it deleted.") }
    else { unlink $path or return $c->render(text => "Cannot delete: $!\n", status => 500); $c->flash(notice => "$name deleted.") }
    $c->app->forget_usage($c->current->{account_id});
    return $c->_back($parent);
}

# nginx's auth_request for /dav/ (internal). The login service decides who this is; we
# add the quota: a PUT (or COPY) whose bytes would not fit is a 403, which nginx turns
# into 507 Insufficient Storage. Everything else of the login's answer is passed on.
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
    if ($method =~ /^(PUT|COPY)$/ && (my $limit = $c->app->limit_bytes($id))) {
        my $len = ($h->header('X-Original-Content-Length') // 0) =~ /^(\d+)$/ ? $1 : 0;
        my $used = $c->app->usage($id);
        return $c->render(json => { error => 'over quota', used => $used, limit => $limit }, status => 403) if $used + $len > $limit;
        $c->app->bump_usage($id, $len) if $method eq 'PUT';
    }
    $c->app->forget_usage($id) if $method eq 'DELETE' || $method eq 'MOVE';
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

@@ layouts/drive.html.ep
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title><%= title %> - Drive</title>
<style>
body{font:17px/1.5 system-ui,sans-serif;max-width:52em;margin:0 auto;padding:0 1em 3em;color:#222}
header{display:flex;flex-wrap:wrap;gap:.6em 1em;align-items:center;padding:.8em 0;border-bottom:1px solid #eee}
header h1{font-size:1.2em;font-weight:600;margin:0}header h1 a{color:inherit;text-decoration:none}header .sp{flex:1}
a.button,button{font:inherit;padding:.5em 1em;border:0;border-radius:4px;background:#333;color:#fff;cursor:pointer;text-decoration:none;display:inline-block}
button.small,a.small{padding:.25em .7em;background:#777;font-size:.9em}button.danger{background:#a33}button.link{background:none;color:#555;padding:.2em .4em;text-decoration:underline}
input[type=text]{font:inherit;padding:.4em .6em;border:1px solid #bbb;border-radius:4px;box-sizing:border-box}
.crumbs{margin:.8em 0;color:#666}.crumbs a{color:#333;text-decoration:none}.crumbs a:hover{text-decoration:underline}
table.files{width:100%;border-collapse:collapse}table.files td{padding:.5em .3em;border-bottom:1px solid #eee;vertical-align:middle}
table.files td.n a{color:inherit;text-decoration:none;font-weight:500}table.files td.n a.dir::before{content:"\1F4C1\00a0"}table.files td.n a.file::before{content:"\1F4C4\00a0"}
table.files td.s,table.files td.m{color:#777;font-size:.9em;white-space:nowrap;text-align:right}table.files td.a{text-align:right;white-space:nowrap}
table.files form{display:inline}table.files details{display:inline}table.files details form{display:inline}table.files details input{width:12em}
.error{background:#fde8e8;border:1px solid #f5b5b5;padding:.6em .8em;border-radius:4px;margin:.8em 0}
.notice{background:#e6f4ea;border:1px solid #a8d5b5;padding:.6em .8em;border-radius:4px;margin:.8em 0}
.bar{display:flex;flex-wrap:wrap;gap:.6em;align-items:center;margin:1em 0}.bar form{display:flex;gap:.4em;align-items:center;margin:0}
footer{margin-top:2.5em;color:#666;font-size:.85em}footer a{color:#666}small{color:#666}h2{font-size:1.1em;margin-top:1.6em}
pre{background:#f6f6f6;padding:.8em;border-radius:4px;white-space:pre-wrap}
</style></head><body>
<header><h1><a href="/">Drive</a></h1><span class="sp"></span><a class="button small" href="/sync">Sync to a device</a></header>
<%= content %>
<footer><%= app->base_domain %> · <a href="<%= login_base %>/account">Account</a> · <a href="<%= login_base %>/logout">Sign out</a></footer>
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
% if (@$dirs || @$files) {
<table class="files">
% for my $d (@$dirs) {
  <tr><td class="n"><a class="dir" href="/f/<%= $d->{rel} %>"><%= $d->{name} %></a></td><td class="s"></td><td class="m"><%= stamp($d->{mtime}) %></td>
  <td class="a"><details><summary class="small">rename</summary><form method="post" action="/rename"><input type="hidden" name="path" value="<%= $d->{rel} %>"><input type="text" name="name" value="<%= $d->{name} %>" required><button type="submit" class="small">OK</button></form></details>
  <form method="post" action="/delete" onsubmit="return confirm('Delete the folder <%= $d->{name} %> and everything in it?')"><input type="hidden" name="path" value="<%= $d->{rel} %>"><button type="submit" class="small danger">delete</button></form></td></tr>
% }
% for my $f (@$files) {
  <tr><td class="n"><a class="file" href="/d/<%= $f->{rel} %>"><%= $f->{name} %></a></td><td class="s"><%= human_size($f->{size}) %></td><td class="m"><%= stamp($f->{mtime}) %></td>
  <td class="a"><details><summary class="small">rename</summary><form method="post" action="/rename"><input type="hidden" name="path" value="<%= $f->{rel} %>"><input type="text" name="name" value="<%= $f->{name} %>" required><button type="submit" class="small">OK</button></form></details>
  <form method="post" action="/delete" onsubmit="return confirm('Delete <%= $f->{name} %>?')"><input type="hidden" name="path" value="<%= $f->{rel} %>"><button type="submit" class="small danger">delete</button></form></td></tr>
% }
</table>
% } else {
<p>This folder is empty. Upload something, or <a href="/sync">sync it to a device</a> and drop files there.</p>
% }
<p><small>Using <%= human_size($used) %><%= $limit ? ' of ' . size_text($limit / 1048576) : '' %> · files up to <%= app->max_file_mb %> MB each.</small></p>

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
<p><small>Everything you see on this page is in that share, and the other way round. The share speaks WebDAV with locks, so programs that open files in place work too.</small></p>
<p><a href="/">Back to the files</a></p>
