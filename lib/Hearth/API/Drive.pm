package Hearth::API::Drive;
use v5.36;
use Mojo::Util ();
use Hearth::API::Abilities ();

# The drive through the API (docs/api.md, "Drive"): the account's files -- list, tree, find, what a file says about
# itself, download, upload, folders, rename, move, the trash, sharing by link and with a person, a zip of several
# items. Nothing is done here: every ability is relayed (Hearth::API::Relay) to the drive app's own route on a node
# that runs the drive feature, through drive.<base_domain>, with the caller's token -- the app answers as it does
# to its own page's script (Accept: application/json), and that answer is the API's. The records are
# Hearth::API::Abilities' (drive()); register($app) binds each to the handler here named after its id.
#
#   GET    /api/v1/drive/list?path=|id=          drive-list        -> GET  /api/list        { total, truncated, items: [ { id, name, rel, kind, size } ] }
#   GET    /api/v1/drive/tree?dir=|id=           drive-tree        -> GET  /api/tree        { dir, folders: [ { id, name, rel, children } ] }
#   GET    /api/v1/drive/item?path=|id=          drive-item        -> GET  /api/item        the file's facts (size, mtime, mime, the index's rows)
#   GET    /api/v1/drive/find?q=                 drive-find        -> GET  /api/find        names and facts under the folder
#   GET    /api/v1/drive/file?path=|id=          drive-download    -> GET  /d/<path> | /i/<id>   the bytes, Content-Type and Content-Disposition the app's
#   POST   /api/v1/drive/upload                  drive-upload      -> POST /upload          multipart as it came: dir (or id), file (one or more), tree, on_conflict
#   POST   /api/v1/drive/uploads {parent_id|path, name, size, sha256}   drive-upload-start  -> POST /uploads   201 { upload_id, part_size, parts, expires, ... }
#   GET    /api/v1/drive/uploads/<upload_id>                     drive-upload-status -> GET  /uploads/<id>   { upload_id, name, size, part_size, parts, received, missing, expires, sha256 }
#   PUT    /api/v1/drive/uploads/<upload_id>/<n>  the bytes      drive-upload-part   -> PUT  /uploads/<id>/<n>   { upload_id, received, missing }
#   POST   /api/v1/drive/uploads/<upload_id>/finish              drive-upload-finish -> POST /uploads/<id>/finish   the file's row (id, name, size, modified ...)
#   DELETE /api/v1/drive/uploads/<upload_id>                     drive-upload-cancel -> DELETE /uploads/<id>
#   POST   /api/v1/drive/mkdir {dir|id, name}    drive-mkdir       -> POST /mkdir           { ok, path, id, notice }
#   POST   /api/v1/drive/rename {path, name}     drive-rename      -> POST /rename          { ok, path, notice }
#   POST   /api/v1/drive/move {paths|ids, to|to_id, on_conflict}  drive-move  -> POST /move   { ok, done, ids, failed, notice, items, to, to_id }
#   POST   /api/v1/drive/copy {paths|ids, to|to_id}  drive-copy    -> POST /copy            { ok, done, ids (the copies), source_ids, failed, notice, items, to, to_id, files, bytes }
#   DELETE /api/v1/drive/item?path=              drive-delete      -> POST /delete          to the trash: { ok, done, failed, notice, trashed }
#   GET    /api/v1/drive/trash                   drive-trash       -> GET  /trash           { items: [ { name, original_name, from, at, kind, size } ], total }
#   POST   /api/v1/drive/trash/restore {name}    drive-restore     -> POST /trash/restore   { ok, name, restored_to, path }
#   DELETE /api/v1/drive/trash/<name>            drive-destroy     -> POST /trash/destroy   { ok, name, files, bytes }
#   POST   /api/v1/drive/trash/empty             drive-empty-trash -> POST /trash/empty     { ok, items, files, bytes }
#   GET    /api/v1/drive/shares                  drive-shares      -> GET  /shares          { links, people }
#   POST   /api/v1/drive/shares {path, expires_days}  drive-share  -> POST /share           { ok, token, url, links, people, summary, notice }
#   DELETE /api/v1/drive/shares/<token>          drive-unshare     -> POST /shares/revoke   { ok, ..., notice }
#   POST   /api/v1/drive/grants {path, email}    drive-grant       -> POST /grant           { ok, people, links, summary, notice }
#   DELETE /api/v1/drive/grants/<grant_id>       drive-revoke-grant -> POST /grants/revoke  { ok, ..., notice }
#   GET    /api/v1/drive/shared                  drive-shared      -> GET  /shared          { items: [ { grant_id, name, path, kind, owner, since, gone } ], total }
#   POST   /api/v1/drive/zip {paths, dir}        drive-zip         -> POST /zip             the zip, streamed as it is made
#
# A JSON body is read where the record says body parameters (a form body is taken as well); the app's own words come
# back as they are, errors included ({ error } with 400, 404, 409 from the app; 502 and 503 are the relay's).

sub register ($class, $app) {
    # the records are Hearth::API::Abilities' (the contract); the handler of each is the sub here named after its id
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::drive();
    return 1;
}

# ---- what the handlers share -------------------------------------------------------------------------------------------

sub relay ($c, %o) { return $c->app->relay->relay($c, feature => 'drive', %o) }
sub query ($c) { return $c->req->url->query->to_string }
# the request's body as a hash: a JSON object, else the form (or query) fields; a field given more than once is a list
sub body ($c) {
    my $j = eval { $c->req->json };
    return $j if ref $j eq 'HASH';
    return { map { my @v = @{ $c->every_param($_) }; ($_ => (@v > 1 ? \@v : $v[0])) } @{ $c->req->params->names } };
}
sub str ($b, $k) { my $v = $b->{$k}; return (defined $v && !ref $v) ? "$v" : '' }
sub list ($b, @keys) { for my $k (@keys) { my $v = $b->{$k}; return [ grep { defined && !ref } @$v ] if ref $v eq 'ARRAY'; return [ "$v" ] if defined $v && !ref $v } return [] }
# a path as the drive's URL carries it: each segment escaped, the slashes kept
sub path_url ($rel) { return join '/', map { Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', $_), '^A-Za-z0-9\-._~') } split m{/}, ($rel // '') }

# ---- the handlers, one per ability, named after the ids ----------------------------------------------------------------

sub drive_list ($c) { return relay($c, path => '/api/list', query => query($c)) }
sub drive_tree ($c) { return relay($c, path => '/api/tree', query => query($c)) }
sub drive_item ($c) { return relay($c, path => '/api/item', query => query($c)) }
sub drive_find ($c) { return relay($c, path => '/api/find', query => query($c)) }
# an item by path or by id (docs/api.md "Drive": the app turns id= into the path itself, 404 for an id that is not the account's):
# the form fields for one item, or the lists for several
sub which ($b, %o) { my %f; $f{path} = str($b, 'path') if length str($b, 'path'); $f{id} = str($b, 'id') if str($b, 'id') =~ /^\d+$/; return %f }
sub which_many ($b) { my %f; my $p = list($b, 'paths', 'path'); my $i = [ grep { /^\d+$/ } @{ list($b, 'ids', 'id') } ]; $f{path} = $p if @$p; $f{id} = $i if @$i; return %f }
sub drive_download ($c) {
    my $path = $c->param('path') // '';
    my $id = $c->param('id') // '';
    # a Range (and the validators) go through to the app, which answers 206 itself -- an encrypted file too (docs/drive.md)
    my %h = map { my $v = $c->req->headers->header($_); defined $v ? ($_ => $v) : () } qw(Range If-Range If-None-Match If-Modified-Since);
    return relay($c, path => "/i/$id", stream => 1, headers => \%h) if $id =~ /^\d{1,18}$/;
    return $c->api_error(400, 'path or id is required: the file inside your folder') unless length $path;
    return relay($c, path => '/d/' . path_url($path), stream => 1, headers => \%h);
}
sub drive_upload ($c) {
    return $c->api_error(400, 'the body is multipart/form-data: dir, one or more file parts, tree') unless $c->req->content->is_multipart;
    return $c->api_error(400, 'on_conflict is replace, rename or fail.') unless conflict_ok($c->req->url->query->param('on_conflict'));
    return relay($c, path => '/upload', method => 'POST', body => 1, query => query($c));      # on_conflict as a form field or in the query
}
# an upload in parts (docs/api.md "Drive", docs/drive.md "Large files"): start names the folder (parent_id, or path) and the file, the
# parts are PUT as raw bodies the relay streams through, finish makes the file
# on_conflict of an upload: replace (the default), rename or fail; absent is fine
sub conflict_ok ($v) { return !defined $v || !length $v || lc($v) =~ /^(?:replace|rename|fail)$/ ? 1 : 0 }
sub upload_id ($c) { my $u = $c->param('upload_id') // ''; return $u if $u =~ /^[A-Za-z0-9]{24}$/; $c->api_error(404, 'no such upload'); return undef }
sub drive_upload_start ($c) {
    my $b = body($c);
    my %f = (name => str($b, 'name'), size => str($b, 'size'));
    $f{sha256} = str($b, 'sha256') if length str($b, 'sha256');
    $f{on_conflict} = str($b, 'on_conflict') if length str($b, 'on_conflict');
    if (str($b, 'parent_id') =~ /^\d+$/) { $f{id} = str($b, 'parent_id') }
    elsif (str($b, 'id') =~ /^\d+$/) { $f{id} = str($b, 'id') }
    else { $f{dir} = length str($b, 'path') ? str($b, 'path') : str($b, 'dir') }
    return relay($c, path => '/uploads', method => 'POST', form => \%f);
}
sub drive_upload_part ($c) {
    my $u = upload_id($c) // return;
    my $n = $c->param('n') // '';
    return $c->api_error(400, 'the part number is a whole number from 1') unless $n =~ /^[1-9]\d{0,5}$/;
    return $c->api_error(400, 'the body is the raw bytes of the part (Content-Type application/octet-stream), not a form') if $c->req->content->is_multipart;
    return relay($c, path => "/uploads/$u/$n", method => 'PUT', body => 1);
}
sub drive_upload_status ($c) { my $u = upload_id($c) // return; return relay($c, path => "/uploads/$u") }
sub drive_upload_finish ($c) {
    my $u = upload_id($c) // return;
    my $b = body($c);
    my $oc = length str($b, 'on_conflict') ? str($b, 'on_conflict') : ($c->req->url->query->param('on_conflict') // '');
    return relay($c, path => "/uploads/$u/finish", method => 'POST', form => { (length $oc ? (on_conflict => $oc) : ()) });
}
sub drive_upload_cancel ($c) { my $u = upload_id($c) // return; return relay($c, path => "/uploads/$u", method => 'DELETE') }
sub drive_mkdir ($c) { my $b = body($c); return relay($c, path => '/mkdir', method => 'POST', form => { dir => str($b, 'dir'), (str($b, 'id') =~ /^\d+$/ ? (id => str($b, 'id')) : ()), name => str($b, 'name') }) }
sub drive_rename ($c) {
    my $b = body($c);
    my %w = which($b);
    return $c->api_error(400, 'path or id is required: the file or folder to rename') unless %w;
    return relay($c, path => '/rename', method => 'POST', form => { %w, name => str($b, 'name') });
}
# the folder a move or a copy goes to: to_id (an id) or to (a path; to_path the same)
sub target ($b) { my %f; $f{to_id} = str($b, 'to_id') if length str($b, 'to_id'); my $to = length str($b, 'to') ? str($b, 'to') : str($b, 'to_path'); $f{to} = $to if length $to || !%f; return %f }
sub drive_move ($c) {
    my $b = body($c);
    my %w = which_many($b);
    return $c->api_error(400, 'paths or ids is required: one or more items inside your folder') unless %w;
    return relay($c, path => '/move', method => 'POST', form => { %w, target($b), (length str($b, 'on_conflict') ? (on_conflict => str($b, 'on_conflict')) : ()) });
}
# a copy reads and writes every byte while the request waits: the relay's long timeout
sub drive_copy ($c) {
    my $b = body($c);
    my %w = which_many($b);
    return $c->api_error(400, 'paths or ids is required: one or more items inside your folder') unless %w;
    my %t = target($b);
    return $c->api_error(400, 'to or to_id is required: the folder to copy into ("/" is the top)') unless length($t{to} // '') || length($t{to_id} // '');
    return relay($c, path => '/copy', method => 'POST', form => { %w, %t }, long => 1);
}
sub drive_delete ($c) {
    my $paths = [ grep { defined && length } @{ $c->every_param('path') } ];
    my $ids = [ grep { defined && /^\d{1,18}$/ } @{ $c->every_param('id') } ];
    return $c->api_error(400, 'path or id is required: the file or folder to move to the trash') unless @$paths || @$ids;
    return relay($c, path => '/delete', method => 'POST', form => { (@$paths ? (path => $paths) : ()), (@$ids ? (id => $ids) : ()) });
}
sub drive_trash ($c) { return relay($c, path => '/trash') }
sub drive_restore ($c) {
    my $b = body($c);
    my $id = str($b, 'id');
    return relay($c, path => '/trash/restore', method => 'POST', form => { (length $id ? (id => $id) : (name => str($b, 'name'))) });
}
sub drive_destroy ($c) {
    my $id = $c->param('id') // '';
    return relay($c, path => '/trash/destroy', method => 'POST', form => { ($id =~ /^\d{1,18}$/ ? (id => $id) : (name => $c->param('name') // '')) });
}
sub drive_empty_trash ($c) { return relay($c, path => '/trash/empty', method => 'POST', form => {}) }
sub drive_shares ($c) { return relay($c, path => '/shares') }
sub drive_share ($c) {
    my $b = body($c);
    my %w = which($b);
    return $c->api_error(400, 'path or id is required: the file or folder to share') unless %w;
    my $days = str($b, 'expires_days');
    return relay($c, path => '/share', method => 'POST', form => { %w, expires => (length $days ? $days : 7) });
}
sub drive_unshare ($c) { return relay($c, path => '/shares/revoke', method => 'POST', form => { token => $c->param('token') // '' }) }
sub drive_grant ($c) {
    my $b = body($c);
    my %w = which($b);
    return $c->api_error(400, 'path or id is required: the file or folder to share') unless %w;
    return relay($c, path => '/grant', method => 'POST', form => { %w, email => str($b, 'email') });
}
sub drive_revoke_grant ($c) { return relay($c, path => '/grants/revoke', method => 'POST', form => { grant_id => $c->param('grant_id') // '' }) }
sub drive_shared ($c) { return relay($c, path => '/shared') }
sub drive_zip ($c) {
    my $b = body($c);
    my %w = which_many($b);
    return $c->api_error(400, 'paths or ids is required: one or more items inside your folder') unless %w;
    return relay($c, path => '/zip', method => 'POST', form => { %w, back => str($b, 'dir') }, stream => 1);
}

1;
