package Hearth::WebDAV::App;
use Mojo::Base 'Hearth::App', -signatures;
use Mojo::UserAgent;
use Mojo::URL;
use Mojo::Date;
use Mojo::Asset::File;
use Mojo::Util qw(xml_escape url_escape url_unescape encode decode b64_decode sha1_sum);
use Digest::SHA qw(sha256_hex);
use Unicode::Normalize qw(NFC);
use Hearth;
use Hearth::App::Metrics ();
use Hearth::Drive::Store ();
use Hearth::Drive::Stream ();
use Hearth::Util qw(parse_size DEFAULT_QUOTA one_line);

# WebDAV at webdav.<base_domain>, served by Hearth over the drive's row model (docs/webdav.md): what Finder, Explorer,
# GNOME Files, Dolphin and the phones' file managers mount. RFC 4918 class 1 and 2 -- OPTIONS, PROPFIND (depth 0 and
# 1), PROPPATCH, MKCOL, GET/HEAD, PUT, DELETE, COPY, MOVE, LOCK and UNLOCK -- over Hearth::Drive::Store: the rows in
# the realm's database are the names and the tree, the bytes are blobs under <root>/<account id>/ (plan.md of the
# tracker item 2026-12-25_feature_drive-blobs-and-webdav, sections 1, 2 and 5). Runs as hearth-drive (it reads and
# writes the blobs) behind nginx on 127.0.0.1:8088, and the drive site's /dav/ is proxied here too, so what people
# mounted before keeps working (the X-Hearth-Prefix header nginx sets there puts /dav back on every href).
#
#   Who is asking: HTTP Basic on every request (the clients send it every time). The password may be a personal API
#   token (docs/api.md): the identity store resolves it, and a `read` token makes the mount read-only (writes 403).
#   Else email + password at the login service's /auth, which throttles and audits, as the nginx door did. The answer
#   is cached 60 s per (client address, credential) -- a PROPFIND storm is not a sign-in storm; the credential itself
#   is never kept, only a hash. A failure writes `webdav sign-in failed for <addr> from <client>` to the journal and
#   answers 401 with WWW-Authenticate: Basic realm="<base_domain>"; bad-ips counts the lines (Hearth::BadIPs).
#   What is where: the request path, percent-decoded, UTF-8, NFC (macOS sends decomposed names), resolved by the
#   store; `..`, `.` and control characters are refused (400). Everything the account has is listed, `._*` and
#   `.DS_Store` included (the client that wrote them wants them back).
#   GET answers with X-Accel-Redirect to nginx's internal location over the root (Hearth::Drive::Store::ACCEL_PREFIX, the
#   drive site's too; ranges, resumes and sendfile
#   are nginx's; the ETag is ours, "<blob>-<mtime>", the one PROPFIND gives); without nginx (accel 0: the sandbox
#   runner) the bytes are served here. PUT streams into the store's tmp_path as the body arrives, then commit_blob:
#   Content-Length is checked against the quota first (507 when it will not fit; the body is drained into a sink).
#   DELETE goes to the trash. Locks are exclusive write locks in the store, shared by every node of the pool; the
#   timeout asked for is honoured up to 3600 s (600 when none is asked). A write to a locked resource needs the lock
#   token in the If header (423 otherwise); an If header whose conditions all fail is a 412. A LOCK on a name that
#   does not exist yet makes an empty file (Windows does that before its PUT). An account whose files are still in the
#   old tree layout (the store's layout_of says 'tree') is answered 503 until hearth drive convert runs.
#
#   GET /healthz   {"ok":true,"hearthd":"...","db":"ok","root":"ok","unconverted":0}
#   GET /metrics   the daemon's counters (Hearth::App::Metrics; nginx lets the metrics node in and nobody else)

has accel          => sub { defined $ENV{HEARTH_WEBDAV_ACCEL} ? $ENV{HEARTH_WEBDAV_ACCEL} : 1 };   # 0: serve the bytes here (no nginx in front)
has who_ttl        => 60;        # seconds an answer about a credential is kept
has lock_default   => 600;       # seconds a lock lives when the client asks for none
has lock_max       => 3600;      # ... and the most it may ask for
has layout_ttl     => 10;        # seconds an account's layout marker is remembered (a conversion just done shows within it)
has maintenance_ttl => 5;        # seconds the store's maintenance flag is remembered
has owner_max      => 1024;      # the most of a lock's owner string that is kept
has walk_max       => 5000;      # the most rows a lock check walks under a folder before it gives up looking

use constant PREFIXES => { '' => 1, '/dav' => 1 };    # what X-Hearth-Prefix may say (nginx sets it on drive.<bd>/dav/)
use constant NOT_CONVERTED => "this account's files have not been converted yet";
use constant MAINTENANCE_TEXT => 'Drive is being upgraded, back in a few minutes';     # Hearth::Drive::Store::MAINTENANCE_TEXT, the same words
use constant MAINTENANCE_RETRY => 120;
use constant ESCAPE => '^A-Za-z0-9\-._~!$&\'()*+,;=:@';    # RFC 3986 pchar: what stays as it is in an href

sub fcfg ($self) { return $self->feature('webdav') }
sub drive_cfg ($self) { return $self->feature('drive') }
sub root ($self) { return $ENV{HEARTH_DRIVE_ROOT} // $self->drive_cfg->{root} // '/srv/hearth/drive' }
sub max_file_mb ($self) { my $m = $self->drive_cfg->{max_file_mb}; return defined $m && $m =~ /^\d+$/ ? $m + 0 : 2048 }
sub quota_mb ($self) { my $q = $self->drive_cfg->{quota} // DEFAULT_QUOTA; return 0 if $q =~ /^(0|unlimited|none)$/i; return parse_size($q) // parse_size(DEFAULT_QUOTA) }
sub login_listen ($self) { return ($self->feature('login')->{listen} // 'http://127.0.0.1:8081') =~ s{/+$}{}r }

# the drive store (Hearth::Drive::Store over the row model) on the app's one database handle; a test pins a fake
sub store ($self, @set) {
    my $stores = $self->{stores} //= {};
    if (@set) { $stores->{store} = $set[0]; return $self }
    if (my $s = $stores->{store}) {
        return $s unless $s->can('dbh') && $s->dbh && $s->dbh->can('ping');
        return $s if eval { $s->dbh->ping };
        %$stores = ();
    }
    my $id = $self->identity;
    my $dbh = ($id->can('dbh') && $id->dbh) ? $id->dbh : Hearth::DB::Client->connect($self->hearth);
    require Hearth::Drive::Store;
    return $stores->{store} = Hearth::Drive::Store->new(dbh => $dbh, root => $self->root, encrypt => Hearth::Util::bool($self->drive_cfg->{encrypt}));
}

# who this is when the password is a password: the login service's /auth with the request's Authorization header, as
# { status, headers => { 'X-Hearth-Account' => ..., 'Retry-After' => ... } } (a fake in tests)
has auth_check => sub ($self) {
    my $ua = Mojo::UserAgent->new(connect_timeout => 3, request_timeout => 8);
    return sub ($authorization) {
        # X-Hearth-Service: files -- the login takes an app password of scope files here, and the account's rule on the main
        # password (docs/login.md "App passwords")
        my $res = $ua->get($self->login_listen . '/auth' => { Authorization => $authorization, 'X-Hearth-Service' => 'files' })->result;
        return { status => $res->code, headers => { map { $_ => $res->headers->header($_) } grep { defined $res->headers->header($_) } qw(X-Hearth-Account X-Hearth-Email X-Hearth-Roles Retry-After) } };
    };
};

sub startup ($self) {
    $self->secrets([ Hearth::App::random_string(32) ]);
    $self->mode('production') unless $ENV{MOJO_MODE};
    Hearth::App::Metrics::install($self, app => 'webdav');
    Hearth::App::Metrics::counter($self, 'hearth_webdav_signin_failed_total', 'Requests whose credential opened no account (the journal has the line bad-ips counts).');
    Hearth::App::Metrics::counter($self, 'hearth_webdav_locks_total', 'Locks taken.');
    $self->helper(stamp => sub ($c, $t) { return Hearth::App::stamp($t) });
    # a PUT streams into the store before the handler runs: once the headers are in (the body event), the request is
    # judged and the body goes to the file it will become -- or to a sink when it will not be taken
    $self->hook(after_build_tx => sub ($tx, $app) {
        $tx->req->content->on(body => sub ($content) {
            return unless uc($tx->req->method // '') eq 'PUT';
            $content->auto_upgrade(0) if $content->can('auto_upgrade');     # a PUT is bytes, never a form
            $tx->req->max_message_size(($app->max_file_mb + 1) * 1048576);
            $app->put_begin($tx);
        });
    });
    my $r = $self->routes;
    $r->get('/healthz')->to('dav#health');
    $r->any('/*rel' => { rel => '' })->to('dav#dispatch');   # (the placeholder is *rel: 'path' is Mojolicious' own)
}

# ---- who is asking ---------------------------------------------------------------------------------------------------------------
# { account_id, email, scope (read|write), via (token|password) } for a credential that opens an account; { status => 401,
# user } for one that does not; { status => 429, retry_after } when the login throttles it; { status => 503 } when the
# login service could not be asked. Cached who_ttl seconds by sha256(client . "\0" . header): never the credential itself.
sub who ($self, $req, $client) {
    my $auth = $req->headers->authorization // '';
    my ($scheme, $cred) = $auth =~ /^(Basic|Bearer)\s+(\S+)\s*$/i or return { status => 401, none => 1 };
    my $key = sha256_hex(($client // '') . "\0" . $auth);
    my $now = time;
    my $cache = $self->{who_cache} //= {};
    if (my $c = $cache->{$key}) {
        # a remembered credential that opened an account is believed only while the account's stamp (status, lock, updated_at --
        # which moves with every new password, revocation, lock or suspension: Hearth::Identity::Store::touch_access) is what it
        # was when the answer was made: one indexed read per request, and a lock or a revoked app password holds here at once,
        # not after the minute (the review of 2026-12-31, L8/L12). A refusal is remembered as before.
        if ($c->{until} > $now) {
            return $c->{who} unless $c->{who}{account_id};
            my $st = $c->{who}{account_id} ? $self->access_stamp($c->{who}{account_id}) : undef;
            return $c->{who} if defined $st && $st eq $c->{stamp};
        }
        delete $cache->{$key};
    }
    my ($user, $secret) = ('', '');
    if (lc $scheme eq 'basic') { ($user, $secret) = split /:/, (b64_decode($cred) // ''), 2; $user //= ''; $secret //= '' }
    else { $secret = $cred }
    my $who;
    # (a) an API token as the password (or a bearer): the realm's token model, a `read` token read-only
    if ($secret =~ /^[A-Za-z0-9]{32,128}$/) {
        if (my $t = Hearth::App::current_from_token($self->identity, $secret)) {
            $who = { account_id => $t->{account_id} + 0, email => $t->{email}, scope => (($t->{scope} // 'write') eq 'read' ? 'read' : 'write'), via => 'token', kind => $t->{kind} };
        }
    }
    # (b) email + password, at the login service (it throttles and audits, and answers 429 when it has had enough)
    if (!$who && lc $scheme eq 'basic' && length $user && length $secret) {
        my $r = eval { $self->auth_check->($auth) } // { status => 503, headers => {} };
        my $h = $r->{headers} // {};
        if (($r->{status} // 0) == 200 && ($h->{'X-Hearth-Account'} // '') =~ /^\d+$/) {
            $who = { account_id => $h->{'X-Hearth-Account'} + 0, email => $h->{'X-Hearth-Email'} // $user, scope => 'write', via => 'password' };
        }
        elsif (($r->{status} // 0) == 429) { return { status => 429, retry_after => $h->{'Retry-After'} // 900, user => $user } }
        elsif (($r->{status} // 0) != 401) { return { status => 503, user => $user } }
    }
    my $res = $who // { status => 401, user => $user };
    delete @$cache{ grep { $cache->{$_}{until} <= $now } keys %$cache } if keys %$cache > 2000;
    $cache->{$key} = { until => $now + $self->who_ttl, who => $res, stamp => ($who ? ($self->access_stamp($who->{account_id}) // '') : '') };
    return $res;
}
sub forget_who ($self) { $self->{who_cache} = {}; return }
# the account's stamp a remembered answer is compared with: "status|updated_at" while the account is active and not locked;
# undef when it is not (or cannot be read: the answer is asked again); '' with a store that has no stamp (a fake in a test)
sub access_stamp ($self, $id) {
    my $st = $self->identity;
    return '' unless $st && $st->can('access_stamp');
    my $r = eval { $st->access_stamp($id) } or return undef;
    return undef if ($r->{status} // '') ne 'active' || defined $r->{locked_at};
    return join '|', $r->{status}, $r->{updated_at} // '';
}

# an account's layout ('blobs-v1' or the old 'tree'), remembered layout_ttl seconds
sub layout ($self, $account_id) {
    my $c = $self->{layouts} //= {};
    my $e = $c->{$account_id};
    return $e->{layout} if $e && $e->{until} > time;
    my $l = eval { $self->store->layout_of($account_id) } // ($self->store->can('layout_of') ? 'blobs-v1' : 'unknown');
    $c->{$account_id} = { layout => $l, until => time + $self->layout_ttl };
    return $l;
}
# is the drive in maintenance (hearth drive maintenance on: the store's flag, every node reads it)? remembered maintenance_ttl seconds
sub maintenance ($self) {
    my $m = $self->{maintenance};
    return $m->{on} if $m && $m->{until} > time;
    my $on = $self->store->can('maintenance_on') ? (eval { $self->store->maintenance_on } ? 1 : 0) : 0;
    $self->{maintenance} = { on => $on, until => time + $self->maintenance_ttl };
    return $on;
}
# how many accounts' files are still in the old layout (the health check and the doctor), remembered 15 s
sub unconverted ($self) {
    my $u = $self->{unconverted};
    return $u->{n} if $u && $u->{until} > time;
    # an account without a folder has nothing to convert (its folder is born in the realm's layout): only real tree folders count
    my $n = eval { scalar grep { $self->store->layout_of($_->{account_id}) eq 'tree' && (!$self->store->can('has_home') || $self->store->has_home($_->{account_id})) } grep { ($_->{status} // '') eq 'active' } @{ $self->identity->list } } // 0;
    $self->{unconverted} = { n => $n, until => time + 15 };
    return $n;
}

# ---- names and paths -------------------------------------------------------------------------------------------------------------
# the request's path (escaped, as nginx passed it) -> [ parts ] in NFC characters; (undef, why) when it will not do
sub parse_path ($self, $raw, $prefix = '') {
    my $s = $raw // '';
    $s =~ s/^\Q$prefix\E(?=\/|$)// if length $prefix;
    my $chars = decode('UTF-8', url_unescape($s));
    return (undef, 'the path is not UTF-8') unless defined $chars;
    return (undef, 'the path has a control character') if $chars =~ /[\x00-\x1f\x7f]/;
    my @parts = grep { length } split m{/+}, NFC($chars);
    return (undef, "'$_' is not a name") for grep { $_ eq '.' || $_ eq '..' } @parts;
    return (undef, 'a name is longer than 1024 characters') if grep { length > 1024 } @parts;
    return (\@parts, undef);
}
sub href ($self, $prefix, $parts, $is_dir = 0) {
    my $h = $prefix . '/' . join('/', map { url_escape(encode('UTF-8', $_), ESCAPE) } @$parts);
    $h .= '/' if $is_dir && @$parts;
    return $h;
}
# the row's type and subtype (Hearth::Drive::Store keeps them apart; a mime_type with a slash is whole already); a row that
# carries the type half alone (the Store's row columns leave mime_subtype out) gets the type its name says, as the index does
sub content_type_of ($item) {
    my $t = $item->{mime_type};
    return $t if defined $t && $t =~ m{/};
    return "$t/$item->{mime_subtype}" if defined $t && length $t && defined $item->{mime_subtype} && length $item->{mime_subtype};
    my $m = eval { require Hearth::Drive::Extract; Hearth::Drive::Extract::mime_of($item->{name}) };
    return defined $m && $m =~ m{/} ? $m : 'application/octet-stream';
}
sub etag_of ($item) { return $item->{is_dir} ? qq{"d$item->{item_id}-} . ($item->{mtime} // 0) . '"' : qq{"$item->{blob}-} . ($item->{mtime} // 0) . '"' }
# an epoch from what a store gives: a number, or the database's timestamp text
sub epoch ($v) {
    return undef unless defined $v;
    return $v + 0 if $v =~ /^\d+(?:\.\d+)?$/;
    if (my ($y, $mo, $d, $h, $mi, $s, $tz) = $v =~ /^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)(?:\.\d+)?\s*(Z|[+-]\d\d(?::?\d\d)?)?$/) {
        require Time::Local;
        my $t = eval { Time::Local::timegm($s, $mi, $h, $d, $mo - 1, $y) } // return undef;
        if (defined $tz && $tz ne 'Z') { my ($sign, $oh, $om) = $tz =~ /^([+-])(\d\d):?(\d\d)?$/; $t -= ($sign eq '-' ? -1 : 1) * ($oh * 3600 + ($om // 0) * 60) }
        return $t;
    }
    return undef;
}
sub iso ($t) { my @g = gmtime($t // 0); return sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ', $g[5] + 1900, $g[4] + 1, $g[3], $g[2], $g[1], $g[0]) }
sub token_out ($t) { return $t =~ /^[A-Za-z][A-Za-z0-9+.-]*:/ ? $t : "opaquelocktoken:$t" }
sub token_in ($s) { return $s =~ s/^opaquelocktoken://r }

# the If header (RFC 4918 10.4) -> [ { resource => tagged URI|undef, conds => [ { not, token } | { not, etag } ] } ]
sub parse_if ($s) {
    my (@lists, $tag);
    $s //= '';
    pos($s) = 0;
    while ($s =~ /\G\s*(?:<([^>]*)>|\(([^)]*)\))/gc) {
        if (defined $1) { $tag = $1; next }
        my ($body, @conds, $not) = ($2);
        while ($body =~ /\G\s*(?:(Not)\b|<([^>]*)>|\[\s*(?:W\/)?("[^"]*")\s*\])/gci) {
            if (defined $1) { $not = 1; next }
            push @conds, { not => ($not ? 1 : 0), (defined $2 ? (token => $2) : (etag => $3)) };
            $not = 0;
        }
        push @lists, { resource => $tag, conds => \@conds } if @conds;
    }
    return \@lists;
}

# ---- PUT, as the body arrives -------------------------------------------------------------------------------------------------------
# Judged once the headers are in: who, the layout, the path, the lock, the token's scope, the size against the quota --
# the body then streams to the store's tmp_path (Mojo::Asset::File writes it as it comes) or to a sink. What was decided
# waits in the request's env for the handler; a connection that drops before the end abandons the blob.
sub put_begin ($self, $tx) {
    my $req = $tx->req;
    my $put = $req->env->{hearth_put} = {};
    my $fail = sub ($status, $text, %more) { $put->{error} = [ $status, $text, %more ]; $req->content->asset(Hearth::WebDAV::Sink->new); return };
    my $prefix = $self->prefix_of($req);
    my $who = $self->who($req, $tx->remote_address);
    return $fail->($who->{status}, $self->fail_text($who), who => $who) if $who->{status};
    return $fail->(403, Hearth::App::READ_ONLY_TOKEN) if $who->{scope} eq 'read';
    return $fail->(503, MAINTENANCE_TEXT, retry => MAINTENANCE_RETRY) if $self->maintenance;
    return $fail->(503, NOT_CONVERTED, retry => 600) if $self->layout($who->{account_id}) ne 'blobs-v1';
    my ($parts, $why) = $self->parse_path($req->url->path->to_string, $prefix);
    return $fail->(400, $why) unless $parts;
    return $fail->(405, 'the root is a folder') unless @$parts;
    my $store = $self->store;
    my $parent = eval { $store->resolve($who->{account_id}, join '/', @$parts[0 .. $#$parts - 1]) };
    return $fail->(409, 'the folder this would go in does not exist') unless $parent && $parent->{is_dir};
    my $have = $store->child($parent->{item_id}, $parts->[-1]);
    return $fail->(405, 'that name is a folder') if $have && $have->{is_dir};
    # the lock: the file's own, or a folder's above it, unless its token is submitted; the If header's conditions first
    my $if = parse_if($req->headers->header('If'));
    return $fail->(412, 'the If header does not hold') unless $self->if_holds($if, $who->{account_id}, $prefix, $parts, $have);
    my $locked = $self->lock_blocks($if, $have // $parent, inherited => 1);
    return $fail->(423, 'that file is locked') if $locked;
    my $len = ($req->headers->content_length // '') =~ /^(\d+)$/ ? $1 : undef;
    return $fail->(413, 'the file is bigger than the drive takes (features.drive.max_file_mb)') if defined $len && $len > $self->max_file_mb * 1048576;
    if (my $limit = $self->limit_bytes($who->{account_id})) {
        my ($used) = $store->usage($who->{account_id});
        my $over = defined $len ? ($used - ($have ? $have->{size} : 0) + $len > $limit) : ($used >= $limit);
        return $fail->(507, 'Insufficient Storage: this folder is at its quota') if $over;
    }
    my $row = eval { $store->new_file($parent, $parts->[-1], ($have ? (replace => 1) : ())) } or return $fail->(409, 'the file could not be made: ' . Hearth::Util::errmsg($@));
    my $tmp = $store->tmp_path($who->{account_id}, $row->{blob});
    @$put{qw(who row tmp replaced was parts prefix len)} = ($who, $row, $tmp, ($have ? 1 : 0), ($have ? $have->{size} // 0 : 0), $parts, $prefix, $len);
    # the body into the blob's writer as it arrives (encrypted on the way when the store encrypts: features.drive.encrypt), or
    # (a store without one) a file at tmp_path
    my $writer = $store->can('blob_writer') ? eval { $store->blob_writer($row) } : undef;
    if ($store->can('blob_writer') && !$writer) {      # the drive key is not here (encryption on): nothing is written, and the log says why
        my $e = Hearth::Util::errmsg($@);
        $self->log->error("webdav: $e");
        eval { $store->abandon_blob($row) };
        return $fail->(500, $e);
    }
    my $asset = $writer ? Hearth::WebDAV::BlobAsset->new(writer => $writer) : Mojo::Asset::File->new(path => $tmp, cleanup => 0);
    $asset->handle unless $asset->isa('Hearth::WebDAV::BlobAsset');    # made now, so an empty body still leaves a file to commit
    $put->{asset} = $asset;
    $req->content->asset($asset);
    $tx->on(finish => sub ($tx) { eval { $self->store->abandon_blob($put->{row}) } if $put->{row} && !$put->{done} });
    return;
}

# the account's limit in bytes (0: none): drive.quotas per account, else features.drive.quota
sub limit_bytes ($self, $account_id) {
    my $mb = eval { $self->store->can('quota_for') ? $self->store->quota_for($account_id) : undef } // $self->quota_mb;
    return $mb * 1048576;
}
sub prefix_of ($self, $req) { my $p = $req->headers->header('X-Hearth-Prefix') // ''; return PREFIXES->{$p} ? $p : '' }
sub fail_text ($self, $who) {
    return 'not signed in: send your account as HTTP Basic -- the address and the password, or a personal API token as the password' if $who->{status} == 401;
    return 'too many failed sign-ins; wait a while' if $who->{status} == 429;
    return 'the login service did not answer';
}

# ---- locks and the If header -------------------------------------------------------------------------------------------------------
# the tokens the If header submits (the ones not under Not), as the store knows them
sub tokens_in ($if) { return map { token_in($_->{token}) } grep { defined $_->{token} && !$_->{not} } map { @{ $_->{conds} } } @$if }
# the lock that stands in the way of a write to $item -- a live lock on it (or, inherited => 1, a depth-infinity lock on a
# folder above it) whose token the request did not submit -- or undef when the write may go ahead
sub lock_blocks ($self, $if, $item, %o) {
    my %have = map { $_ => 1 } tokens_in($if);
    my $locks = eval { $self->store->locks_on($item, %o) } // [];
    my ($block) = grep { !$have{ $_->{token} } } @$locks;
    return $block;
}
# a lock anywhere under a folder (a MOVE, DELETE or infinity LOCK of it), walking at most walk_max rows: the first one found
sub lock_under ($self, $item, $if) {
    return undef unless $item->{is_dir};
    my %have = map { $_ => 1 } tokens_in($if);
    my @todo = ($item);
    my $seen = 0;
    while (my $dir = shift @todo) {
        for my $c (@{ (eval { $self->store->children($dir->{item_id}) }) // [] }) {
            return undef if ++$seen > $self->walk_max;
            my ($l) = grep { !$have{ $_->{token} } } @{ (eval { $self->store->locks_on($c) }) // [] };
            return $l if $l;
            push @todo, $c if $c->{is_dir};
        }
    }
    return undef;
}
# the lock tokens that are a resource's state: its own locks and the depth-infinity ones of the folders above it -- and for a
# name that is not there yet, the locks of the nearest folder above (a lock on a folder protects its membership, RFC 4918 7.4)
sub state_tokens ($self, $account_id, $parts, $item) {
    my $r = $item;
    for (my $n = $#$parts; !$r && $n >= 0; $n--) { $r = eval { $self->store->resolve($account_id, join '/', @$parts[0 .. $n - 1]) } }
    return () unless $r;
    return map { $_->{token} } @{ (eval { $self->store->locks_on($r, inherited => 1) }) // [] };
}
# does the If header hold (RFC 4918 10.4.3): no header, or at least one list whose conditions are all true for its resource
# -- the request's (parts/item) or the tagged one; an unknown token or an etag that differs is false, Not inverts
sub if_holds ($self, $if, $account_id, $prefix, $parts, $item) {
    return 1 unless @$if;
    for my $l (@$if) {
        my ($tparts, $titem) = ($parts, $item);
        if (defined $l->{resource}) {
            my $path = Mojo::URL->new($l->{resource})->path->to_string;
            ($tparts) = $self->parse_path($path, $prefix);
            $titem = $tparts ? eval { $self->store->resolve($account_id, join '/', @$tparts) } : undef;
        }
        my %tokens = $tparts ? (map { $_ => 1 } $self->state_tokens($account_id, $tparts, $titem)) : ();
        my $ok = 1;
        for my $c (@{ $l->{conds} }) {
            my $v = defined $c->{token} ? ($tokens{ token_in($c->{token}) } ? 1 : 0) : ($titem && etag_of($titem) eq $c->{etag} ? 1 : 0);
            $v = !$v if $c->{not};
            $ok &&= $v;
        }
        return 1 if $ok;
    }
    return 0;
}
# the parts of the item a lock sits on: the item's own when the lock is its own, else the folder above it that holds it
sub lockroot_parts ($self, $lock, $account_id, $parts) {
    for my $n (reverse 0 .. $#$parts) {
        my $r = eval { $self->store->resolve($account_id, join '/', @$parts[0 .. $n - 1]) } or next;
        return [ @$parts[0 .. $n - 1] ] if $r->{item_id} == $lock->{item_id};
    }
    return $parts;
}
sub activelock_xml ($self, $lock, $prefix, $parts, $is_dir = 0) {
    my $secs = (epoch($lock->{expires_at}) // time) - time;
    $secs = 0 if $secs < 0;
    my $owner = defined $lock->{owner} && length $lock->{owner} ? '<D:owner>' . ($lock->{owner} =~ m{^https?://\S+$} ? '<D:href>' . xml_escape($lock->{owner}) . '</D:href>' : xml_escape($lock->{owner})) . '</D:owner>' : '';
    return '<D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>' . (($lock->{depth} // 0) eq 'infinity' ? 'infinity' : '0') . '</D:depth>'
         . $owner . '<D:timeout>Second-' . int($secs) . '</D:timeout><D:locktoken><D:href>' . xml_escape(token_out($lock->{token})) . '</D:href></D:locktoken>'
         . '<D:lockroot><D:href>' . xml_escape($self->href($prefix, $parts, $is_dir)) . '</D:href></D:lockroot></D:activelock>';
}

# ---- the properties of an item ----------------------------------------------------------------------------------------------------
# { 'DAV:' => { name => xml fragment, ... } } -- what PROPFIND can say about an item
sub props_of ($self, $item, $prefix, $parts, $who, %o) {
    my %p;
    $p{displayname} = xml_escape(@$parts ? $parts->[-1] : '');
    $p{resourcetype} = $item->{is_dir} ? '<D:collection/>' : '';
    $p{getlastmodified} = Mojo::Date->new(epoch($item->{mtime}) // time)->to_string;
    $p{getetag} = xml_escape(etag_of($item));
    $p{creationdate} = iso(epoch($item->{created_at}) // epoch($item->{mtime}) // time);
    $p{supportedlock} = '<D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>';
    $p{lockdiscovery} = join '', map { $_->{item_id} == $item->{item_id} ? $self->activelock_xml($_, $prefix, $parts, $item->{is_dir}) : $self->activelock_xml($_, $prefix, $self->lockroot_parts($_, $item->{account_id}, $parts), 1) } @{ (eval { $self->store->locks_on($item, inherited => 1) }) // [] };
    if ($item->{is_dir}) { $p{getcontenttype} = 'httpd/unix-directory' }
    else { $p{getcontentlength} = $item->{size} // 0; $p{getcontenttype} = xml_escape(content_type_of($item)) }
    if ($item->{is_dir} && $o{quota}) {    # the folder's quota: what the account uses and what is left (RFC 4331; Finder shows free space)
        my ($used) = eval { $self->store->usage($who->{account_id}) };
        my $limit = $self->limit_bytes($who->{account_id});
        $p{'quota-used-bytes'} = $used // 0;
        $p{'quota-available-bytes'} = ($limit - ($used // 0) < 0 ? 0 : $limit - ($used // 0)) if $limit;
    }
    return { 'DAV:' => \%p };
}
# one <D:response> for an item: allprop (every property), propname (the names only), or the named ones -- found in a 200
# propstat, unknown in a 404 propstat
sub response_xml ($self, $item, $prefix, $parts, $who, $want, %o) {
    my $all = $self->props_of($item, $prefix, $parts, $who, %o);
    my $x = '<D:response><D:href>' . xml_escape($self->href($prefix, $parts, $item->{is_dir})) . '</D:href>';
    if (ref $want eq 'ARRAY') {
        my (@ok, @missing);
        my $n = 0;
        for my $w (@$want) {
            my ($ns, $name) = @$w;
            my $v = ($ns // '') eq 'DAV:' ? $all->{'DAV:'}{$name} : undef;
            if (defined $v) { push @ok, "<D:$name>$v</D:$name>" }
            elsif (($ns // '') eq 'DAV:') { push @missing, "<D:$name/>" }
            elsif (!defined $ns || $ns eq '') { push @missing, '<' . xml_escape($name) . ' xmlns=""/>' }
            else { $n++; push @missing, "<n$n:" . xml_escape($name) . " xmlns:n$n=\"" . xml_escape($ns) . '"/>' }
        }
        $x .= '<D:propstat><D:prop>' . join('', @ok) . '</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>' if @ok || !@missing;
        $x .= '<D:propstat><D:prop>' . join('', @missing) . '</D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>' if @missing;
    }
    else {
        my $p = $all->{'DAV:'};
        $x .= '<D:propstat><D:prop>' . join('', map { $want eq 'propname' ? "<D:$_/>" : "<D:$_>$p->{$_}</D:$_>" } sort keys %$p) . '</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>';
    }
    return $x . '</D:response>';
}

# an XML body parsed with XML::LibXML (no network, no entities): the document, or undef
sub parse_xml ($self, $bytes) {
    return undef unless defined $bytes && $bytes =~ /\S/;
    require XML::LibXML;
    my $doc = eval { XML::LibXML->new(no_network => 1, expand_entities => 0, load_ext_dtd => 0, huge => 0)->parse_string($bytes) };
    return $doc;
}

package Hearth::WebDAV::Sink;
# a body nobody wants (a PUT that was refused before its bytes came): counted, not kept
use Mojo::Base 'Mojo::Asset', -signatures;
has size => 0;
sub add_chunk ($self, $chunk = '') { $self->{size} += length $chunk; return $self }
sub contains { return -1 }
sub get_chunk { return '' }
sub is_file { return 0 }
sub move_to { return shift }
sub mtime { return time }
sub slurp { return '' }
sub to_file { return Mojo::Asset::File->new }

package Hearth::WebDAV::BlobAsset;
# a PUT's body straight into the store's blob writer (Hearth::Drive::Store::blob_writer: plain, or encrypting as the bytes come);
# its size is the plaintext's, what the body was. commit_blob closes the writer, abandon_blob removes what was written.
use Mojo::Base 'Mojo::Asset', -signatures;
has 'writer';
sub add_chunk ($self, $chunk = '') { $self->writer->write($chunk); return $self }
sub size ($self) { return $self->writer->size }
sub contains { return -1 }
sub get_chunk { return '' }
sub is_file { return 0 }
sub move_to { return shift }
sub mtime { return time }
sub slurp { return '' }
sub to_file { return Mojo::Asset::File->new }

package Hearth::WebDAV::App::Controller::Dav;
use Mojo::Base 'Mojolicious::Controller', -signatures;
use Mojo::Util qw(xml_escape encode decode);
use Mojo::Asset::File;
use Hearth;
use Hearth::Util qw(one_line errmsg);

use constant DAV_METHODS => [qw(OPTIONS GET HEAD PUT DELETE PROPFIND PROPPATCH MKCOL COPY MOVE LOCK UNLOCK)];

# every answer that is not a resource: a short plain-text line
sub plain ($c, $status, $text, %h) {
    $c->res->headers->header($_ => $h{$_}) for sort keys %h;
    $c->res->headers->cache_control('no-store');
    return $c->render(text => "$text\n", status => $status, format => 'txt');
}
sub xml ($c, $status, $body) {
    $c->res->headers->content_type('application/xml; charset=utf-8');
    $c->res->headers->cache_control('no-store');
    return $c->render(data => encode('UTF-8', qq{<?xml version="1.0" encoding="utf-8"?>\n} . $body), status => $status);
}
sub multistatus ($c, @responses) { return $c->xml(207, '<D:multistatus xmlns:D="DAV:">' . join('', @responses) . '</D:multistatus>') }

sub health ($c) {
    my $app = $c->app;
    my $db = eval { $app->identity->count_sessions; 'ok' } // 'error';
    my $root = -d $app->root ? 'ok' : 'missing';
    my $ok = $db eq 'ok' && $root eq 'ok';
    $c->res->headers->cache_control('no-store');
    return $c->render(json => { ok => ($ok ? \1 : \0), hearthd => $Hearth::VERSION, db => $db, root => $root, unconverted => ($db eq 'ok' ? $app->unconverted : undef) }, status => ($ok ? 200 : 503));
}

# the one route: by method. OPTIONS needs no account (Windows asks it first and expects the DAV header); everything else does
sub dispatch ($c) {
    my $m = uc $c->req->method;
    $c->res->headers->header('DAV' => '1, 2');
    $c->res->headers->header('MS-Author-Via' => 'DAV');
    return $c->options if $m eq 'OPTIONS';
    return $c->plain(405, "$m is not a WebDAV method here", Allow => join(', ', @{ +DAV_METHODS })) unless grep { $_ eq $m } @{ +DAV_METHODS };
    my $who = $c->who or return;
    $c->stash(who => $who, prefix => $c->app->prefix_of($c->req));
    return $c->plain(503, Hearth::WebDAV::App::MAINTENANCE_TEXT, 'Retry-After' => Hearth::WebDAV::App::MAINTENANCE_RETRY) if $c->app->maintenance;
    return $c->plain(503, Hearth::WebDAV::App::NOT_CONVERTED, 'Retry-After' => 600) if $c->app->layout($who->{account_id}) ne 'blobs-v1';
    return $c->plain(403, Hearth::App::READ_ONLY_TOKEN) if $who->{scope} eq 'read' && $m !~ /^(?:GET|HEAD|PROPFIND|OPTIONS)$/;
    my ($parts, $why) = $c->app->parse_path($c->req->url->path->to_string, $c->stash('prefix'));
    return $c->plain(400, $why) unless $parts;
    $c->stash(parts => $parts);
    my $method = lc $m;
    $method = 'get' if $m eq 'HEAD';
    return $c->$method;
}
sub options ($c) {
    $c->res->headers->allow(join ', ', @{ +DAV_METHODS });
    $c->res->headers->content_length(0);
    return $c->rendered(200);
}
# who this is, or the refusal (401 with the realm, 429 with Retry-After, 503), logged for bad-ips when a credential was sent
sub who ($c) {
    my $who = $c->req->env->{hearth_put} && $c->req->env->{hearth_put}{who} ? $c->req->env->{hearth_put}{who} : $c->app->who($c->req, $c->tx->remote_address);
    return $who unless $who->{status};
    $c->refuse($who);
    return undef;
}
sub refuse ($c, $who) {
    my $client = $c->tx->remote_address // '-';
    if ($who->{status} == 401 && !$who->{none}) {
        $c->app->log->warn('webdav sign-in failed for ' . one_line(length($who->{user} // '') ? $who->{user} : '-') . " from $client");
        Hearth::App::Metrics::count($c->app, 'hearth_webdav_signin_failed_total');
    }
    return $c->plain(401, $c->app->fail_text($who), 'WWW-Authenticate' => 'Basic realm="' . $c->app->base_domain . '"') if $who->{status} == 401;
    return $c->plain(429, $c->app->fail_text($who), 'Retry-After' => ($who->{retry_after} // 900)) if $who->{status} == 429;
    return $c->plain(503, $c->app->fail_text($who), 'Retry-After' => 30);
}

# the item at the request path (undef when there is none), and its parent folder (undef when that is missing)
sub item ($c) { my $parts = $c->stash('parts'); return $c->stash->{req_item} = eval { $c->app->store->resolve($c->stash('who')->{account_id}, join '/', @$parts) } }
sub parent ($c, $parts = $c->stash('parts')) { return undef unless @$parts; my $p = eval { $c->app->store->resolve($c->stash('who')->{account_id}, join '/', @$parts[0 .. $#$parts - 1]) }; return $p && $p->{is_dir} ? $p : undef }
sub if_lists ($c) { return $c->stash->{if_lists} //= Hearth::WebDAV::App::parse_if($c->req->headers->header('If')) }
# the If header holds (else 412) and no lock stands in the way of writing $item (or, for a new name, of writing into $parent)
sub may_write ($c, $item, $parent = undef) {
    my $if = $c->if_lists;
    $c->stash->{if_ok} //= $c->app->if_holds($if, $c->stash('who')->{account_id}, $c->stash('prefix'), $c->stash('parts'), $c->stash->{req_item} // $c->item) ? 1 : 0;
    return $c->plain(412, 'the If header does not hold') && undef unless $c->stash->{if_ok};
    my $target = $item // $parent or return 1;
    my $l = $c->app->lock_blocks($if, $target, inherited => 1);
    return $c->plain(423, ($item ? 'that ' . ($item->{is_dir} ? 'folder' : 'file') : 'that folder') . ' is locked', 'Lock-Token' => '<' . Hearth::WebDAV::App::token_out($l->{token}) . '>') && undef if $l;
    if ($item && $item->{is_dir} && (my $under = $c->app->lock_under($item, $if))) { return $c->plain(423, 'something in that folder is locked') && undef }
    return 1;
}
# the Destination header as parts within this share (COPY, MOVE), or a refusal
sub destination ($c) {
    my $d = $c->req->headers->header('Destination');
    return $c->plain(400, 'COPY and MOVE need a Destination header') && () unless defined $d && length $d;
    my $url = Mojo::URL->new($d);
    my $path = $url->path->to_string;
    my $prefix = $c->stash('prefix');
    return $c->plain(403, 'the destination is not in this share') && () if length $prefix && $path !~ m{^\Q$prefix\E(?:/|$)};
    my ($parts, $why) = $c->app->parse_path($path, $prefix);
    return $c->plain(400, "the destination will not do: $why") && () unless $parts;
    return $c->plain(403, 'the destination is the root') && () unless @$parts;
    return $parts;
}
sub overwrite ($c) {
    my $o = uc($c->req->headers->header('Overwrite') // 'T');
    return $o eq 'T' ? 1 : $o eq 'F' ? 0 : undef;
}
sub same_parts ($a, $b) { return @$a == @$b && !grep { fc $a->[$_] ne fc $b->[$_] } 0 .. $#$a }
sub within ($a, $b) { return @$b >= @$a && !grep { fc $a->[$_] ne fc $b->[$_] } 0 .. $#$a }    # is $b at or under $a

# ---- PROPFIND -----------------------------------------------------------------------------------------------------------------------
sub propfind ($c) {
    my $depth = lc($c->req->headers->header('Depth') // 'infinity');
    return $c->plain(400, 'Depth must be 0, 1 or infinity') unless $depth =~ /^(?:0|1|infinity)$/;
    return $c->xml(403, '<D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>') if $depth eq 'infinity';
    my $want = 'allprop';
    if ((my $body = $c->req->body) =~ /\S/) {
        my $doc = $c->app->parse_xml($body) or return $c->plain(400, 'the PROPFIND body is not XML');
        my $root = $doc->documentElement;
        return $c->plain(400, 'the PROPFIND body is not a propfind element') unless ($root->localname // '') eq 'propfind';
        my @kids = grep { $_->nodeType == 1 } $root->childNodes;
        if (my ($prop) = grep { $_->localname eq 'prop' } @kids) {
            $want = [ map { [ $_->namespaceURI, $_->localname ] } grep { $_->nodeType == 1 } $prop->childNodes ];
        }
        elsif (grep { $_->localname eq 'propname' } @kids) { $want = 'propname' }
    }
    my $item = $c->item or return $c->plain(404, 'nothing is there');
    my ($who, $prefix, $parts) = ($c->stash('who'), $c->stash('prefix'), $c->stash('parts'));
    my @r = $c->app->response_xml($item, $prefix, $parts, $who, $want, quota => 1);
    if ($depth eq '1' && $item->{is_dir}) {
        push @r, $c->app->response_xml($_, $prefix, [ @$parts, $_->{name} ], $who, $want) for @{ $c->app->store->children($item->{item_id}) };
    }
    return $c->multistatus(@r);
}

# ---- PROPPATCH: every property accepted, nothing stored (Finder and Windows set their own times and are content) --------------------
sub proppatch ($c) {
    my $item = $c->item or return $c->plain(404, 'nothing is there');
    $c->may_write($item) or return;
    my $doc = $c->app->parse_xml($c->req->body) or return $c->plain(400, 'the PROPPATCH body is not XML');
    my $root = $doc->documentElement;
    return $c->plain(400, 'the PROPPATCH body is not a propertyupdate element') unless ($root->localname // '') eq 'propertyupdate';
    my (@props, $n);
    for my $op (grep { $_->nodeType == 1 && $_->localname =~ /^(?:set|remove)$/ } $root->childNodes) {
        for my $prop (grep { $_->nodeType == 1 && $_->localname eq 'prop' } $op->childNodes) {
            for my $p (grep { $_->nodeType == 1 } $prop->childNodes) {
                my ($ns, $name) = ($p->namespaceURI // '', $p->localname);
                push @props, $ns eq 'DAV:' ? "<D:$name/>" : $ns eq '' ? '<' . xml_escape($name) . ' xmlns=""/>' : do { $n++; "<n$n:" . xml_escape($name) . " xmlns:n$n=\"" . xml_escape($ns) . '"/>' };
            }
        }
    }
    return $c->plain(400, 'the PROPPATCH body names no property') unless @props;
    return $c->multistatus('<D:response><D:href>' . xml_escape($c->app->href($c->stash('prefix'), $c->stash('parts'), $item->{is_dir})) . '</D:href><D:propstat><D:prop>' . join('', @props) . '</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>');
}

# ---- MKCOL ----------------------------------------------------------------------------------------------------------------------------
sub mkcol ($c) {
    return $c->plain(415, 'MKCOL takes no body here') if length($c->req->body // '');
    my $parts = $c->stash('parts');
    return $c->plain(405, 'the root is there already') unless @$parts;
    return $c->plain(405, 'something of that name is there already') if $c->item;
    my $parent = $c->parent or return $c->plain(409, 'the folder this would go in does not exist');
    $c->may_write(undef, $parent) or return;
    eval { $c->app->store->make_folder($parent, $parts->[-1]) } or return $c->plain(($@ // '') =~ /^exists/ ? 405 : ($@ // '') =~ /^bad name/ ? 400 : 500, 'the folder could not be made: ' . errmsg($@));
    return $c->plain(201, 'Created');
}

# ---- GET / HEAD ---------------------------------------------------------------------------------------------------------------------
sub get ($c) {
    my $item = $c->item or return $c->plain(404, 'nothing is there');
    my $h = $c->res->headers;
    $h->cache_control('no-store');
    $h->etag(Hearth::WebDAV::App::etag_of($item));
    if ($item->{is_dir}) {    # a plain listing, for a browser that lands here
        my ($prefix, $parts) = ($c->stash('prefix'), $c->stash('parts'));
        my $title = @$parts ? $parts->[-1] : 'Files';
        my @rows = map { '<li><a href="' . xml_escape($c->app->href($prefix, [ @$parts, $_->{name} ], $_->{is_dir})) . '">' . xml_escape($_->{name}) . ($_->{is_dir} ? '/' : '') . '</a></li>' } @{ $c->app->store->children($item->{item_id}) };
        $h->header('X-Content-Type-Options' => 'nosniff');
        $h->header('Content-Security-Policy' => "default-src 'none'; style-src 'unsafe-inline'");
        return $c->render(text => '<!DOCTYPE html><html><head><meta charset="utf-8"><title>' . xml_escape($title) . '</title></head><body><h1>' . xml_escape($title) . "</h1>\n<ul>\n" . join("\n", @rows) . "\n</ul>\n<p>A WebDAV share: mount it with a file manager (docs/webdav.md).</p></body></html>\n", status => 200);
    }
    my $name = $item->{name} // 'file';
    $h->content_type(Hearth::WebDAV::App::content_type_of($item));
    $h->header('X-Content-Type-Options' => 'nosniff');
    $h->last_modified(Mojo::Date->new(Hearth::WebDAV::App::epoch($item->{mtime}) // time));
    $h->content_disposition('inline; filename="' . (encode('UTF-8', $name) =~ s/[^\x20-\x7e]|["\\]/_/gr) . "\"; filename*=UTF-8''" . Mojo::Util::url_escape(encode('UTF-8', $name)));
    my $store = $c->app->store;
    my $path = $store->blob_path($item) // return $c->plain(404, 'the file has no bytes yet');
    # an encrypted blob is sent from here, decrypted as it goes (nginx cannot), ranges and all (Hearth::Drive::Stream)
    if ($store->can('blob_encrypted') && $store->blob_encrypted($item)) {
        my $reader = eval { $store->open_blob($item) } or do { my $e = errmsg($@); $c->app->log->error("webdav: $e"); $h->remove('Content-Disposition'); return $c->plain(500, $e) };
        $c->inactivity_timeout(600);
        return Hearth::Drive::Stream::serve($c, $reader, name => $item->{blob}, log => "webdav");
    }
    if ($c->app->accel) {    # nginx serves the bytes from its internal location over the root: ranges, resumes, sendfile
        my $root = $c->app->root;
        my $rel = $path =~ m{^\Q$root\E(/.+)$} ? $1 : return $c->plain(500, 'the file is not under the root');
        $h->header('X-Accel-Redirect' => Hearth::Drive::Store::ACCEL_PREFIX() . join('/', map { Mojo::Util::url_escape($_) } split m{/}, $rel));
        $h->content_length(0);
        return $c->rendered(200);
    }
    return $c->plain(404, 'the file is missing from the store') unless -f $path;
    $h->accept_ranges('bytes');
    $c->reply->asset(Mojo::Asset::File->new(path => $path));
    $h->etag(Hearth::WebDAV::App::etag_of($item));     # Mojolicious::Static put its own on; the share has one ETag, PROPFIND's
    $h->last_modified(Mojo::Date->new(Hearth::WebDAV::App::epoch($item->{mtime}) // time));
    return;
}

# ---- PUT: judged and streamed in Hearth::WebDAV::App::put_begin; here the end of it -------------------------------------------------
sub put ($c) {
    my $put = $c->req->env->{hearth_put} // {};
    if (my $e = $put->{error}) {
        my ($status, $text, %more) = @$e;
        return $c->refuse($more{who}) if $more{who};
        return $c->plain($status, $text, ($more{retry} ? ('Retry-After' => $more{retry}) : ()));
    }
    my $row = $put->{row} or return $c->plain(500, 'the upload was not prepared');
    $put->{done} = 1;
    my $store = $c->app->store;
    my $asset = $c->req->content->asset;
    my $size = ref $put->{asset} && $put->{asset}->isa('Hearth::WebDAV::BlobAsset') ? $put->{asset}->size : -f $put->{tmp} ? -s $put->{tmp} : undef;
    my $gone = sub ($status, $text) { eval { $store->abandon_blob($row) }; return $c->plain($status, $text) };
    return $gone->(500, 'the upload was lost before it could be kept') unless defined $size;
    return $gone->(400, "the body was $size bytes, Content-Length said $put->{len}") if defined $put->{len} && $size != $put->{len};
    return $gone->(413, 'the file is bigger than the drive takes (features.drive.max_file_mb)') if $size > $c->app->max_file_mb * 1048576;
    if (!defined $put->{len} && (my $limit = $c->app->limit_bytes($row->{account_id}))) {    # a chunked body: counted now it is here
        my ($used) = $store->usage($row->{account_id});
        return $gone->(507, 'Insufficient Storage: this folder is at its quota') if $used - ($put->{was} // 0) + $size > $limit;
    }
    my $live = eval { $store->commit_blob($row) } or return $gone->(500, 'the file could not be kept: ' . errmsg($@));
    $c->res->headers->etag(Hearth::WebDAV::App::etag_of($live));
    return $c->plain($put->{replaced} ? 204 : 201, $put->{replaced} ? 'No Content' : 'Created');
}

# ---- DELETE: to the trash --------------------------------------------------------------------------------------------------------------
sub delete ($c) {
    return $c->plain(403, 'the root cannot be deleted') unless @{ $c->stash('parts') };
    my $item = $c->item or return $c->plain(404, 'nothing is there');
    $c->may_write($item) or return;
    eval { $c->app->store->trash($item) } or return $c->plain(500, 'could not be moved to the trash: ' . errmsg($@));
    return $c->plain(204, 'No Content');
}

# ---- COPY and MOVE ----------------------------------------------------------------------------------------------------------------------
sub copy ($c) { return $c->_copy_move(0) }
sub move ($c) { return $c->_copy_move(1) }
sub _copy_move ($c, $moving) {
    my $verb = $moving ? 'MOVE' : 'COPY';
    my $parts = $c->stash('parts');
    return $c->plain(403, 'the root cannot be ' . ($moving ? 'moved' : 'copied')) unless @$parts;
    my $item = $c->item or return $c->plain(404, 'nothing is there');
    my ($dest) = $c->destination or return;
    my $over = $c->overwrite // return $c->plain(400, 'Overwrite must be T or F');
    my $depth = lc($c->req->headers->header('Depth') // 'infinity');
    return $c->plain(400, "Depth must be 0 or infinity for $verb") unless $depth =~ /^(?:0|infinity)$/ && ($moving ? $depth eq 'infinity' : 1);
    return $c->plain(403, 'the destination is the source') if join("\0", @$parts) eq join("\0", @$dest);
    return $c->plain(403, 'a folder cannot go inside itself') if $item->{is_dir} && within($parts, $dest) && !same_parts($parts, $dest);
    my $store = $c->app->store;
    my $dparent = $c->parent($dest) or return $c->plain(409, 'the destination folder does not exist');
    my $have = $store->child($dparent->{item_id}, $dest->[-1]);
    my $same = $have && $have->{item_id} == $item->{item_id} ? 1 : 0;      # a rename that only changes the case of the name
    $have = undef if $same;
    return $c->plain(412, 'something is at the destination and Overwrite is F') if $have && !$over;
    # the locks: the source's for a MOVE, and the destination's (what is there, or the folder it would go into)
    $c->may_write($item) or return if $moving;
    $c->may_write($have, $dparent) or return;
    # a copy adds bytes: weighed against the quota before anything is made (the bytes in the way go to the trash, still counted)
    if (!$moving && !($item->{is_dir} && $depth eq '0') && (my $limit = $c->app->limit_bytes($item->{account_id}))) {
        my ($bytes) = $store->subtree_size($item);
        my ($used) = $store->usage($item->{account_id});
        return $c->plain(507, 'Insufficient Storage: the copy would take this folder over its quota') if $used + $bytes > $limit;
    }
    if ($have) { eval { $store->trash($have) } or return $c->plain(500, 'the destination could not be replaced: ' . errmsg($@)) }
    my $ok = eval {
        if ($moving) {
            if (defined $item->{parent_id} && $item->{parent_id} == $dparent->{item_id}) { $store->rename($item, $dest->[-1]) unless $item->{name} eq $dest->[-1] }
            else { $store->move($item, $dparent, name => $dest->[-1]) }
        }
        elsif ($item->{is_dir} && $depth eq '0') { $store->make_folder($dparent, $dest->[-1]) }
        else { $store->copy($item, $dparent, $dest->[-1]) }
        1;
    };
    return $c->plain(($@ // '') =~ /^exists/ ? 412 : ($@ // '') =~ /itself|same account|in the way/ ? 403 : ($@ // '') =~ /^bad name/ ? 400 : 500, "the $verb failed: " . errmsg($@)) unless $ok;
    return $c->plain($have || $same ? 204 : 201, $have || $same ? 'No Content' : 'Created');
}

# ---- LOCK and UNLOCK -----------------------------------------------------------------------------------------------------------------
sub lock ($c) {
    my $app = $c->app;
    my ($who, $prefix, $parts) = ($c->stash('who'), $c->stash('prefix'), $c->stash('parts'));
    my $depth = lc($c->req->headers->header('Depth') // 'infinity');
    return $c->plain(400, 'Depth must be 0 or infinity for LOCK') unless $depth =~ /^(?:0|infinity)$/;
    my $timeout = $app->lock_default;
    for my $t (split /\s*,\s*/, $c->req->headers->header('Timeout') // '') {
        if ($t =~ /^Second-(\d+)$/i) { $timeout = $1; last }
        if ($t =~ /^Infinite$/i) { $timeout = $app->lock_max; last }
    }
    $timeout = $app->lock_max if $timeout > $app->lock_max;
    $timeout = 1 if $timeout < 1;
    my $item = $c->item;
    my $body = $c->req->body;
    # no body: a refresh of a lock the If header names
    if (($body // '') !~ /\S/) {
        return $c->plain(404, 'nothing is there') unless $item;
        my @tokens = Hearth::WebDAV::App::tokens_in($c->if_lists) or return $c->plain(400, 'a LOCK without a body refreshes a lock: name its token in the If header');
        my %mine = map { $_->{token} => $_ } @{ $app->store->locks_on($item, inherited => 1) };
        my ($t) = grep { $mine{$_} } @tokens or return $c->plain(412, 'no such lock on that resource');
        my $lock = $app->store->refresh_lock($t, $timeout) or return $c->plain(412, 'that lock is gone');
        my $own = $lock->{item_id} == $item->{item_id};
        return $c->xml(200, '<D:prop xmlns:D="DAV:"><D:lockdiscovery>' . $app->activelock_xml($lock, $prefix, $own ? $parts : $app->lockroot_parts($lock, $who->{account_id}, $parts), $own ? $item->{is_dir} : 1) . '</D:lockdiscovery></D:prop>');
    }
    my $doc = $app->parse_xml($body) or return $c->plain(400, 'the LOCK body is not XML');
    my $root = $doc->documentElement;
    return $c->plain(400, 'the LOCK body is not a lockinfo element') unless ($root->localname // '') eq 'lockinfo';
    my %e = map { $_->localname => $_ } grep { $_->nodeType == 1 } $root->childNodes;
    my ($scope) = map { $_->localname } grep { $_->nodeType == 1 } ($e{lockscope} ? $e{lockscope}->childNodes : ());
    my ($type) = map { $_->localname } grep { $_->nodeType == 1 } ($e{locktype} ? $e{locktype}->childNodes : ());
    return $c->plain(400, 'only write locks exist') if ($type // 'write') ne 'write';
    return $c->plain(403, 'only exclusive locks are given here; shared locks are not') if ($scope // '') ne 'exclusive';
    my $owner;
    if (my $o = $e{owner}) {
        my ($href) = grep { $_->nodeType == 1 && $_->localname eq 'href' } $o->childNodes;
        $owner = ($href ? $href->textContent : $o->textContent) // '';
        $owner =~ s/^\s+|\s+$//g;
        $owner = substr($owner, 0, $app->owner_max);
    }
    my $created = 0;
    unless ($item) {    # a lock on a name that is not there yet makes an empty file (Windows locks before it writes)
        return $c->plain(409, 'the root is always there') unless @$parts;
        my $parent = $c->parent or return $c->plain(409, 'the folder this would go in does not exist');
        $c->may_write(undef, $parent) or return;
        my $store = $app->store;
        my $row = eval { $store->new_file($parent, $parts->[-1]) } or return $c->plain(409, 'the file could not be made: ' . errmsg($@));
        my $tmp = $store->tmp_path($who->{account_id}, $row->{blob});
        open my $fh, '>', $tmp or return $c->plain(500, "cannot write $tmp: $!");
        close $fh;
        $item = eval { $store->commit_blob($row) } or do { eval { $store->abandon_blob($row) }; return $c->plain(500, 'the file could not be kept: ' . errmsg($@)) };
        $created = 1;
    }
    # another lock in the way: on the item, on a folder above it, or (locking a folder whole) below it
    my $if = $c->if_lists;
    return $c->plain(412, 'the If header does not hold') unless $app->if_holds($if, $who->{account_id}, $prefix, $parts, $item);
    if (my $l = $app->lock_blocks($if, $item, inherited => 1)) { return $c->plain(423, 'that ' . ($item->{is_dir} ? 'folder' : 'file') . ' is locked already') }
    if ($depth eq 'infinity' && $item->{is_dir} && $app->lock_under($item, $if)) { return $c->plain(423, 'something in that folder is locked already') }
    if (my @mine = @{ $app->store->locks_on($item) }) { return $c->plain(423, 'that ' . ($item->{is_dir} ? 'folder' : 'file') . ' is locked already') }
    my $lock = eval { $app->store->lock($item, owner => $owner, depth => $depth, timeout => $timeout) }
        or return $c->plain(($@ // '') =~ /^locked/ ? 423 : 500, ($@ // '') =~ /^locked/ ? 'that ' . ($item->{is_dir} ? 'folder' : 'file') . ' is locked already' : 'the lock could not be taken: ' . errmsg($@));
    Hearth::App::Metrics::count($app, 'hearth_webdav_locks_total');
    my $active = { token => $lock->{token}, item_id => $item->{item_id}, owner => $owner, depth => $depth, expires_at => $lock->{expires_at} };
    $c->res->headers->header('Lock-Token' => '<' . Hearth::WebDAV::App::token_out($lock->{token}) . '>');
    return $c->xml($created ? 201 : 200, '<D:prop xmlns:D="DAV:"><D:lockdiscovery>' . $app->activelock_xml($active, $prefix, $parts, $item->{is_dir}) . '</D:lockdiscovery></D:prop>');
}
sub unlock ($c) {
    my $item = $c->item or return $c->plain(404, 'nothing is there');
    my ($raw) = ($c->req->headers->header('Lock-Token') // '') =~ /^\s*<([^>]+)>\s*$/ or return $c->plain(400, 'UNLOCK needs a Lock-Token header');
    my $token = Hearth::WebDAV::App::token_in($raw);
    my ($mine) = grep { $_->{token} eq $token } @{ $c->app->store->locks_on($item, inherited => 1) } or return $c->plain(409, 'no such lock on that resource');
    $c->app->store->unlock($token) or return $c->plain(409, 'that lock is gone already');
    return $c->plain(204, 'No Content');
}

1;
