package Hearth::Chat::App;
use Mojo::Base 'Hearth::App', -signatures;
use Hearth;
use Hearth::Util qw(bool);
use Hearth::Chat::Store;
use Hearth::Chat::Live;
use Hearth::Chat::Web;
use Hearth::DB::Client;

# Hearth Chat's daemon (docs/chat.md): chat.<base_domain>, behind the login. Two halves:
#
# The page. GET / is the placeholder in the realm's look -- "Coming end of Q1 2027 or before" -- until the web client
# ships (stage M1 of the plan); every visitor sees that page whatever else is switched on.
#
# The relay (stage M0): the JSON family under /api that the people's devices talk to, directly at chat.<bd>/api/... or
# through the API (api.<bd>/api/v1/chat/..., Hearth::API::Chat relays with the token). It stores and hands out bytes it
# cannot read -- MLS key packages, commits, Welcomes, application messages made by hearth-chat-core on the devices --
# and routing (Hearth::Chat::Store). Nothing here parses, inspects or logs a body. The family answers only where
# `features.chat.preview: true`; elsewhere every /api call is 503 {"error": "chat is not open on this realm yet"}.
#
#   POST   /api/devices                      {label, kind}                      register this device -> {device_id, ...}
#   GET    /api/devices                                                         the account's devices (current marked)
#   DELETE /api/devices/:id                                                     revoke one
#   POST   /api/keypackages                  {key_packages: [b64], last_resort: b64}   this device's directory entries
#   GET    /api/keypackages                                                     {count, last_resort}
#   POST   /api/keypackages/claim            {addresses: [...]}                 one per device of each -> {key_packages, missing}
#   GET    /api/conversations[/:id]                                             the device's conversations (members, epoch)
#   POST   /api/conversations                {group_id, epoch, devices, welcomes: [{device_id, body}]}
#   POST   /api/conversations/:id/commits    {epoch, body, added_devices, removed_devices, welcomes}   409 {epoch} when stale
#   POST   /api/conversations/:id/messages   {epoch, body, client_id, expires_at?}   -> {seq}
#   GET    /api/changes?since=&limit=                                           everything after the cursor -> {items, cursor, more}
#   GET    /api/wait?since=&timeout=25                                          the same, held until there is something
#   POST   /api/ack                          {cursor}
#   (stage M1)
#   GET    /api/settings  PUT /api/settings  {who_may_start, message_requests, block, unblock, contacts_add, contacts_remove}
#   GET    /api/lookup?address=                                                 {address, available}: the same answer for unknown and refused
#   GET    /api/requests                     POST /api/requests/:gid/accept|decline|block
#   POST   /api/reports                      {group_id, reported_device, reason, comment, proof}   (X-Hearth-Device)
#   GET    /api/live?since=&device=          the WebSocket (docs/chat.md "The live connection")
#   GET    /app/version                      the web client's files and their sha256 (Hearth::Chat::Web)
#   GET    /app/, /app/<file>                the web client's shell and files, when the directory has them
#
# The settings, the lookup and the requests are the account's (no device needed). Every other call but the device's
# registration, the device list and a removal acts as one device: `X-Hearth-Device:
# <device_id>`, one of the account's own and not revoked (400 without one, 403 for a removed one). Bytes travel as
# base64 (bodies: standard with padding; conversation ids: base64url without padding, in paths too). Cursors are
# opaque strings.
#
# The browser's door (the realm cookie, no bearer): a write must carry `Origin: https://chat.<bd>` EXACTLY (this site
# itself; a page on notes.<bd> or any other sibling of the realm is refused, though the cookie is shared by them all) and
# the header `X-Hearth-Chat: 1` (a browser sends a custom header across origins only after a CORS preflight, which this
# site never answers, so a blind form post or fetch from elsewhere cannot carry it); the WebSocket's handshake checks the
# Origin the same way. A bearer token is no browser's: nothing of this is asked of an app or hearth-cli.
#
#   GET /healthz   {"ok":true,"hearthd":"...","db":"ok","preview":false}

use constant SOON => 'Coming end of Q1 2027 or before';
use constant NOT_OPEN => 'chat is not open on this realm yet';

# the store on the app's one database handle (a test sets one with ->store_for('chat', 'Hearth::Chat::Store', $s)), with the realm's limits
sub store ($self) {
    my $s = $self->store_for('chat', 'Hearth::Chat::Store');
    my $f = $self->feature('chat');
    if (ref $s eq 'Hearth::Chat::Store') {
        $s->{epoch_lag} = $f->{epoch_lag} + 0 if defined $f->{epoch_lag} && $f->{epoch_lag} =~ /^\d+$/;
        $s->{max_body} = $f->{max_body_kb} * 1024 if defined $f->{max_body_kb} && $f->{max_body_kb} =~ /^\d+$/;
        $s->{max_message} = $f->{max_message_kb} * 1024 if defined $f->{max_message_kb} && $f->{max_message_kb} =~ /^\d+$/;
        $s->{max_undelivered} = $f->{max_undelivered_mb} * 1048576 if defined $f->{max_undelivered_mb} && $f->{max_undelivered_mb} =~ /^\d+$/;
        $s->{max_members} = $f->{max_members} + 0 if defined $f->{max_members} && $f->{max_members} =~ /^\d+$/;
        $s->{notify} = bool($f->{notify}) ? 1 : 0 if defined $f->{notify};
        if (ref $f->{limits} eq 'HASH') { for my $k (keys %{ +Hearth::Chat::Store::LIMITS }) { $s->{limits}{$k} = $f->{limits}{$k} + 0 if defined $f->{limits}{$k} && $f->{limits}{$k} =~ /^\d+$/ } }
    }
    return $s;
}
sub preview ($self) { return bool($self->feature('chat')->{preview}) ? 1 : 0 }

# the live side (Hearth::Chat::Live): one per process; its LISTEN connection is the realm's database as the daemon's role
# (a test sets ->{live_connect})
sub live ($self) {
    return $self->{live} //= do {
        my $f = $self->feature('chat');
        my $num = sub ($k, $d) { defined $f->{$k} && $f->{$k} =~ /^\d+$/ ? $f->{$k} + 0 : $d };
        Hearth::Chat::Live->new(connect => $self->{live_connect} // sub { Hearth::DB::Client->connect($self->hearth) }, log => $self->log,
                                max_node => $num->('max_connections', 2000), max_account => $num->('max_connections_per_account', 30), fallback => $num->('wake_fallback_seconds', 5));
    };
}
# the web client's files (Hearth::Chat::Web): features.chat.web_dir, else /usr/share/hearth/chat-web (HEARTH_CHAT_WEB_DIR in a test)
sub web ($self) {
    my $dir = $ENV{HEARTH_CHAT_WEB_DIR} // $self->feature('chat')->{web_dir} // '/usr/share/hearth/chat-web';
    return $self->{web} = Hearth::Chat::Web->new(dir => $dir) unless $self->{web} && $self->{web}->dir eq $dir;
    return $self->{web};
}
# the Content-Security-Policy of every chat page and file (Hearth::Chat::Web::csp: nginx says the same one on its own answers)
sub csp ($self) { return Hearth::Chat::Web::csp($self->base_domain // 'localhost') }

sub startup ($self) {
    $self->hearth_startup(__PACKAGE__);
    $self->max_request_size(4 * 1048576);      # a commit for a large group with its Welcomes, in base64
    $self->types->type(wasm => 'application/wasm');
    $self->types->type(mjs => 'text/javascript');
    # the chat daemon's own counters (docs/metrics-exposed.md): never a label per person or per conversation
    Hearth::App::Metrics::counter($self, 'hearth_chat_messages_total', 'Chat messages accepted (ciphertext).');
    Hearth::App::Metrics::counter($self, 'hearth_chat_commits_total', 'Chat commits accepted (group changes).');
    Hearth::App::Metrics::counter($self, 'hearth_chat_conversations_total', 'Chat conversations started.');
    Hearth::App::Metrics::counter($self, 'hearth_chat_rate_limited_total', 'Chat calls refused by a per-account limit.');
    Hearth::App::Metrics::counter($self, 'hearth_chat_connections_refused_total', 'Live chat connections refused at a cap.');
    $self->{hearth_metrics}{extra} = sub { $self->metrics_text };
    # every answer of the chat site carries the strict policy (the shell, the placeholder, the files, the JSON alike)
    $self->hook(after_dispatch => sub ($c) {
        my $h = $c->res->headers;
        return if $c->req->url->path->to_string eq '/metrics';
        my $safe = Hearth::Chat::Web::safety_headers($self->base_domain // 'localhost');
        $h->header('Content-Security-Policy' => $safe->{'Content-Security-Policy'}) unless $h->header('Content-Security-Policy');
        $h->header($_ => $safe->{$_}) for grep { $_ ne 'Content-Security-Policy' } sort keys %$safe;
    });
    my $r = $self->routes;
    my $gid = [ gid => qr/[A-Za-z0-9_-]{11,86}/ ];
    $r->get('/healthz')->to('main#healthz');
    $r->get('/chat.css')->to('main#page_css');
    my $me = $r->under('/')->to('main#signed_in');
    $me->get('/')->to('main#index');
    $me->get('/app')->to('main#index');
    $me->get('/app/version')->to('main#web_version');
    $me->get('/app/*file' => [ file => qr{[A-Za-z0-9._/-]+} ])->to('main#web_file');
    my $api = $me->under('/api')->to('main#gate');
    $api->get('/devices')->to('main#devices');
    $api->get('/keypackages')->to('main#kp_count');
    $api->get('/conversations')->to('main#conversations');
    $api->get('/conversations/:gid' => $gid)->to('main#conversation');
    $api->get('/changes')->to('main#changes');
    $api->get('/wait')->to('main#long_poll');
    $api->websocket('/live')->to('main#live');
    $api->get('/settings')->to('main#settings');
    $api->get('/lookup')->to('main#lookup');
    $api->get('/requests')->to('main#requests');
    $api->get('/identity/:address' => [ address => qr/[^\/]{3,320}/ ])->to('main#identity');
    my $w = $api->under('/')->to('main#same_origin');
    $w->post('/devices')->to('main#device_add');
    $w->delete('/devices/:id' => [ id => qr/[A-Za-z0-9_-]{16,64}/ ])->to('main#device_remove');
    $w->post('/keypackages')->to('main#kp_upload');
    $w->post('/keypackages/claim')->to('main#kp_claim');
    $w->post('/conversations')->to('main#create');
    $w->post('/conversations/:gid/commits' => $gid)->to('main#commit');
    $w->post('/conversations/:gid/messages' => $gid)->to('main#send_message');
    $w->post('/conversations/:gid/proposals' => $gid)->to('main#proposal');
    $w->put('/identity')->to('main#identity_set');
    $w->post('/ack')->to('main#ack');
    $w->put('/settings')->to('main#settings_set');
    $w->post('/requests/:gid/:answer' => [ @$gid, answer => [qw(accept decline block)] ])->to('main#request_answer');
    $w->post('/reports')->to('main#report');
    $api->any('/*rest')->to('main#no_such');
    return;
}

# the gauges /metrics adds to the counters: the live connections here, and the realm's chat numbers from the database
# (read at most once a minute: every chat node reports the same realm-wide numbers; alerts take the max)
sub metrics_text ($self) {
    my $l = $self->{live} ? $self->{live}->counts : { waiters => 0, sockets => 0 };
    my $up = !$self->{live} ? 1 : $self->{live}->state eq 'down' ? 0 : 1;
    my @g = ([ hearth_chat_sockets => 'Live WebSocket connections held by this chat daemon.', $l->{sockets} ],
             [ hearth_chat_waiters => 'Long polls held by this chat daemon.', $l->{waiters} ],
             [ hearth_chat_listener_up => 'Whether the daemon\'s LISTEN connection to the database is up (1) or down (0).', $up ]);
    if ($self->preview) {
        my $now = time;
        if (!$self->{stats_at} || $self->{stats_at} < $now - 60) { $self->{stats} = eval { $self->store->stats } // $self->{stats}; $self->{stats_at} = $now }
        if (my $s = $self->{stats}) {
            push @g, [ hearth_chat_devices => 'Chat devices registered and not removed (the realm).', $s->{devices} ],
                     [ hearth_chat_conversations => 'Chat conversations (the realm).', $s->{conversations} ],
                     [ hearth_chat_undelivered => 'Chat posts stored because some member device has not acked them (the realm).', $s->{undelivered} ],
                     [ hearth_chat_oldest_undelivered_seconds => 'Age of the oldest stored chat post (the realm).', $s->{oldest_undelivered_seconds} ],
                     [ hearth_chat_stored_bytes => 'Bytes of ciphertext stored (posts and Welcomes; the realm).', $s->{stored_bytes} ],
                     [ hearth_chat_table_bytes => 'Size of the chat schema on disk (the realm).', $s->{table_bytes} ],
                     [ hearth_chat_reports_open => 'Abuse reports waiting for an administrator (the realm).', $s->{open_reports} ];
        }
    }
    return join '', map { sprintf("# HELP %s %s\n# TYPE %s gauge\n%s{app=\"chat\"} %d\n", $_->[0], $_->[1], $_->[0], $_->[0], $_->[2] // 0) } @g;
}

package Hearth::Chat::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;
use MIME::Base64 ();
use Mojo::IOLoop;
use Mojo::JSON ();
use Hearth;
use Hearth::Util qw(errmsg);
use Hearth::Realm;

sub healthz ($c) {
    my $live = $c->app->{live};
    my $l = $live ? $live->counts : { waiters => 0, sockets => 0 };
    return $c->health(1, preview => ($c->app->preview ? \1 : \0), live => ($live ? $live->state : 'idle'), sockets => $l->{sockets}, waiters => $l->{waiters},
                      web_client => ($c->app->web->present ? \1 : \0));
}

# the page: the web client's shell when its files are here (Hearth::Chat::Web), else the placeholder. The shell is the
# realm's header and footer around one element the client fills, its entry script loaded with the manifest's integrity
# hash; no inline script, no inline style (the policy in csp() would refuse both)
sub index ($c) {
    my $web = $c->app->web;
    return $c->render('index', soon => Hearth::Chat::App::SOON) unless $web->present;
    return $c->render('shell', entry_sri => $web->sri(Hearth::Chat::Web::ENTRY), css_sri => $web->sri('app.css'), version => $web->version->{version} // '', realm_name => Hearth::Realm::name($c->app->hearth));
}
# the placeholder's few lines of style, as a file (the policy allows no inline style)
sub page_css ($c) {
    $c->res->headers->content_type('text/css; charset=utf-8');
    $c->res->headers->cache_control('public, max-age=300');
    return $c->render(data => ".soon{max-width:40rem;margin:var(--space-6) auto;text-align:center;color:var(--text-secondary);font-size:var(--app-md)}\n"
                            . "#chat-app{min-height:60vh}\n.chat-noscript{max-width:40rem;margin:var(--space-6) auto;text-align:center}\n");
}
# GET /app/version: the web client's files with their sha256, the manifest's own hash, the core version -- what the realm
# serves, for a person or an app to compare with the core release's signed SHA256SUMS
sub web_version ($c) {
    $c->res->headers->cache_control('no-store');
    return $c->render(json => { %{ $c->app->web->version }, hearthd => $Hearth::VERSION, source => 'https://github.com/permittivity2/hearth-chat-core' });
}
# GET /app/<file>: a file the manifest names, its bytes checked against it
sub web_file ($c) {
    my ($abs, $status, $why) = $c->app->web->file($c->stash('file'));
    unless ($abs) {
        $c->app->log->error("chat: $why") if $status == 500;
        return $c->render(text => "$why\n", status => $status);
    }
    $c->res->headers->cache_control('no-cache');      # revalidated every load: a changed file is seen (and checked) at once
    return $c->reply->file($abs);
}

# ---- the gate, the errors, the bytes -----------------------------------------------------------------------------

sub fail ($c, $status, $error, %more) { $c->res->headers->cache_control('no-store'); $c->render(json => { error => $error, %more }, status => $status); return undef }
# chat_reset_required (409): the realm's chat was reset (chat 004) or does not know this device; the client wipes its local
# chat store, records nothing of the old setup, and sets chat up again (docs/chat.md "The reset at upgrade")
use constant RESET_WORDS => 'Chat has been reset. Set it up again.';
sub reset_required ($c, $words = RESET_WORDS) {
    return $c->fail(409, $words, code => 'chat_reset_required', reset_epoch => $c->app->store->reset_epoch);
}
# the epoch every state answer carries (left out where chat 004 is not applied)
sub epoch_field ($c) { my $e = $c->app->store->reset_epoch; return $e ? (reset_epoch => $e) : () }
sub no_such ($c) { return $c->fail(404, 'no such chat call') }

# the browser's door, for a write (the class's rule in Hearth::App::Controller takes any page under the base domain; here it
# is this site exactly, plus the custom header: docs/chat.md "The browser's door"). A bearer token: no browser, nothing asked.
sub same_origin ($c) {
    return 1 if ($c->req->headers->authorization // '') =~ /^Bearer\s/;
    return $c->fail(403, 'this request did not come from the chat page itself (its Origin is not chat.' . ($c->app->base_domain // '') . ')') unless $c->from_this_site;
    return $c->fail(403, 'a write from the chat page carries the header X-Hearth-Chat: 1') unless defined $c->req->headers->header('X-Hearth-Chat');
    return 1;
}
# did the request come from a page of THIS site: its Origin is https://chat.<bd> exactly, or this request's own host (a
# node answering under another name, a test); no Origin, another scheme, any other host -- a sibling site of the realm
# included -- is no. (Every browser sends Origin on a POST, PUT or DELETE and on a WebSocket handshake.)
sub from_this_site ($c) {
    my $o = $c->req->headers->origin // '';
    my ($scheme, $host) = $o =~ m{^(https?)://([^/\s]+)$} ? (lc $1, lc $2) : return 0;
    my $url = $c->req->url->to_abs;
    my $own = lc($url->host_port // '');
    my $bd = lc($c->app->base_domain // '');
    return 0 unless length $host && (($bd && $host eq "chat.$bd") || (length $own && $host eq $own));
    return 0 if $scheme ne 'https' && lc($url->scheme // 'http') eq 'https';      # a plain-http Origin on an https site is no page of ours
    return 1;
}

# /api/...: only where features.chat.preview is on
sub gate ($c) {
    $c->res->headers->cache_control('no-store');
    return 1 if $c->app->preview;
    return $c->fail(503, Hearth::Chat::App::NOT_OPEN, preview => \0);
}

# a store call: its refusal (a hash) is the answer; anything else is a 500 with the words in the log (never a body)
sub attempt ($c, $code) {
    my @r = eval { $code->() };
    return @r unless $@;
    my $e = $@;
    if (ref $e eq 'HASH') {
        if (($e->{status} // 0) == 429) { $c->res->headers->header('Retry-After' => $e->{retry_after} // 60); Hearth::App::Metrics::count($c->app, 'hearth_chat_rate_limited_total') }
        $c->fail($e->{status}, $e->{error}, map { $_ => $e->{$_} } grep { !/^(?:status|error)$/ } keys %$e);
        return;
    }
    $c->app->log->error('chat: ' . errmsg($e));
    $c->fail(500, 'something went wrong on the server');
    return;
}

sub b64 ($b) { return MIME::Base64::encode_base64($b // '', '') }
sub gid_out ($b) { return MIME::Base64::encode_base64url($b) }
# base64 in, bytes out; anything that is not clean base64 is refused
sub unb64 ($c, $s, $what) {
    if (!defined $s || ref $s || !length $s || $s !~ m{^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$}) { $c->fail(400, "$what is not base64"); return undef }
    return MIME::Base64::decode_base64($s);
}
sub gid_in ($c, $s) {
    my $bad = sub { $c->fail(400, 'a conversation id is base64url, 8 to 64 bytes'); return undef };
    return $bad->() if !defined $s || ref $s || $s !~ /^[A-Za-z0-9_-]{11,86}$/;
    my $b = MIME::Base64::decode_base64url($s);
    return $bad->() if length($b) < 8 || length($b) > 64 || gid_out($b) ne $s;
    return $b;
}
sub body ($c) {
    my $j = $c->req->json;
    return $j if ref $j eq 'HASH';
    $c->fail(400, 'the body is a JSON object');
    return undef;
}
sub cursor_in ($c, $s) {
    return 0 unless defined $s && length $s;
    return $1 + 0 if !ref $s && $s =~ /^c1\.(\d{1,18})$/;
    $c->fail(400, 'not a cursor this realm gave');
    return undef;
}
sub cursor_out ($n) { return 'c1.' . ($n + 0) }

# the device the call acts as: X-Hearth-Device, the account's own, not revoked
sub device ($c) {
    my $me = $c->current;
    # a browser cannot set a header on a WebSocket: the live connection may name its device in the query (device=)
    my $id = $c->req->headers->header('X-Hearth-Device') // ($c->stash('device_from_query') ? $c->param('device') : undef);
    return $c->fail(400, 'X-Hearth-Device names the device this call acts as (register one with POST /api/devices)') unless defined $id && length $id;
    my ($dev) = $c->attempt(sub { $c->app->store->device_for($me->{account_id}, $id) });
    return undef if $c->res->code;
    unless ($dev) {
        # an id no row has at all: the alpha's devices were dumped (chat 004), or the database was restored -- the client wipes
        # its chat store and sets chat up again; an id that is another account's stays the plain 403
        my ($known) = $c->attempt(sub { $c->app->store->device_exists($id) });
        return undef if $c->res->code;
        return $c->reset_required if !$known && $c->app->store->reset_epoch;
        return $c->fail(403, 'X-Hearth-Device names no device of yours');
    }
    return $c->fail(403, 'this device was removed from the account') if $dev->{revoked_at};
    eval { $c->app->store->touch($dev) };
    return $dev;
}

# the database's stamps as the API says a time: ISO 8601 in UTC
sub iso ($t) { return Hearth::Util::iso_time($t) }
sub device_out ($d, $current = undef) {
    return { device_id => $d->{device_id}, label => $d->{label}, kind => $d->{kind}, created_at => iso($d->{created_at}), last_seen_at => iso($d->{last_seen_at}),
             revoked_at => iso($d->{revoked_at}), (defined $d->{key_packages} ? (key_packages => $d->{key_packages} + 0) : ()),
             (defined $current ? (current => ($d->{device_id} eq $current ? \1 : \0)) : ()) };
}
sub conv_out ($g) {
    return { group_id => gid_out($g->{group_id}), epoch => $g->{epoch} + 0, last_seq => (defined $g->{last_seq} ? cursor_out($g->{last_seq}) : undef),
             state => $g->{state} // 'member', added_by => $g->{added_by},
             created_at => iso($g->{created_at}), last_activity_at => iso($g->{last_activity_at}),
             members => [ map { { device_id => $_->{device_id}, address => $_->{address}, kind => $_->{kind}, revoked => ($_->{revoked} ? \1 : \0) } } @{ $g->{members} } ] };
}
sub item_out ($i) {
    return { seq => cursor_out($i->{seq}), kind => $i->{kind}, group_id => gid_out($i->{group_id}), body => b64($i->{body}), created_at => iso($i->{created_at}),
             ($i->{kind} eq 'welcome' ? (request => ($i->{request} ? \1 : \0), sender_device => $i->{sender_device}) : (sender_device => $i->{sender_device}, epoch => $i->{epoch} + 0)),
             ($i->{kind} eq 'commit' ? (added_devices => $i->{added_devices} // [], removed_devices => $i->{removed_devices} // []) : ()) };
}

# ---- devices --------------------------------------------------------------------------------------------------------

sub device_add ($c) {
    my $j = $c->body or return;
    my $me = $c->current;
    # a device sets up under the realm's CURRENT reset epoch (read it from GET /api/devices, `reset_epoch`): an old client
    # sends none -- it does not know the reset -- and is refused with chat_reset_required, so it cannot rebuild the old state
    my ($now) = $c->attempt(sub { $c->app->store->reset_epoch });
    return if $c->res->code;
    if ($now) {
        my $se = $j->{setup_epoch};
        return $c->reset_required('This version of chat is out of date: update the app, then set chat up again.') unless defined $se && !ref $se && $se =~ /^\d{1,9}$/ && $se + 0 == $now;
    }
    my ($d) = $c->attempt(sub { $c->app->store->device_add($me->{account_id}, label => $j->{label}, kind => $j->{kind} // 'cli') });
    return unless $d;
    return $c->render(json => { %{ device_out($d) }, $c->epoch_field }, status => 201);
}
sub devices ($c) {
    my $me = $c->current;
    my $cur = $c->req->headers->header('X-Hearth-Device') // '';
    my @d = $c->attempt(sub { $c->app->store->devices($me->{account_id}) });
    return if $c->res->code;
    return $c->render(json => { devices => [ map { device_out($_, $cur) } @d ], $c->epoch_field });
}
sub device_remove ($c) {
    my $me = $c->current;
    my ($d) = $c->attempt(sub { $c->app->store->device_revoke($me->{account_id}, $c->stash('id')) });
    return unless $d;
    return $c->render(json => device_out($d));
}

# ---- key packages ---------------------------------------------------------------------------------------------------

sub kp_upload ($c) {
    my $dev = $c->device or return;
    my $j = $c->body or return;
    my $list = $j->{key_packages} // [];
    return $c->fail(400, 'key_packages is a list of base64 strings') unless ref $list eq 'ARRAY';
    my @b;
    for my $k (@$list) { my $x = $c->unb64($k, 'a key package'); return unless defined $x; push @b, $x }
    my $lr;
    if (defined $j->{last_resort}) { $lr = $c->unb64($j->{last_resort}, 'last_resort'); return unless defined $lr }
    my ($r) = $c->attempt(sub { $c->app->store->kp_upload($dev, \@b, $lr) });
    return unless $r;
    return $c->render(json => { stored => $r->{stored}, count => $r->{count}, last_resort => ($r->{last_resort} ? \1 : \0) }, status => 201);
}
sub kp_count ($c) {
    my $dev = $c->device or return;
    my ($r) = $c->attempt(sub { $c->app->store->kp_count($dev) });
    return unless $r;
    return $c->render(json => { count => $r->{count}, last_resort => ($r->{last_resort} ? \1 : \0), $c->epoch_field });
}
sub kp_claim ($c) {
    my $dev = $c->device or return;
    my $j = $c->body or return;
    my ($r) = $c->attempt(sub { $c->app->store->kp_claim($dev, $j->{addresses}) });
    return unless $r;
    return $c->render(json => { key_packages => [ map { { address => $_->{address}, device_id => $_->{device_id}, key_package => b64($_->{key_package}), last_resort => ($_->{last_resort} ? \1 : \0) } } @{ $r->{key_packages} } ],
                                missing => $r->{missing}, refused => $r->{refused} // [] });
}

# ---- conversations ----------------------------------------------------------------------------------------------------

# welcomes as a list [{device_id, body}] -> { device_id => bytes }
sub welcomes_in ($c, $list) {
    return {} unless defined $list;
    my $bad = sub ($w) { $c->fail(400, $w); return undef };
    return $bad->('welcomes is a list of {device_id, body}') if ref $list ne 'ARRAY';
    my %w;
    for my $x (@$list) {
        return $bad->('welcomes is a list of {device_id, body}') if ref $x ne 'HASH' || !defined $x->{device_id} || ref $x->{device_id};
        return $bad->("two Welcomes for $x->{device_id}") if exists $w{ $x->{device_id} };
        my $b = $c->unb64($x->{body}, 'a Welcome') // return undef;
        $w{ $x->{device_id} } = $b;
    }
    return \%w;
}

sub create ($c) {
    my $dev = $c->device or return;
    my $j = $c->body or return;
    my $gid = $c->gid_in($j->{group_id}) // return;
    my $w = $c->welcomes_in($j->{welcomes}) // return;
    my ($r) = $c->attempt(sub { $c->app->store->create($dev, $gid, epoch => $j->{epoch}, devices => $j->{devices}, welcomes => $w) });
    return unless $r;
    Hearth::App::Metrics::count($c->app, 'hearth_chat_conversations_total');
    return $c->render(json => { group_id => gid_out($gid), epoch => $r->{epoch}, seq => cursor_out($r->{seq}) }, status => 201);
}
sub conversations ($c) {
    my $dev = $c->device or return;
    my @g = $c->attempt(sub { $c->app->store->conversations($dev) });
    return if $c->res->code;
    return $c->render(json => { conversations => [ map { conv_out($_) } @g ] });
}
sub conversation ($c) {
    my $dev = $c->device or return;
    my $gid = $c->gid_in($c->stash('gid')) // return;
    my ($g) = $c->attempt(sub { $c->app->store->conversation($dev, $gid) });
    return if $c->res->code;
    return $c->fail(404, 'no such conversation') unless $g;
    return $c->render(json => conv_out($g));
}
sub commit ($c) {
    my $dev = $c->device or return;
    my $gid = $c->gid_in($c->stash('gid')) // return;
    my $j = $c->body or return;
    my $body = $c->unb64($j->{body}, 'body') // return;
    my $w = $c->welcomes_in($j->{welcomes}) // return;
    my ($r) = $c->attempt(sub { $c->app->store->commit($dev, $gid, epoch => $j->{epoch}, body => $body, added => $j->{added_devices} // [], removed => $j->{removed_devices} // [], welcomes => $w) });
    return unless $r;
    Hearth::App::Metrics::count($c->app, 'hearth_chat_commits_total');
    return $c->render(json => { seq => cursor_out($r->{seq}), epoch => $r->{epoch} }, status => 201);
}
sub send_message ($c) {
    my $dev = $c->device or return;
    my $gid = $c->gid_in($c->stash('gid')) // return;
    my $j = $c->body or return;
    my $body = $c->unb64($j->{body}, 'body') // return;
    my ($r) = $c->attempt(sub { $c->app->store->send_message($dev, $gid, epoch => $j->{epoch}, body => $body, client_id => $j->{client_id}, expires_at => $j->{expires_at}) });
    return unless $r;
    Hearth::App::Metrics::count($c->app, 'hearth_chat_messages_total') unless $r->{duplicate};
    return $c->render(json => { seq => cursor_out($r->{seq}), ($r->{duplicate} ? (duplicate => \1) : ()) }, status => ($r->{duplicate} ? 200 : 201));
}

# ---- delivery ----------------------------------------------------------------------------------------------------------

sub page ($c, $dev, $since, $limit) {
    my ($p) = $c->attempt(sub { $c->app->store->changes($dev, $since, $limit) });
    return $p;
}
sub render_page ($c, $p) {
    return $c->render(json => { items => [ map { item_out($_) } @{ $p->{items} } ], cursor => cursor_out($p->{cursor}), more => ($p->{more} ? \1 : \0), $c->epoch_field });
}
sub changes ($c) {
    my $dev = $c->device or return;
    my $since = $c->cursor_in($c->param('since')) // return;
    my $p = $c->page($dev, $since, $c->param('limit')) or return;
    return $c->render_page($p);
}

# the long poll: answers as soon as there is something after the cursor, else after `timeout` seconds (1-25) with an
# empty page and the same cursor. Woken by PostgreSQL's NOTIFY (Hearth::Chat::Live) the moment a post for the device
# commits on any chat node; looked for every few seconds too in case a wake-up was lost (every second while the
# daemon's LISTEN connection is down). Past the node's cap 503, past the account's 429, both with Retry-After.
sub long_poll ($c) {
    my $dev = $c->device or return;
    my $since = $c->cursor_in($c->param('since')) // return;
    my $timeout = $c->param('timeout') // 25;
    $timeout = 25 unless $timeout =~ /^\d+$/ && $timeout >= 1 && $timeout <= 25;
    my $limit = $c->param('limit');
    my $p = $c->page($dev, $since, $limit) or return;
    return $c->render_page($p) if @{ $p->{items} };
    my $live = $c->app->live;
    my $deadline = time + $timeout;
    my ($w, $done, $tick, $end);
    my $finish = sub ($q = undef) {
        return if $done++;
        Mojo::IOLoop->remove($_) for grep { defined } ($tick, $end);
        $live->remove($w);
        return $c->render_page($q // { items => [], cursor => $since, more => 0 });
    };
    my $look = sub {
        return if $done;
        my $q = $c->page($dev, $since, $limit);
        unless ($q) { $done++; Mojo::IOLoop->remove($_) for grep { defined } ($tick, $end); $live->remove($w); return }   # the page answered an error already
        $finish->($q) if @{ $q->{items} } || time >= $deadline;
    };
    ($w, my $status, my $why) = $live->add(device => $dev, wake => $look);
    unless ($w) {
        Hearth::App::Metrics::count($c->app, 'hearth_chat_connections_refused_total');
        $c->res->headers->header('Retry-After' => 5);
        return $c->fail($status, $why, retry_after => 5);
    }
    $c->render_later;
    $c->inactivity_timeout($timeout + 15);
    $c->on(finish => sub { $done++; Mojo::IOLoop->remove($_) for grep { defined } ($tick, $end); $live->remove($w) });
    $end = Mojo::IOLoop->timer($timeout => sub { $end = undef; $look->() });
    return;
}

# ---- the live connection (WebSocket): chat.<bd>/api/live?since=<cursor>[&device=<id>] -----------------------------
#
# The same items chat-changes answers, pushed as they come. Frames are JSON text; the server's:
#   {"type":"hello","cursor":"c1.N","heartbeat":25}           first, with the cursor it starts after
#   {"type":"items","items":[...],"cursor":"c1.N","more":false}  every item exactly as chat-changes gives it (ciphertext + ids)
#   {"type":"acked","acked":"c1.N"}                            the answer to the client's ack
#   {"type":"heartbeat"} every 25 s; {"type":"pong"} to a ping
#   {"type":"error","error":"...","retry_after":N}             then the close (4400 bad request, 4403 device removed or
#                                                              account may not chat, 4429/4503 over a cap, 4500 server)
# the client's: {"type":"ack","cursor":"c1.N"}  {"type":"ping"}. Resume = reconnect with since=<the last cursor the client
# processed>; nothing is lost (the server keeps every post until it is acked or its retention ends). A refused
# handshake (over a cap) is an HTTP 429/503 with Retry-After. Backoff on a drop: 1, 2, 4 ... 60 s, with jitter.
sub live ($c) {
    $c->stash(device_from_query => 1);
    # a browser sends the realm cookie and an Origin: it must be THIS site's page exactly (a sibling site of the realm shares
    # the cookie and could otherwise open the stream and ack it blind; a bearer token is no browser's)
    if (($c->req->headers->authorization // '') !~ /^Bearer\s/) {
        return $c->fail(403, 'this connection did not come from the chat page itself (its Origin is not chat.' . ($c->app->base_domain // '') . ')') unless $c->from_this_site;
    }
    my $dev = $c->device or return;
    my $since = $c->cursor_in($c->param('since')) // return;
    my $live = $c->app->live;
    my $store = $c->app->store;
    my ($w, $sent, $busy, $hb, $closed) = (undef, $since, 0, undef, 0);
    my $send = sub ($h) { $c->send({ text => Mojo::JSON::encode_json($h) }) unless $closed };
    my $close = sub ($code, $error, %more) { return if $closed; $send->({ type => 'error', error => $error, %more }); $closed = 1; $c->finish($code) };
    # one page in flight at a time: the next page (or a wake-up that came meanwhile) is read only once the socket has
    # written this one (the transaction's drain), so a device with a large backlog costs the daemon one page of memory,
    # never the whole backlog buffered at once
    my ($inflight, $again) = (0, 0);
    my $push; $push = sub {
        return if $closed || !($c->tx && $c->tx->established);
        if ($inflight) { $again = 1; return }
        return if $busy++;
        my $p = eval { $store->changes($dev, $sent) };
        $busy = 0;
        unless ($p) { $c->app->log->error('chat: live: ' . errmsg($@)); return $close->(4500, 'something went wrong on the server', retry_after => 5) }
        return unless @{ $p->{items} };
        $sent = $p->{cursor};
        $inflight = 1;
        $again = 1 if $p->{more};
        return if $closed;
        $c->send({ text => Mojo::JSON::encode_json({ type => 'items', items => [ map { item_out($_) } @{ $p->{items} } ], cursor => cursor_out($p->{cursor}), more => ($p->{more} ? \1 : \0) }) },
                 sub { $inflight = 0; return if $closed; if ($again) { $again = 0; Mojo::IOLoop->next_tick($push) } });     # the drain: this page is written
    };
    my $status;
    ($w, $status, my $why) = $live->add(device => $dev, socket => 1, wake => sub { Mojo::IOLoop->next_tick($push) });
    unless ($w) {
        Hearth::App::Metrics::count($c->app, 'hearth_chat_connections_refused_total');
        $c->res->headers->header('Retry-After' => 5);
        return $c->fail($status, $why, retry_after => 5);
    }
    $c->inactivity_timeout(90);
    # the heartbeat also asks again whether the device and its account may still chat (removed, suspended, locked: closed)
    $hb = Mojo::IOLoop->recurring(25 => sub {
        my $d = eval { $store->device_for($dev->{account_id}, $dev->{device_id}) };
        return $close->(4403, 'this device was removed from the account') if !$d || $d->{revoked_at};
        return $close->(4403, 'this account may not chat now') unless eval { $store->may_send($dev->{account_id}) };
        $send->({ type => 'heartbeat' });
    });
    $c->on(message => sub ($c, $text) {
        my $m = eval { Mojo::JSON::decode_json($text) };
        return $close->(4400, 'a frame is a JSON object') unless ref $m eq 'HASH';
        my $type = $m->{type} // '';
        if ($type eq 'ping') { return $send->({ type => 'pong' }) }
        if ($type eq 'ack') {
            my $s = (defined $m->{cursor} && !ref $m->{cursor} && $m->{cursor} =~ /^c1\.(\d{1,18})$/) ? $1 : undef;
            return $send->({ type => 'error', error => 'not a cursor this realm gave' }) unless defined $s;
            my $r = eval { $store->ack($dev, $s) };
            return $send->({ type => 'error', error => (ref $@ eq 'HASH' ? $@->{error} : 'the ack failed') }) unless $r;
            return $send->({ type => 'acked', acked => cursor_out($r->{acked}) });
        }
        return $send->({ type => 'error', error => "no such frame: '$type' (ack, ping)" });
    });
    $c->on(finish => sub { $closed = 1; Mojo::IOLoop->remove($_) for grep { defined } ($hb); $live->remove($w) });
    # nothing is sent before the server has written the handshake's 101 and taken the connection over (a frame written
    # into the handshake's turn finished the connection under Mojolicious 9: a resume with a backlog died at once)
    my $begin; $begin = sub {
        return if $closed;
        return Mojo::IOLoop->timer(0.02 => $begin) unless $c->tx && $c->tx->established;
        $send->({ type => 'hello', cursor => cursor_out($since), heartbeat => 25 });
        $push->();
    };
    Mojo::IOLoop->next_tick($begin);
    return;
}

# ---- the identity key and signed device list, proposals (the relay contract of hearth-chat-core M1) ---------------------

# PUT /api/identity. The first publication, and a new signed list under the SAME key (a device approved or removed), are
# the device's to make. REPLACING the key -- a person who lost every device sets chat up again; also what a stolen
# bearer token would do to take the account's chat over (the mobile review's finding 9) -- asks more:
#   - an account WITH a second factor: a fresh code (`code`: six digits from the authenticator app, a code mailed for the
#     session, or a recovery code; Hearth::Identity::StepUp, purpose chat.identity-replace). Without one, or a wrong one:
#     403 {error, reason: missing|wrong|reused|expired, needs: "code"} -- the app asks the person and sends the same body
#     again with `code`; too many wrong codes: 429 with retry_after.
#   - an account WITHOUT one: once an hour (identity_replacements_per_hour; 429 past it), and the owner is told -- a
#     security notice mail with the Lock link (Hearth::Security::Notice, kind chat_identity_changed, at once) and a
#     `security` notification to the account's other devices.
# Everything audited without the bytes (chat.identity.set: key_changed, first, confirmed).
sub identity_set ($c) {
    my $dev = $c->device or return;
    my $j = $c->body or return;
    my $key = $c->unb64($j->{identity_key}, 'identity_key') // return;
    my $list = $c->unb64($j->{device_list}, 'device_list') // return;
    my $store = $c->app->store;
    my $acct = $dev->{account_id};
    # the shapes first: a malformed key is a 400, never a replacement that spends the hour's one
    my ($cur) = $c->attempt(sub { $store->identity_check($key, $list); $store->identity_current($acct) });
    return if $c->res->code;
    my $replacing = ($cur && $cur->{identity_key} ne $key) ? 1 : 0;
    my $confirmed;
    if ($replacing) {
        my $ids = $c->app->identity;
        my $factor = eval { $ids->can('has_factor') ? $ids->has_factor($acct) : 0 } ? 1 : 0;
        if ($factor) {
            require Hearth::Identity::StepUp;
            my $me = $c->current;
            my ($ok, $words, $reason) = Hearth::Identity::StepUp::confirm($ids, $acct, Hearth::Identity::StepUp::typed($j->{code}), purpose => 'chat.identity-replace',
                                                                           session_id => $me->{session_id}, client => $c->tx->remote_address, via => 'chat');
            unless ($ok) {
                if ($reason eq 'too_many') { $c->res->headers->header('Retry-After' => 600); return $c->fail(429, "replacing the chat identity: $words", reason => $reason, retry_after => 600) }
                return $c->fail(403, 'replacing the chat identity needs a fresh code from your second factor' . ($reason eq 'missing' ? '' : ": $words"), reason => $reason, needs => 'code');
            }
            $confirmed = $words;      # how: totp | mail | recovery
        }
        else {
            my ($ok) = $c->attempt(sub { $store->_rate($acct, 'identity') });
            return unless $ok;
        }
    }
    my ($r) = $c->attempt(sub { $store->identity_set($acct, $key, $list) });
    return unless $r;
    # audited without the bytes: whether the key changed, and how it was allowed (the audit row queues the owner's notice:
    # Hearth::Security::Notice::from_audit, kind chat_identity_changed)
    eval { $c->app->identity->_audit($acct, 'chat.identity.set', { device => $dev->{device_id}, key_changed => $r->{key_changed}, first => $r->{first},
                                                                     (defined $confirmed ? (confirmed => $confirmed) : ()), client => $c->tx->remote_address, via => 'chat' }) };
    $c->notify_identity_changed($acct, $dev) if $r->{key_changed};
    return $c->render(json => { updated_at => iso($r->{updated_at}), $c->epoch_field });
}
# the content-free `security` notification to the account's other devices (identity 029; best effort): the chat identity was
# replaced -- a phone that still holds the old one learns it was not it
sub notify_identity_changed ($c, $acct, $dev) {
    eval {
        require Hearth::Notifications;
        my $dbh = $c->app->store->dbh;
        return 0 unless Hearth::Notifications::ready($dbh);
        Hearth::Notifications::notify($dbh, $acct, kind => 'security', payload => { event => 'chat_identity_changed', title => 'Your chat identity was replaced',
                                                                                    body => 'A device set chat up again for your account with a new identity key. If it was not you, lock your account from the account page or the notice mail.',
                                                                                    at => iso(time), (defined $c->tx->remote_address ? (client => $c->tx->remote_address) : ()) });
        1;
    };
    return 1;
}
sub identity ($c) {
    my $me = $c->current;
    my ($r) = $c->attempt(sub { $c->app->store->identity_of($me->{account_id}, $c->stash('address')) });
    return if $c->res->code;
    return $c->fail(404, 'no chat identity for that address', $c->epoch_field) unless $r;
    return $c->render(json => { address => lc $r->{address}, identity_key => b64($r->{identity_key}), device_list => b64($r->{device_list}), updated_at => iso($r->{updated_at}), $c->epoch_field });
}
sub proposal ($c) {
    my $dev = $c->device or return;
    my $gid = $c->gid_in($c->stash('gid')) // return;
    my $j = $c->body or return;
    my $body = $c->unb64($j->{body}, 'body') // return;
    my ($r) = $c->attempt(sub { $c->app->store->proposal($dev, $gid, epoch => $j->{epoch}, body => $body) });
    return unless $r;
    return $c->render(json => { seq => cursor_out($r->{seq}) }, status => 201);
}

# ---- settings, lookup, message requests, reports (stage M1) -----------------------------------------------------------

sub settings_out ($s) {
    return { who_may_start => $s->{who_may_start}, message_requests => ($s->{message_requests} ? \1 : \0), blocked => $s->{blocked} // [], contacts => $s->{contacts} // [],
             updated_at => iso($s->{updated_at}) };
}
sub settings ($c) {
    my $me = $c->current;
    my ($s) = $c->attempt(sub { $c->app->store->settings($me->{account_id}) });
    return unless $s;
    return $c->render(json => settings_out($s));
}
sub settings_set ($c) {
    my $j = $c->body or return;
    my $me = $c->current;
    my @bad = grep { !/^(?:who_may_start|message_requests|block|unblock|contacts_add|contacts_remove)$/ } sort keys %$j;
    return $c->fail(400, "no such setting: $bad[0] (who_may_start, message_requests, block, unblock, contacts_add, contacts_remove)") if @bad;
    my ($s) = $c->attempt(sub { $c->app->store->settings_set($me->{account_id}, %$j) });
    return unless $s;
    return $c->render(json => settings_out($s));
}
sub lookup ($c) {
    my $me = $c->current;
    my ($r) = $c->attempt(sub { $c->app->store->lookup({ account_id => $me->{account_id} }, $c->param('address')) });
    return unless $r;
    return $c->render(json => { address => $r->{address}, map { $_ => ($r->{$_} ? \1 : \0) } qw(exists accepts has_identity available) });
}
sub requests ($c) {
    my $me = $c->current;
    my ($r) = $c->attempt(sub { $c->app->store->requests($me->{account_id}) });
    return unless $r;
    return $c->render(json => { requests => [ map { { group_id => gid_out($_->{group_id}), added_by => $_->{added_by}, people => $_->{people} + 0, created_at => iso($_->{created_at}),
                                                      last_activity_at => iso($_->{last_activity_at}) } } @$r ] });
}
sub request_answer ($c) {
    my $me = $c->current;
    my $gid = $c->gid_in($c->stash('gid')) // return;
    my ($r) = $c->attempt(sub { $c->app->store->request_answer($me->{account_id}, $gid, $c->stash('answer')) });
    return unless $r;
    return $c->render(json => { group_id => gid_out($r->{group_id}), state => $r->{state} });
}
sub report ($c) {
    my $dev = $c->device or return;
    my $j = $c->body or return;
    my $gid = $c->gid_in($j->{group_id}) // return;
    my $proof = $c->unb64($j->{proof}, 'proof') // return;
    my ($r) = $c->attempt(sub { $c->app->store->report($dev, group_id => $gid, reported_device => $j->{reported_device}, reason => $j->{reason}, comment => $j->{comment}, proof => $proof) });
    return unless $r;
    return $c->render(json => { report_id => $r->{report_id} + 0, state => $r->{state}, verified => ($r->{verified} ? \1 : \0), created_at => iso($r->{created_at}) }, status => 201);
}

sub ack ($c) {
    my $dev = $c->device or return;
    my $j = $c->body or return;
    return $c->fail(400, 'cursor is required') unless defined $j->{cursor} && length $j->{cursor};
    my $seq = $c->cursor_in($j->{cursor}) // return;
    my ($r) = $c->attempt(sub { $c->app->store->ack($dev, $seq) });
    return unless $r;
    return $c->render(json => { acked => cursor_out($r->{acked}) });
}

package Hearth::Chat::App;   # the templates below belong to the app class, not the controller

1;

__DATA__

@@ index.html.ep
<!doctype html>
<html lang="en"><head><%= theme_head('Chat') %>
<link rel="stylesheet" href="/chat.css">
</head><body class="app">
% my $me = current();
<%= theme_header app => 'Chat', email => ($me ? $me->{email} // '' : ''), home => '/' %>
<div class="app__body"><main class="app__main">
<p class="soon"><%= $soon %></p>
</main></div>
<%= theme_footer %>
</body></html>

@@ shell.html.ep
<!doctype html>
<html lang="en"><head><%= theme_head('Chat') %>
<link rel="stylesheet" href="/chat.css">
% if ($css_sri) {
<link rel="stylesheet" href="/app/app.css" integrity="<%= $css_sri %>">
% }
<script type="module" src="/app/app.js" integrity="<%= $entry_sri %>"></script>
</head><body class="app">
% my $me = current();
<%= theme_header app => 'Chat', email => ($me ? $me->{email} // '' : ''), home => '/' %>
<div class="app__body"><main class="app__main">
<div id="chat-app" data-api="/api" data-live="/api/live" data-version="<%= $version %>" data-realm-name="<%= $realm_name %>" data-address="<%= $me ? lc($me->{email} // '') : '' %>"></div>
<noscript><p class="chat-noscript">Chat runs in the browser and needs JavaScript. For the strongest privacy use the app.</p></noscript>
</main></div>
<%= theme_footer %>
</body></html>
