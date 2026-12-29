package Hearth::Chat::App;
use Mojo::Base 'Hearth::App', -signatures;
use Hearth;
use Hearth::Util qw(bool);
use Hearth::Chat::Store;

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
#
# Every call but the device's registration, the device list and a removal acts as one device: `X-Hearth-Device:
# <device_id>`, one of the account's own and not revoked (400 without one, 403 for a removed one). Bytes travel as
# base64 (bodies: standard with padding; conversation ids: base64url without padding, in paths too). Cursors are
# opaque strings.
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
    }
    return $s;
}
sub preview ($self) { return bool($self->feature('chat')->{preview}) ? 1 : 0 }

sub startup ($self) {
    $self->hearth_startup(__PACKAGE__);
    $self->max_request_size(4 * 1048576);      # a commit for a large group with its Welcomes, in base64
    my $r = $self->routes;
    my $gid = [ gid => qr/[A-Za-z0-9_-]{11,86}/ ];
    $r->get('/healthz')->to('main#healthz');
    my $me = $r->under('/')->to('main#signed_in');
    $me->get('/')->to('main#index');
    my $api = $me->under('/api')->to('main#gate');
    $api->get('/devices')->to('main#devices');
    $api->get('/keypackages')->to('main#kp_count');
    $api->get('/conversations')->to('main#conversations');
    $api->get('/conversations/:gid' => $gid)->to('main#conversation');
    $api->get('/changes')->to('main#changes');
    $api->get('/wait')->to('main#long_poll');
    my $w = $api->under('/')->to('main#same_origin');
    $w->post('/devices')->to('main#device_add');
    $w->delete('/devices/:id' => [ id => qr/[A-Za-z0-9_-]{16,64}/ ])->to('main#device_remove');
    $w->post('/keypackages')->to('main#kp_upload');
    $w->post('/keypackages/claim')->to('main#kp_claim');
    $w->post('/conversations')->to('main#create');
    $w->post('/conversations/:gid/commits' => $gid)->to('main#commit');
    $w->post('/conversations/:gid/messages' => $gid)->to('main#send_message');
    $w->post('/ack')->to('main#ack');
    $api->any('/*rest')->to('main#no_such');
    return;
}

package Hearth::Chat::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;
use MIME::Base64 ();
use Mojo::IOLoop;
use Hearth::Util qw(errmsg);

sub healthz ($c) { return $c->health(1, preview => ($c->app->preview ? \1 : \0)) }
sub index ($c) { return $c->render('index', soon => Hearth::Chat::App::SOON) }

# ---- the gate, the errors, the bytes -----------------------------------------------------------------------------

sub fail ($c, $status, $error, %more) { $c->res->headers->cache_control('no-store'); $c->render(json => { error => $error, %more }, status => $status); return undef }
sub no_such ($c) { return $c->fail(404, 'no such chat call') }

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
    if (ref $e eq 'HASH') { $c->fail($e->{status}, $e->{error}, map { $_ => $e->{$_} } grep { !/^(?:status|error)$/ } keys %$e); return }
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
    my $id = $c->req->headers->header('X-Hearth-Device');
    return $c->fail(400, 'X-Hearth-Device names the device this call acts as (register one with POST /api/devices)') unless defined $id && length $id;
    my ($dev) = $c->attempt(sub { $c->app->store->device_for($me->{account_id}, $id) });
    return undef if $c->res->code;
    return $c->fail(403, 'X-Hearth-Device names no device of yours') unless $dev;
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
             created_at => iso($g->{created_at}), last_activity_at => iso($g->{last_activity_at}),
             members => [ map { { device_id => $_->{device_id}, address => $_->{address}, kind => $_->{kind}, revoked => ($_->{revoked} ? \1 : \0) } } @{ $g->{members} } ] };
}
sub item_out ($i) {
    return { seq => cursor_out($i->{seq}), kind => $i->{kind}, group_id => gid_out($i->{group_id}), body => b64($i->{body}), created_at => iso($i->{created_at}),
             ($i->{kind} eq 'welcome' ? () : (sender_device => $i->{sender_device}, epoch => $i->{epoch} + 0)),
             ($i->{kind} eq 'commit' ? (added_devices => $i->{added_devices} // [], removed_devices => $i->{removed_devices} // []) : ()) };
}

# ---- devices --------------------------------------------------------------------------------------------------------

sub device_add ($c) {
    my $j = $c->body or return;
    my $me = $c->current;
    my ($d) = $c->attempt(sub { $c->app->store->device_add($me->{account_id}, label => $j->{label}, kind => $j->{kind} // 'cli') });
    return unless $d;
    return $c->render(json => device_out($d), status => 201);
}
sub devices ($c) {
    my $me = $c->current;
    my $cur = $c->req->headers->header('X-Hearth-Device') // '';
    my @d = $c->attempt(sub { $c->app->store->devices($me->{account_id}) });
    return if $c->res->code;
    return $c->render(json => { devices => [ map { device_out($_, $cur) } @d ] });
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
    return $c->render(json => { count => $r->{count}, last_resort => ($r->{last_resort} ? \1 : \0) });
}
sub kp_claim ($c) {
    my $dev = $c->device or return;
    my $j = $c->body or return;
    my ($r) = $c->attempt(sub { $c->app->store->kp_claim($dev, $j->{addresses}) });
    return unless $r;
    return $c->render(json => { key_packages => [ map { { address => $_->{address}, device_id => $_->{device_id}, key_package => b64($_->{key_package}), last_resort => ($_->{last_resort} ? \1 : \0) } } @{ $r->{key_packages} } ],
                                missing => $r->{missing} });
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
    return $c->render(json => { seq => cursor_out($r->{seq}), epoch => $r->{epoch} }, status => 201);
}
sub send_message ($c) {
    my $dev = $c->device or return;
    my $gid = $c->gid_in($c->stash('gid')) // return;
    my $j = $c->body or return;
    my $body = $c->unb64($j->{body}, 'body') // return;
    my ($r) = $c->attempt(sub { $c->app->store->send_message($dev, $gid, epoch => $j->{epoch}, body => $body, client_id => $j->{client_id}, expires_at => $j->{expires_at}) });
    return unless $r;
    return $c->render(json => { seq => cursor_out($r->{seq}), ($r->{duplicate} ? (duplicate => \1) : ()) }, status => ($r->{duplicate} ? 200 : 201));
}

# ---- delivery ----------------------------------------------------------------------------------------------------------

sub page ($c, $dev, $since, $limit) {
    my ($p) = $c->attempt(sub { $c->app->store->changes($dev, $since, $limit) });
    return $p;
}
sub render_page ($c, $p) {
    return $c->render(json => { items => [ map { item_out($_) } @{ $p->{items} } ], cursor => cursor_out($p->{cursor}), more => ($p->{more} ? \1 : \0) });
}
sub changes ($c) {
    my $dev = $c->device or return;
    my $since = $c->cursor_in($c->param('since')) // return;
    my $p = $c->page($dev, $since, $c->param('limit')) or return;
    return $c->render_page($p);
}

# the long poll: answers as soon as there is something after the cursor, else after `timeout` seconds (1-25) with an
# empty page and the same cursor. Looked for once a second on the database (PostgreSQL's NOTIFY wakes it at once: M1).
sub long_poll ($c) {
    my $dev = $c->device or return;
    my $since = $c->cursor_in($c->param('since')) // return;
    my $timeout = $c->param('timeout') // 25;
    $timeout = 25 unless $timeout =~ /^\d+$/ && $timeout >= 1 && $timeout <= 25;
    my $limit = $c->param('limit');
    my $p = $c->page($dev, $since, $limit) or return;
    return $c->render_page($p) if @{ $p->{items} };
    $c->render_later;
    $c->inactivity_timeout($timeout + 15);
    my $deadline = time + $timeout;
    my $tx = $c->tx;
    my $id; $id = Mojo::IOLoop->recurring(1 => sub ($loop) {
        return $loop->remove($id) if !$tx || $tx->is_finished;
        my $q = $c->page($dev, $since, $limit);
        return $loop->remove($id) unless $q;
        if (@{ $q->{items} } || time >= $deadline) { $loop->remove($id); $c->render_page($q) }
    });
    return;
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
<style>.soon{max-width:40rem;margin:var(--space-6) auto;text-align:center;color:var(--text-secondary);font-size:var(--app-md)}</style>
</head><body class="app">
% my $me = current();
<%= theme_header app => 'Chat', email => ($me ? $me->{email} // '' : ''), home => '/' %>
<div class="app__body"><main class="app__main">
<p class="soon"><%= $soon %></p>
</main></div>
<%= theme_footer %>
</body></html>
