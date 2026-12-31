package Hearth::API::Devices;
use v5.36;
use Mojo::IOLoop;
use JSON::PP ();
use Hearth::API::Abilities ();
use Hearth::Identity::Devices ();
use Hearth::Notifications ();
use Hearth::Notifications::Kinds ();
use Hearth::Util ();

# The account's devices and their notifications through the API (docs/notifications.md, docs/api.md "Devices and
# notifications"). The records are Hearth::API::Abilities' (devices()); the handlers are the subs here named after the ids.
#
#   GET    /api/v1/devices                          devices                   the account's devices (removed ones with all=1)
#   POST   /api/v1/devices {uuid, name, kind}       device-register           this device: made or touched, the calling token tied to it
#   GET    /api/v1/devices/<uuid>                   device                    one
#   PATCH  /api/v1/devices/<uuid> {name}            device-rename             the person's name for it
#   DELETE /api/v1/devices/<uuid>                   device-remove             removed: its sessions end, its tokens go
#   GET    /api/v1/notifications?device=&after=&wait=&limit=   notifications-check   what came after the cursor; wait: the long poll
#   GET    /api/v1/notifications/<uuid>?device=     notification-get          one, with its payload
#   POST   /api/v1/notifications/<uuid>/ack {device}   notification-ack       the device has it (idempotent)
#   GET    /api/v1/admin/accounts/<id>/devices      admin-devices             an account's devices, for an administrator
#   POST   /api/v1/admin/accounts/<id>/notifications {kind, payload, device}  admin-notifications-send
#
# The device a notification ability acts for: `device` (its uuid; a query parameter, or a body field on the ack) -- it must
# be one of the token's account, not removed, else 404 -- or, without one, the device the calling token belongs to (the
# sign-in named it, or device-register tied the token to it); neither: 400. A device's uuid is a label, never a credential:
# every call still needs the account's own token.
#
# The long poll (notifications-check with wait=1..50): when nothing is there after the cursor the request is held; it
# answers as soon as something arrives, or after `wait` seconds with the empty page and the same cursor. Every waiting
# request of the daemon is looked after by ONE timer (TICK seconds and a little jitter) running ONE query -- the newest
# row of each waiting device -- not a query per request per second (the review of 2026-12-31, S5). The caps: MAX_WAITERS per
# daemon (503, Retry-After 5), MAX_PER_ACCOUNT per account (429), MAX_PER_TOKEN per token (the oldest poll of that token is
# answered with the empty page to make room). A WebSocket or a push ping can take the same cursor later without a change to
# the tables (docs/notifications.md "Transports").

use constant MAX_WAIT => 50;
use constant TICK => 3;
our $MAX_WAITERS = 200;       # per daemon (variables: a test lowers them)
our $MAX_PER_ACCOUNT = 6;
our $MAX_PER_TOKEN = 2;
my %WAITING;                  # id => { device_id, account_id, token, after, limit, finish, deadline }
my ($NEXT, $TIMER) = (0, undef);
sub waiters () { return scalar keys %WAITING }
# the shared look: one query for every waiting device, then each waiter whose device has a row past its cursor is answered,
# every waiter past its deadline with the empty page; the timer stops with the last waiter
sub _tick ($store, $log) {
    my %devs = map { $_->{device_id} => 1 } values %WAITING;
    my $newest = eval { Hearth::Notifications::newest($store, [ keys %devs ]) };
    unless (defined $newest) { $log->error('api: the notifications long poll failed: ' . Hearth::Util::errmsg($@)); $_->{finish}->(500, { error => 'something went wrong on the server' }) for values %WAITING; return }
    for my $w (sort { $a->{id} <=> $b->{id} } values %WAITING) {
        if (($newest->{ $w->{device_id} } // 0) > $w->{after}) {
            my $p = eval { Hearth::Notifications::check($store, $w->{device_id}, after => $w->{after}, limit => $w->{limit}) };
            if ($p) { $w->{finish}->(200, page_out($p)) } else { $log->error('api: the notifications long poll failed: ' . Hearth::Util::errmsg($@)); $w->{finish}->(500, { error => 'something went wrong on the server' }) }
        }
        elsif (time >= $w->{deadline}) { $w->{finish}->(200, { items => [], cursor => "$w->{after}", more => \0 }) }
    }
}
my ($STORE, $LOG);           # the daemon's one store and log, as the last call saw them
sub _timer_on ($store, $log) {
    ($STORE, $LOG) = ($store, $log);
    return if $TIMER;
    $TIMER = Mojo::IOLoop->recurring(TICK + rand(1) => sub ($loop) { return _timer_off() unless %WAITING; _tick($STORE, $LOG) });
}
sub _timer_off () { Mojo::IOLoop->remove($TIMER) if $TIMER; undef $TIMER; return }
# for a test: the tick now, without waiting for the timer
sub tick_now () { return unless %WAITING && $STORE; _tick($STORE, $LOG) }

sub register ($class, $app) {
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::devices();
    return 1;
}

# ---- helpers ----------------------------------------------------------------------------------------------------

sub body ($c) {
    my $b = $c->req->json;
    return $b if ref $b eq 'HASH';
    return {} unless length($c->req->body // '');
    return $c->api_error(400, 'the body must be a JSON object');
}
sub ready ($c) {
    return 1 if Hearth::Identity::Devices::ready($c->app->identity);
    return $c->api_error(503, 'devices are not in the realm\'s database yet (identity 029): an administrator runs sudo hearth apply on an identity node');
}
sub client ($c) { return $c->tx->remote_address }
# what the audit row says of who did it: via api; a personal token's name, or an app's (the review of 2026-12-31, L11)
sub via_of ($me) { return (via => 'api', (($me->{kind} // '') eq 'personal' && defined $me->{name} ? (token => $me->{name}) : ()), (($me->{kind} // '') eq 'app' && defined $me->{name} ? (app => $me->{name}) : ())) }

# the `device` a sign-in's body carries (docs/notifications.md "Devices"): (1, undef) none, (1, {uuid, name, kind}) checked;
# () after a 400 rendered. Read from the JSON body whether the password came in it or in the Basic header.
sub device_in ($c) {
    my $b = $c->req->json;
    my $d = ref $b eq 'HASH' ? $b->{device} : undef;
    return (1, undef) unless defined $d;
    my $p = eval { Hearth::Identity::Devices::parse($d) };
    return (1, $p) if $p;
    $c->api_error(400, Hearth::Util::errmsg($@));
    return ();
}
# the device of a sign-in that checked: (row, undef), or (undef, words) when it could not be made -- the sign-in goes on without
# one then (an account is never locked out by its device list); (undef, undef) for none asked or a database without devices
sub register_for ($c, $account_id, $p) {
    return (undef, undef) unless $p;
    my $store = $c->app->identity;
    return (undef, undef) unless Hearth::Identity::Devices::ready($store);
    my $row = eval { Hearth::Identity::Devices::register($store, $account_id, %$p, addr => client($c), via => 'api') };
    return ($row, undef) if $row;
    my $why = Hearth::Util::errmsg($@);
    $c->app->log->warn("api: the device of a sign-in for account $account_id was not registered: $why");
    return (undef, $why);
}
# what a sign-in's answer adds for its device (additive fields)
sub signed_in_more ($row, $why) {
    return (device => Hearth::Identity::Devices::row_out($row, $row->{device_id})) if $row;
    return (device_error => $why) if defined $why;
    return ();
}

# the device an ability acts for: the named one (of the account, not removed) or the token's; undef after the error rendered
sub acting_device ($c, $me, $named) {
    my $store = $c->app->identity;
    if (defined $named && length $named) {
        return $c->api_error(400, 'device must be a UUID') unless Hearth::Identity::Devices::valid_uuid($named);
        my $d = Hearth::Identity::Devices::get($store, $me->{account_id}, $named);
        return $c->api_error(404, 'no such device of yours') unless $d && !defined $d->{revoked_at};
        Hearth::Identity::Devices::touch($store, $d->{device_id}, client($c));
        return $d;
    }
    if (defined $me->{device_id}) {
        my $d = Hearth::Identity::Devices::by_id($store, $me->{device_id});
        return $d if $d && !defined $d->{revoked_at};
    }
    return $c->api_error(400, 'which device: send device=<its uuid>, or call with a token tied to a device (send `device` at the sign-in, or device-register)');
}
sub device_param ($c, $uuid_from = 'uuid') {
    my $u = $c->param($uuid_from) // '';
    return Hearth::Identity::Devices::valid_uuid($u) ? lc $u : $c->api_error(404, 'no such device of yours');
}

# ---- the devices ------------------------------------------------------------------------------------------------

sub devices ($c) {
    my $me = $c->api_current; ready($c) or return;
    my @rows = Hearth::Identity::Devices::list($c->app->identity, $me->{account_id}, all => Hearth::Util::bool($c->param('all')));
    return $c->render(json => { items => [ map { Hearth::Identity::Devices::row_out($_, $me->{device_id}) } @rows ], total => scalar @rows });
}
sub device_register ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $b = body($c) // return;
    my $p = eval { Hearth::Identity::Devices::parse($b) } or return $c->api_error(400, Hearth::Util::errmsg($@));
    my $store = $c->app->identity;
    # a token that belongs to a device already registers no other one: a stolen token must not claim the person's phone (the
    # review of 2026-12-31, S7)
    if (defined $me->{device_id}) {
        my $mine = Hearth::Identity::Devices::by_id($store, $me->{device_id});
        return $c->api_error(409, 'this token belongs to another device already (' . ($mine->{uuid} // $me->{device_id}) . '): a token registers the device it was made on, no other') if $mine && lc($mine->{uuid} // '') ne $p->{uuid};
    }
    # a token alone brings no removed device back (resurrect => 0): that takes a sign-in with the password
    my $row = eval { Hearth::Identity::Devices::register($store, $me->{account_id}, %$p, addr => client($c), resurrect => 0, via_of($me)) };
    return $c->api_error(($@ =~ /devices already|was removed/ ? 409 : 400), Hearth::Util::errmsg($@)) unless $row;
    # the calling token is the device's from now on: a sign-in token through its session (every token of it), a personal token
    # itself (an app's token is not let in here: Hearth::API::Abilities::NOT_FOR_APPS_IDS); removing the device revokes it then
    my $linked = defined $me->{session_id} ? Hearth::Identity::Devices::link_session($store, $me->{session_id}, $row->{device_id})
               : Hearth::Identity::Devices::link_token($store, $me->{token_hash}, $row->{device_id}, (($me->{kind} // '') eq 'app' ? (family => { account_id => $me->{account_id}, client_id => $me->{client_id} }) : ()));
    return $c->render(json => { %{ Hearth::Identity::Devices::row_out($row, $row->{device_id}) }, linked => ($linked ? \1 : \0), new => ($row->{new} ? \1 : \0) }, status => ($row->{new} ? 201 : 200));
}
sub device ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $u = device_param($c) // return;
    my $d = Hearth::Identity::Devices::get($c->app->identity, $me->{account_id}, $u) or return $c->api_error(404, 'no such device of yours');
    return $c->render(json => Hearth::Identity::Devices::row_out($d, $me->{device_id}));
}
sub device_rename ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $u = device_param($c) // return;
    my $b = body($c) // return;
    my $name = $b->{name};
    return $c->api_error(400, 'name is required: the device\'s new name, up to 100 characters') unless defined $name && !ref $name && length Hearth::Identity::Devices::clean_name($name);
    my $d = eval { Hearth::Identity::Devices::set_name($c->app->identity, $me->{account_id}, $u, $name, via_of($me)) };
    return $c->api_error(400, Hearth::Util::errmsg($@)) if $@;
    return $c->api_error(404, 'no such device of yours') unless $d;
    return $c->render(json => Hearth::Identity::Devices::row_out($d, $me->{device_id}));
}
sub device_remove ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $u = device_param($c) // return;
    my $r = Hearth::Identity::Devices::remove($c->app->identity, $me->{account_id}, $u, via_of($me)) or return $c->api_error(404, 'no such device of yours');
    return $c->render(json => { %{ Hearth::Identity::Devices::row_out($r->{device}, $me->{device_id}) }, revoked => { sessions => $r->{sessions} + 0, tokens => $r->{tokens} + 0 } });
}

# ---- the notifications ------------------------------------------------------------------------------------------

sub page_out ($p) { return { items => [ map { Hearth::Notifications::item_out($_) } @{ $p->{items} } ], cursor => $p->{cursor}, more => ($p->{more} ? \1 : \0) } }

sub notifications_check ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $d = acting_device($c, $me, scalar $c->param('device')) // return;
    my $after = Hearth::Notifications::parse_cursor(scalar $c->param('after'));
    return $c->api_error(400, 'after is a cursor an earlier check answered (digits), or left out to start') unless defined $after;
    my $wait = $c->param('wait') // 0;
    return $c->api_error(400, 'wait is 0 to ' . MAX_WAIT . ' seconds') unless $wait =~ /^\d{1,3}$/ && $wait <= MAX_WAIT;
    my $limit = $c->param('limit');
    return $c->api_error(400, 'limit is 1 to ' . Hearth::Notifications::LIMIT_MAX) if defined $limit && length $limit && !($limit =~ /^\d+$/ && $limit >= 1 && $limit <= Hearth::Notifications::LIMIT_MAX);
    my $store = $c->app->identity;
    my $id = $d->{device_id};
    # the cheap empty answer: a client that sends back the ETag of its last empty answer gets 304 and no body while nothing came
    my $etag = qq{"n$d->{uuid}.$after"};
    my $has = Hearth::Notifications::pending($store, $id, $after);
    if (!$has && !$wait) {
        $c->res->headers->etag($etag);
        return $c->rendered(304) if ($c->req->headers->if_none_match // '') eq $etag;
        return $c->render(json => { items => [], cursor => "$after", more => \0 });
    }
    return $c->render(json => page_out(Hearth::Notifications::check($store, $id, after => $after, limit => $limit))) if $has;
    # the long poll: the caps first
    if (keys %WAITING >= $MAX_WAITERS) { $c->res->headers->header('Retry-After' => 5); return $c->api_error(503, 'too many devices are waiting on this server: ask again in a few seconds') }
    my @mine = grep { $_->{account_id} == $me->{account_id} } values %WAITING;
    if (@mine >= $MAX_PER_ACCOUNT) { $c->res->headers->header('Retry-After' => 5); return $c->api_error(429, "this account holds $MAX_PER_ACCOUNT waiting requests already: close one, or ask again in a few seconds") }
    my @same = sort { $a->{id} <=> $b->{id} } grep { $_->{token} eq ($me->{token_hash} // '') } @mine;
    # a newer poll of the same token ends the oldest with its empty page: a client that reconnects never piles up
    while (@same >= $MAX_PER_TOKEN) { my $old = shift @same; $old->{finish}->(200, { items => [], cursor => "$old->{after}", more => \0 }) }
    $c->render_later;
    $c->inactivity_timeout($wait + 15);
    my $tx = $c->tx;
    my $wid = ++$NEXT;
    my $done;
    # one way out, whichever comes first: an answer (status, json), or the client gone (nothing)
    my $w = { id => $wid, device_id => $id, account_id => $me->{account_id}, token => $me->{token_hash} // '', after => $after, limit => $limit, deadline => time + $wait };
    $w->{finish} = sub ($status = undef, $json = undef) {
        return if $done++;
        delete $WAITING{$wid};
        $c->render(json => $json, status => $status) if $json && !$tx->is_finished;
    };
    $WAITING{$wid} = $w;
    $tx->on(finish => sub (@) { $w->{finish}->() });
    _timer_on($store, $c->app->log);
    return;
}
sub notification_get ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $d = acting_device($c, $me, scalar $c->param('device')) // return;
    my $r = Hearth::Notifications::get($c->app->identity, $d->{device_id}, $c->param('uuid') // '') or return $c->api_error(404, 'no such notification for this device');
    return $c->render(json => Hearth::Notifications::item_out($r, payload => 1));
}
sub notification_ack ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $b = body($c) // return;
    my $named = (defined $b->{device} && !ref $b->{device}) ? $b->{device} : scalar $c->param('device');
    my $d = acting_device($c, $me, $named) // return;
    # an acknowledgement is the device's own: a token tied to a device acknowledges for that device alone, and an app's token tied
    # to none acknowledges nothing -- one device (or an app) must not mark the phone's security notice as seen (the review of
    # 2026-12-31, L5)
    return $c->api_error(403, 'a device acknowledges its own notifications only: this token belongs to another device') if defined $me->{device_id} && $me->{device_id} ne $d->{device_id};
    return $c->api_error(403, 'an app\'s token tied to no device acknowledges nothing: name the device at the token exchange') if !defined $me->{device_id} && ($me->{kind} // '') eq 'app';
    my $r = Hearth::Notifications::ack($c->app->identity, $d->{device_id}, $c->param('uuid') // '') or return $c->api_error(404, 'no such notification for this device');
    return $c->render(json => { uuid => $r->{uuid}, acked_at => Hearth::Util::iso_time($r->{acked_at}), ok => \1 });
}

# ---- the administrator's ----------------------------------------------------------------------------------------

sub admin_target ($c) {
    require Hearth::API::Admin;
    return Hearth::API::Admin::target($c);
}
sub admin_devices ($c) {
    ready($c) or return;
    my $a = admin_target($c) or return;
    my @rows = Hearth::Identity::Devices::list($c->app->identity, $a->{account_id}, all => Hearth::Util::bool($c->param('all')));
    return $c->render(json => { email => $a->{email}, account_id => $a->{account_id} + 0, items => [ map { Hearth::Identity::Devices::row_out($_) } @rows ], total => scalar @rows });
}
sub admin_notifications_send ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $a = admin_target($c) or return;
    my $b = body($c) // return;
    my $kind = $b->{kind};
    return $c->api_error(400, 'kind is required: one of ' . join(', ', Hearth::Notifications::Kinds::names())) unless defined $kind && !ref $kind && length $kind;
    my $dev = defined $b->{device} && !ref $b->{device} && length $b->{device} ? $b->{device} : undef;
    return $c->api_error(400, 'device must be a UUID') if defined $dev && !Hearth::Identity::Devices::valid_uuid($dev);
    # the payload as an object, or as JSON text of one (what a command line sends: --payload '{"title": "..."}')
    my $payload = $b->{payload} // {};
    if (!ref $payload) { $payload = length $payload ? eval { JSON::PP->new->decode($payload) } : {}; return $c->api_error(400, 'payload is a JSON object') unless ref $payload eq 'HASH' }
    my $r = eval { Hearth::Notifications::notify($c->app->identity, $a->{account_id}, kind => $kind, payload => $payload, device => $dev) };
    return $c->api_error(($@ =~ /^no such device/ ? 404 : 400), Hearth::Util::errmsg($@)) unless $r;
    $c->audit('notification.sent', account_id => $a->{account_id}, kind => $kind, uuid => $r->{uuid}, devices => $r->{devices}, by => $me->{email});
    return $c->render(json => { uuid => $r->{uuid}, kind => $r->{kind}, devices => $r->{devices} + 0, email => $a->{email} }, status => 201);
}

1;
