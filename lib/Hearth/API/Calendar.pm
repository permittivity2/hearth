package Hearth::API::Calendar;
use v5.36;
use Mojo::Util ();
use Mojo::JSON ();
use Hearth::Util ();
use Hearth::API::Abilities ();

# The calendar through the API (docs/api.md, "Calendar"): the account's calendars and events, relayed (Hearth::API::Relay)
# to the calendar app's JSON family on a node that runs the calendar feature, through calendar.<base_domain>/app/api/...,
# with the caller's token. The app does everything over CalDAV as the account (Hearth::Calendar::App, "The JSON family"),
# so a phone, the page and a call always agree; its answers come back as they are, its words included. The records are
# Hearth::API::Abilities' (calendar()); register($app) binds each to the handler here named after its id.
#
#   GET    /api/v1/calendar/calendars                        calendars             -> GET    /app/api/calendars
#   POST   /api/v1/calendar/calendars {name}                 calendar-create       -> POST   /app/api/calendars
#   GET    /api/v1/calendar/events?from=&to=&calendar=       calendar-events       -> GET    /app/api/events
#   POST   /api/v1/calendar/events {...}                     calendar-add          -> POST   /app/api/events
#   GET    /api/v1/calendar/events/<cal>/<file>[?recurrence_id=]   calendar-event  -> GET    /app/api/events/<cal>/<file>[?recurrence_id=]
#   PATCH  /api/v1/calendar/events/<cal>/<file>[?recurrence_id=]   calendar-update -> PATCH  (the same)
#   DELETE /api/v1/calendar/events/<cal>/<file>[?recurrence_id=&etag=]  calendar-delete -> DELETE (the same)
#   PATCH  /api/v1/calendar/calendars/<cal> {name, color}    calendar-change       -> PATCH  /app/api/calendars/<cal>
#   DELETE /api/v1/calendar/calendars/<cal>?confirm=true     calendar-remove       -> DELETE /app/api/calendars/<cal>?confirm=true
#   POST   /api/v1/calendar/events/<cal>/<file>/invite {to}  calendar-invite-resend -> POST  /app/api/events/<cal>/<file>/invite
#   POST   /api/v1/calendar/events/<cal>/<file>/attendee-status {email, status}   calendar-set-attendee-status -> POST (the same)
#   GET    /api/v1/calendar/invitations?all=                 calendar-invitations  -> GET    /app/api/invitations
#   POST   /api/v1/calendar/invitations/<id>/answer {answer, calendar}   calendar-invitation-answer -> POST /app/api/invitations/<id>/answer
#   GET    /api/v1/calendar/settings                         calendar-settings     -> GET    /app/api/settings
#   PUT    /api/v1/calendar/settings {mail_links}            set-calendar-settings -> PUT    /app/api/settings
#   GET    /api/v1/calendar/suggestions                      calendar-suggestions  -> GET    /app/api/suggestions
#   POST   /api/v1/calendar/suggestions/<token>/save         save-suggestion       -> POST   /app/api/suggestions/<token>/save
#   POST   /api/v1/calendar/suggestions/<token>/dismiss      dismiss-suggestion    -> POST   /app/api/suggestions/<token>/dismiss
#   POST   /api/v1/calendar/imports (multipart or raw body)  calendar-import       -> POST   /app/api/imports (the body as it came, the query too)
#   GET    /api/v1/calendar/imports?limit=                   calendar-imports      -> GET    /app/api/imports
#   GET    /api/v1/calendar/imports/<id>                     calendar-import-status -> GET   /app/api/imports/<id>
#
# The JSON bodies go through as they came; a path segment (the calendar's slug, the event's file) is checked here for
# the shape CalDAV gives it -- one segment, nothing hidden -- before anything is relayed.

sub register ($class, $app) {
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::calendar();
    return 1;
}

sub relay ($c, %o) { return $c->app->relay->relay($c, feature => 'calendar', %o) }
sub query ($c) { return $c->req->url->query->to_string }
sub esc ($s) { return Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', $s), '^A-Za-z0-9\-._~') }
# the event's place: /app/api/events/<calendar>/<file>, each one path segment (a slug and a file as CalDAV names them); 400 otherwise
sub event_path ($c) {
    my ($cal, $file) = ($c->param('calendar') // '', $c->param('file') // '');
    for my $v ($cal, $file) { if (!length $v || $v =~ m{/} || $v =~ /^\./ || length $v > 255) { $c->api_error(400, 'the calendar is its slug and the event its file, as calendar-events gives them'); return undef } }
    return '/app/api/events/' . esc($cal) . '/' . esc($file);
}
# the occurrence (and the etag) a query names, as the app's query
sub occurrence_query ($c) {
    my @q;
    for my $k (qw(recurrence_id etag)) { my $v = $c->param($k); push @q, "$k=" . esc($v) if defined $v && length $v }
    return join '&', @q;
}
sub token ($c) {
    my $t = $c->param('token') // '';
    return $t if $t =~ /^[0-9a-f]{64}$/;
    $c->api_error(404, 'This link is not valid. It may have expired (links from mail last a few weeks), or it belongs to another account.');
    return undef;
}

sub calendars ($c) { return relay($c, path => '/app/api/calendars') }
sub calendar_create ($c) { return relay($c, path => '/app/api/calendars', method => 'POST', body => 1) }
sub calendar_events ($c) { return relay($c, path => '/app/api/events', query => query($c)) }
sub calendar_add ($c) { return relay($c, path => '/app/api/events', method => 'POST', body => 1) }
sub calendar_event ($c) { my $p = event_path($c) // return; return relay($c, path => $p, query => occurrence_query($c)) }
sub calendar_update ($c) { my $p = event_path($c) // return; return relay($c, path => $p, method => 'PATCH', query => occurrence_query($c), body => 1) }
sub calendar_delete ($c) { my $p = event_path($c) // return; my $q = occurrence_query($c); my $n = $c->param('notify'); $q = join '&', grep { length } $q, (defined $n ? 'notify=' . esc($n) : ()); return relay($c, path => $p, method => 'DELETE', query => $q) }
# a calendar by its slug: /app/api/calendars/<slug>, one path segment as CalDAV names it; 400 otherwise
sub calendar_path ($c) {
    my $cal = $c->param('calendar') // '';
    if (!length $cal || $cal =~ m{/} || $cal =~ /^\./ || length $cal > 255) { $c->api_error(400, 'the calendar is its slug, as calendars gives it'); return undef }
    return '/app/api/calendars/' . esc($cal);
}
sub calendar_change ($c) { my $p = calendar_path($c) // return; return relay($c, path => $p, method => 'PATCH', body => 1) }
sub calendar_remove ($c) { my $p = calendar_path($c) // return; my $v = $c->param('confirm') // ''; return relay($c, path => $p, method => 'DELETE', query => 'confirm=' . esc($v)) }
sub calendar_invite_resend ($c) { my $p = event_path($c) // return; return relay($c, path => "$p/invite", method => 'POST', body => 1) }
sub calendar_set_attendee_status ($c) { my $p = event_path($c) // return; return relay($c, path => "$p/attendee-status", method => 'POST', body => 1) }
sub calendar_invitations ($c) { return relay($c, path => '/app/api/invitations', query => query($c)) }
sub calendar_invitation_answer ($c) {
    my $id = $c->param('invitation_id') // '';
    return $c->api_error(404, 'No such invitation.') unless $id =~ /^\d{1,18}$/;
    return relay($c, path => "/app/api/invitations/$id/answer", method => 'POST', body => 1);
}
sub calendar_settings ($c) { return relay($c, path => '/app/api/settings') }
sub set_calendar_settings ($c) { return relay($c, path => '/app/api/settings', method => 'PUT', body => 1) }
# The suggestions with the mail each came from: the app answers `message_id` (the Message-ID the mail-links milter recorded);
# the API, which reads the mailbox as the person, adds `mailbox` and `uid` -- the message found by that Message-ID in INBOX,
# else the Archive folder -- so an app opens it with mail-read. A mailbox that cannot be opened, or a message no longer
# there, leaves both null: the list itself never fails for the mail's sake.
# Optional filters, each narrowing the list (all given = all must match): `message_id` (with or without the angle brackets)
# and `uid` + `mailbox` (the message as mail-read names it); `total` counts what is answered.
sub calendar_suggestions ($c) {
    my ($mid, $uid, $mbox) = map { my $v = $c->param($_); (defined $v && length $v) ? $v : undef } qw(message_id uid mailbox);
    return $c->api_error(400, 'uid and mailbox go together: the message as mail-read names it (uid=4120&mailbox=INBOX).') if defined($uid) != defined($mbox);
    return $c->api_error(400, 'uid is a number, as mail-list gives it.') if defined $uid && $uid !~ /^\d{1,10}$/;
    $mid = bare_message_id($mid) if defined $mid;
    $c->render_later;
    $c->app->relay->fetch_p($c, feature => 'calendar', path => '/app/api/suggestions', max_bytes => 8 * 1048576)->then(sub ($r) {
        my $j = ($r->{code} // 0) == 200 ? eval { Mojo::JSON::decode_json($r->{body}) } : undef;
        unless (ref $j eq 'HASH' && ref $j->{items} eq 'ARRAY') {
            $c->res->headers->content_type($r->{headers}->content_type // 'application/json');
            return $c->render(data => $r->{body} // '', status => $r->{code} // 502);
        }
        if (defined $mid) { $j->{items} = [ grep { ref $_ eq 'HASH' && defined $_->{message_id} && bare_message_id($_->{message_id}) eq $mid } @{ $j->{items} } ] }
        with_mail_places($c, $j->{items});
        if (defined $uid) { $j->{items} = [ grep { defined $_->{uid} && $_->{uid} == $uid && defined $_->{mailbox} && $_->{mailbox} eq $mbox } @{ $j->{items} } ] }
        $j->{total} = scalar @{ $j->{items} } if defined $mid || defined $uid;
        $c->res->headers->cache_control('no-store');
        return $c->render(json => $j);
    })->catch(sub ($e) { $c->api_error(502, Hearth::Util::errmsg($e)) });
    return;
}
# a Message-ID compared as the id itself: spaces and the angle brackets off, lower case
sub bare_message_id ($m) { $m =~ s/^\s*<?\s*|\s*>?\s*$//g; return lc $m }
# each item's mailbox and uid by its message_id, through one mailbox session as the person; null when not found or no session
sub with_mail_places ($c, $items) {
    my @want = grep { ref $_ eq 'HASH' && defined $_->{message_id} && length $_->{message_id} } @$items;
    for my $it (@$items) { next unless ref $it eq 'HASH'; $it->{message_id} //= undef; $it->{mailbox} = undef; $it->{uid} = undef }
    return unless @want;
    require Hearth::API::Mail;
    my ($imap, $done) = Hearth::API::Mail::open_session($c);
    return unless $imap;
    my %seen;
    for my $it (@want) {
        my $at = $seen{ $it->{message_id} } //= Hearth::API::Mail::locate($imap, $it->{message_id}) // 0;
        @$it{qw(mailbox uid)} = @$at{qw(mailbox uid)} if $at;
    }
    $done->();
    return;
}
# the body (the edited fields, all optional) goes through: the app saves the proposal with them over its own
# `calendar` (a slug) in the body or the query saves into that calendar instead of the first; the query goes along as it came
sub save_suggestion ($c) { my $t = token($c) // return; return relay($c, path => "/app/api/suggestions/$t/save", method => 'POST', body => 1, query => query($c)) }
sub dismiss_suggestion ($c) { my $t = token($c) // return; return relay($c, path => "/app/api/suggestions/$t/dismiss", method => 'POST') }
# ---- BEGIN calendar import (docs/calendar.md "Importing a calendar") ----
# the file as it came -- a multipart part `file` with the fields, or the raw body with ?name=&calendar=&replace= -- to the app's import route
sub calendar_import ($c) {
    return $c->api_error(400, 'the body is the file: a multipart part named file (with calendar and replace fields), or the file itself with ?name=') unless $c->req->body_size;
    return relay($c, path => '/app/api/imports', method => 'POST', body => 1, query => query($c));
}
sub calendar_imports ($c) { return relay($c, path => '/app/api/imports', query => query($c)) }
sub calendar_import_status ($c) {
    my $id = $c->param('import_id') // '';
    return $c->api_error(404, 'No such import.') unless $id =~ /^\d{1,18}$/;
    return relay($c, path => "/app/api/imports/$id");
}
# ---- END calendar import ----

1;
