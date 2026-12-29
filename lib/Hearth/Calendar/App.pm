package Hearth::Calendar::App;
use Mojo::Base 'Hearth::App', -signatures;
use Hearth;
use Hearth::Calendar::DAV;
use Hearth::Calendar::AI;
use Hearth::Calendar::AI::Consent;
use Hearth::Calendar::MailExtract ();
use Hearth::Calendar::MailLinks ();
use Hearth::Calendar::Import ();
use Hearth::Calendar::Imports ();
use Hearth::Calendar::Invites ();
use Hearth::Fleet::Requests ();
use Hearth::Calendar::ICal qw(system_timezone valid_timezone);

# The calendar's web view: a month (a week, a day) of the signed-in account's calendars, and a
# form to make, change and delete an event. Runs as hearth-calendar behind nginx under /app/ of
# calendar.<base_domain>; everything it shows and writes goes over CalDAV to Radicale on the
# loopback *as the account* (X-Remote-User, Hearth::Calendar::DAV) -- it never reads Radicale's
# files, so a phone and this page always agree. Who the account is comes from nginx: the site is
# `auth: basic`, a visitor may have signed in with a password and no cookie, so the login's
# answer in X-Hearth-Email (set by nginx, never passed through from the client) is the one source.
#
#   GET  /healthz                       {"ok":true,"hearthd":"0.44.0","radicale":"ok"}
#   GET  /app/[?m=2026-01]              the month, every calendar in a colour (?f=1&show=<slug> hides the others)
#   GET  /app/week/2026-01-12           the week holding that day;  GET /app/day/2026-01-15  the day as a list
#   GET  /app/new[?d=2026-01-15]        the form for a new event;  POST /app/new  writes it (PUT, If-None-Match: *)
#   GET  /app/e/<calendar>/<file>       the event's form;  POST /app/e/<calendar>/<file>  saves it (PUT, If-Match:
#                                       the ETag the form carried -- changed meanwhile: refused, nothing overwritten)
#   GET  /app/e/<calendar>/<file>?r=<key>   one occurrence of a series (key: its original start, 20260113T100000 or
#                                       20260113 for whole days); the form offers "This event only" (default) and "All
#                                       events in the series" (&scope=all).  POST with r=<key>  writes an override
#                                       (a VEVENT with RECURRENCE-ID in the same file, RFC 5545);  /delete with r=
#                                       adds an EXDATE to the master -- both a PUT of the whole file with If-Match
#   POST /app/e/<calendar>/<file>/delete   DELETE (If-Match)
#   POST /app/calendars/new             name=...  MKCALENDAR, for an account without a calendar yet
#   GET  /app/import                    import a calendar file (docs/calendar.md "Importing a calendar"): the form -- an .ics/.ical, or a .zip
#                                       of them (a Google Calendar export) -- into new calendars from the file or one calendar of the account's,
#                                       "Replace events already here" (off); and the account's imports so far, each a status card
#   POST /app/import                    file=<upload> calendar=<slug or empty> replace=1  a small file (INLINE_MAX components or fewer) is
#                                       written now, over CalDAV as the account, exactly as an event from the form is; a bigger one is kept
#                                       in calendar.imports (Hearth::Calendar::Imports) with a fleet request of kind calendar.import that a
#                                       calendar node's `hearth fleet requests run` takes within the minute (Hearth::Calendar::request_import)
#   GET  /app/import/<id>               one import's status card: queued, running (so many of so many), done with the counts, failed with why;
#                                       repainted every few seconds while it runs. An account sees its own imports and no one else's
#   The calendar's AI (features.calendar.ai, docs/calendar.md "AI"), all POSTs, JSON out; nothing is sent to the AI service
#   before the account agreed to today's notice (calendar.ai_consent):
#   POST /app/ai/consent                sha=<the notice's sha256> records the agreement (action=withdraw takes it back)
#   POST /app/ai/propose                text=...  the proposed event's fields, for the new-event form
#   POST /app/ai/research               about=, query=, text=  facts from the web about a proposal ("find out more")
#   POST /app/ai/relate                 query=...  the account's events related to it by meaning (for the search's Ask mode)
#   The JSON family, /app/api/... (docs/calendar.md "The JSON routes"): what the pages do, as JSON -- for the API (Hearth::API::Calendar
#   relays /api/v1/calendar/... here with the caller's token; nginx's auth_request names the account as for a page) and for a
#   script of one's own. Times go out as ISO 8601 with the offset of the account's zone (2026-01-20T16:00:00+01:00), a whole-day
#   event as dates with the end exclusive, as iCalendar has it (one day on the 15th: start 2026-01-15, end 2026-01-16); they come
#   in the same way -- an offset or Z is honoured, none means the account's zone -- or as dates for a whole-day event. An error is
#   {"error": "..."} with 400, 404, 409 (changed meanwhile; the stored version in `current`) or 503 (Radicale did not answer).
#   GET    /app/api/calendars                      { items: [ { slug, name, color } ], total, timezone }
#   POST   /app/api/calendars {name}               201 { slug, name } (MKCALENDAR, as the page's form)
#   GET    /app/api/events?from=&to=&calendar=      { items: [ event ], total, from, to, timezone, errors }: every occurrence touching the days
#                                                  from..to (dates, both included; today and 30 days on when left out), one row each; an
#                                                  occurrence of a series (not its first) carries recurrence_id, the key ?recurrence_id= takes
#   POST   /app/api/events {calendar, title, start, end, all_day, location, description, repeat}   201 the event (the first calendar when none named)
#   GET    /app/api/events/<cal>/<file>[?recurrence_id=]   the event, or one occurrence of the series (its own fields when a client changed it)
#   PATCH  /app/api/events/<cal>/<file>[?recurrence_id=]   {title, start, end, all_day, location, description, repeat, etag}: a key left out is kept
#                                                  (a start given alone moves the end with it); with recurrence_id the one occurrence changes
#                                                  (a RECURRENCE-ID override), else the series; etag given and stale: 409
#   DELETE /app/api/events/<cal>/<file>[?recurrence_id=]   the event (a whole series), or one occurrence (an EXDATE on the master)
#   GET    /app/api/settings                       { timezone, week_start, mail_links: { enabled, auto_propose } | null, ai }
#   PUT    /app/api/settings {mail_links}          the same, after the switch (auto_propose is agreed to on the page, where the notice is)
#   GET    /app/api/suggestions                    { items: [ { token, title, when, where, kind, why, confidence, sender, subject, dated } ], total }
#   POST   /app/api/suggestions/<token>/save       201 the event made in the first calendar (or `calendar`, a slug);  POST .../dismiss  { ok }
#   POST   /app/api/imports                        the import (above) for the API's calendar-import: a multipart part `file` with the fields
#                                                  `calendar` and `replace`, or the file as the body with ?name=&calendar=&replace= -- 200 the
#                                                  row, done at once (a small file), 202 the row, queued (a big one); 400 not a calendar, too big
#   GET    /app/api/imports[?limit=]               { items: [ row ], total }: the account's imports, newest first (calendar-imports)
#   GET    /app/api/imports/<id>                   one row (calendar-import-status): { import_id, state, file, size, target, replace, asked_at,
#                                                  started_at, ended_at, progress: { done, total } | null, added, replaced, skipped, failed, events,
#                                                  calendars: [ { slug, name, made, added, ... } ], errors, error (failed), summary }
# Times are shown and typed in features.calendar.timezone (default: the machine's zone); a new
# event is written with that TZID, an edited one keeps the zone it had. A recurring event is
# shown on each of its days (Hearth::Calendar::RRule: the common rules; a rule it does not expand
# shows the first day, marked); every occurrence but the first opens with the choice above, the
# first (and a series opened any other way) is the series itself.

has config_ttl => 60;       # a changed timezone or listen is seen within a minute
sub fcfg ($self) { return $self->feature('calendar') }
# the biggest file an import takes (features.calendar.import_max_mb, 50), in bytes; nginx's client_max_body_size on the site matches
sub import_max_bytes ($self) { return Hearth::Calendar::Import::max_mb($self->fcfg) * Hearth::Calendar::Import::MB }
sub imports ($self) { return $self->store_for('calendar_imports', 'Hearth::Calendar::Imports') }
sub requests ($self) { return $self->store_for('requests', 'Hearth::Fleet::Requests') }
sub tz ($self) { my $tz = $self->fcfg->{timezone}; return valid_timezone($tz) ? $tz : system_timezone() }
sub week_start ($self) { return lc($self->fcfg->{week_start} // 'monday') eq 'sunday' ? 6 : 0 }    # 0 = Monday, 6 = Sunday
sub radicale ($self) { return ($self->fcfg->{listen} // 'http://127.0.0.1:5232') =~ s{/+$}{}r }
sub dav ($self, @set) {
    if (@set) { $self->{dav} = $set[0]; $self->{dav_pinned} = 1; return $self }
    return $self->{dav} if $self->{dav} && ($self->{dav_pinned} || $self->{dav}->base eq $self->radicale);
    return $self->{dav} = Hearth::Calendar::DAV->new(base => $self->radicale);
}

# The calendar's AI: a Hearth::Calendar::AI on Hearth::AI::Client (the fleet's AI service, docs/ai.md). Built from the
# config when first asked and kept for config_ttl; a test sets one with ->ai($obj). No client module, or no fleet.ai: not configured.
sub ai_config ($self) { my $a = $self->fcfg->{ai}; return ref $a eq 'HASH' ? $a : {} }
sub ai_enabled ($self) { my $v = $self->ai_config->{enabled}; return (defined $v && $v && "$v" !~ /^(?:false|no|off|0)$/i) ? 1 : 0 }
sub ai ($self, @set) {
    if (@set) { $self->{ai} = $set[0]; $self->{ai_pinned} = 1; return $self }
    return $self->{ai} if $self->{ai} && ($self->{ai_pinned} || ($self->{ai_at} // 0) > time - 60);
    my $c = $self->ai_config;
    my $client = eval { require Hearth::AI::Client; Hearth::AI::Client->new(cfg => $self->hearth) };
    $self->{ai_at} = time;
    return $self->{ai} = Hearth::Calendar::AI->new(client => $client, log => $self->log,
        (map { defined $c->{$_} && $c->{$_} =~ /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/ ? ($_ => $c->{$_}) : () } qw(model research_model)));
}
sub consent ($self) { return $self->store_for('calendar_ai', 'Hearth::Calendar::AI::Consent') }
# guests and invitations (docs/calendar.md "Guests and invitations"): the store, and the way to the mail server as the person
sub invites ($self) { return $self->store_for('calendar_invites', 'Hearth::Calendar::Invites') }
sub post ($self, @set) {
    if (@set) { $self->{post} = $set[0]; $self->{post_pinned} = 1; return $self }
    return $self->{post} if $self->{post} && ($self->{post_pinned} || ($self->{post_at} // 0) > time - 60);
    require Hearth::Calendar::Post;
    $self->{post_at} = time;
    my $app = $self;
    return $self->{post} = Hearth::Calendar::Post->new(cfg => $self->hearth, identity => $self->identity, overview => sub {
        require Hearth::Fleet::Store; require Hearth::Fleet::Overview;
        my $dbh = $app->identity->dbh;
        return Hearth::Fleet::Overview::load(store => ($dbh ? Hearth::Fleet::Store->new(dbh => $dbh) : undef));
    });
}

my @PALETTE = ('#2F6DB5', '#2E8B57', '#C0392B', '#8E44AD', '#D35400', '#16A085', '#7F8C8D', '#B7950B');
my @MONTHS = qw(January February March April May June July August September October November December);
my @DAYS = qw(Monday Tuesday Wednesday Thursday Friday Saturday Sunday);

sub startup ($self) {
    $self->hearth_startup(__PACKAGE__);
    $self->max_request_size(0);      # an import's upload may be big: nginx's client_max_body_size on the site (features.calendar.import_max_mb) is the cap, not Mojolicious' 16 MB
    # who: nginx asked the login service and set this header from the answer (the client's own copy is overwritten)
    $self->helper(current => sub ($c) {
        return $c->stash->{current} if exists $c->stash->{current};
        my $h = $c->req->headers;
        my $email = lc($h->header('X-Hearth-Email') // '');
        return $c->stash->{current} = $email =~ /^[^\s\/@]+@[^\s\/@]+$/ ? { email => $email, account_id => $h->header('X-Hearth-Account'), roles => $h->header('X-Hearth-Roles') // '' } : undef;
    });
    $self->helper(month_name => sub ($c, $m) { return $MONTHS[ $m - 1 ] });
    $self->helper(day_name => sub ($c, $wd) { return $DAYS[$wd] });
    $self->helper(ymd => sub ($c, @d) { return sprintf('%04d-%02d-%02d', @d[0 .. 2]) });
    $self->helper(event_url => sub ($c, $e, %q) {   # ?r=<key> names one occurrence of a series (not its first); back= where Cancel returns
        my @q = (($e->{rid} ? "r=$e->{rid}" : ()), (defined $q{back} ? 'back=' . Mojo::Util::url_escape($q{back}) : ()));
        return '/app/e/' . Mojo::Util::url_escape($e->{cal}{slug}) . '/' . Mojo::Util::url_escape($e->{file}) . (@q ? '?' . join('&', @q) : '');
    });
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    my $me = $r->under('/app')->to('main#signed_in');
    $me->get('/')->to('main#month');
    $me->get('/week/:date' => [date => qr/\d{4}-\d\d-\d\d/])->to('main#week');
    $me->get('/day/:date' => [date => qr/\d{4}-\d\d-\d\d/])->to('main#day');
    $me->get('/new')->to('main#new_form');
    $me->get('/e/#cal/#file')->to('main#edit');
    my $tok = [ token => qr/[0-9a-f]{64}/ ];
    $me->get('/m/:token' => $tok)->to('main#mail_link');
    $me->get('/suggestions')->to('main#suggestions');
    $me->get('/settings')->to('main#settings');
    $me->get('/import')->to('main#import_form');
    $me->get('/import/:id' => [ id => qr/\d+/ ])->to('main#import_status');
    my $act = $me->under('/')->to('main#same_origin');
    $act->post('/import')->to('main#do_import');
    $act->post('/new')->to('main#create');
    $act->post('/e/#cal/#file')->to('main#save');
    $act->post('/e/#cal/#file/delete')->to('main#remove');
    $act->post('/calendars/new')->to('main#mkcalendar');
    $act->post('/ai/consent')->to('main#ai_consent');
    $act->post('/ai/propose')->to('main#ai_propose');
    $act->post('/ai/research')->to('main#ai_research');
    $act->post('/ai/relate')->to('main#ai_relate');
    $act->post('/m/:token/propose' => $tok)->to('main#mail_propose');
    $act->post('/suggestions/:token/save' => $tok)->to('main#suggestion_save');
    $act->post('/suggestions/:token/dismiss' => $tok)->to('main#suggestion_dismiss');
    $act->post('/settings')->to('main#settings_save');
    # the JSON family under /app/api/ (the API's calendar abilities relay here; a script of one's own may call it with a token)
    $me->get('/api/calendars')->to('main#api_calendars');
    $me->get('/api/events')->to('main#api_events');
    $me->get('/api/events/#cal/#file')->to('main#api_event');
    $me->get('/api/settings')->to('main#api_settings');
    $me->get('/api/suggestions')->to('main#api_suggestions');
    $me->get('/api/imports')->to('main#api_imports');
    $me->get('/api/imports/:id' => [ id => qr/\d+/ ])->to('main#api_import_status');
    $act->post('/api/imports')->to('main#api_import');
    $act->post('/api/calendars')->to('main#api_mkcalendar');
    $act->post('/api/events')->to('main#api_create');
    $act->patch('/api/events/#cal/#file')->to('main#api_update');
    $act->delete('/api/events/#cal/#file')->to('main#api_remove');
    $act->put('/api/settings')->to('main#api_settings_set');
    $act->post('/api/suggestions/:token/save' => $tok)->to('main#api_suggestion_save');
    $act->post('/api/suggestions/:token/dismiss' => $tok)->to('main#api_suggestion_dismiss');
    # a calendar renamed, recoloured, deleted; guests and invitations (docs/calendar.md "Guests and invitations")
    $act->patch('/api/calendars/#cal')->to('main#api_calendar_change');
    $act->delete('/api/calendars/#cal')->to('main#api_calendar_remove');
    $act->post('/api/events/#cal/#file/invite')->to('main#api_invite_resend');
    $act->post('/api/events/#cal/#file/attendee-status')->to('main#api_attendee_status');
    $me->get('/api/invitations')->to('main#api_invitations');
    $act->post('/api/invitations/:id/answer' => [ id => qr/\d+/ ])->to('main#api_invitation_answer');
    # the same on the pages
    $me->get('/calendars')->to('main#calendars_page');
    $act->post('/calendars/#cal/edit')->to('main#calendar_edit');
    $act->post('/calendars/#cal/delete')->to('main#calendar_delete');
    $act->post('/e/#cal/#file/answer')->to('main#event_answer');
    $act->post('/e/#cal/#file/invite')->to('main#event_invite_resend');
    $act->post('/invitations/:id/answer' => [ id => qr/\d+/ ])->to('main#invitation_answer');
    # the links by job state, with the daemon's own counters at /metrics (Hearth::App::Metrics appends this)
    $self->{hearth_metrics}{extra} = sub {
        my $store = eval { $self->store_for('calendar_links', 'Hearth::Calendar::MailLinks') } or return '';
        my $n = eval { $store->tables_ok ? $store->counts : undef } or return '';
        return join('', "# HELP hearth_calendar_mail_links Unexpired mail links by arrival-runner state (waiting, running, done, skipped, failed).\n", "# TYPE hearth_calendar_mail_links gauge\n",
                    map { sprintf("hearth_calendar_mail_links{app=\"calendar\",job_state=\"%s\"} %d\n", $_, $n->{$_} // 0) } qw(waiting running done skipped failed));
    };
}

package Hearth::Calendar::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;
use Mojo::Util ();
use Hearth;
use Hearth::Calendar::RRule;
use Hearth::Calendar::ICal qw(parse_vobject parse_props escape unescape parse_dt fmt_dt dt_line parse_duration fold
                              days_from_ymd ymd_from_days weekday days_in_month local_epoch epoch_local valid_timezone wall_add wall_key);
use Hearth::Util qw(random_token errmsg);
use Hearth::Calendar::Invite qw(alarms_of alarm_lines parse_alarms attendees_of organizer_of parse_attendees attendee_line organizer_line
                                itip_request itip_cancel components_of drop_components valid_email);
use Digest::SHA ();
use Scalar::Util ();
use Time::Local ();

sub healthz ($c) {
    $c->res->headers->cache_control('no-store');
    my $ok = $c->app->dav->ping;
    return $c->render(json => { ok => \1, hearthd => $Hearth::VERSION, radicale => ($ok ? 'ok' : 'error') });
}
sub me ($c) { return $c->current->{email} }
sub tz ($c) { return $c->app->tz }
sub _trim ($s) { $s //= ''; $s =~ s/\r\n?/\n/g; $s =~ s/^\s+|\s+$//g; return $s }
sub _clean ($e) { $e = "$e"; $e =~ s/\s+/ /g; $e =~ s/\s*at \S+ line \d+\.?\s*$//; return $e }

# ---- what the account has ------------------------------------------------------------------
# the calendars, each with a colour: the client's (calendar-color) or one of ours, by position
sub cals ($c) {
    return $c->stash->{cals} if $c->stash->{cals};
    my $l = $c->app->dav->calendars($c->me);
    for my $i (0 .. $#$l) { $l->[$i]{color} //= $PALETTE[ $i % @PALETTE ]; $l->[$i]{own_color} = $l->[$i]{color} ne $PALETTE[ $i % @PALETTE ] ? 1 : 0 }
    return $c->stash->{cals} = $l;
}
sub _cal ($c, $slug) { my ($cal) = grep { $_->{slug} eq $slug } @{ $c->cals }; return $cal }
# which calendars the page shows: all, unless the checkbox form (f=1) named some
sub shown ($c) {
    my $cals = $c->cals;
    return ($cals, {}) unless $c->param('f');
    my %on = map { $_ => 1 } @{ $c->every_param('show') };
    return ([ grep { $on{ $_->{slug} } } @$cals ], { map { $_->{slug} => 1 } grep { !$on{ $_->{slug} } } @$cals });
}
sub _qs ($c) {                    # the filter, carried from page to page
    return '' unless $c->param('f');
    return join '', '&f=1', map { '&show=' . Mojo::Util::url_escape($_) } @{ $c->every_param('show') };
}
sub today ($c) { return epoch_local($c->tz, time) }

# ---- the events of a range of days ----------------------------------------------------------
# every occurrence of every shown calendar that touches the days from..to (day numbers), one
# entry per day it covers, in the account's zone; a calendar that will not answer costs the page
# that calendar and a line saying so
sub entries ($c, $cals, $from_days, $to_days) {
    my $tz = $c->tz;
    my ($from, $to) = (local_epoch($tz, ymd_from_days($from_days - 1)), local_epoch($tz, ymd_from_days($to_days + 2)));
    my $stamp = sub ($e) { my @t = gmtime $e; sprintf('%04d%02d%02dT%02d%02d%02dZ', $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]) };
    my (@out, @errors);
    for my $cal (@$cals) {
        my $items = eval { $c->app->dav->events($c->me, $cal->{href}, $stamp->($from), $stamp->($to)) };
        if (!$items) { push @errors, "$cal->{name}: " . _clean($@ || 'no answer'); next }
        push @out, $c->entries_of($cal, $_, $from_days, $to_days) for @$items;
    }
    @out = sort { $a->{day} <=> $b->{day} || $b->{allday} <=> $a->{allday} || $a->{sort} cmp $b->{sort} || lc $a->{title} cmp lc $b->{title} } @out;
    return (\@out, \@errors);
}
sub _wall ($dt) { return $dt->{time} ? [ @{ $dt->{date} }, @{ $dt->{time} } ] : [ @{ $dt->{date} } ] }
sub _zone_of ($dt, $tz) { return $dt->{utc} ? 'UTC' : valid_timezone($dt->{tzid}) ? $dt->{tzid} : $tz }      # floating or an unknown zone: the account's
# a date-time as the wall clock of another one's zone (RECURRENCE-ID or DTEND in UTC against a TZID start)
sub _in_domain ($dt, $ref, $tz) {
    return _wall($dt) unless $dt->{time} && $ref->{time};
    my ($zd, $zr) = (_zone_of($dt, $tz), _zone_of($ref, $tz));
    return _wall($dt) if $zd eq $zr;
    return epoch_local($zr, local_epoch($zd, @{ $dt->{date} }, @{ $dt->{time} }));
}
# how long an event lasts, in wall-clock seconds of its own zone: DTEND, DURATION, else a day or nothing
sub _duration ($ev, $tz) {
    my ($p, $start) = ($ev->{props}, $ev->{start});
    if (my $e = $p->{DTEND} && parse_dt($p->{DTEND}[0]{value}, $p->{DTEND}[0]{params})) {
        my ($ws, $we) = (_wall($start), _in_domain($e, $start, $tz));
        my $secs = (days_from_ymd(@$we[0 .. 2]) - days_from_ymd(@$ws[0 .. 2])) * 86400 + (($we->[3] // 0) * 3600 + ($we->[4] // 0) * 60 + ($we->[5] // 0)) - (($ws->[3] // 0) * 3600 + ($ws->[4] // 0) * 60 + ($ws->[5] // 0));
        return $secs > 0 ? $secs : 0;
    }
    if (defined(my $d = parse_duration($p->{DURATION}[0]{value}))) { return $d > 0 ? $d : 0 }
    return $start->{time} ? 0 : 86400;
}
# an override's RECURRENCE-ID as the key the views use for the occurrence it replaces: the master's wall clock
# (20260113T100000, 20260113 for whole days) -- the same key ?r= carries, and what a RECURRENCE-ID this page writes says
sub _rid_key ($ov, $master, $tz) {
    my $d = parse_dt($ov->{props}{'RECURRENCE-ID'}[0]{value}, $ov->{props}{'RECURRENCE-ID'}[0]{params}) or return undef;
    return wall_key(@{ $master && $master->{start} ? _in_domain($d, $master->{start}, $tz) : _wall($d) });
}
# the EXDATEs and the UNTIL of a master, in its own wall clock, as the expander takes them
sub _rule_bounds ($m, $tz) {
    my @ex;
    for my $x (@{ $m->{props}{EXDATE} // [] }) { for my $val (split /,/, $x->{value}) { my $d = parse_dt($val, $x->{params}); push @ex, _in_domain($d, $m->{start}, $tz) if $d } }
    my ($until) = (_rrule($m) // '') =~ /UNTIL=(\d{8}T\d{6}Z)/ ? (parse_dt($1)) : ();
    return (exdates => \@ex, ($until ? (until => _in_domain($until, $m->{start}, $tz)) : ()));
}
# one stored item (a VCALENDAR: the event, or a series with the instances a client changed) -> its entries in the range
sub entries_of ($c, $cal, $item, $from_days, $to_days) {
    my $tz = $c->tz;
    my $v = parse_vobject($item->{ics});
    my @ev = map { my $p = parse_props($_->{lines}); { props => $p, lines => $_->{lines}, start => parse_dt($p->{DTSTART}[0]{value}, $p->{DTSTART}[0]{params}) } }
             grep { $_->{tag} eq 'VEVENT' } @{ $v->{items} };
    @ev = grep { $_->{start} } @ev or return ();
    my ($file) = $item->{href} =~ m{([^/]+)/?$};
    my %base = (cal => $cal, href => $item->{href}, file => Hearth::Calendar::DAV::unesc($file // ''), etag => $item->{etag});
    my @masters = grep { !$_->{props}{'RECURRENCE-ID'} } @ev;
    my @overrides = grep { $_->{props}{'RECURRENCE-ID'} } @ev;
    # an instance a client (or this page) changed stands on its own, keyed by the occurrence it replaces; the series' own steps aside
    $_->{rid} = _rid_key($_, $masters[0], $tz) for @overrides;
    my %skip = map { defined $_->{rid} ? ($_->{rid} => 1) : () } @overrides;
    my @out;
    for my $m (@masters) {
        my $dur = _duration($m, $tz);
        my $first = wall_key(@{ _wall($m->{start}) });
        my (@occ, %flags);
        if (my $rr = _rrule($m)) {
            $flags{recurring} = 1;
            my $r = Hearth::Calendar::RRule::expand(start => _wall($m->{start}), rrule => $rr, _rule_bounds($m, $tz), from => [ ymd_from_days($from_days - 1) ], to => [ ymd_from_days($to_days + 1) ]);
            $flags{partial} = $r->{partial};
            @occ = grep { !$skip{ wall_key(@$_) } } @{ $r->{occurrences} };
        }
        else { @occ = (_wall($m->{start})) }
        # every occurrence but the first links to itself (?r=<key>); the first is the series
        # okey: the occurrence's key whatever it is (the first one's too: what calendar-update and calendar-delete take for one occurrence)
        push @out, $c->place(\%base, $m, $_, $dur, $from_days, $to_days, %flags, (wall_key(@$_) ne $first ? (rid => wall_key(@$_)) : ()), ($flags{recurring} ? (okey => wall_key(@$_)) : ())) for @occ;
    }
    push @out, $c->place(\%base, $_, _wall($_->{start}), _duration($_, $tz), $from_days, $to_days, recurring => 1, instance => 1, (defined $_->{rid} ? (rid => $_->{rid}, okey => $_->{rid}) : ())) for @overrides;
    return @out;
}
# one occurrence -> an entry for each day it covers within the range, times in the account's zone
sub place ($c, $base, $ev, $wall, $dur, $from_days, $to_days, %flags) {
    my $tz = $c->tz;
    my $allday = @$wall == 3 ? 1 : 0;
    my ($s, $e);
    if ($allday) { $s = [ @$wall ]; $e = [ ymd_from_days(days_from_ymd(@$wall) + int($dur / 86400)) ] }
    else {
        my $z = _zone_of($ev->{start}, $tz);
        $s = epoch_local($tz, local_epoch($z, @$wall));
        $e = epoch_local($tz, local_epoch($z, @{ wall_add($wall, $dur) }));
    }
    my ($sd, $ed) = (days_from_ymd(@$s[0 .. 2]), days_from_ymd(@$e[0 .. 2]));
    # the last day covered: a whole-day end is exclusive, and an end at midnight belongs to the day before
    my $last = $allday ? $ed - 1 : ($ed > $sd && !($e->[3] || $e->[4] || $e->[5])) ? $ed - 1 : $ed;
    $last = $sd if $last < $sd;
    my $p = $ev->{props};
    my $title = _trim(unescape($p->{SUMMARY}[0]{value}));
    my ($lo, $hi) = ($sd > $from_days ? $sd : $from_days, $last < $to_days ? $last : $to_days);
    my %people = (alarms => alarms_of($ev->{lines}), guests => attendees_of($p), organizer => organizer_of($p));
    return map { {
        %people,
        %$base, %flags, day => $_, allday => $allday, start => $s, end => $e, cont => ($_ > $sd ? 1 : 0), last => ($_ == $last ? 1 : 0), days => $last - $sd + 1, nth => $_ - $sd + 1,
        time => ($allday ? undef : sprintf('%02d:%02d', @$s[3, 4])), end_time => ($allday ? undef : sprintf('%02d:%02d', @$e[3, 4])), sort => ($allday ? '0' : sprintf('1%02d%02d', @$s[3, 4])),
        title => (length $title ? $title : '(no title)'), location => _trim(unescape($p->{LOCATION}[0]{value})), description => _trim(unescape($p->{DESCRIPTION}[0]{value})), uid => ($p->{UID}[0]{value} // ''),
    } } $lo .. $hi;
}
# ---- the pages ------------------------------------------------------------------------------------
sub _month_param ($c) {
    my $t = $c->today;
    my ($y, $m) = ($c->param('m') // '') =~ /^(\d{4})-(\d\d)$/ && $2 >= 1 && $2 <= 12 ? ($1 + 0, $2 + 0) : @$t[0, 1];
    return ($y, $m);
}
sub _common ($c) { $c->stash(notice => $c->flash('notice'), error => $c->flash('error'), tz => $c->tz, qs => $c->_qs, today => $c->today, ai_on => $c->app->ai_enabled, ai => undef, sugg_n => scalar($c->_sugg_count), inv_n => scalar($c->_inv_count)) }
# the invitations waiting for an answer (the side link's count); undef when the table is not there
sub _inv_count ($c) { my $s = $c->_invites or return undef; my $id = $c->my_id // return undef; return eval { $s->inbox_count($id) } }
sub _no_calendar ($c) {
    $c->_common;
    $c->stash(suggest => 'Calendar');
    return $c->render('nocal');
}
sub _page ($c, $code) {           # the calendars first: none yet is a page of its own, a Radicale that will not answer an error page
    my $cals = eval { $c->cals };
    return $c->_fail($@) unless $cals;
    return $c->_no_calendar unless @$cals;
    return $code->();
}
sub _fail ($c, $e) {
    $c->_common;
    $c->stash(error => 'The calendar server did not answer: ' . _clean($e), cals => [], tz => $c->tz);
    return $c->render('fail', status => 503);
}
sub month ($c) {
    return $c->_page(sub {
        my ($y, $m) = $c->_month_param;
        my ($shown, $hidden) = $c->shown;
        my $ws = $c->app->week_start;
        my $first = days_from_ymd($y, $m, 1);
        my $lead = (weekday($first) - $ws) % 7;
        my $start = $first - $lead;
        my $rows = int(($lead + days_in_month($y, $m) + 6) / 7);
        my $end = $start + $rows * 7 - 1;
        my ($entries, $errors) = $c->entries($shown, $start, $end);
        my %by; push @{ $by{ $_->{day} } }, $_ for @$entries;
        my $today = days_from_ymd(@{ $c->today }[0 .. 2]);
        my @grid = map { my $r = $_; [ map { my $d = $start + $r * 7 + $_; my @ymd = ymd_from_days($d);
            { day => $d, ymd => \@ymd, in_month => ($ymd[1] == $m ? 1 : 0), today => ($d == $today ? 1 : 0), entries => ($by{$d} // []) } } 0 .. 6 ] } 0 .. $rows - 1;
        my ($py, $pm) = $m == 1 ? ($y - 1, 12) : ($y, $m - 1);
        my ($ny, $nm) = $m == 12 ? ($y + 1, 1) : ($y, $m + 1);
        $c->_common;
        $c->stash(y => $y, m => $m, grid => \@grid, cals => $c->cals, hidden => $hidden, errors => $errors, day_names => [ map { $DAYS[ ($ws + $_) % 7 ] } 0 .. 6 ],
                  prev => sprintf('%04d-%02d', $py, $pm), next => sprintf('%04d-%02d', $ny, $nm), this => sprintf('%04d-%02d', $y, $m), view => 'month', total => scalar @$entries);
        return $c->render('month');
    });
}
sub _date_param ($c) {
    my ($y, $m, $d) = $c->param('date') =~ /^(\d{4})-(\d\d)-(\d\d)$/;
    return ($y + 0, $m + 0, $d + 0) if $m >= 1 && $m <= 12 && $d >= 1 && $d <= days_in_month($y, $m);
    return ();
}
sub week ($c) {
    my @ymd = $c->_date_param or return $c->render(text => "No such day.\n", status => 404);
    return $c->_page(sub {
        my ($shown, $hidden) = $c->shown;
        my $ws = $c->app->week_start;
        my $dn = days_from_ymd(@ymd);
        my $start = $dn - ((weekday($dn) - $ws) % 7);
        my ($entries, $errors) = $c->entries($shown, $start, $start + 6);
        my %by; push @{ $by{ $_->{day} } }, $_ for @$entries;
        my $today = days_from_ymd(@{ $c->today }[0 .. 2]);
        my @days = map { my $d = $start + $_; my @w = ymd_from_days($d); { day => $d, ymd => \@w, today => ($d == $today ? 1 : 0), entries => ($by{$d} // []), name => $DAYS[ weekday($d) ] } } 0 .. 6;
        $c->_common;
        $c->stash(days => \@days, cals => $c->cals, hidden => $hidden, errors => $errors, view => 'week', y => $days[0]{ymd}[0], m => $days[0]{ymd}[1],
                  prev => $c->ymd(ymd_from_days($start - 7)), next => $c->ymd(ymd_from_days($start + 7)), this => $c->ymd(@{ $days[0]{ymd} }), first => $days[0], last => $days[6]);
        return $c->render('week');
    });
}
sub day ($c) {
    my @ymd = $c->_date_param or return $c->render(text => "No such day.\n", status => 404);
    return $c->_page(sub {
        my ($shown, $hidden) = $c->shown;
        my $dn = days_from_ymd(@ymd);
        my ($entries, $errors) = $c->entries($shown, $dn, $dn);
        $c->_common;
        $c->stash(ymd => \@ymd, dn => $dn, name => $DAYS[ weekday($dn) ], entries => $entries, cals => $c->cals, hidden => $hidden, errors => $errors, view => 'day', y => $ymd[0], m => $ymd[1],
                  prev => $c->ymd(ymd_from_days($dn - 1)), next => $c->ymd(ymd_from_days($dn + 1)), is_today => (days_from_ymd(@{ $c->today }[0 .. 2]) == $dn ? 1 : 0));
        return $c->render('day');
    });
}

# ---- the form --------------------------------------------------------------------------------------
# the fields, cleaned and checked; dates as [y, m, d], times as [H, M]; error => why not
sub fields ($c) {
    my %f = $c->_validate((map { $_ => _trim($c->param($_)) } qw(cal title start_date start_time end_date end_time location notes repeat back invite)), allday => ($c->param('allday') ? 1 : 0));
    # the guests: the ones shown on the form and still ticked (guest=<address>), and the addresses typed into Invite -- only when the
    # form had the guests block (guests_shown) or something was typed; otherwise the event's guests stay as they are
    if ($c->param('guests_shown') || $f{invite} =~ /\S/) {
        my ($new, $err) = parse_attendees($f{invite});
        $f{error} //= $err if $err;
        my @keep = map { { email => $_ } } grep { defined } map { valid_email($_) } @{ $c->every_param('guest') };
        my %seen;
        $f{attendees} = $c->_drop_me([ grep { !$seen{ $_->{email} }++ } @keep, @{ $new // [] } ]);
    }
    # the reminder: none, minutes before, on the device or by mail; 'keep' leaves the event's own (several, or of a kind the form has no word for)
    my $rem = $c->param('reminder') // 'keep';
    if ($rem eq '' || $rem eq 'none') { $f{alarms} = [] }
    elsif ($rem =~ /^\d{1,5}$/) { my ($a, $err) = parse_alarms([ { minutes_before => $rem + 0, action => (($c->param('reminder_how') // '') eq 'email' ? 'email' : 'display') } ]); $f{error} //= $err if $err; $f{alarms} = $a }
    $f{notify} = 1;
    return %f;
}
# the same checks for fields from anywhere (a stored proposal's form as well as the posted one): all keys present, text trimmed
sub _validate ($c, %f) {
    $f{title} =~ s/\s+/ /g;
    $f{location} =~ s/\s+/ /g;
    $f{repeat} = 'none' unless $f{repeat} =~ /^(none|daily|weekly|monthly|yearly|keep)$/;
    $f{back} = '' unless $f{back} =~ m{^/app/[^\s]*$};
    my $date = sub ($s) { my ($y, $m, $d) = $s =~ /^(\d{4})-(\d\d)-(\d\d)$/ or return undef; return $m >= 1 && $m <= 12 && $d >= 1 && $d <= days_in_month($y, $m) ? [ $y + 0, $m + 0, $d + 0 ] : undef };
    my $time = sub ($s) { my ($h, $m) = $s =~ /^(\d\d?):(\d\d)$/ or return undef; return $h <= 23 && $m <= 59 ? [ $h + 0, $m + 0 ] : undef };
    $f{start} = $date->($f{start_date});
    $f{end} = length $f{end_date} ? $date->($f{end_date}) : $f{start};
    $f{stime} = length $f{start_time} ? $time->($f{start_time}) : undef;
    $f{etime} = length $f{end_time} ? $time->($f{end_time}) : undef;
    $f{error} = !length $f{title} ? 'A title is needed.'
              : length $f{title} > 200 ? 'The title is too long (200 characters at most).'
              : !$f{start} ? 'The start date is not a date (YYYY-MM-DD).'
              : !$f{end} ? 'The end date is not a date (YYYY-MM-DD).'
              : !$f{allday} && (!$f{stime} || !$f{etime}) ? 'A start time and an end time are needed (HH:MM), or tick "all day".'
              : length $f{location} > 200 ? 'The location is too long (200 characters at most).'
              : length $f{notes} > 20000 ? 'The notes are too long (20000 characters at most).' : undef;
    unless ($f{error}) {
        my $cmp = wall_key(@{ $f{start} }, ($f{allday} ? () : (@{ $f{stime} }, 0))) cmp wall_key(@{ $f{end} }, ($f{allday} ? () : (@{ $f{etime} }, 0)));
        $f{error} = $f{allday} ? ($cmp > 0 ? 'The end is before the start.' : undef) : ($cmp >= 0 ? 'The end is not after the start.' : undef);
    }
    return %f;
}
sub _editor ($c, %s) {
    $c->_common;
    my $t = $c->today;
    $c->stash(is_new => 1, cal => undef, title => '', allday => 0, start_date => $c->ymd(@$t), start_time => '09:00', end_date => '', end_time => '10:00', location => '', notes => '',
              mail_token => undef, mail_link => undef, repeat => 'none', custom_rule => undef, etag => undef, file => undef, recurring => 0, instance => 0, excluded => 0, occ => undef, choice => undef, back => '/app/', conflict => undef, cals => $c->cals,
              guests => [], organizer => undef, is_organizer => 1, invite => '', reminder => '', reminder_how => 'display', reminder_note => undef, my_status => undef, %s);
    $c->stash(ai => $c->_ai_panel) if $c->stash('is_new') && $c->app->ai_enabled;
}
sub new_form ($c) {
    return $c->_page(sub {
        my ($y, $m, $d) = ($c->param('d') // '') =~ /^(\d{4})-(\d\d)-(\d\d)$/;
        my %s = defined $d && $m >= 1 && $m <= 12 && $d >= 1 && $d <= days_in_month($y, $m) ? (start_date => sprintf('%04d-%02d-%02d', $y, $m, $d), back => "/app/day/$y-$m-$d") : ();
        $s{back} = '/app/?m=' . $c->param('m') if ($c->param('m') // '') =~ /^\d{4}-\d\d$/;
        $c->_editor(%s, cal => ($c->_cal($c->param('cal') // '') // $c->cals->[0]));
        return $c->render('edit');
    });
}
# the typed start/end as date-times in a zone: the account's for a new event (and an edited one that was floating),
# the event's own when it had one, UTC when it was in UTC
sub _dts ($c, %f) {
    my $zone = $f{zone} // $c->tz;
    if ($f{allday}) {
        return ({ date => $f{start}, time => undef, tzid => undef, utc => 0 }, { date => [ ymd_from_days(days_from_ymd(@{ $f{end} }) + 1) ], time => undef, tzid => undef, utc => 0 });
    }
    my @w = (@{ $f{start} }, @{ $f{stime} }, 0);
    my @v = (@{ $f{end} }, @{ $f{etime} }, 0);
    if ($zone ne $c->tz) { @w = @{ epoch_local($zone, local_epoch($c->tz, @w)) }; @v = @{ epoch_local($zone, local_epoch($c->tz, @v)) } }
    return map { { date => [ @$_[0 .. 2] ], time => [ @$_[3 .. 5] ], tzid => ($zone eq 'UTC' ? undef : $zone), utc => ($zone eq 'UTC' ? 1 : 0) } } \@w, \@v;
}
sub _stamp () { my @t = gmtime; return sprintf('%04d%02d%02dT%02d%02d%02dZ', $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]) }
my %RULE = (daily => 'FREQ=DAILY', weekly => 'FREQ=WEEKLY', monthly => 'FREQ=MONTHLY', yearly => 'FREQ=YEARLY');
sub _text ($lines) { my $t = join '', map { fold($_) . "\r\n" } @$lines; return $t }
# the lines of one event's own properties, from the form
sub _prop_lines ($c, %f) {
    my ($s, $e) = $c->_dts(%f);
    return (dt_line('DTSTART', $s), dt_line('DTEND', $e), 'SUMMARY:' . escape($f{title}),
            (length $f{location} ? 'LOCATION:' . escape($f{location}) : ()), (length $f{notes} ? 'DESCRIPTION:' . escape($f{notes}) : ()),
            ($RULE{ $f{repeat} } ? "RRULE:$RULE{ $f{repeat} }" : ()));
}
# a new event as the account: PUT into the calendar (If-None-Match: *); ($r, $uid) on success, (undef, undef, 'why') when Radicale refuses
sub _put_new ($c, $cal, %f) {
    my $uid = random_token(32, 'hex');
    my $now = _stamp();
    my ($people, $alarms) = $c->_people(%f);
    my $ics = _text([ 'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Hearth//calendar//EN', 'BEGIN:VEVENT', "UID:$uid", "DTSTAMP:$now", "CREATED:$now", "LAST-MODIFIED:$now", 'SEQUENCE:0', $c->_prop_lines(%f), @$people, @$alarms, 'END:VEVENT', 'END:VCALENDAR' ]);
    my $r = eval { $c->app->dav->put($c->me, "$cal->{href}$uid.ics", $ics, create => 1) };
    return (undef, undef, 'The calendar server refused the event: ' . ($r ? 'that name is taken; try again' : _clean($@))) if !$r || $r->{stale};
    return ($r, $uid, undef);
}
# the guests' and the reminders' lines of an event written here: (\@props, \@valarm_lines).
#   attendees => [..] (undef: none written; the caller keeps what is there): the account as ORGANIZER and an ATTENDEE per guest -- a
#   guest's answer and name kept from old_guests by address unless the input gives them; an empty list writes nothing (no guests,
#   no organizer). alarms => [..] (undef: none written): the VALARMs, an alarm equal to one of old_alarms keeping its lines
sub _people ($c, %f) {
    my (@p, @a);
    if (ref $f{attendees} eq 'ARRAY' && @{ $f{attendees} }) {
        my %old = map { $_->{email} => $_ } @{ $f{old_guests} // [] };
        push @p, organizer_line($c->me, $c->_my_name);
        for my $g (@{ $f{attendees} }) {
            my $o = $old{ $g->{email} } // {};
            push @p, attendee_line({ email => $g->{email}, name => $g->{name} // $o->{name}, role => $g->{role} // $o->{role} // 'required', rsvp_status => $g->{rsvp_status} // $o->{rsvp_status} // 'needs-action' });
        }
    }
    @a = alarm_lines($f{alarms}, title => $f{title}, email => $c->me, keep => $f{old_alarms}) if ref $f{alarms} eq 'ARRAY';
    return (\@p, \@a);
}
# the account's display name, for the ORGANIZER line and the invitation's From (none: the address alone)
sub _my_name ($c) {
    return $c->stash->{my_name} if exists $c->stash->{my_name};
    my $a = eval { $c->app->identity->find($c->me) };
    my $n = ref $a eq 'HASH' ? $a->{display_name} : undef;
    return $c->stash->{my_name} = (defined $n && $n =~ /\S/) ? $n : undef;
}
sub create ($c) {
    return $c->_page(sub {
        my %f = $c->fields;
        my $cal = $c->_cal($f{cal});
        $f{error} //= 'Pick one of your calendars.' unless $cal;
        my $mail = $c->_mail_token;       # the form came from a mail link: the event made is remembered against it
        if ($f{error}) { $c->_editor(%f, cal => $cal, error => $f{error}, repeat => $f{repeat}, mail_token => $mail); return $c->render('edit', status => 400) }
        my ($r, $uid, $err) = $c->_put_new($cal, %f);
        if ($err) { $c->_editor(%f, cal => $cal, error => $err, mail_token => $mail); return $c->render('edit', status => 503) }
        $c->_mail_event($mail, $cal->{slug}, "$uid.ics", $uid) if $mail;
        my ($it) = $f{attendees} && @{ $f{attendees} } ? $c->_item($cal->{slug}, "$uid.ics") : ();
        my $n = $it ? $c->_notify(old => undef, new => $it) : undef;
        $c->flash(notice => 'Added "' . $f{title} . '".' . _notified_words($n));
        return $c->redirect_to(length $f{back} ? $f{back} : '/app/?m=' . sprintf('%04d-%02d', @{ $f{start} }[0, 1]));
    });
}
# the stored event behind /e/<cal>/<file>: the calendar, the item, its master VEVENT (the first, when a client
# wrote a series oddly) and its overrides -- the VEVENTs with a RECURRENCE-ID, each keyed as the views key them
sub _item ($c, $slug = $c->param('cal'), $file = $c->param('file')) {
    return (undef, 'No such event.') if $slug =~ /^\.|\// || $file =~ /^\.|\// || !length $slug || !length $file;
    my $cal = $c->_cal($slug) or return (undef, 'No such calendar.');
    my $href = $cal->{href} . Hearth::Calendar::DAV::esc($file);
    my $it = eval { $c->app->dav->get($c->me, $href) };
    return (undef, 'The calendar server did not answer: ' . _clean($@)) if $@;
    return (undef, 'No such event.') unless $it;
    my $v = parse_vobject($it->{ics});
    my @ev = map { my $p = parse_props($_->{lines}); { props => $p, lines => $_->{lines}, start => parse_dt($p->{DTSTART}[0]{value}, $p->{DTSTART}[0]{params}) } } grep { $_->{tag} eq 'VEVENT' } @{ $v->{items} };
    my ($master) = ((grep { !$_->{props}{'RECURRENCE-ID'} } @ev), @ev);
    return (undef, 'That is not an event.') unless $master;
    return (undef, 'That event has no start.') unless $master->{start};
    my @overrides = grep { $_ != $master && $_->{props}{'RECURRENCE-ID'} } @ev;
    $_->{rid} = _rid_key($_, $master, $c->tz) for @overrides;
    my @excluded = map { split /,/, $_->{value} } @{ $master->{props}{EXDATE} // [] };
    return ({ cal => $cal, file => $file, href => $href, etag => $it->{etag}, ics => $it->{ics}, v => $v, master => $master, overrides => \@overrides, instances => scalar @overrides, excluded => scalar @excluded }, undef);
}
# ?r=<key> (a form field on POST): one occurrence of the series, named by its original start as the views key it --
# 20260113T100000 in the master's own wall clock, 20260113 for whole days. It is one when a client (or this page)
# wrote an override for it, or when the rule puts an occurrence there; (undef, undef) when no r was given
sub _occurrence ($c, $it, $key = $c->param('r') // '') {
    return (undef, undef) unless length $key;
    my ($m, $tz) = ($it->{master}, $c->tz);
    my $dt = $key =~ ($m->{start}{time} ? qr/^\d{8}T\d{6}$/ : qr/^\d{8}$/) ? parse_dt($key) : undef;
    return (undef, 'No such occurrence of that event.') unless $dt;
    my ($ov) = grep { ($_->{rid} // '') eq $key } @{ $it->{overrides} };
    unless ($ov) {
        my $rr = _rrule($m);
        my $r = $rr ? Hearth::Calendar::RRule::expand(start => _wall($m->{start}), rrule => $rr, _rule_bounds($m, $tz), from => $dt->{date}, to => $dt->{date}) : { occurrences => [] };
        return (undef, 'No such occurrence of that event.') unless grep { wall_key(@$_) eq $key } @{ $r->{occurrences} };
    }
    # what a RECURRENCE-ID or an EXDATE for it says: the key, written as the master's DTSTART is (its TZID, Z, or a date)
    return ({ key => $key, wall => _wall($dt), rid => { date => $dt->{date}, time => $dt->{time}, tzid => $m->{start}{tzid}, utc => $m->{start}{utc} }, override => $ov }, undef);
}
# the choice above an occurrence's form -- "This event only" (its own fields) or "All events in the series" (the
# series' form, the choice still shown): the two links, and what the page is about when it is the one occurrence
sub _choice ($c, $it, $occ, $all, $back) {
    return () unless $occ;
    my $tz = $c->tz;
    my @w = @{ $occ->{wall} };
    my @l = @w > 3 ? @{ epoch_local($tz, local_epoch(_zone_of($it->{master}{start}, $tz), @w)) } : @w;   # the occurrence's own start, in the account's zone
    my $when = $DAYS[ weekday(days_from_ymd(@l[0 .. 2])) ] . " $l[2] " . $MONTHS[ $l[1] - 1 ] . " $l[0]" . (@w > 3 ? sprintf(', %02d:%02d', @l[3, 4]) : '');
    my $url = '/app/e/' . Mojo::Util::url_escape($it->{cal}{slug}) . '/' . Mojo::Util::url_escape($it->{file}) . '?r=' . $occ->{key} . '&back=' . Mojo::Util::url_escape($back // '');
    return (choice => { scope => ($all ? 'all' : 'one'), one => $url, all => "$url&scope=all", key => $occ->{key} },
            occ => ($all ? undef : { key => $occ->{key}, when => $when, changed => ($occ->{override} ? 1 : 0) }));
}
# the form filled from the stored event: times in the account's zone, the repeat select from the rule. For one
# occurrence ($occ): the override's own fields when a client wrote one, else the series' fields on that day
sub _fill ($c, $it, $occ = undef) {
    my ($m, $tz) = ($it->{master}, $c->tz);
    my $ev = $occ && $occ->{override} && $occ->{override}{start} ? $occ->{override} : $m;
    my ($p, $start) = ($ev->{props}, $ev->{start});
    my $wall = $occ && $ev == $m ? $occ->{wall} : _wall($start);
    my $dur = _duration($ev, $tz);
    my ($s, $e);
    if ($start->{time}) { my $z = _zone_of($start, $tz); $s = epoch_local($tz, local_epoch($z, @$wall)); $e = epoch_local($tz, local_epoch($z, @{ wall_add($wall, $dur) })) }
    else { $s = [ @$wall ]; $e = [ ymd_from_days(days_from_ymd(@$s) + ($dur >= 86400 ? int($dur / 86400) - 1 : 0)) ] }   # whole days: the last day, inclusive, for the form
    my $rr = _rrule($m);
    my ($repeat) = $rr ? (grep { $RULE{$_} eq ($rr =~ s/;INTERVAL=1$//r) } keys %RULE) : ('none');
    return (is_new => 0, cal => $it->{cal}, file => $it->{file}, etag => $it->{etag}, title => _trim(unescape($p->{SUMMARY}[0]{value})), allday => ($start->{time} ? 0 : 1),
            start_date => $c->ymd(@$s), end_date => $c->ymd(@$e), start_time => ($start->{time} ? sprintf('%02d:%02d', @$s[3, 4]) : '09:00'), end_time => ($start->{time} ? sprintf('%02d:%02d', @$e[3, 4]) : '10:00'),
            location => _trim(unescape($p->{LOCATION}[0]{value})), notes => _trim(unescape($p->{DESCRIPTION}[0]{value})),
            repeat => ($repeat // 'keep'), custom_rule => ($rr && !$repeat ? $rr : undef), recurring => ($rr ? 1 : 0), instance => $it->{instances}, excluded => $it->{excluded}, back => '/app/?m=' . sprintf('%04d-%02d', @$s[0, 1]),
            $c->_people_fill($m, $ev));
}
# the guests block and the reminder select of the form, from the stored event
my @REMINDERS = (0, 5, 10, 15, 30, 60, 120, 1440, 2880, 10080);
sub _people_fill ($c, $m, $ev) {
    my $guests = attendees_of($m->{props});
    my $org = organizer_of($m->{props});
    my $alarms = alarms_of($ev->{lines});
    my %on = map { $_ => 1 } @REMINDERS;
    my ($rem, $how, $note) = ('', 'display', undef);
    if (@$alarms == 1 && defined $alarms->[0]{minutes_before} && $on{ $alarms->[0]{minutes_before} } && $alarms->[0]{action} =~ /^(?:display|email)$/) { ($rem, $how) = ($alarms->[0]{minutes_before}, $alarms->[0]{action}) }
    elsif (@$alarms) { ($rem, $note) = ('keep', scalar(@$alarms) . ' reminder' . (@$alarms == 1 ? '' : 's') . ' set elsewhere') }
    my ($mine) = grep { $_->{email} eq lc $c->me } @$guests;
    return (guests => $guests, organizer => $org, is_organizer => $c->_mine($org, $guests), reminder => $rem, reminder_how => $how, reminder_note => $note, my_status => ($mine ? $mine->{rsvp_status} : undef));
}
sub edit ($c) {
    return $c->_page(sub {
        my ($it, $err) = $c->_item;
        return $c->render(text => "$err\n", status => ($err =~ /did not answer/ ? 503 : 404)) unless $it;
        my ($occ, $oerr) = $c->_occurrence($it);
        return $c->render(text => "$oerr\n", status => 404) if $oerr;
        my $all = $occ && ($c->param('scope') // '') eq 'all';        # the choice made: the series, with the choice still shown
        my %s = $c->_fill($it, $all ? undef : $occ);
        $s{back} = $c->param('back') if ($c->param('back') // '') =~ m{^/app/[^\s]*$};
        $c->_editor(%s, $c->_choice($it, $occ, $all, $s{back}));
        return $c->render('edit');
    });
}
# ---- writing back -----------------------------------------------------------------------------------
# the zone an event is written in: a whole day has none (the account's for the typing), UTC stays UTC, a known zone
# stays, anything else becomes the account's
sub _zone_for ($c, $start, $allday) { return $allday ? $c->tz : $start->{utc} ? 'UTC' : valid_timezone($start->{tzid}) ? $start->{tzid} : $c->tz }
sub _next_seq ($ev) { my $s = $ev->{props}{SEQUENCE}[0]{value} // 0; return $s =~ /^\d+$/ ? $s + 1 : 1 }
# a component's lines between BEGIN and END, less the properties named: its own properties, then its sub-components
# (alarms), kept apart so a property added behind them still comes first, as RFC 5545's grammar wants
sub _kept_lines ($lines, $drop) {
    my (@props, @subs, $depth);
    for my $l (@$lines[1 .. $#$lines - 1]) {
        if ($l =~ /^BEGIN:/i) { $depth++; push @subs, $l; next }
        if ($l =~ /^END:/i) { $depth--; push @subs, $l; next }
        if ($depth) { push @subs, $l; next }
        next if $l =~ /^([A-Za-z0-9-]+)[;:]/ && $drop->{ uc $1 };
        push @props, $l;
    }
    return (\@props, \@subs);
}
# the whole file back: VERSION/PRODID, the VCALENDAR's own lines, the VTIMEZONEs still referred to, the components given
sub _calendar_text ($it, @components) {
    my $v = $it->{v};
    my @lines = map { @$_ } @components;
    my %want = map { $_ => 1 } map { s/^"(.*)"$/$1/r } map { /;TZID=("[^"]*"|[^;:]+)/g } @lines;
    my @tz = map { @{ $_->{lines} } } grep { defined $_->{tzid} && $want{ $_->{tzid} } } @{ $v->{timezones} };
    my @head = grep { !/^(?:VERSION|PRODID):/i } @{ $v->{head} };
    return _text([ 'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:' . ($v->{props}{PRODID} // '-//Hearth//calendar//EN'), @head, @tz, @lines, 'END:VCALENDAR' ]);
}
# the stored VCALENDAR with the master's edited properties: everything else (alarms, attendees, the zones still
# referred to) stays as it was. The occurrences changed or deleted one by one (RECURRENCE-ID overrides, EXDATEs)
# are keyed on the series' own starts: they stay while the start and the rule do, and go when either changes --
# the series is whole again, as the form warns -- rather than hang on keys that no longer name an occurrence
sub _rewrite ($c, $it, %f) {
    my ($v, $m) = ($it->{v}, $it->{master});
    my $start = $m->{start};
    $f{zone} = $c->_zone_for($start, $f{allday});
    my ($new) = $c->_dts(%f);
    my $old_rule = (_rrule($m) // '') =~ s/;INTERVAL=1$//r;
    my $new_rule = $f{repeat} eq 'keep' ? $old_rule : ($RULE{ $f{repeat} } // '');
    my $whole = wall_key(@{ _wall($new) }) ne wall_key(@{ _wall($start) }) || $new_rule ne $old_rule;
    my %drop = map { $_ => 1 } qw(SUMMARY DTSTART DTEND DURATION LOCATION DESCRIPTION DTSTAMP LAST-MODIFIED SEQUENCE), ($f{repeat} eq 'keep' ? () : 'RRULE'), ($whole ? 'EXDATE' : ()),
                                (defined $f{attendees} ? qw(ATTENDEE ORGANIZER) : ());
    my ($props, $subs) = _kept_lines($m->{lines}, \%drop);
    my @subs = defined $f{alarms} ? drop_components($subs, 'VALARM') : @$subs;
    my ($people, $alarms) = $c->_people(%f, old_guests => attendees_of($m->{props}), old_alarms => [ components_of($m->{lines}, 'VALARM') ]);
    my $now = _stamp();
    my @event = ('BEGIN:VEVENT', "DTSTAMP:$now", "LAST-MODIFIED:$now", 'SEQUENCE:' . _next_seq($m), $c->_prop_lines(%f), @$people, @$props, @$alarms, @subs, 'END:VEVENT');
    my %gone = map { ("$_->{lines}" => 1) } $m, ($whole ? @{ $it->{overrides} } : ());
    # the occurrences changed one by one carry the guest list too (RFC 5546): a new list is theirs as well, each keeping its own answers
    my %ov = map { ("$_->{lines}" => $_) } @{ $it->{overrides} };
    my $lines_of = sub ($item) {
        my $o = $ov{"$item->{lines}"};
        return $item->{lines} unless $o && defined $f{attendees};
        my ($op, $os) = _kept_lines($o->{lines}, { ATTENDEE => 1, ORGANIZER => 1 });
        my ($pp) = $c->_people(attendees => $f{attendees}, old_guests => attendees_of($o->{props}));
        return [ 'BEGIN:VEVENT', @$op, @$pp, @$os, 'END:VEVENT' ];
    };
    return _calendar_text($it, \@event, map { $lines_of->($_) } grep { !$gone{"$_->{lines}"} } @{ $v->{items} }, @{ $v->{others} });
}
# the stored VCALENDAR with one occurrence changed: a VEVENT of the series' UID carrying RECURRENCE-ID (the
# occurrence's original start, written as the master's DTSTART is) and the form's fields, in place of the override
# that was there for it (whose alarms and the like it keeps); the master and the other overrides stay as they are
# (RFC 5545 3.8.4.4), so a phone reading the same file sees the same change
sub _override ($c, $it, $occ, %f) {
    my ($v, $m, $old) = ($it->{v}, $it->{master}, $occ->{override});
    $f{zone} = $c->_zone_for($m->{start}, $f{allday});
    my %drop = map { $_ => 1 } qw(UID RECURRENCE-ID SUMMARY DTSTART DTEND DURATION LOCATION DESCRIPTION DTSTAMP LAST-MODIFIED SEQUENCE RRULE RDATE EXDATE);
    my ($props, $subs) = $old ? _kept_lines($old->{lines}, \%drop) : ([], []);
    # a new override carries the series' organizer, guests and reminders, as a phone's does (an occurrence inherits nothing in RFC 5545)
    unless ($old) {
        my ($mp, $ms) = _kept_lines($m->{lines}, {});
        $props = [ grep { /^(?:ORGANIZER|ATTENDEE)[;:]/i } @$mp ];
        $subs = [ map { @$_ } components_of($m->{lines}, 'VALARM') ];
    }
    my @alarms;
    if (defined $f{alarms}) { @alarms = alarm_lines($f{alarms}, title => $f{title}, email => $c->me, keep => [ components_of([ 'BEGIN:X', @$subs, 'END:X' ], 'VALARM') ]); $subs = [ drop_components($subs, 'VALARM') ] }
    my $now = _stamp();
    my $seq = $m->{props}{SEQUENCE}[0]{value} // 0;
    my @event = ('BEGIN:VEVENT', 'UID:' . ($m->{props}{UID}[0]{value} // $it->{file} =~ s/\.ics$//r), dt_line('RECURRENCE-ID', $occ->{rid}), "DTSTAMP:$now", ($old ? () : ("CREATED:$now")), "LAST-MODIFIED:$now",
                 'SEQUENCE:' . ($old ? _next_seq($old) : ($seq =~ /^\d+$/ ? $seq : 0)), $c->_prop_lines(%f, repeat => 'none'), @$props, @alarms, @$subs, 'END:VEVENT');
    my %gone = $old ? ("$old->{lines}" => 1) : ();
    return _calendar_text($it, (map { $_->{lines} } grep { !$gone{"$_->{lines}"} } @{ $v->{items} }), \@event, map { $_->{lines} } @{ $v->{others} });
}
# the stored VCALENDAR with one occurrence taken out: an EXDATE on the master (written as its DTSTART is) and the
# override for it, if any, gone; the master's stamps and SEQUENCE move as for any change to it
sub _exclude ($c, $it, $occ) {
    my ($v, $m, $old) = ($it->{v}, $it->{master}, $occ->{override});
    my ($props, $subs) = _kept_lines($m->{lines}, { map { $_ => 1 } qw(DTSTAMP LAST-MODIFIED SEQUENCE) });
    my $now = _stamp();
    my @event = ('BEGIN:VEVENT', "DTSTAMP:$now", "LAST-MODIFIED:$now", 'SEQUENCE:' . _next_seq($m), @$props, dt_line('EXDATE', $occ->{rid}), @$subs, 'END:VEVENT');
    my %gone = map { ("$_->{lines}" => 1) } $m, ($old // ());
    return _calendar_text($it, \@event, map { $_->{lines} } grep { !$gone{"$_->{lines}"} } @{ $v->{items} }, @{ $v->{others} });
}
sub save ($c) {
    return $c->_page(sub {
        my ($it, $err) = $c->_item;
        return $c->render(text => "$err\n", status => ($err =~ /did not answer/ ? 503 : 404)) unless $it;
        my ($occ, $oerr) = $c->_occurrence($it);
        return $c->render(text => "$oerr\n", status => 404) if $oerr;
        my $all = ($c->param('scope') // '') eq 'all';       # the series' form reached through the choice posts r along (for the choice); the write is the series'
        my $one = $all ? undef : $occ;
        my %f = $c->fields;
        my $etag = $c->param('etag') // '';
        my %keep = (mail_token => $c->_mail_token, cal => $it->{cal}, file => $it->{file}, etag => $etag, is_new => 0, recurring => ($it->{master}{props}{RRULE} ? 1 : 0), instance => $it->{instances}, excluded => $it->{excluded},
                    custom_rule => ($f{repeat} eq 'keep' ? _rrule($it->{master}) : undef), $c->_choice($it, $occ, $all, $f{back}));
        $f{error} //= $c->_guest_refusal($it, %f) if !$one;
        $f{attendees} = undef if $one;           # the guests are the series': an occurrence's form shows them, never changes them
        if ($f{error}) { $c->_editor(%f, %keep, error => $f{error}); return $c->render('edit', status => 400) }
        my $to = (!$one && length $f{cal} && $f{cal} ne $it->{cal}{slug}) ? $c->_cal($f{cal}) : undef;
        if ($to) {
            # another calendar picked: the event moves there with its changes
            my ($fresh, $err, $status) = length $etag && $etag eq $it->{etag} ? $c->_move($it, $to, $c->_rewrite($it, %f)) : (undef, 'This event was changed somewhere else after you opened it; open it again.', 409);
            if ($err) { $c->_editor(%f, %keep, error => $err); return $c->render('edit', status => $status) }
            my $n = $c->_notify(old => $it, new => $fresh, notify => $f{notify});
            $c->flash(notice => 'Saved "' . $f{title} . "\" in $to->{name}." . _notified_words($n));
            return $c->redirect_to(length $f{back} ? $f{back} : '/app/?m=' . sprintf('%04d-%02d', @{ $f{start} }[0, 1]));
        }
        my $r = length $etag ? eval { $c->app->dav->put($c->me, $it->{href}, ($one ? $c->_override($it, $one, %f) : $c->_rewrite($it, %f)), etag => $etag) } : { stale => 1 };
        if (!$r) { $c->_editor(%f, %keep, error => 'The calendar server refused the change: ' . _clean($@)); return $c->render('edit', status => 503) }
        if ($r->{stale}) {
            # changed on a phone or in another window since the form was opened: nothing is overwritten; what is saved now is shown
            $c->_editor(%f, %keep, etag => $it->{etag}, conflict => { $c->_fill($it, $one) }, error => 'This event was changed somewhere else after you opened it. Your entries are below, unsaved; the saved version is further down. Save again to keep yours.');
            return $c->render('edit', status => 409);
        }
        if (my $mail = $c->_mail_token) { $c->_mail_event($mail, $it->{cal}{slug}, $it->{file}, $it->{master}{props}{UID}[0]{value} // $it->{file} =~ s/\.ics$//r) }
        my ($fresh) = $c->_has_guests($it, %f) ? $c->_item($it->{cal}{slug}, $it->{file}) : ();
        my $n = $fresh ? $c->_notify(old => $it, new => $fresh) : undef;
        $c->flash(notice => 'Saved "' . $f{title} . '"' . ($one ? " for $keep{occ}{when} only" : '') . '.' . _notified_words($n));
        return $c->redirect_to(length $f{back} ? $f{back} : '/app/?m=' . sprintf('%04d-%02d', @{ $f{start} }[0, 1]));
    });
}
sub remove ($c) {
    return $c->_page(sub {
        my ($it, $err) = $c->_item;
        if (!$it && $err eq 'No such event.') { $c->flash(notice => 'That event was already gone.'); return $c->redirect_to('/app/') }
        return $c->render(text => "$err\n", status => ($err =~ /did not answer/ ? 503 : 404)) unless $it;
        my $etag = $c->param('etag') // '';
        my $back = ($c->param('back') // '') =~ m{^/app/[^\s]*$} ? $c->param('back') : '/app/';
        my $title = sub ($ev) { return _trim(unescape($ev->{props}{SUMMARY}[0]{value})) || '(no title)' };
        if (length($c->param('r') // '')) {
            # one occurrence of the series: the file stays, its master gets an EXDATE (the override for it goes) -- a PUT with If-Match
            my ($occ) = $c->_occurrence($it);
            if (!$occ) { $c->flash(notice => 'That occurrence was already gone.'); return $c->redirect_to($back) }
            my %ch = $c->_choice($it, $occ, 0, $back);
            my $r = length $etag ? eval { $c->app->dav->put($c->me, $it->{href}, $c->_exclude($it, $occ), etag => $etag) } : { stale => 1 };
            return $c->render(text => 'The calendar server refused: ' . _clean($@) . "\n", status => 503) unless $r;
            if ($r->{stale}) { $c->flash(error => 'This event was changed somewhere else after you opened it; look at it again before deleting it.'); return $c->redirect_to($ch{choice}{one}) }
            my ($fresh) = $c->_has_guests($it) ? $c->_item($it->{cal}{slug}, $it->{file}) : ();
            my $n = $fresh ? $c->_notify(old => $it, new => $fresh) : undef;
            $c->flash(notice => 'Removed "' . $title->($occ->{override} // $it->{master}) . "\" on $ch{occ}{when} from the series; the others stay." . _notified_words($n));
            return $c->redirect_to($back);
        }
        my $r = eval { $c->app->dav->delete($c->me, $it->{href}, (length $etag ? (etag => $etag) : ())) };
        return $c->render(text => 'The calendar server refused: ' . _clean($@) . "\n", status => 503) unless $r;
        if ($r->{stale}) { $c->flash(error => 'This event was changed somewhere else after you opened it; look at it again before deleting it.'); return $c->redirect_to('/app/e/' . Mojo::Util::url_escape($it->{cal}{slug}) . '/' . Mojo::Util::url_escape($it->{file}) . '?back=' . Mojo::Util::url_escape($back)) }
        my $n = $c->_notify(old => $it, new => undef, notify => ($c->param('notify') // 1) ? 1 : 0);
        $c->flash(notice => 'Deleted "' . $title->($it->{master}) . '"' . ($it->{master}{props}{RRULE} ? ', the whole series' : '') . '.' . _notified_words($n));
        return $c->redirect_to($back);
    });
}
# a calendar of the account's: MKCALENDAR as the account, the slug made from the name (a free one): { slug, href, exists }; dies when
# the calendar server does not answer. The page's form, POST /app/api/calendars and an invitation's first calendar use it.
sub _new_calendar ($c, $name) {
    my $slug = lc($name) =~ s/[^a-z0-9]+/-/gr =~ s/^-+|-+$//gr;
    $slug = substr($slug, 0, 60) || 'calendar';
    my %taken = map { $_->{slug} => 1 } @{ $c->cals };
    my $try = $slug; my $i = 1;
    $try = $slug . '-' . ++$i while $taken{$try};
    my $href = Hearth::Calendar::DAV::user_path($c->me) . Hearth::Calendar::DAV::esc($try) . '/';
    my $r = $c->app->dav->mkcalendar($c->me, $href, $name);
    delete $c->stash->{cals};
    return { slug => $try, href => $href, exists => ($r->{exists} ? 1 : 0) };
}
# an account with no calendar yet answering yes or maybe to an invitation (a phone that never opened the calendar): its first
# calendar, named "Calendar" as the page's "No calendar yet" form suggests; ($cal, undef) or (undef, 'why', $status)
sub _first_calendar ($c) {
    my $made = eval { $c->_new_calendar('Calendar') } or return (undef, 'The calendar server did not answer: ' . _clean($@), 503);
    my $cal = (eval { $c->_cal($made->{slug}) } // eval { $c->cals->[0] }) or return (undef, 'The calendar server made no calendar.', 503);
    return ($cal, undef);
}
# the first calendar: MKCALENDAR as the account, named after what was typed
sub mkcalendar ($c) {
    my $cals = eval { $c->cals };
    return $c->_fail($@) unless $cals;
    my $name = _trim($c->param('name'));
    $name =~ s/\s+/ /g;
    return $c->render(text => "A name of 1 to 100 characters is needed.\n", status => 400) unless length $name && length $name <= 100;
    my $r = eval { $c->_new_calendar($name) };
    return $c->_fail($@) unless $r;
    return $c->render(text => "A calendar by that name is there already.\n", status => 409) if $r->{exists};
    $c->flash(notice => "Made the calendar \"$name\". Your phone will see it too.");
    return $c->redirect_to('/app/');
}

# ---- the calendar's AI ------------------------------------------------------------------------------
# What the new-event form shows: nothing when the AI is off; a plain line when this server has no AI service or the
# database (the consent's) does not answer; the notice with Agree until the account agreed to today's words; else the box.
sub _ai_panel ($c) {
    my $ai = $c->app->ai;
    return { mode => 'unconfigured' } unless $ai->configured;
    my $id = $c->current->{account_id};
    return { mode => 'unavailable' } unless defined $id && $id =~ /^\d+$/;
    my $st = eval { $c->app->consent->state($id) } or return { mode => 'unavailable' };
    return { mode => 'ready' } if $st->{agreed};
    return { mode => 'consent', notice => Hearth::Calendar::AI::Consent::notice_body(), sha => Hearth::Calendar::AI::Consent::notice_sha256() };
}
sub _ai_fail ($c, $status, $msg, %more) { $c->res->headers->cache_control('no-store'); $c->render(json => { ok => \0, error => $msg, %more }, status => $status); return }
# the checks every AI call passes first: on, an account, a service, today's consent; returns ($ai, $account_id) or answers
sub _ai_ready ($c, $need_consent = 1) {
    return $c->_ai_fail(404, 'the calendar\'s AI is not turned on (features.calendar.ai.enabled)') unless $c->app->ai_enabled;
    my $id = $c->current->{account_id};
    return $c->_ai_fail(403, 'no account for this request') unless defined $id && $id =~ /^\d+$/;
    my $ai = $c->app->ai;
    return $c->_ai_fail(503, 'AI proposals are not set up on this server') unless $need_consent ? $ai->configured : 1;
    if ($need_consent) {
        my $st = eval { $c->app->consent->state($id) } or return $c->_ai_fail(503, 'the database did not answer; try again in a moment');
        return $c->_ai_fail(403, 'agree to the notice first', consent_required => \1) unless $st->{agreed};
    }
    return ($ai, $id);
}
sub ai_consent ($c) {
    my ($ai, $id) = $c->_ai_ready(0) or return;
    my $store = eval { $c->app->consent } or return $c->_ai_fail(503, 'the database did not answer; try again in a moment');
    my $withdraw = ($c->param('action') // '') eq 'withdraw';
    my $ok = eval { $withdraw ? $store->withdraw($id) : $store->record($id, $c->param('sha') // '') };
    return $c->_ai_fail(503, 'the database did not answer; try again in a moment') if $@;
    return $c->_ai_fail(400, 'the notice has changed: reload the page and read it again') unless $ok;
    my $back = ($c->param('back') // '') =~ m{^/app/[^\s]*$} ? $c->param('back') : undef;
    if (defined $back) { $c->flash(notice => $withdraw ? 'The AI is off for you: nothing more will be sent.' : 'You agreed to the notice. The box below is ready.'); return $c->redirect_to($back) }
    return $c->render(json => { ok => \1, agreed => ($withdraw ? \0 : \1) });
}
sub ai_propose ($c) {
    my ($ai, $id) = $c->_ai_ready or return;
    my $text = _trim($c->param('text'));
    return $c->_ai_fail(400, 'Paste some text first.') unless length $text;
    $c->render_later;
    $ai->propose_p(text => $text, zone => $c->tz, now => time, account_key => $id)->then(sub ($r) {
        return $c->_ai_fail(502, $r->{error}) unless $r->{ok};
        $c->res->headers->cache_control('no-store');
        $c->render(json => $c->_proposal_json($r->{proposal}, length $text));
    })->catch(sub ($e) { $c->_ai_fail(502, 'the AI service could not be reached') });
}
# a proposal as the page's JSON: the form's fields in the account's zone, and what the AI said about them
sub _proposal_json ($c, $p, $text_len = 0) {
    my $moved = (!$p->{all_day} && defined $p->{timezone} && $p->{timezone} ne $c->tz && $p->{start}) ? $p->{timezone} : undef;
    return { ok => \1, event => $p->{event}, why => $p->{why}, kind => $p->{kind}, confidence => $p->{confidence}, note => $p->{note},
             fields => Hearth::Calendar::AI::to_form($p, $c->tz), research => $p->{research}, truncated => ($text_len > 12000 ? \1 : \0),
             (defined $moved ? (converted_from => $moved) : ()) };
}
sub ai_research ($c) {
    my ($ai, $id) = $c->_ai_ready or return;
    my ($about, $query) = (_trim($c->param('about')), _trim($c->param('query')));
    return $c->_ai_fail(400, 'Say what to look into.') unless length $about || length $query;
    $c->render_later;
    $ai->research_p(text => _trim($c->param('text')), about => $about, query => $query, zone => $c->tz, now => time, account_key => $id)->then(sub ($r) {
        return $c->_ai_fail(502, $r->{error}) unless $r->{ok};
        $c->res->headers->cache_control('no-store');
        $c->render(json => { ok => \1, summary => $r->{summary}, facts => $r->{facts}, searches => $r->{searches} });
    })->catch(sub ($e) { $c->_ai_fail(502, 'the AI service could not be reached') });
}
# internal, for the search's Ask mode: the account's own events from a while back to a year ahead, the AI picks the ones
# related to the question by meaning; the answer is the events themselves (title, when, where, link), never an id of the model's own
sub ai_relate ($c) {
    my ($ai, $id) = $c->_ai_ready or return;
    my $json = eval { $c->req->json } // {};
    my $query = _trim($c->param('query') // (ref $json eq 'HASH' ? $json->{query} : undef));
    return $c->_ai_fail(400, 'Say what to look for.') unless length $query;
    my $cals = eval { $c->cals } or return $c->_ai_fail(503, 'The calendar server did not answer: ' . _clean($@));
    my $t = days_from_ymd(@{ $c->today }[0 .. 2]);
    my ($entries) = $c->entries($cals, $t - 90, $t + 400);
    my (@cand, %by, %seen);
    for my $e (sort { abs($a->{day} - $t) <=> abs($b->{day} - $t) || $a->{day} <=> $b->{day} } grep { !$_->{cont} } @$entries) {
        my $key = join "\0", $e->{cal}{slug}, $e->{file}, $e->{rid} // '', $e->{day};
        next if $seen{$key}++;
        my $n = @cand + 1;
        my $when = sprintf('%04d-%02d-%02d', ymd_from_days($e->{day})) . ($e->{allday} ? '' : " $e->{time}");
        push @cand, { id => $n, when => $when, title => $e->{title}, location => $e->{location} };
        $by{$n} = { title => $e->{title}, when => $when, location => $e->{location}, calendar => $e->{cal}{name}, url => $c->event_url($e) };
        last if @cand >= 300;
    }
    $c->render_later;
    $ai->relate_p(query => $query, candidates => \@cand, zone => $c->tz, now => time, account_key => $id)->then(sub ($r) {
        return $c->_ai_fail(502, $r->{error}) unless $r->{ok};
        $c->res->headers->cache_control('no-store');
        $c->render(json => { ok => \1, matches => [ map { { %{ $by{ $_->{id} } }, why => $_->{why} } } grep { $by{ $_->{id} } } @{ $r->{matches} } ], considered => scalar @cand });
    })->catch(sub ($e) { $c->_ai_fail(502, 'the AI service could not be reached') });
}


# ---- mail links (docs/calendar.md, "Mail links") ---------------------------------------------------------------
# The milter (Hearth::Mail::BlockLink) gives a message with a consenting recipient a row in calendar.mail_links and the line
# "Add this to your calendar: <calendar url>/app/m/<token>". The token is no credential: the page is for a signed-in visitor
# whose account is on the link, the row unexpired -- nginx sends a stranger to the login first (the same for a link prescanner),
# and anyone else is told the link is not valid. Nothing is saved until Save; the AI is asked only when the person presses the
# button (or, for an account that turned "propose automatically" on, by the runner, Hearth::Calendar::Runner).
sub mail_links ($c) { return $c->app->store_for('calendar_links', 'Hearth::Calendar::MailLinks') }
sub my_id ($c) { my $id = $c->current->{account_id}; return (defined $id && $id =~ /^\d+$/) ? $id + 0 : undef }
my $NOT_VALID = 'This link is not valid. It may have expired (links from mail last a few weeks), or it belongs to another account.';
# the link token a posted form carries (mail_link), when it is a live link of this account's; else undef
sub _mail_token ($c) {
    my $t = $c->param('mail_link') // '';
    return undef unless $t =~ /^[0-9a-f]{64}$/;
    my $id = $c->my_id // return undef;
    return eval { $c->mail_links->link_for($t, $id) } ? $t : undef;
}
sub _mail_event ($c, $token, $slug, $file, $uid) { eval { $c->mail_links->record_event($token, $c->my_id, $slug, $file, $uid) }; return }
# the count the sidebar shows (undef: no AI here, or the tables are not there)
sub _sugg_count ($c) {
    return undef unless $c->app->ai_enabled;
    my $id = $c->my_id // return undef;
    my $n = eval { $c->mail_links->suggestion_count($id) };
    return $n;
}
# a proposal (stored, or the plain guess) as the new-event form's fields; empty strings left out so the editor's own defaults stay
sub _mail_form ($c, $row) {
    my ($tz, $p) = ($c->tz, $row->{proposal});
    my $f = (ref $p eq 'HASH' && defined $p->{start}) ? Hearth::Calendar::AI::to_form($p, $tz)
          : Hearth::Calendar::AI::to_form({ %{ Hearth::Calendar::MailExtract::guess(subject => $row->{subject}, text => $row->{excerpt}, zone => $tz, now => time) }, timezone => $tz }, $tz);
    return map { $_ => $f->{$_} } grep { defined $f->{$_} && length $f->{$_} } keys %$f;
}
sub mail_link ($c) {
    my $id = $c->my_id;
    my $row = defined $id ? eval { $c->mail_links->link_for($c->param('token'), $id) } : undef;
    return $c->render(text => "$NOT_VALID\n", status => 404) unless $row;
    return $c->_page(sub {
        my $p = $row->{proposal};
        my $note = (ref $p eq 'HASH' && defined $p->{event} && !$p->{event})
            ? 'When the mail arrived the AI read it as not an event' . (length($p->{why} // '') ? ": $p->{why}" : '') . '. The form holds its best reading anyway; check it before you Save.'
            : ref $p eq 'HASH' ? 'Proposed by the AI when the mail arrived; check every field before you Save.' : undef;
        # what this account made from the link before (events that are gone are not listed)
        my @made;
        my $evs = eval { $c->mail_links->events_for($row->{token}, $id) } // [];
        for my $e (@$evs) {
            my ($it) = $c->_item($e->{cal_slug}, $e->{file});
            next unless $it;
            my $title = _trim(unescape($it->{master}{props}{SUMMARY}[0]{value}));
            push @made, { title => (length $title ? $title : '(no title)'), cal => $it->{cal}{name}, open => '/app/e/' . Mojo::Util::url_escape($e->{cal_slug}) . '/' . Mojo::Util::url_escape($e->{file}), n => scalar(@made) + 1 };
        }
        my %form = $c->_mail_form($row);
        my %s = (back => '/app/', %form);
        my $ctx = { token => $row->{token}, subject => $row->{subject} // '', sender => $row->{sender} // '', sent_at => $row->{sent_at} // '', excerpt => substr($row->{excerpt} // '', 0, 2000),
                    proposed => (ref $p eq 'HASH' ? 1 : 0), note => $note, made => \@made, ai => ($c->app->ai_enabled ? $c->_ai_panel : { mode => 'unconfigured' }) };
        # "Update from this email": the made event's own form, its fields replaced by the mail's reading
        if (my $n = $c->param('u')) {
            my ($e) = $n =~ /^\d+$/ ? (eval { $c->mail_links->events_for($row->{token}, $id) } // [])->[ $n - 1 ] : ();
            my ($it) = $e ? $c->_item($e->{cal_slug}, $e->{file}) : ();
            return $c->render(text => "That event is gone.\n", status => 404) unless $it;
            my %fill = $c->_fill($it);
            $c->_editor(%fill, %form, (exists $form{allday} ? () : (allday => $fill{allday})), back => '/app/', mail_link => $ctx);
            $c->stash(ai => undef);
            return $c->render('edit');
        }
        $c->_editor(%s, cal => $c->cals->[0], mail_link => $ctx);
        $c->stash(ai => undef);       # the box for pasted text is not wanted here: the mail is the text
        return $c->render('edit');
    });
}
sub mail_propose ($c) {
    my ($ai, $id) = $c->_ai_ready or return;
    my $row = eval { $c->mail_links->link_for($c->param('token'), $id) } or return $c->_ai_fail(404, $NOT_VALID);
    my $dismissed = eval { $c->mail_links->dismissed_from_sender($id, Hearth::Calendar::MailExtract::sender_address($row->{sender})) } // 0;
    $c->render_later;
    $ai->propose_p(text => $row->{excerpt}, from => $row->{sender}, date => $row->{sent_at}, subject => $row->{subject}, dismissed_before => $dismissed,
                   zone => $c->tz, now => time, account_key => $id)->then(sub ($r) {
        return $c->_ai_fail(502, $r->{error}) unless $r->{ok};
        $c->res->headers->cache_control('no-store');
        $c->render(json => $c->_proposal_json($r->{proposal}, length($row->{excerpt} // '')));
    })->catch(sub ($e) { $c->_ai_fail(502, 'the AI service could not be reached') });
}

# ---- Suggestions: the proposals the runner made, waiting for Save or Dismiss ---------------------------------
# the rows of the Suggestions page (and of the JSON route): one per proposal waiting, the form's reading of it
sub _suggestion_items ($c, $list) {
    my @items;
    for my $r (@{ $list // [] }) {
        my $f = Hearth::Calendar::AI::to_form($r->{proposal}, $c->tz);
        push @items, { token => $r->{token}, subject => $r->{subject} // '', sender => $r->{sender} // '', title => $f->{title}, kind => $r->{proposal}{kind}, why => $r->{proposal}{why},
                       confidence => $r->{proposal}{confidence}, when => length $f->{start_date} ? $f->{start_date} . ($f->{allday} ? '' : " $f->{start_time}") : '', where => $f->{location}, dated => (length $f->{start_date} ? 1 : 0),
                       message_id => ((defined $r->{message_id} && $r->{message_id} =~ /\S/) ? ($r->{message_id} =~ s/^\s+|\s+$//gr) : undef) };
    }
    return \@items;
}
sub suggestions ($c) {
    return $c->_page(sub {
        my $id = $c->my_id;
        my $list = defined $id ? eval { $c->mail_links->suggestions($id) } : undef;
        my @items = @{ $c->_suggestion_items($list) };
        my $store = $c->_invites;
        my $inv = ($store && defined $id) ? eval { $store->inbox($id) } : undef;
        $c->_common;
        $c->stash(items => \@items, unavailable => (defined $list ? 0 : 1), cals => $c->cals, view => 'suggestions', invitations => [ map { $c->_invitation_json($_) } @{ $inv // [] } ]);
        return $c->render('suggestions');
    });
}
# Save: the event as proposed, in the first calendar or the one $into names (the account can still change everything by opening the link); 409 once this account made one
# a suggestion saved as an event in the first calendar: ({ cal, uid, title }, undef) or (undef, 'why', $status)
# $edits (the JSON route's body): title, start, end, location, all_day, description over the proposal's own -- read as
# calendar-add reads them (_json_fields), a start given alone moving the end with it; a proposal without a date needs a start.
my %SAVE_EDITS = map { $_ => 1 } qw(title start end location all_day description);
sub _save_suggestion ($c, $id, $token, $edits = undef, $into = undef) {
    my $row = defined $id ? eval { $c->mail_links->link_for($token, $id) } : undef;
    return (undef, $NOT_VALID, 404) unless $row && ref $row->{proposal} eq 'HASH';
    my $made = eval { $c->mail_links->events_for($token, $id) } // [];
    return (undef, 'You already made an event from that mail.', 409) if @$made;
    my $form = Hearth::Calendar::AI::to_form($row->{proposal}, $c->tz);
    my $cal = $into // $c->cals->[0];
    my %f;
    if ($edits && %$edits) {
        my @other = sort grep { !$SAVE_EDITS{$_} } keys %$edits;
        return (undef, 'A suggestion is saved with title, start, end, location, all_day and description; ' . join(', ', @other) . (@other > 1 ? ' are' : ' is') . ' not among them.', 400) if @other;
        if (length $form->{start_date}) {
            %f = $c->_json_fields($edits, title => $form->{title}, location => $form->{location}, notes => $form->{notes}, repeat => 'none',
                                  start_date => $form->{start_date}, start_time => $form->{start_time}, end_date => $form->{end_date}, end_time => $form->{end_time}, allday => $form->{allday});
        }
        else {
            return (undef, 'The proposal has no date: send start (a date, or a date-time) to save it.', 400) unless defined $edits->{start} && length $edits->{start};
            %f = $c->_json_fields({ title => $form->{title}, location => $form->{location}, description => $form->{notes}, %$edits });
        }
        return (undef, $f{error}, 400) if $f{error};
        $f{cal} = $cal->{slug};
    }
    else {
        %f = $c->_validate(cal => $cal->{slug}, title => $form->{title}, start_date => $form->{start_date}, start_time => $form->{start_time}, end_date => $form->{end_date}, end_time => $form->{end_time},
                           location => $form->{location}, notes => $form->{notes}, repeat => 'none', back => '', allday => $form->{allday});
        return (undef, "The proposal cannot be saved as it is ($f{error}) Open it to fix it.", 400) if $f{error};
    }
    my ($r, $uid, $err) = $c->_put_new($cal, %f);
    return (undef, $err, 503) if $err;
    $c->_mail_event($token, $cal->{slug}, "$uid.ics", $uid);
    return ({ cal => $cal, uid => $uid, title => $f{title} }, undef);
}
sub suggestion_save ($c) {
    return $c->_page(sub {
        my ($made, $err, $status) = $c->_save_suggestion($c->my_id, $c->param('token'));
        return $c->render(text => "$err\n", status => 404) if $err && $status == 404;
        if ($err) { $c->flash(error => $err); return $c->redirect_to('/app/suggestions') }
        $c->flash(notice => 'Added "' . $made->{title} . '" to ' . $made->{cal}{name} . '.');
        return $c->redirect_to('/app/suggestions');
    });
}
sub suggestion_dismiss ($c) {
    my ($id, $token) = ($c->my_id, $c->param('token'));
    my $row = defined $id ? eval { $c->mail_links->link_for($token, $id) } : undef;
    return $c->render(text => "$NOT_VALID\n", status => 404) unless $row;
    eval { $c->mail_links->dismiss($token, $id, Hearth::Calendar::MailExtract::sender_address($row->{sender})) };
    $c->flash(notice => 'Dismissed. Mail from that sender is asked about less often the more you dismiss.');
    return $c->redirect_to('/app/suggestions');
}

# ---- the switches ---------------------------------------------------------------------------------------
sub settings ($c) {
    my $id = $c->my_id;
    my $s = defined $id ? eval { $c->mail_links->settings($id) } : undef;
    my $ai = $c->app->ai_enabled && $c->app->ai->configured ? 1 : 0;
    my $sha = Hearth::Calendar::AI::Consent::notice_sha256('auto');
    $c->_common;
    $c->stash(cals => (eval { $c->cals } // []), view => 'settings', unavailable => ($s ? 0 : 1), links_on => ($s && $s->{mail_links_enabled} ? 1 : 0),
              ai_ok => $ai, auto_on => ($s && $s->{auto_propose} && ($s->{auto_consent} // '') eq $sha ? 1 : 0), auto_notice => Hearth::Calendar::AI::Consent::notice_body('auto'), auto_sha => $sha);
    return $c->render('settings');
}
sub settings_save ($c) {
    my $id = $c->my_id;
    return $c->render(text => "No account for this request.\n", status => 403) unless defined $id;
    my ($links, $auto) = ($c->param('mail_links') ? 1 : 0, $c->param('auto') ? 1 : 0);
    my $sha = Hearth::Calendar::AI::Consent::notice_sha256('auto');
    my $ok = eval {
        my $store = $c->mail_links;
        my $have = $store->settings($id);
        if ($links && $auto) {
            # turning it on needs the words it was shown (a stale page cannot agree to words it never showed); staying on needs nothing new
            my $current = $have->{auto_propose} && ($have->{auto_consent} // '') eq $sha;
            die "notice\n" unless $current || ($c->param('auto_sha') // '') eq $sha;
            die "ai\n" unless $c->app->ai_enabled;
            $store->set_links($id, 1); $store->set_auto($id, $sha);
        }
        else { $store->set_links($id, $links); $store->set_auto($id, undef) }
        1;
    };
    if (!$ok) {
        my $e = $@ // '';
        $c->flash(error => $e eq "notice\n" ? 'The notice has changed: read it again and agree.' : $e eq "ai\n" ? 'The calendar\'s AI is not turned on here.' : 'The database did not answer; try again in a moment.');
        return $c->redirect_to('/app/settings');
    }
    $c->flash(notice => 'Saved.');
    return $c->redirect_to('/app/settings');
}

# ---- importing a calendar file (docs/calendar.md "Importing a calendar") ------------------------------------------------------
# The page's form and the API's calendar-import meet in _import_take: the upload's bytes are looked at (Hearth::Calendar::Import::peek --
# a calendar at all? how many components?), the target calendar checked, and then either the import runs here and now -- a file of
# INLINE_MAX components or fewer, written over CalDAV as the account like any event from the form, the row recorded done -- or the
# bytes go into calendar.imports and a fleet request of kind calendar.import brings a calendar node's worker to them within the
# minute (Hearth::Calendar::request_import); the row is what the status card and the API show, and an account sees only its own.
use constant IMPORTS_IN_FLIGHT => 3;     # queued or running imports an account may have at once
sub imports ($c) { return $c->app->imports }
# the bytes, the file's name and the options -> ({ row, inline }, undef) or (undef, $status, 'why')
sub _import_take ($c, $bytes, $name, %o) {
    my $id = $c->my_id // return (undef, 403, 'No account for this request.');
    my $max = $c->app->import_max_bytes;
    return (undef, 400, 'Choose a file first: an .ics or .ical, or a .zip of them.') unless defined $bytes && length $bytes;
    return (undef, 400, sprintf('The file is too big (%d MB at most).', $max / Hearth::Calendar::Import::MB)) if length $bytes > $max;
    $name = ($name // '') =~ s{.*[\\/]}{}r; $name =~ s/^\s+|\s+$//g; $name = substr($name, 0, 200) if length $name > 200;
    $name = Hearth::Calendar::Import::is_zip($bytes) ? 'calendar.zip' : 'calendar.ics' unless length $name;
    my $peek = eval { Hearth::Calendar::Import::peek(bytes => $bytes, name => $name, max_bytes => $max) };
    return (undef, 400, _sentence($@)) unless $peek;
    my $target = defined $o{target} && length $o{target} ? $o{target} : undef;
    my $cals = eval { $c->cals } or return (undef, 503, 'The calendar server did not answer: ' . _clean($@));
    return (undef, 404, 'No such calendar.') if defined $target && !grep { $_->{slug} eq $target } @$cals;
    my $store = $c->imports;
    my $replace = $o{replace} ? 1 : 0;
    if ($peek->{components} <= Hearth::Calendar::Import::INLINE_MAX) {
        # small: written now, as the account; the row says done
        my $parsed = eval { Hearth::Calendar::Import::parse(bytes => $bytes, name => $name, max_bytes => $max) } or return (undef, 400, _sentence($@));
        my $w = Hearth::Calendar::Import->new(dav => $c->app->dav, email => $c->me);
        my $r = eval { $w->write($parsed, target => $target, replace => $replace) };
        if (!$r) { my $e = errmsg($@); return (undef, ($e =~ /^No such calendar/ ? 404 : 503), ($e =~ /^No such calendar/ ? $e : 'The calendar server refused the import: ' . _clean($e))) }
        my $row = eval {
            my $iid = $store->add(account_id => $id, email => $c->me, file_name => $name, size => length $bytes, bytes => undef, target => $target, replace => $replace);
            $store->start($iid, 'web'); $store->finish($iid, ok => 1, result => $r);
            $store->get($iid, $id);
        };
        $c->app->log->warn('import: the row could not be recorded: ' . errmsg($@)) unless $row;
        # recorded or not, the import happened: the answer is the result
        $row //= { import_id => undef, state => 'done', file_name => $name, size => length $bytes, target => $target, replace => $replace, result => $r, asked_at => time, started_at => time, ended_at => time };
        return ({ row => $row, inline => 1 }, undef);
    }
    # big: the bytes go to the database, a calendar node's worker takes them within the minute
    my $waiting = eval { $store->in_flight($id) } // 0;
    return (undef, 429, sprintf('You have %d import%s waiting or running already; wait for %s to finish.', $waiting, $waiting == 1 ? '' : 's', $waiting == 1 ? 'it' : 'them')) if $waiting >= IMPORTS_IN_FLIGHT;
    my $iid = eval { $store->add(account_id => $id, email => $c->me, file_name => $name, size => length $bytes, bytes => $bytes, target => $target, replace => $replace) }
        or return (undef, 503, 'The import could not be queued (the database did not answer): ' . _clean($@));
    my $rid = eval { $c->app->requests->add(kind => 'calendar.import', args => { import_id => $iid + 0, account_id => $id + 0 }, asked_by => $c->me) };
    unless ($rid) {
        my $why = errmsg($@);
        eval { $store->finish($iid, ok => 0, result => { error => "could not queue the import: $why" }) };
        return (undef, 503, 'The import could not be queued: ' . _clean($why));
    }
    eval { $store->set_request($iid, $rid) };
    return ({ row => $store->get($iid, $id), inline => 0, request_id => $rid }, undef);
}
# the reader's reason as a sentence: a capital where it starts with a word of ours, never on a file's name ("a.ics in the zip ...")
sub _sentence ($e) { my $m = errmsg($e); $m = ucfirst $m if $m =~ /^(?:the|nothing|a|an) /; return "$m." }
# a row as the API and the page's script see it
sub _iso ($t) { return undef unless defined $t && $t =~ /^\d+$/; my @g = gmtime $t; return sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ', $g[5] + 1900, $g[4] + 1, $g[3], $g[2], $g[1], $g[0]) }
sub _import_json ($c, $row) {
    my ($r, $p) = ($row->{result}, $row->{progress});
    my $done = ($row->{state} // '') eq 'done' && ref $r eq 'HASH';
    return { import_id => (defined $row->{import_id} ? $row->{import_id} + 0 : undef), state => $row->{state}, file => $row->{file_name}, size => ($row->{size} // 0) + 0, target => $row->{target}, replace => _b($row->{replace}),
             asked_at => _iso($row->{asked_at}), started_at => _iso($row->{started_at}), ended_at => _iso($row->{ended_at}),
             progress => (ref $p eq 'HASH' ? { done => ($p->{done} // 0) + 0, total => ($p->{total} // 0) + 0 } : undef),
             (map { $_ => ($done ? ($r->{$_} // 0) + 0 : undef) } qw(added replaced skipped failed events todos journals resources)),
             calendars => ($done ? [ map { my $cal = $_; { slug => $cal->{slug}, name => $cal->{name}, made => _b($cal->{made}), map { $_ => 0 + ($cal->{$_} // 0) } qw(added replaced skipped failed events) } } @{ $r->{calendars} // [] } ] : undef),
             errors => ($done ? [ @{ $r->{errors} // [] } ] : undef), skipped_members => ($done ? [ @{ $r->{skipped_members} // [] } ] : undef),
             error => ($row->{state} eq 'failed' ? (ref $r eq 'HASH' ? $r->{error} // 'failed' : 'failed') : undef), summary => ($done ? Hearth::Calendar::Import::summary($r) : undef) };
}
sub _import_page ($c, $code) {     # like _page, but an account with no calendar yet may import (the import makes one)
    my $cals = eval { $c->cals };
    return $c->_fail($@) unless $cals;
    return $code->();
}
sub import_form ($c) {
    return $c->_import_page(sub {
        my $id = $c->my_id;
        my $rows = defined $id ? eval { [ $c->imports->list($id, limit => 20) ] } : undef;
        $c->_common;
        $c->stash(cals => $c->cals, view => 'import', rows => [ map { $c->_import_json($_) } @{ $rows // [] } ], unavailable => ($rows ? 0 : 1), max_mb => int($c->app->import_max_bytes / Hearth::Calendar::Import::MB), one => undef);
        return $c->render('import');
    });
}
sub import_status ($c) {
    return $c->_import_page(sub {
        my $row = defined $c->my_id ? eval { $c->imports->get($c->param('id'), $c->my_id) } : undef;
        return $c->render(text => "No such import.\n", status => 404) unless $row;
        $c->_common;
        $c->stash(cals => $c->cals, view => 'import', rows => [], unavailable => 0, max_mb => int($c->app->import_max_bytes / Hearth::Calendar::Import::MB), one => $c->_import_json($row));
        return $c->render('import');
    });
}
sub do_import ($c) {
    my $up = $c->req->upload('file');
    my ($bytes, $name) = $up && $up->size ? ($up->slurp, $up->filename) : (undef, undef);
    my ($t, $status, $err) = $c->_import_take($bytes, $name, target => $c->param('calendar'), replace => $c->param('replace'));
    if ($err) { $c->flash(error => $err); return $c->redirect_to('/app/import') }
    my $row = $t->{row};
    if ($t->{inline}) { $c->flash(notice => 'Imported ' . $row->{file_name} . ': ' . Hearth::Calendar::Import::summary($row->{result}) . '.') }
    else { $c->flash(notice => 'Queued ' . $row->{file_name} . ' (' . Hearth::App::human_size($row->{size}) . '): a calendar node imports it within the minute; this page follows it.') }
    return $c->redirect_to(defined $row->{import_id} ? '/app/import/' . $row->{import_id} : '/app/import');
}
# the JSON family's: a multipart part `file` (with `calendar` and `replace` fields), or the file as the body with ?name=&calendar=&replace=
sub api_import ($c) {
    $c->res->headers->cache_control('no-store');
    my ($bytes, $name, $target, $replace);
    if (my $up = $c->req->upload('file')) { ($bytes, $name) = ($up->slurp, $up->filename // '') ; ($target, $replace) = ($c->param('calendar'), $c->param('replace')) }
    else { $bytes = $c->req->body // ''; ($name, $target, $replace) = ($c->param('name') // '', $c->param('calendar'), $c->param('replace')) }
    $replace = (defined $replace && $replace =~ /^(?:1|true|yes|on)$/i) ? 1 : 0;
    my ($t, $status, $err) = $c->_import_take($bytes, $name, target => $target, replace => $replace);
    return $c->_jerr($status, $err) if $err;
    return $c->render(json => $c->_import_json($t->{row}), status => ($t->{inline} ? 200 : 202));
}
sub api_imports ($c) {
    $c->res->headers->cache_control('no-store');
    my $id = $c->my_id // return $c->_jerr(403, 'No account for this request.');
    my $limit = ($c->param('limit') // '') =~ /^\d+$/ ? $c->param('limit') : 20;
    my $rows = eval { [ $c->imports->list($id, limit => $limit) ] } or return $c->_jerr(503, 'The imports are not available right now (the database did not answer).');
    return $c->render(json => { items => [ map { $c->_import_json($_) } @$rows ], total => scalar @$rows });
}
sub api_import_status ($c) {
    $c->res->headers->cache_control('no-store');
    my $id = $c->my_id // return $c->_jerr(403, 'No account for this request.');
    my $row = eval { $c->imports->get($c->param('id'), $id) };
    return $c->_jerr(503, 'The imports are not available right now (the database did not answer).') if $@;
    return $c->_jerr(404, 'No such import.') unless $row;
    return $c->render(json => $c->_import_json($row));
}

# ---- the JSON family, /app/api/... (the header above; docs/calendar.md "The JSON routes") ------------------------------------
# What the pages do, answered as JSON for the API's relay and for a script with a token: the same CalDAV reads and writes as
# the account, the same checks (_validate), the same files written (_put_new, _rewrite, _override, _exclude) -- so a phone, the
# page and a call never disagree. Nothing is rendered through the templates; every answer is JSON, every error { error }.
sub _b ($v) { return $v ? \1 : \0 }
sub _jerr ($c, $status, $msg, %more) { $c->res->headers->cache_control('no-store'); $c->render(json => { error => $msg, %more }, status => $status); return undef }
sub _jbody ($c) {
    my $raw = $c->req->body // '';
    return {} unless $raw =~ /\S/;
    my $j = eval { $c->req->json };
    return $j if ref $j eq 'HASH';
    return $c->_jerr(400, 'the body must be a JSON object');
}
# the calendars first, as the pages have it: a Radicale that will not answer is a 503 in words
sub _api_page ($c, $code) {
    my $cals = eval { $c->cals };
    return $c->_jerr(503, 'The calendar server did not answer: ' . _clean($@)) unless $cals;
    $c->res->headers->cache_control('no-store');
    return $code->();
}
# a wall clock of the account's zone as ISO 8601: a date for [y, m, d], else the date-time with the zone's offset at that moment
sub _iso_dt ($tz, @w) {
    return sprintf('%04d-%02d-%02d', @w[0 .. 2]) if @w <= 3;
    my @t = (@w, 0, 0, 0)[0 .. 5];
    my $epoch = local_epoch($tz, @t);
    my $off = Time::Local::timegm_posix($t[5], $t[4], $t[3], $t[2], $t[1] - 1, $t[0] - 1900) - $epoch;
    return sprintf('%04d-%02d-%02dT%02d:%02d:%02d%s%02d:%02d', @t, ($off < 0 ? '-' : '+'), int(abs($off) / 3600), int((abs($off) % 3600) / 60));
}
# an ISO 8601 date or date-time from a client -> [y, m, d] for a day, [y, m, d, H, M, S] in the account's zone otherwise (an offset
# or Z is honoured, none means the account's zone), or undef when it is not one
sub _from_iso ($tz, $s) {
    $s = _trim($s);
    if ($s =~ /^(\d{4})-(\d\d)-(\d\d)$/) { return ($2 >= 1 && $2 <= 12 && $3 >= 1 && $3 <= days_in_month($1, $2)) ? [ $1 + 0, $2 + 0, $3 + 0 ] : undef }
    my ($y, $m, $d, $H, $M, $S, $z) = $s =~ /^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d))?(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?$/ or return undef;
    return undef unless $m >= 1 && $m <= 12 && $d >= 1 && $d <= days_in_month($y, $m) && $H <= 23 && $M <= 59 && ($S // 0) <= 59;
    my @w = ($y + 0, $m + 0, $d + 0, $H + 0, $M + 0, ($S // 0) + 0);
    return \@w unless defined $z;
    my $off = 0;
    if (my ($sg, $oh, $om) = $z =~ /^([+-])(\d\d):?(\d\d)$/) { $off = ($sg eq '-' ? -1 : 1) * ($oh * 3600 + $om * 60) }
    return epoch_local($tz, Time::Local::timegm_posix($w[5], $w[4], $w[3], $w[2], $w[1] - 1, $w[0] - 1900) - $off);
}
# an iCalendar UTC stamp (20260101T093000Z) as ISO 8601, or undef
sub _stamp_iso ($v) { return defined $v && $v =~ /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/ ? "$1-$2-$3T$4:$5:$6Z" : undef }
sub _ymd (@w) { return sprintf('%04d-%02d-%02d', @w[0 .. 2]) }
# one occurrence of the range listing (an entry of entries(), the first day of it) as the API's row
sub _row_json ($c, $e) {
    my $tz = $c->tz;
    return { calendar => $e->{cal}{slug}, calendar_name => $e->{cal}{name}, color => $e->{cal}{color}, file => $e->{file}, uid => $e->{uid}, etag => $e->{etag},
             title => $e->{title}, location => $e->{location}, description => $e->{description} // '',
             start => _iso_dt($tz, @{ $e->{start} }), end => _iso_dt($tz, @{ $e->{end} }), all_day => _b($e->{allday}),
             recurring => _b($e->{recurring}), recurrence_id => $e->{rid}, occurrence_key => $e->{okey}, changed => _b($e->{instance}),
             alarms => _alarms_json($e->{alarms}), organizer => $e->{organizer}, attendees => _guests_json($e->{guests}), is_organizer => _b($c->_mine($e->{organizer}, $e->{guests})) };
}
# the reminders and the guests as the API gives them: every key present, null where nothing is known
sub _alarms_json ($l) { return [ map { { minutes_before => $_->{minutes_before}, action => $_->{action}, (defined $_->{minutes_before} ? () : (trigger => $_->{trigger}, related => $_->{related})) } } @{ $l // [] } ] }
sub _guests_json ($l) { return [ map { { email => $_->{email}, name => $_->{name}, role => $_->{role}, rsvp_status => $_->{rsvp_status} } } @{ $l // [] } ] }
# is the account the one who sends this event's invitations? (no guests: it is the account's own event; guests and no ORGANIZER:
# the account's too -- the first save here writes it; an ORGANIZER of someone else: the account is a guest)
sub _mine ($c, $org, $guests) { return 1 unless $org; return lc $org->{email} eq lc $c->me ? 1 : 0 }
# one stored event (or one occurrence of a series) as the API shows it: the form's reading of it (_fill), in ISO 8601
sub _event_json ($c, $it, $occ = undef) {
    my %f = $c->_fill($it, $occ);
    my $tz = $c->tz;
    my @sd = split /-/, $f{start_date}; my @ed = split /-/, $f{end_date};
    my ($start, $end);
    if ($f{allday}) { $start = _iso_dt($tz, @sd); $end = _iso_dt($tz, ymd_from_days(days_from_ymd(@ed) + 1)) }
    else { $start = _iso_dt($tz, @sd, split(/:/, $f{start_time}), 0); $end = _iso_dt($tz, @ed, split(/:/, $f{end_time}), 0) }
    my $m = $it->{master};
    my $p = ($occ && $occ->{override}) ? $occ->{override}{props} : $m->{props};
    my $seq = $p->{SEQUENCE}[0]{value} // 0;
    return { calendar => $it->{cal}{slug}, calendar_name => $it->{cal}{name}, color => $it->{cal}{color}, file => $it->{file}, uid => ($m->{props}{UID}[0]{value} // ''), etag => $it->{etag},
             title => $f{title}, location => $f{location}, description => $f{notes}, start => $start, end => $end, all_day => _b($f{allday}),
             recurring => _b($f{recurring}), repeat => ($f{repeat} eq 'keep' ? 'custom' : $f{repeat}), rrule => _rrule($m),
             changed_occurrences => ($it->{instances} // 0) + 0, excluded_occurrences => ($it->{excluded} // 0) + 0,
             recurrence_id => ($occ ? $occ->{key} : undef), changed => _b($occ && $occ->{override}),
             sequence => ($seq =~ /^\d+$/ ? $seq + 0 : 0),
             created => _stamp_iso($p->{CREATED}[0]{value}), last_modified => _stamp_iso($p->{'LAST-MODIFIED'}[0]{value}),
             occurrence_key => ($occ ? $occ->{key} : defined _rrule($m) ? wall_key(@{ _wall($m->{start}) }) : undef),
             alarms => _alarms_json(alarms_of(($occ && $occ->{override}) ? $occ->{override}{lines} : $m->{lines})),
             organizer => organizer_of($m->{props}), attendees => _guests_json(attendees_of($p->{ATTENDEE} ? $p : $m->{props})),
             is_organizer => _b($c->_mine(organizer_of($m->{props}), attendees_of($m->{props}))) };
}
# the form's fields from a JSON body -- title, location, description, repeat (none|daily|weekly|monthly|yearly|custom), all_day, start and
# end as ISO 8601 -- over the stored event's fields (%have, from _fill: a key left out keeps its value; a start given alone moves the
# end with it, the length kept); nothing stored for a new event (then start is required, an end left out is an hour or a day on).
# Checked by _validate as the form is; error => why not.
sub _json_fields ($c, $b, %have) {
    my $tz = $c->tz;
    my %f = (title => $have{title} // '', location => $have{location} // '', notes => $have{notes} // '', repeat => ($have{repeat} // 'none'), back => '');
    for my $k ([ title => 'title' ], [ location => 'location' ], [ description => 'notes' ], [ repeat => 'repeat' ]) {
        next unless exists $b->{ $k->[0] };
        my $v = $b->{ $k->[0] };
        return (error => "$k->[0] is text") if ref $v;
        $f{ $k->[1] } = $k->[1] eq 'notes' ? (($v // '') =~ s/\r\n?/\n/gr =~ s/^\s+|\s+$//gr) : _trim($v);
    }
    $f{repeat} = 'keep' if $f{repeat} eq 'custom';
    my ($s, $e);
    if (exists $b->{start}) { return (error => 'start is not a date (YYYY-MM-DD) or a date-time (YYYY-MM-DDTHH:MM[:SS][Z|+HH:MM])') unless !ref $b->{start} && ($s = _from_iso($tz, $b->{start} // '')) }
    if (exists $b->{end} && defined $b->{end} && length $b->{end}) { return (error => 'end is not a date (YYYY-MM-DD) or a date-time (YYYY-MM-DDTHH:MM[:SS][Z|+HH:MM])') unless !ref $b->{end} && ($e = _from_iso($tz, $b->{end})) }
    # the stored event's start and end as wall clocks of the account's zone (a whole day's end exclusive, as iCalendar has it)
    my ($hs, $he);
    if (%have) {
        my @sd = split /-/, $have{start_date}; my @ed = split /-/, $have{end_date};
        if ($have{allday}) { $hs = [@sd]; $he = [ ymd_from_days(days_from_ymd(@ed) + 1) ] }
        else { $hs = [ @sd, split(/:/, $have{start_time}), 0 ]; $he = [ @ed, split(/:/, $have{end_time}), 0 ] }
    }
    return (error => 'start is required: a date (YYYY-MM-DD) for a whole day, else a date-time') unless $s || $hs;
    my $allday = exists $b->{all_day} ? ($b->{all_day} ? 1 : 0) : $s ? (@$s == 3 ? 1 : 0) : ($have{allday} ? 1 : 0);
    my $at = sub ($w) { return $allday ? [ @$w[0 .. 2] ] : [ (@$w, 0, 0, 0)[0 .. 5] ] };        # a wall clock in the mode: a date, or a date-time (a date read as midnight)
    $s = $at->($s // $hs);
    if ($e) { $e = $at->($e) }
    elsif ($he && $hs) {
        # the end moves with the start, the length kept (a timed event made a whole day is a day long)
        my $o = $at->($hs); my $oe = $at->($he);
        my $days = days_from_ymd(@$oe[0 .. 2]) - days_from_ymd(@$o[0 .. 2]); $days = 1 if $days < 1;
        $e = $allday ? [ ymd_from_days(days_from_ymd(@$s) + $days) ] : epoch_local($tz, local_epoch($tz, @$s) + (local_epoch($tz, @$oe) - local_epoch($tz, @$o)));
    }
    else { $e = $allday ? [ ymd_from_days(days_from_ymd(@$s) + 1) ] : epoch_local($tz, local_epoch($tz, @$s) + 3600) }
    if ($allday) { @f{qw(start_date start_time end_date end_time)} = (_ymd(@$s), '', _ymd(ymd_from_days(days_from_ymd(@$e) - 1)), '') }
    else { @f{qw(start_date start_time end_date end_time)} = (_ymd(@$s), sprintf('%02d:%02d', @$s[3, 4]), _ymd(@$e), sprintf('%02d:%02d', @$e[3, 4])) }
    # the guests and the reminders: a key left out keeps what is there (undef), an empty list removes them all
    if (exists $b->{attendees}) { my ($g, $err) = parse_attendees($b->{attendees} // []); return (error => $err) if $err; $f{attendees} = $c->_drop_me($g) }
    if (exists $b->{alarms}) { my ($a, $err) = parse_alarms($b->{alarms} // []); return (error => $err) if $err; $f{alarms} = $a }
    $f{notify} = 1;
    if (defined $b->{notify}) {
        my $v = $b->{notify};
        return (error => 'notify is true or false') if ref $v && !(Scalar::Util::blessed($v) && $v->isa('JSON::PP::Boolean'));
        $f{notify} = ($v && "$v" !~ /^(?:false|no|off|0)$/i) ? 1 : 0;
    }
    if (defined $b->{to_calendar}) { return (error => 'to_calendar is a calendar\'s slug') if ref $b->{to_calendar}; $f{to_calendar} = "$b->{to_calendar}" }
    return $c->_validate(%f, allday => $allday);
}
# the event a JSON route names: _item on the path's calendar and file, with the occurrence ?recurrence_id= names; answers the
# 404 or 503 itself and returns nothing then
sub _api_item ($c) {
    my ($it, $err) = $c->_item;
    return $c->_jerr(($err =~ /did not answer/ ? 503 : 404), $err) unless $it;
    my $key = $c->param('recurrence_id') // '';
    my ($occ, $oerr) = $c->_occurrence($it, $key);
    return $c->_jerr(404, $oerr) if $oerr;
    return ($it, $occ);
}

sub api_calendars ($c) {
    return $c->_api_page(sub {
        my @items = map { { slug => $_->{slug}, name => $_->{name}, color => $_->{color} } } @{ $c->cals };
        return $c->render(json => { items => \@items, total => scalar @items, timezone => $c->tz });
    });
}
sub api_mkcalendar ($c) {
    return $c->_api_page(sub {
        my $b = $c->_jbody // return;
        my $name = _trim($b->{name}); $name =~ s/\s+/ /g;
        return $c->_jerr(400, 'A name of 1 to 100 characters is needed.') unless length $name && length $name <= 100;
        my %color = defined $b->{color} ? $c->_calendar_props({ color => $b->{color} }) : ();
        return $c->_jerr(400, $color{error}) if $color{error};
        my $r = eval { $c->_new_calendar($name) };
        return $c->_jerr(503, 'The calendar server did not answer: ' . _clean($@)) unless $r;
        return $c->_jerr(409, 'A calendar by that name is there already.') if $r->{exists};
        my ($try, $href) = @$r{qw(slug href)};
        my $set = %color ? eval { $c->app->dav->proppatch($c->me, $href, %color) } : undef;
        return $c->render(json => { slug => $try, name => $name, ($set ? (color => $color{color}) : ()) }, status => 201);
    });
}
sub api_events ($c) {
    return $c->_api_page(sub {
        my $tz = $c->tz;
        my $t = $c->today;
        my ($from, $to) = (days_from_ymd(@$t[0 .. 2]), days_from_ymd(@$t[0 .. 2]) + 30);
        for my $k ([ from => \$from ], [ to => \$to ]) {
            my $v = $c->param($k->[0]); next unless defined $v && length $v;
            my $w = _from_iso($tz, $v) or return $c->_jerr(400, "$k->[0] is not a date (YYYY-MM-DD)");
            ${ $k->[1] } = days_from_ymd(@$w[0 .. 2]);
        }
        return $c->_jerr(400, 'to is before from') if $to < $from;
        return $c->_jerr(400, 'the range is 400 days at most') if $to - $from > 400;
        my $cals = $c->cals;
        if (defined(my $slug = $c->param('calendar'))) { my $cal = $c->_cal($slug) or return $c->_jerr(404, 'No such calendar.'); $cals = [$cal] }
        my ($entries, $errors) = $c->entries($cals, $from, $to);
        # one row per occurrence: the entries are one per day covered, the earliest in the range first
        my (%seen, @items);
        for my $e (@$entries) { next if $seen{ join "\0", $e->{cal}{slug}, $e->{file}, $e->{rid} // '' }++; push @items, $c->_row_json($e) }
        return $c->render(json => { items => \@items, total => scalar @items, from => _ymd(ymd_from_days($from)), to => _ymd(ymd_from_days($to)), timezone => $tz, errors => $errors });
    });
}
sub api_event ($c) {
    return $c->_api_page(sub {
        my ($it, $occ) = $c->_api_item; return unless $it;
        return $c->render(json => $c->_event_json($it, $occ));
    });
}
sub api_create ($c) {
    return $c->_api_page(sub {
        my $b = $c->_jbody // return;
        my $cal = defined $b->{calendar} && length $b->{calendar} ? $c->_cal($b->{calendar}) : $c->cals->[0];
        return $c->_jerr(404, defined $b->{calendar} ? 'No such calendar.' : 'No calendar yet: make one first (POST /app/api/calendars).') unless $cal;
        my %f = $c->_json_fields($b);
        return $c->_jerr(400, $f{error}) if $f{error};
        my ($r, $uid, $err) = $c->_put_new($cal, %f);
        return $c->_jerr(503, $err) if $err;
        my ($it) = $c->_item($cal->{slug}, "$uid.ics");
        my $n = $it ? $c->_notify(old => undef, new => $it, notify => $f{notify}) : undef;
        return $c->render(json => { ($it ? %{ $c->_event_json($it) } : (calendar => $cal->{slug}, file => "$uid.ics", uid => $uid)), invitations => _notified_json($n) }, status => 201);
    });
}
sub api_update ($c) {
    return $c->_api_page(sub {
        my ($it, $occ) = $c->_api_item; return unless $it;
        my $b = $c->_jbody // return;
        my %have = $c->_fill($it, $occ);
        my %f = $c->_json_fields($b, %have);
        return $c->_jerr(400, $f{error}) if $f{error};
        return $c->_jerr(400, 'The guests are the series\'; change them without recurrence_id.') if $occ && defined $f{attendees};
        if (my $no = $c->_guest_refusal($it, %f)) { return $c->_jerr(403, $no) }
        my $etag = defined $b->{etag} && length $b->{etag} ? "$b->{etag}" : $it->{etag};
        my $text = $occ ? $c->_override($it, $occ, %f) : $c->_rewrite($it, %f);
        my $fresh;
        if (defined $f{to_calendar} && $f{to_calendar} ne $it->{cal}{slug}) {
            # another calendar: the whole event moves (its changes with it); one occurrence cannot leave its series
            return $c->_jerr(400, 'One occurrence cannot move to another calendar: move the series (no recurrence_id).') if $occ;
            my $to = $c->_cal($f{to_calendar}) or return $c->_jerr(404, 'No such calendar (to_calendar).');
            return $c->_jerr(409, 'This event was changed somewhere else after you read it; read it again before changing it.', current => $c->_event_json($it)) if $etag ne $it->{etag};
            my ($err, $status);
            ($fresh, $err, $status) = $c->_move($it, $to, $text);
            return $c->_jerr($status, $err) if $err;
        }
        else {
            my $r = eval { $c->app->dav->put($c->me, $it->{href}, $text, etag => $etag) };
            return $c->_jerr(503, 'The calendar server refused the change: ' . _clean($@)) unless $r;
            return $c->_jerr(409, 'This event was changed somewhere else after you read it; read it again before changing it.', current => $c->_event_json($it, $occ)) if $r->{stale};
            ($fresh) = $c->_item($it->{cal}{slug}, $it->{file});
        }
        my $n = $fresh ? $c->_notify(old => $it, new => $fresh, notify => $f{notify}) : undef;
        my ($focc) = $fresh && $occ ? $c->_occurrence($fresh, $occ->{key}) : ();
        return $c->render(json => $fresh ? { %{ $c->_event_json($fresh, $focc) }, invitations => _notified_json($n) } : { ok => \1 });
    });
}
# ?notify=false on a delete: the guests are not told (a cancel is sent otherwise)
sub _notify_param ($c) { my $v = $c->param('notify'); return (defined $v && $v =~ /^(?:false|no|off|0)$/i) ? 0 : 1 }
sub api_remove ($c) {
    return $c->_api_page(sub {
        my ($it, $err) = $c->_item;
        return $c->render(json => { ok => \1, gone => \1 }) if !$it && $err eq 'No such event.';
        return $c->_jerr(($err =~ /did not answer/ ? 503 : 404), $err) unless $it;
        my $key = $c->param('recurrence_id') // '';
        my $etag = $c->param('etag');
        if (length $key) {
            my ($occ, $oerr) = $c->_occurrence($it, $key);
            return $c->_jerr(404, $oerr) if $oerr;
            my $r = eval { $c->app->dav->put($c->me, $it->{href}, $c->_exclude($it, $occ), etag => (defined $etag && length $etag ? $etag : $it->{etag})) };
            return $c->_jerr(503, 'The calendar server refused: ' . _clean($@)) unless $r;
            return $c->_jerr(409, 'This event was changed somewhere else after you read it; read it again before deleting it.') if $r->{stale};
            my ($fresh) = $c->_has_guests($it) ? $c->_item($it->{cal}{slug}, $it->{file}) : ();
            my $n = $fresh ? $c->_notify(old => $it, new => $fresh, notify => _notify_param($c)) : undef;
            return $c->render(json => { ok => \1, deleted => 'occurrence', recurrence_id => $key, invitations => _notified_json($n) });
        }
        my $r = eval { $c->app->dav->delete($c->me, $it->{href}, (defined $etag && length $etag ? (etag => $etag) : ())) };
        return $c->_jerr(503, 'The calendar server refused: ' . _clean($@)) unless $r;
        return $c->_jerr(409, 'This event was changed somewhere else after you read it; read it again before deleting it.') if $r->{stale};
        my $n = $c->_notify(old => $it, new => undef, notify => _notify_param($c));
        return $c->render(json => { ok => \1, deleted => ($it->{master}{props}{RRULE} ? 'series' : 'event'), invitations => _notified_json($n) });
    });
}
# the settings: the realm's zone and week start (features.calendar), the account's mail-links switches (null when the table is not there)
sub _settings_json ($c) {
    my $id = $c->my_id;
    my $s = defined $id ? eval { $c->mail_links->settings($id) } : undef;
    my $ai = $c->app->ai_enabled && $c->app->ai->configured ? 1 : 0;
    my $sha = Hearth::Calendar::AI::Consent::notice_sha256('auto');
    return { timezone => $c->tz, week_start => ($c->app->week_start ? 'sunday' : 'monday'), ai => _b($ai),
             mail_links => ($s ? { enabled => _b($s->{mail_links_enabled}), auto_propose => _b($s->{auto_propose} && ($s->{auto_consent} // '') eq $sha) } : undef) };
}
sub api_settings ($c) { $c->res->headers->cache_control('no-store'); return $c->render(json => $c->_settings_json) }
sub api_settings_set ($c) {
    my $b = $c->_jbody // return;
    my $id = $c->my_id // return $c->_jerr(403, 'No account for this request.');
    return $c->_jerr(400, 'mail_links is required: true or false') unless exists $b->{mail_links};
    return $c->_jerr(400, 'auto_propose is agreed to on the calendar\'s settings page, where the notice is; it cannot be turned on here') if $b->{auto_propose};
    my $ok = eval {
        my $store = $c->mail_links;
        if ($b->{mail_links}) { $store->set_links($id, 1) }
        else { $store->set_links($id, 0); $store->set_auto($id, undef) }
        1;
    };
    return $c->_jerr(503, 'The database did not answer; try again in a moment.') unless $ok;
    $c->res->headers->cache_control('no-store');
    return $c->render(json => $c->_settings_json);
}
sub api_suggestions ($c) {
    $c->res->headers->cache_control('no-store');
    return $c->_jerr(404, 'the calendar\'s AI is not turned on (features.calendar.ai.enabled): there are no suggestions') unless $c->app->ai_enabled;
    my $id = $c->my_id;
    my $list = defined $id ? eval { $c->mail_links->suggestions($id) } : undef;
    return $c->_jerr(503, 'The suggestions are not available right now (the database did not answer).') unless $list;
    my $items = $c->_suggestion_items($list);
    return $c->render(json => { items => $items, total => scalar @$items });
}
sub api_suggestion_save ($c) {
    return $c->_api_page(sub {
        return $c->_jerr(404, 'No calendar yet: make one first (POST /app/api/calendars).') unless @{ $c->cals };
        my $b = $c->_jbody;
        return $b unless ref $b eq 'HASH';
        # `calendar` (a slug, in the body or the query) saves into that calendar instead of the first
        my $slug = delete $b->{calendar} // $c->param('calendar');
        my $cal;
        if (defined $slug && length $slug) { $cal = $c->_cal("$slug") or return $c->_jerr(404, 'No such calendar: ' . (ref $slug ? 'the calendar must be a slug' : $slug) . ' is not one of your calendars (calendar-list names them).') }
        my ($made, $err, $status) = $c->_save_suggestion($c->my_id, $c->param('token'), $b, $cal);
        return $c->_jerr($status, $err) if $err;
        my ($it) = $c->_item($made->{cal}{slug}, "$made->{uid}.ics");
        return $c->render(json => ($it ? $c->_event_json($it) : { calendar => $made->{cal}{slug}, file => "$made->{uid}.ics", uid => $made->{uid}, title => $made->{title} }), status => 201);
    });
}
sub api_suggestion_dismiss ($c) {
    $c->res->headers->cache_control('no-store');
    my ($id, $token) = ($c->my_id, $c->param('token'));
    my $row = defined $id ? eval { $c->mail_links->link_for($token, $id) } : undef;
    return $c->_jerr(404, $NOT_VALID) unless $row;
    eval { $c->mail_links->dismiss($token, $id, Hearth::Calendar::MailExtract::sender_address($row->{sender})) };
    return $c->render(json => { ok => \1, token => $token });
}

# ---- guests and invitations (docs/calendar.md "Guests and invitations") ---------------------------------------------------------
# An event's guests are ATTENDEEs in its own .ics, the account the ORGANIZER; saving one with guests mails them the invitation
# (iTIP REQUEST, RFC 5546, as iMIP, RFC 6047) from the account's own address over the realm's submission port as the account
# (Hearth::Calendar::Post: a two-minute token of the calendar's OAuth client; Postfix counts it against the account's mail-out
# limit like any mail). A change the guests would notice sends an update (the SEQUENCE the edit raised), a guest taken off the
# list and a deleted event a CANCEL. A guest who is an account of this realm gets the invitation in the calendar's Invitations
# too (calendar.inbox): Yes or Maybe there puts the event in their calendar and sets their answer on the organizer's event at
# once. An answer by mail from anyone (Accept in Gmail, Outlook, Apple Mail, Thunderbird) reaches the organizer's INBOX, where
# the reply runner (`hearth calendar invite-replies`, Hearth::Calendar::Replies) reads it and sets that guest's answer.
sub _invites ($c) { my $s = eval { $c->app->invites }; return ($s && eval { $s->tables_ok }) ? $s : undef }
sub _account ($c) { return { account_id => $c->my_id, email => lc $c->me } }
# a VEVENT's RRULE, read without bringing an empty one to life (a later `if ($props->{RRULE})` would take it for a series)
sub _rrule ($ev) { my $r = $ev->{props}{RRULE}; return (ref $r eq 'ARRAY' && @$r && defined $r->[0]{value}) ? $r->[0]{value} : undef }
# the event's words for the mail: title, when (in the realm's zone), where, notes, how it repeats, the guests
sub _words ($c, $it) {
    my %f = $c->_fill($it);
    my $tz = $c->tz;
    my @sd = split /-/, $f{start_date}; my @ed = split /-/, $f{end_date};
    my ($s, $e) = $f{allday} ? ([@sd], [ ymd_from_days(days_from_ymd(@ed) + 1) ]) : ([ @sd, split(/:/, $f{start_time}) ], [ @ed, split(/:/, $f{end_time}) ]);
    my %rep = (daily => 'every day', weekly => 'every week', monthly => 'every month', yearly => 'every year', keep => 'by its own rule');
    return { title => $f{title}, when => Hearth::Calendar::Invite::when_words(start => $s, end => $e, tz => $tz), where => $f{location}, notes => $f{notes},
             repeats => $rep{ $f{repeat} } // '', guests => [ map { $_->{email} } @{ attendees_of($it->{master}{props}) } ] };
}
# when the event (the series) is over, as an epoch, for the reply runner's list; undef for a series with no end it can see
sub _ends_at ($c, $it) {
    return undef if defined _rrule($it->{master});
    my %f = $c->_fill($it);
    my @ed = split /-/, $f{end_date};
    return $f{allday} ? local_epoch($c->tz, ymd_from_days(days_from_ymd(@ed) + 1)) : local_epoch($c->tz, @ed, split(/:/, $f{end_time}), 0);
}
sub _starts_at ($c, $it) {
    my %f = $c->_fill($it);
    my @sd = split /-/, $f{start_date};
    return $f{allday} ? local_epoch($c->tz, @sd) : local_epoch($c->tz, @sd, split(/:/, $f{start_time}), 0);
}
# one message of iTIP to some guests: ($ok, $error)
sub _mail_itip ($c, $method, $text, $to, $words, %o) {
    return (1, undef) unless @$to;
    my $from = lc(delete $o{from} // $c->me);
    my ($raw) = eval { Hearth::Calendar::Invite::message(method => $method, organizer => { email => $from, name => $c->_my_name }, to => $to, ics => $text, event => $words, %o) };
    return (0, 'the invitation could not be written: ' . _clean($@)) unless $raw;
    my $ok = eval { $c->app->post->send(account => $c->_account, from => $from, to => [ map { ref $_ ? $_->{address} : $_ } @$to ], message => $raw); 1 };
    return $ok ? (1, undef) : (0, 'the invitation was not sent: ' . _clean($@));
}
# the guests of this realm among @emails: each gets the invitation (or the cancel) in the calendar's Invitations, and the copy in their
# calendar (when they said yes or maybe) follows the change
sub _deliver_local ($c, $method, $text, $it, @emails) {
    my $store = $c->_invites or return;
    my $m = $it->{master};
    my $uid = $m->{props}{UID}[0]{value} // return;
    my $seq = $m->{props}{SEQUENCE}[0]{value} // 0; $seq = 0 unless $seq =~ /^\d+$/;
    for my $e (@emails) {
        my $acct = eval { $store->resolve($e) } or next;
        next if $acct->{email} eq lc $c->me;
        my $row = eval { $store->deliver(account_id => $acct->{account_id}, address => $e, organizer_id => $c->my_id, organizer => lc $c->me, uid => $uid, sequence => $seq + ($method eq 'CANCEL' ? 1 : 0),
                                         ics => $text, summary => _trim(unescape($m->{props}{SUMMARY}[0]{value})), starts_at => $c->_starts_at($it), method => $method) } or next;
        next unless defined $row->{cal_slug} && defined $row->{file};
        my $href = Hearth::Calendar::DAV::user_path($acct->{email}) . Hearth::Calendar::DAV::esc($row->{cal_slug}) . '/' . Hearth::Calendar::DAV::esc($row->{file});
        my $dav = $c->app->dav;
        if ($method eq 'CANCEL') { eval { $dav->delete($acct->{email}, $href) }; eval { $store->answered($acct->{account_id}, $row->{invite_id}, 'cancelled', cal_slug => undef, file => undef) }; next }
        my $have = eval { $dav->get($acct->{email}, $href) } or next;
        eval { $dav->put($acct->{email}, $href, Hearth::Calendar::Invite::guest_copy($text, $e, $row->{state}, alarms_from => $have->{ics}, email => $acct->{email}), etag => $have->{etag}) };
    }
    return;
}
# after a write: the mail the change calls for, and the records. old => the item before (undef: a new event), new => the item as written
# (undef: deleted); notify => 0 sends nothing. Answers { sent => [..], updated => [..], cancelled => [..], error } or undef (no guests either side)
sub _notify ($c, %o) {
    my ($old, $new) = @o{qw(old new)};
    my $orgs = [ grep { $_ } map { $_ ? organizer_of($_->{master}{props}) : undef } $old, $new ];
    return undef unless grep { lc $_->{email} eq lc $c->me } @$orgs;
    my @was = $old ? @{ attendees_of($old->{master}{props}) } : ();
    my @now = $new ? @{ attendees_of($new->{master}{props}) } : ();
    return undef unless @was || @now;
    my %now = map { $_->{email} => 1 } @now;
    my %was = map { $_->{email} => 1 } @was;
    my @removed = grep { !$now{ $_->{email} } } @was;
    my %r = (sent => [], updated => [], cancelled => [], error => undef);
    my $store = $c->_invites;
    my $uid = ($new // $old)->{master}{props}{UID}[0]{value};
    my $addr = sub (@g) { return [ map { { address => $_->{email}, name => $_->{name} } } @g ] };
    my @err;
    if (($o{notify} // 1) && $new && @now) {
        my $text = itip_request($new->{v});
        my $words = $c->_words($new);
        my @fresh = grep { !$was{ $_->{email} } } @now;
        my @known = grep { $was{ $_->{email} } } @now;
        # the guests who had it get an update only when something they would see changed (a reminder or an answer recorded is the organizer's)
        @known = () if $old && Hearth::Calendar::Invite::itip_signature(itip_request($old->{v})) eq Hearth::Calendar::Invite::itip_signature($text) && !$o{force};
        if ($o{only}) { my %on = map { $_ => 1 } @{ $o{only} }; @fresh = grep { $on{ $_->{email} } } @fresh; @known = grep { $on{ $_->{email} } } @known }
        my ($ok1, $e1) = $c->_mail_itip('REQUEST', $text, $addr->(@fresh), $words);
        push @{ $r{sent} }, map { $_->{email} } @fresh if $ok1; push @err, $e1 if $e1;
        my ($ok2, $e2) = $c->_mail_itip('REQUEST', $text, $addr->(@known), $words, update => 1);
        push @{ $r{updated} }, map { $_->{email} } @known if $ok2; push @err, $e2 if $e2;
        $c->_deliver_local('REQUEST', $text, $new, map { $_->{email} } @fresh, @known);
    }
    if (($o{notify} // 1) && @removed && $old) {
        my $text = itip_cancel($old->{v}, attendees => \@removed, ($new ? (sequence => (($new->{master}{props}{SEQUENCE}[0]{value} // 0) =~ /^(\d+)$/ ? $1 : 1)) : ()));
        my ($ok, $e) = $c->_mail_itip('CANCEL', $text, $addr->(@removed), $c->_words($old));
        push @{ $r{cancelled} }, map { $_->{email} } @removed if $ok; push @err, $e if $e;
        $c->_deliver_local('CANCEL', $text, $old, map { $_->{email} } @removed);
    }
    if ($store && defined $uid) {
        eval {
            if ($new && @now) {
                my $seq = $new->{master}{props}{SEQUENCE}[0]{value} // 0;
                $store->sent($c->my_id, uid => $uid, cal_slug => $new->{cal}{slug}, file => $new->{file}, sequence => ($seq =~ /^\d+$/ ? $seq : 0),
                             summary => _trim(unescape($new->{master}{props}{SUMMARY}[0]{value})), guests => scalar @now, ends_at => $c->_ends_at($new));
            }
            else { $store->gone($c->my_id, $uid) }
            1;
        };
    }
    $r{error} = join('; ', @err) if @err;
    return \%r;
}
sub _notified_json ($n) { return undef unless $n; return { sent => $n->{sent}, updated => $n->{updated}, cancelled => $n->{cancelled}, error => $n->{error} } }
# the words of a notification for the page's flash: " Invitations sent to 2 guests." and the like
sub _notified_words ($n) {
    return '' unless $n;
    my @w;
    push @w, 'invitation sent to ' . _people_n(scalar @{ $n->{sent} }) if @{ $n->{sent} };
    push @w, 'update sent to ' . _people_n(scalar @{ $n->{updated} }) if @{ $n->{updated} };
    push @w, 'cancellation sent to ' . _people_n(scalar @{ $n->{cancelled} }) if @{ $n->{cancelled} };
    my $s = @w ? ' ' . ucfirst(join(', ', @w)) . '.' : '';
    $s .= " But: $n->{error}." if $n->{error};
    return $s;
}
sub _people_n ($n) { return $n == 1 ? '1 guest' : "$n guests" }
# does a write touch guests? (the event had some, or the change names some): only then is the event read back and the mail weighed
sub _has_guests ($c, $it, %f) { return ($it->{master}{props}{ATTENDEE} || (ref $f{attendees} eq 'ARRAY' && @{ $f{attendees} })) ? 1 : 0 }
# the guests a change may touch: refused when the account is a guest of the event (only the organizer changes the list)
sub _guest_refusal ($c, $it, %f) {
    return undef unless $it && defined $f{attendees};
    my $org = organizer_of($it->{master}{props});
    return undef if !$org || lc $org->{email} eq lc $c->me;
    return "You are a guest of this event; only its organizer ($org->{email}) changes the guests.";
}
# the guests the input names, less the account itself (an organizer is no guest of their own event)
sub _drop_me ($c, $g) { return $g unless ref $g eq 'ARRAY'; my $me = lc $c->me; return [ grep { $_->{email} ne $me } @$g ] }

# ---- moving an event to another calendar --------------------------------------------------------------------------------------------
# the file as it is now ($text: already rewritten) into the other calendar under the same name, then the old one deleted (If-Match):
# ($new_item, undef) or (undef, 'why', $status)
sub _move ($c, $it, $to, $text) {
    my $href = $to->{href} . Hearth::Calendar::DAV::esc($it->{file});
    my $r = eval { $c->app->dav->put($c->me, $href, $text, create => 1) };
    return (undef, 'The calendar server refused the move: ' . _clean($@), 503) unless $r;
    return (undef, "$to->{name} has an event of that file name already; nothing was moved.", 409) if $r->{stale};
    my $d = eval { $c->app->dav->delete($c->me, $it->{href}, etag => $it->{etag}) };
    if (!$d || $d->{stale}) {
        eval { $c->app->dav->delete($c->me, $href) };      # back as it was: the copy goes, the original stays
        return (undef, 'This event was changed somewhere else after you read it; nothing was moved.', 409) if $d;
        return (undef, 'The calendar server refused the move: ' . _clean($@), 503);
    }
    my $store = $c->_invites;
    my $uid = $it->{master}{props}{UID}[0]{value};
    eval { $store->moved($c->my_id, $uid, $to->{slug}, $it->{file}) } if $store && defined $uid;
    my ($fresh) = $c->_item($to->{slug}, $it->{file});
    return ($fresh, undef);
}

# ---- the JSON family: calendars, guests, invitations ------------------------------------------------------------------------------
# PATCH /app/api/calendars/<slug> {name, color}: what a phone's "Edit calendar" does (PROPPATCH displayname, calendar-color)
sub _calendar_props ($c, $b) {
    my %p;
    if (exists $b->{name}) { my $n = _trim($b->{name} // ''); $n =~ s/\s+/ /g; return (error => 'A name of 1 to 100 characters is needed.') unless !ref $b->{name} && length $n && length $n <= 100; $p{name} = $n }
    if (exists $b->{color}) {
        my $col = $b->{color} // '';
        return (error => 'color is #RRGGBB') unless !ref $col && $col =~ /^#?([0-9A-Fa-f]{6})$/;
        $p{color} = '#' . uc $1;
    }
    return (error => 'Say what to change: name, color or both.') unless %p;
    return %p;
}
sub api_calendar_change ($c) {
    return $c->_api_page(sub {
        my $cal = $c->_cal($c->param('cal') // '') or return $c->_jerr(404, 'No such calendar.');
        my $b = $c->_jbody // return;
        my %p = $c->_calendar_props($b);
        return $c->_jerr(400, $p{error}) if $p{error};
        my $r = eval { $c->app->dav->proppatch($c->me, $cal->{href}, %p) };
        return $c->_jerr(503, 'The calendar server refused: ' . _clean($@)) unless $r;
        delete $c->stash->{cals};
        my $now = $c->_cal($cal->{slug}) // { %$cal, %p };
        return $c->render(json => { slug => $now->{slug}, name => $now->{name}, color => $now->{color} });
    });
}
# DELETE /app/api/calendars/<slug>?confirm=true: the calendar and every event in it, for good (Radicale keeps no trash: a phone's
# delete is final too); never the last one; the guests of the account's own invitations in it are told it is cancelled
sub _remove_calendar ($c, $cal) {
    my $cals = $c->cals;
    return (undef, 'This is your only calendar; make another one before deleting it (a phone and the page need one to put new events in).', 409) if @$cals < 2;
    my $items = eval { $c->app->dav->items($c->me, $cal->{href}) };
    return (undef, 'The calendar server did not answer: ' . _clean($@), 503) unless $items;
    my (@cancelled, @errors);
    for my $item (@$items) {
        my ($file) = $item->{href} =~ m{([^/]+)/?$};
        my ($it) = $c->_item($cal->{slug}, Hearth::Calendar::DAV::unesc($file // ''));
        next unless $it && $it->{master}{props}{ATTENDEE};
        my $n = $c->_notify(old => $it, new => undef);
        push @cancelled, @{ $n->{cancelled} } if $n; push @errors, $n->{error} if $n && $n->{error};
    }
    my $r = eval { $c->app->dav->delete($c->me, $cal->{href}) };
    return (undef, 'The calendar server refused: ' . _clean($@), 503) unless $r;
    delete $c->stash->{cals};
    return ({ deleted => $cal->{slug}, name => $cal->{name}, events => scalar @$items, cancelled => \@cancelled, (@errors ? (error => join '; ', @errors) : ()) }, undef);
}
sub api_calendar_remove ($c) {
    return $c->_api_page(sub {
        my $cal = $c->_cal($c->param('cal') // '') or return $c->_jerr(404, 'No such calendar.');
        return $c->_jerr(400, 'Deleting a calendar deletes every event in it, for good: send confirm=true to say so.') unless ($c->param('confirm') // '') =~ /^(?:true|1|yes)$/i;
        my ($r, $err, $status) = $c->_remove_calendar($cal);
        return $c->_jerr($status, $err) if $err;
        return $c->render(json => { ok => \1, %$r });
    });
}
# POST /app/api/events/<cal>/<file>/invite {to: [addresses]}: the invitation again -- to every guest, or to the ones named
sub api_invite_resend ($c) {
    return $c->_api_page(sub {
        my ($it, $occ) = $c->_api_item; return unless $it;
        my $b = $c->_jbody // return;
        my $org = organizer_of($it->{master}{props});
        my @g = @{ attendees_of($it->{master}{props}) };
        return $c->_jerr(400, 'This event has no guests: add some with calendar-update (attendees).') unless @g;
        return $c->_jerr(403, "You are a guest of this event; only its organizer ($org->{email}) sends its invitations.") if $org && lc $org->{email} ne lc $c->me;
        my @only;
        if (defined $b->{to}) {
            my ($l, $e) = parse_attendees($b->{to}); return $c->_jerr(400, $e) if $e;
            my %is = map { $_->{email} => 1 } @g;
            my @not = grep { !$is{ $_->{email} } } @$l;
            return $c->_jerr(400, "$not[0]{email} is not a guest of this event (add guests with calendar-update)") if @not;
            @only = map { $_->{email} } @$l;
        }
        my $fresh = $it;
        unless ($org) {      # guests from a phone or an import with no ORGANIZER: the account becomes it before anything is sent
            my $text = $c->_rewrite($it, $c->_fill_fields($it), attendees => \@g);
            my $r = eval { $c->app->dav->put($c->me, $it->{href}, $text, etag => $it->{etag}) };
            return $c->_jerr(503, 'The calendar server refused: ' . _clean($@)) unless $r;
            return $c->_jerr(409, 'This event was changed somewhere else after you read it; read it again first.') if $r->{stale};
            ($fresh) = $c->_item($it->{cal}{slug}, $it->{file});
        }
        my $n = $c->_notify(old => undef, new => $fresh, (@only ? (only => \@only) : ()));
        return $c->render(json => { ok => ($n && !$n->{error} ? \1 : \0), invitations => _notified_json($n) }, status => ($n && $n->{error} ? 502 : 200));
    });
}
# the form's fields of a stored event, for a rewrite that changes nothing the form knows (repeat kept as it is)
sub _fill_fields ($c, $it) {
    my %f = $c->_fill($it);
    return $c->_validate(%f, repeat => 'keep', back => '', cal => $it->{cal}{slug});
}
# POST /app/api/events/<cal>/<file>/attendee-status {email, status, recurrence_id?}: a guest's answer set by hand. As the organizer: that
# guest's answer on the event (no mail). As a guest (the event's ORGANIZER is someone else, email your own address on it): your answer
# on your copy, and the organizer told -- at once when they are an account here, else by mail (an iTIP REPLY from your address)
my %PARTSTAT = map { $_ => 1 } qw(accepted declined tentative needs-action);
sub _attendee_status ($c, $it, $email, $status, %o) {
    $email = valid_email($email) // return (undef, 'email is the guest\'s address', 400);
    $status = lc($status // '');
    return (undef, 'status is accepted, declined, tentative or needs-action', 400) unless $PARTSTAT{$status};
    my $org = organizer_of($it->{master}{props});
    my $mine = !$org || lc $org->{email} eq lc $c->me;
    if (!$mine) {
        # a guest answers for themselves: the address must be the account's own (its address, or one of its masked addresses)
        my $store = $c->_invites;
        my $who = $store ? eval { $store->resolve($email) } : undef;
        my $own = $email eq lc $c->me || ($who && defined $c->my_id && $who->{account_id} == $c->my_id);
        return (undef, "Only the organizer ($org->{email}) sets another guest's answer; yours is the address you were invited at.", 403) unless $own;
    }
    my ($text, $n) = Hearth::Calendar::Invite::set_partstat($it->{ics}, $email, $status);
    return (undef, "$email is not a guest of this event.", 404) unless $n;
    my $r = eval { $c->app->dav->put($c->me, $it->{href}, $text, etag => $it->{etag}) };
    return (undef, 'The calendar server refused: ' . _clean($@), 503) unless $r;
    return (undef, 'This event was changed somewhere else after you read it; read it again first.', 409) if $r->{stale};
    my ($fresh) = $c->_item($it->{cal}{slug}, $it->{file});
    my %told;
    if (!$mine && $status ne 'needs-action') {
        # the organizer of this realm: their event at once; anyone else: a REPLY by mail from the guest's own address
        my $store = $c->_invites;
        my $uid = $it->{master}{props}{UID}[0]{value};
        my $oacct = $store ? eval { $store->resolve($org->{email}) } : undef;
        my $ev = $oacct && defined $uid ? eval { $store->event($oacct->{account_id}, $uid) } : undef;
        if ($ev) { $told{organizer} = $c->_tell_organizer($oacct, $ev, $email, $status) ? 'updated' : 'not updated' }
        else {
            my $reply = Hearth::Calendar::Invite::itip_reply($it->{v}, $email, $status);
            my ($ok, $e) = $reply ? $c->_mail_itip('REPLY', $reply, [ { address => $org->{email}, name => $org->{name} } ], $c->_words($it), answer => $status, from => $email) : (0, 'nothing to answer');
            $told{organizer} = $ok ? 'mailed' : 'not mailed'; $told{error} = $e if $e;
        }
    }
    return ({ event => $fresh, %told }, undef);
}
# the organizer's own stored event of an invitation (a realm organizer: calendar.invites says where it is), for its reminders; undef
# when it cannot be read
sub _organizer_ics ($c, $row) {
    my $store = $c->_invites or return undef;
    return undef unless defined $row->{organizer_id} && defined $row->{organizer};
    my $ev = eval { $store->event($row->{organizer_id}, $row->{uid}) } or return undef;
    my $href = Hearth::Calendar::DAV::user_path($row->{organizer}) . Hearth::Calendar::DAV::esc($ev->{cal_slug}) . '/' . Hearth::Calendar::DAV::esc($ev->{file});
    my $have = eval { $c->app->dav->get($row->{organizer}, $href) } or return undef;
    return $have->{ics};
}
# a realm organizer's event: that guest's answer set over CalDAV as the organizer (calendar.invites says where the event is)
sub _tell_organizer ($c, $oacct, $ev, $address, $status) {
    my $href = Hearth::Calendar::DAV::user_path($oacct->{email}) . Hearth::Calendar::DAV::esc($ev->{cal_slug}) . '/' . Hearth::Calendar::DAV::esc($ev->{file});
    my $dav = $c->app->dav;
    for (1 .. 2) {      # once more when someone wrote in between
        my $have = eval { $dav->get($oacct->{email}, $href) } or return 0;
        my ($text, $n) = Hearth::Calendar::Invite::set_partstat($have->{ics}, $address, $status);
        return 0 unless $n;
        my $r = eval { $dav->put($oacct->{email}, $href, $text, etag => $have->{etag}) } or return 0;
        return 1 unless $r->{stale};
    }
    return 0;
}
sub api_attendee_status ($c) {
    return $c->_api_page(sub {
        my ($it) = $c->_api_item; return unless $it;
        my $b = $c->_jbody // return;
        my ($r, $err, $status) = $c->_attendee_status($it, $b->{email} // $c->me, $b->{status});
        return $c->_jerr($status, $err) if $err;
        return $c->render(json => { ($r->{event} ? %{ $c->_event_json($r->{event}) } : ()), (defined $r->{organizer} ? (organizer_told => $r->{organizer}) : ()), (defined $r->{error} ? (error => $r->{error}) : ()) });
    });
}
# the account's invitations from organizers of this realm
sub _invitation_json ($c, $row) {
    my $v = Hearth::Calendar::ICal::parse_vobject($row->{ics} // '');
    my ($ev) = grep { $_->{tag} eq 'VEVENT' } @{ $v->{items} };
    my $p = $ev ? parse_props($ev->{lines}) : {};
    my $tz = $c->tz;
    my ($start, $end, $allday);
    if (my $s = $p->{DTSTART} && parse_dt($p->{DTSTART}[0]{value}, $p->{DTSTART}[0]{params})) {
        $allday = $s->{time} ? 0 : 1;
        my $e = $p->{DTEND} && parse_dt($p->{DTEND}[0]{value}, $p->{DTEND}[0]{params});
        my $conv = sub ($d) { return [ @{ $d->{date} } ] unless $d->{time}; return epoch_local($tz, local_epoch(_zone_of($d, $tz), @{ $d->{date} }, @{ $d->{time} })) };
        $start = _iso_dt($tz, @{ $conv->($s) });
        $end = $e ? _iso_dt($tz, @{ $conv->($e) }) : undef;
    }
    my %st = (new => 'needs-action');
    return { invitation_id => $row->{invite_id} + 0, state => $row->{state}, rsvp_status => $st{ $row->{state} } // $row->{state}, uid => $row->{uid}, address => $row->{address},
             organizer => organizer_of($p) // { email => $row->{organizer}, name => undef }, title => _trim(unescape($p->{SUMMARY}[0]{value})) || $row->{summary},
             location => _trim(unescape($p->{LOCATION}[0]{value})), description => _trim(unescape($p->{DESCRIPTION}[0]{value})), start => $start, end => $end, all_day => _b($allday),
             recurring => _b($p->{RRULE}), attendees => _guests_json(attendees_of($p)), calendar => $row->{cal_slug}, file => $row->{file},
             received_at => _iso($row->{received_at}), answered_at => _iso($row->{answered_at}) };
}
sub api_invitations ($c) {
    $c->res->headers->cache_control('no-store');
    my $store = $c->_invites or return $c->_jerr(503, 'Invitations are not available right now (the database did not answer, or the schema is not migrated).');
    my $rows = eval { $store->inbox($c->my_id, all => (($c->param('all') // '') =~ /^(?:1|true|yes)$/i ? 1 : 0)) } // return $c->_jerr(503, 'The database did not answer.');
    my @items = map { $c->_invitation_json($_) } @$rows;
    return $c->render(json => { items => \@items, total => scalar @items, waiting => scalar(grep { $_->{state} eq 'new' } @items) });
}
# an answer to an invitation of this realm: Yes/Maybe puts the event into a calendar of the account's (the one named, the one it is in
# already, else the first) with the answer on it; No takes it out; the organizer's event gets the answer at once either way
sub _answer_invitation ($c, $iid, $answer, $slug = undef) {
    my $store = $c->_invites or return (undef, 'Invitations are not available right now.', 503);
    my $row = eval { $store->inbox_item($c->my_id, $iid) } or return (undef, 'No such invitation.', 404);
    $answer = lc($answer // '');
    $answer = 'accepted' if $answer =~ /^(?:yes|accept)$/; $answer = 'declined' if $answer =~ /^(?:no|decline)$/; $answer = 'tentative' if $answer =~ /^(?:maybe)$/;
    return (undef, 'answer is accepted, tentative or declined (yes, maybe, no)', 400) unless $answer =~ /^(?:accepted|tentative|declined)$/;
    return (undef, 'The organizer cancelled this event.', 409) if $row->{state} eq 'cancelled';
    my $dav = $c->app->dav;
    my ($cal_slug, $file) = @$row{qw(cal_slug file)};
    my $made;               # the slug of a first calendar made for this answer
    if ($answer eq 'declined') {
        if (defined $cal_slug && defined $file && (my $cal = $c->_cal($cal_slug))) { eval { $dav->delete($c->me, $cal->{href} . Hearth::Calendar::DAV::esc($file)) } }
        ($cal_slug, $file) = (undef, undef);
    }
    else {
        my $cal = (defined $slug && length $slug) ? ($c->_cal($slug) // return (undef, 'No such calendar.', 404)) : ((defined $cal_slug ? $c->_cal($cal_slug) : undef) // $c->cals->[0]);
        unless ($cal) {         # no calendar yet (a phone that never opened the calendar): its first one is made for the answer
            ($cal, my ($why, $st)) = $c->_first_calendar;
            return (undef, $why, $st) unless $cal;
            $made = $cal->{slug};
        }
        my $old;                # the guest's own copy where it was: its reminders stay the guest's
        if (defined $cal_slug && defined $file && (my $was = $c->_cal($cal_slug))) { $old = eval { $dav->get($c->me, $was->{href} . Hearth::Calendar::DAV::esc($file)) } }
        if (defined $cal_slug && $cal_slug ne $cal->{slug} && (my $was = $c->_cal($cal_slug))) { eval { $dav->delete($c->me, $was->{href} . Hearth::Calendar::DAV::esc($file)) } }
        $file //= Digest::SHA::sha1_hex($row->{uid}) . '.ics';
        my $href = $cal->{href} . Hearth::Calendar::DAV::esc($file);
        my $have = eval { $dav->get($c->me, $href) };
        # the reminders: the guest's own when the event is in their calendar already, else the organizer's (a realm organizer's event)
        my $alarms_from = ($have // $old) ? ($have // $old)->{ics} : $c->_organizer_ics($row);
        my $text = Hearth::Calendar::Invite::guest_copy($row->{ics}, $row->{address}, $answer, alarms_from => $alarms_from, email => lc $c->me);
        my $r = eval { $dav->put($c->me, $href, $text, ($have ? (etag => $have->{etag}) : (create => 1))) };
        return (undef, 'The calendar server refused: ' . _clean($@), 503) unless $r && !$r->{stale};
        ($cal_slug, $file) = ($cal->{slug}, $file);
    }
    eval { $store->answered($c->my_id, $iid, $answer, cal_slug => $cal_slug, file => $file) };
    my $told = 0;
    if (defined $row->{organizer_id}) {
        my $ev = eval { $store->event($row->{organizer_id}, $row->{uid}) };
        $told = $c->_tell_organizer({ account_id => $row->{organizer_id}, email => $row->{organizer} }, $ev, $row->{address}, $answer) if $ev;
    }
    my $now = eval { $store->inbox_item($c->my_id, $iid) } // { %$row, state => $answer, cal_slug => $cal_slug, file => $file };
    return ({ %{ $c->_invitation_json($now) }, organizer_told => _b($told), (defined $made ? (calendar_made => $made) : ()) }, undef);
}
sub api_invitation_answer ($c) {
    return $c->_api_page(sub {
        my $b = $c->_jbody // return;
        my ($r, $err, $status) = $c->_answer_invitation($c->param('id'), $b->{answer}, $b->{calendar});
        return $c->_jerr($status, $err) if $err;
        return $c->render(json => $r);
    });
}

# ---- the same on the pages ------------------------------------------------------------------------------------------------------------
sub calendars_page ($c) {
    return $c->_page(sub {
        $c->_common;
        $c->stash(cals => $c->cals, view => 'calendars');
        return $c->render('calendars');
    });
}
sub calendar_edit ($c) {
    return $c->_page(sub {
        my $cal = $c->_cal($c->param('cal') // '') or return $c->render(text => "No such calendar.\n", status => 404);
        my %p = $c->_calendar_props({ name => $c->param('name'), color => $c->param('color') });
        if ($p{error}) { $c->flash(error => $p{error}); return $c->redirect_to('/app/calendars') }
        my $r = eval { $c->app->dav->proppatch($c->me, $cal->{href}, %p) };
        $c->flash($r ? (notice => "Saved \"$p{name}\".") : (error => 'The calendar server refused: ' . _clean($@)));
        return $c->redirect_to('/app/calendars');
    });
}
sub calendar_delete ($c) {
    return $c->_page(sub {
        my $cal = $c->_cal($c->param('cal') // '') or return $c->render(text => "No such calendar.\n", status => 404);
        unless ($c->param('confirm')) { $c->flash(error => "Tick the box to say that every event in \"$cal->{name}\" goes too."); return $c->redirect_to('/app/calendars') }
        my ($r, $err) = $c->_remove_calendar($cal);
        $c->flash($err ? (error => $err) : (notice => "Deleted the calendar \"$cal->{name}\" and its $r->{events} event" . ($r->{events} == 1 ? '' : 's') . '.'
                  . (@{ $r->{cancelled} } ? ' Cancellation sent to ' . _people_n(scalar @{ $r->{cancelled} }) . '.' : '')));
        return $c->redirect_to('/app/calendars');
    });
}
sub event_answer ($c) {
    return $c->_page(sub {
        my ($it, $err) = $c->_item;
        return $c->render(text => "$err\n", status => ($err =~ /did not answer/ ? 503 : 404)) unless $it;
        my $back = ($c->param('back') // '') =~ m{^/app/[^\s]*$} ? $c->param('back') : '/app/';
        my ($r, $e) = $c->_attendee_status($it, $c->param('email') // $c->me, $c->param('status'));
        my %w = (accepted => 'yes', declined => 'no', tentative => 'maybe', 'needs-action' => 'no answer yet');
        $c->flash($e ? (error => $e) : (notice => 'Your answer: ' . ($w{ lc($c->param('status') // '') } // '') . '.' . (($r->{organizer} // '') eq 'mailed' ? ' The organizer was told by mail.' : ($r->{organizer} // '') eq 'updated' ? ' The organizer\'s calendar shows it.' : '') . ($r->{error} ? " But: $r->{error}." : '')));
        return $c->redirect_to('/app/e/' . Mojo::Util::url_escape($it->{cal}{slug}) . '/' . Mojo::Util::url_escape($it->{file}) . '?back=' . Mojo::Util::url_escape($back));
    });
}
sub event_invite_resend ($c) {
    return $c->_page(sub {
        my ($it, $err) = $c->_item;
        return $c->render(text => "$err\n", status => ($err =~ /did not answer/ ? 503 : 404)) unless $it;
        my $n = $c->_notify(old => undef, new => $it);
        $c->flash($n && !$n->{error} ? (notice => 'Sent again.' . _notified_words($n)) : (error => 'Nothing was sent' . ($n && $n->{error} ? ": $n->{error}" : ': you are not the organizer, or the event has no guests') . '.'));
        return $c->redirect_to('/app/e/' . Mojo::Util::url_escape($it->{cal}{slug}) . '/' . Mojo::Util::url_escape($it->{file}));
    });
}
sub invitation_answer ($c) {
    return $c->_page(sub {
        my ($r, $err) = $c->_answer_invitation($c->param('id'), $c->param('answer'), $c->param('calendar'));
        my %w = (accepted => 'Added to your calendar: yes.', tentative => 'Added to your calendar: maybe.', declined => 'Declined.');
        $c->flash($err ? (error => $err) : (notice => ($w{ $r->{state} } // 'Saved.') . ($r->{organizer_told} ? ' The organizer\'s calendar shows your answer.' : '')));
        return $c->redirect_to('/app/suggestions');
    });
}

1;

package Hearth::Calendar::App;   # the templates below belong to the app class, not the controller

__DATA__

@@ layouts/calendar.html.ep
<!doctype html>
<html lang="en"><head><%= theme_head(title()) %>
<style>
.banner{margin-bottom:var(--space-4);overflow-wrap:anywhere}
nav.when{display:flex;flex-wrap:wrap;gap:var(--space-2);align-items:center;margin-bottom:var(--space-4)}
nav.when h2{font-size:var(--app-lg);margin:0 var(--space-2);min-width:11em}
nav.when .views{display:flex;gap:var(--space-1);margin-left:auto}
nav.when .views a{display:inline-flex;align-items:center;min-height:40px;padding:0 var(--space-3);border-radius:var(--radius-md);color:var(--text-secondary);font-size:var(--app-sm)}
nav.when .views a:hover{background:var(--surface-hover);color:var(--silver-bright)}nav.when .views a.on{background:var(--surface);color:var(--silver-bright);box-shadow:inset 0 -2px 0 var(--silver-medium)}
.app__main .btn{min-height:40px;min-width:40px}
aside.cals form{display:flex;flex-direction:column;gap:var(--space-1)}
aside.cals .check{display:flex;align-items:center;gap:var(--space-2);min-height:40px;padding:0 var(--space-3);border-radius:var(--radius-md);color:var(--text-secondary)}aside.cals .check:hover{background:var(--surface-hover);color:var(--text-primary)}
aside.cals .btn{margin:var(--space-2) var(--space-3) 0;align-self:flex-start}
aside.cals .banner{margin:var(--space-3) var(--space-2) 0}aside.cals p.hint{margin:var(--space-4) var(--space-3) 0;font-size:var(--app-xs);color:var(--text-muted);overflow-wrap:anywhere}
.dot{display:inline-block;width:.8em;height:.8em;border-radius:50%;background:var(--c);flex:none}
.grid{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));border:1px solid var(--border);border-radius:var(--radius-md);overflow:hidden;background:var(--surface)}
.grid .hd{font-size:var(--app-xs);color:var(--text-muted);text-transform:uppercase;letter-spacing:var(--tracking-wider);text-align:center;padding:var(--space-2) 0;border-right:1px solid var(--border);border-bottom:1px solid var(--border);background:var(--black-secondary)}
.grid>:nth-child(7n){border-right:0}
.cell{min-height:6.5em;border-right:1px solid var(--border);border-bottom:1px solid var(--border);padding:var(--space-1) var(--space-1) var(--space-2);overflow:hidden}
.cell.other{background:var(--black-primary);color:var(--text-muted)}
.cell .n{font-size:var(--app-sm);text-align:right}.cell .n a{color:inherit;display:inline-flex;align-items:center;justify-content:center;min-width:1.9em;height:1.9em;border-radius:50%}
.cell .n a:hover{background:var(--surface-hover)}.cell.today .n a{background:var(--silver-bright);color:var(--black-primary);font-weight:var(--weight-semibold)}
.cell.other .n a{color:var(--text-muted)}.week .cell{min-height:14em}
a.ev{display:block;font-size:var(--app-xs);line-height:1.3;color:var(--text-primary);padding:2px var(--space-1);margin:2px 0;border-radius:var(--radius-sm);border-left:3px solid var(--c);background:color-mix(in srgb,var(--c) 22%,var(--surface));white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
a.ev:hover{background:color-mix(in srgb,var(--c) 40%,var(--surface));color:var(--silver-bright)}
a.ev.allday{background:var(--c);color:var(--silver-bright)}a.ev.allday:hover{filter:brightness(1.15)}
a.ev .t{color:var(--text-secondary);font-variant-numeric:tabular-nums;margin-right:.25em}a.ev.allday .t{color:inherit;opacity:.85}a.ev.cont{opacity:.75}a.ev .r{font-size:.85em;opacity:.7}
ul.day{list-style:none}ul.day li{display:flex;gap:var(--space-3);align-items:baseline;padding:var(--space-3) 0;border-bottom:1px solid var(--border)}
ul.day .t{flex:0 0 7.5em;color:var(--text-secondary);font-variant-numeric:tabular-nums;font-size:var(--app-sm)}ul.day .dot{position:relative;top:.05em}ul.day li>span:last-child{flex:1 1 0;min-width:0;overflow-wrap:anywhere}
ul.day a{color:var(--text-primary);font-weight:var(--weight-medium)}ul.day a:hover{color:var(--silver-bright);text-decoration:underline}ul.day .where{color:var(--text-secondary);font-size:var(--app-sm)}ul.day .cn{color:var(--text-muted);font-size:var(--app-xs)}
form.ev{max-width:36rem}form.ev .title{font-size:var(--app-md)}form.ev .row{display:flex;flex-wrap:wrap;align-items:flex-start;gap:0 var(--space-4)}form.ev .row>div{flex:1 1 10rem}form.ev .row>div.tm{flex:0 1 8rem}
form.ev .check{min-height:40px;margin-bottom:var(--space-3)}form.ev .form-textarea{min-height:7rem}form.ev .cal-name{display:flex;align-items:center;gap:var(--space-2);min-height:40px}
.bar{display:flex;flex-wrap:wrap;gap:var(--space-2);align-items:center;margin:var(--space-4) 0}.bar form{display:contents}.bar .sp{flex:1 1 auto}.bar small{color:var(--text-muted)}
.conflict{border-left:3px solid var(--error);max-width:36rem;margin:var(--space-4) 0}.conflict h3{margin-bottom:var(--space-1)}.conflict p{color:var(--text-secondary)}
nav.scope{display:inline-flex;max-width:100%;border:1px solid var(--border);border-radius:var(--radius-md);padding:2px;margin-bottom:var(--space-4);background:var(--black-secondary)}
nav.scope a{display:inline-flex;align-items:center;min-height:36px;padding:0 var(--space-3);border-radius:var(--radius-sm);color:var(--text-secondary);font-size:var(--app-sm);white-space:nowrap}
nav.scope a:hover{background:var(--surface-hover);color:var(--silver-bright)}nav.scope a.on{background:var(--surface);color:var(--silver-bright);box-shadow:inset 0 -2px 0 var(--silver-medium)}
section.ai,section.maillink{max-width:36rem;margin-bottom:var(--space-5)}section.ai h3,section.maillink h3{margin-bottom:var(--space-2)}section.maillink details pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;font-size:var(--app-sm);color:var(--text-secondary);margin:var(--space-2) 0}ul.sugg{list-style:none;padding:0;margin:var(--space-3) 0;max-width:44rem}ul.sugg li{padding:var(--space-3);border:1px solid var(--border);border-radius:var(--radius-md);margin-bottom:var(--space-3);overflow-wrap:anywhere}ul.sugg form{display:inline}pre.ai-notice{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;font-size:var(--app-sm);color:var(--text-secondary);border-left:3px solid var(--border);padding:var(--space-2) var(--space-3);margin:var(--space-3) 0}
ul.ai-facts{list-style:none;padding:0;margin:var(--space-2) 0}ul.ai-facts li{padding:var(--space-1) 0;overflow-wrap:anywhere}
p.hint{color:var(--text-secondary)}code{font-size:var(--app-sm);overflow-wrap:anywhere}
@media (max-width:860px){aside.cals{flex-wrap:wrap}aside.cals form{flex-direction:row;flex-wrap:wrap;align-items:center;gap:0 var(--space-1)}aside.cals .btn{margin:0 0 0 var(--space-2);align-self:center}aside.cals p.hint{flex:1 1 100%;margin:var(--space-2) var(--space-3) 0}aside.cals .banner{flex:1 1 100%}}
@media (max-width:640px){nav.scope{display:flex}nav.scope a{flex:1 1 0;justify-content:center;white-space:normal;text-align:center}}
@media (max-width:640px){.grid{display:block;border:0;background:none;border-radius:0}.grid .hd{display:none}.cell{min-height:0;border:0;border-bottom:1px solid var(--border);padding:var(--space-2) 0;overflow:visible}.cell.empty{display:none}.cell .n{text-align:left;font-weight:var(--weight-semibold)}.cell .n a{min-width:0;height:auto;padding:0 var(--space-1);border-radius:var(--radius-sm)}
a.ev{white-space:normal;font-size:var(--app-sm);padding:var(--space-2) var(--space-3);min-height:40px;display:flex;align-items:center;gap:var(--space-1)}a.ev .t{margin-right:var(--space-2)}.week .cell{min-height:0}
nav.when h2{min-width:0;flex:1 1 100%;order:-1;margin:0 0 var(--space-2)}ul.day li{flex-wrap:wrap}ul.day .t{flex:0 0 100%}}
</style></head><body class="app">
% my $me = current();
% my $cals = stash('cals') // [];
<%= theme_header app => 'Calendar', email => ($me ? $me->{email} // '' : ''), home => '/app/', links => (@$cals ? [ { href => '/app/new' . (stash('this') && stash('view') && stash('view') eq 'month' ? '?m=' . stash('this') : stash('view') && stash('view') eq 'day' ? '?d=' . ymd(@{ stash('ymd') }) : ''), label => 'New event' } ] : []) %>
<div class="app__body">
<%= content %>
</div>
<%= theme_footer %>
</body></html>

@@ _cals.html.ep
<aside class="sidenav cals" aria-label="Calendars">
<div class="sidenav__group">Calendars</div>
<form method="get" action="<%= stash('view') eq 'month' ? '/app/' : stash('view') eq 'week' ? '/app/week/' . stash('this') : '/app/day/' . ymd(@{ stash('ymd') }) %>">
% if (stash('view') eq 'month') {
<input type="hidden" name="m" value="<%= $this %>">
% }
<input type="hidden" name="f" value="1">
% for my $cal (@$cals) {
<label class="check"><input type="checkbox" name="show" value="<%= $cal->{slug} %>"<%== $hidden->{ $cal->{slug} } ? '' : ' checked' %>><span class="dot" style="--c:<%= $cal->{color} %>"></span><%= $cal->{name} %></label>
% }
<button type="submit" class="btn btn-sm cals__show">Show</button>
</form>
%# ticking a calendar is enough: the form goes by itself (the Show button stays for a page without scripts)
<script>(function(){var f=document.querySelector('.cals form');if(!f||!f.requestSubmit)return;var b=f.querySelector('.cals__show');if(b)b.hidden=true;f.addEventListener('change',function(){f.requestSubmit()})})();</script>
% for my $e (@$errors) {
<p class="banner banner--error error"><%= $e %></p>
% }
% if ($ai_on) {
<p class="hint"><a href="/app/new#propose">Propose an event from text</a></p>
<p class="hint"><a href="/app/suggestions">Suggestions<%= $sugg_n ? " ($sugg_n)" : '' %></a></p>
% }
% if (defined $inv_n) {
<p class="hint"><a href="/app/suggestions#invitations">Invitations<%= $inv_n ? " ($inv_n)" : '' %></a></p>
% }
<p class="hint"><a href="/app/calendars">Rename, recolour or delete a calendar</a></p>
<p class="hint"><a href="/app/settings">Mail links and settings</a></p>
<p class="hint"><a href="/app/import">Import a calendar</a> (.ics, or a .zip of them)</p>
<p class="hint">All times in <%= $tz %>. Phones: <code>https://<%= $c->req->url->to_abs->host %>/</code> with your email and password.</p>
</aside>

@@ _entry.html.ep
<a class="ev<%= $e->{allday} ? ' allday' : '' %><%= $e->{cont} ? ' cont' : '' %>" style="--c:<%= $e->{cal}{color} %>" href="<%= event_url($e, back => $back) %>" title="<%= $e->{title} %><%= length $e->{location} ? " - $e->{location}" : '' %> (<%= $e->{cal}{name} %>)"><% if (!$e->{allday} && !$e->{cont}) { %><span class="t"><%= $e->{time} %></span><% } elsif ($e->{cont}) { %><span class="t">&rarr;</span><% } %><%= $e->{title} %><% if ($e->{recurring}) { %><span class="r" title="<%= $e->{partial} ? 'repeats by a rule this page does not expand: only the first day is shown' : 'repeats' %>"><%= $e->{partial} ? "\x{21bb}?" : "\x{21bb}" %></span><% } %></a>

@@ _when.html.ep
%# the navigation above a view: back, forward, the heading, today, and the three views
<nav class="when"><a class="btn btn-ghost" href="<%= $prev_url %>" aria-label="<%= $prev_label %>">&lsaquo;</a><a class="btn btn-ghost" href="<%= $next_url %>" aria-label="<%= $next_label %>">&rsaquo;</a>
<h2><%= $heading %></h2><a class="btn btn-ghost" href="<%= $today_url %>"><%= $today_label %></a>
<span class="views"><a<%== $view eq 'month' ? ' class="on"' : '' %> href="<%= $month_url %>">Month</a><a<%== $view eq 'week' ? ' class="on"' : '' %> href="<%= $week_url %>">Week</a><a<%== $view eq 'day' ? ' class="on"' : '' %> href="<%= $day_url %>">Day</a></span></nav>
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }

@@ month.html.ep
% layout 'calendar', title => month_name($m) . " $y";
%= include '_cals'
<main class="app__main">
% my $q1 = $qs ? '?' . substr($qs, 1) : '';
%= include '_when', heading => month_name($m) . " $y", prev_url => "/app/?m=$prev$qs", prev_label => 'Previous month', next_url => "/app/?m=$next$qs", next_label => 'Next month', today_url => "/app/$q1", today_label => 'Today', month_url => "/app/?m=$this$qs", week_url => '/app/week/' . ymd(@$today) . $q1, day_url => '/app/day/' . ymd(@$today) . $q1
% my $back = "/app/?m=$this$qs";
<div class="grid">
% for my $n (@$day_names) {
<div class="hd"><%= substr($n, 0, 3) %></div>
% }
% for my $row (@$grid) {
%   for my $d (@$row) {
<div class="cell<%= $d->{in_month} ? '' : ' other' %><%= $d->{today} ? ' today' : '' %><%= @{ $d->{entries} } ? '' : ' empty' %>"><div class="n"><a href="/app/day/<%= ymd(@{ $d->{ymd} }) %><%= $q1 %>"><%= $d->{ymd}[2] %></a></div>
%     for my $e (@{ $d->{entries} }) {
%= include '_entry', e => $e, back => $back
%     }
</div>
%   }
% }
</div>
% if (!$total) {
<p class="hint">Nothing this month<%= %$hidden ? ' in the calendars shown' : '' %>. <a href="/app/new?m=<%= $this %>">Add an event.</a></p>
% }
</main>

@@ week.html.ep
% layout 'calendar', title => 'Week of ' . $first->{ymd}[2] . ' ' . month_name($first->{ymd}[1]) . " $first->{ymd}[0]";
%= include '_cals', ymd => $first->{ymd}
<main class="app__main">
% my $q1 = $qs ? '?' . substr($qs, 1) : '';
%= include '_when', heading => $first->{ymd}[2] . ($first->{ymd}[1] == $last->{ymd}[1] ? '' : ' ' . month_name($first->{ymd}[1])) . " - $last->{ymd}[2] " . month_name($last->{ymd}[1]) . " $last->{ymd}[0]", prev_url => "/app/week/$prev$q1", prev_label => 'Previous week', next_url => "/app/week/$next$q1", next_label => 'Next week', today_url => '/app/week/' . ymd(@$today) . $q1, today_label => 'This week', month_url => '/app/?m=' . sprintf('%04d-%02d', $y, $m) . $qs, week_url => "/app/week/$this$q1", day_url => '/app/day/' . ymd(@$today) . $q1
% my $back = "/app/week/$this$q1";
<div class="grid week">
% for my $d (@$days) {
<div class="hd"><%= substr($d->{name}, 0, 3) %> <%= $d->{ymd}[2] %></div>
% }
% for my $d (@$days) {
<div class="cell<%= $d->{today} ? ' today' : '' %><%= @{ $d->{entries} } ? '' : ' empty' %>"><div class="n"><a href="/app/day/<%= ymd(@{ $d->{ymd} }) %><%= $q1 %>"><%= $d->{ymd}[2] %></a></div>
%   for my $e (@{ $d->{entries} }) {
%= include '_entry', e => $e, back => $back
%   }
</div>
% }
</div>
</main>

@@ day.html.ep
% layout 'calendar', title => "$ymd->[2] " . month_name($ymd->[1]) . " $ymd->[0]";
%= include '_cals', this => ymd(@$ymd)
<main class="app__main">
% my $q1 = $qs ? '?' . substr($qs, 1) : '';
%= include '_when', heading => "$name $ymd->[2] " . month_name($ymd->[1]) . " $ymd->[0]" . ($is_today ? ' (today)' : ''), prev_url => "/app/day/$prev$q1", prev_label => 'Previous day', next_url => "/app/day/$next$q1", next_label => 'Next day', today_url => '/app/day/' . ymd(@$today) . $q1, today_label => 'Today', month_url => '/app/?m=' . sprintf('%04d-%02d', $y, $m) . $qs, week_url => '/app/week/' . ymd(@$ymd) . $q1, day_url => '/app/day/' . ymd(@$ymd) . $q1
% my $back = '/app/day/' . ymd(@$ymd) . $q1;
% if (@$entries) {
<ul class="day">
% for my $e (@$entries) {
<li><span class="t"><%= $e->{allday} ? ($e->{days} > 1 ? "all day ($e->{nth} of $e->{days})" : 'all day') : $e->{cont} ? ($e->{last} ? "until $e->{end_time}" : 'all day') : $e->{last} ? ($e->{end_time} ne $e->{time} ? "$e->{time}-$e->{end_time}" : $e->{time}) : "from $e->{time}" %></span>
<span class="dot" style="--c:<%= $e->{cal}{color} %>"></span><span><a href="<%= event_url($e, back => $back) %>"><%= $e->{title} %></a><%= $e->{recurring} ? " \x{21bb}" : '' %>
% if (length $e->{location}) {
 <span class="where">- <%= $e->{location} %></span>
% }
 <span class="cn">(<%= $e->{cal}{name} %>)</span></span></li>
% }
</ul>
% } else {
<p class="hint">Nothing on this day. <a href="/app/new?d=<%= ymd(@$ymd) %>">Add an event.</a></p>
% }
</main>

@@ edit.html.ep
% layout 'calendar', title => ($is_new ? 'New event' : $title);
<main class="app__main">
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
% if ($choice) {
%# one occurrence of a series was opened: which events the form is about -- two pages, each with the right dates, so no script is needed
<nav class="scope" aria-label="Which events to change"><a<%== $choice->{scope} eq 'one' ? ' class="on" aria-current="page"' : '' %> href="<%= $choice->{one} %>">This event only</a><a<%== $choice->{scope} eq 'all' ? ' class="on" aria-current="page"' : '' %> href="<%= $choice->{all} %>">All events in the series</a></nav>
% }
% if ($occ) {
<p class="banner banner--info notice">Only <%= $occ->{when} %> changes here; the rest of the series stays as it is.<%= $occ->{changed} ? ' This occurrence was already changed on its own.' : '' %></p>
% } elsif (!$is_new && $recurring) {
<p class="banner banner--info notice">This event repeats. A change here changes the whole series.<% if ($instance || $excluded) { %> <%= join ' and ', ($instance ? "$instance occurrence" . ($instance == 1 ? '' : 's') . ' changed' : ()), ($excluded ? "$excluded deleted" : ()) %> one by one <%= $instance + $excluded == 1 ? 'keeps' : 'keep' %> that, unless the start or the repeat changes here: then the series is whole again.<% } %></p>
% }
% if ($ai) {
%= include '_ai'
% }
% if ($mail_link) {
%= include '_maillink'
% }
<form class="ev" method="post" action="<%= $is_new ? '/app/new' : '/app/e/' . Mojo::Util::url_escape($cal->{slug}) . '/' . Mojo::Util::url_escape($file) %>" id="event">
<input type="hidden" name="back" value="<%= $back %>">
% if ($mail_link || $mail_token) {
<input type="hidden" name="mail_link" value="<%= $mail_link ? $mail_link->{token} : $mail_token %>">
% }
% if (!$is_new) {
<input type="hidden" name="etag" value="<%= $etag %>">
% }
% if ($choice) {
<input type="hidden" name="r" value="<%= $choice->{key} %>">
%   if (!$occ) {
<input type="hidden" name="scope" value="all">
%   }
% }
<div class="form-row"><label class="form-label" for="title">Title</label><input class="form-input title" id="title" name="title" value="<%= $title %>" maxlength="200" required autocomplete="off"<%== $is_new ? ' autofocus' : '' %>></div>
<label class="check"><input type="checkbox" name="allday" value="1"<%== $allday ? ' checked' : '' %> id="allday"> All day</label>
<div class="row"><div class="form-row"><label class="form-label" for="sd">Starts</label><input class="form-input" type="date" id="sd" name="start_date" value="<%= $start_date %>" required></div><div class="form-row tm"><label class="form-label" for="st">at</label><input class="form-input" type="time" id="st" name="start_time" value="<%= $start_time %>"></div></div>
<div class="row"><div class="form-row"><label class="form-label" for="ed">Ends</label><input class="form-input" type="date" id="ed" name="end_date" value="<%= $end_date %>"></div><div class="form-row tm"><label class="form-label" for="et">at</label><input class="form-input" type="time" id="et" name="end_time" value="<%= $end_time %>"></div></div>
<div class="row"><div class="form-row">
% if ($occ) {
<span class="form-label">Repeats</span><div class="cal-name">part of a series; this occurrence only</div>
% } else {
<label class="form-label" for="rp">Repeats</label><select class="form-select" id="rp" name="repeat">
%   for my $o (($custom_rule ? [ keep => "as it does now ($custom_rule)" ] : ()), [ none => 'never' ], [ daily => 'every day' ], [ weekly => 'every week' ], [ monthly => 'every month' ], [ yearly => 'every year' ]) {
<option value="<%= $o->[0] %>"<%== $repeat eq $o->[0] ? ' selected' : '' %>><%= $o->[1] %></option>
%   }
</select>
% }
</div>
<div class="form-row"><label class="form-label" for="cal">Calendar</label>
% if ($is_new || !$occ) {
<select class="form-select" id="cal" name="cal">
%   for my $cc (@$cals) {
<option value="<%= $cc->{slug} %>"<%== $cal && $cal->{slug} eq $cc->{slug} ? ' selected' : '' %>><%= $cc->{name} %></option>
%   }
</select>
% } else {
<div class="cal-name"><span class="dot" style="--c:<%= $cal->{color} %>"></span> <%= $cal->{name} %></div>
% }
</div></div>
<div class="form-row"><label class="form-label" for="loc">Location</label><input class="form-input" type="text" id="loc" name="location" value="<%= $location %>" maxlength="200" autocomplete="off"></div>
<div class="form-row"><label class="form-label" for="notes">Notes</label><textarea class="form-textarea" id="notes" name="notes" maxlength="20000"><%= $notes %></textarea></div>
<div class="row"><div class="form-row"><label class="form-label" for="rem">Reminder</label><select class="form-select" id="rem" name="reminder">
% for my $o ((defined $reminder_note ? [ keep => "keep as it is ($reminder_note)" ] : ()), [ '' => 'none' ], [ 0 => 'at the start' ], [ 5 => '5 minutes before' ], [ 10 => '10 minutes before' ], [ 15 => '15 minutes before' ], [ 30 => '30 minutes before' ], [ 60 => '1 hour before' ], [ 120 => '2 hours before' ], [ 1440 => '1 day before' ], [ 2880 => '2 days before' ], [ 10080 => '1 week before' ]) {
<option value="<%= $o->[0] %>"<%== "$reminder" eq "$o->[0]" ? ' selected' : '' %>><%= $o->[1] %></option>
% }
</select></div><div class="form-row"><label class="form-label" for="remhow">how</label><select class="form-select" id="remhow" name="reminder_how"><option value="display"<%== $reminder_how eq 'email' ? '' : ' selected' %>>on my phone and computer</option><option value="email"<%== $reminder_how eq 'email' ? ' selected' : '' %>>by mail</option></select></div></div>
% if ($is_organizer && !$occ) {
<fieldset class="guests"><legend class="form-label">Guests</legend>
<input type="hidden" name="guests_shown" value="1">
%   for my $g (@$guests) {
<label class="check"><input type="checkbox" name="guest" value="<%= $g->{email} %>" checked> <%= $g->{name} ? "$g->{name} <$g->{email}>" : $g->{email} %> <small class="st st-<%= $g->{rsvp_status} %>"><%= { 'needs-action' => 'no answer yet', accepted => 'yes', declined => 'no', tentative => 'maybe', delegated => 'delegated' }->{ $g->{rsvp_status} } // $g->{rsvp_status} %></small></label>
%   }
<div class="form-row"><label class="form-label" for="invite">Invite</label><input class="form-input" type="text" id="invite" name="invite" value="<%= $invite %>" placeholder="ann@example.com, bob@example.org" autocomplete="off"></div>
<p class="hint">Any email address. Saving mails them the invitation from your address; a change mails them the update, and an unticked guest is told the event is off for them.</p>
</fieldset>
% } elsif (@$guests) {
<fieldset class="guests"><legend class="form-label">Guests</legend>
<p class="hint">Organized by <%= $organizer ? ($organizer->{name} ? "$organizer->{name} <$organizer->{email}>" : $organizer->{email}) : 'you' %>.</p>
%   for my $g (@$guests) {
<div><%= $g->{name} ? "$g->{name} <$g->{email}>" : $g->{email} %> <small><%= { 'needs-action' => 'no answer yet', accepted => 'yes', declined => 'no', tentative => 'maybe', delegated => 'delegated' }->{ $g->{rsvp_status} } // $g->{rsvp_status} %></small></div>
%   }
</fieldset>
% }
<div class="bar"><button type="submit" class="btn btn-primary"><%= $is_new ? 'Add' : 'Save' %></button><a class="btn btn-ghost" href="<%= $back %>">Cancel</a><span class="sp"></span><small>times in <%= $tz %></small></div>
</form>
% if (!$is_new) {
<div class="bar"><form method="post" action="/app/e/<%= Mojo::Util::url_escape($cal->{slug}) %>/<%= Mojo::Util::url_escape($file) %>/delete" onsubmit="return confirm('<%= $occ ? 'Remove this occurrence from the series? The others stay.' : 'Delete this event' . ($recurring ? ' and every occurrence of it' : '') . '?' %>')"><input type="hidden" name="etag" value="<%= $etag %>"><input type="hidden" name="back" value="<%= $back %>">
%   if ($occ) {
<input type="hidden" name="r" value="<%= $occ->{key} %>">
%   }
<button type="submit" class="btn btn-danger"><%= $occ ? 'Delete this event' : $recurring ? 'Delete the series' : 'Delete' %></button></form></div>
%   if (!$is_organizer && defined $my_status) {
<div class="bar"><span>Going?</span>
%     for my $a ([ accepted => 'Yes' ], [ tentative => 'Maybe' ], [ declined => 'No' ]) {
<form method="post" action="/app/e/<%= Mojo::Util::url_escape($cal->{slug}) %>/<%= Mojo::Util::url_escape($file) %>/answer"><input type="hidden" name="status" value="<%= $a->[0] %>"><input type="hidden" name="back" value="<%= $back %>"><button type="submit" class="btn btn-sm<%= $my_status eq $a->[0] ? ' btn-primary' : '' %>"><%= $a->[1] %></button></form>
%     }
</div>
%   } elsif ($is_organizer && @$guests) {
<div class="bar"><form method="post" action="/app/e/<%= Mojo::Util::url_escape($cal->{slug}) %>/<%= Mojo::Util::url_escape($file) %>/invite"><button type="submit" class="btn btn-sm">Send the invitation again</button></form></div>
%   }
% }
% if ($conflict) {
<div class="conflict panel"><div class="panel__body"><h3>The saved version</h3>
<p><strong><%= $conflict->{title} %></strong><br><%= $conflict->{start_date} %><%= $conflict->{allday} ? '' : " $conflict->{start_time}" %> - <%= $conflict->{end_date} %><%= $conflict->{allday} ? ' (all day)' : " $conflict->{end_time}" %><%= !$occ && ($conflict->{custom_rule} || $conflict->{repeat} ne 'none') ? ', repeats' : '' %><% if (length $conflict->{location}) { %><br><%= $conflict->{location} %><% } %><% if (length $conflict->{notes}) { %><br><small><%= $conflict->{notes} %></small><% } %></p></div></div>
% }
<script>
(function () {
  var all = document.getElementById('allday'); if (!all) return;
  var tm = document.querySelectorAll('form.ev .tm');
  function sync () { for (var i = 0; i < tm.length; i++) tm[i].style.visibility = all.checked ? 'hidden' : 'visible'; }
  all.addEventListener('change', sync); sync();
  var sd = document.getElementById('sd'), ed = document.getElementById('ed');
  sd.addEventListener('change', function () { if (!ed.value || ed.value < sd.value) ed.value = sd.value; });
})();
</script>
</main>

@@ _ai.html.ep
%# "Propose from text": a pasted text becomes the fields of the form below; nothing is sent before the person agreed to the notice
<section class="ai" id="propose" aria-labelledby="ai-h">
<h3 id="ai-h">Propose from text</h3>
% if ($ai->{mode} eq 'unconfigured') {
<p class="hint ai-off">The AI is not set up on this server, so there is no proposing from text here. Add the event below by hand.</p>
% } elsif ($ai->{mode} eq 'unavailable') {
<p class="hint ai-off">The AI is not available right now (the database that keeps your agreement did not answer). Add the event below by hand.</p>
% } elsif ($ai->{mode} eq 'consent') {
<p class="hint">Paste an email, a message or a note and the AI proposes the event for you to check and save. Before the first use, please read what it sends and to whom.</p>
<pre class="ai-notice"><%= $ai->{notice} %></pre>
<form method="post" action="/app/ai/consent" class="ai-agree"><input type="hidden" name="sha" value="<%= $ai->{sha} %>"><input type="hidden" name="back" value="/app/new#propose">
<button type="submit" class="btn btn-primary">Agree</button></form>
% } else {
<p class="hint">Paste an email, a message or a note. The AI proposes the event; the form below fills in, you check it and press Add. Nothing is saved until you do.</p>
<div class="form-row"><label class="form-label" for="ai-text">The text</label><textarea class="form-textarea" id="ai-text" maxlength="12000" placeholder="Dentist, Tuesday at 3 pm, 12 Main Street ..."></textarea></div>
<div class="bar"><button type="button" class="btn" id="ai-go">Propose</button><span id="ai-status" class="hint" role="status"></span><span class="sp"></span>
<form method="post" action="/app/ai/consent"><input type="hidden" name="action" value="withdraw"><input type="hidden" name="back" value="/app/new"><button type="submit" class="btn btn-ghost btn-sm" title="Stop sending text to the AI">Turn the AI off</button></form></div>
<div id="ai-out" hidden><p id="ai-why" class="hint"></p><button type="button" class="btn btn-sm" id="ai-more" hidden>Find out more</button><ul id="ai-facts" class="ai-facts"></ul></div>
<script>
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var go = $('ai-go'); if (!go) return;
  function post(url, data) {
    return fetch(url, { method: 'POST', credentials: 'same-origin', headers: { 'Accept': 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(data).toString() })
      .then(function (r) { return r.json().then(function (j) { return j; }, function () { return { ok: false, error: 'The answer was not usable.' }; }); });
  }
  function put(name, v) { var f = document.querySelector('form#event [name=' + name + ']'); if (f) f.value = v == null ? '' : v; }
  var research = null;
  go.addEventListener('click', function () {
    var text = $('ai-text').value.trim(); if (!text) { $('ai-status').textContent = 'Paste some text first.'; return; }
    go.disabled = true; $('ai-status').textContent = 'Reading ...'; $('ai-out').hidden = true; $('ai-facts').textContent = ''; $('ai-more').hidden = true;
    post('/app/ai/propose', { text: text }).then(function (j) {
      go.disabled = false;
      if (!j.ok) { $('ai-status').textContent = j.error || 'No answer.'; if (j.consent_required) location.reload(); return; }
      var f = j.fields || {};
      ['title', 'start_date', 'start_time', 'end_date', 'end_time', 'location', 'notes'].forEach(function (k) { put(k, f[k]); });
      var all = $('allday'); if (all) { all.checked = !!f.allday; all.dispatchEvent(new Event('change')); }
      var why = (j.event === false ? 'This does not look like an event. ' : 'Proposed; check every field. ') + (j.why || '') + (j.note ? ' ' + j.note : '')
        + (j.converted_from ? ' Times were given in ' + j.converted_from + ' and are shown in yours.' : '') + (j.confidence ? ' (confidence: ' + j.confidence + ')' : '') + (j.truncated ? ' Only the first part of a long text was read.' : '');
      $('ai-status').textContent = ''; $('ai-why').textContent = why; $('ai-out').hidden = false;
      research = j.research && j.research.worth_it ? { about: j.research.about, query: j.research.query, text: text } : null;
      $('ai-more').hidden = !research;
    }, function () { go.disabled = false; $('ai-status').textContent = 'The server did not answer.'; });
  });
  $('ai-more').addEventListener('click', function () {
    if (!research) return; var b = $('ai-more'); b.disabled = true; $('ai-status').textContent = 'Looking it up on the web ...';
    post('/app/ai/research', research).then(function (j) {
      b.disabled = false; $('ai-status').textContent = '';
      var ul = $('ai-facts'); ul.textContent = '';
      if (!j.ok) { $('ai-status').textContent = j.error || 'No answer.'; return; }
      var s = document.createElement('li'); s.textContent = j.summary || ''; ul.appendChild(s);
      (j.facts || []).forEach(function (x) {
        var li = document.createElement('li'); var t = document.createElement('span'); t.textContent = x.label + ': ' + x.value + ' ';
        li.appendChild(t);
        if (x.source && /^https?:\/\//i.test(x.source)) { var a = document.createElement('a'); a.href = x.source; a.rel = 'noopener noreferrer'; a.target = '_blank'; a.textContent = '(source)'; li.appendChild(a); li.appendChild(document.createTextNode(' ')); }
        var u = document.createElement('button'); u.type = 'button'; u.className = 'btn btn-sm'; u.textContent = 'Use';
        u.addEventListener('click', function () {
          var el = document.querySelector('form#event [name=' + (x.field === 'location' ? 'location' : x.field === 'title' ? 'title' : 'notes') + ']');
          if (!el) return; el.value = x.field === 'description' && el.value ? el.value + '\n' + x.label + ': ' + x.value : x.value; u.disabled = true;
        });
        li.appendChild(u); ul.appendChild(li);
      });
    }, function () { b.disabled = false; $('ai-status').textContent = 'The server did not answer.'; });
  });
})();
</script>
% }
</section>

@@ _maillink.html.ep
%# the mail an "Add this to your calendar" link came from: what it says, what was made from it before, and "Propose with AI"
<section class="maillink" id="maillink" aria-labelledby="ml-h">
<h3 id="ml-h">From your mail</h3>
<p><strong><%= length $mail_link->{subject} ? $mail_link->{subject} : '(no subject)' %></strong><br>
<small>From <%= $mail_link->{sender} %><%= length $mail_link->{sent_at} ? ', ' . $mail_link->{sent_at} : '' %></small></p>
% if (length $mail_link->{excerpt}) {
<details><summary class="hint">The text kept from the mail</summary><pre><%= $mail_link->{excerpt} %></pre></details>
% }
% if (@{ $mail_link->{made} }) {
<div class="panel"><div class="panel__body"><h4>Already in your calendar</h4>
<ul class="ai-facts">
%   for my $m (@{ $mail_link->{made} }) {
<li><strong><%= $m->{title} %></strong> (<%= $m->{cal} %>) <a class="btn btn-sm" href="<%= $m->{open} %>">Open</a> <a class="btn btn-sm" href="/app/m/<%= $mail_link->{token} %>?u=<%= $m->{n} %>">Update from this email</a></li>
%   }
</ul>
<p class="hint">Or add another event from the same mail with the form below.</p></div></div>
% }
% if ($mail_link->{note}) {
<p class="hint"><%= $mail_link->{note} %></p>
% }
% my $ai = $mail_link->{ai};
% if ($ai->{mode} eq 'consent') {
<p class="hint">The AI can read this mail and propose the event. Before the first use, please read what it sends and to whom.</p>
<pre class="ai-notice"><%= $ai->{notice} %></pre>
<form method="post" action="/app/ai/consent" class="ai-agree"><input type="hidden" name="sha" value="<%= $ai->{sha} %>"><input type="hidden" name="back" value="/app/m/<%= $mail_link->{token} %>">
<button type="submit" class="btn btn-primary">Agree</button></form>
% } elsif ($ai->{mode} eq 'ready') {
<div class="bar"><button type="button" class="btn" id="ml-go"><%= $mail_link->{proposed} ? 'Propose again' : 'Propose with AI' %></button><span id="ml-status" class="hint" role="status"></span></div>
<p id="ml-why" class="hint" hidden></p>
<script>
(function () {
  var go = document.getElementById('ml-go'); if (!go) return;
  function put(name, v) { var f = document.querySelector('form#event [name=' + name + ']'); if (f) f.value = v == null ? '' : v; }
  go.addEventListener('click', function () {
    var st = document.getElementById('ml-status'), why = document.getElementById('ml-why');
    go.disabled = true; st.textContent = 'Reading ...'; why.hidden = true;
    fetch('/app/m/<%= $mail_link->{token} %>/propose', { method: 'POST', credentials: 'same-origin', headers: { 'Accept': 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' }, body: '' })
      .then(function (r) { return r.json().then(function (j) { return j; }, function () { return { ok: false, error: 'The answer was not usable.' }; }); })
      .then(function (j) {
        go.disabled = false;
        if (!j.ok) { st.textContent = j.error || 'No answer.'; if (j.consent_required) location.reload(); return; }
        var f = j.fields || {};
        ['title', 'start_date', 'start_time', 'end_date', 'end_time', 'location', 'notes'].forEach(function (k) { put(k, f[k]); });
        var all = document.getElementById('allday'); if (all) { all.checked = !!f.allday; all.dispatchEvent(new Event('change')); }
        st.textContent = '';
        why.textContent = (j.event === false ? 'This does not look like an event. ' : 'Proposed; check every field. ') + (j.why || '') + (j.note ? ' ' + j.note : '') + (j.converted_from ? ' Times were given in ' + j.converted_from + ' and are shown in yours.' : '') + (j.confidence ? ' (confidence: ' + j.confidence + ')' : '');
        why.hidden = false;
      }, function () { go.disabled = false; st.textContent = 'The server did not answer.'; });
  });
})();
</script>
% } else {
<p class="hint ai-off">The form below holds a plain reading of the mail; check it before you Save.</p>
% }
</section>

@@ suggestions.html.ep
% layout 'calendar', title => 'Suggestions';
<main class="app__main">
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
<h2 id="invitations">Invitations</h2>
% if (!@$invitations) {
<p class="hint">No invitations from people of this server waiting. Invitations from elsewhere come by mail: your mail program answers those.</p>
% } else {
<ul class="sugg">
%   for my $i (@$invitations) {
<li><strong><%= length $i->{title} ? $i->{title} : '(no title)' %></strong><br>
<%= ($i->{start} // '') =~ s/T(\d\d:\d\d).*$/ $1/r %><%= ${ $i->{all_day} } ? ' (all day)' : '' %><%= length $i->{location} ? ' at ' . $i->{location} : '' %><br>
<small>From <%= $i->{organizer}{name} ? "$i->{organizer}{name} <$i->{organizer}{email}>" : $i->{organizer}{email} %>, to <%= $i->{address} %>.
<%= { new => 'Not answered yet.', accepted => 'You said yes.', tentative => 'You said maybe.', declined => 'You said no.', cancelled => 'Cancelled by the organizer.' }->{ $i->{state} } %></small>
%     if ($i->{state} ne 'cancelled') {
<div class="bar">
%       for my $a ([ accepted => 'Yes' ], [ tentative => 'Maybe' ], [ declined => 'No' ]) {
<form method="post" action="/app/invitations/<%= $i->{invitation_id} %>/answer"><input type="hidden" name="answer" value="<%= $a->[0] %>"><button type="submit" class="btn btn-sm<%= $i->{state} eq $a->[0] ? ' btn-primary' : '' %>"><%= $a->[1] %></button></form>
%       }
%       if ($i->{calendar} && $i->{file}) {
<a class="btn btn-ghost btn-sm" href="/app/e/<%= Mojo::Util::url_escape($i->{calendar}) %>/<%= Mojo::Util::url_escape($i->{file}) %>">Open</a>
%       }
</div>
%     }
</li>
%   }
</ul>
% }
% if ($ai_on) {
<h2>Suggestions</h2>
<p class="hint">Events the AI found in mail that came in, for accounts that turned on "Propose automatically" in <a href="/app/settings">the settings</a>. Nothing is in your calendar until you press Save.</p>
% if ($unavailable) {
<p class="hint ai-off">The suggestions are not available right now (the database did not answer).</p>
% } elsif (!@$items) {
<p class="hint">Nothing waiting.</p>
% } else {
<ul class="sugg">
%   for my $s (@$items) {
<li><strong><%= length $s->{title} ? $s->{title} : '(no title)' %></strong><%= $s->{kind} ? ' (' . $s->{kind} . ')' : '' %><br>
<%= length $s->{when} ? $s->{when} : 'no date found' %><%= length $s->{where} ? ' at ' . $s->{where} : '' %><br>
<small>From <%= $s->{sender} %>: <%= $s->{subject} %></small><br><small><%= $s->{why} %></small>
<div class="bar">
%     if ($s->{dated}) {
<form method="post" action="/app/suggestions/<%= $s->{token} %>/save"><button type="submit" class="btn btn-primary btn-sm">Save</button></form>
%     }
<a class="btn btn-sm" href="/app/m/<%= $s->{token} %>">Open</a>
<form method="post" action="/app/suggestions/<%= $s->{token} %>/dismiss"><button type="submit" class="btn btn-ghost btn-sm">Dismiss</button></form></div></li>
%   }
</ul>
% }
% }
<p><a class="btn btn-ghost" href="/app/">Back to the calendar</a></p>
</main>

@@ settings.html.ep
% layout 'calendar', title => 'Mail links';
<main class="app__main">
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
<h2>Mail links</h2>
% if ($unavailable) {
<p class="hint ai-off">The settings are not available right now (the database did not answer).</p>
% } else {
<form method="post" action="/app/settings" class="ev">
<label class="check"><input type="checkbox" name="mail_links" value="1"<%== $links_on ? ' checked' : '' %>> Add an "Add this to your calendar" link to my incoming mail</label>
<p class="hint">With this on, mail that arrives for you gets a line at the end, "Add this to your calendar", that opens a form here with the event filled in. The mail server keeps a short excerpt of the text for 30 days so the link can work; nothing else of the mail is kept, and nothing is sent anywhere.</p>
% if ($ai_ok) {
<label class="check"><input type="checkbox" name="auto" value="1"<%== $auto_on ? ' checked' : '' %>> Propose automatically</label>
<p class="hint">The AI reads mail that looks like it holds an event, as it arrives, and leaves a suggestion for you (the Suggestions link). It needs the link above.</p>
%   if (!$auto_on) {
<pre class="ai-notice"><%= $auto_notice %></pre>
<input type="hidden" name="auto_sha" value="<%= $auto_sha %>">
<p class="hint">Ticking "Propose automatically" and pressing Save means you agreed to the notice above.</p>
%   }
% } else {
<p class="hint ai-off">Proposing automatically is not available on this server (the calendar's AI is off or no AI service is set up).</p>
% }
<div class="bar"><button type="submit" class="btn btn-primary">Save</button><a class="btn btn-ghost" href="/app/">Back</a></div>
</form>
% }
</main>

@@ calendars.html.ep
% layout 'calendar', title => 'Calendars';
<main class="app__main">
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
<h2>Calendars</h2>
<p class="hint">A new name or colour shows on phones synced to the account too. Deleting a calendar deletes every event in it, for good; the guests of your own invitations in it are told they are cancelled. Your only calendar cannot be deleted.</p>
<ul class="sugg">
% for my $cc (@$cals) {
<li><form class="ev" method="post" action="/app/calendars/<%= Mojo::Util::url_escape($cc->{slug}) %>/edit"><div class="row"><div class="form-row"><label class="form-label" for="n-<%= $cc->{slug} %>">Name</label><input class="form-input" id="n-<%= $cc->{slug} %>" name="name" value="<%= $cc->{name} %>" maxlength="100" required></div>
<div class="form-row tm"><label class="form-label" for="c-<%= $cc->{slug} %>">Colour</label><input class="form-input" type="color" id="c-<%= $cc->{slug} %>" name="color" value="<%= lc $cc->{color} %>"></div></div>
<div class="bar"><button type="submit" class="btn btn-primary btn-sm">Save</button></div></form>
%   if (@$cals > 1) {
<form method="post" action="/app/calendars/<%= Mojo::Util::url_escape($cc->{slug}) %>/delete" class="bar" onsubmit="return confirm('Delete <%= $cc->{name} =~ s/[\x27"\\]//gr %> and every event in it?')"><label class="check"><input type="checkbox" name="confirm" value="1"> every event in it goes too</label><button type="submit" class="btn btn-danger btn-sm">Delete</button></form>
%   }
</li>
% }
</ul>
<p><a class="btn btn-ghost" href="/app/">Back to the calendar</a></p>
</main>

@@ nocal.html.ep
% layout 'calendar', title => 'Calendar';
<main class="app__main">
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
<h2>No calendar yet</h2>
<p class="hint">Your account has no calendar on this server yet. Make one here, or let your phone make it (set the phone up with <code>https://<%= $c->req->url->to_abs->host %>/</code>, your email and your password). Either way both see the same events.</p>
<form class="ev" method="post" action="/app/calendars/new"><div class="form-row"><label class="form-label" for="name">Name</label><input class="form-input title" type="text" id="name" name="name" value="<%= $suggest %>" maxlength="100" required></div>
<div class="bar"><button type="submit" class="btn btn-primary">Make the calendar</button></div></form>
<p class="hint">Or <a href="/app/import">import a calendar</a> from another system: an .ics file, or the .zip Google Calendar exports.</p>
</main>

@@ import.html.ep
% layout 'calendar', title => ($one ? 'Import ' . $one->{file} : 'Import a calendar');
<main class="app__main">
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
% if ($one) {
<h2>Import</h2>
%= include '_import_card', r => $one, live => 1
<p class="bar"><a class="btn btn-ghost" href="/app/import">Import another</a><a class="btn btn-ghost" href="/app/">Back to the calendar</a></p>
% } else {
<h2>Import a calendar</h2>
<p class="hint">An <strong>.ics</strong> (or .ical) file -- what a phone, Outlook, Thunderbird or Apple Calendar exports -- or the <strong>.zip</strong> Google Calendar gives (Settings, Import &amp; export, Export; or a Takeout): every calendar in it comes in, with its events, repeats, reminders and attendees as they are. An event that is here already (the same event imported before) is left alone, so importing the same file twice adds nothing. Up to <%= $max_mb %> MB.</p>
<form class="ev" method="post" action="/app/import" enctype="multipart/form-data">
<div class="form-row"><label class="form-label" for="file">File</label><input class="form-input" type="file" id="file" name="file" accept=".ics,.ical,.zip,text/calendar,application/zip" required></div>
<div class="form-row"><label class="form-label" for="calendar">Into</label><select class="form-select" id="calendar" name="calendar">
<option value="">New calendars, named as in the file</option>
% for my $cc (@$cals) {
<option value="<%= $cc->{slug} %>"><%= $cc->{name} %></option>
% }
</select></div>
<label class="check"><input type="checkbox" name="replace" value="1"> Replace events already here with the file's version</label>
<div class="bar"><button type="submit" class="btn btn-primary">Import</button><a class="btn btn-ghost" href="/app/">Cancel</a></div>
</form>
<p class="hint">A small file is in your calendar when this page comes back; a big one (thousands of events) is imported in the background within the minute, and its card below follows it. Your phone sees the events at its next sync.</p>
%   if ($unavailable) {
<p class="hint ai-off">Your earlier imports cannot be listed right now (the database did not answer).</p>
%   } elsif (@$rows) {
<h3>Your imports</h3>
%     for my $r (@$rows) {
%= include '_import_card', r => $r, live => 0
%     }
%   }
% }
</main>

@@ _import_card.html.ep
%# one import as a card: the file, the state, the counts or the progress or the reason; `live` repaints it while it runs
% my $open = $r->{state} eq 'queued' || $r->{state} eq 'running';
% my $pill = $r->{state} eq 'done' ? ($r->{failed} ? 'pill--warn' : 'pill--ok') : $r->{state} eq 'failed' ? 'pill--error' : 'pill--info';
<div class="panel import-card" id="import-<%= $r->{import_id} // 'x' %>" data-import="<%= $r->{import_id} // '' %>" data-state="<%= $r->{state} %>">
<div class="panel__body">
<p><strong><%= $r->{file} %></strong> <small class="text-muted">(<%= human_size($r->{size}) %><%= $r->{asked_at} ? ', ' . $r->{asked_at} =~ s/T/ /r =~ s/:\d\dZ$//r : '' %>)</small> <span class="pill <%= $pill %> import-state"><%= $r->{state} eq 'done' ? ($r->{failed} ? 'done, with failures' : 'done') : $r->{state} eq 'running' ? 'running' : $r->{state} eq 'queued' ? 'waiting for a calendar node' : 'failed' %></span></p>
% if ($r->{state} eq 'running' || $r->{state} eq 'queued') {
%   my $p = $r->{progress} // { done => 0, total => 0 };
<div class="progress" aria-hidden="true"><div class="progress__bar import-bar" style="width:<%= $p->{total} ? int(100 * $p->{done} / $p->{total}) : 0 %>%"></div></div>
<p class="hint import-progress"><%= $p->{total} ? "$p->{done} of $p->{total} events written" : ($r->{state} eq 'running' ? 'reading the file' : 'queued; a calendar node takes it within the minute') %></p>
% } elsif ($r->{state} eq 'done') {
<p><%= $r->{summary} %><%= $r->{replace} ? ' -- events already here were replaced' : '' %>.</p>
%   if (@{ $r->{calendars} // [] }) {
<ul class="ai-facts">
%     for my $cal (@{ $r->{calendars} }) {
<li><a href="/app/?f=1&amp;show=<%= Mojo::Util::url_escape($cal->{slug}) %>"><%= $cal->{name} %></a><%= $cal->{made} ? ' (new)' : '' %>: <%= $cal->{added} %> added<%= $cal->{replaced} ? ", $cal->{replaced} replaced" : '' %><%= $cal->{skipped} ? ", $cal->{skipped} already there" : '' %><%= $cal->{failed} ? ", $cal->{failed} failed" : '' %></li>
%     }
</ul>
%   }
%   if (@{ $r->{errors} // [] }) {
<details><summary class="hint">What failed (<%= scalar @{ $r->{errors} } %><%= $r->{failed} > @{ $r->{errors} } ? ' of ' . $r->{failed} : '' %>)</summary><ul class="ai-facts">
%     for my $e (@{ $r->{errors} }) {
<li><code><%= $e %></code></li>
%     }
</ul></details>
%   }
%   if (@{ $r->{skipped_members} // [] }) {
<p class="hint">Left out of the zip: <%= join '; ', @{ $r->{skipped_members} } %>.</p>
%   }
% } else {
<p class="banner banner--error"><%= $r->{error} // 'The import failed.' %></p>
% }
</div></div>
% if ($live && $open && defined $r->{import_id}) {
<noscript><meta http-equiv="refresh" content="5"></noscript>
<script>
(function () {
  var card = document.getElementById('import-<%= $r->{import_id} %>'); if (!card) return;
  function tick() {
    fetch('/app/api/imports/<%= $r->{import_id} %>', { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        if (!j || !j.state) return setTimeout(tick, 5000);
        if (j.state === 'done' || j.state === 'failed') { location.reload(); return; }
        var p = j.progress, bar = card.querySelector('.import-bar'), text = card.querySelector('.import-progress'), pill = card.querySelector('.import-state');
        if (pill) pill.textContent = j.state === 'running' ? 'running' : 'waiting for a calendar node';
        if (p && p.total) { if (bar) bar.style.width = Math.floor(100 * p.done / p.total) + '%'; if (text) text.textContent = p.done + ' of ' + p.total + ' events written'; }
        else if (text) text.textContent = j.state === 'running' ? 'reading the file' : 'queued; a calendar node takes it within the minute';
        setTimeout(tick, 3000);
      }, function () { setTimeout(tick, 5000); });
  }
  setTimeout(tick, 2000);
})();
</script>
% }

@@ fail.html.ep
% layout 'calendar', title => 'Calendar';
<main class="app__main">
<p class="banner banner--error error"><%= $error %></p>
<p class="hint">The page asks the calendar server (Radicale, on this machine) for everything it shows; nothing is kept here. Try again in a moment; <code>hearth calendar status</code> on the server says what is wrong.</p>
</main>
