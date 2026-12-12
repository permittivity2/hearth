package Hearth::Calendar::App;
use Mojo::Base 'Hearth::App', -signatures;
use Hearth;
use Hearth::Calendar::DAV;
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
#   POST /app/e/<calendar>/<file>/delete   DELETE (If-Match)
#   POST /app/calendars/new             name=...  MKCALENDAR, for an account without a calendar yet
# Times are shown and typed in features.calendar.timezone (default: the machine's zone); a new
# event is written with that TZID, an edited one keeps the zone it had. A recurring event is
# shown on each of its days (Hearth::Calendar::RRule: the common rules; a rule it does not expand
# shows the first day, marked); editing one edits the whole series.

has config_ttl => 60;       # a changed timezone or listen is seen within a minute
sub fcfg ($self) { return $self->feature('calendar') }
sub tz ($self) { my $tz = $self->fcfg->{timezone}; return valid_timezone($tz) ? $tz : system_timezone() }
sub week_start ($self) { return lc($self->fcfg->{week_start} // 'monday') eq 'sunday' ? 6 : 0 }    # 0 = Monday, 6 = Sunday
sub radicale ($self) { return ($self->fcfg->{listen} // 'http://127.0.0.1:5232') =~ s{/+$}{}r }
sub dav ($self, @set) {
    if (@set) { $self->{dav} = $set[0]; $self->{dav_pinned} = 1; return $self }
    return $self->{dav} if $self->{dav} && ($self->{dav_pinned} || $self->{dav}->base eq $self->radicale);
    return $self->{dav} = Hearth::Calendar::DAV->new(base => $self->radicale);
}

my @PALETTE = ('#2F6DB5', '#2E8B57', '#C0392B', '#8E44AD', '#D35400', '#16A085', '#7F8C8D', '#B7950B');
my @MONTHS = qw(January February March April May June July August September October November December);
my @DAYS = qw(Monday Tuesday Wednesday Thursday Friday Saturday Sunday);

sub startup ($self) {
    $self->hearth_startup(__PACKAGE__);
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
    $self->helper(event_url => sub ($c, $e) { return '/app/e/' . Mojo::Util::url_escape($e->{cal}{slug}) . '/' . Mojo::Util::url_escape($e->{file}) });
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    my $me = $r->under('/app')->to('main#signed_in');
    $me->get('/')->to('main#month');
    $me->get('/week/:date' => [date => qr/\d{4}-\d\d-\d\d/])->to('main#week');
    $me->get('/day/:date' => [date => qr/\d{4}-\d\d-\d\d/])->to('main#day');
    $me->get('/new')->to('main#new_form');
    $me->get('/e/#cal/#file')->to('main#edit');
    my $act = $me->under('/')->to('main#same_origin');
    $act->post('/new')->to('main#create');
    $act->post('/e/#cal/#file')->to('main#save');
    $act->post('/e/#cal/#file/delete')->to('main#remove');
    $act->post('/calendars/new')->to('main#mkcalendar');
}

package Hearth::Calendar::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;
use Mojo::Util ();
use Hearth;
use Hearth::Calendar::RRule;
use Hearth::Calendar::ICal qw(parse_vobject parse_props escape unescape parse_dt fmt_dt dt_line parse_duration fold
                              days_from_ymd ymd_from_days weekday days_in_month local_epoch epoch_local valid_timezone wall_add wall_key);
use Hearth::Util qw(random_token);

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
    my @out;
    for my $m (@masters) {
        my $dur = _duration($m, $tz);
        my (@occ, %flags);
        if (my $rr = $m->{props}{RRULE}[0]{value}) {
            $flags{recurring} = 1;
            my @ex;
            for my $x (@{ $m->{props}{EXDATE} // [] }) { for my $val (split /,/, $x->{value}) { my $d = parse_dt($val, $x->{params}); push @ex, _in_domain($d, $m->{start}, $tz) if $d } }
            my ($until) = $rr =~ /UNTIL=(\d{8}T\d{6}Z)/ ? (parse_dt($1)) : ();
            my $r = Hearth::Calendar::RRule::expand(start => _wall($m->{start}), rrule => $rr, exdates => \@ex, ($until ? (until => _in_domain($until, $m->{start}, $tz)) : ()),
                                                    from => [ ymd_from_days($from_days - 1) ], to => [ ymd_from_days($to_days + 1) ]);
            $flags{partial} = $r->{partial};
            # an instance a client moved or changed stands on its own below; the series' own steps aside
            my %skip = map { my $d = parse_dt($_->{props}{'RECURRENCE-ID'}[0]{value}, $_->{props}{'RECURRENCE-ID'}[0]{params}); $d ? (wall_key(@{ _in_domain($d, $m->{start}, $tz) }) => 1) : () } @overrides;
            @occ = grep { !$skip{ wall_key(@$_) } } @{ $r->{occurrences} };
        }
        else { @occ = (_wall($m->{start})) }
        push @out, $c->place(\%base, $m, $_, $dur, $from_days, $to_days, %flags) for @occ;
    }
    push @out, $c->place(\%base, $_, _wall($_->{start}), _duration($_, $tz), $from_days, $to_days, recurring => 1, instance => 1) for @overrides;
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
    return map { {
        %$base, %flags, day => $_, allday => $allday, start => $s, end => $e, cont => ($_ > $sd ? 1 : 0), last => ($_ == $last ? 1 : 0), days => $last - $sd + 1, nth => $_ - $sd + 1,
        time => ($allday ? undef : sprintf('%02d:%02d', @$s[3, 4])), end_time => ($allday ? undef : sprintf('%02d:%02d', @$e[3, 4])), sort => ($allday ? '0' : sprintf('1%02d%02d', @$s[3, 4])),
        title => (length $title ? $title : '(no title)'), location => _trim(unescape($p->{LOCATION}[0]{value})), uid => ($p->{UID}[0]{value} // ''),
    } } $lo .. $hi;
}
# ---- the pages ------------------------------------------------------------------------------------
sub _month_param ($c) {
    my $t = $c->today;
    my ($y, $m) = ($c->param('m') // '') =~ /^(\d{4})-(\d\d)$/ && $2 >= 1 && $2 <= 12 ? ($1 + 0, $2 + 0) : @$t[0, 1];
    return ($y, $m);
}
sub _common ($c) { $c->stash(notice => $c->flash('notice'), error => $c->flash('error'), tz => $c->tz, qs => $c->_qs, today => $c->today) }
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
    my %f = map { $_ => _trim($c->param($_)) } qw(cal title start_date start_time end_date end_time location notes repeat back);
    $f{allday} = $c->param('allday') ? 1 : 0;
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
              repeat => 'none', custom_rule => undef, etag => undef, file => undef, recurring => 0, instance => 0, back => '/app/', conflict => undef, cals => $c->cals, %s);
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
sub create ($c) {
    return $c->_page(sub {
        my %f = $c->fields;
        my $cal = $c->_cal($f{cal});
        $f{error} //= 'Pick one of your calendars.' unless $cal;
        if ($f{error}) { $c->_editor(%f, cal => $cal, error => $f{error}, repeat => $f{repeat}); return $c->render('edit', status => 400) }
        my $uid = random_token(32, 'hex');
        my $now = _stamp();
        my $ics = _text([ 'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Hearth//calendar//EN', 'BEGIN:VEVENT', "UID:$uid", "DTSTAMP:$now", "CREATED:$now", "LAST-MODIFIED:$now", 'SEQUENCE:0', $c->_prop_lines(%f), 'END:VEVENT', 'END:VCALENDAR' ]);
        my $r = eval { $c->app->dav->put($c->me, "$cal->{href}$uid.ics", $ics, create => 1) };
        if (!$r || $r->{stale}) { $c->_editor(%f, cal => $cal, error => 'The calendar server refused the event: ' . ($r ? 'that name is taken; try again' : _clean($@))); return $c->render('edit', status => 503) }
        $c->flash(notice => 'Added "' . $f{title} . '".');
        return $c->redirect_to(length $f{back} ? $f{back} : '/app/?m=' . sprintf('%04d-%02d', @{ $f{start} }[0, 1]));
    });
}
# the stored event behind /e/<cal>/<file>: the calendar, the item and its master VEVENT (the first, when a client wrote a series oddly)
sub _item ($c) {
    my ($slug, $file) = ($c->param('cal'), $c->param('file'));
    return (undef, 'No such event.') if $slug =~ /^\.|\// || $file =~ /^\.|\// || !length $slug || !length $file;
    my $cal = $c->_cal($slug) or return (undef, 'No such calendar.');
    my $href = $cal->{href} . Hearth::Calendar::DAV::esc($file);
    my $it = eval { $c->app->dav->get($c->me, $href) };
    return (undef, 'The calendar server did not answer: ' . _clean($@)) if $@;
    return (undef, 'No such event.') unless $it;
    my $v = parse_vobject($it->{ics});
    my @ev = grep { $_->{tag} eq 'VEVENT' } @{ $v->{items} };
    my ($master) = ((grep { !defined Hearth::Calendar::ICal::vprop($_->{lines}, 'RECURRENCE-ID') } @ev), @ev);
    return (undef, 'That is not an event.') unless $master;
    my $p = parse_props($master->{lines});
    my $start = parse_dt($p->{DTSTART}[0]{value}, $p->{DTSTART}[0]{params}) or return (undef, 'That event has no start.');
    return ({ cal => $cal, file => $file, href => $href, etag => $it->{etag}, ics => $it->{ics}, v => $v, master => { props => $p, lines => $master->{lines}, start => $start }, instances => (@ev > 1 ? @ev - 1 : 0) }, undef);
}
# the form filled from the stored event: times in the account's zone, the repeat select from the rule
sub _fill ($c, $it) {
    my ($m, $tz) = ($it->{master}, $c->tz);
    my ($p, $start) = ($m->{props}, $m->{start});
    my $dur = _duration($m, $tz);
    my ($s, $e);
    if ($start->{time}) { my $z = _zone_of($start, $tz); $s = epoch_local($tz, local_epoch($z, @{ _wall($start) })); $e = epoch_local($tz, local_epoch($z, @{ wall_add(_wall($start), $dur) })) }
    else { $s = _wall($start); $e = [ ymd_from_days(days_from_ymd(@$s) + ($dur >= 86400 ? int($dur / 86400) - 1 : 0)) ] }   # whole days: the last day, inclusive, for the form
    my $rr = $p->{RRULE}[0]{value};
    my ($repeat) = $rr ? (grep { $RULE{$_} eq ($rr =~ s/;INTERVAL=1$//r) } keys %RULE) : ('none');
    return (is_new => 0, cal => $it->{cal}, file => $it->{file}, etag => $it->{etag}, title => _trim(unescape($p->{SUMMARY}[0]{value})), allday => ($start->{time} ? 0 : 1),
            start_date => $c->ymd(@$s), end_date => $c->ymd(@$e), start_time => ($start->{time} ? sprintf('%02d:%02d', @$s[3, 4]) : '09:00'), end_time => ($start->{time} ? sprintf('%02d:%02d', @$e[3, 4]) : '10:00'),
            location => _trim(unescape($p->{LOCATION}[0]{value})), notes => _trim(unescape($p->{DESCRIPTION}[0]{value})),
            repeat => ($repeat // 'keep'), custom_rule => ($rr && !$repeat ? $rr : undef), recurring => ($rr ? 1 : 0), instance => $it->{instances}, back => '/app/?m=' . sprintf('%04d-%02d', @$s[0, 1]));
}
sub edit ($c) {
    return $c->_page(sub {
        my ($it, $err) = $c->_item;
        return $c->render(text => "$err\n", status => ($err =~ /did not answer/ ? 503 : 404)) unless $it;
        my %s = $c->_fill($it);
        $s{back} = $c->param('back') if ($c->param('back') // '') =~ m{^/app/[^\s]*$};
        $c->_editor(%s);
        return $c->render('edit');
    });
}
# the stored VCALENDAR with the master's edited properties: everything else (alarms, attendees,
# the instances a client changed, the zones still referred to) stays as it was
sub _rewrite ($c, $it, %f) {
    my ($v, $m) = ($it->{v}, $it->{master});
    my $start = $m->{start};
    # the zone the event is written in: UTC stays UTC, a known zone stays, anything else becomes the account's
    $f{zone} = $f{allday} ? $c->tz : $start->{utc} ? 'UTC' : valid_timezone($start->{tzid}) ? $start->{tzid} : $c->tz;
    my %drop = map { $_ => 1 } qw(SUMMARY DTSTART DTEND DURATION LOCATION DESCRIPTION DTSTAMP LAST-MODIFIED SEQUENCE), ($f{repeat} eq 'keep' ? () : 'RRULE');
    my (@kept, $depth);
    for my $l (@{ $m->{lines} }[1 .. $#{ $m->{lines} } - 1]) {
        if ($l =~ /^BEGIN:/i) { $depth++ } elsif ($l =~ /^END:/i) { $depth-- }
        elsif (!$depth && $l =~ /^([A-Za-z0-9-]+)[;:]/ && $drop{ uc $1 }) { next }
        push @kept, $l;
    }
    my $now = _stamp();
    my $seq = $m->{props}{SEQUENCE}[0]{value} // 0;
    my @event = ('BEGIN:VEVENT', "DTSTAMP:$now", "LAST-MODIFIED:$now", 'SEQUENCE:' . ($seq =~ /^\d+$/ ? $seq + 1 : 1), $c->_prop_lines(%f), @kept, 'END:VEVENT');
    my @others = map { @{ $_->{lines} } } grep { $_->{lines} != $m->{lines} } @{ $v->{items} }, @{ $v->{others} };
    my %want = map { $_ => 1 } map { s/^"(.*)"$/$1/r } map { /;TZID=("[^"]*"|[^;:]+)/g } @event, @others;
    my @tz = map { @{ $_->{lines} } } grep { defined $_->{tzid} && $want{ $_->{tzid} } } @{ $v->{timezones} };
    my @head = grep { !/^(?:VERSION|PRODID):/i } @{ $v->{head} };
    return _text([ 'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:' . ($v->{props}{PRODID} // '-//Hearth//calendar//EN'), @head, @tz, @event, @others, 'END:VCALENDAR' ]);
}
sub save ($c) {
    return $c->_page(sub {
        my ($it, $err) = $c->_item;
        return $c->render(text => "$err\n", status => ($err =~ /did not answer/ ? 503 : 404)) unless $it;
        my %f = $c->fields;
        my $etag = $c->param('etag') // '';
        my %keep = (cal => $it->{cal}, file => $it->{file}, etag => $etag, is_new => 0, recurring => ($it->{master}{props}{RRULE} ? 1 : 0), instance => $it->{instances}, custom_rule => ($f{repeat} eq 'keep' ? $it->{master}{props}{RRULE}[0]{value} : undef));
        if ($f{error}) { $c->_editor(%f, %keep, error => $f{error}); return $c->render('edit', status => 400) }
        my $r = length $etag ? eval { $c->app->dav->put($c->me, $it->{href}, $c->_rewrite($it, %f), etag => $etag) } : { stale => 1 };
        if (!$r) { $c->_editor(%f, %keep, error => 'The calendar server refused the change: ' . _clean($@)); return $c->render('edit', status => 503) }
        if ($r->{stale}) {
            # changed on a phone or in another window since the form was opened: nothing is overwritten; what is saved now is shown
            $c->_editor(%f, %keep, etag => $it->{etag}, conflict => { $c->_fill($it) }, error => 'This event was changed somewhere else after you opened it. Your entries are below, unsaved; the saved version is further down. Save again to keep yours.');
            return $c->render('edit', status => 409);
        }
        $c->flash(notice => 'Saved "' . $f{title} . '".');
        return $c->redirect_to(length $f{back} ? $f{back} : '/app/?m=' . sprintf('%04d-%02d', @{ $f{start} }[0, 1]));
    });
}
sub remove ($c) {
    return $c->_page(sub {
        my ($it, $err) = $c->_item;
        if (!$it && $err eq 'No such event.') { $c->flash(notice => 'That event was already gone.'); return $c->redirect_to('/app/') }
        return $c->render(text => "$err\n", status => ($err =~ /did not answer/ ? 503 : 404)) unless $it;
        my $etag = $c->param('etag') // '';
        my $r = eval { $c->app->dav->delete($c->me, $it->{href}, (length $etag ? (etag => $etag) : ())) };
        return $c->render(text => 'The calendar server refused: ' . _clean($@) . "\n", status => 503) unless $r;
        my $back = ($c->param('back') // '') =~ m{^/app/[^\s]*$} ? $c->param('back') : '/app/';
        if ($r->{stale}) { $c->flash(error => 'This event was changed somewhere else after you opened it; look at it again before deleting it.'); return $c->redirect_to('/app/e/' . Mojo::Util::url_escape($it->{cal}{slug}) . '/' . Mojo::Util::url_escape($it->{file}) . '?back=' . Mojo::Util::url_escape($back)) }
        $c->flash(notice => 'Deleted "' . (_trim(unescape($it->{master}{props}{SUMMARY}[0]{value})) || '(no title)') . '"' . ($it->{master}{props}{RRULE} ? ', the whole series' : '') . '.');
        return $c->redirect_to($back);
    });
}
# the first calendar: MKCALENDAR as the account, named after what was typed
sub mkcalendar ($c) {
    my $cals = eval { $c->cals };
    return $c->_fail($@) unless $cals;
    my $name = _trim($c->param('name'));
    $name =~ s/\s+/ /g;
    return $c->render(text => "A name of 1 to 100 characters is needed.\n", status => 400) unless length $name && length $name <= 100;
    my $slug = lc($name) =~ s/[^a-z0-9]+/-/gr =~ s/^-+|-+$//gr;
    $slug = substr($slug, 0, 60) || 'calendar';
    my %taken = map { $_->{slug} => 1 } @$cals;
    my $try = $slug; my $i = 1;
    $try = $slug . '-' . ++$i while $taken{$try};
    my $r = eval { $c->app->dav->mkcalendar($c->me, Hearth::Calendar::DAV::user_path($c->me) . Hearth::Calendar::DAV::esc($try) . '/', $name) };
    return $c->_fail($@) unless $r;
    return $c->render(text => "A calendar by that name is there already.\n", status => 409) if $r->{exists};
    $c->flash(notice => "Made the calendar \"$name\". Your phone will see it too.");
    return $c->redirect_to('/app/');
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
ul.day .t{flex:0 0 7.5em;color:var(--text-secondary);font-variant-numeric:tabular-nums;font-size:var(--app-sm)}ul.day .dot{position:relative;top:.05em}
ul.day a{color:var(--text-primary);font-weight:var(--weight-medium)}ul.day a:hover{color:var(--silver-bright);text-decoration:underline}ul.day .where{color:var(--text-secondary);font-size:var(--app-sm)}ul.day .cn{color:var(--text-muted);font-size:var(--app-xs)}
form.ev{max-width:36rem}form.ev .title{font-size:var(--app-md)}form.ev .row{display:flex;flex-wrap:wrap;gap:0 var(--space-4)}form.ev .row>div{flex:1 1 10rem}form.ev .row>div.tm{flex:0 1 8rem}
form.ev .check{min-height:40px;margin-bottom:var(--space-3)}form.ev .form-textarea{min-height:7rem}form.ev .cal-name{display:flex;align-items:center;gap:var(--space-2);min-height:40px}
.bar{display:flex;flex-wrap:wrap;gap:var(--space-2);align-items:center;margin:var(--space-4) 0}.bar form{display:contents}.bar .sp{flex:1 1 auto}.bar small{color:var(--text-muted)}
.conflict{border-left:3px solid var(--error);max-width:36rem;margin:var(--space-4) 0}.conflict h3{margin-bottom:var(--space-1)}.conflict p{color:var(--text-secondary)}
p.hint{color:var(--text-secondary)}code{font-size:var(--app-sm);overflow-wrap:anywhere}
@media (max-width:860px){aside.cals{flex-wrap:wrap}aside.cals form{flex-direction:row;flex-wrap:wrap;align-items:center;gap:0 var(--space-1)}aside.cals .btn{margin:0 0 0 var(--space-2);align-self:center}aside.cals p.hint{flex:1 1 100%;margin:var(--space-2) var(--space-3) 0}aside.cals .banner{flex:1 1 100%}.form-input,.form-select,.form-textarea{font-size:var(--app-md)}}
@media (max-width:640px){.grid{display:block;border:0;background:none;border-radius:0}.grid .hd{display:none}.cell{min-height:0;border:0;border-bottom:1px solid var(--border);padding:var(--space-2) 0;overflow:visible}.cell.empty{display:none}.cell .n{text-align:left;font-weight:var(--weight-semibold)}.cell .n a{min-width:0;height:auto;padding:0 var(--space-1);border-radius:var(--radius-sm)}
a.ev{white-space:normal;font-size:var(--app-sm);padding:var(--space-2) var(--space-3);min-height:40px;display:flex;align-items:center;gap:var(--space-1)}a.ev .t{margin-right:var(--space-2)}.week .cell{min-height:0}
nav.when h2{min-width:0;flex:1 1 100%;order:-1;margin:0 0 var(--space-2)}ul.day li{flex-wrap:wrap}ul.day .t{flex:0 0 100%}}
@media (max-width:480px){.topbar__app{display:none}}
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
<button type="submit" class="btn btn-sm">Show</button>
</form>
% for my $e (@$errors) {
<p class="banner banner--error error"><%= $e %></p>
% }
<p class="hint">All times in <%= $tz %>. Phones: <code>https://<%= $c->req->url->to_abs->host %>/</code> with your email and password.</p>
</aside>

@@ _entry.html.ep
<a class="ev<%= $e->{allday} ? ' allday' : '' %><%= $e->{cont} ? ' cont' : '' %>" style="--c:<%= $e->{cal}{color} %>" href="<%= event_url($e) %>?back=<%= Mojo::Util::url_escape($back) %>" title="<%= $e->{title} %><%= length $e->{location} ? " - $e->{location}" : '' %> (<%= $e->{cal}{name} %>)"><% if (!$e->{allday} && !$e->{cont}) { %><span class="t"><%= $e->{time} %></span><% } elsif ($e->{cont}) { %><span class="t">&rarr;</span><% } %><%= $e->{title} %><% if ($e->{recurring}) { %><span class="r" title="<%= $e->{partial} ? 'repeats by a rule this page does not expand: only the first day is shown' : 'repeats' %>"><%= $e->{partial} ? "\x{21bb}?" : "\x{21bb}" %></span><% } %></a>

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
<span class="dot" style="--c:<%= $e->{cal}{color} %>"></span><span><a href="<%= event_url($e) %>?back=<%= Mojo::Util::url_escape($back) %>"><%= $e->{title} %></a><%= $e->{recurring} ? ' &#8635;' : '' %>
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
% if (!$is_new && $recurring) {
<p class="banner banner--info notice">This event repeats. A change here changes the whole series<%= $instance ? '; the occurrences moved or changed one by one on a phone stay as they are' : '' %>.</p>
% }
<form class="ev" method="post" action="<%= $is_new ? '/app/new' : '/app/e/' . Mojo::Util::url_escape($cal->{slug}) . '/' . Mojo::Util::url_escape($file) %>" id="event">
<input type="hidden" name="back" value="<%= $back %>">
% if (!$is_new) {
<input type="hidden" name="etag" value="<%= $etag %>">
% }
<div class="form-row"><label class="form-label" for="title">Title</label><input class="form-input title" id="title" name="title" value="<%= $title %>" maxlength="200" required autocomplete="off"<%== $is_new ? ' autofocus' : '' %>></div>
<label class="check"><input type="checkbox" name="allday" value="1"<%== $allday ? ' checked' : '' %> id="allday"> All day</label>
<div class="row"><div class="form-row"><label class="form-label" for="sd">Starts</label><input class="form-input" type="date" id="sd" name="start_date" value="<%= $start_date %>" required></div><div class="form-row tm"><label class="form-label" for="st">at</label><input class="form-input" type="time" id="st" name="start_time" value="<%= $start_time %>"></div></div>
<div class="row"><div class="form-row"><label class="form-label" for="ed">Ends</label><input class="form-input" type="date" id="ed" name="end_date" value="<%= $end_date %>"></div><div class="form-row tm"><label class="form-label" for="et">at</label><input class="form-input" type="time" id="et" name="end_time" value="<%= $end_time %>"></div></div>
<div class="row"><div class="form-row"><label class="form-label" for="rp">Repeats</label><select class="form-select" id="rp" name="repeat">
% for my $o (($custom_rule ? [ keep => "as it does now ($custom_rule)" ] : ()), [ none => 'never' ], [ daily => 'every day' ], [ weekly => 'every week' ], [ monthly => 'every month' ], [ yearly => 'every year' ]) {
<option value="<%= $o->[0] %>"<%== $repeat eq $o->[0] ? ' selected' : '' %>><%= $o->[1] %></option>
% }
</select></div>
<div class="form-row"><label class="form-label" for="cal">Calendar</label>
% if ($is_new) {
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
<div class="bar"><button type="submit" class="btn btn-primary"><%= $is_new ? 'Add' : 'Save' %></button><a class="btn btn-ghost" href="<%= $back %>">Cancel</a><span class="sp"></span><small>times in <%= $tz %></small></div>
</form>
% if (!$is_new) {
<div class="bar"><form method="post" action="/app/e/<%= Mojo::Util::url_escape($cal->{slug}) %>/<%= Mojo::Util::url_escape($file) %>/delete" onsubmit="return confirm('Delete this event<%= $recurring ? ' and every occurrence of it' : '' %>?')"><input type="hidden" name="etag" value="<%= $etag %>"><input type="hidden" name="back" value="<%= $back %>"><button type="submit" class="btn btn-danger">Delete<%= $recurring ? ' the series' : '' %></button></form></div>
% }
% if ($conflict) {
<div class="conflict panel"><div class="panel__body"><h3>The saved version</h3>
<p><strong><%= $conflict->{title} %></strong><br><%= $conflict->{start_date} %><%= $conflict->{allday} ? '' : " $conflict->{start_time}" %> - <%= $conflict->{end_date} %><%= $conflict->{allday} ? ' (all day)' : " $conflict->{end_time}" %><%= $conflict->{custom_rule} || $conflict->{repeat} ne 'none' ? ', repeats' : '' %><% if (length $conflict->{location}) { %><br><%= $conflict->{location} %><% } %><% if (length $conflict->{notes}) { %><br><small><%= $conflict->{notes} %></small><% } %></p></div></div>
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
</main>

@@ fail.html.ep
% layout 'calendar', title => 'Calendar';
<main class="app__main">
<p class="banner banner--error error"><%= $error %></p>
<p class="hint">The page asks the calendar server (Radicale, on this machine) for everything it shows; nothing is kept here. Try again in a moment; <code>hearth calendar status</code> on the server says what is wrong.</p>
</main>
