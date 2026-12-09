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
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title><%= title %> - Calendar</title>
<style>
body{font:16px/1.45 system-ui,sans-serif;max-width:76em;margin:0 auto;padding:0 1em 3em;color:#222}
header{display:flex;flex-wrap:wrap;gap:.5em 1em;align-items:center;padding:.7em 0;border-bottom:1px solid #eee}
header h1{font-size:1.15em;font-weight:600;margin:0}header h1 a{color:inherit;text-decoration:none}header .sp{flex:1}
a.button,button{font:inherit;padding:.45em .9em;border:0;border-radius:4px;background:#333;color:#fff;cursor:pointer;text-decoration:none;display:inline-block;line-height:1.3}
button.small,a.small{padding:.3em .7em;background:#777;font-size:.9em}button.danger{background:#a33}a.plain{background:#eee;color:#222}
nav.when{display:flex;flex-wrap:wrap;gap:.4em;align-items:center;margin:.8em 0}nav.when h2{font-size:1.3em;margin:0 .4em;min-width:11em}nav.when .views a{color:#555;margin-left:.6em;font-size:.95em}nav.when .views a.on{font-weight:600;color:#222}
.error{background:#fde8e8;border:1px solid #f5b5b5;padding:.6em .8em;border-radius:4px;margin:.8em 0}
.notice{background:#e6f4ea;border:1px solid #a8d5b5;padding:.6em .8em;border-radius:4px;margin:.8em 0}
.wrap{display:flex;gap:1.5em;align-items:flex-start}.wrap main{flex:1;min-width:0}
aside.cals{flex:0 0 13em;font-size:.95em}aside.cals h3{font-size:.8em;text-transform:uppercase;letter-spacing:.05em;color:#888;margin:.4em 0 .3em}aside.cals label{display:flex;gap:.5em;align-items:center;padding:.2em 0;cursor:pointer}
.dot{display:inline-block;width:.8em;height:.8em;border-radius:50%;background:var(--c);flex:none}aside.cals button{margin-top:.5em}aside.cals p{color:#666;font-size:.9em}
.grid{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));border-left:1px solid #e3e3e3;border-top:1px solid #e3e3e3}
.grid .hd{font-size:.8em;color:#666;text-align:center;padding:.3em 0;border-right:1px solid #e3e3e3;border-bottom:1px solid #e3e3e3;background:#fafafa}
.cell{min-height:6.5em;border-right:1px solid #e3e3e3;border-bottom:1px solid #e3e3e3;padding:.2em .3em .4em;overflow:hidden}.cell.other{background:#fafafa;color:#999}
.cell .n{font-size:.85em;text-align:right}.cell .n a{color:inherit;text-decoration:none;display:inline-block;min-width:1.6em;text-align:center;border-radius:50%;padding:.1em}.cell.today .n a{background:#2F6DB5;color:#fff;font-weight:600}
.cell.other .n a{color:#aaa}.week .cell{min-height:14em}
a.ev{display:block;font-size:.82em;line-height:1.3;color:inherit;text-decoration:none;padding:.12em .3em;margin:.12em 0;border-radius:3px;border-left:3px solid var(--c);background:#f3f3f3;background:color-mix(in srgb,var(--c) 10%,white);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
a.ev.allday{background:var(--c);color:#fff;border-left-color:var(--c)}a.ev .t{color:#555;font-variant-numeric:tabular-nums;margin-right:.25em}a.ev.allday .t{color:#eef}a.ev.cont{opacity:.75}a.ev:hover{filter:brightness(.92)}
a.ev .r{font-size:.85em;opacity:.7}
ul.day{list-style:none;padding:0;margin:0}ul.day li{display:flex;gap:.8em;align-items:baseline;padding:.55em 0;border-bottom:1px solid #eee}ul.day .t{flex:0 0 7.5em;color:#555;font-variant-numeric:tabular-nums}ul.day .dot{position:relative;top:.05em}
ul.day a{color:inherit;text-decoration:none;font-weight:500}ul.day a:hover{text-decoration:underline}ul.day .where{color:#666;font-size:.9em}ul.day .cn{color:#888;font-size:.85em}
form.ev{max-width:36em}form.ev label{display:block;margin:.8em 0 .15em;font-size:.9em;color:#555}form.ev input[type=text],form.ev input[type=date],form.ev input[type=time],form.ev select,form.ev textarea{font:inherit;padding:.45em .6em;border:1px solid #bbb;border-radius:4px;box-sizing:border-box}
form.ev input.title{width:100%;font-size:1.15em}form.ev textarea{width:100%;min-height:7em}form.ev .row{display:flex;flex-wrap:wrap;gap:.6em 1.2em;align-items:flex-end}form.ev .row>div{flex:1 1 10em}form.ev .row label{margin-top:.6em}
form.ev .check{display:inline-flex;gap:.4em;align-items:center;margin:.8em 0 0;color:#222;font-size:1em}.bar{display:flex;flex-wrap:wrap;gap:.6em;align-items:center;margin:1.2em 0}.bar form{margin:0}.bar .sp{flex:1}
.conflict{border:1px solid #f5b5b5;background:#fff7f7;border-radius:4px;padding:.8em 1em;margin:1em 0;max-width:36em}.conflict h3{margin:0 0 .3em;font-size:1em}
p.hint{color:#666;font-size:.9em}footer{margin-top:2.5em;color:#666;font-size:.85em}footer a{color:#666}small{color:#666}
@media (max-width:48em){.wrap{display:block}aside.cals{display:flex;flex-wrap:wrap;gap:.2em 1em;align-items:center}aside.cals h3{width:100%}
.grid{display:block;border:0}.grid .hd{display:none}.cell{min-height:0;border:0;border-bottom:1px solid #eee;padding:.4em 0}.cell.empty{display:none}.cell .n{text-align:left;font-weight:600}.cell.other .n{color:#888}a.ev{white-space:normal;font-size:.95em}.week .cell{min-height:0}
nav.when h2{min-width:0}}
</style></head><body>
<header><h1><a href="/app/">Calendar</a></h1><span class="sp"></span>
<a class="button small" href="/app/new<%= stash('this') && stash('view') && stash('view') eq 'month' ? '?m=' . stash('this') : stash('view') && stash('view') eq 'day' ? '?d=' . ymd(@{ stash('ymd') }) : '' %>">New event</a></header>
<%= content %>
<footer><%= app->base_domain %> · times in <%= stash('tz') // app->tz %> · phones: <code>https://<%= $c->req->url->to_abs->host %>/</code> with your email and password · <a href="<%= login_base %>/account">Account</a> · <a href="<%= login_base %>/logout">Sign out</a></footer>
</body></html>

@@ _cals.html.ep
<aside class="cals">
<h3>Calendars</h3>
<form method="get" action="<%= stash('view') eq 'month' ? '/app/' : stash('view') eq 'week' ? '/app/week/' . stash('this') : '/app/day/' . ymd(@{ stash('ymd') }) %>">
% if (stash('view') eq 'month') {
<input type="hidden" name="m" value="<%= $this %>">
% }
<input type="hidden" name="f" value="1">
% for my $cal (@$cals) {
<label><input type="checkbox" name="show" value="<%= $cal->{slug} %>"<%== $hidden->{ $cal->{slug} } ? '' : ' checked' %>><span class="dot" style="--c:<%= $cal->{color} %>"></span><%= $cal->{name} %></label>
% }
<button type="submit" class="small">Show</button>
</form>
% for my $e (@$errors) {
<p class="error"><%= $e %></p>
% }
</aside>

@@ _entry.html.ep
<a class="ev<%= $e->{allday} ? ' allday' : '' %><%= $e->{cont} ? ' cont' : '' %>" style="--c:<%= $e->{cal}{color} %>" href="<%= event_url($e) %>?back=<%= Mojo::Util::url_escape($back) %>" title="<%= $e->{title} %><%= length $e->{location} ? " - $e->{location}" : '' %> (<%= $e->{cal}{name} %>)"><% if (!$e->{allday} && !$e->{cont}) { %><span class="t"><%= $e->{time} %></span><% } elsif ($e->{cont}) { %><span class="t">&rarr;</span><% } %><%= $e->{title} %><% if ($e->{recurring}) { %><span class="r" title="<%= $e->{partial} ? 'repeats by a rule this page does not expand: only the first day is shown' : 'repeats' %>"><%= $e->{partial} ? "\x{21bb}?" : "\x{21bb}" %></span><% } %></a>

@@ month.html.ep
% layout 'calendar', title => month_name($m) . " $y";
<nav class="when"><a class="button plain small" href="/app/?m=<%= $prev %><%= $qs %>" aria-label="Previous month">&lsaquo;</a><a class="button plain small" href="/app/?m=<%= $next %><%= $qs %>" aria-label="Next month">&rsaquo;</a>
<h2><%= month_name($m) %> <%= $y %></h2><a class="button plain small" href="/app/<%= $qs ? '?' . substr($qs, 1) : '' %>">Today</a>
<span class="views"><a class="on" href="/app/?m=<%= $this %><%= $qs %>">Month</a><a href="/app/week/<%= ymd(@$today) %><%= $qs ? '?' . substr($qs, 1) : '' %>">Week</a><a href="/app/day/<%= ymd(@$today) %><%= $qs ? '?' . substr($qs, 1) : '' %>">Day</a></span></nav>
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
% if ($error) {
<p class="error"><%= $error %></p>
% }
<div class="wrap">
<main>
% my $back = "/app/?m=$this$qs";
<div class="grid">
% for my $n (@$day_names) {
<div class="hd"><%= substr($n, 0, 3) %></div>
% }
% for my $row (@$grid) {
%   for my $d (@$row) {
<div class="cell<%= $d->{in_month} ? '' : ' other' %><%= $d->{today} ? ' today' : '' %><%= @{ $d->{entries} } ? '' : ' empty' %>"><div class="n"><a href="/app/day/<%= ymd(@{ $d->{ymd} }) %><%= $qs ? '?' . substr($qs, 1) : '' %>"><%= $d->{ymd}[2] %></a></div>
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
%= include '_cals'
</div>

@@ week.html.ep
% layout 'calendar', title => 'Week of ' . $first->{ymd}[2] . ' ' . month_name($first->{ymd}[1]) . " $first->{ymd}[0]";
<nav class="when"><a class="button plain small" href="/app/week/<%= $prev %><%= $qs ? '?' . substr($qs, 1) : '' %>" aria-label="Previous week">&lsaquo;</a><a class="button plain small" href="/app/week/<%= $next %><%= $qs ? '?' . substr($qs, 1) : '' %>" aria-label="Next week">&rsaquo;</a>
<h2><%= $first->{ymd}[2] %><%= $first->{ymd}[1] == $last->{ymd}[1] ? '' : ' ' . month_name($first->{ymd}[1]) %> - <%= $last->{ymd}[2] %> <%= month_name($last->{ymd}[1]) %> <%= $last->{ymd}[0] %></h2><a class="button plain small" href="/app/week/<%= ymd(@$today) %><%= $qs ? '?' . substr($qs, 1) : '' %>">This week</a>
<span class="views"><a href="/app/?m=<%= sprintf('%04d-%02d', $y, $m) %><%= $qs %>">Month</a><a class="on" href="/app/week/<%= $this %><%= $qs ? '?' . substr($qs, 1) : '' %>">Week</a><a href="/app/day/<%= ymd(@$today) %><%= $qs ? '?' . substr($qs, 1) : '' %>">Day</a></span></nav>
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
% if ($error) {
<p class="error"><%= $error %></p>
% }
<div class="wrap">
<main>
% my $back = "/app/week/$this" . ($qs ? '?' . substr($qs, 1) : '');
<div class="grid week">
% for my $d (@$days) {
<div class="hd"><%= substr($d->{name}, 0, 3) %> <%= $d->{ymd}[2] %></div>
% }
% for my $d (@$days) {
<div class="cell<%= $d->{today} ? ' today' : '' %><%= @{ $d->{entries} } ? '' : ' empty' %>"><div class="n"><a href="/app/day/<%= ymd(@{ $d->{ymd} }) %><%= $qs ? '?' . substr($qs, 1) : '' %>"><%= $d->{ymd}[2] %></a></div>
%   for my $e (@{ $d->{entries} }) {
%= include '_entry', e => $e, back => $back
%   }
</div>
% }
</div>
</main>
%= include '_cals', ymd => $first->{ymd}
</div>

@@ day.html.ep
% layout 'calendar', title => "$ymd->[2] " . month_name($ymd->[1]) . " $ymd->[0]";
<nav class="when"><a class="button plain small" href="/app/day/<%= $prev %><%= $qs ? '?' . substr($qs, 1) : '' %>" aria-label="Previous day">&lsaquo;</a><a class="button plain small" href="/app/day/<%= $next %><%= $qs ? '?' . substr($qs, 1) : '' %>" aria-label="Next day">&rsaquo;</a>
<h2><%= $name %> <%= $ymd->[2] %> <%= month_name($ymd->[1]) %> <%= $ymd->[0] %><%= $is_today ? ' (today)' : '' %></h2><a class="button plain small" href="/app/day/<%= ymd(@$today) %><%= $qs ? '?' . substr($qs, 1) : '' %>">Today</a>
<span class="views"><a href="/app/?m=<%= sprintf('%04d-%02d', $y, $m) %><%= $qs %>">Month</a><a href="/app/week/<%= ymd(@$ymd) %><%= $qs ? '?' . substr($qs, 1) : '' %>">Week</a><a class="on" href="/app/day/<%= ymd(@$ymd) %><%= $qs ? '?' . substr($qs, 1) : '' %>">Day</a></span></nav>
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
% if ($error) {
<p class="error"><%= $error %></p>
% }
<div class="wrap">
<main>
% my $back = '/app/day/' . ymd(@$ymd) . ($qs ? '?' . substr($qs, 1) : '');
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
%= include '_cals', this => ymd(@$ymd)
</div>

@@ edit.html.ep
% layout 'calendar', title => ($is_new ? 'New event' : $title);
% if ($error) {
<p class="error"><%= $error %></p>
% }
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
% if (!$is_new && $recurring) {
<p class="notice">This event repeats. A change here changes the whole series<%= $instance ? '; the occurrences moved or changed one by one on a phone stay as they are' : '' %>.</p>
% }
<form class="ev" method="post" action="<%= $is_new ? '/app/new' : '/app/e/' . Mojo::Util::url_escape($cal->{slug}) . '/' . Mojo::Util::url_escape($file) %>" id="event">
<input type="hidden" name="back" value="<%= $back %>">
% if (!$is_new) {
<input type="hidden" name="etag" value="<%= $etag %>">
% }
<label for="title">Title</label><input class="title" id="title" name="title" value="<%= $title %>" maxlength="200" required autocomplete="off"<%== $is_new ? ' autofocus' : '' %>>
<label class="check"><input type="checkbox" name="allday" value="1"<%== $allday ? ' checked' : '' %> id="allday"> All day</label>
<div class="row"><div><label for="sd">Starts</label><input type="date" id="sd" name="start_date" value="<%= $start_date %>" required></div><div class="tm"><label for="st">at</label><input type="time" id="st" name="start_time" value="<%= $start_time %>"></div></div>
<div class="row"><div><label for="ed">Ends</label><input type="date" id="ed" name="end_date" value="<%= $end_date %>"></div><div class="tm"><label for="et">at</label><input type="time" id="et" name="end_time" value="<%= $end_time %>"></div></div>
<div class="row"><div><label for="rp">Repeats</label><select id="rp" name="repeat">
% for my $o (($custom_rule ? [ keep => "as it does now ($custom_rule)" ] : ()), [ none => 'never' ], [ daily => 'every day' ], [ weekly => 'every week' ], [ monthly => 'every month' ], [ yearly => 'every year' ]) {
<option value="<%= $o->[0] %>"<%== $repeat eq $o->[0] ? ' selected' : '' %>><%= $o->[1] %></option>
% }
</select></div>
<div><label for="cal">Calendar</label>
% if ($is_new) {
<select id="cal" name="cal">
%   for my $cc (@$cals) {
<option value="<%= $cc->{slug} %>"<%== $cal && $cal->{slug} eq $cc->{slug} ? ' selected' : '' %>><%= $cc->{name} %></option>
%   }
</select>
% } else {
<div><span class="dot" style="--c:<%= $cal->{color} %>"></span> <%= $cal->{name} %></div>
% }
</div></div>
<label for="loc">Location</label><input type="text" id="loc" name="location" value="<%= $location %>" maxlength="200" autocomplete="off">
<label for="notes">Notes</label><textarea id="notes" name="notes" maxlength="20000"><%= $notes %></textarea>
<div class="bar"><button type="submit"><%= $is_new ? 'Add' : 'Save' %></button><a class="button plain small" href="<%= $back %>">Cancel</a><span class="sp"></span><small>times in <%= $tz %></small></div>
</form>
% if (!$is_new) {
<div class="bar"><form method="post" action="/app/e/<%= Mojo::Util::url_escape($cal->{slug}) %>/<%= Mojo::Util::url_escape($file) %>/delete" onsubmit="return confirm('Delete this event<%= $recurring ? ' and every occurrence of it' : '' %>?')"><input type="hidden" name="etag" value="<%= $etag %>"><input type="hidden" name="back" value="<%= $back %>"><button type="submit" class="small danger">Delete<%= $recurring ? ' the series' : '' %></button></form></div>
% }
% if ($conflict) {
<div class="conflict"><h3>The saved version</h3>
<p><strong><%= $conflict->{title} %></strong><br><%= $conflict->{start_date} %><%= $conflict->{allday} ? '' : " $conflict->{start_time}" %> - <%= $conflict->{end_date} %><%= $conflict->{allday} ? ' (all day)' : " $conflict->{end_time}" %><%= $conflict->{custom_rule} || $conflict->{repeat} ne 'none' ? ', repeats' : '' %><% if (length $conflict->{location}) { %><br><%= $conflict->{location} %><% } %><% if (length $conflict->{notes}) { %><br><small><%= $conflict->{notes} %></small><% } %></p></div>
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

@@ nocal.html.ep
% layout 'calendar', title => 'Calendar';
% if ($notice) {
<p class="notice"><%= $notice %></p>
% }
% if ($error) {
<p class="error"><%= $error %></p>
% }
<h2>No calendar yet</h2>
<p>Your account has no calendar on this server yet. Make one here, or let your phone make it (set the phone up with <code>https://<%= $c->req->url->to_abs->host %>/</code>, your email and your password). Either way both see the same events.</p>
<form class="ev" method="post" action="/app/calendars/new"><label for="name">Name</label><input type="text" id="name" name="name" value="<%= $suggest %>" maxlength="100" required class="title">
<div class="bar"><button type="submit">Make the calendar</button></div></form>

@@ fail.html.ep
% layout 'calendar', title => 'Calendar';
<p class="error"><%= $error %></p>
<p class="hint">The page asks the calendar server (Radicale, on this machine) for everything it shows; nothing is kept here. Try again in a moment; <code>hearth calendar status</code> on the server says what is wrong.</p>
