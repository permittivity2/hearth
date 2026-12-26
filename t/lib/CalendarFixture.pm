package CalendarFixture;
use v5.36;
use IO::Compress::Zip ();
use Hearth::Calendar::ICal qw(fold escape);

# A synthetic Google Calendar export in the shape of a real one -- invented names, addresses at example.com -- for
# t/72-calendar-import.t and the proof on a sandbox (scratch/). The profile of the real file this mirrors: one zip member
# <address>.ics of ~440 KB; PRODID -//Google Inc//Google Calendar 70.9054//, VERSION 2.0, CALSCALE GREGORIAN, METHOD PUBLISH,
# X-WR-CALNAME (22 characters), X-WR-TIMEZONE America/Chicago; two VTIMEZONEs (America/Chicago, America/New_York, DAYLIGHT +
# STANDARD each); 655 VEVENT with 106 VALARM inside them; per event DTSTART/DTSTAMP/UID/CREATED/LAST-MODIFIED/SEQUENCE/
# STATUS/TRANSP on all, DTEND 654, SUMMARY 650, ATTENDEE 357, LOCATION 241, DESCRIPTION 189, ORGANIZER 97, RRULE 80, CLASS 52,
# RECURRENCE-ID 7, EXDATE 4, ATTACH 4, URL 1, dozens of X-MICROSOFT-CDO-*, X-MICROSOFT-*, X-GOOGLE-CONFERENCE,
# X-GOOGLE-HANGOUT and X-APPLE-STRUCTURED-LOCATION (32 X-MICROSOFT-CDO-ALLDAYEVENT); CRLF; lines folded at 75 characters.
# 648 UIDs: the 7 RECURRENCE-ID overrides share their series' UID, so an import makes 648 resources of 655 events.
#
#   my $ics = CalendarFixture::ics();            the file's text (bytes, CRLF, folded)
#   my $zip = CalendarFixture::zip();            a zip with the one member sample\@example.com.ics
#   my %want = CalendarFixture::profile();       the counts above, to test against
#   CalendarFixture::ics(events => 40, overrides => 2, ...)   a smaller one of the same shape (the other counts scale)

my @TZ_CHICAGO = ('BEGIN:VTIMEZONE', 'TZID:America/Chicago', 'X-LIC-LOCATION:America/Chicago',
    'BEGIN:DAYLIGHT', 'TZOFFSETFROM:-0600', 'TZOFFSETTO:-0500', 'TZNAME:CDT', 'DTSTART:19700308T020000', 'RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU', 'END:DAYLIGHT',
    'BEGIN:STANDARD', 'TZOFFSETFROM:-0500', 'TZOFFSETTO:-0600', 'TZNAME:CST', 'DTSTART:19701101T020000', 'RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU', 'END:STANDARD', 'END:VTIMEZONE');
my @TZ_NY = ('BEGIN:VTIMEZONE', 'TZID:America/New_York', 'X-LIC-LOCATION:America/New_York',
    'BEGIN:DAYLIGHT', 'TZOFFSETFROM:-0500', 'TZOFFSETTO:-0400', 'TZNAME:EDT', 'DTSTART:19700308T020000', 'RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU', 'END:DAYLIGHT',
    'BEGIN:STANDARD', 'TZOFFSETFROM:-0400', 'TZOFFSETTO:-0500', 'TZNAME:EST', 'DTSTART:19701101T020000', 'RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU', 'END:STANDARD', 'END:VTIMEZONE');
my @FIRST = qw(Ann Ben Cara Dev Eli Fay Gus Hal Ida Jon Kim Lea Max Nia Oli Pat Quin Rae Sam Tess Uma Val Wes Xan Yan Zed);
my @WORDS = qw(dentist standup lunch review flight pickup soccer piano recital birthday deadline call sync offsite checkup oil change haircut parents visit book club board meeting tax prep);
my @PLACES = ('Main St 3', 'Room 4B', 'The park', 'Grandma\'s', 'Clinic, 2nd floor', 'Online', 'Gate B12, Terminal 2', 'School gym');

sub profile () {
    return (member => 'sample@example.com.ics', calname => 'Sample Family Calendar', timezone => 'America/Chicago', timezones => 2, events => 655, resources => 648, alarms => 106,
            dtend => 654, summary => 650, attendee => 357, location => 241, description => 189, organizer => 97, rrule => 80, class => 52, recurrence_id => 7, exdate => 4, attach => 4, url => 1, allday => 32);
}

# deterministic: the n-th event decides its own properties, so the counts come out as the profile says for the default size
sub ics (%o) {
    my %p = profile();
    my $n_master = ($o{events} // 655) - ($o{overrides} // 7);
    my $n_over = $o{overrides} // 7;
    my $scale = $n_master / 648;
    my $every = sub ($count) { my $c = int($count * $scale + 0.5); return $c > 0 ? $c : 0 };
    my @lines = ('BEGIN:VCALENDAR', 'PRODID:-//Google Inc//Google Calendar 70.9054//EN', 'VERSION:2.0', 'CALSCALE:GREGORIAN', 'METHOD:PUBLISH',
                 'X-WR-CALNAME:' . ($o{calname} // $p{calname}), 'X-WR-TIMEZONE:America/Chicago', @TZ_CHICAGO, @TZ_NY);
    # how many of each, spread over the masters by stepping: event i carries property P when (i * count) % n crosses a boundary
    my %want = map { $_ => $every->($p{$_}) } qw(alarms attendee location description organizer rrule class exdate attach url allday);
    $want{no_summary} = $n_master >= 648 ? 5 : ($n_master >= 20 ? 1 : 0);
    my $has = sub ($key, $i) { my $c = $want{$key} // 0; return $c > 0 && int($i * $c / $n_master) != int(($i - 1) * $c / $n_master) ? 1 : 0 };
    my (@over, @series, $exdates);
    my $salt = 0; $salt = ($salt * 31 + ord) % 0xffffff for split //, ($o{calname} // $p{calname});    # another calendar name, other UIDs: two fixtures never share an event
    for my $i (1 .. $n_master) {
        my $uid = sprintf('%08x%02d%06d@example.com', (0xa1b2c3d4 + $i * 7919 + $salt) % 0xffffffff, $i % 97, $i * 13);
        my $day = 1 + ($i * 37) % 3650;                                       # over ten years
        my @t = gmtime(1489622400 + $day * 86400 + (($i * 53) % 10) * 3600);  # from 2017-03-16 on
        my $date = sprintf('%04d%02d%02d', $t[5] + 1900, $t[4] + 1, $t[3]);
        my $hour = 7 + ($i * 11) % 12;
        my $allday = $has->('allday', $i);
        my $tz = $i % 5 == 0 ? 'America/New_York' : 'America/Chicago';
        my $stamp = sprintf('%04d%02d%02dT%02d%02d%02dZ', $t[5] + 1900, $t[4] + 1, $t[3], ($i * 3) % 24, ($i * 7) % 60, ($i * 11) % 60);
        my $title = ucfirst($WORDS[ $i % @WORDS ]) . ($i % 3 == 0 ? ' with ' . $FIRST[ $i % @FIRST ] : '');
        my $rrule = $has->('rrule', $i);
        my @ev = ('BEGIN:VEVENT');
        if ($allday) { push @ev, "DTSTART;VALUE=DATE:$date", "DTEND;VALUE=DATE:" . _next_day($date) }
        else {
            push @ev, sprintf('DTSTART;TZID=%s:%sT%02d0000', $tz, $date, $hour);
            push @ev, sprintf('DTEND;TZID=%s:%sT%02d%s00', $tz, $date, $hour + ($i % 2 ? 1 : 0), $i % 2 ? '00' : '30') unless $i == int($n_master / 2) + 1;   # one event without an end (RFC 5545: it has none)
        }
        push @ev, "RRULE:FREQ=" . ($i % 4 == 0 ? 'WEEKLY;BYDAY=' . (qw(MO TU WE TH FR))[ $i % 5 ] : $i % 4 == 1 ? 'MONTHLY' : $i % 4 == 2 ? 'DAILY;COUNT=10' : 'YEARLY') if $rrule;
        push @ev, sprintf('EXDATE;TZID=%s:%sT%02d0000', $tz, _add_days($date, 7), $hour) if $rrule && !$allday && $exdates++ < ($want{exdate} // 0);   # the first few timed series carry one
        push @ev, "DTSTAMP:$stamp", "UID:$uid";
        if ($has->('attendee', $i)) {
            push @ev, 'ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;CN=' . $FIRST[ $i % @FIRST ] . ' Example;X-NUM-GUESTS=0:mailto:' . lc($FIRST[ $i % @FIRST ]) . '@example.com';
            push @ev, 'ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=sample@example.com;X-NUM-GUESTS=0:mailto:sample@example.com' if $i % 2;
        }
        push @ev, "CREATED:$stamp", 'DESCRIPTION:' . escape(_description($i)) if $has->('description', $i);
        push @ev, "CREATED:$stamp" unless $has->('description', $i);
        push @ev, "LAST-MODIFIED:$stamp";
        push @ev, 'LOCATION:' . escape($PLACES[ $i % @PLACES ]) if $has->('location', $i);
        push @ev, 'ORGANIZER;CN=' . $FIRST[ ($i + 3) % @FIRST ] . ' Example:mailto:' . lc($FIRST[ ($i + 3) % @FIRST ]) . '@example.com' if $has->('organizer', $i);
        push @ev, 'SEQUENCE:' . ($i % 3), 'STATUS:' . ($i % 17 == 0 ? 'TENTATIVE' : 'CONFIRMED');
        push @ev, 'SUMMARY:' . escape($title) unless $has->('no_summary', $i);
        push @ev, 'TRANSP:' . ($allday ? 'TRANSPARENT' : 'OPAQUE');
        push @ev, 'CLASS:' . ($i % 2 ? 'PRIVATE' : 'PUBLIC') if $has->('class', $i);
        push @ev, 'URL:https://www.example.com/tickets/' . $i if $has->('url', $i);
        push @ev, 'ATTACH;FILENAME=agenda.pdf;FMTTYPE=application/pdf;X-GOOGLE-DRIVE-ID=1aB' . $i . ':https://drive.example.com/file/d/1aB' . $i . '/view' if $has->('attach', $i);
        push @ev, 'X-MICROSOFT-CDO-ALLDAYEVENT:TRUE' if $allday;
        push @ev, 'X-MICROSOFT-CDO-BUSYSTATUS:BUSY', 'X-MICROSOFT-CDO-IMPORTANCE:1', 'X-MICROSOFT-DISALLOW-COUNTER:FALSE' if $i % 9 == 0;
        push @ev, 'X-GOOGLE-CONFERENCE:https://meet.example.com/abc-defg-hij' if $i % 23 == 0;
        push @ev, 'X-GOOGLE-HANGOUT:https://hangouts.example.com/_/calendar/' . $i if $i % 31 == 0;
        push @ev, 'X-APPLE-STRUCTURED-LOCATION;VALUE=URI;X-ADDRESS=Main St 3;X-APPLE-RADIUS=100;X-TITLE=Main St 3:geo:41.8781,-87.6298' if $i % 29 == 0;
        if ($has->('alarms', $i)) {
            push @ev, 'BEGIN:VALARM', 'ACTION:DISPLAY', 'DESCRIPTION:This is an event reminder', 'TRIGGER:-P0DT0H' . ($i % 2 ? '30' : '10') . 'M0S', 'END:VALARM';
            push @ev, 'BEGIN:VALARM', 'ACTION:EMAIL', 'DESCRIPTION:This is an event reminder', 'SUMMARY:Alarm notification', 'ATTENDEE:mailto:sample@example.com', 'TRIGGER:-P1D', 'END:VALARM' if $i % 50 == 0 && @series < 3;   # a few events carry two
        }
        push @ev, 'END:VEVENT';
        push @lines, @ev;
        push @series, { uid => $uid, date => $date, hour => $hour, tz => $tz, title => $title, allday => $allday } if $rrule && !$allday;
    }
    # the overrides: one changed occurrence each for the first n_over series, a week after their start
    for my $k (0 .. $n_over - 1) {
        my $s = $series[ $k % @series ] or last;
        my $when = _add_days($s->{date}, 7 * ($k + 1));
        push @lines, 'BEGIN:VEVENT', sprintf('DTSTART;TZID=%s:%sT%02d0000', $s->{tz}, $when, $s->{hour} + 1), sprintf('DTEND;TZID=%s:%sT%02d0000', $s->{tz}, $when, $s->{hour} + 2),
                     'DTSTAMP:20260101T000000Z', "UID:$s->{uid}", sprintf('RECURRENCE-ID;TZID=%s:%sT%02d0000', $s->{tz}, $when, $s->{hour}), 'CREATED:20170316T000000Z', 'LAST-MODIFIED:20260101T000000Z',
                     'SEQUENCE:1', 'STATUS:CONFIRMED', 'SUMMARY:' . escape("$s->{title} (moved)"), 'TRANSP:OPAQUE', 'END:VEVENT';
    }
    push @lines, 'END:VCALENDAR';
    my $text = join '', map { fold($_) . "\r\n" } @lines;
    utf8::encode($text);
    return $text;
}
sub _description ($i) {
    my $base = "Agenda for item $i:\n- arrive on time\n- bring the papers; the ones from last week, too\nNotes from " . $FIRST[ $i % @FIRST ] . ": see you there.";
    return $base . ("\n" . ('More detail, repeated to make a long description as some exports have. ' x 12)) x ($i % 40 == 0 ? 6 : 0);    # a few run to several KB
}
sub _add_days ($date, $n) {
    my ($y, $m, $d) = $date =~ /^(\d{4})(\d\d)(\d\d)$/;
    require Time::Local;
    my @t = gmtime(Time::Local::timegm_posix(0, 0, 12, $d, $m - 1, $y - 1900) + $n * 86400);
    return sprintf('%04d%02d%02d', $t[5] + 1900, $t[4] + 1, $t[3]);
}
sub _next_day ($date) { return _add_days($date, 1) }

# the zip Google writes: one member named after the address, deflated
sub zip (%o) {
    my $ics = ics(%o);
    my $z = '';
    my $out = IO::Compress::Zip->new(\$z, Name => $o{member} // 'sample@example.com.ics', Method => 8) or die "zip: $IO::Compress::Zip::ZipError";
    $out->print($ics);
    $out->close;
    return $z;
}

1;
