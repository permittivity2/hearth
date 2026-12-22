package Hearth::Calendar::MailExtract;
use v5.36;
use Exporter 'import';
use Hearth::Calendar::ICal qw(days_from_ymd ymd_from_days weekday days_in_month epoch_local valid_timezone);

our @EXPORT_OK = qw(guess clean_subject event_score looks_like_event sender_address text_excerpt strip_html);

# The plain reading of one mail, with no AI (a port of the old fleet's MailExtract, onto the calendar's own date
# helpers). Pure: no database, no clock of its own (`now` is an epoch the caller gives), no I/O.
#
#   guess(subject =>, text =>, zone =>, now =>)
#       -> { title, all_day, start, end, location, description, source }
#      start/end are wall-clock strings in the shape an AI proposal has ("2026-12-29T15:00:00", or "2026-12-29" for a
#      whole day, where end is the day AFTER), so Hearth::Calendar::AI::to_form turns either into the form's fields.
#      `source` says where the date came from ("iso date", "numeric date", "month name", "day month", "tomorrow",
#      "weekday", or "default: tomorrow"): best effort by design, the person sees the form and corrects it.
#   event_score($subject, $text, from =>, own_from =>, zone =>, now =>, dismissed_before =>) -> ($score, $why)
#      The gate before the AI: only mail that LOOKS like it carries an event is sent anywhere. Weights, not vetoes: an
#      event word, a date, a clock time (+2 each), a day word (+1); a transactional subject, an automated sender, a
#      sender this person keeps dismissing (-2 each); -99 for the calendar's own mail and the suite's own alerts.
#      Proceed at >= 2 (looks_like_event). The AI then decides for real.
#   text_excerpt($headers, $body, $limit)  the first text/plain leaf, else the tags-stripped text/html one
#   clean_subject, sender_address, strip_html: the small helpers those use

my %MONTH = (jan => 1, feb => 2, mar => 3, apr => 4, may => 5, jun => 6, jul => 7, aug => 8, sep => 9, sept => 9, oct => 10, nov => 11, dec => 12);
my %WDAY  = (monday => 0, tuesday => 1, wednesday => 2, thursday => 3, friday => 4, saturday => 5, sunday => 6,
             mon => 0, tue => 1, tues => 1, wed => 2, thu => 3, thur => 3, thurs => 3, fri => 4, sat => 5, sun => 6);      # as ICal::weekday: 0 = Monday

# "Re: Fwd: RE: Lunch" -> "Lunch"
sub clean_subject ($s) {
    my $t = $s // '';
    $t =~ s/\s+/ /g;
    1 while $t =~ s/^\s*(?:re|fwd?|fw|aw|wg|tr|sv)\s*(?:\[\d+\])?\s*:\s*//i;
    $t =~ s/^\s*\[[^\]]{1,40}\]\s*//;          # a list tag
    $t =~ s/^\s+|\s+\z//g;
    return $t;
}

# a clock phrase -> (hour, minute) in 24 h, or ()
sub _clock ($h, $m, $ampm) {
    $m //= 0;
    return () if $h > 23 || $m > 59;
    if (defined $ampm) {
        return () if $h == 0 || $h > 12;
        $h = $h % 12 + ($ampm =~ /^p/i ? 12 : 0);
    }
    return ($h, $m);
}
sub _date_ok ($y, $m, $d) { return $y && $m && $d && $m >= 1 && $m <= 12 && $d >= 1 && $d <= days_in_month($y, $m) ? 1 : 0 }

sub guess (%a) {
    my $zone = valid_timezone($a{zone}) ? $a{zone} : 'UTC';
    my $now = epoch_local($zone, $a{now} // time);                     # [y, m, d, H, M, S] in the zone
    my $today = days_from_ymd(@$now[0 .. 2]);
    my $text = (($a{subject} // '') . "\n" . ($a{text} // '')) =~ s/\r//gr;
    my $hay = substr($text, 0, 20000);

    my ($y, $mo, $d, $source);
    if    ($hay =~ /\b(20\d{2})-(\d{1,2})-(\d{1,2})\b/) { ($y, $mo, $d, $source) = ($1, $2, $3, 'iso date') }
    elsif ($hay =~ m{\b(\d{1,2})/(\d{1,2})(?:/(20\d{2}|\d{2}))?\b}) { ($mo, $d, $y, $source) = ($1, $2, $3, 'numeric date'); $y = $y < 100 ? 2000 + $y : $y if defined $y }
    elsif ($hay =~ /\b(jan|feb|mar|apr|may|jun|jul|aug|sept?|oct|nov|dec)[a-z]*\.?\s+(\d{1,2})(?:st|nd|rd|th)?(?:,?\s+(20\d{2}))?\b/i) { ($mo, $d, $y, $source) = ($MONTH{ lc $1 }, $2, $3, 'month name') }
    elsif ($hay =~ /\b(\d{1,2})(?:st|nd|rd|th)?\s+(?:of\s+)?(jan|feb|mar|apr|may|jun|jul|aug|sept?|oct|nov|dec)[a-z]*\.?(?:,?\s+(20\d{2}))?\b/i) { ($d, $mo, $y, $source) = ($1, $MONTH{ lc $2 }, $3, 'day month') }
    elsif ($hay =~ /\btomorrow\b/i) { ($y, $mo, $d) = ymd_from_days($today + 1); $source = 'tomorrow' }
    elsif ($hay =~ /\b(?:next\s+|this\s+|on\s+)?(sunday|monday|tuesday|wednesday|thursday|friday|saturday|sun|mon|tues?|wed|thur?s?|fri|sat)\b/i) {
        my $want = $WDAY{ lc $1 };
        my $t = $today;
        $t++ while weekday($t) != $want;
        ($y, $mo, $d) = ymd_from_days($t); $source = 'weekday';
    }
    my $date;                                              # a day number
    if ($mo && $d) {
        $y //= $now->[0];
        if (_date_ok($y, $mo, $d)) {
            $date = days_from_ymd($y, $mo, $d);
            # a month and day with no year that is already well past: they mean next year
            $date = days_from_ymd($y + 1, $mo, $d) if $hay !~ /\b20\d{2}\b/ && $date < $today - 60 && _date_ok($y + 1, $mo, $d);
        }
        else { $source = undef }                           # not a date after all (3/45): the default, and no credit for a date
    }
    $date //= $today + 1;
    $source //= 'default: tomorrow';

    # times: "3pm", "3:30 PM", "15:30", "from 2 to 4 pm", "2-4pm", "at 10"
    my ($sh, $sm, $eh, $em);
    if ($hay =~ /\b(\d{1,2})(?::(\d{2}))?\s*(am|pm|a\.m\.|p\.m\.)?\s*(?:-|\x{2013}|to|until|till)\s*(\d{1,2})(?::(\d{2}))?\s*(am|pm|a\.m\.|p\.m\.)/i) {
        my ($h1, $m1, $ap1, $h2, $m2, $ap2) = ($1, $2, $3, $4, $5, $6);
        $ap1 //= $ap2;
        ($sh, $sm) = _clock($h1, $m1, $ap1); ($eh, $em) = _clock($h2, $m2, $ap2);
    }
    elsif ($hay =~ /\b(?:at|@|from)\s+(\d{1,2})(?::(\d{2}))?\s*(am|pm|a\.m\.|p\.m\.)?(?!\w)/i) {
        my ($h, $m, $ap) = ($1, $2, $3);
        ($sh, $sm) = _clock($h, $m, $ap);
        $sh += 12 if defined $sh && !defined $ap && $sh >= 1 && $sh <= 7;      # "at 3" is an afternoon; "at 10" is not
    }
    elsif ($hay =~ /\b(\d{1,2}):(\d{2})\s*(am|pm|a\.m\.|p\.m\.)?(?!\w)/i) { ($sh, $sm) = _clock($1, $2, $3) }
    elsif ($hay =~ /\b(\d{1,2})\s*(am|pm)\b/i) { ($sh, $sm) = _clock($1, 0, $2) }
    elsif ($hay =~ /\bnoon\b/i) { ($sh, $sm) = (12, 0) }

    my $title = clean_subject($a{subject} // '');
    $title = 'Event from email' unless length $title;
    my %g = (title => substr($title, 0, 200), location => undef, description => undef, source => $source);
    my ($loc) = $hay =~ /\b(?:location|where|venue|address)\s*:\s*([^\n]{2,120})/i;
    $g{location} = $loc =~ s/\s+\z//r if defined $loc;
    my $wall = sub ($day, $min) { my ($yy, $mm, $dd) = ymd_from_days($day + int($min / 1440)); my $r = $min % 1440; return sprintf('%04d-%02d-%02dT%02d:%02d:00', $yy, $mm, $dd, int($r / 60), $r % 60) };
    if (defined $sh) {
        my $s = $sh * 60 + $sm;
        my $e = defined $eh ? $eh * 60 + $em : $s + 60;
        $e = $s + 60 if $e <= $s;
        @g{qw(all_day start end)} = (0, $wall->($date, $s), $wall->($date, $e));
    }
    else { @g{qw(all_day start end)} = (1, sprintf('%04d-%02d-%02d', ymd_from_days($date)), sprintf('%04d-%02d-%02d', ymd_from_days($date + 1))) }
    return \%g;
}

# ---- the gate ----------------------------------------------------------------------------------
my $EVENT_WORDS = qr/\b(?:meeting|meet(?:ing)?\s+up|appointment|appt|game|match|tournament|practice|rehearsal|recital|concert|show|performance|
    conference|webinar|seminar|workshop|class|lesson|session|training|interview|call|zoom|teams|hangout|invite|invitation|invited|
    rsvp|save\s+the\s+date|reservation|booking|booked|tickets?|party|dinner|lunch|brunch|breakfast|happy\s+hour|reunion|wedding|
    birthday|anniversary|ceremony|graduation|service|visit|tour|open\s+house|deadline|due\s+(?:on|by)|schedule[ds]?|reschedule[ds]?|
    calendar|agenda|event|kick-?off|launch|flight|departs?|arriv(?:es|al)|check-?in|pickup|pick\s+up|drop-?off)\b/ix;
# subject words of transactional mail: a weight against, never a veto ("Your receipt and tickets for ..." is a game)
my $NOISE_WORDS = qr/\b(?:unsubscribe|newsletter|receipt|invoice|statement|password|verification code|your order|shipped|delivery update)\b/i;
# machines writing to a person: timestamps everywhere, events seldom
my $AUTOMATED_FROM = qr/\b(?:no-?reply|donotreply|do-not-reply|notifications?|alerts?|mailer-daemon|systemmessage)\b/i;
# the calendar's own reminders and the monitor's alert mail ("[hearth] 2 problems on web31"), from the suite's own address: never proposed back
my $OWN_SUBJECT = qr/^\s*(?:Reminder|Cancelled|No longer invited|Updated invitation):\s/;
my $ALERT_SUBJECT = qr/^\s*\[hearth\]\s+\d+\s+problems?\b/i;

sub event_score ($subject, $text, %o) {
    my $hay = (($subject // '') . "\n" . substr($text // '', 0, 20000)) =~ s/\r//gr;
    return (0, 'empty') if $hay !~ /\S/;
    my $from = lc($o{from} // ''); my $own = lc($o{own_from} // '');
    if (length $own && index($from, $own) >= 0) {
        return (-99, "the calendar's own mail") if ($subject // '') =~ $OWN_SUBJECT;
        return (-99, 'a suite alert') if ($subject // '') =~ $ALERT_SUBJECT;
    }
    my ($score, @why) = (0);
    my $g = guess(subject => $subject, text => $text, zone => $o{zone}, now => $o{now});
    if ($hay =~ $EVENT_WORDS)                                                      { $score += 2; push @why, 'an event word' }
    if ($g->{source} =~ /^(?:iso date|numeric date|month name|day month|tomorrow)$/) { $score += 2; push @why, "a date ($g->{source})" }
    if ($hay =~ /\b\d{1,2}(?::\d{2})?\s*(?:a\.?m\.?|p\.?m\.?)\b/i || $hay =~ /\b(?:at|@)\s*\d{1,2}:\d{2}\b/) { $score += 2; push @why, 'a time' }
    if ($hay =~ /\b(?:mon|tue|wed|thu|fri|sat|sun)[a-z]*\b|\btonight\b|\bnext week\b|\bthis week(?:end)?\b/i) { $score += 1; push @why, 'a day' }
    if (($subject // '') =~ $NOISE_WORDS)                                          { $score -= 2; push @why, 'a transactional subject' }
    if ($from =~ $AUTOMATED_FROM)                                                  { $score -= 2; push @why, 'an automated sender' }
    if (($o{dismissed_before} // 0) >= 3)                                          { $score -= 2; push @why, "$o{dismissed_before} dismissed from this sender" }
    return ($score, join(', ', @why) || 'nothing date-like');
}
sub looks_like_event ($subject, $text, %o) { my ($s) = event_score($subject, $text, %o); return $s >= 2 ? 1 : 0 }

# the bare lowercase address of a From header ("Ann <ann@example.org>" -> ann@example.org), or ''
sub sender_address ($from) {
    my $f = $from // '';
    return lc $1 if $f =~ /<\s*([^<>\s@]+@[^<>\s@]+)\s*>/;
    return lc $1 if $f =~ /([^\s<>"',;@]+@[^\s<>"',;@]+)/;
    return '';
}

# ---- the excerpt (what the milter keeps of a mail) ------------------------------------------------
sub strip_html ($h) {
    $h =~ s{<(script|style)\b.*?</\1\s*>}{ }gis;
    $h =~ s{<br\s*/?>|</(p|div|li|tr|h[1-6])\s*>}{\n}gi;
    $h =~ s/<[^>]+>/ /g;
    for ($h) { s/&nbsp;/ /g; s/&lt;/</g; s/&gt;/>/g; s/&quot;/"/g; s/&#39;/'/g; s/&amp;/&/g }
    return $h;
}
# $headers: the message's MIME headers as text (Content-Type, Content-Transfer-Encoding), $body the raw body; the first text/plain leaf,
# else a text/html one with its tags stripped, each decoded from its own transfer encoding; at most $limit characters, whitespace
# runs collapsed; '' for a bare attachment or what cannot be read
sub text_excerpt ($headers, $body, $limit = 16000) {
    return '' unless defined $body && length $body;
    require Email::MIME;
    my ($plain, $html);
    eval {
        my $hdr = ($headers // '') =~ s/\r\n/\n/gr;
        $hdr .= "\n" if length $hdr && $hdr !~ /\n\z/;
        $hdr = "Content-Type: text/plain\n" unless $hdr =~ /\S/;
        my $msg = Email::MIME->new($hdr . "\n" . ($body =~ s/\r\n/\n/gr));
        $msg->walk_parts(sub ($part) {
            return if $part->subparts;
            my $pct = lc($part->content_type // 'text/plain');
            if    ($pct =~ m{^\s*text/plain} && !defined $plain) { $plain = eval { $part->body_str } // $part->body }
            elsif ($pct =~ m{^\s*text/html}  && !defined $html)  { $html  = eval { $part->body_str } // $part->body }
        });
        1;
    } or return '';
    my $text = defined $plain && $plain =~ /\S/ ? $plain : defined $html ? strip_html($html) : '';
    $text =~ s/\r//g;
    $text =~ s/[ \t]+/ /g;
    $text =~ s/\n[ \t]+/\n/g;
    $text =~ s/\n{3,}/\n\n/g;
    $text =~ s/^\s+|\s+\z//g;
    return length $text > $limit ? substr($text, 0, $limit) : $text;
}

1;
