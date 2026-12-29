package Hearth::Calendar::Invite;
use v5.36;
use Exporter 'import';
use Encode ();
use Hearth::Calendar::ICal qw(parse_vobject parse_props parse_dt parse_duration escape unescape fold dt_line
                              days_from_ymd ymd_from_days weekday local_epoch epoch_local valid_timezone wall_add);

# Guests and reminders of an event, and the mail that invites the guests (iTIP, RFC 5546, sent by mail as iMIP, RFC 6047) --
# the pure half: no connection, no database. The calendar's web view (Hearth::Calendar::App) and its JSON family read and
# write these in the event's own .ics, as a phone does:
#
#   * a reminder is a VALARM in the VEVENT: { minutes_before, action => display|email|audio } for a TRIGGER relative to
#     the start (-PT15M = 15 minutes before; a negative number is after the start), else { minutes_before => undef,
#     trigger => the raw value, related => 'end' | undef } -- an absolute time or one relative to the end, kept as it is;
#   * a guest is an ATTENDEE: { email, name, role => required|optional|chair|non-participant,
#     rsvp_status => needs-action|accepted|declined|tentative|delegated }; the ORGANIZER is the account that invited:
#     { email, name }.
#
#   alarms_of(\@vevent_lines)                    the reminders, in order
#   alarm_lines(\@alarms, title => ..., email => ...)   the VALARM blocks for them (an email reminder mails the account itself)
#   parse_alarms($input)                          (\@alarms, undef) or (undef, 'why'): a list of numbers (minutes before),
#                                                 strings ("15", "15 email", "1d", "2h display") or objects as alarms_of reads them
#   attendees_of($props)  organizer_of($props)    the guests and the organizer of a VEVENT's properties (ICal::parse_props)
#   parse_attendees($input)                       (\@guests, undef) or (undef, 'why'): addresses ("a@b.c", "Ann <a@b.c>") or
#                                                 objects { email, name, role, rsvp_status }; any valid address, 100 at most
#   attendee_line($guest)  organizer_line($email, $name)
#   itip_request($vobject, %o)  itip_cancel($vobject, %o)   the VCALENDAR text sent (METHOD:REQUEST / CANCEL)
#   message(method => ..., organizer => { email, name }, to => [ emails ], ics => ..., event => { title, when, where,
#           notes, repeats, guests }, now => ..., host => ...)   ($raw, $message_id): the mail that carries it
#   when_words(...)                               "Tuesday 20 January 2026, 16:00 to 17:00 (Europe/Berlin)"
#   itip_reply($vobject, $address, $partstat)     METHOD:REPLY: a guest's answer to the organizer
#   set_partstat($text, $address, $partstat, rid => $key)   the stored file with that guest's answer changed: ($text, $changed)
#   guest_copy($itip_text, $address, $partstat, alarms_from => $ics, email => $e)   an invitation as a VCALENDAR to keep in the
#                                                 guest's own calendar, with the reminders of alarms_from
#   itip_signature($itip_text)                    what a REQUEST says that a guest would notice (stamps, sequence, answers out)
#   parse_itip($text)                             { method, uid, sequence, recurrence_id, organizer, attendees => [...] } of a
#                                                 received iTIP object (a guest's REPLY)
#   valid_email($s)                               the address, lower-cased, or undef

our @EXPORT_OK = qw(alarms_of alarm_lines parse_alarms attendees_of organizer_of parse_attendees attendee_line organizer_line
                    itip_request itip_cancel itip_reply message when_words parse_itip valid_email components_of drop_components
                    set_partstat guest_copy itip_signature);

use constant MAX_GUESTS  => 100;
use constant MAX_ALARMS  => 10;
use constant MAX_MINUTES => 4 * 7 * 24 * 60;     # four weeks before
use constant MIN_MINUTES => -7 * 24 * 60;        # a week after the start

my %ROLE_IN  = ('REQ-PARTICIPANT' => 'required', 'OPT-PARTICIPANT' => 'optional', CHAIR => 'chair', 'NON-PARTICIPANT' => 'non-participant');
my %ROLE_OUT = reverse %ROLE_IN;
my %STATUS   = map { $_ => 1 } qw(needs-action accepted declined tentative delegated);
my %ACTIONS  = map { $_ => 1 } qw(display email audio);

# ---- addresses ----------------------------------------------------------------------------------------------------
my $LABEL = qr/[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?/;
sub valid_email ($s) {
    return undef unless defined $s && !ref $s;
    $s =~ s/^\s+|\s+$//g;
    $s =~ s/^mailto://i;
    return undef if length $s > 254;
    return undef unless $s =~ /^([^\s@<>()\[\],;:"\\]{1,64})\@($LABEL(?:\.$LABEL)+)$/;
    return undef if $1 =~ /^\.|\.\.|\.$/;
    return lc $s;
}
sub _mailto ($v) { my $s = unescape($v // ''); $s =~ s/^\s+|\s+$//g; return valid_email($s) }

# ---- components inside a component ---------------------------------------------------------------------------------
# the sub-components named $tag directly inside a component's lines (BEGIN:VEVENT .. END:VEVENT), each its own lines
sub components_of ($lines, $tag) {
    my (@out, $cur, $depth);
    $depth = 0;
    for my $l (@$lines[1 .. $#$lines - 1]) {
        if ($l =~ /^BEGIN:(\S+)/i) { $depth++; $cur = [] if $depth == 1 && uc $1 eq uc $tag; push @$cur, $l if $cur; next }
        if ($l =~ /^END:(\S+)/i) { push @$cur, $l if $cur; if ($depth == 1 && $cur) { push @out, $cur; undef $cur } $depth--; next }
        push @$cur, $l if $cur;
    }
    return @out;
}
# a flat list of sub-component lines (Hearth::Calendar::App::_kept_lines' second half) less the components named $tag
sub drop_components ($subs, $tag) {
    my (@out, $skip, $depth);
    $depth = 0;
    for my $l (@$subs) {
        if ($l =~ /^BEGIN:(\S+)/i) { $depth++; $skip = 1 if $depth == 1 && uc $1 eq uc $tag; push @out, $l unless $skip; next }
        if ($l =~ /^END:/i) { push @out, $l unless $skip; $skip = 0 if $depth == 1; $depth--; next }
        push @out, $l unless $skip;
    }
    return @out;
}

# ---- reminders -----------------------------------------------------------------------------------------------------
# a TRIGGER duration -> minutes before (negative: after), or undef when it is not whole minutes
sub _minutes_of ($dur) {
    my $s = parse_duration($dur);
    return undef unless defined $s && $s % 60 == 0;
    return -$s / 60 || 0;
}
sub _trigger_of ($m) {
    return 'PT0S' if $m == 0;
    my $sign = $m > 0 ? '-' : '';
    my $a = abs $m;
    return "${sign}P" . ($a / 1440) . 'D' if $a % 1440 == 0;
    return "${sign}PT" . ($a / 60) . 'H' if $a % 60 == 0;
    return "${sign}PT" . int($a / 60) . 'H' . ($a % 60) . 'M' if $a > 60;
    return "${sign}PT${a}M";
}
sub alarms_of ($lines) {
    my @out;
    for my $va (components_of($lines, 'VALARM')) {
        my $p = parse_props($va);
        my $action = lc($p->{ACTION}[0]{value} // 'display');
        $action =~ s/\s+//g;
        my $t = $p->{TRIGGER}[0] or next;
        my $related = uc($t->{params}{RELATED} // 'START');
        my $abs = ($t->{params}{VALUE} // '') =~ /^DATE-TIME$/i || $t->{value} =~ /^\d{8}T\d{6}Z?$/;
        my $min = (!$abs && $related eq 'START') ? _minutes_of($t->{value}) : undef;
        push @out, { minutes_before => $min, action => $action, (defined $min ? () : (trigger => $t->{value}, related => ($abs ? undef : lc $related))) };
    }
    return \@out;
}
# the input of an API call or the form -> the alarms; undef in, undef out (keep what is there)
sub parse_alarms ($in) {
    return (undef, undef) unless defined $in;
    return (undef, 'alarms is a list: minutes before the start ([15]), or objects {minutes_before, action}') unless ref $in eq 'ARRAY';
    return (undef, 'at most ' . MAX_ALARMS . ' alarms') if @$in > MAX_ALARMS;
    my (@out, %seen);
    for my $a (@$in) {
        my ($min, $action, $trigger, $related);
        if (ref $a eq 'HASH') {
            ($min, $action, $trigger, $related) = @$a{qw(minutes_before action trigger related)};
            return (undef, 'an alarm\'s minutes_before is a whole number of minutes') if defined $min && (ref $min || $min !~ /^-?\d+$/);
        }
        elsif (!ref $a && defined $a) {
            my ($n, $unit, $act) = "$a" =~ /^\s*(-?\d+)\s*([mhdw]?)\s*(?:min(?:utes?)?|hours?|days?|weeks?)?\s*(display|email|audio)?\s*$/i
                or return (undef, "'$a' is not an alarm: minutes before the start (15), with a unit (2h, 1d) and an action (15 email) if wanted");
            $min = $n * { '' => 1, m => 1, h => 60, d => 1440, w => 10080 }->{ lc $unit };
            $action = $act;
        }
        else { return (undef, 'an alarm is a number of minutes, a string like "15 email", or an object {minutes_before, action}') }
        $action = lc($action // 'display');
        return (undef, "an alarm's action is display or email (got '$action')") unless $ACTIONS{$action};
        if (defined $min) {
            return (undef, 'an alarm is at most four weeks before the start and at most a week after it') if $min > MAX_MINUTES || $min < MIN_MINUTES;
            $min += 0;
            next if $seen{"$min $action"}++;
            push @out, { minutes_before => $min, action => $action };
        }
        elsif (defined $trigger && !ref $trigger && ($trigger =~ /^\d{8}T\d{6}Z$/ || defined parse_duration($trigger))) {
            $related = lc($related // 'start');
            return (undef, 'an alarm\'s related is start or end') unless $related =~ /^(?:start|end)$/;
            push @out, { minutes_before => undef, action => $action, trigger => $trigger, related => ($trigger =~ /^\d{8}T/ ? undef : $related) };
        }
        else { return (undef, 'an alarm needs minutes_before (or a trigger as alarms_of answers it)') }
    }
    return (\@out, undef);
}
# the VALARM blocks; an alarm equal to one in $keep (the event's own, by action and trigger) keeps its lines as they were
sub alarm_lines ($alarms, %o) {
    my %old;
    for my $va (@{ $o{keep} // [] }) { my ($a) = @{ alarms_of([ 'BEGIN:X', @$va, 'END:X' ]) }; $old{ _alarm_key($a) } //= $va if $a }
    my @l;
    for my $a (@$alarms) {
        if (my $k = $old{ _alarm_key($a) }) { push @l, @$k; next }
        my $trig = defined $a->{minutes_before} ? 'TRIGGER:' . _trigger_of($a->{minutes_before})
                 : $a->{trigger} =~ /^\d{8}T/ ? "TRIGGER;VALUE=DATE-TIME:$a->{trigger}"
                 : 'TRIGGER' . (($a->{related} // 'start') eq 'end' ? ';RELATED=END' : '') . ":$a->{trigger}";
        my $title = escape($o{title} // 'Reminder');
        if ($a->{action} eq 'email' && defined $o{email}) {
            push @l, 'BEGIN:VALARM', 'ACTION:EMAIL', "SUMMARY:$title", 'DESCRIPTION:' . escape('Reminder: ' . ($o{title} // '')), "ATTENDEE:mailto:$o{email}", $trig, 'END:VALARM';
        }
        elsif ($a->{action} eq 'audio') { push @l, 'BEGIN:VALARM', 'ACTION:AUDIO', $trig, 'END:VALARM' }
        else { push @l, 'BEGIN:VALARM', 'ACTION:DISPLAY', "DESCRIPTION:$title", $trig, 'END:VALARM' }
    }
    return @l;
}
sub _alarm_key ($a) { return join '|', $a->{action} // '', $a->{minutes_before} // '', $a->{trigger} // '', $a->{related} // '' }

# ---- guests --------------------------------------------------------------------------------------------------------
sub _cn ($params) { my $n = $params->{CN}; return undef unless defined $n && length $n; $n =~ s/^\s+|\s+$//g; return length $n ? $n : undef }
sub attendees_of ($props) {
    my (@out, %seen);
    for my $a (@{ $props->{ATTENDEE} // [] }) {
        my $email = _mailto($a->{value}) // next;
        next if $seen{$email}++;
        my $p = $a->{params};
        my $st = lc($p->{PARTSTAT} // 'NEEDS-ACTION');
        push @out, { email => $email, name => _cn($p), role => ($ROLE_IN{ uc($p->{ROLE} // 'REQ-PARTICIPANT') } // 'required'),
                     rsvp_status => ($STATUS{$st} ? $st : 'needs-action') };
    }
    return \@out;
}
sub organizer_of ($props) {
    my $o = $props->{ORGANIZER}[0] or return undef;
    my $email = _mailto($o->{value}) // return undef;
    return { email => $email, name => _cn($o->{params}) };
}
sub _name_param ($n) { return '' unless defined $n && length $n; $n =~ s/["\r\n\x00-\x1f]//g; $n =~ s/^\s+|\s+$//g; return length $n ? qq{;CN="$n"} : '' }
sub attendee_line ($g) {
    my $st = uc($g->{rsvp_status} // 'needs-action');
    return 'ATTENDEE' . _name_param($g->{name}) . ';CUTYPE=INDIVIDUAL;ROLE=' . ($ROLE_OUT{ $g->{role} // 'required' } // 'REQ-PARTICIPANT') . ";PARTSTAT=$st"
         . ($st eq 'NEEDS-ACTION' ? ';RSVP=TRUE' : '') . ":mailto:$g->{email}";
}
sub organizer_line ($email, $name = undef) { return 'ORGANIZER' . _name_param($name) . ":mailto:$email" }
# "Ann <ann@example.com>", "ann@example.com" or { email, name, role, rsvp_status } -> the guests; undef in, undef out
sub parse_attendees ($in) {
    return (undef, undef) unless defined $in;
    if (!ref $in) { $in = [ grep { /\S/ } split /[,;\n]+/, $in ] }      # the form's box: addresses separated by commas
    return (undef, 'attendees is a list of addresses, or of objects {email, name, role}') unless ref $in eq 'ARRAY';
    return (undef, 'at most ' . MAX_GUESTS . ' guests') if @$in > MAX_GUESTS;
    my (@out, %seen);
    for my $a (@$in) {
        my ($email, $name, $role, $st);
        if (ref $a eq 'HASH') { ($email, $name, $role, $st) = @$a{qw(email name role rsvp_status)} }
        elsif (defined $a && !ref $a) {
            my $s = "$a"; $s =~ s/^\s+|\s+$//g;
            if ($s =~ /^"?([^"<]*?)"?\s*<([^<>]+)>$/) { ($name, $email) = ($1, $2) } else { $email = $s }
        }
        else { return (undef, 'a guest is an address or an object {email, name, role}') }
        my $e = valid_email($email) // return (undef, "'" . ($email // '') . "' is not an email address");
        return (undef, "a guest's name is text of 100 characters at most") if defined $name && (ref $name || length $name > 100);
        $role = lc($role // 'required');
        return (undef, "a guest's role is required or optional") unless $ROLE_OUT{$role};
        if (defined $st) { $st = lc $st; return (undef, "a guest's rsvp_status is needs-action, accepted, declined or tentative") unless $STATUS{$st} }
        next if $seen{$e}++;
        push @out, { email => $e, (defined $name && length($name =~ s/^\s+|\s+$//gr) ? (name => $name =~ s/^\s+|\s+$//gr) : ()), role => $role, (defined $st ? (rsvp_status => $st) : ()) };
    }
    return (\@out, undef);
}

# ---- what is sent --------------------------------------------------------------------------------------------------
# the VTIMEZONEs the lines refer to
sub _zones ($v, @lines) {
    my %want = map { $_ => 1 } map { s/^"(.*)"$/$1/r } map { /;TZID=("[^"]*"|[^;:]+)/g } @lines;
    return map { @{ $_->{lines} } } grep { defined $_->{tzid} && $want{ $_->{tzid} } } @{ $v->{timezones} };
}
sub _wrap ($method, $v, @components) {
    my @lines = map { @$_ } @components;
    return join '', map { fold($_) . "\r\n" } 'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Hearth//calendar//EN', 'CALSCALE:GREGORIAN', "METHOD:$method", _zones($v, @lines), @lines, 'END:VCALENDAR';
}
# a VEVENT as a guest gets it: the organizer's reminders and private X- lines out
sub _for_guests ($lines) {
    my @l = ($lines->[0], (grep { !/^X-(?:MOZ|HEARTH|APPLE-TRAVEL)/i } drop_components([ @$lines[1 .. $#$lines - 1] ], 'VALARM')), $lines->[-1]);
    return \@l;
}
# REQUEST: every VEVENT of the stored file (the series and its changed occurrences), as it is but for the reminders
sub itip_request ($v) {
    return _wrap('REQUEST', $v, map { _for_guests($_->{lines}) } grep { $_->{tag} eq 'VEVENT' } @{ $v->{items} });
}
# CANCEL: one VEVENT naming the event (its UID, a SEQUENCE above the last sent, the organizer, the guests told) -- the whole event
# or, with recurrence_id (a { date, time, tzid, utc } as ICal has it), that one occurrence
sub itip_cancel ($v, %o) {
    my ($m) = grep { $_->{tag} eq 'VEVENT' } @{ $v->{items} } or return undef;
    my $p = parse_props($m->{lines});
    my $line = sub ($name) { my $x = $p->{$name}[0] or return (); return ($m->{lines}[ $x->{line} ]) };
    my $seq = $o{sequence} // (($p->{SEQUENCE}[0]{value} // 0) =~ /^\d+$/ ? $p->{SEQUENCE}[0]{value} + 1 : 1);
    my @att = $o{attendees} ? map { attendee_line($_) } @{ $o{attendees} } : map { $m->{lines}[ $_->{line} ] } @{ $p->{ATTENDEE} // [] };
    my @ev = ('BEGIN:VEVENT', $line->('UID'), 'DTSTAMP:' . _stamp($o{now}), "SEQUENCE:$seq", $line->('ORGANIZER'), @att,
              ($o{recurrence_id} ? dt_line('RECURRENCE-ID', $o{recurrence_id}) : ()), $line->('DTSTART'), $line->('DTEND'), $line->('DURATION'),
              ($o{recurrence_id} ? () : $line->('RRULE')), $line->('SUMMARY'), $line->('LOCATION'), 'STATUS:CANCELLED', 'END:VEVENT');
    return _wrap('CANCEL', $v, \@ev);
}
sub _stamp ($t = undef) { my @g = gmtime($t // time); return sprintf('%04d%02d%02dT%02d%02d%02dZ', $g[5] + 1900, $g[4] + 1, $g[3], $g[2], $g[1], $g[0]) }

my @MONTHS = qw(January February March April May June July August September October November December);
my @DAYS = qw(Monday Tuesday Wednesday Thursday Friday Saturday Sunday);
sub _day_words (@w) { return $DAYS[ weekday(days_from_ymd(@w[0 .. 2])) ] . " $w[2] " . $MONTHS[ $w[1] - 1 ] . " $w[0]" }
# the event's time in words, in the suite's zone: start and end as wall clocks of $tz ([y, m, d] for whole days, the end exclusive)
sub when_words (%o) {
    my ($s, $e, $tz) = @o{qw(start end tz)};
    if (@$s == 3) {
        my $last = [ ymd_from_days(days_from_ymd(@$e[0 .. 2]) - 1) ];
        return _day_words(@$s) . (days_from_ymd(@$last) > days_from_ymd(@$s) ? ' to ' . _day_words(@$last) : '') . ' (all day)';
    }
    my $same = $s->[0] == $e->[0] && $s->[1] == $e->[1] && $s->[2] == $e->[2];
    return _day_words(@$s) . sprintf(', %02d:%02d to ', @$s[3, 4]) . ($same ? '' : _day_words(@$e) . ', ') . sprintf('%02d:%02d', @$e[3, 4]) . " ($tz)";
}
# the mail: the words for a person, the calendar object for their program (inline, and as invite.ics for the programs that
# look for an attachment). One message to every guest told.
sub message (%o) {
    require Email::MIME; require Email::MessageID; require Email::Date::Format;
    require Hearth::Mail::Client;
    my ($method, $org, $ev) = ($o{method}, $o{organizer}, $o{event} // {});
    my $who = (defined $org->{name} && length $org->{name}) ? $org->{name} : $org->{email};
    my $title = length($ev->{title} // '') ? $ev->{title} : '(no title)';
    my %ans = (accepted => [ 'Accepted', 'accepted' ], declined => [ 'Declined', 'declined' ], tentative => [ 'Tentative', 'might come to' ]);
    my $a = $ans{ $o{answer} // '' } // [ 'Answer', 'answered' ];
    my ($subject, $lead) = $method eq 'REPLY' ? ("$a->[0]: $title", "$who $a->[1] this event.")
                         : $method eq 'CANCEL' ? ("Cancelled: $title", "$who cancelled this event.")
                         : $o{update} ? ("Updated invitation: $title", "$who changed an event you are invited to.")
                         : ("Invitation: $title", "$who invites you to an event.");
    $subject .= " \@ $ev->{when}" if length($ev->{when} // '') && $method eq 'REQUEST';
    my @text = ($lead, '', $title);
    push @text, "When: $ev->{when}" if length($ev->{when} // '');
    push @text, "Where: $ev->{where}" if length($ev->{where} // '');
    push @text, "Repeats: $ev->{repeats}" if length($ev->{repeats} // '');
    push @text, 'Guests: ' . join(', ', @{ $ev->{guests} }) if ref $ev->{guests} eq 'ARRAY' && @{ $ev->{guests} } && $method ne 'REPLY';
    push @text, '', $ev->{notes} if length($ev->{notes} // '');
    push @text, '', $method eq 'REPLY' ? 'Your calendar program records the answer when you open this mail.'
                  : $method eq 'CANCEL' ? 'Your calendar program removes it when you open this mail.'
                                         : "Your mail or calendar program can answer this invitation (yes, no, maybe); the answer goes back to $org->{email}.";
    my $text = join("\n", @text) . "\n";
    (my $ics = $o{ics}) =~ s/\r?\n/\r\n/g;
    my ($host) = $org->{email} =~ /@(.+)$/;
    my $mid = Email::MessageID->new(host => $o{host} // $host // 'localhost')->in_brackets;
    my $cal = Email::MIME->create(attributes => { content_type => 'text/calendar', charset => 'UTF-8', encoding => 'base64' }, body => Encode::encode('UTF-8', $ics));
    $cal->content_type_attribute_set(method => $method);
    my $alt = Email::MIME->create(attributes => { content_type => 'multipart/alternative' },
                                  parts => [ Email::MIME->create(attributes => { content_type => 'text/plain', charset => 'UTF-8', encoding => 'quoted-printable' }, body_str => $text), $cal ]);
    my $file = Email::MIME->create(header => [ 'Content-Disposition' => 'attachment; filename="invite.ics"' ],
                                   attributes => { content_type => 'application/ics', name => 'invite.ics', encoding => 'base64' }, body => Encode::encode('UTF-8', $ics));
    my $mime = Email::MIME->create(header_str => [ From => Hearth::Mail::Client::address_line([ { address => $org->{email}, name => $org->{name} } ]),
                                                   To => Hearth::Mail::Client::address_line($o{to}), Subject => $subject,
                                                   Date => Email::Date::Format::email_date($o{now} // time), 'Message-ID' => $mid ],
                                   attributes => { content_type => 'multipart/mixed' }, parts => [ $alt, $file ]);
    return ($mime->as_string, $mid);
}

# REPLY: the guest's answer, one VEVENT per component the guest answers (the series, or with rid => $key one occurrence)
sub itip_reply ($v, $address, $partstat, %o) {
    my @ev;
    for my $it (grep { $_->{tag} eq 'VEVENT' } @{ $v->{items} }) {
        my $p = parse_props($it->{lines});
        next if $p->{'RECURRENCE-ID'} && !$o{all};
        my $line = sub ($name) { my $x = $p->{$name}[0] or return (); return ($it->{lines}[ $x->{line} ]) };
        my ($me) = grep { $_->{email} eq lc $address } @{ attendees_of($p) };
        push @ev, [ 'BEGIN:VEVENT', $line->('UID'), 'DTSTAMP:' . _stamp($o{now}), $line->('SEQUENCE'), $line->('ORGANIZER'),
                    attendee_line({ email => lc $address, name => $me ? $me->{name} : undef, role => $me ? $me->{role} : 'required', rsvp_status => lc $partstat }),
                    $line->('RECURRENCE-ID'), $line->('DTSTART'), $line->('DTEND'), $line->('DURATION'), $line->('SUMMARY'), 'END:VEVENT' ];
        last;
    }
    return @ev ? _wrap('REPLY', $v, @ev) : undef;
}
my $ATT = qr/^(ATTENDEE)((?:;[A-Za-z0-9-]+=(?:"[^"]*"|[^";:,]*)(?:,(?:"[^"]*"|[^";:,]*))*)*):(.*)$/i;
# a VCALENDAR's text with one guest's PARTSTAT changed on every VEVENT that lists the guest (or, with rid => the occurrence's
# RECURRENCE-ID value as stored, only on that one): ($text, $how_many_changed); the rest stays as it was, line for line
sub set_partstat ($text, $address, $partstat, %o) {
    my $v = parse_vobject($text);
    my $n = 0;
    my $st = uc $partstat;
    for my $it (grep { $_->{tag} eq 'VEVENT' } @{ $v->{items} }) {
        if (defined $o{rid}) { my $p = parse_props($it->{lines}); next unless ($p->{'RECURRENCE-ID'}[0]{value} // '') eq $o{rid} }
        my $depth = 0;
        for my $i (1 .. $#{ $it->{lines} } - 1) {
            my $l = $it->{lines}[$i];
            if ($l =~ /^BEGIN:/i) { $depth++; next } if ($l =~ /^END:/i) { $depth--; next } next if $depth;
            my ($name, $params, $val) = $l =~ $ATT or next;
            next unless (_mailto($val) // '') eq lc $address;
            $params =~ s/;(?:PARTSTAT|RSVP)=(?:"[^"]*"|[^";:]*)//gi;
            $it->{lines}[$i] = "$name$params;PARTSTAT=$st" . ($st eq 'NEEDS-ACTION' ? ';RSVP=TRUE' : '') . ":$val";
            $n++;
        }
    }
    return ($text, 0) unless $n;
    return (_rebuild($v, keep_method => 1), $n);
}
sub _rebuild ($v, %o) {
    my @head = grep { $o{keep_method} || !/^METHOD:/i } @{ $v->{head} };
    return join '', map { fold($_) . "\r\n" } 'BEGIN:VCALENDAR', @head, (map { @{ $_->{lines} } } @{ $v->{timezones} }), (map { @{ $_->{lines} } } @{ $v->{items} }, @{ $v->{others} }), 'END:VCALENDAR';
}
# the invitation kept in the guest's calendar: the organizer's VEVENTs as sent, no METHOD, the guest's own answer on it; with
# alarms_from => the text of a VCALENDAR (the guest's copy as it was, else the organizer's own event) its reminders come along,
# VEVENT by VEVENT (the series' for an occurrence it does not have), an email reminder addressed to email => the guest's account
sub guest_copy ($itip, $address, $partstat, %o) {
    my ($t) = set_partstat($itip, $address, $partstat);
    my $v = parse_vobject($t);
    if (defined $o{alarms_from} && length $o{alarms_from}) {
        my $src = parse_vobject($o{alarms_from});
        my %by;
        for my $it (grep { $_->{tag} eq 'VEVENT' } @{ $src->{items} }) {
            my $key = parse_props($it->{lines})->{'RECURRENCE-ID'}[0]{value} // '';
            $by{$key} //= [ components_of($it->{lines}, 'VALARM') ];
        }
        for my $it (grep { $_->{tag} eq 'VEVENT' } @{ $v->{items} }) {
            my $key = parse_props($it->{lines})->{'RECURRENCE-ID'}[0]{value} // '';
            my @va = @{ $by{$key} // $by{''} // [] } or next;
            my @l = map { my $l = $_; (defined $o{email} && $l =~ /^ATTENDEE[;:]/i) ? "ATTENDEE:mailto:$o{email}" : $l } map { @$_ } @va;
            my @keep = drop_components([ @{ $it->{lines} }[1 .. $#{ $it->{lines} } - 1] ], 'VALARM');
            $it->{lines} = [ $it->{lines}[0], @keep, @l, $it->{lines}[-1] ];
        }
    }
    return _rebuild($v, keep_method => 0);
}
# what of a REQUEST a guest would notice: the text less the stamps, the sequence and the answers -- two sends with the same
# signature differ only in what concerns the organizer alone (a reminder, a guest's answer recorded)
sub itip_signature ($itip) {
    my @l = grep { !/^(?:DTSTAMP|LAST-MODIFIED|SEQUENCE|CREATED):/i } split /\r?\n/, ($itip // '') =~ s/\r?\n[ \t]//gr;
    s/;(?:PARTSTAT|RSVP)=(?:"[^"]*"|[^";:]*)//gi for @l;
    return join "\n", sort @l;          # the order of the lines is no change: a rewrite puts the edited properties first
}

# ---- what comes back -----------------------------------------------------------------------------------------------
# a received iTIP object (the text of a text/calendar part): its method and, from the first VEVENT, the event it is about
# and the guests' answers in it
sub parse_itip ($text) {
    my $v = parse_vobject($text // '');
    my ($ev) = grep { $_->{tag} eq 'VEVENT' } @{ $v->{items} } or return undef;
    my $p = parse_props($ev->{lines});
    my $uid = $p->{UID}[0]{value};
    return undef unless defined $uid && length $uid;
    my $rid = $p->{'RECURRENCE-ID'}[0];
    my $seq = $p->{SEQUENCE}[0]{value} // 0;
    return { method => uc($v->{props}{METHOD} // ''), uid => $uid, sequence => ($seq =~ /^\d+$/ ? $seq + 0 : 0),
             recurrence_id => ($rid ? parse_dt($rid->{value}, $rid->{params}) : undef), organizer => organizer_of($p), attendees => attendees_of($p),
             summary => unescape($p->{SUMMARY}[0]{value}), dtstamp => $p->{DTSTAMP}[0]{value} };
}

1;
