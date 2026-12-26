package Hearth::Calendar::Import;
use v5.36;
use Digest::SHA qw(sha1_hex);
use IO::Uncompress::Unzip ();
use Hearth::Calendar::ICal qw(parse_vobject vprop fold unescape);
use Hearth::Calendar::DAV ();
use Hearth::Util qw(errmsg);

# A calendar file from another system -- an .ics or .ical, or a .zip of them (what Google Calendar's export and a
# Takeout give) -- read into calendars, and written into the account's calendars over CalDAV as the account
# (docs/calendar.md, "Importing a calendar"). The reader is shared by the calendar page and the API (Hearth::Calendar::App:
# a small file at once, a big one queued), the requests worker (Hearth::Calendar::request_import, the kind calendar.import)
# and the root verb `hearth calendar import`, which writes Radicale's files itself; the writer by the first three.
#
#   my $peek   = Hearth::Calendar::Import::peek(bytes => $bytes, name => 'export.zip', max_bytes => 50 * MB);
#                 { kind => 'zip'|'ics', members => n, components => n }   -- cheap: is it a calendar at all, how big a job
#   my $parsed = Hearth::Calendar::Import::parse(bytes => $bytes, name => 'export.zip', max_bytes => 50 * MB);
#                 { kind, calendars => [ { name, timezone, prodid, timezones => [ { tzid, lines } ], resources => [ ... ],
#                   counts => { events, todos, journals, alarms, components, resources }, cards => n, other => n, skipped => n, bad => n } ],
#                   members => n, skipped_members => [ 'name: why' ], components => n, resources => n }
#                 dies with a sentence when nothing in it is a calendar, or the zip is over its caps
#   my $text   = Hearth::Calendar::Import::resource_text($calendar, $resource);   # one VCALENDAR around one UID's components
#   my $w = Hearth::Calendar::Import->new(dav => $dav, email => $email, progress => sub ($done, $total) { ... });
#   my $r = $w->write($parsed, target => $slug | undef, replace => 0 | 1);
#                 { calendars => [ { slug, name, made, added, replaced, skipped, failed, events, todos, journals } ],
#                   added, replaced, skipped, failed, events, todos, journals, alarms, resources, components, errors => [ ... ], skipped_members => [ ... ] }
#
# What a calendar is here. Every VEVENT, VTODO and VJOURNAL of a file is grouped BY UID: a series' master and every
# RECURRENCE-ID override of the same UID make ONE resource (RFC 5545, as a phone and Radicale keep them), written as one
# VCALENDAR with the file's PRODID, the VTIMEZONEs the components refer to, the components as they came -- alarms inside
# their events, every X- property (Google's, Microsoft's, Apple's), ATTENDEEs, ATTACHes -- re-folded at 75 characters,
# CRLF. A component without a UID gets one made from its content, so a second run of the same file finds it. The
# calendar's name is the file's X-WR-CALNAME, else the member's file name without its extension, else "Imported";
# X-WR-TIMEZONE is kept as its zone hint. METHOD:PUBLISH or REQUEST on the file is dropped (a stored calendar object has
# none); CRLF or LF, folded lines, a UTF-8 BOM, DATE values, floating times, EXDATE, a DTEND left out and DURATION all
# pass through the tolerant parser (Hearth::Calendar::ICal) unchanged. VCARDs and VFREEBUSYs in a calendar file are
# counted and skipped.
#
# Writing. One PUT per UID, as the account (X-Remote-User through Hearth::Calendar::DAV), into a calendar per imported
# calendar -- the account's calendar of that name when there is one (so a newer export of the same calendar lands in
# the same place), else a new one (MKCALENDAR with the name; a slug another calendar holds gets -2) -- or into an
# existing calendar the person chose (`target`, a slug). An event that is there already BY UID -- whatever file a client
# gave it -- is skipped and counted, unless `replace` is asked, when the import's version goes over it; so the same file
# twice adds nothing. A resource Radicale refuses is counted as failed with its reason (the first MAX_ERRORS kept).
#
# Caps. max_bytes (features.calendar.import_max_mb, 50 MB) is the upload's size; a zip member may not unpack to more than
# that, every member together not to more than twice it, and a zip has MAX_MEMBERS files at most -- a zip bomb is refused
# in words. Members that are not .ics/.ical (a folder, __MACOSX/, a dot file, anything else) are left out silently.

use constant MB          => 1048576;
use constant DEFAULT_MB  => 50;        # features.calendar.import_max_mb when unset
use constant MAX_MEMBERS => 500;
use constant MAX_ERRORS  => 20;
use constant INLINE_MAX  => 200;       # components an import may hold and still run inside the request that brought it
use constant PRODID      => '-//Hearth//import//EN';

# features.calendar.import_max_mb as a number of MB (the default when unset or not a whole number)
sub max_mb ($fcfg) { my $n = ref $fcfg eq 'HASH' ? $fcfg->{import_max_mb} : undef; return (defined $n && $n =~ /^\d+$/ && $n > 0) ? $n + 0 : DEFAULT_MB }
sub is_zip ($bytes) { return (defined $bytes && length $bytes >= 4 && substr($bytes, 0, 4) eq "PK\x03\x04") ? 1 : 0 }
sub is_calendar_name ($name) { return ($name // '') =~ /\.(?:ics|ical)$/i ? 1 : 0 }
sub _mb ($n) { return $n >= MB ? ($n % MB ? sprintf('%.1f MB', $n / MB) : sprintf('%d MB', $n / MB)) : $n >= 1024 ? sprintf('%d KB', $n / 1024) : "$n bytes" }

# ---- the zip ----------------------------------------------------------------------------------------------------------
# the calendar members of a zip, each { name (the base name), path (as in the zip), bytes }; dies on a zip that cannot be
# read, a member over max_member, a total over max_total, more than MAX_MEMBERS files
sub unzip ($bytes, %o) {
    my $max_member = $o{max_member} // DEFAULT_MB * MB;
    my $max_total  = $o{max_total} // 2 * $max_member;
    my $u = IO::Uncompress::Unzip->new(\$bytes, Transparent => 0) or die "the zip cannot be read: $IO::Uncompress::Unzip::UnzipError\n";
    my (@members, $total, $n); ($total, $n) = (0, 0);
    my $status = 1;
    for (; $status > 0; $status = $u->nextStream) {
        my $h = $u->getHeaderInfo or last;
        my $path = $h->{Name} // '';
        die 'the zip holds more than ' . MAX_MEMBERS . " files\n" if ++$n > MAX_MEMBERS;
        my $base = $path =~ s{.*/}{}r;
        next if $path =~ m{/$} || $path =~ m{(?:^|/)__MACOSX/} || $base =~ /^\./ || !is_calendar_name($base);    # skipped without being read: nextStream steps over it
        my ($buf, $data) = ('', '');
        while ((my $got = $u->read($buf, 65536)) > 0) {
            $total += $got;
            die "$path in the zip unpacks to more than " . _mb($max_member) . "\n" if length($data) + $got > $max_member;
            die 'the zip unpacks to more than ' . _mb($max_total) . " in all\n" if $total > $max_total;
            $data .= $buf;
        }
        push @members, { name => $base, path => $path, bytes => $data };
    }
    die "the zip cannot be read: $IO::Uncompress::Unzip::UnzipError\n" if $status < 0;
    return \@members;
}
# the upload's members: the zip's, or the one file
sub members (%o) {
    my $max = $o{max_bytes} // DEFAULT_MB * MB;
    die 'the file is bigger than ' . _mb($max) . "\n" if length($o{bytes} // '') > $max;
    return (unzip($o{bytes}, max_member => $max, max_total => 2 * $max), 'zip') if is_zip($o{bytes});
    return ([ { name => ($o{name} // '') =~ s{.*/}{}r, path => $o{name} // '', bytes => $o{bytes} // '' } ], 'ics');
}

# ---- a look before the work: is it a calendar, how many components -----------------------------------------------------
sub peek (%o) {
    my ($members, $kind) = members(%o);
    die "nothing to import: the zip holds no .ics or .ical file\n" if $kind eq 'zip' && !@$members;
    my ($n, $cal) = (0, 0);
    for my $m (@$members) {
        next unless $m->{bytes} =~ /BEGIN:VCALENDAR/i;
        $cal++;
        $n += () = $m->{bytes} =~ /^BEGIN:(?:VEVENT|VTODO|VJOURNAL)\s*$/mgi;
    }
    die 'nothing to import: ' . ($kind eq 'zip' ? 'no member of the zip is a calendar (BEGIN:VCALENDAR)' : 'the file is not a calendar (no BEGIN:VCALENDAR)') . "\n" unless $cal;
    die "nothing to import: no VEVENT, VTODO or VJOURNAL in it\n" unless $n;
    return { kind => $kind, members => scalar @$members, components => $n };
}

# ---- the parse --------------------------------------------------------------------------------------------------------
sub parse (%o) {
    my ($members, $kind) = members(%o);
    die "nothing to import: the zip holds no .ics or .ical file\n" if $kind eq 'zip' && !@$members;
    my (@cals, @skipped, $components, $resources);
    for my $m (@$members) {
        my $cal = parse_calendar($m->{bytes}, name => $m->{name});
        unless (@{ $cal->{resources} }) { push @skipped, "$m->{name}: " . ($cal->{is_calendar} ? 'no VEVENT, VTODO or VJOURNAL in it' : 'not a calendar (no BEGIN:VCALENDAR)'); next }
        $components += $cal->{counts}{components};
        $resources += $cal->{counts}{resources};
        push @cals, $cal;
    }
    unless (@cals) {
        die "nothing to import: no VEVENT, VTODO or VJOURNAL in it\n" if grep { /no VEVENT/ } @skipped;
        die 'nothing to import: ' . ($kind eq 'zip' ? 'no member of the zip is a calendar (BEGIN:VCALENDAR)' : 'the file is not a calendar (no BEGIN:VCALENDAR)') . "\n";
    }
    return { kind => $kind, calendars => \@cals, members => scalar @$members, skipped_members => \@skipped, components => $components // 0, resources => $resources // 0 };
}

# one file's text -> one calendar (above): its name, zone hint, PRODID, time zones, and its components grouped by UID
sub parse_calendar ($raw, %o) {
    $raw //= '';
    $raw =~ s/^\xEF\xBB\xBF//;                                     # a UTF-8 byte order mark
    utf8::decode($raw) unless utf8::is_utf8($raw);                 # as characters (an invalid file stays bytes: Latin-1, re-encoded on the way out)
    $raw =~ s/^\x{FEFF}//;
    my $v = parse_vobject($raw);
    my $is_cal = $raw =~ /BEGIN:VCALENDAR/i ? 1 : 0;
    my $name = defined $v->{props}{'X-WR-CALNAME'} ? unescape($v->{props}{'X-WR-CALNAME'}) : undef;
    $name = ($o{name} // '') =~ s{.*/}{}r =~ s/\.(?:ics|ical)$//ir unless defined $name && $name =~ /\S/;
    $name =~ s/^\s+|\s+$//g; $name =~ s/\s+/ /g;
    $name = substr($name, 0, 100) if length $name > 100;
    $name = 'Imported' unless length $name;
    my $tz = $v->{props}{'X-WR-TIMEZONE'};
    $tz = undef unless defined $tz && $tz =~ m{^[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,2}$};
    my (%by, @order, %n);
    for my $it (@{ $v->{items} }) {
        if ($it->{tag} eq 'VCARD') { $n{cards}++; next }
        my ($uid, $made) = ($it->{uid}, 0);
        unless (defined $uid && length $uid) {
            $uid = 'hearth-' . substr(sha1_hex(join "\n", @{ $it->{lines} }), 0, 32);      # from the content: the same file imported twice finds it
            splice @{ $it->{lines} }, 1, 0, "UID:$uid";
            $made = 1;
        }
        my $r = $by{$uid} //= do { push @order, $uid; { uid => $uid, tag => $it->{tag}, masters => [], overrides => [], made_uid => 0 } };
        $r->{made_uid} ||= $made;
        my $rid = vprop($it->{lines}, 'RECURRENCE-ID');
        if (defined $rid && length $rid) { push @{ $r->{overrides} }, { rid => $rid, lines => $it->{lines} } } else { push @{ $r->{masters} }, $it->{lines} }
        $n{ { VEVENT => 'events', VTODO => 'todos', VJOURNAL => 'journals' }->{ $it->{tag} } }++;
        $n{alarms} += grep { /^BEGIN:VALARM$/i } @{ $it->{lines} };
        $n{components}++;
    }
    my @res = map { $by{$_} } @order;
    return { name => $name, timezone => $tz, prodid => ($v->{props}{PRODID} // PRODID), timezones => $v->{timezones}, resources => \@res, is_calendar => $is_cal,
             counts => { events => $n{events} // 0, todos => $n{todos} // 0, journals => $n{journals} // 0, alarms => $n{alarms} // 0, components => $n{components} // 0, resources => scalar @res },
             cards => $n{cards} // 0, other => $v->{other} // 0, skipped => ($n{cards} // 0) + ($v->{other} // 0), bad => $v->{bad} // 0 };
}

# the VCALENDAR of one resource: VERSION, the file's PRODID, the time zones its components refer to, the master(s), then
# the overrides by their RECURRENCE-ID -- folded, CRLF, as a phone would write it
sub resource_text ($cal, $r) {
    my @comps = (@{ $r->{masters} }, map { $_->{lines} } sort { $a->{rid} cmp $b->{rid} } @{ $r->{overrides} });
    my %want = map { $_ => 1 } map { s/^"(.*)"$/$1/r } map { /;TZID=("[^"]*"|[^;:]+)/g } map { @$_ } @comps;
    my @tz = map { @{ $_->{lines} } } grep { defined $_->{tzid} && $want{ $_->{tzid} } } @{ $cal->{timezones} // [] };
    return join '', map { fold($_) . "\r\n" } 'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:' . ($cal->{prodid} // PRODID), @tz, (map { @$_ } @comps), 'END:VCALENDAR';
}
# a UID as a file name: Radicale wants one path component, not hidden, not ending in ~ (shared with the root verb)
sub item_file ($uid, $ext) {
    my $n = $uid =~ s/[^A-Za-z0-9._@+-]/_/gr =~ s/^\.+//r =~ s/~+$//r;
    $n = substr($n, 0, 200);
    $n .= '-' . substr(sha1_hex($uid), 0, 8) if $n ne $uid;      # changed: keep two UIDs that differ only in what was replaced apart
    return (length $n ? $n : 'item-' . substr(sha1_hex($uid), 0, 16)) . $ext;
}
# a calendar's slug from its name, as the page makes one
sub slug_of ($name) { my $s = lc($name) =~ s/[^a-z0-9]+/-/gr =~ s/^-+|-+$//gr; return substr($s, 0, 60) || 'calendar' }

# ---- the writer -------------------------------------------------------------------------------------------------------
sub new ($class, %o) {
    die "Hearth::Calendar::Import->new: dav and email are required\n" unless $o{dav} && defined $o{email} && length $o{email};
    return bless { dav => $o{dav}, email => lc $o{email}, progress => $o{progress}, max_errors => $o{max_errors} // MAX_ERRORS, have => {}, done => 0, total => 0 }, $class;
}
sub calendars ($self) { return $self->{cals} //= $self->{dav}->calendars($self->{email}) }
# a calendar of the account's by its slug; dies when there is none
sub target ($self, $slug) { my ($c) = grep { $_->{slug} eq $slug } @{ $self->calendars }; die "No such calendar.\n" unless $c; return $c }
# the calendar an imported one goes into when none was chosen: the account's calendar of that name (case apart) when there
# is one -- a newer export of the same calendar lands in the same place, what is there already skipped by UID -- else a new
# one: a slug from the name that no calendar of the account has, MKCALENDAR as the account; the calendar, made => 1 when new
sub calendar_for ($self, $name) {
    my $cals = $self->calendars;
    if (my ($same) = grep { lc $_->{name} eq lc $name } @$cals) { return $same }
    my %slugs = map { $_->{slug} => 1 } @$cals;
    my $slug = slug_of($name);
    my ($s, $j) = ($slug, 1);
    $s = $slug . '-' . ++$j while $slugs{$s};
    my $r;
    for (1 .. 10) {
        $r = $self->{dav}->mkcalendar($self->{email}, Hearth::Calendar::DAV::user_path($self->{email}) . Hearth::Calendar::DAV::esc($s) . '/', $name);
        last unless $r->{exists};
        $s = $slug . '-' . ++$j;
    }
    die "could not make a calendar for \"$name\": every slug tried was taken\n" if $r->{exists};
    my $cal = { slug => $s, name => $name, href => Hearth::Calendar::DAV::user_path($self->{email}) . Hearth::Calendar::DAV::esc($s) . '/', color => undef, made => 1 };
    push @$cals, $cal;
    $self->{have}{ $cal->{href} } = {};         # fresh: nothing in it yet
    return $cal;
}
sub _tick ($self) { $self->{done}++; $self->{progress}->($self->{done}, $self->{total}) if $self->{progress}; return }
# the UIDs a calendar holds, by href (asked once per calendar, kept up to date as resources go in)
sub _have ($self, $cal) { return $self->{have}{ $cal->{href} } //= $self->{dav}->uids($self->{email}, $cal->{href}) }

# one parsed calendar into one of the account's: the counts, and the first errors
sub write_calendar ($self, $cal, $into, %o) {
    my $have = $self->_have($into);
    my %n = (added => 0, replaced => 0, skipped => 0, failed => 0);
    my @errors;
    for my $r (@{ $cal->{resources} }) {
        my $text = resource_text($cal, $r);
        my $res;
        if (my $there = $have->{ $r->{uid} }) {
            if (!$o{replace}) { $n{skipped}++; $self->_tick; next }
            $res = eval { $self->{dav}->put($self->{email}, $there, $text) };           # the import's version over what is there
            if ($res && !$res->{stale}) { $n{replaced}++ } elsif ($res) { $n{skipped}++ }
        }
        else {
            my $href = $into->{href} . Hearth::Calendar::DAV::esc(item_file($r->{uid}, '.ics'));
            $res = eval { $self->{dav}->put($self->{email}, $href, $text, create => 1) };
            if ($res && $res->{stale}) { $n{skipped}++; $self->_tick; next }             # a file by that name is there already: left alone
            if ($res) { $n{added}++; $have->{ $r->{uid} } = $href }
        }
        unless ($res) {
            $n{failed}++;
            my $why = errmsg($@); $why =~ s/\s+/ /g;
            push @errors, "$r->{uid}: $why" if @errors < $self->{max_errors};
        }
        $self->_tick;
    }
    return { %n, errors => \@errors, slug => $into->{slug}, name => $into->{name}, made => ($into->{made} ? 1 : 0), map { $_ => $cal->{counts}{$_} } qw(events todos journals alarms components resources) };
}

# every calendar of the parse into the account: a new calendar each, or the one target; the counts added up
sub write ($self, $parsed, %o) {
    my $into = defined $o{target} && length $o{target} ? $self->target($o{target}) : undef;
    $self->{total} = $parsed->{resources} // 0;
    $self->{done} = 0;
    my (@cals, @errors, %sum);
    for my $cal (@{ $parsed->{calendars} }) {
        my $dest = $into // $self->calendar_for($cal->{name});
        my $r = $self->write_calendar($cal, $dest, replace => $o{replace});
        push @errors, @{ $r->{errors} } if @errors < $self->{max_errors};
        $sum{$_} += $r->{$_} for qw(added replaced skipped failed events todos journals alarms components resources);
        push @cals, { map { $_ => $r->{$_} } qw(slug name made added replaced skipped failed events todos journals) };
    }
    splice @errors, $self->{max_errors} if @errors > $self->{max_errors};
    return { calendars => \@cals, (map { $_ => $sum{$_} // 0 } qw(added replaced skipped failed events todos journals alarms components resources)), errors => \@errors,
             skipped_members => [ @{ $parsed->{skipped_members} // [] } ], kind => $parsed->{kind}, members => $parsed->{members} };
}

# the result in one line, for a journal or a terminal
sub summary ($r) {
    my $cals = @{ $r->{calendars} // [] };
    return sprintf('%d added, %d replaced, %d skipped, %d failed (%d event%s%s%s in %d calendar%s)', @$r{qw(added replaced skipped failed events)}, $r->{events} == 1 ? '' : 's',
                   $r->{todos} ? ", $r->{todos} to-do" . ($r->{todos} == 1 ? '' : 's') : '', $r->{journals} ? ", $r->{journals} journal entr" . ($r->{journals} == 1 ? 'y' : 'ies') : '', $cals, $cals == 1 ? '' : 's');
}

1;
