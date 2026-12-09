package Hearth::Calendar::ICal;
use v5.36;
use Exporter 'import';
use Time::Local qw(timegm_posix timelocal_posix);
use POSIX ();

# The small iCalendar toolkit the calendar feature shares: the importer (lib/Hearth/Calendar.pm)
# and the web view (Hearth::Calendar::App) both split a file into components, read a
# component's properties and write one back. Deliberately simple and tolerant -- CRLF or LF,
# folded lines, nested components kept with their parent -- and it validates nothing: what the
# phone wrote is what the phone gets.
#
# Dates and times are kept as wall clock: { date => [y, m, d], time => [H, M, S] | undef (a whole
# day), tzid => 'Europe/Paris' | undef, utc => 0|1 }. Conversions between a zone's wall clock
# and the epoch go through the C library with TZ set for the call (no DateTime: it is not a
# dependency), so the machine's own tzdata is the one source of zone rules.

our @EXPORT_OK = qw(parse_vobject vprop fold parse_props parse_params escape unescape parse_dt fmt_dt dt_line parse_duration
                    days_from_ymd ymd_from_days weekday days_in_month local_epoch epoch_local system_timezone valid_timezone zoneinfo_dir
                    wall_key wall_add wall_cmp);

# ---- components ----------------------------------------------------------------------------
# the text of an .ics or .vcf -> { props => { PRODID => ..., 'X-WR-CALNAME' => ... } (the VCALENDAR's own, first value),
# head => [ the VCALENDAR's own lines, in order ], timezones => [ { tzid, lines } ], items => [ { tag, uid, lines } ],
# others => [ { tag, lines } ], other => n (components not taken), bad => n (END without its BEGIN, or a BEGIN left open) }
my %ITEM = map { $_ => 1 } qw(VEVENT VTODO VJOURNAL VCARD);
sub parse_vobject ($raw) {
    $raw =~ s/\r\n?/\n/g;
    $raw =~ s/\n[ \t]//g;                                          # unfold
    my (%props, @head, @tz, @items, @others, @stack, %n);
    for my $l (grep { /\S/ } split /\n/, $raw) {
        if ($l =~ /^BEGIN:([A-Za-z0-9-]+)\s*$/i) { push @stack, [ uc $1, [ 'BEGIN:' . uc $1 ] ]; next }
        if ($l =~ /^END:([A-Za-z0-9-]+)\s*$/i) {
            my $name = uc $1;
            unless (@stack && $stack[-1][0] eq $name) { $n{bad}++; @stack = (); next }   # out of step: start afresh at the next BEGIN
            my $blk = pop @stack;
            push @{ $blk->[1] }, "END:$name";
            if (@stack && $stack[-1][0] ne 'VCALENDAR') { push @{ $stack[-1][1] }, @{ $blk->[1] }; next }   # VALARM and such stay with their parent
            if ($name eq 'VTIMEZONE') { push @tz, { tzid => vprop($blk->[1], 'TZID'), lines => $blk->[1] } }
            elsif ($ITEM{$name}) { push @items, { tag => $name, uid => vprop($blk->[1], 'UID'), lines => $blk->[1] } }
            elsif ($name ne 'VCALENDAR') { $n{other}++; push @others, { tag => $name, lines => $blk->[1] } }
            next;
        }
        next unless @stack;
        if (@stack == 1 && $stack[0][0] eq 'VCALENDAR') { push @head, $l; my ($k, $v) = $l =~ /^([A-Za-z0-9-]+)(?:;[^:]*)?:(.*)$/ or next; $props{uc $k} //= $v }
        else { push @{ $stack[-1][1] }, $l }
    }
    $n{bad} += @stack;
    return { props => \%props, head => \@head, timezones => \@tz, items => \@items, others => \@others, other => $n{other} // 0, bad => $n{bad} // 0 };
}
# the value of a component's own property (not one of a nested component's)
sub vprop ($lines, $name) {
    my $depth = 0;
    for my $l (@$lines[1 .. $#$lines - 1]) {
        if ($l =~ /^BEGIN:/i) { $depth++; next }
        if ($l =~ /^END:/i) { $depth--; next }
        next if $depth;
        return $1 =~ s/^"(.*)"$/$1/r if $l =~ /^\Q$name\E(?:;[^:]*)?:(.*)$/i;
    }
    return undef;
}
sub fold ($line) { return join "\r\n ", $line =~ /(.{1,75})/gs }   # iCalendar's 75-character lines (characters, not octets: every reader takes either)

# ---- properties ----------------------------------------------------------------------------
# a component's own properties: { NAME => [ { params => { TZID => 'Europe/Paris', VALUE => 'DATE' }, value => 'raw' }, ... ] }
# (every occurrence, in order: EXDATE and ATTENDEE repeat), plus _lines => the indexes of those lines
my $PARAMS = qr/((?:;[A-Za-z0-9-]+=(?:"[^"]*"|[^";:,]*)(?:,(?:"[^"]*"|[^";:,]*))*)*)/;
sub parse_props ($lines) {
    my (%p, $depth);
    for my $i (1 .. $#$lines - 1) {
        my $l = $lines->[$i];
        if ($l =~ /^BEGIN:/i) { $depth++; next }
        if ($l =~ /^END:/i) { $depth--; next }
        next if $depth;
        my ($k, $params, $v) = $l =~ /^([A-Za-z0-9-]+)$PARAMS:(.*)$/ or next;
        push @{ $p{uc $k} }, { params => parse_params($params), value => $v, line => $i };
    }
    return \%p;
}
sub parse_params ($s) {
    my %p;
    while ($s =~ /;([A-Za-z0-9-]+)=((?:"[^"]*"|[^";:,]*)(?:,(?:"[^"]*"|[^";:,]*))*)/g) { my ($k, $v) = ($1, $2); $p{uc $k} = $v =~ s/^"(.*)"$/$1/r }
    return \%p;
}
# TEXT values: \n is a line break, \, \; \\ are the characters
sub unescape ($v) { $v //= ''; $v =~ s/\\([\\,;nN])/$1 eq 'n' || $1 eq 'N' ? "\n" : $1/ge; return $v }
sub escape ($v) { $v //= ''; $v =~ s/\r\n?/\n/g; $v =~ s/([\\,;])/\\$1/g; $v =~ s/\n/\\n/g; return $v }

# ---- dates ------------------------------------------------------------------------------------
# a DATE or DATE-TIME value with its parameters -> the wall clock, or undef when it is not one
sub parse_dt ($value, $params = {}) {
    return undef unless defined $value;
    my ($y, $m, $d, $H, $M, $S, $z) = $value =~ /^\s*(\d{4})(\d\d)(\d\d)(?:T(\d\d)(\d\d)(\d\d)?(Z)?)?\s*$/ or return undef;
    return undef if $m < 1 || $m > 12 || $d < 1 || $d > days_in_month($y, $m);
    my %dt = (date => [ $y + 0, $m + 0, $d + 0 ], time => undef, tzid => undef, utc => 0);
    if (defined $H && ($params->{VALUE} // '') ne 'DATE') {
        return undef if $H > 24 || $M > 59 || ($S // 0) > 60;
        $dt{time} = [ $H + 0, $M + 0, ($S // 0) + 0 ];
        if ($z) { $dt{utc} = 1 } elsif (defined $params->{TZID} && length $params->{TZID}) { $dt{tzid} = $params->{TZID} }
    }
    return \%dt;
}
sub fmt_dt ($dt) {
    my $s = sprintf('%04d%02d%02d', @{ $dt->{date} });
    return $s unless $dt->{time};
    return $s . sprintf('T%02d%02d%02d', @{ $dt->{time} }) . ($dt->{utc} ? 'Z' : '');
}
# the whole property line: DTSTART;VALUE=DATE:20260115, DTSTART;TZID=Europe/Paris:20260115T090000, DTSTART:20260115T080000Z
sub dt_line ($name, $dt) {
    return "$name;VALUE=DATE:" . fmt_dt($dt) unless $dt->{time};
    return "$name;TZID=$dt->{tzid}:" . fmt_dt($dt) if defined $dt->{tzid} && !$dt->{utc};
    return "$name:" . fmt_dt($dt);
}
# a DURATION (P1D, PT1H30M, -P1W, P1DT2H) -> seconds, or undef
sub parse_duration ($v) {
    return undef unless defined $v && $v =~ /^([+-])?P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/;
    my $s = ($2 // 0) * 604800 + ($3 // 0) * 86400 + ($4 // 0) * 3600 + ($5 // 0) * 60 + ($6 // 0);
    return ($1 // '') eq '-' ? -$s : $s;
}

# day numbers: days since 1970-01-01, computed at noon UTC so no zone and no DST can shift them
sub days_from_ymd ($y, $m, $d) { return int(timegm_posix(0, 0, 12, $d, $m - 1, $y - 1900) / 86400) }
sub ymd_from_days ($n) { my @t = gmtime($n * 86400 + 43200); return ($t[5] + 1900, $t[4] + 1, $t[3]) }
sub weekday ($days) { return ($days + 3) % 7 }                 # 0 = Monday .. 6 = Sunday (day 0 was a Thursday)
sub days_in_month ($y, $m) { return (31, (($y % 4 == 0 && $y % 100 != 0) || $y % 400 == 0) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[ $m - 1 ] }

# wall-clock arithmetic (no zone: the same clock reading plus so many seconds): [y,m,d,H,M,S] + secs
sub wall_add ($w, $secs) {
    my $t = days_from_ymd(@$w[0 .. 2]) * 86400 + ($w->[3] // 0) * 3600 + ($w->[4] // 0) * 60 + ($w->[5] // 0) + $secs;
    my $days = POSIX::floor($t / 86400);
    my $rest = $t - $days * 86400;
    return [ ymd_from_days($days), int($rest / 3600), int(($rest % 3600) / 60), $rest % 60 ];
}
# a sortable key: 20260115 for a day, 20260115T090000 for a time
sub wall_key (@w) { return @w > 3 ? sprintf('%04d%02d%02dT%02d%02d%02d', @w[0 .. 5]) : sprintf('%04d%02d%02d', @w[0 .. 2]) }
sub wall_cmp ($a, $b) { return wall_key(@$a) cmp wall_key(@$b) }

# ---- zones ------------------------------------------------------------------------------------
sub zoneinfo_dir { return $ENV{HEARTH_ZONEINFO} // '/usr/share/zoneinfo' }
sub valid_timezone ($tz) { return defined $tz && $tz =~ m{^[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,2}$} && -f zoneinfo_dir() . "/$tz" ? 1 : 0 }
# the machine's zone: /etc/timezone where there is one, else what /etc/localtime points at, else UTC
sub system_timezone () {
    if (open my $fh, '<', '/etc/timezone') { my $tz = <$fh> // ''; $tz =~ s/^\s+|\s+$//g; return $tz if valid_timezone($tz) }
    my $link = readlink '/etc/localtime';
    return $1 if defined $link && $link =~ m{zoneinfo/(.+)$} && valid_timezone($1);
    return 'UTC';
}
# TZ for the length of a call, then back (one process, no threads: the C library's zone is ours)
sub _with_tz ($tz, $code) {
    my $old = $ENV{TZ};
    $ENV{TZ} = ":$tz";
    POSIX::tzset();
    my @r = eval { $code->() };
    my $e = $@;
    if (defined $old) { $ENV{TZ} = $old } else { delete $ENV{TZ} }
    POSIX::tzset();
    die $e if $e;
    return @r;
}
# a zone's wall clock -> the epoch (a reading inside a DST gap takes the later side, as timelocal does)
sub local_epoch ($tz, $y, $m, $d, $H = 0, $M = 0, $S = 0) {
    return timegm_posix($S, $M, $H, $d, $m - 1, $y - 1900) if !defined $tz || $tz eq 'UTC';
    my ($e) = _with_tz($tz, sub { timelocal_posix($S, $M, $H, $d, $m - 1, $y - 1900) });
    return $e;
}
# the epoch -> a zone's wall clock [y, m, d, H, M, S]
sub epoch_local ($tz, $epoch) {
    my @t = (!defined $tz || $tz eq 'UTC') ? gmtime($epoch) : _with_tz($tz, sub { localtime $epoch });
    return [ $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0] ];
}

1;
