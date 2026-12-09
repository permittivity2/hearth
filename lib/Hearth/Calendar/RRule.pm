package Hearth::Calendar::RRule;
use v5.36;
use Hearth::Calendar::ICal qw(days_from_ymd ymd_from_days weekday days_in_month wall_key);

# Expanding an RRULE for a range of days -- the common shapes a phone or a desktop writes:
#   FREQ=DAILY|WEEKLY|MONTHLY|YEARLY with INTERVAL, COUNT, UNTIL, WKST
#   BYDAY       weekly (MO,WE,FR), monthly and yearly with an ordinal (2TU: the second Tuesday,
#               -1FR: the last Friday) or without (every Tuesday of the month), daily as a filter
#               (MO,TU,WE,TH,FR: weekdays)
#   BYMONTHDAY  monthly and yearly (15; -1: the last day)
#   BYMONTH     yearly (11)
# Everything is wall clock, [y, m, d] or [y, m, d, H, M, S]: a weekly 09:00 is 09:00 every week
# whatever the clocks did in between, and a whole-day event never gains an hour. Anything else
# (BYSETPOS, BYWEEKNO, BYYEARDAY, BYHOUR and finer, HOURLY and finer, a yearly BYDAY without a
# month) is not expanded: the event is shown on its first day and marked partial, so the page can
# say so. EXDATE values are honoured (the caller hands them over in the same wall clock).
#
#   my $r = Hearth::Calendar::RRule::expand(start => [2026, 1, 5, 9, 0, 0], rrule => 'FREQ=WEEKLY;BYDAY=MO,WE;COUNT=10',
#                                            from => [2026, 1, 1], to => [2026, 1, 31], exdates => [ [2026, 1, 7, 9, 0, 0] ]);
#   $r->{occurrences}   # [ [2026,1,5,9,0,0], [2026,1,12,9,0,0], ... ]  (within from..to, inclusive days)
#   $r->{partial}       # 1 when the rule had parts this does not expand

my @DAYS = qw(MO TU WE TH FR SA SU);
my %DAY = map { $DAYS[$_] => $_ } 0 .. 6;
my %KNOWN = map { $_ => 1 } qw(FREQ INTERVAL COUNT UNTIL BYDAY BYMONTHDAY BYMONTH WKST);

# 'FREQ=WEEKLY;COUNT=5;BYDAY=MO,WE' -> { FREQ => 'WEEKLY', COUNT => 5, BYDAY => [ [0, 'MO'], [0, 'WE'] ], ..., unknown => [...] }
sub parse ($s) {
    my %r = (unknown => []);
    for my $part (split /;/, $s // '') {
        my ($k, $v) = split /=/, $part, 2;
        next unless defined $k && defined $v;
        $k = uc $k;
        if ($k eq 'BYDAY') { $r{BYDAY} = [ map { /^([+-]?\d+)?([A-Z]{2})$/ ? [ ($1 // 0) + 0, $2 ] : () } map { uc } split /,/, $v ]; $r{unknown}[0] //= $k unless @{ $r{BYDAY} } }
        elsif ($k eq 'BYMONTHDAY' || $k eq 'BYMONTH') { $r{$k} = [ grep { /^-?\d+$/ } split /,/, $v ] }
        elsif ($k eq 'WKST') { $r{WKST} = uc $v }
        elsif ($KNOWN{$k}) { $r{$k} = uc $v }
        else { push @{ $r{unknown} }, $k }
    }
    return \%r;
}
sub parse_until ($v) {
    return undef unless defined $v && $v =~ /^(\d{4})(\d\d)(\d\d)(?:T(\d\d)(\d\d)(\d\d)?Z?)?$/;
    return defined $4 ? [ $1 + 0, $2 + 0, $3 + 0, $4 + 0, $5 + 0, ($6 // 0) + 0 ] : [ $1 + 0, $2 + 0, $3 + 0 ];
}

sub expand (%o) {
    my $r = ref $o{rrule} ? $o{rrule} : parse($o{rrule});
    my @s = @{ $o{start} };
    my @t = @s > 3 ? @s[3 .. 5] : ();                    # the time of day, the same for every occurrence
    my $from_key = wall_key(@{ $o{from} }[0 .. 2]);
    my $to_key   = wall_key(@{ $o{to} }[0 .. 2]) . 'T235959';
    my $to_days  = days_from_ymd(@{ $o{to} }[0 .. 2]);
    my $start_key = wall_key(@s);
    my $in_range = sub ($k) { $k ge $from_key && $k le $to_key };
    my $freq = $r->{FREQ} // '';
    my $partial = @{ $r->{unknown} } ? 1
                : $freq !~ /^(DAILY|WEEKLY|MONTHLY|YEARLY)$/ ? 1
                : ($freq eq 'DAILY' || $freq eq 'WEEKLY') && (grep { $_->[0] } @{ $r->{BYDAY} // [] }) ? 1     # an ordinal means nothing by day or week
                : ($freq eq 'DAILY' || $freq eq 'WEEKLY') && $r->{BYMONTHDAY} ? 1
                : $freq eq 'YEARLY' && $r->{BYDAY} && !$r->{BYMONTH} ? 1 : 0;
    return { occurrences => [ ($in_range->($start_key) ? [@s] : ()) ], partial => 1, count => 1 } if $partial;
    my $interval = ($r->{INTERVAL} // 1) =~ /^\d+$/ && $r->{INTERVAL} ? $r->{INTERVAL} + 0 : 1;
    my $count = defined $r->{COUNT} && $r->{COUNT} =~ /^\d+$/ ? $r->{COUNT} + 0 : undef;
    my $until = $o{until} // parse_until($r->{UNTIL});
    my $until_key = $until ? wall_key(@$until) . (@$until > 3 ? '' : 'T235959') : undef;
    my (%ex, %exday);
    for (@{ $o{exdates} // [] }) { if (@$_ > 3) { $ex{ wall_key(@$_) } = 1 } else { $exday{ wall_key(@$_[0 .. 2]) } = 1 } }
    my $excluded = sub ($k) { return $ex{$k} || $exday{ substr($k, 0, 8) } };
    my $start_days = days_from_ymd(@s[0 .. 2]);
    my $wkst = $DAY{ $r->{WKST} // 'MO' } // 0;
    my @byday = @{ $r->{BYDAY} // [] };
    my @bymonthday = @{ $r->{BYMONTHDAY} // [] };
    my @bymonth = grep { $_ >= 1 && $_ <= 12 } @{ $r->{BYMONTH} // [] };
    # the candidate days of period $i (day numbers), and the day the period starts (to know when to stop)
    my $period = sub ($i) {
        if ($freq eq 'DAILY') {
            my $d = $start_days + $i * $interval;
            my @c = ($d);
            @c = grep { my $w = weekday($_); grep { $DAY{ $_->[1] } == $w } @byday } @c if @byday;
            @c = grep { my ($y, $m) = ymd_from_days($_); grep { $_ == $m } @bymonth } @c if @bymonth;
            return ($d, @c);
        }
        if ($freq eq 'WEEKLY') {
            my $week0 = $start_days - ((weekday($start_days) - $wkst) % 7);
            my $w = $week0 + $i * 7 * $interval;
            return ($w, @byday ? (map { $w + (($DAY{ $_->[1] } - $wkst) % 7) } @byday) : ($start_days + $i * 7 * $interval));
        }
        my @months;
        my ($y0, $m0) = @s[0, 1];
        if ($freq eq 'MONTHLY') { my $n = $y0 * 12 + ($m0 - 1) + $i * $interval; @months = ([ int($n / 12), $n % 12 + 1 ]) }
        else { my $y = $y0 + $i * $interval; @months = map { [ $y, $_ ] } (@bymonth ? @bymonth : ($m0)) }
        my $first = days_from_ymd($months[0][0], $months[0][1], 1);
        my @c;
        for my $ym (@months) {
            my ($y, $m) = @$ym;
            my $dim = days_in_month($y, $m);
            if (@byday) {
                for my $bd (@byday) {
                    my ($ord, $wd) = ($bd->[0], $DAY{ $bd->[1] });
                    my $d1 = days_from_ymd($y, $m, 1);
                    my $firstw = $d1 + (($wd - weekday($d1)) % 7);                       # the first such weekday of the month
                    my @all = map { $firstw + 7 * $_ } grep { $firstw + 7 * $_ < $d1 + $dim } 0 .. 4;
                    push @c, $ord == 0 ? @all : $ord > 0 ? ($all[ $ord - 1 ] // ()) : ($all[ $ord ] // ());
                }
                @c = grep { my ($yy, $mm, $dd) = ymd_from_days($_); grep { ($_ > 0 ? $_ : $dim + 1 + $_) == $dd } @bymonthday } @c if @bymonthday;
            }
            elsif (@bymonthday) { push @c, map { days_from_ymd($y, $m, $_) } grep { $_ >= 1 && $_ <= $dim } map { $_ > 0 ? $_ : $dim + 1 + $_ } @bymonthday }
            else { push @c, days_from_ymd($y, $m, $s[2]) if $s[2] <= $dim }
        }
        return ($first, @c);
    };
    my (@occ, $n);
    my $take = sub ($k, $ymd) {                           # one occurrence of the set: count it, keep it when in range and not excluded
        $n++;
        push @occ, [ @$ymd, @t ] if $in_range->($k) && !$excluded->($k);
    };
    # DTSTART is the first occurrence whether or not the rule itself would produce it
    $take->($start_key, [ @s[0 .. 2] ]);
    OUTER: for my $i (0 .. 50000) {
        my ($pstart, @days) = $period->($i);
        last if $pstart > $to_days;
        for my $dn (sort { $a <=> $b } @days) {
            my @ymd = ymd_from_days($dn);
            my $k = wall_key(@ymd, @t);
            next if $k le $start_key;                     # before (or at) DTSTART, which is in already
            last OUTER if defined $until_key && $k gt $until_key;
            last OUTER if defined $count && $n >= $count;
            $take->($k, \@ymd);
            last OUTER if $k gt $to_key;
        }
        last if defined $count && $n >= $count;
    }
    return { occurrences => \@occ, partial => 0, count => $n };
}

1;
