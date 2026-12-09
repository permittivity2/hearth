# The recurrence expander behind the calendar's month view: the common RRULE shapes, COUNT,
# UNTIL, INTERVAL, BYDAY, month boundaries, DST-safe wall clock, EXDATE, and what is not expanded.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Calendar::RRule;
use Hearth::Calendar::ICal qw(days_from_ymd ymd_from_days weekday days_in_month wall_add wall_key parse_dt fmt_dt dt_line parse_duration local_epoch epoch_local valid_timezone parse_params escape unescape);

sub days (%o) { my $r = Hearth::Calendar::RRule::expand(%o); return [ map { @$_ > 3 ? sprintf('%04d-%02d-%02d %02d:%02d', @$_[0 .. 4]) : sprintf('%04d-%02d-%02d', @$_) } @{ $r->{occurrences} } ] }
my %jan = (from => [2026, 1, 1], to => [2026, 1, 31]);

# ---- the day arithmetic underneath
is days_from_ymd(1970, 1, 1), 0; is_deeply [ ymd_from_days(0) ], [1970, 1, 1]; is weekday(0), 3, '1970-01-01 was a Thursday (0 = Monday)';
is weekday(days_from_ymd(2026, 1, 5)), 0, '2026-01-05 is a Monday'; is weekday(days_from_ymd(2026, 1, 11)), 6, 'a Sunday';
is days_in_month(2024, 2), 29; is days_in_month(2026, 2), 28; is days_in_month(2000, 2), 29; is days_in_month(1900, 2), 28;
is_deeply wall_add([2026, 1, 31, 23, 30, 0], 3600), [2026, 2, 1, 0, 30, 0], 'wall clock plus an hour crosses the month';
is_deeply wall_add([2026, 3, 1], -86400), [2026, 2, 28, 0, 0, 0], 'and back a day';
is wall_key(2026, 1, 5), '20260105'; is wall_key(2026, 1, 5, 9, 0, 0), '20260105T090000';

# ---- the parser
my $p = Hearth::Calendar::RRule::parse('FREQ=WEEKLY;COUNT=5;BYDAY=MO,2tu,-1FR;WKST=SU;INTERVAL=2;UNTIL=20260301T000000Z');
is_deeply [ @$p{qw(FREQ COUNT INTERVAL WKST UNTIL)} ], [ 'WEEKLY', '5', '2', 'SU', '20260301T000000Z' ];
is_deeply $p->{BYDAY}, [ [0, 'MO'], [2, 'TU'], [-1, 'FR'] ], 'BYDAY with ordinals'; is_deeply $p->{unknown}, [];
is_deeply Hearth::Calendar::RRule::parse('FREQ=MONTHLY;BYSETPOS=-1;BYDAY=MO')->{unknown}, ['BYSETPOS'], 'what is not understood is named';
is_deeply Hearth::Calendar::RRule::parse_until('20260301'), [2026, 3, 1]; is_deeply Hearth::Calendar::RRule::parse_until('20260301T120000Z'), [2026, 3, 1, 12, 0, 0];

# ---- daily
is_deeply days(start => [2026, 1, 29, 9, 0, 0], rrule => 'FREQ=DAILY;COUNT=5', from => [2026, 1, 1], to => [2026, 2, 28]), [ '2026-01-29 09:00', '2026-01-30 09:00', '2026-01-31 09:00', '2026-02-01 09:00', '2026-02-02 09:00' ], 'daily with COUNT, over the month end';
is_deeply days(start => [2026, 1, 29], rrule => 'FREQ=DAILY;UNTIL=20260131', from => [2026, 1, 1], to => [2026, 2, 28]), [ '2026-01-29', '2026-01-30', '2026-01-31' ], 'whole days with UNTIL (inclusive)';
is_deeply days(start => [2026, 1, 1, 8, 0, 0], rrule => 'FREQ=DAILY;INTERVAL=10', %jan), [ '2026-01-01 08:00', '2026-01-11 08:00', '2026-01-21 08:00', '2026-01-31 08:00' ], 'INTERVAL';
is_deeply days(start => [2026, 1, 5, 7, 0, 0], rrule => 'FREQ=DAILY;BYDAY=MO,TU,WE,TH,FR', from => [2026, 1, 5], to => [2026, 1, 11]), [ map { "2026-01-0$_ 07:00" } 5 .. 9 ], 'daily on weekdays only';
is_deeply days(start => [2025, 12, 1, 8, 0, 0], rrule => 'FREQ=DAILY;COUNT=40', from => [2026, 1, 1], to => [2026, 1, 31]), [ map { sprintf('2026-01-%02d 08:00', $_) } 1 .. 9 ], 'occurrences before the range count toward COUNT';
is_deeply days(start => [2026, 1, 1, 8, 0, 0], rrule => 'FREQ=DAILY;UNTIL=20260103T073000', %jan), [ '2026-01-01 08:00', '2026-01-02 08:00' ], 'a timed UNTIL before the day\'s occurrence ends it';
is_deeply days(start => [2026, 1, 1, 8, 0, 0], rrule => 'FREQ=DAILY;UNTIL=20260103T080000', %jan), [ '2026-01-01 08:00', '2026-01-02 08:00', '2026-01-03 08:00' ], 'UNTIL equal to an occurrence includes it';

# ---- weekly
is_deeply days(start => [2026, 1, 5, 9, 0, 0], rrule => 'FREQ=WEEKLY;BYDAY=MO,WE;COUNT=5', %jan), [ '2026-01-05 09:00', '2026-01-07 09:00', '2026-01-12 09:00', '2026-01-14 09:00', '2026-01-19 09:00' ], 'weekly BYDAY with COUNT';
is_deeply days(start => [2026, 1, 7, 9, 0, 0], rrule => 'FREQ=WEEKLY;BYDAY=MO,WE', from => [2026, 1, 1], to => [2026, 1, 14]), [ '2026-01-07 09:00', '2026-01-12 09:00', '2026-01-14 09:00' ], 'the Monday before DTSTART in its own week is not an occurrence';
is_deeply days(start => [2026, 1, 6, 18, 30, 0], rrule => 'FREQ=WEEKLY', %jan), [ '2026-01-06 18:30', '2026-01-13 18:30', '2026-01-20 18:30', '2026-01-27 18:30' ], 'weekly without BYDAY: the day of DTSTART';
is_deeply days(start => [2026, 1, 6, 18, 30, 0], rrule => 'FREQ=WEEKLY;INTERVAL=2', %jan), [ '2026-01-06 18:30', '2026-01-20 18:30' ], 'every other week';
is_deeply days(start => [2026, 1, 3], rrule => 'FREQ=WEEKLY;BYDAY=SA,SU;INTERVAL=2', from => [2026, 1, 1], to => [2026, 1, 20]), [ '2026-01-03', '2026-01-04', '2026-01-17', '2026-01-18' ], 'every other weekend (weeks start Monday)';
is_deeply days(start => [2026, 1, 3], rrule => 'FREQ=WEEKLY;BYDAY=SA,SU;INTERVAL=2;WKST=SU', from => [2026, 1, 1], to => [2026, 1, 20]), [ '2026-01-03', '2026-01-11', '2026-01-17' ], 'WKST=SU splits that weekend across two weeks';
is_deeply days(start => [2025, 12, 29, 9, 0, 0], rrule => 'FREQ=WEEKLY;BYDAY=MO,FR', %jan), [ '2026-01-02 09:00', '2026-01-05 09:00', '2026-01-09 09:00', '2026-01-12 09:00', '2026-01-16 09:00', '2026-01-19 09:00', '2026-01-23 09:00', '2026-01-26 09:00', '2026-01-30 09:00' ], 'a series that started last year';
# a 09:00 is 09:00 every week across the clocks changing (whatever the zone: wall clock in, wall clock out)
is_deeply days(start => [2026, 3, 2, 9, 0, 0], rrule => 'FREQ=WEEKLY;COUNT=3', from => [2026, 3, 1], to => [2026, 3, 31]), [ '2026-03-02 09:00', '2026-03-09 09:00', '2026-03-16 09:00' ], 'the same clock reading across a DST change';
is_deeply days(start => [2026, 3, 7], rrule => 'FREQ=WEEKLY;COUNT=3', from => [2026, 3, 1], to => [2026, 3, 31]), [ '2026-03-07', '2026-03-14', '2026-03-21' ], 'whole days stay whole days';

# ---- monthly
is_deeply days(start => [2025, 10, 31, 12, 0, 0], rrule => 'FREQ=MONTHLY', from => [2025, 10, 1], to => [2026, 3, 31]), [ '2025-10-31 12:00', '2025-12-31 12:00', '2026-01-31 12:00', '2026-03-31 12:00' ], 'the 31st skips the months without one';
is_deeply days(start => [2026, 1, 15], rrule => 'FREQ=MONTHLY;COUNT=3', from => [2026, 1, 1], to => [2026, 12, 31]), [ '2026-01-15', '2026-02-15', '2026-03-15' ], 'monthly COUNT';
is_deeply days(start => [2026, 1, 15], rrule => 'FREQ=MONTHLY;INTERVAL=3', from => [2026, 1, 1], to => [2026, 12, 31]), [ '2026-01-15', '2026-04-15', '2026-07-15', '2026-10-15' ], 'quarterly';
is_deeply days(start => [2026, 1, 13, 19, 0, 0], rrule => 'FREQ=MONTHLY;BYDAY=2TU', from => [2026, 1, 1], to => [2026, 4, 30]), [ '2026-01-13 19:00', '2026-02-10 19:00', '2026-03-10 19:00', '2026-04-14 19:00' ], 'the second Tuesday';
is_deeply days(start => [2026, 1, 30, 17, 0, 0], rrule => 'FREQ=MONTHLY;BYDAY=-1FR', from => [2026, 1, 1], to => [2026, 3, 31]), [ '2026-01-30 17:00', '2026-02-27 17:00', '2026-03-27 17:00' ], 'the last Friday';
is_deeply days(start => [2026, 1, 31], rrule => 'FREQ=MONTHLY;BYMONTHDAY=-1', from => [2026, 1, 1], to => [2026, 4, 30]), [ '2026-01-31', '2026-02-28', '2026-03-31', '2026-04-30' ], 'the last day of the month';
is_deeply days(start => [2026, 1, 1], rrule => 'FREQ=MONTHLY;BYMONTHDAY=1,15', from => [2026, 1, 1], to => [2026, 2, 28]), [ '2026-01-01', '2026-01-15', '2026-02-01', '2026-02-15' ], 'two days a month';
is_deeply days(start => [2026, 1, 5], rrule => 'FREQ=MONTHLY;BYDAY=MO', from => [2026, 1, 1], to => [2026, 2, 10]), [ '2026-01-05', '2026-01-12', '2026-01-19', '2026-01-26', '2026-02-02', '2026-02-09' ], 'every Monday of the month';

# ---- yearly
is_deeply days(start => [2024, 2, 29], rrule => 'FREQ=YEARLY', from => [2024, 1, 1], to => [2029, 12, 31]), [ '2024-02-29', '2028-02-29' ], 'a leap day comes round every four years';
is_deeply days(start => [2000, 7, 4], rrule => 'FREQ=YEARLY', from => [2026, 1, 1], to => [2027, 12, 31]), [ '2026-07-04', '2027-07-04' ], 'a birthday, decades on';
is_deeply days(start => [2025, 11, 27], rrule => 'FREQ=YEARLY;BYMONTH=11;BYDAY=4TH', from => [2025, 1, 1], to => [2027, 12, 31]), [ '2025-11-27', '2026-11-26', '2027-11-25' ], 'the fourth Thursday of November';
is_deeply days(start => [2026, 1, 1], rrule => 'FREQ=YEARLY;BYMONTH=1,7;BYMONTHDAY=1', from => [2026, 1, 1], to => [2027, 12, 31]), [ '2026-01-01', '2026-07-01', '2027-01-01', '2027-07-01' ], 'two months a year';
is_deeply days(start => [2026, 1, 1], rrule => 'FREQ=YEARLY;INTERVAL=2;COUNT=3', from => [2026, 1, 1], to => [2032, 12, 31]), [ '2026-01-01', '2028-01-01', '2030-01-01' ], 'every other year, thrice';

# ---- the range, EXDATE, DTSTART off the rule
is_deeply days(start => [2026, 1, 5, 9, 0, 0], rrule => 'FREQ=WEEKLY', from => [2026, 1, 12], to => [2026, 1, 19]), [ '2026-01-12 09:00', '2026-01-19 09:00' ], 'only what falls in the range, the first day and the last included';
is_deeply days(start => [2026, 1, 5, 9, 0, 0], rrule => 'FREQ=WEEKLY;COUNT=3', exdates => [ [2026, 1, 12, 9, 0, 0] ], %jan), [ '2026-01-05 09:00', '2026-01-19 09:00' ], 'EXDATE drops an occurrence and it still counts toward COUNT';
is_deeply days(start => [2026, 1, 5], rrule => 'FREQ=DAILY;COUNT=3', exdates => [ [2026, 1, 6] ], %jan), [ '2026-01-05', '2026-01-07' ], 'a whole-day EXDATE';
is_deeply days(start => [2026, 1, 5, 9, 0, 0], rrule => 'FREQ=DAILY;COUNT=3', exdates => [ [2026, 1, 6] ], %jan), [ '2026-01-05 09:00', '2026-01-07 09:00' ], 'a date-only EXDATE on a timed event takes that day';
is_deeply days(start => [2026, 1, 6, 9, 0, 0], rrule => 'FREQ=WEEKLY;BYDAY=MO;COUNT=3', %jan), [ '2026-01-06 09:00', '2026-01-12 09:00', '2026-01-19 09:00' ], 'a DTSTART the rule would not produce is still the first occurrence';
is_deeply days(start => [2026, 1, 5, 9, 0, 0], rrule => 'FREQ=WEEKLY;UNTIL=20251201', from => [2026, 1, 5], to => [2026, 1, 5]), [ '2026-01-05 09:00' ], 'DTSTART itself is shown whatever UNTIL says';
my $r = Hearth::Calendar::RRule::expand(start => [2026, 1, 5, 9, 0, 0], rrule => 'FREQ=WEEKLY;COUNT=4', %jan); is $r->{count}, 4; ok !$r->{partial};
my $far = Hearth::Calendar::RRule::expand(start => [1990, 1, 1, 9, 0, 0], rrule => 'FREQ=DAILY', from => [2026, 1, 1], to => [2026, 1, 3]); is scalar @{ $far->{occurrences} }, 3, 'a long-running daily rule reaches the range (and stops after it)';

# ---- what is not expanded: the first day, marked partial
for my $rule ('FREQ=MONTHLY;BYDAY=MO;BYSETPOS=-1', 'FREQ=YEARLY;BYWEEKNO=20', 'FREQ=HOURLY;COUNT=4', 'FREQ=WEEKLY;BYDAY=2MO', 'FREQ=YEARLY;BYDAY=MO', 'FREQ=DAILY;BYHOUR=9,17', 'FREQ=WEEKLY;BYMONTHDAY=1') {
    my $x = Hearth::Calendar::RRule::expand(start => [2026, 1, 5, 9, 0, 0], rrule => $rule, %jan);
    ok $x->{partial}, "$rule is partial"; is_deeply $x->{occurrences}, [ [2026, 1, 5, 9, 0, 0] ], 'only DTSTART';
}
is_deeply Hearth::Calendar::RRule::expand(start => [2025, 1, 5, 9, 0, 0], rrule => 'FREQ=HOURLY', %jan)->{occurrences}, [], 'partial and DTSTART out of range: nothing';

# ---- the iCalendar bits the expander relies on
is_deeply parse_dt('20260115T090000', { TZID => 'Europe/Paris' }), { date => [2026, 1, 15], time => [9, 0, 0], tzid => 'Europe/Paris', utc => 0 };
is_deeply parse_dt('20260115T090000Z'), { date => [2026, 1, 15], time => [9, 0, 0], tzid => undef, utc => 1 };
is_deeply parse_dt('20260115', { VALUE => 'DATE' }), { date => [2026, 1, 15], time => undef, tzid => undef, utc => 0 };
is_deeply parse_dt('20260115T0900'), { date => [2026, 1, 15], time => [9, 0, 0], tzid => undef, utc => 0 }, 'seconds may be missing (floating)';
is parse_dt('20260230'), undef, 'no such day'; is parse_dt('yesterday'), undef;
is fmt_dt(parse_dt('20260115T090000Z')), '20260115T090000Z'; is dt_line('DTSTART', parse_dt('20260115', { VALUE => 'DATE' })), 'DTSTART;VALUE=DATE:20260115';
is dt_line('DTEND', parse_dt('20260115T100000', { TZID => 'Europe/Paris' })), 'DTEND;TZID=Europe/Paris:20260115T100000'; is dt_line('DTSTART', parse_dt('20260115T090000')), 'DTSTART:20260115T090000';
is parse_duration('P1D'), 86400; is parse_duration('PT1H30M'), 5400; is parse_duration('P1W'), 604800; is parse_duration('-PT15M'), -900; is parse_duration('P1DT2H'), 93600; is parse_duration('1h'), undef;
is_deeply parse_params(';TZID=Europe/Paris;VALUE=DATE-TIME'), { TZID => 'Europe/Paris', VALUE => 'DATE-TIME' }; is_deeply parse_params(';CN="Ann, Example";ROLE=CHAIR'), { CN => 'Ann, Example', ROLE => 'CHAIR' }, 'a quoted parameter with a comma';
is unescape('a\\, b\\; c\\\\d\\nline two'), "a, b; c\\d\nline two"; is escape("a, b; c\\d\nline two"), 'a\\, b\\; c\\\\d\\nline two'; is escape("x\r\ny"), 'x\\ny';
SKIP: {
    skip 'no tzdata for Europe/Berlin and America/Chicago here', 7 unless valid_timezone('Europe/Berlin') && valid_timezone('America/Chicago');
    is local_epoch('UTC', 2026, 1, 15, 9, 0, 0), 1768467600, 'UTC wall clock to epoch';
    is local_epoch('Europe/Berlin', 2026, 1, 15, 10, 0, 0), 1768467600, 'Berlin is an hour ahead in January';
    is local_epoch('Europe/Berlin', 2026, 7, 15, 11, 0, 0), local_epoch('UTC', 2026, 7, 15, 9, 0, 0), 'two in July';
    is_deeply epoch_local('America/Chicago', 1768467600), [2026, 1, 15, 3, 0, 0], 'Chicago at 09:00 UTC in January';
    is_deeply epoch_local('America/Chicago', local_epoch('UTC', 2026, 7, 15, 9, 0, 0)), [2026, 7, 15, 4, 0, 0], 'and in July';
    is_deeply epoch_local('UTC', local_epoch('Europe/Berlin', 2026, 3, 29, 2, 30, 0)), [2026, 3, 29, 1, 30, 0], 'a reading inside the DST gap lands on the far side';
    ok !defined $ENV{TZ} || $ENV{TZ} !~ /Berlin|Chicago/, 'TZ is put back after a conversion';
}
ok valid_timezone('UTC'); ok !valid_timezone('../../etc/passwd'); ok !valid_timezone('Mars/Olympus'); ok !valid_timezone(undef);

done_testing;
