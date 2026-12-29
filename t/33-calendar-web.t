# The calendar's web view (Hearth::Calendar::App under Test::Mojo with a fake CalDAV client): the
# month grid with whole-day, timed and recurring events across calendars and zones, hidden
# calendars, the week and the day, create / edit / delete over CalDAV (the PUT bodies, If-Match,
# a stale edit refused), the first calendar, the nginx block the module brings, the daemon half.
use v5.36;
use utf8;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic);
use Hearth::Calendar::ICal qw(valid_timezone);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
plan skip_all => 'no tzdata for Europe/Berlin and America/New_York here' unless valid_timezone('Europe/Berlin') && valid_timezone('America/New_York');
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::Calendar::App;
require Hearth::Calendar;
require Hearth::CLI;
require Mojo::JSON;

{
    # Radicale in a hash: per account, calendars with items; etags change on every write; every call recorded
    package FakeDAV;
    sub new { bless { acct => {}, calls => [], seq => 0, down => 0 }, shift }
    sub base ($self) { 'http://fake:5232' }
    sub ping ($self) { return $self->{down} ? 0 : 1 }
    sub _log ($self, @c) { push @{ $self->{calls} }, [@c] }
    sub add_cal ($self, $email, $slug, %o) { $self->{acct}{$email}{$slug} = { name => $o{name} // ucfirst $slug, color => $o{color}, items => {} } }
    sub add ($self, $email, $slug, $file, $ics) { $self->{acct}{$email}{$slug}{items}{$file} = { ics => $ics, etag => '"e' . ++$self->{seq} . '"' }; return $self->{acct}{$email}{$slug}{items}{$file}{etag} }
    sub _href ($email, $slug, $file = undef) { return '/' . Hearth::Calendar::DAV::esc($email) . "/$slug/" . (defined $file ? Hearth::Calendar::DAV::esc($file) : '') }
    sub _split ($self, $email, $href) { my ($u, $slug, $file) = $href =~ m{^/([^/]+)/([^/]+)/([^/]*)$} or return (); return () unless Hearth::Calendar::DAV::unesc($u) eq lc $email; return ($slug, Hearth::Calendar::DAV::unesc($file)) }
    sub calendars ($self, $email) {
        $self->_log('PROPFIND', $email);
        die "the calendar server answered 500 to PROPFIND\n" if $self->{down};
        my $acct = $self->{acct}{ lc $email } // {};
        return [ sort { lc $a->{name} cmp lc $b->{name} } map { { href => _href(lc $email, $_), slug => $_, name => $acct->{$_}{name}, color => $acct->{$_}{color} } } keys %$acct ];
    }
    sub events ($self, $email, $href, $from, $to) {
        $self->_log('REPORT', $email, $href, $from, $to);
        my ($slug) = $self->_split($email, $href) or die "no such calendar\n";
        my $c = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to REPORT\n";
        die "the calendar server answered 500 to REPORT\n" if $c->{broken};
        return [ map { { href => _href(lc $email, $slug, $_), etag => $c->{items}{$_}{etag}, ics => $c->{items}{$_}{ics} } } sort keys %{ $c->{items} } ];
    }
    sub get ($self, $email, $href) {
        $self->_log('GET', $email, $href);
        my ($slug, $file) = $self->_split($email, $href) or return undef;
        my $it = $self->{acct}{ lc $email }{$slug}{items}{$file} or return undef;
        return { etag => $it->{etag}, ics => $it->{ics} };
    }
    sub put ($self, $email, $href, $ics, %o) {
        $self->_log('PUT', $email, $href, $ics, \%o);
        my ($slug, $file) = $self->_split($email, $href) or die "the calendar server answered 403 to PUT\n";
        my $c = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to PUT\n";
        my $it = $c->{items}{$file};
        return { status => 412, stale => 1 } if $o{create} && $it;
        return { status => 412, stale => 1 } if defined $o{etag} && (!$it || $it->{etag} ne $o{etag});
        $c->{items}{$file} = { ics => $ics, etag => '"e' . ++$self->{seq} . '"' };
        return { status => ($it ? 204 : 201), etag => $c->{items}{$file}{etag} };
    }
    sub delete ($self, $email, $href, %o) {
        $self->_log('DELETE', $email, $href, \%o);
        my ($slug, $file) = $self->_split($email, $href) or die "the calendar server answered 403 to DELETE\n";
        my $it = $self->{acct}{ lc $email }{$slug}{items}{$file};
        return { status => 404, gone => 1 } unless $it;
        return { status => 412, stale => 1 } if defined $o{etag} && $it->{etag} ne $o{etag};
        delete $self->{acct}{ lc $email }{$slug}{items}{$file};
        return { status => 200 };
    }
    sub mkcalendar ($self, $email, $href, $name) {
        $self->_log('MKCALENDAR', $email, $href, $name);
        my ($slug) = $href =~ m{/([^/]+)/$};
        return { status => 405, exists => 1 } if $self->{acct}{ lc $email }{$slug};
        $self->add_cal(lc $email, $slug, name => $name);
        return { status => 201 };
    }
}
require Hearth::Calendar::DAV;

my $dav = FakeDAV->new;
sub fresh (%o) {
    my $t = Test::Mojo->new('Hearth::Calendar::App');
    $t->app->hearth({ base_domain => 'home.test', features => { calendar => { timezone => 'Europe/Berlin', %{ $o{fcfg} // {} } }, login => {} } });
    $t->app->dav($dav);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'calendar.home.test'); $tx->req->headers->header('X-Hearth-Email' => $o{as}) if $o{as}; $tx->req->headers->header('X-Hearth-Account' => 1) if $o{as} });
    return $t;
}
my %origin = (Origin => 'https://calendar.home.test');
sub ics (@lines) { return join '', map { "$_\r\n" } 'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//test//EN', @lines, 'END:VCALENDAR' }
sub ev (@lines) { return ics('BEGIN:VEVENT', @lines, 'END:VEVENT') }
# the event titles in the month cell of a day, in order
sub cell ($t, $ymd) { my $c = $t->tx->res->dom->find('.cell')->first(sub { $_->at(qq{.n a[href^="/app/day/$ymd"]}) }) or return ('no cell'); return map { $_->all_text =~ s/^\s+|\s+$//gr } $c->find('a.ev')->each }

# ---- nobody, the health, no calendar yet
my $t = fresh();
$t->get_ok('/healthz')->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/hearthd' => $Hearth::VERSION)->json_is('/radicale' => 'ok');
$dav->{down} = 1;
$t->get_ok('/healthz')->status_is(200, 'the daemon is up whatever Radicale does')->json_is('/radicale' => 'error');
$dav->{down} = 0;
$t->get_ok('/app/')->status_is(302)->header_like(Location => qr{^http://login\.home\.test/login\?next=http%3A%2F%2Fcalendar\.home\.test%2Fapp%2F$}, 'no X-Hearth-Email: off to the login (nginx normally does this first)');
$t->get_ok('/app/' => { 'X-Hearth-Email' => 'not an address' })->status_is(302, 'a header that is not an address is nobody');
my $ann = fresh(as => 'Ann@home.test');
$ann->get_ok('/app/')->status_is(200)->text_like('title' => qr/^Calendar .{1,2} home\.test$/)->text_is('h2' => 'No calendar yet')->element_exists('form[action="/app/calendars/new"] input[name=name][value=Calendar]', 'an account without a calendar is offered one');
is $dav->{calls}[-1][1], 'ann@home.test', 'asked as the account, lowercased (Radicale\'s folder is named that way)';
$ann->post_ok('/app/calendars/new' => form => { name => 'Home' })->status_is(403, 'a POST needs our Origin');
$ann->post_ok('/app/calendars/new' => \%origin => form => { name => '' })->status_is(400);
$ann->post_ok('/app/calendars/new' => \%origin => form => { name => '  My  Home ' })->status_is(302)->header_is(Location => '/app/');
is_deeply [ @{ $dav->{calls}[-1] }[0, 1, 2, 3] ], [ 'MKCALENDAR', 'ann@home.test', '/ann%40home.test/my-home/', 'My Home' ], 'MKCALENDAR as the account, a slug from the name, the name as typed';
$ann->get_ok('/app/?m=2026-01')->status_is(200)->content_like(qr/Made the calendar &quot;My Home&quot;/)->element_exists('aside.cals input[name=show][value=my-home][checked]')->content_like(qr/Nothing this month/);
$ann->post_ok('/app/calendars/new' => \%origin => form => { name => 'My Home' })->status_is(302); is $dav->{calls}[-1][2], '/ann%40home.test/my-home-2/', 'a second calendar of that name gets another slug';
delete $dav->{acct}{'ann@home.test'};

# ---- the month: two calendars, every kind of event
$dav->add_cal('ann@home.test', 'family', name => 'Family', color => '#FF0000');
$dav->add_cal('ann@home.test', 'work', name => 'Work');
$dav->add('ann@home.test', 'family', 'bday.ics', ev('UID:bday', 'DTSTAMP:20250101T000000Z', 'DTSTART;VALUE=DATE:20260115', 'DTEND;VALUE=DATE:20260116', 'SUMMARY:Birthday'));
my $dentist_etag = $dav->add('ann@home.test', 'family', 'dentist.ics', ev('UID:dentist', 'DTSTAMP:20250101T000000Z', 'DTSTART:20260120T150000Z', 'DTEND:20260120T160000Z', 'SUMMARY:Dentist', 'LOCATION:Main St\, 3', 'DESCRIPTION:bring the card\nand smile', 'CATEGORIES:health', 'SEQUENCE:2', 'BEGIN:VALARM', 'TRIGGER:-PT30M', 'ACTION:DISPLAY', 'DESCRIPTION:Dentist', 'END:VALARM'));
$dav->add('ann@home.test', 'family', 'call.ics', ev('UID:call', 'DTSTAMP:20250101T000000Z', 'DTSTART;TZID=America/New_York:20260121T090000', 'DTEND;TZID=America/New_York:20260121T093000', 'SUMMARY:Call home'));
$dav->add('ann@home.test', 'family', 'trip.ics', ev('UID:trip', 'DTSTAMP:20250101T000000Z', 'DTSTART;VALUE=DATE:20260130', 'DTEND;VALUE=DATE:20260202', 'SUMMARY:Trip'));
$dav->add('ann@home.test', 'family', 'pay.ics', ev('UID:pay', 'DTSTAMP:20250101T000000Z', 'DTSTART;VALUE=DATE:20251031', 'RRULE:FREQ=MONTHLY', 'SUMMARY:Pay day'));
$dav->add('ann@home.test', 'family', 'nye.ics', ev('UID:nye', 'DTSTAMP:20250101T000000Z', 'DTSTART;TZID=Europe/Berlin:20251231T220000', 'DTEND;TZID=Europe/Berlin:20260101T020000', 'SUMMARY:Party'));
$dav->add('ann@home.test', 'family', 'late.ics', ev('UID:late', 'DTSTAMP:20250101T000000Z', 'DTSTART;TZID=Europe/Berlin:20260110T230000', 'DTEND;TZID=Europe/Berlin:20260111T000000', 'SUMMARY:Late show'));
$dav->add('ann@home.test', 'work', 'standup.ics', ev('UID:standup', 'DTSTAMP:20250101T000000Z', 'DTSTART;TZID=Europe/Berlin:20260105T090000', 'DTEND;TZID=Europe/Berlin:20260105T091500', 'RRULE:FREQ=WEEKLY;BYDAY=MO,WE;COUNT=6', 'SUMMARY:Standup'));
$dav->add('ann@home.test', 'work', 'sprint.ics', ev('UID:sprint', 'DTSTAMP:20250101T000000Z', 'DTSTART;TZID=Europe/Berlin:20260126T140000', 'DURATION:PT1H', 'RRULE:FREQ=DAILY;COUNT=5', 'EXDATE;TZID=Europe/Berlin:20260128T140000', 'SUMMARY:Sprint'));
$dav->add('ann@home.test', 'work', 'yoga.ics', ics('BEGIN:VEVENT', 'UID:yoga', 'DTSTAMP:20250101T000000Z', 'DTSTART;TZID=Europe/Berlin:20260106T100000', 'DTEND;TZID=Europe/Berlin:20260106T110000', 'RRULE:FREQ=WEEKLY;COUNT=3', 'SUMMARY:Yoga', 'END:VEVENT',
                                                 'BEGIN:VEVENT', 'UID:yoga', 'RECURRENCE-ID;TZID=Europe/Berlin:20260113T100000', 'DTSTAMP:20250101T000000Z', 'DTSTART;TZID=Europe/Berlin:20260114T110000', 'DTEND;TZID=Europe/Berlin:20260114T120000', 'SUMMARY:Yoga (moved)', 'END:VEVENT'));
$dav->add('ann@home.test', 'work', 'odd.ics', ev('UID:odd', 'DTSTAMP:20250101T000000Z', 'DTSTART;VALUE=DATE:20260108', 'RRULE:FREQ=MONTHLY;BYDAY=MO;BYSETPOS=-1', 'SUMMARY:Odd rule'));
$dav->add('ann@home.test', 'work', 'todo.ics', ics('BEGIN:VTODO', 'UID:todo', 'SUMMARY:Not an event', 'END:VTODO'));
$dav->add('ann@home.test', 'work', 'nodate.ics', ev('UID:nodate', 'SUMMARY:No start'));

my $before = @{ $dav->{calls} };
$ann->get_ok('/app/?m=2026-01')->status_is(200)->text_like('title' => qr/^January 2026 .{1,2} home\.test$/)->text_is('nav.when h2' => 'January 2026')->header_is('Cache-Control' => 'no-store')
    ->element_exists('nav.when a[href="/app/?m=2025-12"]', 'previous month')->element_exists('nav.when a[href="/app/?m=2026-02"]', 'next month')->element_exists('nav.when a[href="/app/"]', 'today')
    ->element_count_is('.grid .hd', 7)->element_count_is('.cell', 35, 'five weeks: Mon 29 Dec to Sun 1 Feb')->text_is('.grid .hd:nth-child(1)' => 'Mon')->text_is('.grid .hd:nth-child(7)' => 'Sun')
    ->element_exists('.cell.other .n a[href^="/app/day/2025-12-29"]', 'the leading days of December, greyed')->element_exists('.cell:not(.other) .n a[href^="/app/day/2026-01-01"]');
my @calls = grep { $_->[0] eq 'REPORT' } @{ $dav->{calls} }[$before .. $#{ $dav->{calls} }];
is scalar @calls, 2, 'one REPORT per calendar'; is $calls[0][1], 'ann@home.test', 'as the account';
like $calls[0][3], qr/^20251227T230000Z$/, 'the time-range starts a day before the grid, in UTC (Berlin midnight)'; like $calls[0][4], qr/^20260202T230000Z$/, 'and ends a day after it';
is_deeply [ cell($ann, '2026-01-15') ], ['Birthday'], 'a whole-day event on its day';
is_deeply [ cell($ann, '2026-01-20') ], ['10:00Yoga↻', '16:00Dentist'], 'a UTC event shown in Berlin time, after the morning yoga';
is_deeply [ cell($ann, '2026-01-21') ], ['09:00Standup↻', '15:00Call home'], 'a New York 09:00 is 15:00 in Berlin; the recurring one first, marked';
is_deeply [ cell($ann, '2026-01-05') ], ['09:00Standup↻'], 'weekly BYDAY: Monday'; is_deeply [ cell($ann, '2026-01-07') ], ['09:00Standup↻'], 'and Wednesday';
is_deeply [ cell($ann, '2026-01-26') ], ['14:00Sprint↻'], 'COUNT=6 Standup ended on the 21st; the daily sprint starts'; is_deeply [ cell($ann, '2026-01-28') ], [], 'EXDATE: no sprint on the 28th'; is_deeply [ cell($ann, '2026-01-30') ], ['Trip', '14:00Sprint↻'], 'the last sprint day, under the whole-day trip';
is_deeply [ cell($ann, '2026-01-31') ], ['Pay day↻', '→Trip'], 'monthly on the 31st (started in October); the trip continues'; is_deeply [ cell($ann, '2026-02-01') ], ['→Trip'], 'into February (DTEND exclusive: not the 2nd)';
is_deeply [ cell($ann, '2026-01-13') ], [], 'the moved yoga is not where the rule puts it'; is_deeply [ cell($ann, '2026-01-14') ], ['09:00Standup↻', '11:00Yoga (moved)↻'], 'but where the phone moved it';
is_deeply [ cell($ann, '2026-01-06') ], ['10:00Yoga↻'], 'the series itself'; is_deeply [ grep { /Yoga/ } cell($ann, '2026-01-27') ], [], 'and COUNT=3 (the 6th, the moved 13th, the 20th) ran out before the 27th';
is_deeply [ cell($ann, '2026-01-08') ], ['Odd rule↻?'], 'a rule this does not expand: the first day, marked with a question';
is_deeply [ cell($ann, '2025-12-31') ], ['Pay day↻', '22:00Party'], 'a party that runs past midnight starts on the 31st (pay day too: the grid reaches into December)'; is_deeply [ cell($ann, '2026-01-01') ], ['→Party'], 'and continues into the 1st';
is_deeply [ cell($ann, '2026-01-10') ], ['23:00Late show'], 'an event ending at midnight'; is_deeply [ cell($ann, '2026-01-11') ], [], 'does not spill into the next day';
$ann->element_exists('a.ev[style="--c:#FF0000"][href^="/app/e/family/dentist.ics"]', 'the colour a client set, the link to the event')->element_exists('a.ev[style="--c:#2E8B57"][href^="/app/e/work/standup.ics"]', 'the palette for a calendar without one')
    ->element_exists('aside.cals input[name=show][value=family][checked]')->element_exists('aside.cals input[name=show][value=work][checked]')->element_exists('aside.cals .dot[style="--c:#FF0000"]')
    ->element_exists('a.ev.allday[href^="/app/e/family/bday.ics"]', 'whole-day events are solid')->element_exists('a.ev[title="Dentist - Main St, 3 (Family)"]', 'the location in the hover text, unescaped')
    ->content_unlike(qr/Not an event|No start/, 'a to-do and an event without a start are left out')->element_exists('.menu a[href="http://account.home.test/"]', 'the account menu')->content_like(qr/times in Europe\/Berlin/);
# hide a calendar
$before = @{ $dav->{calls} };
$ann->get_ok('/app/?m=2026-01&f=1&show=family')->status_is(200)->element_exists_not('a.ev[href^="/app/e/work/"]', 'work hidden')->element_exists('a.ev[href^="/app/e/family/"]')
    ->element_exists('aside.cals input[name=show][value=work]:not([checked])')->element_exists('aside.cals input[name=show][value=family][checked]')->element_exists('nav.when a[href="/app/?m=2026-02&f=1&show=family"]', 'the filter follows to the next month');
is scalar(grep { $_->[0] eq 'REPORT' } @{ $dav->{calls} }[$before .. $#{ $dav->{calls} }]), 1, 'a hidden calendar is not even asked';
$ann->get_ok('/app/?m=2026-01&f=1')->status_is(200)->element_exists_not('a.ev')->content_like(qr/Nothing this month in the calendars shown/);
$ann->get_ok('/app/')->status_is(200)->text_like('nav.when h2' => qr/^(January|February|March|April|May|June|July|August|September|October|November|December) \d{4}$/, 'no month: this one');
$ann->get_ok('/app/?m=2026-13')->status_is(200, 'a month that is not one: this one');
$ann->get_ok('/app/?m=2026-02')->status_is(200)->element_count_is('.cell', 35, 'February 2026 starts on a Sunday: five rows from Monday the 26th'); is_deeply [ cell($ann, '2026-02-01') ], ['→Trip'];
$ann->get_ok('/app/?m=2026-03')->status_is(200); is_deeply [ cell($ann, '2026-03-31') ], ['Pay day↻'], 'the 31st again (none in February)';
# the week starts on Sunday when asked
my $sun = fresh(as => 'ann@home.test', fcfg => { week_start => 'sunday' });
$sun->get_ok('/app/?m=2026-01')->status_is(200)->text_is('.grid .hd:nth-child(1)' => 'Sun')->element_exists('.cell.other .n a[href^="/app/day/2025-12-28"]', 'the grid starts on Sunday the 28th');
$sun->get_ok('/app/?m=2026-02')->status_is(200)->element_count_is('.cell', 28, 'and February 2026 fits four Sunday-first weeks exactly');
# a calendar that will not answer costs the page that calendar, not the month
$dav->{acct}{'ann@home.test'}{work}{broken} = 1;
$ann->get_ok('/app/?m=2026-01')->status_is(200)->text_like('aside.cals .error' => qr/^Work: the calendar server answered 500 to REPORT/); is_deeply [ cell($ann, '2026-01-20') ], ['16:00Dentist'], 'the family calendar still there';
delete $dav->{acct}{'ann@home.test'}{work}{broken};
$dav->{down} = 1;
$ann->get_ok('/app/?m=2026-01')->status_is(503)->text_like('.error' => qr/The calendar server did not answer: the calendar server answered 500 to PROPFIND/);
$dav->{down} = 0;

# ---- the week and the day
$ann->get_ok('/app/week/2026-01-21')->status_is(200)->text_like('title' => qr/^Week of 19 January 2026/)->element_count_is('.grid.week .cell', 7)->text_is('.grid.week .hd:nth-child(1)' => 'Mon 19')->text_is('.grid.week .hd:nth-child(7)' => 'Sun 25')
    ->element_exists('nav.when a[href="/app/week/2026-01-12"]')->element_exists('nav.when a[href="/app/week/2026-01-26"]')->element_exists('nav.when a[href="/app/?m=2026-01"]', 'back to the month');
is_deeply [ cell($ann, '2026-01-21') ], ['09:00Standup↻', '15:00Call home'], 'the same entries in the week';
$ann->get_ok('/app/day/2026-01-21')->status_is(200)->text_like('title' => qr/^21 January 2026/)->text_like('nav.when h2' => qr/^Wednesday 21 January 2026/)->element_count_is('ul.day li', 2)
    ->text_is('ul.day li:nth-child(1) .t' => '09:00-09:15')->text_is('ul.day li:nth-child(1) a' => 'Standup')->text_is('ul.day li:nth-child(1) .cn' => '(Work)')
    ->text_is('ul.day li:nth-child(2) .t' => '15:00-15:30')->text_is('ul.day li:nth-child(2) a' => 'Call home')->element_exists('nav.when a[href="/app/day/2026-01-20"]')->element_exists('nav.when a[href="/app/day/2026-01-22"]')
    ->element_exists('header a[href="/app/new?d=2026-01-21"]', 'a new event on this day');
$ann->get_ok('/app/day/2026-01-20')->status_is(200)->text_is('ul.day li:nth-child(2) .t' => '16:00-17:00')->text_is('ul.day li:nth-child(2) .where' => '- Main St, 3');
$ann->get_ok('/app/day/2026-01-31')->status_is(200)->text_is('ul.day li:nth-child(1) .t' => 'all day')->text_is('ul.day li:nth-child(1) a' => 'Pay day')->text_is('ul.day li:nth-child(2) .t' => 'all day (2 of 3)')->text_is('ul.day li:nth-child(2) a' => 'Trip');
$ann->get_ok('/app/day/2026-01-01')->status_is(200)->text_is('ul.day li .t' => 'until 02:00');
$ann->get_ok('/app/day/2026-01-28')->status_is(200)->content_like(qr/Nothing on this day/)->element_exists('a[href="/app/new?d=2026-01-28"]');
$ann->get_ok('/app/day/2026-02-30')->status_is(404); $ann->get_ok('/app/week/2026-00-01')->status_is(404);

# ---- a new event: the form, the PUT
$ann->get_ok('/app/new?d=2026-01-22')->status_is(200)->text_like('title' => qr/^New event/)->element_exists('form#event input[name=title][autofocus]')->element_exists('form#event input[name=start_date][value=2026-01-22]')
    ->element_exists('form#event select[name=cal] option[value=family]')->element_exists('form#event select[name=cal] option[value=work]')->element_exists('form#event input[name=back][value="/app/day/2026-01-22"]')
    ->element_exists_not('input[name=etag]')->element_exists('select[name=repeat] option[value=none][selected]')->element_exists_not('select[name=repeat] option[value=keep]');
$ann->post_ok('/app/new' => form => { cal => 'family', title => 'Lunch', start_date => '2026-01-22', start_time => '12:00', end_time => '13:00' })->status_is(403, 'no Origin');
$ann->post_ok('/app/new' => \%origin => form => { cal => 'family', title => '', start_date => '2026-01-22', start_time => '12:00', end_time => '13:00' })->status_is(400)->text_like('.error' => qr/A title is needed/);
$ann->post_ok('/app/new' => \%origin => form => { cal => 'family', title => 'Lunch', start_date => '2026-01-22', start_time => '13:00', end_time => '12:00' })->status_is(400)->text_like('.error' => qr/The end is not after the start/);
$ann->post_ok('/app/new' => \%origin => form => { cal => 'family', title => 'Lunch', start_date => '2026-01-22', start_time => '12:00' })->status_is(400)->text_like('.error' => qr/start time and an end time/);
$ann->post_ok('/app/new' => \%origin => form => { cal => 'family', title => 'Lunch', start_date => '2026-02-30', start_time => '12:00', end_time => '13:00' })->status_is(400)->text_like('.error' => qr/start date is not a date/);
$ann->post_ok('/app/new' => \%origin => form => { cal => 'nope', title => 'Lunch', start_date => '2026-01-22', start_time => '12:00', end_time => '13:00' })->status_is(400)->text_like('.error' => qr/Pick one of your calendars/);
my $n = @{ $dav->{calls} };
$ann->post_ok('/app/new' => \%origin => form => { cal => 'family', title => "  Lunch  with\tTom ", start_date => '2026-01-22', start_time => '12:00', end_date => '2026-01-22', end_time => '13:30', location => 'Corner, 2', notes => "soup;\r\nbread", back => '/app/?m=2026-01' })
    ->status_is(302)->header_is(Location => '/app/?m=2026-01');
my ($put) = grep { $_->[0] eq 'PUT' } @{ $dav->{calls} }[$n .. $#{ $dav->{calls} }];
is $put->[1], 'ann@home.test', 'PUT as the account'; like $put->[2], qr{^/ann%40home\.test/family/[0-9a-f]{32}\.ics$}, 'a new file named by a random UID, in the chosen calendar'; is_deeply $put->[4], { create => 1 }, 'If-None-Match: *, never over something';
my $body = $put->[3];
like $body, qr/^BEGIN:VCALENDAR\r\nVERSION:2\.0\r\nPRODID:-\/\/Hearth\/\/calendar\/\/EN\r\nBEGIN:VEVENT\r\nUID:([0-9a-f]{32})\r\nDTSTAMP:\d{8}T\d{6}Z\r\nCREATED:\d{8}T\d{6}Z\r\nLAST-MODIFIED:\d{8}T\d{6}Z\r\nSEQUENCE:0\r\n/, 'a VCALENDAR with one VEVENT, CRLF, stamps';
like $body, qr/\r\nDTSTART;TZID=Europe\/Berlin:20260122T120000\r\nDTEND;TZID=Europe\/Berlin:20260122T133000\r\nSUMMARY:Lunch with Tom\r\nLOCATION:Corner\\, 2\r\nDESCRIPTION:soup\\;\\nbread\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n$/, 'the account zone as TZID; title single-spaced; text escaped';
unlike $body, qr/RRULE/, 'no rule asked, none written'; ok $body =~ /UID:([0-9a-f]{32})/ && $put->[2] =~ /\Q$1\E\.ics$/, 'the file is named after the UID';
$ann->get_ok('/app/?m=2026-01')->status_is(200)->content_like(qr/Added &quot;Lunch with Tom&quot;/); is_deeply [ cell($ann, '2026-01-22') ], ['12:00Lunch with Tom'], 'and there it is';
# whole-day, several days, with a rule
$ann->post_ok('/app/new' => \%origin => form => { cal => 'work', title => 'Offsite', allday => 1, start_date => '2026-01-23', end_date => '2026-01-24', repeat => 'yearly' })->status_is(302)->header_is(Location => '/app/?m=2026-01', 'no back: the month of the start');
$body = $dav->{calls}[-1][3];
like $body, qr/\r\nDTSTART;VALUE=DATE:20260123\r\nDTEND;VALUE=DATE:20260125\r\nSUMMARY:Offsite\r\nRRULE:FREQ=YEARLY\r\nEND:VEVENT/, 'whole days as DATE, the end exclusive (the day after the last), the rule';
$ann->get_ok('/app/?m=2026-01')->status_is(200); is_deeply [ cell($ann, '2026-01-23') ], ['Offsite↻'], 'day one'; is_deeply [ cell($ann, '2026-01-24') ], ['→Offsite↻'], 'day two'; is_deeply [ cell($ann, '2026-01-25') ], [], 'not day three';
$ann->get_ok('/app/?m=2027-01')->status_is(200); is_deeply [ cell($ann, '2027-01-23') ], ['Offsite↻'], 'yearly: next year too';
$ann->post_ok('/app/new' => \%origin => form => { cal => 'work', title => 'Backwards', allday => 1, start_date => '2026-01-23', end_date => '2026-01-22' })->status_is(400)->text_like('.error' => qr/end is before the start/);
# in UTC the zone is written the UTC way
my $utc = fresh(as => 'ann@home.test', fcfg => { timezone => 'UTC' });
$utc->post_ok('/app/new' => \%origin => form => { cal => 'work', title => 'Z', start_date => '2026-01-22', start_time => '12:00', end_time => '13:00' })->status_is(302);
like $dav->{calls}[-1][3], qr/\r\nDTSTART:20260122T120000Z\r\nDTEND:20260122T130000Z\r\n/, 'UTC: Z stamps, no TZID';
delete $dav->{acct}{'ann@home.test'}{work}{items}{$_} for grep { $dav->{acct}{'ann@home.test'}{work}{items}{$_}{ics} =~ /SUMMARY:(Z|Offsite)\r/ } keys %{ $dav->{acct}{'ann@home.test'}{work}{items} };

# ---- edit: the form from the stored event, the PUT with If-Match, the stale one refused
$ann->get_ok('/app/e/family/dentist.ics?back=/app/day/2026-01-20')->status_is(200)->text_like('title' => qr/^Dentist .{1,2} home\.test/)->element_exists('form#event[action="/app/e/family/dentist.ics"]')
    ->element_exists(qq{input[name=etag][value='$dentist_etag']})->element_exists('input[name=title][value=Dentist]')->element_exists('input[name=start_date][value=2026-01-20]')->element_exists('input[name=start_time][value="16:00"]', 'UTC 15:00 shown as Berlin 16:00')
    ->element_exists('input[name=end_date][value=2026-01-20]')->element_exists('input[name=end_time][value="17:00"]')->element_exists('input[name=location][value="Main St, 3"]')->text_is('textarea[name=notes]' => "bring the card\nand smile")
    ->element_exists('input[name=back][value="/app/day/2026-01-20"]')->element_exists('select[name=cal] option[value=family][selected]', 'the calendar can be changed: the event moves')->content_like(qr/Family/)->element_exists('form[action="/app/e/family/dentist.ics/delete"] button.btn-danger')->content_unlike(qr/This event repeats/);
$ann->get_ok('/app/e/family/nope.ics')->status_is(404)->content_like(qr/No such event/);
$ann->get_ok('/app/e/nocal/x.ics')->status_is(404)->content_like(qr/No such calendar/);
$ann->get_ok('/app/e/work/todo.ics')->status_is(404)->content_like(qr/not an event/);
$ann->post_ok('/app/e/family/dentist.ics' => \%origin => form => { title => 'Dentist (moved)', start_date => '2026-01-21', start_time => '17:00', end_date => '2026-01-21', end_time => '18:00', location => 'Main St, 3', notes => 'bring the card', etag => $dentist_etag, back => '/app/day/2026-01-21' })
    ->status_is(302)->header_is(Location => '/app/day/2026-01-21');
$put = $dav->{calls}[-1];
is $put->[2], '/ann%40home.test/family/dentist.ics', 'the same file'; is_deeply $put->[4], { etag => $dentist_etag }, 'If-Match: what the form carried';
$body = $put->[3];
like $body, qr/\r\nDTSTART:20260121T160000Z\r\nDTEND:20260121T170000Z\r\n/, 'an event that was in UTC stays in UTC: Berlin 17:00 is 16:00Z';
like $body, qr/\r\nSUMMARY:Dentist \(moved\)\r\nLOCATION:Main St\\, 3\r\nDESCRIPTION:bring the card\r\n/, 'the edited properties'; like $body, qr/\r\nSEQUENCE:3\r\n/, 'the sequence bumped';
like $body, qr/\r\nUID:dentist\r\nCATEGORIES:health\r\nBEGIN:VALARM\r\nTRIGGER:-PT30M\r\nACTION:DISPLAY\r\nDESCRIPTION:Dentist\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n$/s, 'what the form does not know -- the UID, a category, the alarm -- is kept';
is scalar(() = $body =~ /DTSTAMP:/g), 1, 'one DTSTAMP'; is scalar(() = $body =~ /DESCRIPTION:/g), 2, 'the event\'s description and the alarm\'s, no more';
$ann->get_ok('/app/day/2026-01-21')->status_is(200)->content_like(qr/Saved &quot;Dentist \(moved\)&quot;/)->text_is('ul.day li:nth-child(3) .t' => '17:00-18:00')->text_is('ul.day li:nth-child(3) a' => 'Dentist (moved)');
# stale: the phone changed it after the form was opened
$ann->post_ok('/app/e/family/dentist.ics' => \%origin => form => { title => 'Dentist (again)', start_date => '2026-01-21', start_time => '17:00', end_date => '2026-01-21', end_time => '18:00', etag => $dentist_etag })
    ->status_is(409)->text_like('.error' => qr/changed somewhere else after you opened it/)->element_exists('input[name=title][value="Dentist (again)"]', 'what was typed is in the form')
    ->text_is('.conflict strong' => 'Dentist (moved)', 'the saved version below')->text_like('.conflict p' => qr/2026-01-21 17:00 - 2026-01-21 18:00/)->element_exists_not(qq{input[name=etag][value='$dentist_etag']}, 'the form now carries the current ETag');
like $dav->{acct}{'ann@home.test'}{family}{items}{'dentist.ics'}{ics}, qr/SUMMARY:Dentist \(moved\)/, 'nothing overwritten';
my ($cur) = $ann->tx->res->dom->at('input[name=etag]')->attr('value');
$ann->post_ok('/app/e/family/dentist.ics' => \%origin => form => { title => 'Dentist (again)', start_date => '2026-01-21', start_time => '17:00', end_date => '2026-01-21', end_time => '18:00', etag => $cur })->status_is(302, 'saving again with the current ETag keeps mine');
like $dav->{acct}{'ann@home.test'}{family}{items}{'dentist.ics'}{ics}, qr/SUMMARY:Dentist \(again\)\r\n/, 'saved'; unlike $dav->{acct}{'ann@home.test'}{family}{items}{'dentist.ics'}{ics}, qr/LOCATION/, 'an emptied field goes';
$ann->post_ok('/app/e/family/dentist.ics' => \%origin => form => { title => 'x', start_date => '2026-01-21', start_time => '17:00', end_time => '16:00', etag => $cur })->status_is(400)->text_like('.error' => qr/end is not after/);
# a timed event becomes a whole day and back; a zone the event had is kept
my $call_etag = $dav->{acct}{'ann@home.test'}{family}{items}{'call.ics'}{etag};
$ann->get_ok('/app/e/family/call.ics')->status_is(200)->element_exists('input[name=start_time][value="15:00"]', 'New York 09:00 shown as Berlin 15:00');
$ann->post_ok('/app/e/family/call.ics' => \%origin => form => { title => 'Call home', start_date => '2026-01-21', start_time => '16:00', end_date => '2026-01-21', end_time => '16:30', etag => $call_etag })->status_is(302);
like $dav->{calls}[-1][3], qr/\r\nDTSTART;TZID=America\/New_York:20260121T100000\r\nDTEND;TZID=America\/New_York:20260121T103000\r\n/, 'typed in Berlin, written back in the zone the event had';
$ann->post_ok('/app/e/family/call.ics' => \%origin => form => { title => 'Call home', allday => 1, start_date => '2026-01-21', etag => $dav->{acct}{'ann@home.test'}{family}{items}{'call.ics'}{etag} })->status_is(302);
like $dav->{calls}[-1][3], qr/\r\nDTSTART;VALUE=DATE:20260121\r\nDTEND;VALUE=DATE:20260122\r\n/, 'now a whole day'; unlike $dav->{calls}[-1][3], qr/VTIMEZONE|TZID/, 'no zone left';
$ann->get_ok('/app/e/family/call.ics')->status_is(200)->element_exists('input[name=allday][checked]')->element_exists('input[name=end_date][value=2026-01-21]', 'the form shows the last day, inclusive');
# a recurring event: the notice, the rule kept or replaced
my $standup_etag = $dav->{acct}{'ann@home.test'}{work}{items}{'standup.ics'}{etag};
$ann->get_ok('/app/e/work/standup.ics')->status_is(200)->content_like(qr/This event repeats\. A change here changes the whole series/)->element_exists('select[name=repeat] option[value=keep][selected]')->content_like(qr/as it does now \(FREQ=WEEKLY;BYDAY=MO,WE;COUNT=6\)/)
    ->text_like('form .btn-danger' => qr/Delete the series/);
$ann->post_ok('/app/e/work/standup.ics' => \%origin => form => { title => 'Standup', start_date => '2026-01-05', start_time => '09:30', end_date => '2026-01-05', end_time => '09:45', repeat => 'keep', etag => $standup_etag })->status_is(302);
like $dav->{calls}[-1][3], qr/\r\nDTSTART;TZID=Europe\/Berlin:20260105T093000\r\nDTEND;TZID=Europe\/Berlin:20260105T094500\r\nSUMMARY:Standup\r\nUID:standup\r\n.*RRULE:FREQ=WEEKLY;BYDAY=MO,WE;COUNT=6\r\n/s, 'the rule kept as it was';
$ann->get_ok('/app/?m=2026-01')->status_is(200); is_deeply [ cell($ann, '2026-01-07') ], ['09:30Standup↻'], 'the whole series moved';
$ann->get_ok('/app/e/work/yoga.ics')->status_is(200)->element_exists('select[name=repeat] option[value=keep][selected]', 'COUNT=3 is not a plain weekly rule: kept as it is')->text_is('.banner--info' => 'This event repeats. A change here changes the whole series. 1 occurrence changed one by one keeps that, unless the start or the repeat changes here: then the series is whole again.');

# ---- one occurrence of a series: the choice on the form, an override written into the same file (RECURRENCE-ID), an
# EXDATE for a deleted one, the views after each write, the series' own edit leaving them be -- or not
$ann->get_ok('/app/?m=2026-01')->status_is(200)
    ->element_exists('a.ev[href="/app/e/work/yoga.ics?back=%2Fapp%2F%3Fm%3D2026-01"]', 'the first occurrence links to the series')
    ->element_exists('a.ev[href="/app/e/work/yoga.ics?r=20260120T100000&back=%2Fapp%2F%3Fm%3D2026-01"]', 'a later one carries its key: the original start, in the series\' own zone')
    ->element_exists('a.ev[href="/app/e/work/yoga.ics?r=20260113T100000&back=%2Fapp%2F%3Fm%3D2026-01"]', 'the one a phone moved: the key of the occurrence it replaces, not the day it sits on')
    ->element_exists_not('a.ev[href^="/app/e/family/bday.ics?r="]', 'a single event has no key');
$ann->get_ok('/app/day/2026-01-20')->status_is(200)->element_exists('ul.day a[href="/app/e/work/yoga.ics?r=20260120T100000&back=%2Fapp%2Fday%2F2026-01-20"]', 'the day list too');
my $yoga_etag = $dav->{acct}{'ann@home.test'}{work}{items}{'yoga.ics'}{etag};
$ann->get_ok('/app/e/work/yoga.ics?r=20260120T100000&back=/app/?m=2026-01')->status_is(200)->text_like('title' => qr/^Yoga /)
    ->text_is('nav.scope a.on' => 'This event only', 'the default for an occurrence')->text_is('nav.scope a:not(.on)' => 'All events in the series')
    ->element_exists('nav.scope a[href="/app/e/work/yoga.ics?r=20260120T100000&back=%2Fapp%2F%3Fm%3D2026-01&scope=all"]', 'the other choice is the series\' own form')
    ->text_is('.banner--info' => 'Only Tuesday 20 January 2026, 10:00 changes here; the rest of the series stays as it is.')
    ->element_exists('input[name=start_date][value=2026-01-20]', 'the occurrence\'s own day')->element_exists('input[name=start_time][value="10:00"]')->element_exists('input[name=end_date][value=2026-01-20]')->element_exists('input[name=end_time][value="11:00"]')->element_exists('input[name=title][value=Yoga]')
    ->element_exists('form#event input[name=r][value=20260120T100000]')->element_exists_not('form#event input[name=scope]')->element_exists_not('select[name=repeat]', 'an occurrence has no rule of its own')->content_like(qr/part of a series; this occurrence only/)
    ->text_is('form .btn-danger' => 'Delete this event')->element_exists('form[action="/app/e/work/yoga.ics/delete"] input[name=r][value=20260120T100000]')->element_exists(qq{form#event input[name=etag][value='$yoga_etag']}, 'the file\'s ETag, as for the series');
$ann->get_ok('/app/e/work/yoga.ics?r=20260120T100000&scope=all&back=/app/?m=2026-01')->status_is(200)->text_is('nav.scope a.on' => 'All events in the series')
    ->element_exists('input[name=start_date][value=2026-01-06]', 'the series\' own dates')->element_exists('select[name=repeat] option[value=keep][selected]')->element_exists('form#event input[name=scope][value=all]')->element_exists('form#event input[name=r][value=20260120T100000]')
    ->text_is('.banner--info' => 'This event repeats. A change here changes the whole series. 1 occurrence changed one by one keeps that, unless the start or the repeat changes here: then the series is whole again.')->text_is('form .btn-danger' => 'Delete the series');
$ann->get_ok('/app/e/work/yoga.ics?r=20260113T100000')->status_is(200)->element_exists('input[name=title][value="Yoga (moved)"]', 'an occurrence a phone changed: its own fields')->element_exists('input[name=start_date][value=2026-01-14]')->element_exists('input[name=start_time][value="11:00"]')
    ->text_like('.banner--info' => qr/^Only Tuesday 13 January 2026, 10:00 changes here; .* This occurrence was already changed on its own\.$/);
$ann->get_ok('/app/e/work/yoga.ics?r=20260121T100000')->status_is(404)->content_like(qr/No such occurrence/, 'a Wednesday: the rule has nothing there');
$ann->get_ok('/app/e/work/yoga.ics?r=20260127T100000')->status_is(404, 'COUNT=3 ran out'); $ann->get_ok('/app/e/work/yoga.ics?r=20260120')->status_is(404, 'a day is not a key for a timed series'); $ann->get_ok('/app/e/work/yoga.ics?r=junk')->status_is(404);
# this event only: an override, the master untouched
$ann->post_ok('/app/e/work/yoga.ics' => \%origin => form => { r => '20260120T100000', title => 'Yoga (late)', start_date => '2026-01-20', start_time => '18:00', end_date => '2026-01-20', end_time => '19:00', location => 'Gym', etag => $yoga_etag, back => '/app/?m=2026-01' })
    ->status_is(302)->header_is(Location => '/app/?m=2026-01');
$put = $dav->{calls}[-1];
is $put->[2], '/ann%40home.test/work/yoga.ics', 'the same file: the series and its changed occurrences travel together'; is_deeply $put->[4], { etag => $yoga_etag }, 'If-Match';
$body = $put->[3];
like $body, qr/\r\nBEGIN:VEVENT\r\nUID:yoga\r\nDTSTAMP:20250101T000000Z\r\nDTSTART;TZID=Europe\/Berlin:20260106T100000\r\nDTEND;TZID=Europe\/Berlin:20260106T110000\r\nRRULE:FREQ=WEEKLY;COUNT=3\r\nSUMMARY:Yoga\r\nEND:VEVENT\r\n/, 'the master untouched, not even its stamp';
like $body, qr/\r\nBEGIN:VEVENT\r\nUID:yoga\r\nRECURRENCE-ID;TZID=Europe\/Berlin:20260113T100000\r\n.*?SUMMARY:Yoga \(moved\)\r\nEND:VEVENT\r\n/s, 'the override the phone wrote stays';
like $body, qr/\r\nBEGIN:VEVENT\r\nUID:yoga\r\nRECURRENCE-ID;TZID=Europe\/Berlin:20260120T100000\r\nDTSTAMP:\d{8}T\d{6}Z\r\nCREATED:\d{8}T\d{6}Z\r\nLAST-MODIFIED:\d{8}T\d{6}Z\r\nSEQUENCE:0\r\nDTSTART;TZID=Europe\/Berlin:20260120T180000\r\nDTEND;TZID=Europe\/Berlin:20260120T190000\r\nSUMMARY:Yoga \(late\)\r\nLOCATION:Gym\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n$/,
    'a new override: the series\' UID, RECURRENCE-ID = the original start in the series\' zone (the key the views use), the fields typed, no rule';
is scalar(() = $body =~ /BEGIN:VEVENT/g), 3, 'three events in the file';
$ann->get_ok('/app/?m=2026-01')->status_is(200)->content_like(qr/Saved &quot;Yoga \(late\)&quot; for Tuesday 20 January 2026, 10:00 only\./);
is_deeply [ cell($ann, '2026-01-20') ], ['18:00Yoga (late)↻'], 'the occurrence at its new time, not at the old one'; is_deeply [ cell($ann, '2026-01-06') ], ['10:00Yoga↻'], 'the series as before'; is_deeply [ cell($ann, '2026-01-14') ], ['09:30Standup↻', '11:00Yoga (moved)↻'], 'the phone\'s one as before';
$ann->element_exists('a.ev[href^="/app/e/work/yoga.ics?r=20260120T100000&"]', 'the changed one still links by the key of the occurrence it replaces');
# again: the override is replaced, not doubled
$yoga_etag = $dav->{acct}{'ann@home.test'}{work}{items}{'yoga.ics'}{etag};
$ann->post_ok('/app/e/work/yoga.ics' => \%origin => form => { r => '20260113T100000', title => 'Yoga (moved twice)', start_date => '2026-01-14', start_time => '12:00', end_date => '2026-01-14', end_time => '13:00', etag => $yoga_etag })->status_is(302);
$body = $dav->{calls}[-1][3];
is scalar(() = $body =~ /BEGIN:VEVENT/g), 3, 'still three: the override for the 13th was replaced'; is scalar(() = $body =~ /RECURRENCE-ID;TZID=Europe\/Berlin:20260113T100000\r\n/g), 1, 'one RECURRENCE-ID for it';
like $body, qr/\r\nUID:yoga\r\nRECURRENCE-ID;TZID=Europe\/Berlin:20260113T100000\r\nDTSTAMP:\d{8}T\d{6}Z\r\nLAST-MODIFIED:\d{8}T\d{6}Z\r\nSEQUENCE:1\r\nDTSTART;TZID=Europe\/Berlin:20260114T120000\r\nDTEND;TZID=Europe\/Berlin:20260114T130000\r\nSUMMARY:Yoga \(moved twice\)\r\nEND:VEVENT/, 'its sequence bumped (it had none), no new CREATED';
unlike $body, qr/Yoga \(moved\)\r/, 'the old text gone';
$ann->get_ok('/app/?m=2026-01')->status_is(200); is_deeply [ cell($ann, '2026-01-14') ], ['09:30Standup↻', '12:00Yoga (moved twice)↻'];
# delete this one: an EXDATE on the master, the override for it gone, a PUT not a DELETE
$yoga_etag = $dav->{acct}{'ann@home.test'}{work}{items}{'yoga.ics'}{etag};
$ann->post_ok('/app/e/work/yoga.ics/delete' => \%origin => form => { r => '20260120T100000', etag => $yoga_etag, back => '/app/?m=2026-01' })->status_is(302)->header_is(Location => '/app/?m=2026-01');
$put = $dav->{calls}[-1]; is $put->[0], 'PUT', 'the file stays'; is_deeply $put->[4], { etag => $yoga_etag }, 'If-Match';
$body = $put->[3];
like $body, qr/\r\nBEGIN:VEVENT\r\nDTSTAMP:\d{8}T\d{6}Z\r\nLAST-MODIFIED:\d{8}T\d{6}Z\r\nSEQUENCE:1\r\nUID:yoga\r\nDTSTART;TZID=Europe\/Berlin:20260106T100000\r\nDTEND;TZID=Europe\/Berlin:20260106T110000\r\nRRULE:FREQ=WEEKLY;COUNT=3\r\nSUMMARY:Yoga\r\nEXDATE;TZID=Europe\/Berlin:20260120T100000\r\nEND:VEVENT\r\n/, 'the master: an EXDATE in its own zone, its stamps and sequence moved, nothing else changed';
is scalar(() = $body =~ /BEGIN:VEVENT/g), 2, 'the override for that occurrence is gone'; unlike $body, qr/Yoga \(late\)/; like $body, qr/RECURRENCE-ID;TZID=Europe\/Berlin:20260113T100000/, 'the other stays';
ok $dav->{acct}{'ann@home.test'}{work}{items}{'yoga.ics'}, 'the file is there';
$ann->get_ok('/app/?m=2026-01')->status_is(200)->content_like(qr/Removed &quot;Yoga \(late\)&quot; on Tuesday 20 January 2026, 10:00 from the series; the others stay\./);
is_deeply [ cell($ann, '2026-01-20') ], [], 'gone'; is_deeply [ cell($ann, '2026-01-06') ], ['10:00Yoga↻']; is_deeply [ cell($ann, '2026-01-14') ], ['09:30Standup↻', '12:00Yoga (moved twice)↻'], 'the rest unchanged';
$ann->get_ok('/app/e/work/yoga.ics?r=20260120T100000')->status_is(404, 'no longer an occurrence');
$ann->post_ok('/app/e/work/yoga.ics/delete' => \%origin => form => { r => '20260120T100000', etag => $dav->{acct}{'ann@home.test'}{work}{items}{'yoga.ics'}{etag}, back => '/app/?m=2026-01' })->status_is(302); $ann->get_ok('/app/?m=2026-01')->content_like(qr/That occurrence was already gone/);
# all events: the fields change on the master, what was done one by one stays -- while the start and the rule do
$yoga_etag = $dav->{acct}{'ann@home.test'}{work}{items}{'yoga.ics'}{etag};
$ann->get_ok('/app/e/work/yoga.ics?r=20260113T100000&scope=all')->status_is(200)->text_is('.banner--info' => 'This event repeats. A change here changes the whole series. 1 occurrence changed and 1 deleted one by one keep that, unless the start or the repeat changes here: then the series is whole again.');
$ann->post_ok('/app/e/work/yoga.ics' => \%origin => form => { r => '20260113T100000', scope => 'all', title => 'Yoga!', start_date => '2026-01-06', start_time => '10:00', end_date => '2026-01-06', end_time => '11:30', repeat => 'keep', etag => $yoga_etag })->status_is(302);
$body = $dav->{calls}[-1][3];
like $body, qr/\r\nSUMMARY:Yoga!\r\n/, 'the series renamed'; like $body, qr/DTEND;TZID=Europe\/Berlin:20260106T113000/, 'and longer';
like $body, qr/RECURRENCE-ID;TZID=Europe\/Berlin:20260113T100000\r\n.*?SUMMARY:Yoga \(moved twice\)/s, 'the occurrence changed on its own keeps its change'; like $body, qr/EXDATE;TZID=Europe\/Berlin:20260120T100000/, 'the deleted one stays deleted';
$ann->get_ok('/app/?m=2026-01')->status_is(200); is_deeply [ cell($ann, '2026-01-06') ], ['10:00Yoga!↻']; is_deeply [ cell($ann, '2026-01-14') ], ['09:30Standup↻', '12:00Yoga (moved twice)↻']; is_deeply [ cell($ann, '2026-01-20') ], [];
$ann->post_ok('/app/e/work/yoga.ics' => \%origin => form => { title => 'Yoga!', start_date => '2026-01-06', start_time => '10:30', end_date => '2026-01-06', end_time => '11:30', repeat => 'keep', etag => $dav->{acct}{'ann@home.test'}{work}{items}{'yoga.ics'}{etag} })->status_is(302);
$body = $dav->{calls}[-1][3];
is scalar(() = $body =~ /BEGIN:VEVENT/g), 1, 'the start moved: the occurrence changed on its own is forgotten (its key names nothing now)'; unlike $body, qr/EXDATE|RECURRENCE-ID/, 'and so is the deleted one';
$ann->get_ok('/app/?m=2026-01')->status_is(200); is_deeply [ cell($ann, '2026-01-13') ], ['10:30Yoga!↻'], 'whole again, at the new time'; is_deeply [ cell($ann, '2026-01-20') ], ['10:30Yoga!↻']; is_deeply [ grep { /Yoga/ } cell($ann, '2026-01-14') ], [];
# stale: the file changed after the occurrence's form was opened -- refused, the choice kept, the saved occurrence shown
$ann->post_ok('/app/e/work/yoga.ics' => \%origin => form => { r => '20260113T103000', title => 'Yoga (late)', start_date => '2026-01-13', start_time => '19:00', end_date => '2026-01-13', end_time => '20:00', etag => $yoga_etag })->status_is(409)
    ->text_like('.error' => qr/changed somewhere else after you opened it/)->text_is('nav.scope a.on' => 'This event only', 'the choice stays')->element_exists('form#event input[name=r][value=20260113T103000]')->element_exists('input[name=title][value="Yoga (late)"]', 'what was typed')
    ->text_is('.conflict strong' => 'Yoga!', 'the saved version of that occurrence')->text_like('.conflict p' => qr/2026-01-13 10:30 - 2026-01-13 11:30/)->text_unlike('.conflict p' => qr/repeats/, 'the one occurrence, not the series');
is scalar(() = $dav->{acct}{'ann@home.test'}{work}{items}{'yoga.ics'}{ics} =~ /BEGIN:VEVENT/g), 1, 'nothing written';
$ann->post_ok('/app/e/work/yoga.ics/delete' => \%origin => form => { r => '20260113T103000', etag => $yoga_etag, back => '/app/?m=2026-01' })->status_is(302)->header_is(Location => '/app/e/work/yoga.ics?r=20260113T103000&back=%2Fapp%2F%3Fm%3D2026-01', 'a stale delete goes back to the occurrence');
unlike $dav->{acct}{'ann@home.test'}{work}{items}{'yoga.ics'}{ics}, qr/EXDATE/, 'nothing excluded';
$ann->get_ok('/app/e/work/yoga.ics?r=20260113T103000&back=/app/?m=2026-01')->status_is(200)->text_like('.error' => qr/changed somewhere else after you opened it; look at it again/)->text_is('nav.scope a.on' => 'This event only');
# a whole-day series: the key is the day; RECURRENCE-ID and EXDATE are dates
$dav->add('ann@home.test', 'family', 'rota.ics', ev('UID:rota', 'DTSTAMP:20250101T000000Z', 'DTSTART;VALUE=DATE:20260105', 'RRULE:FREQ=WEEKLY', 'SUMMARY:Rota'));
$ann->get_ok('/app/?m=2026-01')->status_is(200)->element_exists('a.ev[href^="/app/e/family/rota.ics?r=20260112&"]', 'a day as the key')->element_exists('a.ev[href="/app/e/family/rota.ics?back=%2Fapp%2F%3Fm%3D2026-01"]', 'the first Monday is the series');
$ann->get_ok('/app/e/family/rota.ics?r=20260112')->status_is(200)->text_like('.banner--info' => qr/^Only Monday 12 January 2026 changes here/)->element_exists('input[name=allday][checked]')->element_exists('input[name=start_date][value=2026-01-12]')->element_exists('input[name=end_date][value=2026-01-12]');
$ann->get_ok('/app/e/family/rota.ics?r=20260112T000000')->status_is(404, 'a time is not a key for whole days'); $ann->get_ok('/app/e/family/rota.ics?r=20260113')->status_is(404, 'a Tuesday');
my $rota_etag = $dav->{acct}{'ann@home.test'}{family}{items}{'rota.ics'}{etag};
$ann->post_ok('/app/e/family/rota.ics' => \%origin => form => { r => '20260112', title => 'Rota (Tue)', allday => 1, start_date => '2026-01-13', end_date => '2026-01-13', etag => $rota_etag })->status_is(302);
like $dav->{calls}[-1][3], qr/\r\nBEGIN:VEVENT\r\nUID:rota\r\nRECURRENCE-ID;VALUE=DATE:20260112\r\nDTSTAMP:\d{8}T\d{6}Z\r\nCREATED:\d{8}T\d{6}Z\r\nLAST-MODIFIED:\d{8}T\d{6}Z\r\nSEQUENCE:0\r\nDTSTART;VALUE=DATE:20260113\r\nDTEND;VALUE=DATE:20260114\r\nSUMMARY:Rota \(Tue\)\r\nEND:VEVENT/, 'a date as RECURRENCE-ID; the occurrence moved a day';
$ann->get_ok('/app/?m=2026-01')->status_is(200); is_deeply [ grep { /Rota/ } cell($ann, '2026-01-12') ], [], 'not on the Monday'; is_deeply [ grep { /Rota/ } cell($ann, '2026-01-13') ], ['Rota (Tue)↻'], 'on the Tuesday'; is_deeply [ grep { /Rota/ } cell($ann, '2026-01-19') ], ['Rota↻'], 'the next Monday as before';
$ann->get_ok('/app/e/family/rota.ics?r=20260112')->status_is(200)->element_exists('input[name=title][value="Rota (Tue)"]', 'the override, by the key of the day it replaces');
$ann->post_ok('/app/e/family/rota.ics/delete' => \%origin => form => { r => '20260119', etag => $dav->{acct}{'ann@home.test'}{family}{items}{'rota.ics'}{etag} })->status_is(302);
like $dav->{calls}[-1][3], qr/\r\nSUMMARY:Rota\r\nEXDATE;VALUE=DATE:20260119\r\nEND:VEVENT/, 'a date as EXDATE, after the properties';
$ann->get_ok('/app/?m=2026-01')->status_is(200); is_deeply [ grep { /Rota/ } cell($ann, '2026-01-19') ], [], 'gone'; is_deeply [ grep { /Rota/ } cell($ann, '2026-01-26') ], ['Rota↻'], 'the next one there';
$ann->post_ok('/app/e/family/rota.ics' => \%origin => form => { title => 'Rota', allday => 1, start_date => '2026-01-05', end_date => '2026-01-05', repeat => 'none', etag => $dav->{acct}{'ann@home.test'}{family}{items}{'rota.ics'}{etag} })->status_is(302);
unlike $dav->{calls}[-1][3], qr/RRULE|EXDATE|RECURRENCE-ID/, 'repeat never: the rule goes, and with it what was done to its occurrences'; is scalar(() = $dav->{calls}[-1][3] =~ /BEGIN:VEVENT/g), 1;
# a series in UTC: the key is its UTC clock, RECURRENCE-ID ends in Z, the typed time is written in UTC
$dav->add('ann@home.test', 'family', 'noon.ics', ev('UID:noon', 'DTSTAMP:20250101T000000Z', 'DTSTART:20260107T120000Z', 'DTEND:20260107T123000Z', 'RRULE:FREQ=WEEKLY;COUNT=3', 'SUMMARY:Noon call'));
$ann->get_ok('/app/?m=2026-01')->status_is(200)->element_exists('a.ev[href^="/app/e/family/noon.ics?r=20260114T120000&"]', 'the key in the series\' own clock (UTC), though shown at 13:00'); is_deeply [ grep { /Noon/ } cell($ann, '2026-01-14') ], ['13:00Noon call↻'];
$ann->get_ok('/app/e/family/noon.ics?r=20260114T120000')->status_is(200)->text_like('.banner--info' => qr/^Only Wednesday 14 January 2026, 13:00 changes here/, 'said in the account\'s zone')->element_exists('input[name=start_time][value="13:00"]');
$ann->post_ok('/app/e/family/noon.ics' => \%origin => form => { r => '20260114T120000', title => 'Noon call', start_date => '2026-01-14', start_time => '14:00', end_date => '2026-01-14', end_time => '14:30', etag => $dav->{acct}{'ann@home.test'}{family}{items}{'noon.ics'}{etag} })->status_is(302);
like $dav->{calls}[-1][3], qr/\r\nRECURRENCE-ID:20260114T120000Z\r\n.*?\r\nDTSTART:20260114T130000Z\r\nDTEND:20260114T133000Z\r\n/s, 'RECURRENCE-ID in UTC; Berlin 14:00 written as 13:00Z';
$ann->get_ok('/app/?m=2026-01')->status_is(200); is_deeply [ grep { /Noon/ } cell($ann, '2026-01-14') ], ['14:00Noon call↻']; is_deeply [ grep { /Noon/ } cell($ann, '2026-01-21') ], ['13:00Noon call↻'];
delete $dav->{acct}{'ann@home.test'}{family}{items}{$_} for qw(rota.ics noon.ics);
$dav->add('ann@home.test', 'work', 'plain.ics', ev('UID:plain', 'DTSTAMP:20250101T000000Z', 'DTSTART;VALUE=DATE:20260109', 'RRULE:FREQ=WEEKLY', 'SUMMARY:Plain'));
$ann->get_ok('/app/e/work/plain.ics')->status_is(200)->element_exists('select[name=repeat] option[value=weekly][selected]', 'a plain weekly rule is the weekly choice')->element_exists_not('select[name=repeat] option[value=keep]');
$ann->post_ok('/app/e/work/standup.ics' => \%origin => form => { title => 'Standup', start_date => '2026-01-05', start_time => '09:30', end_date => '2026-01-05', end_time => '09:45', repeat => 'none', etag => $dav->{acct}{'ann@home.test'}{work}{items}{'standup.ics'}{etag} })->status_is(302);
unlike $dav->{calls}[-1][3], qr/RRULE/, 'repeat: never takes the rule off';
$ann->get_ok('/app/?m=2026-01')->status_is(200); is_deeply [ cell($ann, '2026-01-05') ], ['09:30Standup'], 'once'; is_deeply [ cell($ann, '2026-01-07') ], [], 'and not again';

# ---- delete
my $etag = $dav->{acct}{'ann@home.test'}{family}{items}{'dentist.ics'}{etag};
$ann->post_ok('/app/e/family/dentist.ics/delete' => form => { etag => $etag })->status_is(403, 'no Origin');
$ann->post_ok('/app/e/family/dentist.ics/delete' => \%origin => form => { etag => '"old"', back => '/app/day/2026-01-21' })->status_is(302)->header_like(Location => qr{^/app/e/family/dentist\.ics\?back=}, 'a stale delete goes back to the event');
ok $dav->{acct}{'ann@home.test'}{family}{items}{'dentist.ics'}, 'still there';
$ann->get_ok('/app/e/family/dentist.ics')->status_is(200)->text_like('.error' => qr/changed somewhere else after you opened it; look at it again/);
$ann->post_ok('/app/e/family/dentist.ics/delete' => \%origin => form => { etag => $etag, back => '/app/day/2026-01-21' })->status_is(302)->header_is(Location => '/app/day/2026-01-21');
is_deeply [ @{ $dav->{calls}[-1] }[0, 2, 3] ], [ 'DELETE', '/ann%40home.test/family/dentist.ics', { etag => $etag } ], 'DELETE with If-Match';
ok !$dav->{acct}{'ann@home.test'}{family}{items}{'dentist.ics'}, 'gone';
$ann->get_ok('/app/day/2026-01-21')->status_is(200)->content_like(qr/Deleted &quot;Dentist \(again\)&quot;\./);
$ann->post_ok('/app/e/family/dentist.ics/delete' => \%origin => form => { etag => $etag })->status_is(302)->header_is(Location => '/app/');
$ann->get_ok('/app/')->content_like(qr/That event was already gone/);
$ann->post_ok('/app/e/work/sprint.ics/delete' => \%origin => form => { etag => $dav->{acct}{'ann@home.test'}{work}{items}{'sprint.ics'}{etag}, back => '/app/?m=2026-01' })->status_is(302);
$ann->get_ok('/app/?m=2026-01')->content_like(qr/Deleted &quot;Sprint&quot;, the whole series\./);
# Bob sees none of it
my $bob = fresh(as => 'bob@home.test');
$bob->get_ok('/app/?m=2026-01')->status_is(200)->text_is('h2' => 'No calendar yet');
$bob->get_ok('/app/e/family/bday.ics')->status_is(200, 'no calendar: the offer, not the event')->text_is('h2' => 'No calendar yet');
$dav->add_cal('bob@home.test', 'family', name => 'Family');
$bob->get_ok('/app/e/family/bday.ics')->status_is(404, "bob's family calendar has no such event");
$bob->post_ok('/app/e/family/bday.ics' => \%origin => form => { title => 'mine', start_date => '2026-01-15', allday => 1, etag => 'x' })->status_is(404);
ok $dav->{acct}{'ann@home.test'}{family}{items}{'bday.ics'}, "ann's untouched";
# paths that are not a calendar and a file
$ann->get_ok('/app/e/..%2F..%2Fbob%40home.test/x.ics')->status_is(404); $ann->get_ok('/app/e/family/.Radicale.props')->status_is(404);

# ---- the CLI side: the daemon half, the nginx block, the status
my $d = tempdir(CLEANUP => 1);
mkdir "$d/secrets"; chmod 0700, "$d/secrets"; spew_atomic("$d/secrets/db.password", "pw\n", 0600);
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets"; $ENV{HEARTH_RADICALE_CONF} = "$d/radicale.conf"; $ENV{HEARTH_RADICALE_DIR} = "$d/collections"; $ENV{HEARTH_RADICALE_CACHE} = "$d/cache";
my (@cmds, %health);
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @cmds, join ' ', @cmd; return (0, '', '') };
my $http = sub ($url) { return $health{$url} // { success => 0, status => 599, reason => 'Internal Exception', content => 'Connection refused' } };
require Hearth::Config;
spew_atomic("$d/hearth.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { calendar: { enabled: true }, login: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
sub mod (%o) { my $m = Hearth::Calendar->new(cli => $cli, name => 'calendar', config => $cfg, fcfg => { enabled => 1, %{ $o{fcfg} // {} } }, runner => $runner, http => $http); $m->{wait_tries} = 1; return $m }
sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }
my $m = mod();
my $w = $m->web;
is $w->unit, 'hearth-calendar-web.service'; is $w->service_user, 'hearth-calendar'; is $w->listen, 'http://127.0.0.1:8085', 'the default port'; is $w->url, 'http://calendar.home.test/app', 'under the calendar site';
is_deeply [ $w->http_sites ], [], 'no site of its own'; is_deeply [ $w->verbs ], [], 'no verbs of its own'; is $w->{wait_tries}, 1, 'the module\'s wait_tries reach it';
is mod(fcfg => { web_listen => 'http://127.0.0.1:9085' })->web->listen, 'http://127.0.0.1:9085', 'web_listen from config';
is $m->timezone, Hearth::Calendar::ICal::system_timezone(), 'no timezone set: the machine\'s'; is mod(fcfg => { timezone => 'Europe/Berlin' })->timezone, 'Europe/Berlin'; is mod(fcfg => { timezone => 'Nowhere/Town' })->timezone, Hearth::Calendar::ICal::system_timezone(), 'an unknown zone falls back';
like join("\n", @{ mod(fcfg => { timezone => 'Nowhere/Town', week_start => 'tuesday', web_listen => 'nope' })->check->{problems} }), qr/timezone 'Nowhere\/Town' is not a zone this machine knows.*\nweek_start must be monday or sunday.*\nweb_listen must be http:\/\/host:port/, 'config problems, the daemon\'s among them';
my ($site) = $m->http_sites;
is $site->{auth}, 'basic', 'the site is still Radicale\'s, auth basic for the phones'; is $site->{proxy}, 'http://127.0.0.1:5232';
like $site->{extra}, qr/^    location = \/\.well-known\/caldav \{ return 301 \/; \}\n    location = \/\.well-known\/carddav \{ return 301 \/; \}\n    client_max_body_size 50m;\n/, 'the well-known redirects stay first';
like $site->{extra}, qr/\n    set \$hearth_to_app 0;\n    if \(\$request_method = GET\) \{ set \$hearth_to_app 1; \}\n    if \(\$request_uri !~ "\^\/\(\\\.web\(\/\.\*\)\?\)\?\(\\\?\.\*\)\?\$"\) \{ set \$hearth_to_app 0; \}\n    if \(\$hearth_to_app\) \{ return 302 \/app\/; \}\n    location = \/app \{ return 301 \/app\/; \}\n/, 'a browser GET of the root or of Radicale\'s own page goes to the web view; PROPFIND and the rest reach Radicale';
like $site->{extra}, qr/    location \/app\/ \{\n        auth_request \/_hearth\/auth;\n        auth_request_set \$hearth_account \$upstream_http_x_hearth_account;\n        auth_request_set \$hearth_email \$upstream_http_x_hearth_email;\n        auth_request_set \$hearth_roles \$upstream_http_x_hearth_roles;\n        error_page 401 = \@hearth_signin_app;\n        proxy_pass http:\/\/127\.0\.0\.1:8085;\n/, '/app/: the same auth_request, a 401 sent to sign in, proxied to the daemon';
like $site->{extra}, qr/proxy_pass http:\/\/127\.0\.0\.1:8085;\n        proxy_set_header X-Hearth-Account \$hearth_account;\n        proxy_set_header X-Hearth-Email \$hearth_email;\n        proxy_set_header X-Hearth-Roles \$hearth_roles;\n        proxy_set_header X-Remote-User \$hearth_email;\n        proxy_http_version 1\.1;\n        proxy_set_header Host \$host;\n        proxy_set_header X-Real-IP \$remote_addr;\n        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto \$scheme;\n        proxy_set_header X-Forwarded-Host \$host;\n    \}\n/, 'the identity headers from the login\'s answer (the client\'s own are overwritten) and the proxy headers Hearth::Web gives a site';
like $site->{extra}, qr/    location \@hearth_signin_app \{\n        return 302 \$scheme:\/\/login\.home\.test\/login\?next=\$scheme:\/\/\$host\$request_uri;\n    \}\n$/, 'a browser visitor without a session goes to the login and comes back, no Basic prompt';
like [ mod(fcfg => { web_listen => 'http://127.0.0.1:9085/' })->http_sites ]->[0]{extra}, qr/proxy_pass http:\/\/127\.0\.0\.1:9085;/, 'a configured web_listen, without its trailing slash';
{
    require Hearth::Web;
    my $web = Hearth::Web->new(name => 'web', config => $cfg, fcfg => {});
    my $conf = $web->render({ %$site, kind => 'proxy', hosts => ['calendar.home.test'], default => 0, login_listen => 'http://127.0.0.1:8081', login_url => 'http://login.home.test/login' });
    like $conf, qr/location = \/_hearth\/auth \{\n\s+internal;\n\s+proxy_pass http:\/\/127\.0\.0\.1:8081\/auth;/, 'rendered: the basic auth endpoint (cookie, bearer or password)';
    like $conf, qr/location \/ \{\n\s+auth_request \/_hearth\/auth;\n(?:(?!error_page).)*?proxy_pass http:\/\/127\.0\.0\.1:5232;/s, 'the root is Radicale\'s, no error_page: a phone gets its 401';
    like $conf, qr/location \/app\/ \{\n\s+auth_request \/_hearth\/auth;.*?error_page 401 = \@hearth_signin_app;.*?proxy_pass http:\/\/127\.0\.0\.1:8085;/s, '/app/ in the same server block, with the redirect';
    unlike $conf, qr/location \@hearth_signin \{/, 'Hearth::Web\'s own cookie redirect is not there (a basic site): ours is';
    is scalar(() = $conf =~ /location \/app\/ \{/g), 1, 'once';
}
# status: both daemons
$health{'http://127.0.0.1:5232/.web/'} = { success => 1, status => 200, reason => 'OK', content => '<html>' };
$health{'http://127.0.0.1:8085/healthz'} = { success => 1, status => 200, reason => 'OK', content => qq({"ok":true,"hearthd":"$Hearth::VERSION","radicale":"ok"}) };
is $m->status_text, 'answering on 127.0.0.1:5232; web view answering on 127.0.0.1:8085';
my ($rc, $out, $x) = run_verb($m, 'status'); is $rc, 0, 'status ok' or diag $x;
like $out, qr/^calendar: Radicale answering on 127\.0\.0\.1:5232\n  nothing stored yet\n  phones and calendar programs: http:\/\/calendar\.home\.test\/ with the account email and password\n  web view: hearth-calendar-web answering on 127\.0\.0\.1:8085 \(hearthd \Q$Hearth::VERSION\E\) at http:\/\/calendar\.home\.test\/app\/, times in \S+\n$/, 'the status names the web view' or diag $out;
$cli->{opt}{json} = 1; ($rc, $out) = run_verb($m, 'status'); like $out, qr/"web" : \{/, 'json has the web view'; like $out, qr/"url" : "http:\/\/calendar\.home\.test\/app\/"/; delete $cli->{opt}{json};
delete $health{'http://127.0.0.1:8085/healthz'};
($rc, $out) = run_verb($m, 'status'); is $rc, 1, 'the web daemon down: exit 1'; like $out, qr/web view: hearth-calendar-web not answering on 127\.0\.0\.1:8085 \(HTTP 599/;
is_deeply $m->check->{problems}, [], 'a daemon that is simply down is the unit check\'s business';
$health{'http://127.0.0.1:8085/healthz'} = { success => 0, status => 503, reason => 'Service Unavailable', content => '{"ok":false}' };
like join("\n", @{ $m->check->{problems} }), qr/the calendar web daemon answers but is not healthy/, 'answering 503 is a problem';
$health{'http://127.0.0.1:8085/healthz'} = { success => 1, status => 200, reason => 'OK', content => '{"ok":true,"hearthd":"0.0.1"}' };
@cmds = ();
like join(' ', $m->reconcile), qr/restarted hearth-calendar-web \(ran 0\.0\.1, now \Q$Hearth::VERSION\E/, 'reconcile restarts a daemon from an older hearthd'; like "@cmds", qr/systemctl --no-ask-password restart -- hearth-calendar-web\.service/;
SKIP: {
    skip 'the hearth group exists on this machine', 2 if getgrnam('hearth');
    my @ch = $m->prepare;
    like "@ch", qr/created group hearth/, 'prepare makes the group'; like "@ch", qr/created user hearth-calendar/, 'and the daemon\'s user';
}

done_testing;
