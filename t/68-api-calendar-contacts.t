# The API's phase 3: the calendar and the contacts through the one address, and the administrator's mail domains.
# (1) The calendar app's JSON family (/app/api/...) under Test::Mojo with a fake CalDAV client: the calendars, the events of a
# range as one row per occurrence in ISO 8601 with the zone's offset (a whole day as dates, the end exclusive), one event and one
# occurrence of a series, add / change / delete over CalDAV (the files written, If-Match, a stale etag refused with the stored
# event), an occurrence changed on its own and taken out, the settings and the AI's suggestions. (2) The contacts app's JSON
# family (/api/...) with a fake CardDAV client: the books, the paged list and its filters, a card as JSON and as a .vcf, add /
# change over CardDAV, labels, favorites, the trash and back, an import three ways. (3) Hearth::API::Calendar and ::Contacts:
# every ability relayed to the app's route with the query, the body and the Accept it needs, and what is refused before anything
# is relayed. (4) The admin's list-domains and show-domain: the counts from the store, the DKIM rows from the mail nodes' facts,
# the DNS check through a fake probe, the admin token required.
use v5.36;
use utf8;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib";
use IO::Socket::IP;
use Hearth;
use Hearth::Util qw(spew_atomic);
use Hearth::Calendar::ICal qw(valid_timezone);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
plan skip_all => 'no tzdata for Europe/Berlin and America/New_York here' unless valid_timezone('Europe/Berlin') && valid_timezone('America/New_York');
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{MOJO_LOG_LEVEL} = 'fatal';
require Hearth::Calendar::App;
require Hearth::Contacts::App;
require Hearth::Calendar::DAV;
require Hearth::API::App;
require Hearth::API::Relay;
require Mojo::IOLoop;
require Mojo::Server::Daemon;
require Mojo::JSON;
require JSON::PP;

{
    # Radicale in a hash, CalDAV and CardDAV at once: per account, collections with items; etags change on every write; every call recorded
    package FakeDAV;
    sub new { bless { acct => {}, calls => [], seq => 0, down => 0 }, shift }
    sub base ($self) { 'http://fake:5232' }
    sub ping ($self) { return $self->{down} ? 0 : 1 }
    sub _log ($self, @c) { push @{ $self->{calls} }, [@c] }
    sub add_cal ($self, $email, $slug, %o) { $self->{acct}{$email}{$slug} = { name => $o{name} // ucfirst $slug, color => $o{color}, items => {} } }
    sub add ($self, $email, $slug, $file, $text) { $self->{acct}{$email}{$slug}{items}{$file} = { text => $text, etag => '"e' . ++$self->{seq} . '"' }; return $self->{acct}{$email}{$slug}{items}{$file}{etag} }
    sub item ($self, $email, $slug, $file) { return $self->{acct}{$email}{$slug}{items}{$file} }
    sub files ($self, $email, $slug) { return sort keys %{ $self->{acct}{$email}{$slug}{items} // {} } }
    sub _href ($email, $slug, $file = undef) { return '/' . Hearth::Calendar::DAV::esc($email) . "/$slug/" . (defined $file ? Hearth::Calendar::DAV::esc($file) : '') }
    sub _split ($self, $email, $href) { my ($u, $slug, $file) = $href =~ m{^/([^/]+)/([^/]+)/([^/]*)$} or return (); return () unless Hearth::Calendar::DAV::unesc($u) eq lc $email; return ($slug, Hearth::Calendar::DAV::unesc($file)) }
    sub _colls ($self, $email, $kind) {
        $self->_log($kind, $email);
        die "the calendar server answered 500 to PROPFIND\n" if $self->{down};
        my $acct = $self->{acct}{ lc $email } // {};
        return [ sort { lc $a->{name} cmp lc $b->{name} } map { { href => _href(lc $email, $_), slug => $_, name => $acct->{$_}{name}, color => $acct->{$_}{color} } } keys %$acct ];
    }
    sub calendars ($self, $email) { return $self->_colls($email, 'PROPFIND') }
    sub addressbooks ($self, $email) { return $self->_colls($email, 'PROPFIND') }
    sub _items ($self, $email, $href, $key) {
        my ($slug) = $self->_split($email, $href) or die "no such collection\n";
        my $c = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to REPORT\n";
        return [ map { { href => _href(lc $email, $slug, $_), etag => $c->{items}{$_}{etag}, $key => $c->{items}{$_}{text} } } sort keys %{ $c->{items} } ];
    }
    sub events ($self, $email, $href, $from, $to) { $self->_log('REPORT', $email, $href, $from, $to); return $self->_items($email, $href, 'ics') }
    sub cards ($self, $email, $href) { $self->_log('REPORT', $email, $href); return $self->_items($email, $href, 'vcf') }
    sub get ($self, $email, $href) {
        $self->_log('GET', $email, $href);
        my ($slug, $file) = $self->_split($email, $href) or return undef;
        my $it = $self->{acct}{ lc $email }{$slug}{items}{$file} or return undef;
        return { etag => $it->{etag}, ics => $it->{text} };
    }
    sub put ($self, $email, $href, $text, %o) {
        $self->_log('PUT', $email, $href, $text, \%o);
        my ($slug, $file) = $self->_split($email, $href) or die "the calendar server answered 403 to PUT\n";
        my $c = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to PUT\n";
        my $it = $c->{items}{$file};
        return { status => 412, stale => 1 } if $o{create} && $it;
        return { status => 412, stale => 1 } if defined $o{etag} && (!$it || $it->{etag} ne $o{etag});
        $c->{items}{$file} = { text => $text, etag => '"e' . ++$self->{seq} . '"' };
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
    sub _mk ($self, $email, $href, $name, $what) {
        $self->_log($what, $email, $href, $name);
        my ($slug) = $href =~ m{/([^/]+)/$};
        return { status => 405, exists => 1 } if $self->{acct}{ lc $email }{$slug};
        $self->add_cal(lc $email, $slug, name => $name);
        return { status => 201 };
    }
    sub mkcalendar ($self, $email, $href, $name) { return $self->_mk($email, $href, $name, 'MKCALENDAR') }
    sub mkaddressbook ($self, $email, $href, $name) { return $self->_mk($email, $href, $name, 'MKCOL') }

    # Hearth::Calendar::MailLinks as the settings and the suggestions read it
    package FakeLinks;
    sub new { bless { settings => {}, suggestions => [], events => {}, dismissed => [], auto => {} }, shift }
    sub tables_ok ($self) { 1 }
    sub settings ($self, $id) { my $s = $self->{settings}{$id} // {}; return { mail_links_enabled => ($s->{links} ? 1 : 0), auto_propose => ($s->{auto} ? 1 : 0), auto_consent => $s->{sha}, auto_consent_at => undef } }
    sub set_links ($self, $id, $on) { $self->{settings}{$id}{links} = $on ? 1 : 0; 1 }
    sub set_auto ($self, $id, $sha) { if (defined $sha) { $self->{settings}{$id}{auto} = 1; $self->{settings}{$id}{sha} = $sha } else { delete $self->{settings}{$id}{auto}; delete $self->{settings}{$id}{sha} } push @{ $self->{auto_calls} }, [ $id, $sha ]; 1 }
    sub suggestions ($self, $id) { return [ grep { my $s = $_; !$self->{events}{ $s->{token} } && !grep { $_ eq $s->{token} } @{ $self->{dismissed} } } @{ $self->{suggestions} } ] }
    sub suggestion_count ($self, $id) { return scalar @{ $self->suggestions($id) } }
    sub link_for ($self, $token, $id) { my ($r) = grep { $_->{token} eq ($token // '') } @{ $self->{suggestions} }; return $r }
    sub events_for ($self, $token, $id) { return $self->{events}{$token} // [] }
    sub record_event ($self, $token, $id, $slug, $file, $uid) { push @{ $self->{events}{$token} }, { cal_slug => $slug, file => $file, uid => $uid }; 1 }
    sub dismiss ($self, $token, $id, $sender) { push @{ $self->{dismissed} }, $token; 1 }
    sub dismissed_from_sender ($self, $id, $sender) { 0 }
}

sub ics (@lines) { return join '', map { "$_\r\n" } 'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//test//EN', @lines, 'END:VCALENDAR' }
sub ev (@lines) { return ics('BEGIN:VEVENT', @lines, 'END:VEVENT') }
sub vcf (@lines) { return join '', map { "$_\r\n" } 'BEGIN:VCARD', 'VERSION:3.0', @lines, 'END:VCARD' }
my %bearer = (Authorization => 'Bearer ' . ('t' x 48));      # what the relay sends along: the app takes it as "no browser, no CSRF" on a write
my %origin = (Origin => 'https://calendar.home.test');

# ================================================================================================================
# (1) the calendar app's JSON family
# ================================================================================================================
my $dav = FakeDAV->new;
sub cal_app (%o) {
    my $t = Test::Mojo->new('Hearth::Calendar::App');
    $t->app->hearth({ base_domain => 'home.test', features => { calendar => { timezone => 'Europe/Berlin', %{ $o{fcfg} // {} } }, login => {} } });
    $t->app->dav($dav);
    $t->app->store_for('calendar_links', 'Hearth::Calendar::MailLinks', $o{links}) if $o{links};
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'calendar.home.test'); $tx->req->headers->header('X-Hearth-Email' => $o{as}) if $o{as}; $tx->req->headers->header('X-Hearth-Account' => 7) if $o{as} });
    return $t;
}
$dav->add_cal('ann@home.test', 'family', name => 'Family', color => '#FF0000');
$dav->add_cal('ann@home.test', 'work', name => 'Work');
$dav->add('ann@home.test', 'family', 'bday.ics', ev('UID:bday', 'DTSTAMP:20250101T000000Z', 'DTSTART;VALUE=DATE:20260115', 'DTEND;VALUE=DATE:20260116', 'SUMMARY:Birthday'));
my $dentist_etag = $dav->add('ann@home.test', 'family', 'dentist.ics', ev('UID:dentist', 'DTSTAMP:20250101T000000Z', 'CREATED:20250101T000000Z', 'DTSTART:20260120T150000Z', 'DTEND:20260120T160000Z', 'SUMMARY:Dentist', 'LOCATION:Main St\, 3', 'DESCRIPTION:bring the card\nand smile', 'SEQUENCE:2', 'BEGIN:VALARM', 'TRIGGER:-PT30M', 'ACTION:DISPLAY', 'DESCRIPTION:Dentist', 'END:VALARM'));
$dav->add('ann@home.test', 'family', 'call.ics', ev('UID:call', 'DTSTAMP:20250101T000000Z', 'DTSTART;TZID=America/New_York:20260121T090000', 'DTEND;TZID=America/New_York:20260121T093000', 'SUMMARY:Call home'));
$dav->add('ann@home.test', 'family', 'trip.ics', ev('UID:trip', 'DTSTAMP:20250101T000000Z', 'DTSTART;VALUE=DATE:20260130', 'DTEND;VALUE=DATE:20260202', 'SUMMARY:Trip'));
$dav->add('ann@home.test', 'work', 'standup.ics', ev('UID:standup', 'DTSTAMP:20250101T000000Z', 'DTSTART;TZID=Europe/Berlin:20260105T090000', 'DTEND;TZID=Europe/Berlin:20260105T091500', 'RRULE:FREQ=WEEKLY;BYDAY=MO,WE;COUNT=6', 'SUMMARY:Standup'));
$dav->add('ann@home.test', 'work', 'sprint.ics', ev('UID:sprint', 'DTSTAMP:20250101T000000Z', 'DTSTART;TZID=Europe/Berlin:20260126T140000', 'DURATION:PT1H', 'RRULE:FREQ=DAILY;COUNT=5', 'EXDATE;TZID=Europe/Berlin:20260128T140000', 'SUMMARY:Sprint'));

# nobody, and the guards
my $nobody = cal_app();
$nobody->get_ok('/app/api/calendars')->status_is(401)->json_is('/error' => 'not signed in', 'no X-Hearth-Email on an API route: 401 JSON, not a redirect to the login');
my $ann = cal_app(as => 'Ann@home.test');
$ann->post_ok('/app/api/calendars' => json => { name => 'x' })->status_is(403)->json_like('/error' => qr/did not come from a page of home\.test/, 'a write without a bearer token and without our Origin: 403, as JSON');

# the calendars
$ann->get_ok('/app/api/calendars')->status_is(200)->json_is('/total' => 2)->json_is('/timezone' => 'Europe/Berlin')->json_is('/items/0' => { slug => 'family', name => 'Family', color => '#FF0000' })->json_is('/items/1/slug' => 'work');
is $ann->tx->res->headers->cache_control, 'no-store', 'no-store';
$ann->post_ok('/app/api/calendars' => \%bearer => json => { name => '' })->status_is(400)->json_is('/error' => 'A name of 1 to 100 characters is needed.');
$ann->post_ok('/app/api/calendars' => \%bearer => json => { name => ' Family ' })->status_is(201)->json_is('/slug' => 'family-2')->json_is('/name' => 'Family', 'a second Family gets another slug, the name as typed (trimmed)');
is_deeply [ @{ $dav->{calls}[-1] }[0 .. 3] ], [ 'MKCALENDAR', 'ann@home.test', '/ann%40home.test/family-2/', 'Family' ], 'MKCALENDAR as the account';
$ann->post_ok('/app/api/calendars' => \%origin => json => { name => 'Sport' })->status_is(201, 'our Origin does as well as a bearer');
delete $dav->{acct}{'ann@home.test'}{$_} for qw(family-2 sport);
$ann->post_ok('/app/api/calendars' => \%bearer => 'not json')->status_is(400)->json_is('/error' => 'the body must be a JSON object');

# the events of a range: one row per occurrence, ISO 8601 with the offset, whole days as dates with the end exclusive
$ann->get_ok('/app/api/events?from=2026-01-01&to=2026-01-31')->status_is(200)->json_is('/from' => '2026-01-01')->json_is('/to' => '2026-01-31')->json_is('/timezone' => 'Europe/Berlin')->json_is('/errors' => []);
my %row = map { ($_->{file} . ($_->{recurrence_id} // '')) => $_ } @{ $ann->tx->res->json->{items} };
is_deeply $row{'dentist.ics'}, { calendar => 'family', calendar_name => 'Family', color => '#FF0000', file => 'dentist.ics', uid => 'dentist', etag => $dentist_etag, title => 'Dentist', location => 'Main St, 3', description => "bring the card\nand smile",
                                 start => '2026-01-20T16:00:00+01:00', end => '2026-01-20T17:00:00+01:00', all_day => Mojo::JSON->false, recurring => Mojo::JSON->false, recurrence_id => undef, changed => Mojo::JSON->false,
                                 occurrence_key => undef, alarms => [ { minutes_before => 30, action => "display" } ], organizer => undef, attendees => [], is_organizer => Mojo::JSON->true }, 'a UTC event in the account\'s zone, with its offset; the description along';
is $row{'bday.ics'}{start}, '2026-01-15', 'a whole day: a date'; is $row{'bday.ics'}{end}, '2026-01-16', 'its end exclusive'; is $row{'bday.ics'}{all_day}, Mojo::JSON->true;
is $row{'trip.ics'}{start}, '2026-01-30'; is $row{'trip.ics'}{end}, '2026-02-02', 'a three-day trip: one row, not one per day'; is scalar(grep { $_->{file} eq 'trip.ics' } @{ $ann->tx->res->json->{items} }), 1;
is $row{'call.ics'}{start}, '2026-01-21T15:00:00+01:00', 'New York 09:00 is 15:00 in Berlin';
my @standups = sort map { $_->{start} } grep { $_->{file} eq 'standup.ics' } @{ $ann->tx->res->json->{items} };
is_deeply \@standups, [ map { "2026-01-${_}T09:00:00+01:00" } qw(05 07 12 14 19 21) ], 'a series: every occurrence of the range';
ok !defined $row{'standup.ics'}{recurrence_id}, 'the first occurrence is the series: no recurrence_id';
is $row{'standup.ics20260107T090000'}{recurrence_id}, '20260107T090000', 'every other occurrence names itself by its key'; is $row{'standup.ics20260107T090000'}{recurring}, Mojo::JSON->true;
is_deeply [ sort map { $_->{start} } grep { $_->{file} eq 'sprint.ics' } @{ $ann->tx->res->json->{items} } ], [ map { "2026-01-${_}T14:00:00+01:00" } qw(26 27 29 30) ], 'an EXDATE leaves a day out';
is $ann->tx->res->json->{total}, scalar @{ $ann->tx->res->json->{items} }, 'total counts the rows';
$ann->get_ok('/app/api/events?from=2026-01-01&to=2026-01-31&calendar=work')->status_is(200); is_deeply [ sort keys %{ { map { $_->{calendar} => 1 } @{ $ann->tx->res->json->{items} } } } ], ['work'], 'one calendar';
$ann->get_ok('/app/api/events')->status_is(200)->json_has('/from')->json_has('/to', 'no range: today and thirty days on');
$ann->get_ok('/app/api/events?from=2026-13-01')->status_is(400)->json_is('/error' => 'from is not a date (YYYY-MM-DD)');
$ann->get_ok('/app/api/events?from=2026-01-31&to=2026-01-01')->status_is(400)->json_is('/error' => 'to is before from');
$ann->get_ok('/app/api/events?from=2026-01-01&to=2028-01-01')->status_is(400)->json_is('/error' => 'the range is 400 days at most');
$ann->get_ok('/app/api/events?calendar=nope')->status_is(404)->json_is('/error' => 'No such calendar.');

# one event, one occurrence
$ann->get_ok('/app/api/events/family/dentist.ics')->status_is(200)->json_is('/title' => 'Dentist')->json_is('/start' => '2026-01-20T16:00:00+01:00')->json_is('/end' => '2026-01-20T17:00:00+01:00')
    ->json_is('/description' => "bring the card\nand smile")->json_is('/location' => 'Main St, 3')->json_is('/repeat' => 'none')->json_is('/rrule' => undef)->json_is('/etag' => $dentist_etag)->json_is('/sequence' => 2)
    ->json_is('/created' => '2025-01-01T00:00:00Z')->json_is('/recurrence_id' => undef)->json_is('/changed' => Mojo::JSON->false)->json_is('/all_day' => Mojo::JSON->false)->json_is('/changed_occurrences' => 0);
$ann->get_ok('/app/api/events/family/bday.ics')->status_is(200)->json_is('/start' => '2026-01-15')->json_is('/end' => '2026-01-16')->json_is('/all_day' => Mojo::JSON->true, 'a whole day read back: the end exclusive again');
$ann->get_ok('/app/api/events/work/standup.ics')->status_is(200)->json_is('/repeat' => 'custom')->json_is('/rrule' => 'FREQ=WEEKLY;BYDAY=MO,WE;COUNT=6')->json_is('/recurring' => Mojo::JSON->true)->json_is('/start' => '2026-01-05T09:00:00+01:00', 'a rule the app does not write itself: custom, the rule shown');
$ann->get_ok('/app/api/events/work/standup.ics?recurrence_id=20260107T090000')->status_is(200)->json_is('/recurrence_id' => '20260107T090000')->json_is('/start' => '2026-01-07T09:00:00+01:00')->json_is('/end' => '2026-01-07T09:15:00+01:00')->json_is('/changed' => Mojo::JSON->false, 'one occurrence: the series\' fields on that day');
$ann->get_ok('/app/api/events/work/standup.ics?recurrence_id=20260108T090000')->status_is(404)->json_is('/error' => 'No such occurrence of that event.');
$ann->get_ok('/app/api/events/family/nope.ics')->status_is(404)->json_is('/error' => 'No such event.');
$ann->get_ok('/app/api/events/nope/dentist.ics')->status_is(404)->json_is('/error' => 'No such calendar.');

# add: a timed event with an offset, one in UTC, one without a zone (the account's), a whole day, a series; what is refused
my $n = @{ $dav->{calls} };
$ann->post_ok('/app/api/events' => \%bearer => json => { calendar => 'family', title => 'Lunch', start => '2026-01-22T12:00:00+01:00', location => 'Cafe' })->status_is(201)
    ->json_is('/title' => 'Lunch')->json_is('/start' => '2026-01-22T12:00:00+01:00')->json_is('/end' => '2026-01-22T13:00:00+01:00', 'no end: an hour on')->json_is('/calendar' => 'family')->json_is('/location' => 'Cafe')->json_is('/all_day' => Mojo::JSON->false)->json_has('/etag');
my ($put) = grep { $_->[0] eq 'PUT' } @{ $dav->{calls} }[$n .. $#{ $dav->{calls} }];
like $put->[2], qr{^/ann%40home\.test/family/[0-9a-f]{32}\.ics$}, 'PUT into the calendar, a new file'; is_deeply $put->[4], { create => 1 }, 'If-None-Match: *';
like $put->[3], qr/^DTSTART;TZID=Europe\/Berlin:20260122T120000\r$/m, 'written with the account\'s TZID'; like $put->[3], qr/^DTEND;TZID=Europe\/Berlin:20260122T130000\r$/m; like $put->[3], qr/^LOCATION:Cafe\r$/m;
my $lunch = $ann->tx->res->json->{file};
$ann->post_ok('/app/api/events' => \%bearer => json => { title => 'Early', start => '2026-01-22T08:30Z', end => '2026-01-22T09:00:00Z' })->status_is(201)->json_is('/start' => '2026-01-22T09:30:00+01:00')->json_is('/end' => '2026-01-22T10:00:00+01:00')->json_is('/calendar' => 'family', 'Z honoured; no calendar named: the first');
$ann->post_ok('/app/api/events' => \%bearer => json => { title => 'Plain', start => '2026-01-22 18:00', end => '2026-01-22 19:30' })->status_is(201)->json_is('/start' => '2026-01-22T18:00:00+01:00')->json_is('/end' => '2026-01-22T19:30:00+01:00', 'no offset: the account\'s zone');
$ann->post_ok('/app/api/events' => \%bearer => json => { title => 'Fair', start => '2026-02-03', calendar => 'work' })->status_is(201)->json_is('/all_day' => Mojo::JSON->true)->json_is('/start' => '2026-02-03')->json_is('/end' => '2026-02-04', 'a date as start: a whole day, a day long');
like $dav->{calls}[-2][3], qr/^DTSTART;VALUE=DATE:20260203\r$/m, 'written as a DATE'; like $dav->{calls}[-2][3], qr/^DTEND;VALUE=DATE:20260204\r$/m;
$ann->post_ok('/app/api/events' => \%bearer => json => { title => 'Show', start => '2026-02-05T20:00', all_day => Mojo::JSON->true, end => '2026-02-07' })->status_is(201)->json_is('/start' => '2026-02-05')->json_is('/end' => '2026-02-07', 'all_day true over a date-time: the date');
$ann->post_ok('/app/api/events' => \%bearer => json => { title => 'Yoga', start => '2026-02-06T10:00', end => '2026-02-06T11:00', repeat => 'weekly' })->status_is(201)->json_is('/recurring' => Mojo::JSON->true)->json_is('/repeat' => 'weekly');
like $dav->{calls}[-2][3], qr/^RRULE:FREQ=WEEKLY\r$/m, 'the rule written';
my $yoga = $ann->tx->res->json->{file};
$n = @{ $dav->{calls} };
$ann->post_ok('/app/api/events' => \%bearer => json => { start => '2026-01-22T12:00' })->status_is(400)->json_is('/error' => 'A title is needed.');
$ann->post_ok('/app/api/events' => \%bearer => json => { title => 'x' })->status_is(400)->json_is('/error' => 'start is required: a date (YYYY-MM-DD) for a whole day, else a date-time');
$ann->post_ok('/app/api/events' => \%bearer => json => { title => 'x', start => 'tomorrow' })->status_is(400)->json_like('/error' => qr/^start is not a date/);
$ann->post_ok('/app/api/events' => \%bearer => json => { title => 'x', start => '2026-01-22T12:00', end => '2026-01-22T11:00' })->status_is(400)->json_is('/error' => 'The end is not after the start.');
$ann->post_ok('/app/api/events' => \%bearer => json => { title => 'x', start => '2026-01-22', end => '2026-01-21' })->status_is(400)->json_is('/error' => 'The end is before the start.');
$ann->post_ok('/app/api/events' => \%bearer => json => { title => 'x', start => '2026-01-22', calendar => 'nope' })->status_is(404)->json_is('/error' => 'No such calendar.');
$ann->post_ok('/app/api/events' => \%bearer => json => { title => [1], start => '2026-01-22' })->status_is(400)->json_is('/error' => 'title is text');
is scalar(grep { $_->[0] eq 'PUT' } @{ $dav->{calls} }[$n .. $#{ $dav->{calls} }]), 0, 'nothing written for what was refused';

# change: a key given is set, the rest stays; a start alone moves the end; If-Match with the stored etag, or the one given
$ann->patch_ok("/app/api/events/family/dentist.ics" => \%bearer => json => { title => 'Dentist (moved)' })->status_is(200)->json_is('/title' => 'Dentist (moved)')->json_is('/start' => '2026-01-20T16:00:00+01:00')->json_is('/end' => '2026-01-20T17:00:00+01:00')->json_is('/location' => 'Main St, 3')->json_is('/sequence' => 3);
isnt $ann->tx->res->json->{etag}, $dentist_etag, 'a new etag'; my $dentist2 = $ann->tx->res->json->{etag};
is $dav->{calls}[-2][4]{etag}, $dentist_etag, 'PUT with If-Match: the stored etag when none was given';
like $dav->{calls}[-2][3], qr/^BEGIN:VALARM\r$/m, 'the alarm a client set stays'; like $dav->{calls}[-2][3], qr/^DTSTART:20260120T150000Z\r$/m, 'UTC stays UTC';
$ann->patch_ok("/app/api/events/family/dentist.ics" => \%bearer => json => { start => '2026-01-21T16:00:00+01:00' })->status_is(200)->json_is('/start' => '2026-01-21T16:00:00+01:00')->json_is('/end' => '2026-01-21T17:00:00+01:00', 'a start alone: the end moves with it');
$ann->patch_ok("/app/api/events/family/dentist.ics" => \%bearer => json => { title => 'Stale', etag => $dentist_etag })->status_is(409)->json_like('/error' => qr/changed somewhere else/)->json_is('/current/title' => 'Dentist (moved)', 'a stale etag: refused, the stored event shown');
$ann->patch_ok("/app/api/events/family/dentist.ics" => \%bearer => json => { all_day => Mojo::JSON->true })->status_is(200)->json_is('/all_day' => Mojo::JSON->true)->json_is('/start' => '2026-01-21')->json_is('/end' => '2026-01-22', 'made a whole day: its date, a day long');
$ann->patch_ok("/app/api/events/family/dentist.ics" => \%bearer => json => { end => '2026-01-20' })->status_is(400)->json_is('/error' => 'The end is before the start.');
$ann->patch_ok("/app/api/events/family/bday.ics" => \%bearer => json => { end => '2026-01-18' })->status_is(200)->json_is('/end' => '2026-01-18', 'a whole day stretched');
like $dav->{calls}[-2][3], qr/^DTEND;VALUE=DATE:20260118\r$/m;
# one occurrence of a series changed on its own: an override in the same file; the list and the event show it
$ann->patch_ok('/app/api/events/work/standup.ics?recurrence_id=20260107T090000' => \%bearer => json => { title => 'Standup (late)', start => '2026-01-07T10:00:00+01:00' })->status_is(200)
    ->json_is('/title' => 'Standup (late)')->json_is('/start' => '2026-01-07T10:00:00+01:00')->json_is('/end' => '2026-01-07T10:15:00+01:00')->json_is('/recurrence_id' => '20260107T090000')->json_is('/changed' => Mojo::JSON->true)->json_is('/changed_occurrences' => 1);
my $file = $dav->item('ann@home.test', 'work', 'standup.ics')->{text};
like $file, qr/^RECURRENCE-ID;TZID=Europe\/Berlin:20260107T090000\r$/m, 'a RECURRENCE-ID override, as RFC 5545 has it'; like $file, qr/^RRULE:FREQ=WEEKLY;BYDAY=MO,WE;COUNT=6\r$/m, 'the master keeps its rule';
$ann->get_ok('/app/api/events/work/standup.ics')->status_is(200)->json_is('/title' => 'Standup')->json_is('/changed_occurrences' => 1, 'the series itself as it was');
$ann->get_ok('/app/api/events?from=2026-01-05&to=2026-01-08&calendar=work')->status_is(200);
my ($late) = grep { ($_->{recurrence_id} // '') eq '20260107T090000' } @{ $ann->tx->res->json->{items} };
is $late->{title}, 'Standup (late)'; is $late->{changed}, Mojo::JSON->true, 'the list shows the changed occurrence'; is $late->{start}, '2026-01-07T10:00:00+01:00';
$ann->patch_ok('/app/api/events/work/standup.ics?recurrence_id=20260108T090000' => \%bearer => json => { title => 'x' })->status_is(404);
$ann->patch_ok("/app/api/events/family/dentist.ics" => \%bearer => 'no')->status_is(400)->json_is('/error' => 'the body must be a JSON object');

# delete: one occurrence (an EXDATE), a whole event, a stale etag, gone already
$ann->delete_ok('/app/api/events/work/standup.ics?recurrence_id=20260112T090000' => \%bearer)->status_is(200)->json_is('/deleted' => 'occurrence')->json_is('/recurrence_id' => '20260112T090000');
like $dav->item('ann@home.test', 'work', 'standup.ics')->{text}, qr/^EXDATE;TZID=Europe\/Berlin:20260112T090000\r$/m, 'an EXDATE on the master';
$ann->get_ok('/app/api/events?from=2026-01-12&to=2026-01-12&calendar=work')->status_is(200)->json_is('/total' => 0, 'and the day is empty');
$ann->get_ok('/app/api/events/work/standup.ics')->status_is(200)->json_is('/excluded_occurrences' => 1);
$ann->delete_ok('/app/api/events/family/bday.ics?etag=%22stale%22' => \%bearer)->status_is(409)->json_like('/error' => qr/changed somewhere else/, 'a stale etag refuses the deletion');
$ann->delete_ok('/app/api/events/family/bday.ics' => \%bearer)->status_is(200)->json_is('/deleted' => 'event')->json_is('/ok' => Mojo::JSON->true);
ok !$dav->item('ann@home.test', 'family', 'bday.ics'), 'the file is gone';
$ann->delete_ok('/app/api/events/family/bday.ics' => \%bearer)->status_is(200)->json_is('/gone' => Mojo::JSON->true, 'gone already: said, not an error');
$ann->delete_ok("/app/api/events/family/$yoga" => \%bearer)->status_is(200)->json_is('/deleted' => 'series', 'a series goes whole');
$ann->delete_ok('/app/api/events/work/standup.ics?recurrence_id=20260108T090000' => \%bearer)->status_is(404);
$ann->delete_ok('/app/api/events/family/dentist.ics')->status_is(403, 'a DELETE needs the bearer or our Origin too');

# Radicale down: 503 in words, on every route
$dav->{down} = 1;
$ann->get_ok('/app/api/calendars')->status_is(503)->json_like('/error' => qr/^The calendar server did not answer: /);
$ann->post_ok('/app/api/events' => \%bearer => json => { title => 'x', start => '2026-01-22' })->status_is(503);
$dav->{down} = 0;

# the settings: the realm's zone and week start, the account's switches (null without the table), the PUT
$ann->get_ok('/app/api/settings')->status_is(200)->json_is('/timezone' => 'Europe/Berlin')->json_is('/week_start' => 'monday')->json_is('/mail_links' => undef)->json_is('/ai' => Mojo::JSON->false, 'no mail-links table reachable: null; the AI off');
my $links = FakeLinks->new;
my $ann2 = cal_app(as => 'ann@home.test', links => $links, fcfg => { week_start => 'sunday', ai => { enabled => 1 } });
$ann2->get_ok('/app/api/settings')->status_is(200)->json_is('/week_start' => 'sunday')->json_is('/mail_links' => { enabled => Mojo::JSON->false, auto_propose => Mojo::JSON->false })->json_is('/ai' => Mojo::JSON->false, 'the AI on in the config but no service here: ai false');
$ann2->put_ok('/app/api/settings' => \%bearer => json => { mail_links => Mojo::JSON->true })->status_is(200)->json_is('/mail_links/enabled' => Mojo::JSON->true);
is $links->{settings}{7}{links}, 1, 'the switch set for the account';
$ann2->put_ok('/app/api/settings' => \%bearer => json => { mail_links => Mojo::JSON->true, auto_propose => Mojo::JSON->true })->status_is(400)->json_like('/error' => qr/agreed to on the calendar's settings page/);
$links->{settings}{7}{auto} = 1;
$ann2->put_ok('/app/api/settings' => \%bearer => json => { mail_links => Mojo::JSON->false })->status_is(200)->json_is('/mail_links/enabled' => Mojo::JSON->false)->json_is('/mail_links/auto_propose' => Mojo::JSON->false, 'links off takes the automatic proposals off too');
is_deeply $links->{auto_calls}[-1], [ 7, undef ], 'set_auto(undef)';
$ann2->put_ok('/app/api/settings' => \%bearer => json => {})->status_is(400)->json_is('/error' => 'mail_links is required: true or false');

# the suggestions: 404 with the AI off; the list, save (an event in the first calendar), dismiss
$ann->get_ok('/app/api/suggestions')->status_is(404)->json_like('/error' => qr/AI is not turned on/);
my $tok = 'a' x 64;
push @{ $links->{suggestions} }, { token => $tok, subject => 'Dinner on Saturday?', sender => 'Bob <bob@home.test>', proposal => { event => 1, title => "Dinner at Bob's", start => '2026-01-24T19:00', end => '2026-01-24T21:00', all_day => 0, location => 'Main St 3', kind => 'meal', why => 'a day and a time', confidence => 'high', timezone => 'Europe/Berlin' } };
$ann2->get_ok('/app/api/suggestions')->status_is(200)->json_is('/total' => 1)->json_is('/items/0/token' => $tok)->json_is('/items/0/title' => "Dinner at Bob's")->json_is('/items/0/when' => '2026-01-24 19:00')->json_is('/items/0/where' => 'Main St 3')->json_is('/items/0/dated' => 1)->json_is('/items/0/sender' => 'Bob <bob@home.test>');
$ann2->post_ok("/app/api/suggestions/$tok/save" => \%bearer)->status_is(201)->json_is('/title' => "Dinner at Bob's")->json_is('/start' => '2026-01-24T19:00:00+01:00')->json_is('/end' => '2026-01-24T21:00:00+01:00')->json_is('/calendar' => 'family', 'saved into the first calendar');
is scalar @{ $links->{events}{$tok} }, 1, 'the link remembers the event made';
$ann2->post_ok("/app/api/suggestions/$tok/save" => \%bearer)->status_is(409)->json_is('/error' => 'You already made an event from that mail.');
$ann2->get_ok('/app/api/suggestions')->status_is(200)->json_is('/total' => 0, 'a saved suggestion is not waiting any more');
$ann2->post_ok('/app/api/suggestions/' . ('b' x 64) . '/dismiss' => \%bearer)->status_is(404);
push @{ $links->{suggestions} }, { token => 'c' x 64, subject => 'Sale', sender => 'shop@home.test', proposal => { event => 1, title => 'Sale', start => '2026-02-01', all_day => 1 } };
$ann2->post_ok('/app/api/suggestions/' . ('c' x 64) . '/dismiss' => \%bearer)->status_is(200)->json_is('/ok' => Mojo::JSON->true);
is $links->{dismissed}[-1], 'c' x 64, 'dismissed';
# the list says the mail's Message-ID (null when none was recorded); save with edited fields (an app's "Edit calendar entry")
my $tok_e = 'd' x 64;
push @{ $links->{suggestions} }, { token => $tok_e, subject => 'Dinner', sender => 'Bob <bob@home.test>', message_id => ' <dn1@home.test> ', proposal => { event => 1, title => 'Dinner', start => '2026-01-24T19:00', end => '2026-01-24T21:00', all_day => 0, location => 'Main St 3', timezone => 'Europe/Berlin' } };
push @{ $links->{suggestions} }, { token => 'e' x 64, subject => 'Someday', sender => 'Bob <bob@home.test>', proposal => { event => 1, title => 'Someday', all_day => 0 } };
$ann2->get_ok('/app/api/suggestions')->status_is(200)->json_is('/items/0/message_id' => '<dn1@home.test>', 'the Message-ID, trimmed')->json_is('/items/1/message_id' => undef)->json_is('/items/1/dated' => 0);
$ann2->post_ok("/app/api/suggestions/$tok_e/save" => \%bearer => json => { color => 'red' })->status_is(400)->json_is('/error' => 'A suggestion is saved with title, start, end, location, all_day and description; color is not among them.');
$ann2->post_ok("/app/api/suggestions/$tok_e/save" => \%bearer => json => { calendar => 'nope' })->status_is(404)->json_is('/error' => 'No such calendar: nope is not one of your calendars (calendar-list names them).', 'an unknown calendar: 404 in words');
$ann2->post_ok("/app/api/suggestions/$tok_e/save?calendar=nope" => \%bearer)->status_is(404, 'the query form too');
$ann2->post_ok("/app/api/suggestions/$tok_e/save" => \%bearer => json => { start => 'soon' })->status_is(400)->json_like('/error' => qr/^start is not a date/);
$ann2->post_ok("/app/api/suggestions/$tok_e/save" => \%bearer => json => { end => '2026-01-24T18:00:00+01:00' })->status_is(400)->json_is('/error' => 'The end is not after the start.');
$ann2->post_ok("/app/api/suggestions/$tok_e/save" => \%bearer => json => [1])->status_is(400)->json_is('/error' => 'the body must be a JSON object');
is scalar @{ $links->{events}{$tok_e} // [] }, 0, 'nothing saved by a refusal';
$ann2->post_ok("/app/api/suggestions/$tok_e/save" => \%bearer => json => { title => 'Dinner with Bob', start => '2026-01-24T19:30:00+01:00', location => 'Bob\'s', description => 'Bring wine.' })->status_is(201)
  ->json_is('/title' => 'Dinner with Bob')->json_is('/start' => '2026-01-24T19:30:00+01:00')->json_is('/end' => '2026-01-24T21:30:00+01:00', 'a start alone moves the end, the length kept')
  ->json_is('/location' => "Bob's")->json_is('/description' => 'Bring wine.')->json_is('/calendar' => 'family');
is scalar @{ $links->{events}{$tok_e} }, 1, 'the link remembers the event made from the edited suggestion';
$ann2->get_ok('/app/api/suggestions')->status_is(200)->json_is('/total' => 1, 'the saved one left the pending list')->json_is('/items/0/token' => 'e' x 64);
$ann2->post_ok('/app/api/suggestions/' . ('e' x 64) . '/save' => \%bearer => json => { title => 'Someday' })->status_is(400)->json_is('/error' => 'The proposal has no date: send start (a date, or a date-time) to save it.');
$ann2->post_ok('/app/api/suggestions/' . ('e' x 64) . '/save' => \%bearer => json => { start => '2026-02-03', all_day => Mojo::JSON->true, calendar => 'work' })->status_is(201)->json_is('/title' => 'Someday')->json_is('/all_day' => Mojo::JSON->true)->json_is('/start' => '2026-02-03')->json_is('/end' => '2026-02-04', 'an undated proposal saved with the start given')
  ->json_is('/calendar' => 'work', 'saved into the calendar named, not the first');
# with no edits, only the calendar: the proposal as it is, into that calendar
push @{ $links->{suggestions} }, { token => 'f' x 64, subject => 'Lunch', sender => 'Bob <bob@home.test>', proposal => { event => 1, title => 'Lunch', start => '2026-01-26T12:00', end => '2026-01-26T13:00', all_day => 0, timezone => 'Europe/Berlin' } };
$ann2->post_ok('/app/api/suggestions/' . ('f' x 64) . '/save?calendar=work' => \%bearer)->status_is(201)->json_is('/title' => 'Lunch')->json_is('/calendar' => 'work')->json_is('/start' => '2026-01-26T12:00:00+01:00');

# ================================================================================================================
# (2) the contacts app's JSON family
# ================================================================================================================
my $cdav = FakeDAV->new;
sub contacts_app (%o) {
    my $t = Test::Mojo->new('Hearth::Contacts::App');
    $t->app->hearth({ base_domain => 'home.test', features => { contacts => { %{ $o{fcfg} // {} } }, calendar => { enabled => 1 }, login => { enabled => 1 } } });
    $t->app->dav($cdav);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'contacts.home.test'); $tx->req->headers->header('X-Hearth-Email' => $o{as}) if $o{as}; $tx->req->headers->header('X-Hearth-Account' => 7) if $o{as} });
    return $t;
}
my $cn = contacts_app();
$cn->get_ok('/api/contacts')->status_is(401)->json_is('/error' => 'not signed in');
my $ca = contacts_app(as => 'ann@home.test');
$ca->post_ok('/api/contacts' => json => { given => 'x' })->status_is(403)->json_like('/error' => qr/did not come from a page/);
$ca->get_ok('/api/books')->status_is(200)->json_is('/total' => 0)->json_is('/items' => [])->json_is('/trash' => undef, 'no address book yet');
$ca->get_ok('/api/contacts')->status_is(200)->json_is('/total' => 0)->json_is('/items' => [])->json_is('/next' => undef);
# add: the first card makes the book "Contacts"; the card written as a phone writes it
$n = @{ $cdav->{calls} };
$ca->post_ok('/api/contacts' => \%bearer => json => { given => 'Ann', family => 'Other', emails => ['ann@example.com'], tels => [ { value => '+1 555 0100', type => 'cell' } ], org => 'Example Ltd', labels => ['Friends'], birthday => '1990-04-12',
                                                       addresses => [ { street => 'Main St 3', city => 'Springfield', code => '12345', type => 'home' } ], note => " Likes tea.\r\n" })->status_is(201)
    ->json_is('/name' => 'Ann Other')->json_is('/n' => { family => 'Other', given => 'Ann', additional => '', prefix => '', suffix => '' })->json_is('/email' => 'ann@example.com')->json_is('/tel' => '+1 555 0100')
    ->json_is('/emails/0' => { value => 'ann@example.com', type => 'other', pref => Mojo::JSON->true })->json_is('/tels/0/type' => 'cell')->json_is('/org' => 'Example Ltd')->json_is('/labels' => ['Friends'])->json_is('/birthday' => '1990-04-12')
    ->json_is('/addresses/0/street' => 'Main St 3')->json_is('/addresses/0/text' => "Main St 3\nSpringfield 12345")->json_is('/note' => 'Likes tea.')->json_is('/starred' => Mojo::JSON->false)->json_is('/book' => 'contacts')->json_is('/has_photo' => Mojo::JSON->false)->json_is('/photo' => undef)->json_is('/trashed' => undef)->json_is('/version' => '3.0');
my $uid = $ca->tx->res->json->{uid}; like $uid, qr/^[0-9a-f]{32}$/, 'a uid of its own'; my $etag1 = $ca->tx->res->json->{etag};
my @since = @{ $cdav->{calls} }[$n .. $#{ $cdav->{calls} }];
is_deeply [ @{ (grep { $_->[0] eq 'MKCOL' } @since)[0] }[1 .. 3] ], [ 'ann@home.test', '/ann%40home.test/contacts/', 'Contacts' ], 'the first address book, made as Contacts';
my ($cput) = grep { $_->[0] eq 'PUT' } @since;
is $cput->[2], "/ann%40home.test/contacts/$uid.vcf", 'PUT into it'; like $cput->[3], qr/^FN:Ann Other\r$/m; like $cput->[3], qr/^N:Other;Ann;;;\r$/m; like $cput->[3], qr/^TEL;TYPE=cell,pref:\+1 555 0100\r$/m; like $cput->[3], qr/^CATEGORIES:Friends\r$/m; like $cput->[3], qr/^BDAY:1990-04-12\r$/m;
$ca->post_ok('/api/contacts' => \%bearer => json => { name => 'Bob Builder', emails => [ { value => 'bob@example.com', type => 'work' } ], starred => Mojo::JSON->true })->status_is(201)->json_is('/name' => 'Bob Builder')->json_is('/n/given' => '', 'a name as one piece: FN alone')->json_is('/starred' => Mojo::JSON->true)->json_is('/emails/0/type' => 'work');
my $bob = $ca->tx->res->json->{uid};
$ca->post_ok('/api/contacts' => \%bearer => json => {})->status_is(400)->json_is('/error' => 'A name, a company, an email address or a phone number is needed.');
$ca->post_ok('/api/contacts' => \%bearer => json => { given => 'x', emails => 'not a list' })->status_is(400)->json_like('/error' => qr/^emails is a list/);
$ca->post_ok('/api/contacts' => \%bearer => json => { given => 'x', emails => ['nope'] })->status_is(400)->json_is('/error' => 'An email address does not look like one.');
$ca->post_ok('/api/contacts' => \%bearer => json => { given => 'x', birthday => 'April' })->status_is(400)->json_like('/error' => qr/^The birthday is not a date/);
$ca->post_ok('/api/contacts' => \%bearer => json => { given => 'x', labels => 'Friends' })->status_is(400)->json_is('/error' => 'labels is a list of names');
# the books and the list: filters, paging
$ca->get_ok('/api/books')->status_is(200)->json_is('/total' => 1)->json_is('/items/0' => { slug => 'contacts', name => 'Contacts', contacts => 2 })->json_is('/trash' => undef);
$ca->get_ok('/api/contacts')->status_is(200)->json_is('/total' => 2)->json_is('/items/0/name' => 'Ann Other')->json_is('/items/1/name' => 'Bob Builder')->json_is('/offset' => 0)->json_is('/limit' => 100)->json_is('/next' => undef);
is_deeply [ sort keys %{ $ca->tx->res->json->{items}[0] } ], [ sort qw(uid name email tel emails tels org title nickname starred labels birthday has_photo book updated etag) ], 'a summary: the list\'s fields';
$ca->get_ok('/api/contacts?q=ann')->status_is(200)->json_is('/total' => 1)->json_is('/items/0/uid' => $uid);
$ca->get_ok('/api/contacts?q=5550100')->status_is(200)->json_is('/total' => 1, 'digits find a phone');
$ca->get_ok('/api/contacts?q=zzz')->status_is(200)->json_is('/total' => 0)->json_is('/items' => []);
$ca->get_ok('/api/contacts?label=friends')->status_is(200)->json_is('/total' => 1)->json_is('/items/0/uid' => $uid, 'a label, whatever its case');
$ca->get_ok('/api/contacts?starred=1')->status_is(200)->json_is('/total' => 1)->json_is('/items/0/uid' => $bob);
$ca->get_ok('/api/contacts?limit=1')->status_is(200)->json_is('/total' => 2)->json_is('/items/0/uid' => $uid)->json_is('/next' => 1)->json_is('/limit' => 1);
$ca->get_ok('/api/contacts?limit=1&offset=1')->status_is(200)->json_is('/items/0/uid' => $bob)->json_is('/next' => undef, 'the last page');
$ca->get_ok('/api/contacts?limit=9999&offset=5')->status_is(200)->json_is('/limit' => 500)->json_is('/items' => [], 'past the end: nothing, no error');
# one card, as JSON and as a .vcf
$ca->get_ok("/api/contacts/$uid")->status_is(200)->json_is('/uid' => $uid)->json_is('/name' => 'Ann Other')->json_is('/etag' => $etag1)->json_is('/org_units' => [])->json_is('/urls' => []);
$ca->get_ok("/api/contacts/$uid" => { Accept => 'text/vcard' })->status_is(200)->content_type_like(qr{^text/vcard})->content_like(qr/^BEGIN:VCARD\r\n/)->content_like(qr/^FN:Ann Other\r$/m)->header_is('Content-Disposition' => 'attachment; filename="ann-other.vcf"', 'Accept: text/vcard: the card itself');
$ca->get_ok("/api/contacts/$uid/vcard")->status_is(200)->content_type_like(qr{^text/vcard})->content_like(qr/^EMAIL;TYPE=pref:ann\@example\.com\r$/m, 'the .vcf route');
$ca->get_ok('/api/contacts/nope')->status_is(404)->json_is('/error' => 'No such contact.'); $ca->get_ok('/api/contacts/nope/vcard')->status_is(404);
# change: a key given is set, the rest stays; a list given replaces its list; a stale etag refused with the stored card
$ca->patch_ok("/api/contacts/$uid" => \%bearer => json => { title => 'Engineer' })->status_is(200)->json_is('/title' => 'Engineer')->json_is('/email' => 'ann@example.com')->json_is('/labels' => ['Friends'])->json_is('/org' => 'Example Ltd', 'the rest stays');
isnt $ca->tx->res->json->{etag}, $etag1, 'a new etag'; is $cdav->{calls}[-1][4]{etag}, $etag1, 'If-Match: the stored etag';
like $cdav->{calls}[-1][3], qr/^TITLE:Engineer\r$/m; like $cdav->{calls}[-1][3], qr/^CATEGORIES:Friends\r$/m;
$ca->patch_ok("/api/contacts/$uid" => \%bearer => json => { title => 'Nope', etag => $etag1 })->status_is(409)->json_like('/error' => qr/changed somewhere else/)->json_is('/current/title' => 'Engineer', 'a stale etag: refused, the stored card shown');
$ca->patch_ok("/api/contacts/$uid" => \%bearer => json => { emails => [], starred => Mojo::JSON->true })->status_is(200)->json_is('/emails' => [])->json_is('/email' => '')->json_is('/starred' => Mojo::JSON->true, 'a list given replaces its list; starred set along');
$ca->patch_ok("/api/contacts/$uid" => \%bearer => json => { emails => [ 'ann@example.com', { value => 'a.other@example.com', type => 'work', pref => 1 } ], starred => Mojo::JSON->false })->status_is(200)->json_is('/emails/1/pref' => Mojo::JSON->true)->json_is('/emails/0/pref' => Mojo::JSON->false)->json_is('/starred' => Mojo::JSON->false);
$ca->patch_ok("/api/contacts/$uid" => \%bearer => json => { given => '', family => '', name => 'Ann O.' })->status_is(200)->json_is('/name' => 'Ann O.', 'the parts emptied, a name as one piece');
$ca->patch_ok("/api/contacts/$uid" => \%bearer => json => { given => 'Ann', family => 'Other' })->status_is(200)->json_is('/name' => 'Ann Other');
$ca->patch_ok("/api/contacts/nope" => \%bearer => json => { title => 'x' })->status_is(404);
# labels and favorites
$ca->post_ok("/api/contacts/$uid/labels" => \%bearer => json => { labels => [ 'Work', 'friends', 'Starred' ] })->status_is(200)->json_is('/labels' => [ 'Friends', 'Work' ], 'added, the ones there kept, a label known in another case not twice, Starred never a label');
$ca->get_ok('/api/labels')->status_is(200)->json_is('/items' => [ { name => 'Friends', count => 1 }, { name => 'Work', count => 1 } ])->json_is('/total' => 2);
$ca->delete_ok("/api/contacts/$uid/labels/work" => \%bearer)->status_is(200)->json_is('/labels' => ['Friends'], 'taken off, whatever the case');
$ca->delete_ok("/api/contacts/$uid/labels/Nope" => \%bearer)->status_is(404)->json_like('/error' => qr/does not carry the label/);
$ca->post_ok("/api/contacts/$uid/labels" => \%bearer => json => {})->status_is(400)->json_like('/error' => qr/^labels is required/);
$ca->post_ok("/api/contacts/$uid/star" => \%bearer)->status_is(200)->json_is('/starred' => Mojo::JSON->true)->json_has('/etag');
like $cdav->{calls}[-1][3], qr/^CATEGORIES:Friends,Starred\r$/m, 'Starred among the categories, as a phone shows a group';
$ca->get_ok('/api/contacts?starred=1')->status_is(200)->json_is('/total' => 2);
$ca->delete_ok("/api/contacts/$uid/star" => \%bearer)->status_is(200)->json_is('/starred' => Mojo::JSON->false);
$ca->get_ok("/api/contacts/$uid")->status_is(200)->json_is('/starred' => Mojo::JSON->false)->json_is('/labels' => ['Friends']);
# the trash and back
$ca->delete_ok("/api/contacts/$uid" => \%bearer)->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/uid' => $uid)->json_is('/trashed' => Mojo::JSON->true)->json_is('/days' => 30);
ok $cdav->item('ann@home.test', 'trash', "$uid.vcf"), 'the card is in the Trash book'; ok !$cdav->item('ann@home.test', 'contacts', "$uid.vcf"), 'and not in its own';
$ca->get_ok('/api/books')->status_is(200)->json_is('/trash' => { slug => 'trash', name => 'Trash', contacts => 1 })->json_is('/items/0/contacts' => 1);
$ca->get_ok('/api/trash')->status_is(200)->json_is('/total' => 1)->json_is('/items/0/uid' => $uid)->json_like('/items/0/trashed' => qr/^\d{4}-\d\d-\d\dT/)->json_is('/days' => 30);
$ca->get_ok('/api/contacts')->status_is(200)->json_is('/total' => 1, 'not in the list');
$ca->get_ok("/api/contacts/$uid")->status_is(200)->json_like('/trashed' => qr/^\d{4}-/)->json_is('/book' => 'trash', 'a card in the trash is answered, with trashed set');
$ca->get_ok("/api/contacts/$uid/vcard")->status_is(200, 'and its .vcf');
$ca->post_ok("/api/contacts/$bob/restore" => \%bearer)->status_is(404)->json_is('/error' => 'That contact is not in the trash.');
$ca->post_ok("/api/contacts/$uid/restore" => \%bearer)->status_is(200)->json_is('/uid' => $uid)->json_is('/book' => 'contacts')->json_is('/trashed' => undef)->json_is('/name' => 'Ann Other');
ok $cdav->item('ann@home.test', 'contacts', "$uid.vcf"), 'back in its book'; ok !$cdav->item('ann@home.test', 'trash', "$uid.vcf"), 'the trash is empty';
$ca->get_ok('/api/trash')->status_is(200)->json_is('/total' => 0);
# an import three ways: the raw body, JSON, multipart; the same file again adds nothing
my $card = vcf('UID:imported-1', 'FN:Cy Import', 'EMAIL:cy@example.com');
$ca->post_ok('/api/import' => { %bearer, 'Content-Type' => 'text/vcard' } => $card)->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/cards' => 1)->json_is('/added' => 1)->json_is('/existed' => 0)->json_is('/book' => { slug => 'contacts', name => 'Contacts' });
$ca->post_ok('/api/import' => { %bearer, 'Content-Type' => 'text/vcard' } => $card)->status_is(200)->json_is('/added' => 0)->json_is('/existed' => 1, 'the same card again: left alone');
$ca->post_ok('/api/import' => \%bearer => json => { text => vcf('UID:imported-2', 'FN:Di Import') . vcf('UID:imported-3', 'FN:Ed Import') })->status_is(200)->json_is('/cards' => 2)->json_is('/added' => 2, 'JSON {text}: two cards');
$ca->post_ok('/api/import' => \%bearer => form => { file => { content => vcf('UID:imported-4', 'FN:Fi Import'), filename => 'f.vcf' }, book => 'contacts' })->status_is(200)->json_is('/added' => 1, 'a multipart file');
$ca->post_ok('/api/import' => \%bearer => json => { text => "hello\n" })->status_is(400)->json_like('/error' => qr/^Nothing to import: the text holds no vCard/);
$ca->post_ok('/api/import' => \%bearer => json => {})->status_is(400)->json_like('/error' => qr/^text is required/);
$ca->post_ok('/api/import' => \%bearer => json => { text => $card, book => 'nope' })->status_is(404)->json_is('/error' => 'No such address book.');
$ca->get_ok('/api/contacts')->status_is(200)->json_is('/total' => 6);
$cdav->{down} = 1;
$ca->get_ok('/api/contacts')->status_is(503)->json_like('/error' => qr/^The contacts server did not answer: /);
$cdav->{down} = 0;

# ================================================================================================================
# (3) the API: the calendar and contacts abilities relayed to the apps, and the admin's mail domains
# ================================================================================================================
{
    package FakeStore;
    my %ann = (account_id => 1, email => 'ann@example.com', display_name => 'Ann', roles => ['user'], status => 'active', expires_at => '2027-01-01 00:00:00+00');
    sub new { bless { tokens => { ('r' x 48) => { %ann, kind => 'personal', scope => 'read', name => 'phone', session_id => undef },
                                  ('w' x 48) => { %ann, kind => 'session', scope => 'write', name => undef, session_id => 's1' },
                                  ('a' x 48) => { %ann, roles => [ 'admin', 'user' ], kind => 'admin', scope => 'admin', name => undef, session_id => 's2' },
                                  ('s' x 48) => { %ann, roles => [ 'admin', 'user' ], kind => 'session', scope => 'write', name => undef, session_id => 's2' } },
                      counts => { 'example.com' => { accounts => 8 }, 'ann.example.com' => { aliases => 20, blocked => 3 }, 'bob.example.com' => { aliases => 100, blocked => 11 }, 'other.example' => { accounts => 2, aliases => 5, blocked => 0 }, 'elsewhere.test' => { accounts => 1 } } }, shift }
    sub api_token_resolve ($self, $raw) { my $t = $self->{tokens}{$raw} or return undef; return { %$t } }
    sub _audit ($self, $id, $event, $details) { 1 }
    sub count_sessions ($self) { return 1 }
    sub domain_counts ($self) { return { %{ $self->{counts} } } }
    sub dbh { undef }
    package FakeRequests;
    sub new ($class, %o) { return bless { facts => [], %o }, $class }
    sub table_ok ($self) { 1 }
    sub facts ($self, %o) { return map { { %$_ } } @{ $self->{facts} } }
    package FakeApps;
    use Mojo::Base 'Mojolicious', -signatures;
    our @SEEN;
    sub startup ($self) {
        $self->mode('production');
        $self->routes->any('/*whatever' => { whatever => '' } => sub ($c) {
            my $req = $c->req;
            push @SEEN, { method => $req->method, path => $req->url->path->to_string, query => $req->url->query->to_string, host => $req->headers->host, auth => $req->headers->authorization, accept => $req->headers->accept,
                          ct => $req->headers->content_type, body => $req->body, params => { map { $_ => [ @{ $req->every_param($_) } ] } @{ $req->params->names } }, uploads => [ map { { name => $_->name, filename => $_->filename, size => $_->size } } @{ $req->uploads } ] };
            my $p = $SEEN[-1]{path};
            if ($p =~ m{/vcard$} || ($SEEN[-1]{accept} // '') =~ m{text/vcard}) { $c->res->headers->content_disposition('attachment; filename="ann-other.vcf"'); $c->res->headers->content_type('text/vcard; charset=utf-8'); return $c->render(data => "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ann\r\nEND:VCARD\r\n") }
            return $c->render(json => { seen => { method => $SEEN[-1]{method}, path => $p, query => $SEEN[-1]{query} } }, status => ($SEEN[-1]{method} eq 'POST' && $p =~ m{^/(?:app/api/events|app/api/calendars|api/contacts)$} ? 201 : 200));
        });
    }
}
sub free_port () { my $s = IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => 0, Listen => 1, ReuseAddr => 1) or die "no port: $@"; my $p = $s->sockport; close $s; return $p }
my $port = free_port();
my $fake = Mojo::Server::Daemon->new(app => FakeApps->new, listen => [ "http://127.0.0.1:$port" ], silent => 1)->start;
my $t = Test::Mojo->new('Hearth::API::App');
$t->ua->ioloop(Mojo::IOLoop->singleton); $t->ua->server->ioloop(Mojo::IOLoop->singleton);
my $app = $t->app;
$app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {}, mail => { domains => [ 'other.example', 'Example.COM' ] } } });
my $store = FakeStore->new;
$app->identity($store);
my $rq = FakeRequests->new;
$app->store_for('requests', 'Hearth::Fleet::Requests', $rq);
$app->relay(Hearth::API::Relay->new(app => $app, scheme => 'http', port => $port, nodes_for => sub ($f) { [ { address => '127.0.0.1', name => 'node-a' } ] }));
my %read = (Authorization => 'Bearer ' . ('r' x 48)); my %write = (Authorization => 'Bearer ' . ('w' x 48)); my %admin = (Authorization => 'Bearer ' . ('a' x 48)); my %adm_session = (Authorization => 'Bearer ' . ('s' x 48));
sub last_seen () { return $FakeApps::SEEN[-1] }
sub seen_count () { return scalar @FakeApps::SEEN }

# the index: the records are there, with their placeholders
$t->get_ok('/api/v1' => \%read)->status_is(200);
my %idx = map { $_->{id} => $_ } @{ $t->tx->res->json->{abilities} };
is scalar(grep { /^(?:calendars|calendar-|set-calendar|save-suggestion|dismiss-suggestion)/ } keys %idx), 21, 'twenty-one calendar abilities in a plain account\'s index';
is scalar(grep { /^(?:address-books|contacts-)/ } keys %idx), 36, 'thirty-six contacts abilities (Merge & fix\'s eleven with a background run\'s three, the trash for good, the photo, the imports and the export among them)';
is $idx{'calendar-event'}{path}, '/api/v1/calendar/events/{calendar}/{file}', 'an event is named by its calendar and its file'; is $idx{'contacts-get'}{path}, '/api/v1/contacts/{uid}'; is $idx{'contacts-unlabel'}{path}, '/api/v1/contacts/{uid}/labels/{label}';
is $idx{'calendar-update'}{method}, 'PATCH'; is $idx{'calendar-update'}{scope}, 'write'; is $idx{'contacts-vcard'}{scope}, 'read';
ok !$idx{'list-domains'}, 'a plain account\'s index has no mail domains';
$t->get_ok('/api/v1' => \%adm_session)->status_is(200); %idx = map { $_->{id} => $_ } @{ $t->tx->res->json->{abilities} };
is $idx{'list-domains'}{who}, 'admin'; is $idx{'show-domain'}{path}, '/api/v1/admin/domains/{domain}', 'an administrator\'s has';

# the calendar abilities: the app's route, the query, the body, the method
$t->get_ok('/api/v1/calendar/calendars' => \%read)->status_is(200)->json_is('/seen/path' => '/app/api/calendars')->json_is('/seen/method' => 'GET');
is last_seen()->{host}, "calendar.example.com:$port", 'through the calendar\'s site'; is last_seen()->{auth}, 'Bearer ' . ('r' x 48), 'the token passes through'; is last_seen()->{accept}, 'application/json';
$t->post_ok('/api/v1/calendar/calendars' => \%write => json => { name => 'Family' })->status_is(201)->json_is('/seen/path' => '/app/api/calendars')->json_is('/seen/method' => 'POST'); is_deeply Mojo::JSON::decode_json(last_seen()->{body}), { name => 'Family' }, 'the JSON body as it came';
$t->get_ok('/api/v1/calendar/events?from=2026-01-01&to=2026-01-31&calendar=family' => \%read)->status_is(200)->json_is('/seen/path' => '/app/api/events')->json_is('/seen/query' => 'from=2026-01-01&to=2026-01-31&calendar=family');
$t->post_ok('/api/v1/calendar/events' => \%write => json => { title => 'Lunch', start => '2026-01-22T12:00:00+01:00' })->status_is(201)->json_is('/seen/path' => '/app/api/events')->json_is('/seen/method' => 'POST');
$t->get_ok('/api/v1/calendar/events/family/dentist.ics' => \%read)->status_is(200)->json_is('/seen/path' => '/app/api/events/family/dentist.ics')->json_is('/seen/query' => '');
$t->get_ok('/api/v1/calendar/events/family/dentist.ics?recurrence_id=20260107T090000' => \%read)->status_is(200)->json_is('/seen/query' => 'recurrence_id=20260107T090000', 'the occurrence rides in the query');
$t->get_ok('/api/v1/calendar/events/fam%20ily/a%20b.ics' => \%read)->status_is(200)->json_is('/seen/path' => '/app/api/events/fam%20ily/a%20b.ics', 'a slug and a file with a space travel escaped');
$t->patch_ok('/api/v1/calendar/events/work/standup.ics?recurrence_id=20260107T090000' => \%write => json => { title => 'Late' })->status_is(200)->json_is('/seen/method' => 'PATCH')->json_is('/seen/path' => '/app/api/events/work/standup.ics')->json_is('/seen/query' => 'recurrence_id=20260107T090000');
is_deeply Mojo::JSON::decode_json(last_seen()->{body}), { title => 'Late' };
$t->delete_ok('/api/v1/calendar/events/work/standup.ics?recurrence_id=20260112T090000&etag=%22e1%22' => \%write)->status_is(200)->json_is('/seen/method' => 'DELETE')->json_is('/seen/query' => 'recurrence_id=20260112T090000&etag=%22e1%22', 'the etag too');
$t->get_ok('/api/v1/calendar/events/my.cal/x.ics' => \%read)->status_is(200)->json_is('/seen/path' => '/app/api/events/my.cal/x.ics', 'a slug with a dot in it (a phone made it) routes');
$n = seen_count();
$t->get_ok('/api/v1/calendar/events/../x.ics' => \%read)->status_is(400)->json_like('/error' => qr/^the calendar is its slug/, 'a calendar that is not a slug (dots): refused here');
$t->get_ok('/api/v1/calendar/events/family/.hidden' => \%read)->status_is(400);
$t->post_ok('/api/v1/calendar/events' => \%read => json => { title => 'x' })->status_is(403)->json_is('/error' => 'this token may only read');
$t->patch_ok('/api/v1/calendar/events/family/dentist.ics' => \%read => json => { title => 'x' })->status_is(403);
is seen_count(), $n, 'nothing relayed for any of them';
$t->get_ok('/api/v1/calendar/settings' => \%read)->status_is(200)->json_is('/seen/path' => '/app/api/settings');
$t->put_ok('/api/v1/calendar/settings' => \%write => json => { mail_links => Mojo::JSON->true })->status_is(200)->json_is('/seen/method' => 'PUT')->json_is('/seen/path' => '/app/api/settings'); is_deeply Mojo::JSON::decode_json(last_seen()->{body}), { mail_links => Mojo::JSON->true };
$t->get_ok('/api/v1/calendar/suggestions' => \%read)->status_is(200)->json_is('/seen/path' => '/app/api/suggestions');
$t->post_ok('/api/v1/calendar/suggestions/' . ('f' x 64) . '/save' => \%write)->status_is(200)->json_is('/seen/path' => '/app/api/suggestions/' . ('f' x 64) . '/save')->json_is('/seen/method' => 'POST');
$t->post_ok('/api/v1/calendar/suggestions/' . ('f' x 64) . '/save' => \%write => json => { title => 'Edited' })->status_is(200)->json_is('/seen/method' => 'POST'); is_deeply Mojo::JSON::decode_json(last_seen()->{body}), { title => 'Edited' }, 'save-suggestion: the edited fields go through as they came';
$t->post_ok('/api/v1/calendar/suggestions/' . ('f' x 64) . '/save?calendar=work' => \%write)->status_is(200)->json_is('/seen/query' => 'calendar=work', 'save-suggestion: calendar in the query goes along');
$t->post_ok('/api/v1/calendar/suggestions/' . ('f' x 64) . '/save' => \%write => json => { calendar => 'work' })->status_is(200); is_deeply Mojo::JSON::decode_json(last_seen()->{body}), { calendar => 'work' }, 'and in the body';
$t->post_ok('/api/v1/calendar/suggestions/' . ('f' x 64) . '/dismiss' => \%write)->status_is(200)->json_is('/seen/path' => '/app/api/suggestions/' . ('f' x 64) . '/dismiss');
$n = seen_count(); $t->post_ok('/api/v1/calendar/suggestions/short/save' => \%write)->status_is(404)->json_like('/error' => qr/not valid/); is seen_count(), $n, 'a token that is not one: nothing relayed';

# the contacts abilities
$t->get_ok('/api/v1/contacts/books' => \%read)->status_is(200)->json_is('/seen/path' => '/api/books'); is last_seen()->{host}, "contacts.example.com:$port", 'through the contacts\' site';
$t->get_ok('/api/v1/contacts?q=ann&label=Friends&starred=1&limit=10&offset=20' => \%read)->status_is(200)->json_is('/seen/path' => '/api/contacts')->json_is('/seen/query' => 'q=ann&label=Friends&starred=1&limit=10&offset=20');
$t->post_ok('/api/v1/contacts' => \%write => json => { given => 'Ann', emails => ['ann@example.com'] })->status_is(201)->json_is('/seen/path' => '/api/contacts')->json_is('/seen/method' => 'POST'); is_deeply Mojo::JSON::decode_json(last_seen()->{body}), { given => 'Ann', emails => ['ann@example.com'] };
$t->get_ok('/api/v1/contacts/trash' => \%read)->status_is(200)->json_is('/seen/path' => '/api/trash', 'trash is the trash, not a uid');
$t->get_ok('/api/v1/contacts/labels' => \%read)->status_is(200)->json_is('/seen/path' => '/api/labels');
$t->post_ok('/api/v1/contacts/import' => { %write, 'Content-Type' => 'text/vcard' } => "BEGIN:VCARD\r\nEND:VCARD\r\n")->status_is(200)->json_is('/seen/path' => '/api/import')->json_is('/seen/method' => 'POST');
like last_seen()->{ct}, qr{^text/vcard}, 'the body\'s type passes through'; like last_seen()->{body}, qr/^BEGIN:VCARD/, 'and the body';
$t->post_ok('/api/v1/contacts/import' => \%write => form => { file => { content => "BEGIN:VCARD\r\nEND:VCARD\r\n", filename => 'c.vcf' }, book => 'contacts' })->status_is(200)->json_is('/seen/path' => '/api/import');
is_deeply [ map { [ @$_{qw(name filename)} ] } @{ last_seen()->{uploads} } ], [ [ 'file', 'c.vcf' ] ], 'a multipart import keeps its file'; is_deeply last_seen()->{params}{book}, ['contacts'];
$t->get_ok('/api/v1/contacts/8d2e1f' => \%read)->status_is(200)->json_is('/seen/path' => '/api/contacts/8d2e1f'); is last_seen()->{accept}, 'application/json', 'a card as JSON';
$t->get_ok('/api/v1/contacts/8d2e1f' => { %read, Accept => 'text/vcard' })->status_is(200)->content_type_like(qr{^text/vcard})->content_like(qr/^BEGIN:VCARD/)->header_is('Content-Disposition' => 'attachment; filename="ann-other.vcf"', 'Accept: text/vcard passes through: the .vcf comes back');
is last_seen()->{accept}, 'text/vcard';
$t->get_ok('/api/v1/contacts/8d2e1f/vcard' => \%read)->status_is(200)->content_type_like(qr{^text/vcard}); is last_seen()->{path}, '/api/contacts/8d2e1f/vcard'; is last_seen()->{accept}, 'text/vcard', 'the vcard route asks for text/vcard';
$t->get_ok('/api/v1/contacts/urn:uuid:1234-ab' => \%read)->status_is(200)->json_is('/seen/path' => '/api/contacts/urn%3Auuid%3A1234-ab', 'a uid a phone wrote, escaped on the way');
$t->patch_ok('/api/v1/contacts/8d2e1f' => \%write => json => { title => 'Engineer' })->status_is(200)->json_is('/seen/method' => 'PATCH')->json_is('/seen/path' => '/api/contacts/8d2e1f');
$t->delete_ok('/api/v1/contacts/8d2e1f' => \%write)->status_is(200)->json_is('/seen/method' => 'DELETE')->json_is('/seen/path' => '/api/contacts/8d2e1f');
$t->post_ok('/api/v1/contacts/8d2e1f/restore' => \%write)->status_is(200)->json_is('/seen/path' => '/api/contacts/8d2e1f/restore');
$t->post_ok('/api/v1/contacts/8d2e1f/labels' => \%write => json => { labels => ['Work'] })->status_is(200)->json_is('/seen/path' => '/api/contacts/8d2e1f/labels')->json_is('/seen/method' => 'POST');
$t->delete_ok('/api/v1/contacts/8d2e1f/labels/Old%20Friends' => \%write)->status_is(200)->json_is('/seen/path' => '/api/contacts/8d2e1f/labels/Old%20Friends')->json_is('/seen/method' => 'DELETE');
$t->post_ok('/api/v1/contacts/8d2e1f/star' => \%write)->status_is(200)->json_is('/seen/path' => '/api/contacts/8d2e1f/star')->json_is('/seen/method' => 'POST');
$t->delete_ok('/api/v1/contacts/8d2e1f/star' => \%write)->status_is(200)->json_is('/seen/method' => 'DELETE');
# Merge & fix: the tiers, a merge, a tier merged whole, not duplicates, the AI's merged card, the consent -- each to its JSON route
$t->get_ok('/api/v1/contacts/duplicates' => \%read)->status_is(200)->json_is('/seen/path' => '/api/duplicates')->json_is('/seen/query' => '', 'duplicates is a route, not a uid');
$t->get_ok('/api/v1/contacts/duplicates?tier=sure,likely' => \%read)->status_is(200)->json_is('/seen/query' => 'tier=sure,likely');
$t->get_ok('/api/v1/contacts/duplicates?tier=ai' => \%read)->status_is(200)->json_is('/seen/query' => 'tier=ai', 'the AI tier rides in the query (the relay gives it the long timeout)');
$t->post_ok('/api/v1/contacts/merge' => \%write => json => { keep => '8d2e1f', drop => '9a7b3c' })->status_is(200)->json_is('/seen/path' => '/api/merge')->json_is('/seen/method' => 'POST'); is_deeply Mojo::JSON::decode_json(last_seen()->{body}), { keep => '8d2e1f', drop => '9a7b3c' }, 'the body as it came';
$t->post_ok('/api/v1/contacts/merge/all' => \%write => json => { tier => 'likely' })->status_is(200)->json_is('/seen/path' => '/api/merge/all'); is_deeply Mojo::JSON::decode_json(last_seen()->{body}), { tier => 'likely' };
$t->post_ok('/api/v1/contacts/merge/suggest' => \%write => json => { a => '8d2e1f', b => '9a7b3c' })->status_is(200)->json_is('/seen/path' => '/api/merge/suggest')->json_is('/seen/method' => 'POST');
$t->post_ok('/api/v1/contacts/not-duplicates' => \%write => json => { a => '8d2e1f', b => '9a7b3c' })->status_is(200)->json_is('/seen/path' => '/api/not-duplicates');
$t->get_ok('/api/v1/contacts/ai-consent' => \%read)->status_is(200)->json_is('/seen/path' => '/api/ai/consent')->json_is('/seen/method' => 'GET');
$t->post_ok('/api/v1/contacts/ai-consent' => \%write => json => { sha => 'e' x 64 })->status_is(200)->json_is('/seen/path' => '/api/ai/consent')->json_is('/seen/method' => 'POST');
$t->delete_ok('/api/v1/contacts/ai-consent' => \%write)->status_is(200)->json_is('/seen/path' => '/api/ai/consent')->json_is('/seen/method' => 'DELETE');
$n = seen_count();
$t->post_ok('/api/v1/contacts/merge' => \%read => json => { keep => 'a', drop => 'b' })->status_is(403, 'a read token may not merge');
$t->post_ok('/api/v1/contacts/ai-consent' => \%read => json => { sha => 'x' })->status_is(403, 'nor agree');
$t->post_ok('/api/v1/contacts/merge/all' => \%read => json => {})->status_is(403);
is seen_count(), $n, 'nothing relayed';
$n = seen_count();
$t->delete_ok('/api/v1/contacts/8d2e1f/star' => \%read)->status_is(403); $t->post_ok('/api/v1/contacts' => \%read => json => {})->status_is(403);
$t->get_ok('/api/v1/contacts/x%01y' => \%read)->status_is(400)->json_like('/error' => qr/one path segment/, 'a uid with a control character: refused here');
is seen_count(), $n, 'nothing relayed';
$app->relay(Hearth::API::Relay->new(app => $app, scheme => 'http', port => $port, nodes_for => sub ($f) { [] }));
$t->get_ok('/api/v1/calendar/calendars' => \%read)->status_is(503)->json_is('/error' => 'no node runs calendar in this realm');
$t->get_ok('/api/v1/contacts' => \%read)->status_is(503)->json_is('/error' => 'no node runs contacts in this realm');

# the admin's mail domains: the counts and the facts, no DNS unless asked; one domain with DNS through a fake probe
my $T = JSON::PP::true; my $F = JSON::PP::false;
push @{ $rq->{facts} }, { feature => 'mail', node => 'mail-a', at => time - 30, facts => { queue => 0, mailboxes => 8, mail_host => 'mail.example.com', dmarc_policy => 'quarantine',
    dkim => [ { selector => 'hearth1', domain => 'example.com', state => 'signing', signing => $T, key => $T, public => 'MIIBIjANBgkq' }, { selector => 'hearth2', domain => 'example.com', state => 'next', signing => $F, key => $T, public => 'MIIBNEXT' },
              { selector => 'hearth1', domain => 'other.example', state => 'signing', signing => $T, key => $T, public => 'MIIBOTHER' } ] } };
push @{ $rq->{facts} }, { feature => 'mail', node => 'mail-b', at => time - 20, facts => { queue => 1, mailboxes => 8, mail_host => 'mail.example.com', dmarc_policy => 'quarantine',
    dkim => [ { selector => 'hearth1', domain => 'example.com', state => 'signing', signing => $T, key => $T, public => 'MIIBIjANBgkq' }, { selector => 'hearth2', domain => 'example.com', state => 'next', signing => $F, key => $F, public => undef },
              { selector => 'hearth1', domain => 'other.example', state => 'signing', signing => $T, key => $T, public => 'MIIBOTHER' } ] } };
push @{ $rq->{facts} }, { feature => 'certificates', node => 'mail-a', at => time, facts => {} };
my $d = tempdir(CLEANUP => 1);
spew_atomic("$d/resolv.conf", "# the stub\nnameserver 127.0.0.53\nnameserver 10.0.0.1\n");
local $ENV{HEARTH_RESOLV_CONF} = "$d/resolv.conf";
my @asked;
my %dns = ( 'example.com MX' => [ { type => 'MX', data => '10 mail.example.com' } ], 'example.com TXT' => [ { type => 'TXT', data => '"v=spf1 mx -all"' }, { type => 'TXT', data => '"something-else"' } ],
            '_dmarc.example.com TXT' => [ { type => 'TXT', data => '"v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com"' } ],
            'hearth1._domainkey.example.com TXT' => [ { type => 'TXT', data => '"v=DKIM1; k=rsa; p=MIIBIjAN" "Bgkq"' } ], 'hearth2._domainkey.example.com TXT' => [],
            'other.example MX' => [ { type => 'MX', data => '10 mx.elsewhere.test' } ], 'other.example TXT' => [], '_dmarc.other.example TXT' => [ { type => 'TXT', data => '"v=DMARC1; p=none"' } ],
            'hearth1._domainkey.other.example TXT' => [ { type => 'TXT', data => '"v=DKIM1; k=rsa; p=MIIBOLD"' } ] );
$app->{dns_probe} = sub ($server, $name, $type) { push @asked, "$server $name $type"; die "no answer from $server within 2s\n" if $name eq 'boom.example'; return { rcode => 'NOERROR', answers => $dns{"$name $type"} // [] } };
$t->get_ok('/api/v1/admin/domains' => \%write)->status_is(403)->json_is('/error' => 'needs the admin role', 'a plain account: no');
$t->get_ok('/api/v1/admin/domains' => \%adm_session)->status_is(403)->json_like('/error' => qr/^needs the one-hour admin token/, 'an administrator\'s sign-in token: the step-up first');
$t->get_ok('/api/v1/admin/domains' => \%admin)->status_is(200)->json_is('/total' => 2)->json_is('/checked' => Mojo::JSON->false)->json_is('/nodes' => 2);
my $ex = $t->tx->res->json->{items}[0];
is $ex->{domain}, 'example.com', 'the base domain first (and only once, however the config spells it)'; is $ex->{base}, Mojo::JSON->true;
is $ex->{accounts}, 8; is $ex->{aliases}, 120, 'the alias rows at the domain and at the own domains under it'; is $ex->{blocked}, 14;
is $ex->{mail_host}, 'mail.example.com'; is $ex->{dmarc_policy}, 'quarantine'; is $ex->{dkim_selector}, 'hearth1';
is_deeply $ex->{dkim}, [ { selector => 'hearth1', state => 'signing', signing => Mojo::JSON->true, nodes => [ 'mail-a', 'mail-b' ], missing => [], key_everywhere => Mojo::JSON->true, published => undef },
                        { selector => 'hearth2', state => 'next', signing => Mojo::JSON->false, nodes => ['mail-a'], missing => ['mail-b'], key_everywhere => Mojo::JSON->false, published => undef } ], 'the selectors from both nodes\' facts: who holds the key, published unknown without DNS; the key itself not in the answer';
is $ex->{dns}, undef, 'no DNS without check=1'; is scalar @asked, 0, 'and nothing asked';
my $ot = $t->tx->res->json->{items}[1];
is $ot->{domain}, 'other.example'; is $ot->{base}, Mojo::JSON->false; is $ot->{accounts}, 2; is $ot->{aliases}, 5; is $ot->{blocked}, 0; is scalar @{ $ot->{dkim} }, 1;
$t->get_ok('/api/v1/admin/domains?check=1' => \%admin)->status_is(200)->json_is('/checked' => Mojo::JSON->true)->json_is('/items/0/dns/spf/present' => Mojo::JSON->true)->json_is('/items/1/dns/spf/present' => Mojo::JSON->false)->json_is('/items/0/dkim/0/published' => Mojo::JSON->true);
is scalar(grep { /^127\.0\.0\.53 / } @asked), scalar @asked, 'every question to the first nameserver of resolv.conf'; is scalar @asked, 5 + 4, 'MX, SPF, DMARC and the selectors, per domain';
@asked = ();
$t->get_ok('/api/v1/admin/domains/example.com' => \%admin)->status_is(200)->json_is('/domain' => 'example.com')->json_is('/accounts' => 8);
my $dns = $t->tx->res->json->{dns};
is $dns->{resolver}, '127.0.0.53'; like $dns->{checked_at}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/; is $dns->{error}, undef;
is_deeply $dns->{mx}, { records => ['10 mail.example.com'], points_here => Mojo::JSON->true }, 'the MX names the mail host';
is_deeply $dns->{spf}, { present => Mojo::JSON->true, record => 'v=spf1 mx -all' }, 'the SPF TXT among the others';
is_deeply $dns->{dmarc}, { present => Mojo::JSON->true, policy => 'quarantine', record => 'v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com' };
my @dk = @{ $t->tx->res->json->{dkim} };
is $dk[0]{published}, Mojo::JSON->true, 'hearth1: the record carries the key the nodes report (two strings joined)'; is $dk[0]{record_present}, Mojo::JSON->true;
is $dk[1]{published}, Mojo::JSON->false, 'hearth2: nothing published yet'; is $dk[1]{record_present}, Mojo::JSON->false;
ok !exists $dk[0]{public}, 'the key itself stays out of the answer';
$t->get_ok('/api/v1/admin/domains/Other.Example' => \%admin)->status_is(200)->json_is('/domain' => 'other.example', 'the domain in any case');
$dns = $t->tx->res->json->{dns};
is $dns->{mx}{points_here}, Mojo::JSON->false, 'an MX elsewhere'; is $dns->{spf}{present}, Mojo::JSON->false; is $dns->{spf}{record}, undef; is $dns->{dmarc}{policy}, 'none';
is $t->tx->res->json->{dkim}[0]{published}, Mojo::JSON->false, 'another key published: not this one'; is $t->tx->res->json->{dkim}[0]{record_present}, Mojo::JSON->true;
$t->get_ok('/api/v1/admin/domains/elsewhere.test' => \%admin)->status_is(404)->json_like('/error' => qr/^no such domain: elsewhere\.test is neither one of the realm's domains/, 'a domain with accounts but neither a mail domain nor in the domains table: no');
$t->get_ok('/api/v1/admin/domains/example.com' => \%adm_session)->status_is(403);
# a lookup that fails is said, the rest answered; no resolver at all is said too
$app->hearth({ base_domain => 'boom.example', features => { api => {}, identity => {}, web => {}, mail => {} } });
$t->get_ok('/api/v1/admin/domains/boom.example' => \%admin)->status_is(200)->json_like('/dns/error' => qr/^boom\.example MX: no answer from 127\.0\.0\.53 within 2s; boom\.example TXT: /)->json_is('/dns/mx' => undef)->json_is('/dkim' => []);
spew_atomic("$d/resolv.conf", "# nothing\n");
$t->get_ok('/api/v1/admin/domains/boom.example' => \%admin)->status_is(200)->json_is('/dns/error' => 'no resolver: /etc/resolv.conf names no nameserver')->json_is('/dns/resolver' => undef);
# the facts without the key (mail nodes before this version): published null even with DNS
$app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {}, mail => {} } });
spew_atomic("$d/resolv.conf", "nameserver 127.0.0.53\n");
delete $_->{public} for map { @{ $_->{facts}{dkim} } } @{ $rq->{facts} }[0, 1];
$t->get_ok('/api/v1/admin/domains/example.com' => \%admin)->status_is(200)->json_is('/dkim/0/published' => undef)->json_is('/dkim/0/record_present' => Mojo::JSON->true, 'no key in the facts: the record is seen, whether it matches cannot be said');
# a null MX ("0 .") comes out of the probe with the root as nothing: spelt as the RFC does
{ local $app->{dns_probe} = sub ($server, $name, $type) { return { answers => [ { type => 'MX', data => '0 ' }, { type => 'TXT', data => '"x"' } ] } };
  is_deeply Hearth::API::Admin::dns_txt($app, '127.0.0.53', 'example.com', 'MX'), ['0 .'], 'the null MX is "0 ."'; is_deeply Hearth::API::Admin::dns_txt($app, '127.0.0.53', 'example.com', 'TXT'), ['x'], 'a TXT: the strings joined'; }
# Hearth::Identity::Admin::domain on its own: nothing known
is_deeply Hearth::Identity::Admin::domain('x.example', [], {}, base => 'x.example'), { domain => 'x.example', base => JSON::PP::true, accounts => 0, aliases => 0, blocked => 0, mail_host => undef, dmarc_policy => undef, dkim_selector => undef, dkim => [] }, 'no facts, no counts: zeros and nulls';

done_testing;
