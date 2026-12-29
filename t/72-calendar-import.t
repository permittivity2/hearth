# Importing a calendar file (docs/calendar.md "Importing a calendar"): the shared reader (Hearth::Calendar::Import) against
# a synthetic Google export of the real one's shape (t/lib/CalendarFixture.pm: a zip of one .ics with 655 events, 7 of them
# RECURRENCE-ID overrides, 106 alarms, two time zones, Google's and Microsoft's X- properties, CRLF, folded) -- the grouping
# by UID, the resource text, the quirks (LF, BOM, METHOD, a DATE start, floating times, no DTEND), the zip caps; the writer
# over a fake CalDAV (a new calendar per file, into an existing one, the same file twice adds nothing, replace); the web view's
# import page and JSON routes with fake stores (a small file at once, a big one queued with a fleet request, account scoping);
# the requests worker's kind calendar.import end to end through Hearth::Fleet's runner; the root verb with a zip; and the
# store's SQL against a throwaway PostgreSQL (skipped where none can be made).
use v5.36;
use utf8;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Calendar::ICal qw(parse_vobject parse_props valid_timezone);
use Hearth::Calendar::Import;
use Hearth::Calendar::DAV ();
use CalendarFixture;

$ENV{HEARTH_NO_ROOT_CHECK} = 1;
my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
my %P = CalendarFixture::profile();
my $ICS = CalendarFixture::ics();
my $ZIP = CalendarFixture::zip();
my $MB = Hearth::Calendar::Import::MB;

# ================================================================================================================
# (1) the reader
# ================================================================================================================
ok Hearth::Calendar::Import::is_zip($ZIP), 'a zip is told by its magic'; ok !Hearth::Calendar::Import::is_zip($ICS), 'an .ics is not one';
is Hearth::Calendar::Import::max_mb({}), 50, 'import_max_mb: 50 by default'; is Hearth::Calendar::Import::max_mb({ import_max_mb => 8 }), 8, 'set'; is Hearth::Calendar::Import::max_mb({ import_max_mb => 'big' }), 50, 'nonsense: the default';
my $peek = Hearth::Calendar::Import::peek(bytes => $ZIP, name => 'export.zip');
is_deeply $peek, { kind => 'zip', members => 1, components => $P{events} }, 'peek: a zip of one member with 655 components, counted without a parse';
is_deeply Hearth::Calendar::Import::peek(bytes => $ICS, name => 'cal.ics'), { kind => 'ics', members => 1, components => $P{events} }, 'peek: the .ics itself';
eval { Hearth::Calendar::Import::peek(bytes => "hello\n", name => 'x.ics') }; is $@, "nothing to import: the file is not a calendar (no BEGIN:VCALENDAR)\n", 'not a calendar';
eval { Hearth::Calendar::Import::peek(bytes => "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n", name => 'x.ics') }; is $@, "nothing to import: no VEVENT, VTODO or VJOURNAL in it\n", 'an empty calendar';
eval { Hearth::Calendar::Import::peek(bytes => $ICS, name => 'x.ics', max_bytes => 1000) }; like $@, qr/^the file is bigger than 1000 B|^the file is bigger than/, 'over the cap' or diag $@;

my $parsed = Hearth::Calendar::Import::parse(bytes => $ZIP, name => 'sample@example.com.ical.zip');
is $parsed->{kind}, 'zip'; is $parsed->{members}, 1, 'one member'; is_deeply $parsed->{skipped_members}, [], 'none skipped';
is scalar @{ $parsed->{calendars} }, 1, 'one calendar';
my $cal = $parsed->{calendars}[0];
is $cal->{name}, $P{calname}, 'named by X-WR-CALNAME'; is length($cal->{name}), 22, '22 characters, as the real one'; is $cal->{timezone}, 'America/Chicago', 'the zone hint';
is $cal->{prodid}, '-//Google Inc//Google Calendar 70.9054//EN', 'the PRODID kept'; is scalar @{ $cal->{timezones} }, 2, 'two VTIMEZONEs'; is_deeply [ map { $_->{tzid} } @{ $cal->{timezones} } ], [ 'America/Chicago', 'America/New_York' ];
is_deeply $cal->{counts}, { events => $P{events}, todos => 0, journals => 0, alarms => $P{alarms}, components => $P{events}, resources => $P{resources} }, '655 events, 106 alarms, 648 resources: the 7 overrides joined their series' or diag explain $cal->{counts};
is $parsed->{components}, $P{events}; is $parsed->{resources}, $P{resources}; is $cal->{skipped}, 0; is $cal->{bad}, 0, 'nothing out of step';
my @with_over = grep { @{ $_->{overrides} } } @{ $cal->{resources} };
is scalar @with_over, $P{recurrence_id}, 'seven resources carry an override'; ok !grep({ @{ $_->{masters} } != 1 } @{ $cal->{resources} }), 'every resource has exactly one master';
ok !grep({ $_->{made_uid} } @{ $cal->{resources} }), 'every event had a UID';
my $text = Hearth::Calendar::Import::resource_text($cal, $with_over[0]);
like $text, qr/^BEGIN:VCALENDAR\r\nVERSION:2\.0\r\nPRODID:-\/\/Google Inc\/\/Google Calendar 70\.9054\/\/EN\r\nBEGIN:VTIMEZONE\r\nTZID:America\//, 'a resource: one VCALENDAR, the PRODID, the zone it uses first';
is scalar(() = $text =~ /^BEGIN:VEVENT\r$/mg), 2, 'the master and its override in one resource'; is scalar(() = $text =~ /^BEGIN:VTIMEZONE\r$/mg), 1, 'one zone (the one referred to)';
like $text, qr/\r\nRRULE:FREQ=/, 'the rule on the master'; like $text, qr/\r\nRECURRENCE-ID;TZID=America\/[A-Za-z_]+:\d{8}T\d{6}\r\n/, 'the RECURRENCE-ID on the override';
unlike $text, qr/^METHOD:/m, 'METHOD:PUBLISH is not carried into a stored object'; unlike $text, qr/^X-WR-/m, 'nor the file\'s own X-WR- lines';
ok !grep({ length > 76 } split /\r\n/, $text), 'folded at 75 characters'; like $text, qr/END:VEVENT\r\nEND:VCALENDAR\r\n$/, 'CRLF to the end';
# the rest of what the file carries, kept as it came: alarms inside events, X- properties, attendees, attachments, long descriptions
my $all = join '', map { Hearth::Calendar::Import::resource_text($cal, $_) } @{ $cal->{resources} };
is scalar(() = $all =~ /^BEGIN:VALARM\r$/mg), $P{alarms}, 'every alarm kept, inside its event';
(my $unfolded = $all) =~ s/\r\n //g;
is scalar(() = $unfolded =~ /^X-MICROSOFT-CDO-ALLDAYEVENT:TRUE\r$/mg), $P{allday}, 'X-MICROSOFT-CDO-ALLDAYEVENT kept (32)'; like $unfolded, qr/^X-GOOGLE-CONFERENCE:https:\/\/meet\.example\.com\//m, 'X-GOOGLE-CONFERENCE kept'; like $unfolded, qr/^X-APPLE-STRUCTURED-LOCATION;VALUE=URI;X-ADDRESS=/m, 'Apple\'s structured location kept';
is scalar(() = $unfolded =~ /^ATTACH;FILENAME=agenda\.pdf/mg), $P{attach}, 'attachments kept'; is scalar(() = $unfolded =~ /^URL:/mg), $P{url}; is scalar(() = $unfolded =~ /^EXDATE;/mg), $P{exdate}, 'EXDATEs kept';
is scalar(() = $unfolded =~ /^DTSTART;VALUE=DATE:\d{8}\r$/mg), $P{allday}, 'whole-day DATE starts as they came'; is scalar(() = $unfolded =~ /^DTEND/mg), $P{dtend}, 'DTEND on 654: the one without stays without';
my ($long) = grep { length > 3000 } $unfolded =~ /^DESCRIPTION:(.*)$/mg; ok $long, 'a huge DESCRIPTION survives the fold and unfold'; like $long, qr/\\n- arrive on time\\n/, 'with its escaped line breaks';
is scalar(() = $unfolded =~ /^ORGANIZER;CN=/mg), $P{organizer}; is scalar(() = $unfolded =~ /^CLASS:/mg), $P{class}; is scalar(() = $unfolded =~ /^LOCATION:/mg), $P{location};
# the same text through the web view's own parser: every component found again, the properties intact
{
    my $v = parse_vobject($text);
    is scalar @{ $v->{items} }, 2, 'the web view parses the resource: two events'; is scalar @{ $v->{timezones} }, 1;
    my $p = parse_props($v->{items}[1]{lines});
    ok $p->{'RECURRENCE-ID'} && $p->{DTSTART}[0]{params}{TZID}, 'the override with its RECURRENCE-ID and a TZID start';
}
# the quirks, one by one
sub cal_of ($raw, %o) { my $c = Hearth::Calendar::Import::parse_calendar($raw, name => $o{name} // 'x.ics'); return $c }
my $plain = "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Other//EN\nMETHOD:REQUEST\nBEGIN:VEVENT\nUID:a1\nDTSTAMP:20260101T000000Z\nDTSTART:20260105T100000\nDURATION:PT45M\nSUMMARY:Floating, no end, LF only\nEND:VEVENT\nBEGIN:VEVENT\nDTSTAMP:20260101T000000Z\nDTSTART;VALUE=DATE:20260106\nSUMMARY:No UID, a whole day\nEND:VEVENT\nBEGIN:VTODO\nUID:t1\nSUMMARY:A to-do\nEND:VTODO\nBEGIN:VJOURNAL\nUID:j1\nSUMMARY:A note\nEND:VJOURNAL\nBEGIN:VFREEBUSY\nUID:fb\nEND:VFREEBUSY\nBEGIN:VCARD\nUID:c1\nFN:Not here\nEND:VCARD\nEND:VCALENDAR\n";
my $c2 = cal_of("\xEF\xBB\xBF$plain", name => "exports/My Agenda.ICS");
is $c2->{name}, 'My Agenda', 'no X-WR-CALNAME: the file\'s name without its extension'; is $c2->{timezone}, undef, 'no zone hint'; is $c2->{prodid}, '-//Other//EN';
is_deeply $c2->{counts}, { events => 2, todos => 1, journals => 1, alarms => 0, components => 4, resources => 4 }, 'LF only, a BOM, METHOD:REQUEST: events, a to-do and a journal entry read';
is $c2->{cards}, 1, 'a VCARD in a calendar file is skipped'; is $c2->{other}, 1, 'and a VFREEBUSY'; is $c2->{skipped}, 2;
my ($no_uid) = grep { $_->{made_uid} } @{ $c2->{resources} }; ok $no_uid, 'the event without a UID got one'; like $no_uid->{uid}, qr/^hearth-[0-9a-f]{32}$/, 'from its content';
is cal_of($plain)->{resources}[1]{uid}, $no_uid->{uid}, 'the same content, the same UID: a second run finds it';
my $t2 = Hearth::Calendar::Import::resource_text($c2, $c2->{resources}[0]);
like $t2, qr/^DTSTART:20260105T100000\r\nDURATION:PT45M\r\n/m, 'a floating start and a DURATION pass through'; unlike $t2, qr/METHOD|VTIMEZONE/, 'no METHOD, no zone it does not use';
is cal_of("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n", name => '')->{name}, 'Imported', 'no name at all: Imported';
is cal_of("BEGIN:VCALENDAR\r\nX-WR-CALNAME:Ann\\, at home\r\nBEGIN:VEVENT\r\nUID:z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")->{name}, 'Ann, at home', 'the name unescaped';
my $c3 = cal_of("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:s\r\nRECURRENCE-ID:20260201T100000Z\r\nDTSTART:20260201T110000Z\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:s\r\nDTSTART:20260101T100000Z\r\nRRULE:FREQ=MONTHLY\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:s\r\nRECURRENCE-ID:20260101T100000Z\r\nDTSTART:20260101T120000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n");
is scalar @{ $c3->{resources} }, 1, 'overrides before their master: one resource all the same';
like Hearth::Calendar::Import::resource_text($c3, $c3->{resources}[0]), qr/RRULE:FREQ=MONTHLY\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:s\r\nRECURRENCE-ID:20260101T100000Z.*RECURRENCE-ID:20260201T100000Z/s, 'the master first, then the overrides in order';
# the zip: members at any depth, others left out, the caps
{
    require IO::Compress::Zip;
    my $z = '';
    my $o = IO::Compress::Zip->new(\$z, Name => 'Takeout/Calendar/one.ics', Method => 8) or die; $o->print(CalendarFixture::ics(events => 5, overrides => 0, calname => 'One'));
    $o->newStream(Name => 'Takeout/Calendar/two.ICAL'); $o->print("\xEF\xBB\xBF" . CalendarFixture::ics(events => 3, overrides => 0, calname => 'Two'));
    $o->newStream(Name => '__MACOSX/Takeout/Calendar/._one.ics'); $o->print('junk');
    $o->newStream(Name => 'Takeout/Calendar/notes.txt'); $o->print("hello\n");
    $o->newStream(Name => 'Takeout/Calendar/empty.ics'); $o->print("BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n");
    $o->newStream(Name => 'Takeout/Calendar/.hidden.ics'); $o->print(CalendarFixture::ics(events => 2, overrides => 0));
    $o->newStream(Name => 'Takeout/Calendar/sub/'); $o->close;
    my $p = Hearth::Calendar::Import::parse(bytes => $z, name => 'takeout.zip');
    is $p->{members}, 3, 'three calendar members (the folder, the Mac resource fork, the text file and the dot file left out)';
    is_deeply [ map { $_->{name} } @{ $p->{calendars} } ], [ 'One', 'Two' ], 'two calendars, at any depth, .ICAL too, a BOM on one';
    is_deeply $p->{skipped_members}, [ 'empty.ics: no VEVENT, VTODO or VJOURNAL in it' ], 'the empty member named';
    is $p->{components}, 8; is_deeply Hearth::Calendar::Import::peek(bytes => $z, name => 'takeout.zip'), { kind => 'zip', members => 3, components => 8 }, 'peek agrees';
    my $bomb = ''; my $b = IO::Compress::Zip->new(\$bomb, Name => 'a.ics', Method => 8) or die; $b->print('BEGIN:VCALENDAR' . ('X' x 60000));
    for my $n (qw(b c)) { $b->newStream(Name => "$n.ics"); $b->print('BEGIN:VCALENDAR' . ('X' x 60000)) } $b->close;
    eval { Hearth::Calendar::Import::parse(bytes => $bomb, name => 'bomb.zip', max_bytes => 80_000) }; like $@, qr/^the zip unpacks to more than 156 KB in all$/, 'three members under the cap each, over twice it together: the total cap' or diag $@;
    eval { Hearth::Calendar::Import::parse(bytes => $bomb, name => 'bomb.zip', max_bytes => 50_000) }; like $@, qr/^a\.ics in the zip unpacks to more than 48 KB$/, 'the member cap first when a member is over it';
    ok length($bomb) < 2000, 'and the bomb itself was small';
    my $none = ''; my $n = IO::Compress::Zip->new(\$none, Name => 'readme.txt') or die; $n->print('x'); $n->close;
    eval { Hearth::Calendar::Import::parse(bytes => $none, name => 'none.zip') }; is $@, "nothing to import: the zip holds no .ics or .ical file\n", 'a zip with no calendar in it';
    eval { Hearth::Calendar::Import::parse(bytes => "PK\x03\x04garbage", name => 'bad.zip') }; like $@, qr/^the zip cannot be read/, 'a broken zip';
}
is Hearth::Calendar::Import::item_file('abc@example.com', '.ics'), 'abc@example.com.ics', 'a UID as a file name'; like Hearth::Calendar::Import::item_file('a/b c', '.ics'), qr/^a_b_c-[0-9a-f]{8}\.ics$/, 'odd characters replaced, a hash keeps two such apart';
is Hearth::Calendar::Import::slug_of('Sample Family Calendar'), 'sample-family-calendar'; is Hearth::Calendar::Import::slug_of('!!'), 'calendar';

# ================================================================================================================
# (2) the writer, over a fake CalDAV
# ================================================================================================================
{
    package FakeDAV;    # Radicale in a hash, per account: calendars with items; uids() as the import asks it; every call recorded
    sub new { bless { acct => {}, calls => [], seq => 0, down => 0 }, shift }
    sub base ($self) { 'http://fake:5232' }
    sub ping ($self) { return $self->{down} ? 0 : 1 }
    sub _log ($self, @c) { push @{ $self->{calls} }, [@c] }
    sub add_cal ($self, $email, $slug, %o) { $self->{acct}{$email}{$slug} = { name => $o{name} // ucfirst $slug, color => $o{color}, items => {} } }
    sub add ($self, $email, $slug, $file, $text) { $self->{acct}{$email}{$slug}{items}{$file} = { text => $text, etag => '"e' . ++$self->{seq} . '"' }; return $self->{acct}{$email}{$slug}{items}{$file}{etag} }
    sub files ($self, $email, $slug) { return () unless exists $self->{acct}{$email} && exists $self->{acct}{$email}{$slug}; my @f = sort keys %{ $self->{acct}{$email}{$slug}{items} }; return @f }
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
        return [ map { { href => _href(lc $email, $slug, $_), etag => $c->{items}{$_}{etag}, ics => $c->{items}{$_}{text} } } sort keys %{ $c->{items} } ];
    }
    sub uids ($self, $email, $href) {
        $self->_log('UIDS', $email, $href);
        my ($slug) = $self->_split($email, $href) or die "no such calendar\n";
        my $c = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to REPORT\n";
        my %u;
        for my $f (keys %{ $c->{items} }) { my $t = $c->{items}{$f}{text} =~ s/\r\n //gr; my ($uid) = $t =~ /^UID(?:;[^:\n]*)?:(.*?)\r?$/m; $u{$uid} = _href(lc $email, $slug, $f) if defined $uid }
        return \%u;
    }
    sub get ($self, $email, $href) { $self->_log('GET', $email, $href); my ($slug, $file) = $self->_split($email, $href) or return undef; my $c = $self->{acct}{ lc $email }{$slug} or return undef; my $it = $c->{items}{$file} or return undef; return { etag => $it->{etag}, ics => $it->{text} } }
    sub put ($self, $email, $href, $text, %o) {
        $self->_log('PUT', $email, $href, $text, \%o);
        my ($slug, $file) = $self->_split($email, $href) or die "the calendar server answered 403 to PUT\n";
        my $c = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to PUT\n";
        die "the calendar server answered 400 to PUT\n" if $text =~ /UID:refuse-me/;
        my $it = $c->{items}{$file};
        return { status => 412, stale => 1 } if $o{create} && $it;
        return { status => 412, stale => 1 } if defined $o{etag} && (!$it || $it->{etag} ne $o{etag});
        $c->{items}{$file} = { text => $text, etag => '"e' . ++$self->{seq} . '"' };
        return { status => ($it ? 204 : 201), etag => $c->{items}{$file}{etag} };
    }
    sub delete ($self, $email, $href, %o) { $self->_log('DELETE', $email, $href, \%o); my ($slug, $file) = $self->_split($email, $href) or die "403\n"; delete $self->{acct}{ lc $email }{$slug}{items}{$file}; return { status => 200 } }
    sub mkcalendar ($self, $email, $href, $name) {
        $self->_log('MKCALENDAR', $email, $href, $name);
        my ($slug) = $href =~ m{/([^/]+)/$};
        return { status => 405, exists => 1 } if $self->{acct}{ lc $email }{$slug};
        $self->add_cal(lc $email, $slug, name => $name);
        return { status => 201 };
    }
    sub calls_of ($self, $kind) { return grep { $_->[0] eq $kind } @{ $self->{calls} } }
}
my $dav = FakeDAV->new;
$dav->add_cal('ann@home.test', 'family', name => 'Family', color => '#FF0000');
my @progress;
my $w = Hearth::Calendar::Import->new(dav => $dav, email => 'Ann@home.test', progress => sub ($done, $total) { push @progress, [ $done, $total ] });
my $r = $w->write($parsed);
is_deeply [ @$r{qw(added replaced skipped failed events todos journals alarms resources components)} ], [ $P{resources}, 0, 0, 0, $P{events}, 0, 0, $P{alarms}, $P{resources}, $P{events} ], '648 added (655 events), nothing skipped or failed' or diag explain $r;
is_deeply $r->{calendars}, [ { slug => 'sample-family-calendar', name => 'Sample Family Calendar', made => 1, added => $P{resources}, replaced => 0, skipped => 0, failed => 0, events => $P{events}, todos => 0, journals => 0 } ], 'a new calendar named as the file names it';
is_deeply $r->{errors}, []; is $r->{kind}, 'zip'; is Hearth::Calendar::Import::summary($r), '648 added, 0 replaced, 0 skipped, 0 failed (655 events in 1 calendar)', 'the one-line summary';
my ($mk) = $dav->calls_of('MKCALENDAR'); is_deeply [ @$mk[1 .. 3] ], [ 'ann@home.test', '/ann%40home.test/sample-family-calendar/', 'Sample Family Calendar' ], 'MKCALENDAR as the account (lowercased), the slug from the name';
is scalar($dav->calls_of('PUT')), $P{resources}, 'one PUT per UID'; ok !grep({ !$_->[4]{create} } $dav->calls_of('PUT')), 'every PUT with If-None-Match: * (create)';
is scalar($dav->calls_of('UIDS')), 0, 'a calendar just made is not asked what it holds';
is scalar($dav->files('ann@home.test', 'sample-family-calendar')), $P{resources}, '648 files in Radicale'; ok((grep { /\@example\.com\.ics$/ } $dav->files('ann@home.test', 'sample-family-calendar')), 'named by UID');
is scalar @progress, $P{resources}, 'progress told at every resource'; is_deeply $progress[-1], [ $P{resources}, $P{resources} ], 'to the end';
# the same file again: nothing added -- by UID, through a REPORT of what is there
@{ $dav->{calls} } = ();
my $r2 = Hearth::Calendar::Import->new(dav => $dav, email => 'ann@home.test')->write($parsed);
is_deeply [ @$r2{qw(added replaced skipped failed)} ], [ 0, 0, $P{resources}, 0 ], 'the same file twice adds nothing: 648 skipped' or diag explain $r2;
is_deeply [ map { $_->[0] } @{ $dav->{calls} } ], [ 'PROPFIND', 'UIDS' ], 'the calendar of that name is reused and asked what it holds (one REPORT), no MKCALENDAR, no PUT' or diag explain [ map { $_->[0] } @{ $dav->{calls} } ];
is_deeply [ @{ $r2->{calendars}[0] }{qw(slug name made skipped)} ], [ 'sample-family-calendar', 'Sample Family Calendar', 0, $P{resources} ], 'into the same calendar, not made';
is scalar($dav->files('ann@home.test', 'sample-family-calendar')), $P{resources}, 'still 648 files';
# replace: the import's version over every event there
@{ $dav->{calls} } = ();
my $r3 = Hearth::Calendar::Import->new(dav => $dav, email => 'ann@home.test')->write($parsed, replace => 1);
is_deeply [ @$r3{qw(added replaced skipped failed)} ], [ 0, $P{resources}, 0, 0 ], 'replace: 648 replaced' or diag explain $r3;
ok !grep({ $_->[4]{create} || defined $_->[4]{etag} } $dav->calls_of('PUT')), 'a replacing PUT names the file the event has and carries no If-Match: the import\'s version wins';
is scalar($dav->files('ann@home.test', 'sample-family-calendar')), $P{resources}, 'still 648 files';
# into a calendar the person chose: a different slug of the same name on disk is told from a file the import would name
@{ $dav->{calls} } = ();
my $small = Hearth::Calendar::Import::parse(bytes => CalendarFixture::ics(events => 12, overrides => 2, calname => 'Work'), name => 'work.ics');
$dav->add('ann@home.test', 'family', 'from-a-phone.ics', "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:" . $small->{calendars}[0]{resources}[0]{uid} . "\r\nSUMMARY:Already here under another name\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n");
my $r4 = Hearth::Calendar::Import->new(dav => $dav, email => 'ann@home.test')->write($small, target => 'family');
is_deeply [ @$r4{qw(added skipped failed events resources)} ], [ 9, 1, 0, 12, 10 ], 'into Family: 9 added, the one a phone wrote under its own file name skipped by UID' or diag explain $r4;
is_deeply [ @{ $r4->{calendars}[0] }{qw(slug made)} ], [ 'family', 0 ], 'the target, not made'; is scalar($dav->calls_of('MKCALENDAR')), 0, 'no calendar made';
ok((grep { $_->[2] =~ m{^/ann%40home\.test/family/} } $dav->calls_of('PUT')), 'written into family');
my $r5 = Hearth::Calendar::Import->new(dav => $dav, email => 'ann@home.test')->write($small, target => 'family', replace => 1);
is_deeply [ @$r5{qw(added replaced skipped)} ], [ 0, 10, 0 ], 'replace into the target: the phone\'s file replaced in place'; like $dav->{acct}{'ann@home.test'}{family}{items}{'from-a-phone.ics'}{text}, qr/PRODID:-\/\/Google/, 'under the file name the phone gave it';
eval { Hearth::Calendar::Import->new(dav => $dav, email => 'ann@home.test')->write($small, target => 'nope') }; is $@, "No such calendar.\n", 'a target that is not the account\'s';
# a resource Radicale refuses is counted, with its reason, and the rest go in
my $bad = Hearth::Calendar::Import::parse(bytes => "BEGIN:VCALENDAR\r\nX-WR-CALNAME:Odd\r\nBEGIN:VEVENT\r\nUID:refuse-me\r\nDTSTART:20260101T100000Z\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:fine\r\nDTSTART:20260102T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n", name => 'odd.ics');
my $r6 = Hearth::Calendar::Import->new(dav => $dav, email => 'ann@home.test')->write($bad);
is_deeply [ @$r6{qw(added failed)} ], [ 1, 1 ], 'one in, one refused'; is_deeply $r6->{errors}, [ 'refuse-me: the calendar server answered 400 to PUT' ], 'the reason, by UID';
is Hearth::Calendar::Import::summary($r6), '1 added, 0 replaced, 0 skipped, 1 failed (2 events in 1 calendar)';
# a name whose slug another calendar holds: the slug steps aside, the name stays
$dav->add_cal('ann@home.test', 'odd-2', name => 'Something else');
my $r7 = Hearth::Calendar::Import->new(dav => $dav, email => 'ann@home.test')->write(Hearth::Calendar::Import::parse(bytes => "BEGIN:VCALENDAR\r\nX-WR-CALNAME:odd 2\r\nBEGIN:VEVENT\r\nUID:o2\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n", name => 'x.ics'));
is_deeply [ @{ $r7->{calendars}[0] }{qw(slug name made)} ], [ 'odd-2-2', 'odd 2', 1 ], 'the slug odd-2 was taken by another name: odd-2-2';

# ================================================================================================================
# (3) the web view: the import page and the JSON routes, with fake stores
# ================================================================================================================
plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{MOJO_LOG_LEVEL} = 'fatal';
require Hearth::Calendar::App;
require Mojo::JSON;
{
    package FakeImports;     # Hearth::Calendar::Imports in memory, the same methods
    sub new { bless { rows => [], next => 1, table => 1, calls => [] }, shift }
    sub tables_ok ($s) { $s->{table} }
    sub add ($s, %o) { my $r = { import_id => $s->{next}++, account_id => $o{account_id}, email => lc $o{email}, request_id => undef, file_name => $o{file_name}, size => $o{size}, bytes => $o{bytes}, target => $o{target}, replace => ($o{replace} ? 1 : 0), state => 'queued', progress => undef, result => undef, node => undef, asked_at => time, started_at => undef, ended_at => undef }; push @{ $s->{rows} }, $r; return $r->{import_id} }
    sub _find ($s, $id) { my ($r) = grep { $_->{import_id} == ($id // -1) } @{ $s->{rows} }; return $r }
    sub _out ($r) { return undef unless $r; my %c = %$r; delete $c{bytes}; $c{has_bytes} = defined $r->{bytes} ? 1 : 0; return \%c }
    sub set_request ($s, $id, $rid) { $s->_find($id)->{request_id} = $rid; 1 }
    sub list ($s, $acct, %o) { my @r = grep { $_->{account_id} == $acct } reverse @{ $s->{rows} }; splice @r, $o{limit} if defined $o{limit} && @r > $o{limit}; return map { _out($_) } @r }
    sub get ($s, $id, $acct) { my $r = $s->_find($id); return ($r && $r->{account_id} == $acct) ? _out($r) : undef }
    sub get_any ($s, $id) { return _out($s->_find($id)) }
    sub bytes ($s, $id) { my $r = $s->_find($id); return $r ? $r->{bytes} : undef }
    sub in_flight ($s, $acct) { return scalar grep { $_->{account_id} == $acct && $_->{state} =~ /^(?:queued|running)$/ } @{ $s->{rows} } }
    sub start ($s, $id, $node = undef) { my $r = $s->_find($id); return 0 unless $r && $r->{state} eq 'queued'; @$r{qw(state node started_at)} = ('running', $node, time); 1 }
    sub progress ($s, $id, $done, $total) { push @{ $s->{calls} }, [ 'progress', $id, $done, $total ]; $s->_find($id)->{progress} = { done => $done, total => $total }; 1 }
    sub finish ($s, $id, %o) { my $r = $s->_find($id); return 0 unless $r && $r->{state} =~ /^(?:queued|running)$/; @$r{qw(state result ended_at bytes progress)} = ($o{ok} ? 'done' : 'failed', $o{result}, time, undef, undef); 1 }
    sub purge ($s, %o) { 0 }
    package FakeRequests;    # Hearth::Fleet::Requests in memory (t/61's)
    sub new { bless { rows => [], facts => {}, next => 1, calls => [], table => 1 }, shift }
    sub table_ok ($s) { $s->{table} }
    sub add ($s, %o) { die "a request kind is '<feature>.<verb>' (certificates.renew, backup.run); got '$o{kind}'\n" unless ($o{kind} // '') =~ /^[a-z][a-z0-9-]*\.[a-z][a-z0-9-]*$/; my $r = { request_id => $s->{next}++, kind => $o{kind}, args => $o{args} // {}, target => $o{target}, asked_by => $o{asked_by}, asked_at => time, state => 'queued', node => undef, started_at => undef, ended_at => undef, result => undef }; push @{ $s->{rows} }, $r; return $r->{request_id} }
    sub list ($s, %o) { return map { { %$_ } } reverse @{ $s->{rows} } }
    sub get ($s, $id) { my ($r) = grep { $_->{request_id} == $id } @{ $s->{rows} }; return $r ? { %$r } : undef }
    sub claim ($s, %o) { my %k = map { $_ => 1 } @{ $o{kinds} }; my ($r) = grep { $_->{state} eq 'queued' && $k{ $_->{kind} } && (!defined $_->{target} || $_->{target} eq $o{node}) } @{ $s->{rows} }; return undef unless $r; @$r{qw(state node started_at)} = ('running', $o{node}, time); return { %$r } }
    sub finish ($s, $id, %o) { my ($r) = grep { $_->{request_id} == $id } @{ $s->{rows} }; @$r{qw(state ended_at result)} = ($o{ok} ? 'done' : 'failed', time, $o{result}); 1 }
    sub cancel ($s, $id) { 0 }
    sub expire ($s, %o) { 0 }
    sub purge ($s, %o) { 0 }
    sub set_facts ($s, %o) { $s->{facts}{"$o{feature}\@$o{node}"} = { %o, at => time }; 1 }
    sub facts ($s, %o) { return () }
    sub drop_facts ($s, %o) { 0 }
    sub in_flight ($s) { return scalar grep { $_->{state} =~ /^(?:queued|running)$/ } @{ $s->{rows} } }
}
my $imports = FakeImports->new;
my $requests = FakeRequests->new;
my $dav2 = FakeDAV->new;
$dav2->add_cal('ann@home.test', 'family', name => 'Family', color => '#FF0000');
sub app_as ($email, $id) {
    my $t = Test::Mojo->new('Hearth::Calendar::App');
    $t->app->hearth({ base_domain => 'home.test', features => { calendar => { timezone => 'Europe/Berlin', import_max_mb => 2 }, login => {} } });
    $t->app->dav($dav2);
    $t->app->store_for('calendar_imports', 'Hearth::Calendar::Imports', $imports);
    $t->app->store_for('requests', 'Hearth::Fleet::Requests', $requests);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'calendar.home.test'); if ($email) { $tx->req->headers->header('X-Hearth-Email' => $email); $tx->req->headers->header('X-Hearth-Account' => $id) } });
    return $t;
}
my %origin = (Origin => 'https://calendar.home.test');
my $ann = app_as('Ann@home.test', 7);
is $ann->app->import_max_bytes, 2 * $MB, 'the cap from features.calendar.import_max_mb'; is $ann->app->max_request_size, 0, 'the daemon itself caps no request: nginx\'s client_max_body_size (the same number) does';
$ann->get_ok('/app/')->status_is(200)->element_exists('aside.cals a[href="/app/import"]', 'the sidebar links the import');
$ann->get_ok('/app/import')->status_is(200)->text_like('title' => qr/^Import a calendar/)->element_exists('form[action="/app/import"][enctype="multipart/form-data"] input[type=file][name=file][accept*=".zip"]')
    ->element_exists('select[name=calendar] option[value=""]', 'new calendars from the file')->element_exists('select[name=calendar] option[value=family]', 'or one of the account\'s')->element_exists('input[type=checkbox][name=replace]', 'replace, a checkbox')
    ->content_like(qr/Up to 2 MB/)->content_unlike(qr/Your imports/, 'nothing imported yet');
app_as(undef, undef)->get_ok('/app/import')->status_is(302, 'a stranger is sent to the login');
# a small file: imported at once, the row done, the card shows the counts
my $small_ics = CalendarFixture::ics(events => 12, overrides => 2, calname => 'Work');
$ann->post_ok('/app/import' => form => { file => { content => $small_ics, filename => 'work.ics' } })->status_is(403, 'a POST needs our Origin');
$ann->post_ok('/app/import' => \%origin => form => { file => { content => $small_ics, filename => 'work.ics' } })->status_is(302)->header_like(Location => qr{^/app/import/(\d+)$});
my ($id1) = $ann->tx->res->headers->location =~ /(\d+)$/;
my $row1 = $imports->get_any($id1);
is_deeply [ @$row1{qw(account_id email state file_name target replace has_bytes node)} ], [ 7, 'ann@home.test', 'done', 'work.ics', undef, 0, 0, 'web' ], 'the row: done at once, no bytes kept, the account\'s' or diag explain $row1;
is_deeply [ @{ $row1->{result} }{qw(added skipped failed events resources)} ], [ 10, 0, 0, 12, 10 ], '12 events (2 overrides) as 10 resources, added';
is_deeply [ map { $_->[0] } grep { $_->[0] eq 'MKCALENDAR' } @{ $dav2->{calls} } ], ['MKCALENDAR'], 'a calendar made'; is scalar($dav2->files('ann@home.test', 'work')), 10, 'ten files in it';
ok !@{ $requests->{rows} }, 'no fleet request for a small file';
$ann->get_ok("/app/import/$id1")->status_is(200)->text_like('title' => qr/^Import work\.ics/)->text_is('.import-card .import-state' => 'done')->content_like(qr/10 added, 0 replaced, 0 skipped, 0 failed \(12 events in 1 calendar\)/)
    ->element_exists('.import-card a[href="/app/?f=1&show=work"]', 'the calendar made, linked')->content_like(qr/Work<\/a> \(new\): 10 added/)->content_like(qr/Imported work\.ics: 10 added/, 'the notice')->content_unlike(qr/<script>/, 'done: nothing to repaint');
# the same file again: into the same calendar, nothing added
$ann->post_ok('/app/import' => \%origin => form => { file => { content => $small_ics, filename => 'work.ics' } })->status_is(302);
my ($id2) = $ann->tx->res->headers->location =~ /(\d+)$/;
is_deeply [ @{ $imports->get_any($id2)->{result} }{qw(added skipped)} ], [ 0, 10 ], 'the same file twice adds nothing'; is scalar($dav2->files('ann@home.test', 'work')), 10, 'still ten';
# replace, and into a chosen calendar
$ann->post_ok('/app/import' => \%origin => form => { file => { content => $small_ics, filename => 'work.ics' }, replace => 1 })->status_is(302);
my ($id3) = $ann->tx->res->headers->location =~ /(\d+)$/; is_deeply [ @{ $imports->get_any($id3)->{result} }{qw(added replaced skipped)} ], [ 0, 10, 0 ], 'replace: ten replaced'; is $imports->get_any($id3)->{replace}, 1, 'remembered on the row';
$ann->post_ok('/app/import' => \%origin => form => { file => { content => $small_ics, filename => 'work.ics' }, calendar => 'family' })->status_is(302);
my ($id4) = $ann->tx->res->headers->location =~ /(\d+)$/; is $imports->get_any($id4)->{target}, 'family', 'into Family'; is scalar($dav2->files('ann@home.test', 'family')), 10, 'ten files there now';
# what will not do: a bad file, a bad target, nothing chosen -- the form again with the sentence
$ann->post_ok('/app/import' => \%origin => form => { file => { content => "hello\n", filename => 'notes.txt' } })->status_is(302)->header_is(Location => '/app/import');
$ann->get_ok('/app/import')->status_is(200)->text_like('.banner--error' => qr/^Nothing to import: the file is not a calendar \(no BEGIN:VCALENDAR\)\.$/, 'not a calendar, said on the form');
$ann->post_ok('/app/import' => \%origin => form => { file => { content => $small_ics, filename => 'work.ics' }, calendar => 'nope' })->status_is(302);
$ann->get_ok('/app/import')->text_like('.banner--error' => qr/^No such calendar\.$/);
$ann->post_ok('/app/import' => \%origin => form => { calendar => 'family' })->status_is(302);
$ann->get_ok('/app/import')->text_like('.banner--error' => qr/^Choose a file first/);
$ann->post_ok('/app/import' => \%origin => form => { file => { content => 'x' x (2 * $MB + 1), filename => 'huge.ics' } })->status_is(302);
$ann->get_ok('/app/import')->text_like('.banner--error' => qr/^The file is too big \(2 MB at most\)\.$/, 'over the cap');
is scalar(@{ $imports->{rows} }), 4, 'nothing refused left a row';
# the big zip: queued with its bytes and a fleet request; the card follows it
$ann->post_ok('/app/import' => \%origin => form => { file => { content => $ZIP, filename => 'sample@example.com.ical.zip' } })->status_is(302);
my ($id5) = $ann->tx->res->headers->location =~ /(\d+)$/;
my $row5 = $imports->get_any($id5);
is_deeply [ @$row5{qw(state has_bytes file_name target replace request_id)} ], [ 'queued', 1, 'sample@example.com.ical.zip', undef, 0, 1 ], 'queued, the bytes kept, the fleet request\'s id on the row' or diag explain $row5;
is $imports->bytes($id5), $ZIP, 'the upload, byte for byte';
is_deeply [ @{ $requests->{rows}[0] }{qw(kind args asked_by target state)} ], [ 'calendar.import', { import_id => $id5, account_id => 7 }, 'ann@home.test', undef, 'queued' ], 'the fleet request: kind calendar.import, the import and the account, asked by the person, any calendar node';
$ann->get_ok("/app/import/$id5")->status_is(200)->text_is('.import-card .import-state' => 'waiting for a calendar node')->content_like(qr/Queued sample\@example\.com\.ical\.zip \(\d+ KB\)/)
    ->content_like(qr{fetch\('/app/api/imports/$id5'}, 'the card polls its JSON')->element_exists('.import-card .progress .import-bar');
$ann->get_ok('/app/import')->status_is(200)->content_like(qr/Your imports/)->element_count_is('.import-card', 5, 'the five rows, newest first')->element_exists('.import-card[data-state=queued]')->content_unlike(qr{fetch\(}, 'the list does not poll');
# the JSON family, and account scoping
$ann->get_ok("/app/api/imports/$id5")->status_is(200)->json_is('/state' => 'queued')->json_is('/import_id' => $id5)->json_is('/file' => 'sample@example.com.ical.zip')->json_is('/size' => length $ZIP)->json_is('/progress' => undef)->json_is('/added' => undef)->json_is('/replace' => Mojo::JSON->false)->header_is('Cache-Control' => 'no-store');
$ann->get_ok("/app/api/imports/$id1")->status_is(200)->json_is('/state' => 'done')->json_is('/added' => 10)->json_is('/events' => 12)->json_is('/summary' => '10 added, 0 replaced, 0 skipped, 0 failed (12 events in 1 calendar)')->json_is('/calendars/0/slug' => 'work')->json_is('/calendars/0/made' => Mojo::JSON->true)->json_like('/asked_at' => qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
$ann->get_ok('/app/api/imports')->status_is(200)->json_is('/total' => 5)->json_is('/items/0/import_id' => $id5)->json_is('/items/4/import_id' => $id1);
$ann->get_ok('/app/api/imports?limit=2')->json_is('/total' => 2);
$ann->get_ok('/app/api/imports/999')->status_is(404)->json_is('/error' => 'No such import.');
my $bob = app_as('bob@home.test', 8);
$bob->get_ok("/app/api/imports/$id5")->status_is(404, 'another account: that import does not exist to it'); $bob->get_ok('/app/api/imports')->json_is('/total' => 0, 'and the list is empty');
$bob->get_ok("/app/import/$id5")->status_is(404); $bob->get_ok('/app/import')->status_is(200)->content_unlike(qr/Your imports/);
# the API's door: a multipart part with its fields, or the raw body with its query; 200 done, 202 queued
my %bearer = (Authorization => 'Bearer ' . ('t' x 48));
$dav2->add_cal('bob@home.test', 'home', name => 'Home');
$bob->post_ok('/app/api/imports' => \%bearer => form => { file => { content => $small_ics, filename => 'work.ics' }, calendar => 'home', replace => 'true' })->status_is(200)->json_is('/state' => 'done')->json_is('/added' => 10)->json_is('/target' => 'home')->json_is('/replace' => Mojo::JSON->true)->json_is('/calendars/0/slug' => 'home');
$bob->post_ok('/app/api/imports?name=again.ics&calendar=home' => { %bearer, 'Content-Type' => 'text/calendar' } => $small_ics)->status_is(200)->json_is('/skipped' => 10)->json_is('/file' => 'again.ics', 'the raw body, named by the query');
$bob->post_ok('/app/api/imports' => { %bearer, 'Content-Type' => 'application/zip' } => $ZIP)->status_is(202)->json_is('/state' => 'queued')->json_is('/file' => 'calendar.zip', 'a zip with no name: calendar.zip');
my $bob_q = $bob->tx->res->json->{import_id};
$bob->post_ok('/app/api/imports' => \%bearer => form => { file => { content => "nope\n", filename => 'x.ics' } })->status_is(400)->json_like('/error' => qr/^Nothing to import/);
$bob->post_ok('/app/api/imports' => \%bearer => form => { file => { content => $small_ics, filename => 'x.ics' }, calendar => 'family' })->status_is(404)->json_is('/error' => 'No such calendar.', 'ann\'s calendar is not bob\'s');
$bob->post_ok('/app/api/imports' => \%bearer)->status_is(400)->json_like('/error' => qr/^Choose a file first/);
$bob->post_ok('/app/api/imports' => { %bearer, 'Content-Type' => 'application/zip' } => $ZIP)->status_is(202); $bob->post_ok('/app/api/imports' => { %bearer, 'Content-Type' => 'application/zip' } => $ZIP)->status_is(202);
$bob->post_ok('/app/api/imports' => { %bearer, 'Content-Type' => 'application/zip' } => $ZIP)->status_is(429)->json_like('/error' => qr/^You have 3 imports waiting or running already/, 'three in flight: the fourth waits');
# the queue refused: the row says failed, the person is told
{ local $requests->{table} = 1; no warnings 'redefine'; local *FakeRequests::add = sub { die "the database did not answer\n" };
  $ann->post_ok('/app/api/imports' => { %bearer, 'Content-Type' => 'application/zip' } => $ZIP)->status_is(503)->json_like('/error' => qr/^The import could not be queued: the database did not answer/);
  is $imports->{rows}[-1]{state}, 'failed', 'the row failed'; like $imports->{rows}[-1]{result}{error}, qr/could not queue the import/; ok !defined $imports->{rows}[-1]{bytes}, 'its bytes dropped'; }
my $read = Test::Mojo->new('Hearth::Calendar::App'); # a read token may list but not import: the shared guard
# (the token guard is Hearth::App::Controller's, tested in t/60; here the routes are under the same `signed_in` and `same_origin`)

# ================================================================================================================
# (4) the worker: the kind calendar.import, end to end through Hearth::Fleet's requests runner
# ================================================================================================================
require Hearth::Fleet; require Hearth::CLI; require Hearth::Calendar;
my $fd = tempdir(CLEANUP => 1);
mkdir "$fd/$_" for qw(config.d etc proc proc/sys proc/sys/kernel);
spew_atomic("$fd/proc/sys/kernel/hostname", "cal-node-a\n"); spew_atomic("$fd/proc/uptime", "100.0 200.0\n");
spew_atomic("$fd/hearth.conf", "base_domain: home.test\ninclude: $fd/config.d/\ndatabase:\n  host: 10.0.0.9\n  name: hearth\n  user: hearth\n");
spew_atomic("$fd/config.d/on.yml", "features:\n  calendar:\n    enabled: true\n");
local $ENV{HEARTH_CONF} = "$fd/hearth.conf"; local $ENV{HEARTH_FEATURES_DIR} = "$root/features"; local $ENV{HEARTH_STATE} = "$fd/state.yml";
local $ENV{HEARTH_SYSTEMD_ETC} = "$fd/etc"; local $ENV{HEARTH_PROC} = "$fd/proc"; local $ENV{HEARTH_LOCK} = "$fd/lock"; local $ENV{HEARTH_FLEET_DIR} = "$fd/fleet";
{ no warnings qw(redefine once); *Hearth::Calendar::imports = sub ($self) { $imports }; *Hearth::Calendar::dav = sub ($self) { $dav2 }; $Hearth::Fleet::JOURNAL = 0 }
my $cli = Hearth::CLI->new(opt => {});
my $fleet = Hearth::Fleet->new(cli => $cli, requests => $requests, runner => sub (@cmd) { return (0, "hearthd:\n  Installed: 0.102.0\n  Candidate: 0.102.0\n", '') });
my ($served) = $fleet->request_kinds;
ok $served->{'calendar.import'}, 'a calendar node serves calendar.import' or diag explain $served; is $served->{'calendar.import'}[0], 'calendar';
my $run = $fleet->requests_run;
is $run->{node}, 'cal-node-a'; is scalar @{ $run->{requests} }, 4, 'the four queued imports taken in one run (ann\'s, then bob\'s three; up to ten a run)' or diag explain $run;
my $done = $run->{requests}[0];
is $done->{kind}, 'calendar.import'; is $done->{state}, 'done', 'done' or diag $done->{result};
is $done->{result}, "import #$id5 for ann\@home.test (sample\@example.com.ical.zip): 648 added, 0 replaced, 0 skipped, 0 failed (655 events in 1 calendar)", 'the fleet row\'s result line';
my $after5 = $imports->get_any($id5);
is $after5->{state}, 'done', 'the import row done'; is $after5->{node}, 'cal-node-a', 'by this node'; is $after5->{has_bytes}, 0, 'the bytes dropped'; ok $after5->{started_at} && $after5->{ended_at}, 'timed';
is_deeply [ @{ $after5->{result} }{qw(added replaced skipped failed events resources alarms)} ], [ $P{resources}, 0, 0, 0, $P{events}, $P{resources}, $P{alarms} ], 'the counts: 648 resources of 655 events, every alarm';
is scalar($dav2->files('ann@home.test', 'sample-family-calendar')), $P{resources}, '648 files in a new calendar named by the file';
my @prog = grep { $_->[0] eq 'progress' && $_->[1] == $id5 } @{ $imports->{calls} };
is scalar @prog, int($P{resources} / 25) + 1, 'progress written every 25 resources and at the end'; is_deeply $prog[-1], [ 'progress', $id5, $P{resources}, $P{resources} ];
$ann->get_ok("/app/import/$id5")->status_is(200)->text_is('.import-card .import-state' => 'done')->content_like(qr/648 added, 0 replaced, 0 skipped, 0 failed \(655 events in 1 calendar\)/)->content_like(qr/Sample Family Calendar<\/a> \(new\): 648 added/);
$ann->get_ok("/app/api/imports/$id5")->json_is('/state' => 'done')->json_is('/added' => 648)->json_is('/events' => 655)->json_is('/calendars/0/name' => 'Sample Family Calendar');
# bob's three queued zips, taken in the same run: the first makes his calendar, the second and third add nothing to it
is_deeply [ map { $imports->get_any($_->{args}{import_id})->{result}{added} } @{ $run->{requests} }[ 1 .. 3 ] ], [ 648, 0, 0 ], 'the first makes bob\'s calendar, the next two find everything there';
is_deeply [ map { $imports->get_any($_->{args}{import_id})->{result}{skipped} } @{ $run->{requests} }[ 1 .. 3 ] ], [ 0, 648, 648 ], 'skipped, by UID';
is scalar($dav2->files('bob@home.test', 'sample-family-calendar')), $P{resources};
is_deeply [ map { $_->{state} } @{ $requests->{rows} } ], [ ('done') x 4 ], 'every fleet row done';
$run = $fleet->requests_run; is scalar @{ $run->{requests} }, 0, 'nothing left';
# a request for an import that is not there, or one done already
$requests->add(kind => 'calendar.import', args => { import_id => 999 }, asked_by => 'x@home.test');
$run = $fleet->requests_run; is $run->{requests}[0]{state}, 'failed'; is $run->{requests}[0]{result}, 'calendar.import: no import #999 (purged, or never made)', 'said';
$requests->add(kind => 'calendar.import', args => { import_id => $id5 }, asked_by => 'x@home.test');
$run = $fleet->requests_run; is $run->{requests}[0]{state}, 'done'; is $run->{requests}[0]{result}, "import #$id5 for ann\@home.test is done already", 'a finished import is left alone';
# a failing import: the row says why, the fleet row fails too, the bytes go
my $bad_id = $imports->add(account_id => 7, email => 'ann@home.test', file_name => 'bad.zip', size => 3, bytes => "PK\x03\x04junk", target => undef, replace => 0);
$requests->add(kind => 'calendar.import', args => { import_id => $bad_id, account_id => 7 }, asked_by => 'ann@home.test');
$run = $fleet->requests_run; is $run->{requests}[0]{state}, 'failed'; like $run->{requests}[0]{result}, qr/^import #$bad_id for ann\@home\.test \(bad\.zip\): the zip cannot be read/, 'the worker says why';
is $imports->get_any($bad_id)->{state}, 'failed'; like $imports->get_any($bad_id)->{result}{error}, qr/^the zip cannot be read/; is $imports->get_any($bad_id)->{has_bytes}, 0;
$ann->get_ok("/app/api/imports/$bad_id")->json_is('/state' => 'failed')->json_like('/error' => qr/^the zip cannot be read/);
$ann->get_ok("/app/import/$bad_id")->text_is('.import-card .import-state' => 'failed')->text_like('.import-card .banner--error' => qr/^the zip cannot be read/);

# ================================================================================================================
# (5) the root verb takes a zip through the same reader
# ================================================================================================================
{
    my $rd = tempdir(CLEANUP => 1);
    make_path("$rd/collections");
    local $ENV{HEARTH_RADICALE_DIR} = "$rd/collections"; local $ENV{HEARTH_RADICALE_CONF} = "$rd/radicale.conf"; local $ENV{HEARTH_RADICALE_CACHE} = "$rd/cache";
    spew_atomic("$rd/hearth.conf", "base_domain: home.test\nfeatures: { calendar: { enabled: true } }\n");
    require Hearth::Config;
    my $cfg = Hearth::Config->new(conf_path => "$rd/hearth.conf");
    my $rcli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
    { package FakeIdentity; sub new { bless {}, shift } sub find ($self, $email) { return { account_id => 1, email => lc $email, status => 'active' } } }
    my $m = Hearth::Calendar->new(cli => $rcli, name => 'calendar', config => $cfg, fcfg => { enabled => 1 }, runner => sub { (0, '', '') }, http => sub { {} }, migrate => sub { () });
    $m->{identity} = FakeIdentity->new;
    my $run_verb = sub (@argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) };
    spew_atomic("$rd/sample.zip", $ZIP);
    my ($rc, $out, $x) = $run_verb->('import', 'ann@home.test', "$rd/sample.zip");
    is $rc, 0, 'the root verb imports a zip' or diag $x;
    is $out, "ann\@home.test: calendar \"Sample Family Calendar\" at collection-root/ann\@home.test/sample-family-calendar (new)\n  added 648 items (648 events), 0 already there\n", 'one collection per member, named by X-WR-CALNAME, one file per UID' or diag $out;
    my $cdir = "$rd/collections/collection-root/ann\@home.test/sample-family-calendar";
    opendir my $dh, $cdir or die; my @files = grep { /\.ics$/ } readdir $dh; closedir $dh;
    is scalar @files, $P{resources}, '648 files on disk';
    my ($series_file) = grep { my $t = slurp("$cdir/$_"); $t =~ /RECURRENCE-ID/ } @files; ok $series_file, 'a series with an override is one file';
    is scalar(() = slurp("$cdir/$series_file") =~ /^BEGIN:VEVENT\r$/mg), 2, 'with both VEVENTs';
    ($rc, $out, $x) = $run_verb->('import', 'ann@home.test', "$rd/sample.zip");
    is $out, "ann\@home.test: calendar \"Sample Family Calendar\" at collection-root/ann\@home.test/sample-family-calendar (exists)\n  added 0 items, 648 already there\n", 'again: nothing added' or diag $out;
    spew_atomic("$rd/sample.ics", $ICS);
    ($rc, $out, $x) = $run_verb->('import', 'ann@home.test', "$rd/sample.ics", '--name', 'Copy');
    like $out, qr/^ann\@home\.test: calendar "Copy" at collection-root\/ann\@home\.test\/copy \(new\)\n  added 648 items \(648 events\), 0 already there\n$/, 'the plain .ics through the same reader, --name' or diag $out;
    my $none = ''; my $nz = IO::Compress::Zip->new(\$none, Name => 'readme.txt') or die; $nz->print('x'); $nz->close; spew_atomic("$rd/none.zip", $none);
    ($rc, $out, $x) = $run_verb->('import', 'ann@home.test', "$rd/none.zip"); is $x, "nothing to import: the zip holds no .ics or .ical file\n", 'a zip without a calendar';
}

# ================================================================================================================
# (6) the store, against the real schema on a throwaway PostgreSQL
# ================================================================================================================
SKIP: {
    my ($bindir) = grep { -x "$_/initdb" && -x "$_/pg_ctl" && -x "$_/postgres" } ((sort { $b cmp $a } glob('/usr/lib/postgresql/*/bin')), '/usr/bin', '/usr/local/bin');
    skip 'no PostgreSQL server here (initdb, pg_ctl, postgres)', 1 unless $bindir;
    skip 'DBD::Pg is not installed', 1 unless eval { require DBI; require DBD::Pg; 1 };
    skip 'initdb will not run as root', 1 if $> == 0;
    require Hearth::DB::Schema; require Hearth::Calendar::Imports;
    my $pd = tempdir(CLEANUP => 1);
    my ($pgdata, $sock) = ("$pd/pg", "$pd/s"); mkdir $sock;
    my $port = 57000 + ($$ % 1000);
    my $quiet = sub (@cmd) { my $out = `@cmd 2>&1`; return ($? >> 8, $out) };
    my ($rc, $out) = $quiet->("$bindir/initdb", '-D', $pgdata, '--auth=trust', '-U', 'postgres', '--no-sync', '-E', 'UTF8', '--locale=C');
    skip "initdb does not run here: $out", 1 if $rc;
    ($rc, $out) = $quiet->("$bindir/pg_ctl", '-D', $pgdata, '-l', "$pd/pg.log", '-w', '-s', '-o', "\"-k $sock -p $port -c listen_addresses='' -c fsync=off -c synchronous_commit=off\"", 'start');
    skip 'a throwaway postgres would not start: ' . ($out . (-f "$pd/pg.log" ? slurp("$pd/pg.log") : '')), 1 if $rc;
    my $stop = sub { system("$bindir/pg_ctl", '-D', $pgdata, '-m', 'immediate', '-s', 'stop') if -f "$pgdata/postmaster.pid" };
    my $dbh = DBI->connect("dbi:Pg:dbname=postgres;host=$sock;port=$port", 'postgres', '', { RaiseError => 1, PrintError => 0, AutoCommit => 1 });
    $dbh->do('SET client_min_messages TO warning');
    my $schema = Hearth::DB::Schema->new(dbh => $dbh, dir => "$root/schema");
    $schema->ensure; $schema->apply('identity');
    is_deeply [ map { $_->{name} } $schema->apply('calendar') ], [ 'ai_consent', 'mail_links', 'imports', 'invites' ], 'the calendar schema migrates to the imports';
    my ($acct) = $dbh->selectrow_array("INSERT INTO identity.accounts (email) VALUES ('ann\@example.com') RETURNING account_id");
    my $s = Hearth::Calendar::Imports->new(dbh => $dbh);
    ok $s->tables_ok, 'the table is there'; is_deeply [ $s->list($acct) ], [], 'nothing yet'; is $s->in_flight($acct), 0;
    my $blob = "PK\x03\x04\x00\xff\x00binary\r\n" . ("\x80" x 1000);
    my $id = $s->add(account_id => $acct, email => 'Ann@example.com', file_name => 'export.zip', size => length $blob, bytes => $blob, target => undef, replace => 0);
    ok $id, 'added';
    my $r = $s->get($id, $acct);
    is_deeply [ @$r{qw(account_id email file_name size target replace state has_bytes node progress result request_id)} ], [ $acct, 'ann@example.com', 'export.zip', length $blob, undef, 0, 'queued', 1, undef, undef, undef, undef ], 'the row' or diag explain $r;
    ok $r->{asked_at} > time - 60, 'asked_at a unix time';
    is $s->bytes($id), $blob, 'the bytes back, byte for byte (bytea)';
    is $s->get($id, $acct + 1), undef, 'another account\'s view: not there'; is_deeply $s->get_any($id)->{import_id}, $id, 'the worker\'s view';
    ok $s->set_request($id, 42); is $s->get_any($id)->{request_id}, 42;
    is $s->in_flight($acct), 1;
    my $id2 = $s->add(account_id => $acct, email => 'ann@example.com', file_name => 'small.ics', size => 10, bytes => undef, target => 'family', replace => 1);
    is_deeply [ map { $_->{import_id} } $s->list($acct) ], [ $id2, $id ], 'newest first'; is_deeply [ map { $_->{import_id} } $s->list($acct, limit => 1) ], [$id2], 'limit';
    is $s->get($id2, $acct)->{has_bytes}, 0, 'an inline import keeps no bytes'; is $s->get($id2, $acct)->{replace}, 1; is $s->get($id2, $acct)->{target}, 'family';
    ok $s->start($id, 'node-a'), 'start'; ok !$s->start($id, 'node-b'), 'not twice'; is $s->get_any($id)->{state}, 'running'; is $s->get_any($id)->{node}, 'node-a'; ok $s->get_any($id)->{started_at};
    ok $s->progress($id, 25, 648); is_deeply $s->get_any($id)->{progress}, { done => 25, total => 648 }, 'progress as JSON';
    ok $s->finish($id, ok => 1, result => { added => 648, replaced => 0, skipped => 0, failed => 0, events => 655, calendars => [ { slug => 'x', name => 'X', made => 1 } ], errors => [] });
    $r = $s->get_any($id);
    is $r->{state}, 'done'; is $r->{has_bytes}, 0, 'the bytes gone'; is $r->{progress}, undef, 'the progress cleared'; is $r->{result}{added}, 648; is $r->{result}{calendars}[0]{name}, 'X'; ok $r->{ended_at};
    is $s->bytes($id), undef; is $s->in_flight($acct), 1, 'the other still queued';
    ok !$s->finish($id, ok => 0, result => { error => 'x' }), 'a finished import is not finished again';
    ok $s->start($id2, 'node-a'); ok $s->finish($id2, ok => 0, result => 'the zip cannot be read'); is_deeply $s->get_any($id2)->{result}, { error => 'the zip cannot be read' }, 'a plain reason becomes { error }'; is $s->get_any($id2)->{state}, 'failed';
    is $s->purge(days => 30), 0, 'nothing old enough';
    $dbh->do("UPDATE calendar.imports SET ended_at = now() - interval '31 days' WHERE import_id = ?", undef, $id);
    is $s->purge(days => 30), 1, 'one purged'; is $s->get_any($id), undef, 'gone'; ok $s->get_any($id2), 'the other stays';
    $dbh->do('DELETE FROM identity.accounts WHERE account_id = ?', undef, $acct);
    is $s->get_any($id2), undef, 'the account gone: its imports with it (cascade)';
    $stop->();
}

done_testing;
