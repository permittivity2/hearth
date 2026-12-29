# Guests, invitations and reminders (docs/calendar.md "Guests and invitations"): the pure half (Hearth::Calendar::Invite: VALARMs,
# ATTENDEEs, the iTIP objects and the mail that carries them), the store's SQL (Hearth::Calendar::Invites) against a throwaway
# PostgreSQL, the calendar app's JSON family and pages with a fake CalDAV and a fake mail way (Hearth::Calendar::Post) -- nothing
# is ever mailed -- and the reply runner (Hearth::Calendar::Replies) over a fake IMAP. Every address is example.com/.org/.net.
use v5.36;
use utf8;
use Test::More;
use FindBin ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use Hearth::Calendar::ICal qw(parse_vobject parse_props valid_timezone);
use Hearth::Calendar::Invite qw(alarms_of alarm_lines parse_alarms attendees_of organizer_of parse_attendees attendee_line organizer_line
                                itip_request itip_cancel itip_reply parse_itip set_partstat guest_copy itip_signature valid_email);

sub ics (@lines) { return join '', map { "$_\r\n" } 'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//test//EN', @lines, 'END:VCALENDAR' }
sub ev (@lines) { return ics('BEGIN:VEVENT', @lines, 'END:VEVENT') }
sub unfold ($t) { return ($t // '') =~ s/\r\n[ \t]//gr }
sub vevent_lines ($text) { my $v = parse_vobject($text); return $v->{items}[0]{lines} }

# ---- the pure half ---------------------------------------------------------------------------------------------------------
is valid_email(' Ann@Example.com '), 'ann@example.com', 'an address, lower-cased'; is valid_email('mailto:bob@example.org'), 'bob@example.org', 'a mailto';
is valid_email($_), undef, "'$_' is no address" for ('ann', 'ann@', '@example.com', 'a b@example.com', 'ann@example', 'ann@-x.example.com', 'a..b@example.com', '');

my $lines = vevent_lines(ev('UID:x', 'DTSTART:20260120T150000Z', 'SUMMARY:Dentist',
    'BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT30M', 'DESCRIPTION:Dentist', 'X-WR-ALARMUID:abc', 'END:VALARM',
    'BEGIN:VALARM', 'ACTION:EMAIL', 'TRIGGER:-P1D', 'SUMMARY:x', 'END:VALARM',
    'BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER;RELATED=END:-PT5M', 'END:VALARM',
    'BEGIN:VALARM', 'ACTION:AUDIO', 'TRIGGER;VALUE=DATE-TIME:20260120T140000Z', 'END:VALARM',
    'BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:PT10M', 'END:VALARM'));
is_deeply alarms_of($lines), [ { minutes_before => 30, action => 'display' }, { minutes_before => 1440, action => 'email' },
                               { minutes_before => undef, action => 'display', trigger => '-PT5M', related => 'end' },
                               { minutes_before => undef, action => 'audio', trigger => '20260120T140000Z', related => undef },
                               { minutes_before => -10, action => 'display' } ], 'every kind of reminder read: before the start, a day, before the end, at a time, after the start';
my ($al, $aerr) = parse_alarms([ 15, '1d email', '2h', { minutes_before => 0 }, '15', { trigger => '-PT5M', related => 'end' } ]);
is $aerr, undef;
is_deeply $al, [ { minutes_before => 15, action => 'display' }, { minutes_before => 1440, action => 'email' }, { minutes_before => 120, action => 'display' },
                 { minutes_before => 0, action => 'display' }, { minutes_before => undef, action => 'display', trigger => '-PT5M', related => 'end' } ], 'numbers, strings with units and actions, objects; a double dropped';
is((parse_alarms('15'))[1], 'alarms is a list: minutes before the start ([15]), or objects {minutes_before, action}', 'a list is needed');
like((parse_alarms([ '15 shout' ]))[1], qr/is not an alarm/, 'an unknown action'); like((parse_alarms([ 99999 ]))[1], qr/four weeks/, 'too far');
like((parse_alarms([ { minutes_before => 5, action => 'sms' } ]))[1], qr/display or email/);
is_deeply [ parse_alarms(undef) ], [ undef, undef ], 'undef: keep';
my @al = alarm_lines([ { minutes_before => 30, action => 'display' }, { minutes_before => 90, action => 'email' }, { minutes_before => 0, action => 'display' } ],
                     title => 'Dentist; 3', email => 'ann@example.com', keep => [ Hearth::Calendar::Invite::components_of($lines, 'VALARM') ]);
is_deeply [ @al[0 .. 5] ], [ 'BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT30M', 'DESCRIPTION:Dentist', 'X-WR-ALARMUID:abc', 'END:VALARM' ], 'an alarm equal to one the event had keeps its lines (a client\'s X- too)';
like join("\n", @al), qr/ACTION:EMAIL\nSUMMARY:Dentist\\; 3\nDESCRIPTION:Reminder: Dentist\\; 3\nATTENDEE:mailto:ann\@example.com\nTRIGGER:-PT1H30M\nEND:VALARM/, 'an email reminder mails the account itself';
like join("\n", @al), qr/TRIGGER:PT0S/, 'at the start';
is_deeply alarms_of([ 'BEGIN:VEVENT', @al, 'END:VEVENT' ]), [ { minutes_before => 30, action => 'display' }, { minutes_before => 90, action => 'email' }, { minutes_before => 0, action => 'display' } ], 'written and read back the same';

my ($g, $gerr) = parse_attendees([ 'Ann <ANN@example.com>', 'bob@example.org', { email => 'carol@example.net', name => 'Carol', role => 'optional' }, 'bob@example.org' ]);
is $gerr, undef;
is_deeply $g, [ { email => 'ann@example.com', name => 'Ann', role => 'required' }, { email => 'bob@example.org', role => 'required' }, { email => 'carol@example.net', name => 'Carol', role => 'optional' } ], 'addresses, names, roles; a double dropped';
is_deeply [ map { $_->{email} } @{ (parse_attendees('ann@example.com, bob@example.org; carol@example.net'))[0] } ], [ 'ann@example.com', 'bob@example.org', 'carol@example.net' ], 'the form\'s box: separated by commas';
like((parse_attendees([ 'not an address' ]))[1], qr/is not an email address/); like((parse_attendees([ { email => 'a@example.com', role => 'boss' } ]))[1], qr/required or optional/);
like((parse_attendees([ map { "g$_\@example.com" } 1 .. 101 ]))[1], qr/at most 100/);
is attendee_line({ email => 'ann@example.com', name => 'Ann "A" Smith', role => 'optional', rsvp_status => 'needs-action' }), 'ATTENDEE;CN="Ann A Smith";CUTYPE=INDIVIDUAL;ROLE=OPT-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:ann@example.com', 'an ATTENDEE line';
is organizer_line('you@example.com', 'You'), 'ORGANIZER;CN="You":mailto:you@example.com';

my $series = ics('BEGIN:VTIMEZONE', 'TZID:Europe/Berlin', 'END:VTIMEZONE', 'BEGIN:VTIMEZONE', 'TZID:America/New_York', 'END:VTIMEZONE',
    'BEGIN:VEVENT', 'UID:s1', 'DTSTAMP:20260101T000000Z', 'SEQUENCE:3', 'DTSTART;TZID=Europe/Berlin:20260105T090000', 'DTEND;TZID=Europe/Berlin:20260105T100000', 'RRULE:FREQ=WEEKLY',
    'SUMMARY:Standup', organizer_line('you@example.com', 'You'), attendee_line({ email => 'ann@example.com', rsvp_status => 'accepted' }), attendee_line({ email => 'bob@example.org' }),
    'X-MOZ-GENERATION:4', 'BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-PT5M', 'END:VALARM', 'END:VEVENT',
    'BEGIN:VEVENT', 'UID:s1', 'RECURRENCE-ID;TZID=Europe/Berlin:20260112T090000', 'DTSTAMP:20260101T000000Z', 'DTSTART;TZID=Europe/Berlin:20260112T110000', 'DTEND;TZID=Europe/Berlin:20260112T120000',
    'SUMMARY:Standup (late)', organizer_line('you@example.com', 'You'), attendee_line({ email => 'ann@example.com' }), attendee_line({ email => 'bob@example.org' }), 'END:VEVENT');
my $v = parse_vobject($series);
is_deeply organizer_of(parse_props($v->{items}[0]{lines})), { email => 'you@example.com', name => 'You' };
is_deeply attendees_of(parse_props($v->{items}[0]{lines})), [ { email => 'ann@example.com', name => undef, role => 'required', rsvp_status => 'accepted' }, { email => 'bob@example.org', name => undef, role => 'required', rsvp_status => 'needs-action' } ];
my $req = itip_request($v);
like $req, qr/^BEGIN:VCALENDAR\r\nVERSION:2\.0\r\nPRODID:-\/\/Hearth\/\/calendar\/\/EN\r\nCALSCALE:GREGORIAN\r\nMETHOD:REQUEST\r\nBEGIN:VTIMEZONE\r\nTZID:Europe\/Berlin\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT/, 'METHOD:REQUEST, the one zone the events use';
unlike $req, qr/VALARM|X-MOZ|America/, 'the organizer\'s reminders, its program\'s X- lines and the unused zone stay home';
is scalar(() = $req =~ /BEGIN:VEVENT/g), 2, 'the series and its changed occurrence';
my $cancel = unfold(itip_cancel($v, attendees => [ { email => 'bob@example.org' } ]));
like $cancel, qr/METHOD:CANCEL\r\n.*UID:s1\r\nDTSTAMP:\d{8}T\d{6}Z\r\nSEQUENCE:4\r\nORGANIZER;CN="You":mailto:you\@example\.com\r\nATTENDEE[^\r]*mailto:bob\@example\.org\r\nDTSTART;TZID=Europe\/Berlin:20260105T090000\r\nDTEND[^\r]*\r\nRRULE:FREQ=WEEKLY\r\nSUMMARY:Standup\r\nSTATUS:CANCELLED\r\nEND:VEVENT/s, 'CANCEL: the event, a higher SEQUENCE, the guests told, STATUS:CANCELLED';
unlike $cancel, qr/ann\@example/, 'only the guests named';
my ($moved, $n) = set_partstat($series, 'ann@example.com', 'declined'); $moved = unfold($moved);
is $n, 2, 'the guest\'s answer on the series and on the occurrence';
like $moved, qr/ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=DECLINED:mailto:ann\@example\.com/; unlike $moved, qr/PARTSTAT=ACCEPTED/;
like $moved, qr/BEGIN:VALARM/, 'everything else stays';
my ($one, $n1) = set_partstat($series, 'bob@example.org', 'tentative', rid => '20260112T090000'); $one = unfold($one);
is $n1, 1, 'one occurrence only'; like $one, qr/RECURRENCE-ID[^\r]*\r\n(?:[^\r]*\r\n)*?ATTENDEE[^\r]*PARTSTAT=TENTATIVE:mailto:bob/;
is((set_partstat($series, 'nobody@example.com', 'accepted'))[1], 0, 'no such guest: nothing');
my $copy = unfold(guest_copy($req, 'bob@example.org', 'accepted'));
unlike $copy, qr/METHOD/, 'the guest\'s copy is a plain calendar'; like $copy, qr/PARTSTAT=ACCEPTED:mailto:bob\@example\.org/, 'with their answer';
is itip_signature(itip_request(parse_vobject($moved))), itip_signature($req), 'an answer changes nothing a guest would notice';
my $reply = itip_reply($v, 'bob@example.org', 'accepted');
like unfold($reply), qr/METHOD:REPLY\r\nBEGIN:VTIMEZONE.*UID:s1\r\nDTSTAMP:\d+T\d+Z\r\nSEQUENCE:3\r\nORGANIZER[^\r]*\r\nATTENDEE[^\r]*PARTSTAT=ACCEPTED:mailto:bob\@example\.org\r\nDTSTART/s, 'REPLY: the guest\'s answer to the organizer';
my $pi = parse_itip($reply);
is $pi->{method}, 'REPLY'; is $pi->{uid}, 's1'; is $pi->{sequence}, 3; is_deeply [ map { "$_->{email}=$_->{rsvp_status}" } @{ $pi->{attendees} } ], [ 'bob@example.org=accepted' ];
plan skip_all => 'no tzdata for Europe/Berlin here' unless valid_timezone('Europe/Berlin');
is Hearth::Calendar::Invite::when_words(start => [ 2026, 1, 20, 16, 0 ], end => [ 2026, 1, 20, 17, 0 ], tz => 'Europe/Berlin'), 'Tuesday 20 January 2026, 16:00 to 17:00 (Europe/Berlin)';
is Hearth::Calendar::Invite::when_words(start => [ 2026, 1, 30 ], end => [ 2026, 2, 2 ], tz => 'Europe/Berlin'), 'Friday 30 January 2026 to Sunday 1 February 2026 (all day)';
SKIP: {
    skip 'Email::MIME is not installed', 8 unless eval { require Email::MIME; require Email::MessageID; require Email::Date::Format; 1 };
    my ($raw, $mid) = Hearth::Calendar::Invite::message(method => 'REQUEST', organizer => { email => 'you@example.com', name => 'You Example' }, to => [ { address => 'ann@example.com', name => 'Ann' }, 'bob@example.org' ], ics => $req,
                                                        event => { title => 'Standup', when => 'Monday 5 January 2026, 09:00 to 10:00 (Europe/Berlin)', where => 'Room 1', repeats => 'every week', guests => [ 'ann@example.com', 'bob@example.org' ] });
    my $m = Email::MIME->new($raw);
    like $m->header('From'), qr/"?You Example"? <you\@example\.com>/; like $m->header('To'), qr/Ann <ann\@example\.com>, bob\@example\.org/;
    is $m->header('Subject'), 'Invitation: Standup @ Monday 5 January 2026, 09:00 to 10:00 (Europe/Berlin)'; like $mid, qr/^<.+\@example\.com>$/;
    like $m->content_type, qr{^multipart/mixed};
    my @leaves; $m->walk_parts(sub ($p) { push @leaves, $p unless $p->subparts });
    is_deeply [ map { ($_->content_type =~ /^([^;]+)/)[0] } @leaves ], [ 'text/plain', 'text/calendar', 'application/ics' ], 'words, the calendar object inline, and invite.ics';
    like $leaves[1]->content_type, qr/method="?REQUEST"?/, 'method=REQUEST on the part, as iMIP has it';
    like $leaves[0]->body_str =~ s{\r\n}{\n}gr, qr/^You Example invites you to an event\.\n\nStandup\nWhen: Monday 5 January 2026.*\nWhere: Room 1\nRepeats: every week\nGuests: ann\@example\.com, bob\@example\.org\n\n.*answer this invitation.*you\@example\.com/s, 'the words, plain and short';
    my ($upd) = Hearth::Calendar::Invite::message(method => 'REQUEST', update => 1, organizer => { email => 'you@example.com' }, to => [ 'ann@example.com' ], ics => $req, event => { title => 'Standup' });
    is Email::MIME->new($upd)->header('Subject'), 'Updated invitation: Standup';
    my ($can) = Hearth::Calendar::Invite::message(method => 'CANCEL', organizer => { email => 'you@example.com' }, to => [ 'ann@example.com' ], ics => $cancel, event => { title => 'Standup', when => 'x' });
    is Email::MIME->new($can)->header('Subject'), 'Cancelled: Standup';
    my ($rep) = Hearth::Calendar::Invite::message(method => 'REPLY', answer => 'tentative', organizer => { email => 'bob@example.org' }, to => [ 'you@example.com' ], ics => $reply, event => { title => 'Standup' });
    is Email::MIME->new($rep)->header('Subject'), 'Tentative: Standup';
    require Hearth::Calendar::Replies;
    my @got = Hearth::Calendar::Replies::replies_in($rep);
    is scalar @got, 1, 'a REPLY inline and attached counts once'; is $got[0]{from}, 'bob@example.org'; is $got[0]{uid}, 's1';
}

# ---- the store, against PostgreSQL -------------------------------------------------------------------------------------------
require Pg; no warnings 'once';
my $pg = Pg::start(modules => [ 'identity', 'calendar' ]);
plan skip_all => "the rest needs a throwaway PostgreSQL: $Pg::why" unless $pg;
END { $pg->{stop}->() if $pg }
my $dbh = $pg->{dbh};
my %id;
for my $e (qw(ann@home.test bob@home.test dave@home.test)) { ($id{$e}) = $dbh->selectrow_array('INSERT INTO identity.accounts (email, display_name) VALUES (?, ?) RETURNING account_id', undef, $e, ucfirst((split /@/, $e)[0])) }
$dbh->do("INSERT INTO identity.aliases (account_id, address, enabled) VALUES (?, 'shop.bob\@home.test', true)", undef, $id{'bob@home.test'});
require Hearth::Calendar::Invites;
my $store = Hearth::Calendar::Invites->new(dbh => $dbh);
ok $store->tables_ok, 'the schema is there';
is_deeply $store->resolve('BOB@home.test'), { account_id => $id{'bob@home.test'}, email => 'bob@home.test' }, 'an account\'s own address';
is $store->resolve('shop.bob@home.test')->{account_id}, $id{'bob@home.test'}, 'an alias';
is $store->resolve('anything@bob.home.test')->{account_id}, $id{'bob@home.test'}, 'the account\'s own domain';
is $store->resolve('carol@example.net'), undef, 'outside the suite';
$store->sent($id{'ann@home.test'}, uid => 'u1', cal_slug => 'family', file => 'u1.ics', sequence => 2, summary => 'Lunch', guests => 2, ends_at => time + 3600);
is_deeply [ map { $_->{email} } @{ $store->open_organizers } ], [ 'ann@home.test' ], 'an organizer with an open event';
$store->sent($id{'ann@home.test'}, uid => 'u1', cal_slug => 'family', file => 'u1.ics', sequence => 1, summary => 'Lunch', guests => 2, ends_at => time - 30 * 86400);
is $store->event($id{'ann@home.test'}, 'u1')->{sequence}, 2, 'the sequence never goes back';
is_deeply $store->open_organizers, [], 'ended a month ago: not read any more';
$store->sent($id{'ann@home.test'}, uid => 'u1', cal_slug => 'family', file => 'u1.ics', sequence => 3, summary => 'Lunch', guests => 2, ends_at => undef);
is scalar @{ $store->open_organizers }, 1, 'a series with no end stays open';
$store->moved($id{'ann@home.test'}, 'u1', 'work', 'u1.ics'); is $store->event($id{'ann@home.test'}, 'u1')->{cal_slug}, 'work', 'moved';
is $store->cursor($id{'ann@home.test'}), undef; $store->set_cursor($id{'ann@home.test'}, 7, 41); $store->set_cursor($id{'ann@home.test'}, 7, 42);
is_deeply $store->cursor($id{'ann@home.test'}), { uidvalidity => 7, last_uid => 42 }, 'the cursor';
my $row = $store->deliver(account_id => $id{'bob@home.test'}, address => 'bob@home.test', organizer_id => $id{'ann@home.test'}, organizer => 'ann@home.test', uid => 'u1', sequence => 3, ics => $req, summary => 'Lunch', starts_at => time + 86400, method => 'REQUEST');
is $row->{state}, 'new'; is $store->inbox_count($id{'bob@home.test'}), 1, 'waiting';
$store->answered($id{'bob@home.test'}, $row->{invite_id}, 'accepted', cal_slug => 'cal', file => 'f.ics');
is $store->deliver(account_id => $id{'bob@home.test'}, address => 'bob@home.test', organizer_id => $id{'ann@home.test'}, organizer => 'ann@home.test', uid => 'u1', sequence => 2, ics => 'old', method => 'REQUEST'), undef, 'an older sequence changes nothing';
$row = $store->deliver(account_id => $id{'bob@home.test'}, address => 'bob@home.test', organizer_id => $id{'ann@home.test'}, organizer => 'ann@home.test', uid => 'u1', sequence => 4, ics => $req, summary => 'Lunch at 1', starts_at => time + 86400, method => 'REQUEST');
is $row->{state}, 'accepted', 'an update keeps the answer'; is $row->{summary}, 'Lunch at 1'; is $row->{file}, 'f.ics';
is $store->inbox_count($id{'bob@home.test'}), 0, 'answered: not waiting';
$row = $store->deliver(account_id => $id{'bob@home.test'}, address => 'bob@home.test', organizer_id => $id{'ann@home.test'}, organizer => 'ann@home.test', uid => 'u1', sequence => 5, ics => $cancel, method => 'CANCEL');
is $row->{state}, 'cancelled'; is scalar @{ $store->inbox($id{'bob@home.test'}) }, 0, 'cancelled ones are left out'; is scalar @{ $store->inbox($id{'bob@home.test'}, all => 1) }, 1, 'unless all';
is $store->deliver(account_id => $id{'dave@home.test'}, address => 'dave@home.test', organizer => 'ann@home.test', uid => 'nope', sequence => 1, ics => 'x', method => 'CANCEL'), undef, 'a cancel for nothing there makes nothing';
$dbh->do('DELETE FROM calendar.inbox'); $dbh->do('DELETE FROM calendar.invites'); $dbh->do('DELETE FROM calendar.reply_cursor');

# ---- the app: the JSON family and the pages, with a fake CalDAV and a fake way to the mail server ---------------------------------
plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::Calendar::App; require Hearth::Calendar::DAV; require Hearth::Identity::Store; require Mojo::JSON;
{
    package FakeDAV;
    sub new { bless { acct => {}, calls => [], seq => 0 }, shift }
    sub base ($self) { 'http://fake:5232' }
    sub ping ($self) { 1 }
    sub add_cal ($self, $email, $slug, %o) { $self->{acct}{$email}{$slug} = { name => $o{name} // ucfirst $slug, color => $o{color}, items => {} } }
    sub add ($self, $email, $slug, $file, $ics) { $self->{acct}{$email}{$slug}{items}{$file} = { ics => $ics, etag => '"e' . ++$self->{seq} . '"' }; return $self->{acct}{$email}{$slug}{items}{$file}{etag} }
    sub text ($self, $email, $slug, $file) { my $i = $self->{acct}{$email}{$slug}{items}{$file}; return $i ? $i->{ics} : undef }
    sub _href ($email, $slug, $file = undef) { return '/' . Hearth::Calendar::DAV::esc($email) . "/$slug/" . (defined $file ? Hearth::Calendar::DAV::esc($file) : '') }
    sub _split ($self, $email, $href) { my ($u, $slug, $file) = $href =~ m{^/([^/]+)/([^/]+)/([^/]*)$} or return (); return () unless Hearth::Calendar::DAV::unesc($u) eq lc $email; return ($slug, Hearth::Calendar::DAV::unesc($file)) }
    sub calendars ($self, $email) {
        my $acct = $self->{acct}{ lc $email } // {};
        return [ sort { lc $a->{name} cmp lc $b->{name} } map { { href => _href(lc $email, $_), slug => $_, name => $acct->{$_}{name}, color => $acct->{$_}{color} } } keys %$acct ];
    }
    sub events ($self, $email, $href, $from, $to) { return $self->items($email, $href) }
    sub items ($self, $email, $href) {
        my ($slug) = $self->_split($email, $href) or die "no such calendar\n";
        my $c = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to REPORT\n";
        return [ map { { href => _href(lc $email, $slug, $_), etag => $c->{items}{$_}{etag}, ics => $c->{items}{$_}{ics} } } sort keys %{ $c->{items} } ];
    }
    sub get ($self, $email, $href) {
        my ($slug, $file) = $self->_split($email, $href) or return undef;
        my $it = $self->{acct}{ lc $email }{$slug}{items}{$file} or return undef;
        return { etag => $it->{etag}, ics => $it->{ics} };
    }
    sub put ($self, $email, $href, $ics, %o) {
        push @{ $self->{calls} }, [ 'PUT', lc $email, $href ];
        my ($slug, $file) = $self->_split($email, $href) or die "the calendar server answered 403 to PUT\n";
        my $c = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to PUT\n";
        my $it = $c->{items}{$file};
        return { status => 412, stale => 1 } if $o{create} && $it;
        return { status => 412, stale => 1 } if defined $o{etag} && (!$it || $it->{etag} ne $o{etag});
        $c->{items}{$file} = { ics => $ics, etag => '"e' . ++$self->{seq} . '"' };
        return { status => ($it ? 204 : 201), etag => $c->{items}{$file}{etag} };
    }
    sub delete ($self, $email, $href, %o) {
        push @{ $self->{calls} }, [ 'DELETE', lc $email, $href ];
        my ($slug, $file) = $self->_split($email, $href) or die "the calendar server answered 403 to DELETE\n";
        if ($file eq '') { return delete $self->{acct}{ lc $email }{$slug} ? { status => 204 } : { status => 404, gone => 1 } }
        my $it = $self->{acct}{ lc $email }{$slug}{items}{$file};
        return { status => 404, gone => 1 } unless $it;
        return { status => 412, stale => 1 } if defined $o{etag} && $it->{etag} ne $o{etag};
        delete $self->{acct}{ lc $email }{$slug}{items}{$file};
        return { status => 200 };
    }
    sub mkcalendar ($self, $email, $href, $name) { my ($slug) = $href =~ m{/([^/]+)/$}; return { status => 405, exists => 1 } if $self->{acct}{ lc $email }{$slug}; $self->add_cal(lc $email, $slug, name => $name); return { status => 201 } }
    sub proppatch ($self, $email, $href, %p) {
        my ($slug) = $self->_split($email, $href) or die "no\n";
        my $c = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to PROPPATCH\n";
        $c->{name} = $p{name} if defined $p{name}; $c->{color} = $p{color} if defined $p{color};
        return { status => 207 };
    }
    package FakePost;
    sub new { bless { sent => [], fail => undef }, shift }
    sub send ($self, %m) { die "$self->{fail}\n" if $self->{fail}; push @{ $self->{sent} }, \%m; return { queued => '2.0.0 Ok: queued as TEST' } }
    sub imap ($self, $acct) { my $i = $self->{imap}{ $acct->{email} } or die "could not sign in to the mail server\n"; return ($i, sub { $i->{done}++ }) }
}
my $dav = FakeDAV->new;
my $post = FakePost->new;
my $ident = Hearth::Identity::Store->new(dbh => $dbh);
sub as ($email) {
    my $t = Test::Mojo->new('Hearth::Calendar::App');
    $t->app->hearth({ base_domain => 'home.test', features => { calendar => { timezone => 'Europe/Berlin' }, login => {} } });
    $t->app->dav($dav); $t->app->post($post);
    $t->app->identity($ident); $t->app->store_for('calendar_invites', 'Hearth::Calendar::Invites', $store);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { my $h = $tx->req->headers; $h->header(Host => 'calendar.home.test'); $h->header('X-Hearth-Email' => $email); $h->header('X-Hearth-Account' => $id{$email}); $h->header(Authorization => 'Bearer t') });
    return $t;
}
my %origin = (Origin => 'https://calendar.home.test');
$dav->add_cal('ann@home.test', 'family', name => 'Family', color => '#FF0000');
$dav->add_cal('ann@home.test', 'work', name => 'Work');
$dav->add_cal('bob@home.test', 'bobcal', name => 'Bob');
my $ann = as('ann@home.test');
my $bob = as('bob@home.test');
# the leaves of the last message sent: (headers, text, calendar part)
sub last_mail () {
    my $m = $post->{sent}[-1] or return;
    require Email::MIME;
    my $mime = Email::MIME->new($m->{message});
    my @l; $mime->walk_parts(sub ($p) { push @l, $p unless $p->subparts });
    my ($cal) = grep { $_->content_type =~ m{^text/calendar} } @l;
    return { to => $m->{to}, from => $m->{from}, account => $m->{account}{email}, subject => scalar $mime->header('Subject'), method => ($cal && $cal->content_type =~ /method="?(\w+)/i ? uc $1 : undef), ics => ($cal ? $cal->body_str : ''), text => $l[0]->body_str };
}

# a new event with guests and reminders: written, then the invitation mailed from the account's own address
$ann->post_ok('/app/api/events' => json => { calendar => 'family', title => 'Lunch', start => '2027-02-10T12:00:00+01:00', end => '2027-02-10T13:00:00+01:00', location => 'Main St 3',
                                             attendees => [ 'Bob <bob@home.test>', { email => 'carol@example.net', name => 'Carol', role => 'optional' }, 'ann@home.test' ], alarms => [ 15, '1d email' ] })
    ->status_is(201)->json_is('/title' => 'Lunch')->json_is('/organizer' => { email => 'ann@home.test', name => 'Ann' })->json_is('/is_organizer' => Mojo::JSON->true)
    ->json_is('/attendees' => [ { email => 'bob@home.test', name => 'Bob', role => 'required', rsvp_status => 'needs-action' }, { email => 'carol@example.net', name => 'Carol', role => 'optional', rsvp_status => 'needs-action' } ], 'the account itself is no guest of its own event')
    ->json_is('/alarms' => [ { minutes_before => 15, action => 'display' }, { minutes_before => 1440, action => 'email' } ])
    ->json_is('/invitations/sent' => [ 'bob@home.test', 'carol@example.net' ])->json_is('/invitations/error' => undef);
my $file = $ann->tx->res->json->{file};
my $stored = unfold($dav->text('ann@home.test', 'family', $file));
like $stored, qr/^ORGANIZER;CN="Ann":mailto:ann\@home\.test\r$/m, 'the account is the ORGANIZER'; like $stored, qr/PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:carol\@example\.net/;
like $stored, qr/BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Lunch\r\nTRIGGER:-PT15M\r\nEND:VALARM/, 'the reminders as VALARMs';
is scalar @{ $post->{sent} }, 1, 'one message to every guest';
my $m = last_mail();
is $m->{account}, 'ann@home.test', 'sent as the account'; is $m->{from}, 'ann@home.test', 'from its own address';
is_deeply $m->{to}, [ 'bob@home.test', 'carol@example.net' ]; is $m->{method}, 'REQUEST';
like $m->{subject}, qr/^Invitation: Lunch \@ Wednesday 10 February 2027, 12:00 to 13:00 \(Europe\/Berlin\)$/;
unlike $m->{ics}, qr/VALARM/, 'the reminders are the organizer\'s own';
like $m->{text}, qr/Where: Main St 3/;
# bob, an account of this suite, finds it under his invitations
$bob->get_ok('/app/api/invitations')->status_is(200)->json_is('/total' => 1)->json_is('/waiting' => 1)->json_is('/items/0/title' => 'Lunch')->json_is('/items/0/state' => 'new')
    ->json_is('/items/0/organizer/email' => 'ann@home.test')->json_is('/items/0/start' => '2027-02-10T12:00:00+01:00')->json_is('/items/0/address' => 'bob@home.test');
my $iid = $bob->tx->res->json->{items}[0]{invitation_id};
is $store->event($id{'ann@home.test'}, $ann->tx->res->json ? $dav->text('ann@home.test', 'family', $file) =~ /^UID:(\S+)\r$/m && $1 : '')->{guests}, 2, 'recorded for the reply runner';
# a change only the organizer sees: nobody is mailed
my $before = @{ $post->{sent} };
$ann->patch_ok("/app/api/events/family/$file" => json => { alarms => [ 30 ] })->status_is(200)->json_is('/alarms' => [ { minutes_before => 30, action => 'display' } ])->json_is('/invitations/updated' => []);
is scalar @{ $post->{sent} }, $before, 'a reminder changed: no mail';
# a change the guests see: an update
$ann->patch_ok("/app/api/events/family/$file" => json => { title => 'Lunch at the river' })->status_is(200)->json_is('/invitations/updated' => [ 'bob@home.test', 'carol@example.net' ]);
like last_mail()->{subject}, qr/^Updated invitation: Lunch at the river/; like last_mail()->{ics}, qr/SEQUENCE:2/, 'the sequence raised';
$ann->patch_ok("/app/api/events/family/$file" => json => { title => 'Lunch at the river!', notify => Mojo::JSON->false })->status_is(200)->json_is('/invitations/updated' => []);
is scalar @{ $post->{sent} }, $before + 1, 'notify false: nothing sent';
# bob says yes: the event in his calendar, his answer on ann's at once
$bob->post_ok("/app/api/invitations/$iid/answer" => json => { answer => 'yes' })->status_is(200)->json_is('/state' => 'accepted')->json_is('/calendar' => 'bobcal')->json_is('/organizer_told' => Mojo::JSON->true);
my $bobfile = $bob->tx->res->json->{file};
like unfold($dav->text('bob@home.test', 'bobcal', $bobfile)), qr/PARTSTAT=ACCEPTED:mailto:bob\@home\.test/, 'bob\'s copy, with his answer'; unlike unfold($dav->text('bob@home.test', 'bobcal', $bobfile)), qr/METHOD/;
$ann->get_ok("/app/api/events/family/$file")->json_is('/attendees/0/rsvp_status' => 'accepted', 'ann sees bob\'s yes');
# the organizer's reminder comes along into the accepted copy (the invitation itself leaves it out)
like unfold($dav->text('bob@home.test', 'bobcal', $bobfile)), qr/BEGIN:VALARM\r\nACTION:DISPLAY\r\n[^\r]*\r\nTRIGGER:-PT30M\r\nEND:VALARM/, 'bob\'s copy carries ann\'s 30-minute reminder';
$bob->get_ok("/app/api/events/bobcal/$bobfile")->status_is(200)->json_is('/alarms' => [ { minutes_before => 30, action => 'display' } ], 'his event shows it as his reminder');
# bob changes his reminder (a phone would): from now on the copy keeps his, not ann's
{ my $it = $dav->{acct}{'bob@home.test'}{bobcal}{items}{$bobfile}; $it->{ics} =~ s/TRIGGER:-PT30M/TRIGGER:-PT10M/; $it->{etag} = '"bob-own"' }
# a guest added, one taken off: an invitation, an update, a cancel
$before = @{ $post->{sent} };
$ann->patch_ok("/app/api/events/family/$file" => json => { attendees => [ 'bob@home.test', 'dave@home.test' ], start => '2027-02-10T12:30:00+01:00' })->status_is(200)
    ->json_is('/invitations/sent' => [ 'dave@home.test' ])->json_is('/invitations/updated' => [ 'bob@home.test' ])->json_is('/invitations/cancelled' => [ 'carol@example.net' ])
    ->json_is('/attendees/0' => { email => 'bob@home.test', name => 'Bob', role => 'required', rsvp_status => 'accepted' }, 'bob\'s answer and name kept by his address');
is scalar @{ $post->{sent} }, $before + 3, 'three messages';
my @three = map { my $mm = Email::MIME->new($_->{message}); [ scalar $mm->header('Subject'), join(',', @{ $_->{to} }) ] } @{ $post->{sent} }[-3 .. -1];
is_deeply [ map { $_->[1] } @three ], [ 'dave@home.test', 'bob@home.test', 'carol@example.net' ], 'the new guest, the old, the one taken off';
like $three[2][0], qr/^Cancelled: /;
like unfold($dav->text('bob@home.test', 'bobcal', $bobfile)), qr/DTSTART[^\r]*:20270210T(?:123000|113000Z)/, 'the copy in bob\'s calendar moved with the change';
like unfold($dav->text('bob@home.test', 'bobcal', $bobfile)), qr/PARTSTAT=ACCEPTED:mailto:bob\@home\.test/, 'his answer kept';
like unfold($dav->text('bob@home.test', 'bobcal', $bobfile)), qr/TRIGGER:-PT10M/, 'his own reminder kept through the organizer\'s update';
unlike unfold($dav->text('bob@home.test', 'bobcal', $bobfile)), qr/TRIGGER:-PT30M/, '... and not ann\'s again';
# the organizer records an answer by hand: no mail
$before = @{ $post->{sent} };
$ann->post_ok("/app/api/events/family/$file/attendee-status" => json => { email => 'dave@home.test', status => 'declined' })->status_is(200)->json_is('/attendees/1/rsvp_status' => 'declined');
is scalar @{ $post->{sent} }, $before, 'recorded, nobody mailed';
$ann->post_ok("/app/api/events/family/$file/attendee-status" => json => { email => 'zed@example.com', status => 'declined' })->status_is(404);
$ann->post_ok("/app/api/events/family/$file/attendee-status" => json => { email => 'dave@home.test', status => 'maybe' })->status_is(400);
# the invitation again, to one
$ann->post_ok("/app/api/events/family/$file/invite" => json => { to => [ 'dave@home.test' ] })->status_is(200)->json_is('/invitations/sent' => [ 'dave@home.test' ]);
is_deeply $post->{sent}[-1]{to}, [ 'dave@home.test' ];
$ann->post_ok("/app/api/events/family/$file/invite" => json => { to => [ 'zed@example.com' ] })->status_is(400)->json_like('/error' => qr/not a guest/);
# the mail server refusing: the event is saved, the answer says why
$post->{fail} = 'the mail server refused a recipient: 5.1.1 no';
$ann->patch_ok("/app/api/events/family/$file" => json => { location => 'Pier 4' })->status_is(200)->json_is('/location' => 'Pier 4')->json_like('/invitations/error' => qr/not sent: the mail server refused a recipient/);
$post->{fail} = undef;

# a reply by mail: the runner reads the organizer's INBOX and sets the guest's answer
{
    package FakeIMAP;
    sub new ($class, %o) { bless { %o }, $class }
    sub status ($self, $f) { return { uidvalidity => 9, uidnext => 1 + @{ $self->{msgs} } } }
    sub open ($self, $f) { return scalar @{ $self->{msgs} } }
    sub uids_from ($self, $from, %o) { my @u = grep { $_ >= $from } 1 .. @{ $self->{msgs} }; splice @u, $o{limit} if $o{limit} && @u > $o{limit}; return \@u }
    sub summaries ($self, @u) { return map { { uid => $_, size => length $self->{msgs}[ $_ - 1 ], content_type => ($self->{msgs}[ $_ - 1 ] =~ /^Content-Type: ([^\r\n;]+)/mi)[0] } } @u }
    sub message ($self, $u) { $self->{read}{$u}++; return $self->{msgs}[ $u - 1 ] }
}
my $uid = ($dav->text('ann@home.test', 'family', $file) =~ /^UID:(\S+)\r$/m)[0];
my $ev = parse_vobject($dav->text('ann@home.test', 'family', $file));
my ($rmsg) = Hearth::Calendar::Invite::message(method => 'REPLY', answer => 'accepted', organizer => { email => 'dave@home.test' }, to => [ 'ann@home.test' ], ics => itip_reply($ev, 'dave@home.test', 'accepted'), event => { title => 'x' });
my ($forged) = Hearth::Calendar::Invite::message(method => 'REPLY', answer => 'declined', organizer => { email => 'mallory@example.com' }, to => [ 'ann@home.test' ], ics => itip_reply($ev, 'bob@home.test', 'declined'), event => { title => 'x' });
my ($stray) = Hearth::Calendar::Invite::message(method => 'REPLY', answer => 'accepted', organizer => { email => 'dave@home.test' }, to => [ 'ann@home.test' ], ics => itip_reply(parse_vobject($series), 'dave@home.test', 'accepted') =~ s/UID:s1/UID:never-sent/r, event => { title => 'x' });
my $imap = FakeIMAP->new(msgs => [ "From: x\@example.com\r\nContent-Type: text/plain\r\n\r\nhello\r\n", $forged, $stray, $rmsg ]);
$post->{imap}{'ann@home.test'} = $imap;
require Hearth::Calendar::Replies;
my $r = Hearth::Calendar::Replies->new(store => $store, post => $post, dav => $dav)->run;
is_deeply [ @$r{qw(organizers messages replies applied failed)} ], [ 1, 4, 3, 1, 0 ], 'four messages looked at, three answers, one set' or diag explain $r;
ok !$imap->{read}{1}, 'plain text is not even read';
$ann->get_ok("/app/api/events/family/$file")->json_is('/attendees/1' => { email => 'dave@home.test', name => undef, role => 'required', rsvp_status => 'accepted' }, 'dave\'s yes by mail, on the event')
    ->json_is('/attendees/0/rsvp_status' => 'accepted', 'a REPLY whose From is not the guest changes nothing');
is_deeply $store->cursor($id{'ann@home.test'}), { uidvalidity => 9, last_uid => 4 }, 'the cursor moved';
$r = Hearth::Calendar::Replies->new(store => $store, post => $post, dav => $dav)->run;
is $r->{messages}, 0, 'each message is read once'; is $imap->{done}, 2, 'the mailbox closed each time';

# guests from a phone with no ORGANIZER: sending the invitation makes the account its organizer first
$dav->add('ann@home.test', 'family', 'phone.ics', ev('UID:phone-1', 'DTSTAMP:20260101T000000Z', 'DTSTART:20270301T100000Z', 'DTEND:20270301T110000Z', 'SUMMARY:From the phone', attendee_line({ email => 'carol@example.net', rsvp_status => 'accepted' })));
$ann->post_ok('/app/api/events/family/phone.ics/invite' => json => {})->status_is(200)->json_is('/invitations/sent' => [ 'carol@example.net' ]);
like unfold($dav->text('ann@home.test', 'family', 'phone.ics')), qr/^ORGANIZER;CN="Ann":mailto:ann\@home\.test\r$/m, 'the account is the organizer now';
like unfold($dav->text('ann@home.test', 'family', 'phone.ics')), qr/PARTSTAT=ACCEPTED[^\r]*:mailto:carol\@example\.net/, 'the answer the phone had kept';
$ann->post_ok('/app/api/events/family/phone.ics/invite' => json => {})->status_is(200);
$dav->{acct}{'ann@home.test'}{family}{items}{'phone.ics'} = undef; delete $dav->{acct}{'ann@home.test'}{family}{items}{'phone.ics'};

# a guest's side for an organizer outside the suite: the answer goes back by mail from the guest's address
$dav->add('bob@home.test', 'bobcal', 'ext.ics', ev('UID:ext-1', 'DTSTAMP:20260101T000000Z', 'SEQUENCE:1', 'DTSTART:20260301T100000Z', 'DTEND:20260301T110000Z', 'SUMMARY:Board meeting',
    organizer_line('chair@example.org', 'Chair'), attendee_line({ email => 'shop.bob@home.test' }), attendee_line({ email => 'x@example.org' })));
$bob->get_ok('/app/api/events/bobcal/ext.ics')->json_is('/is_organizer' => Mojo::JSON->false)->json_is('/organizer/email' => 'chair@example.org');
$bob->patch_ok('/app/api/events/bobcal/ext.ics' => json => { attendees => [ 'me@example.com' ] })->status_is(403)->json_like('/error' => qr/guest of this event/);
$bob->post_ok('/app/api/events/bobcal/ext.ics/attendee-status' => json => { email => 'x@example.org', status => 'accepted' })->status_is(403, 'not another guest\'s answer');
$bob->post_ok('/app/api/events/bobcal/ext.ics/attendee-status' => json => { email => 'shop.bob@home.test', status => 'tentative' })->status_is(200)->json_is('/organizer_told' => 'mailed');
$m = last_mail();
is $m->{method}, 'REPLY'; is_deeply $m->{to}, [ 'chair@example.org' ]; is $m->{from}, 'shop.bob@home.test', 'from the address bob was invited at'; is $m->{account}, 'bob@home.test';
like unfold($m->{ics}), qr/ATTENDEE[^\r]*PARTSTAT=TENTATIVE:mailto:shop\.bob\@home\.test/; like $m->{subject}, qr/^Tentative: Board meeting/;

# the rows of a range carry the guests and, for a series, the key of every occurrence (the first one too)
$dav->add('ann@home.test', 'work', 'yoga.ics', ev('UID:yoga', 'DTSTAMP:20260101T000000Z', 'DTSTART;TZID=Europe/Berlin:20260202T080000', 'DTEND;TZID=Europe/Berlin:20260202T090000', 'RRULE:FREQ=DAILY;COUNT=3', 'SUMMARY:Yoga'));
$ann->get_ok('/app/api/events?from=2026-02-01&to=2027-02-10&calendar=work')->status_is(200);
is_deeply [ map { [ $_->{recurrence_id}, $_->{occurrence_key} ] } @{ $ann->tx->res->json->{items} } ], [ [ undef, '20260202T080000' ], [ '20260203T080000', '20260203T080000' ], [ '20260204T080000', '20260204T080000' ] ], 'occurrence_key on the first occurrence too';
$ann->patch_ok('/app/api/events/work/yoga.ics?recurrence_id=20260202T080000' => json => { title => 'Yoga (first)', alarms => [ 5 ] })->status_is(200)->json_is('/title' => 'Yoga (first)')->json_is('/alarms' => [ { minutes_before => 5, action => 'display' } ], 'the first occurrence changed alone by its key, with a reminder of its own');
$ann->patch_ok('/app/api/events/work/yoga.ics?recurrence_id=20260202T080000' => json => { attendees => [ 'x@example.org' ] })->status_is(400)->json_like('/error' => qr/series/);
$ann->get_ok('/app/api/events/family/' . $file)->json_is('/occurrence_key' => undef);
# moving an event to another calendar
$ann->patch_ok('/app/api/events/work/yoga.ics' => json => { to_calendar => 'family', title => 'Yoga' })->status_is(200)->json_is('/calendar' => 'family')->json_is('/title' => 'Yoga');
ok !$dav->text('ann@home.test', 'work', 'yoga.ics'), 'gone from work'; like unfold($dav->text('ann@home.test', 'family', 'yoga.ics')), qr/SUMMARY:Yoga\r/, 'in family, the change with it';
$ann->patch_ok('/app/api/events/family/yoga.ics' => json => { to_calendar => 'nope' })->status_is(404);
$ann->patch_ok("/app/api/events/family/$file" => json => { to_calendar => 'work' })->status_is(200)->json_is('/calendar' => 'work');
is $store->event($id{'ann@home.test'}, $uid)->{cal_slug}, 'work', 'the reply runner follows the move';
# the calendars: rename, recolour, delete (never the last one; confirm first)
$ann->patch_ok('/app/api/calendars/family' => json => { name => 'Home', color => '#2e8b57' })->status_is(200)->json_is('' => { slug => 'family', name => 'Home', color => '#2E8B57' });
$ann->patch_ok('/app/api/calendars/family' => json => { color => 'green' })->status_is(400)->json_is('/error' => 'color is #RRGGBB');
$ann->patch_ok('/app/api/calendars/family' => json => {})->status_is(400);
$ann->patch_ok('/app/api/calendars/nope' => json => { name => 'x' })->status_is(404);
$ann->post_ok('/app/api/calendars' => json => { name => 'Sport', color => '#123456' })->status_is(201)->json_is('/color' => '#123456');
$bob->delete_ok('/app/api/calendars/bobcal?confirm=true')->status_is(409)->json_like('/error' => qr/only calendar/);
$ann->delete_ok('/app/api/calendars/work')->status_is(400)->json_like('/error' => qr/confirm=true/);
$before = @{ $post->{sent} };
$ann->delete_ok('/app/api/calendars/work?confirm=true')->status_is(200)->json_is('/deleted' => 'work')->json_is('/events' => 1)->json_is('/cancelled' => [ 'bob@home.test', 'dave@home.test' ], 'the guests of the event in it told');
ok !$dav->{acct}{'ann@home.test'}{work}, 'the calendar is gone';
is scalar @{ $post->{sent} }, $before + 1, 'one cancel'; is last_mail()->{method}, 'CANCEL';
ok !$dav->text('bob@home.test', 'bobcal', $bobfile), 'the copy in bob\'s calendar went with it';
$bob->get_ok('/app/api/invitations?all=true')->json_is('/items/0/state' => 'cancelled');
$bob->post_ok("/app/api/invitations/$iid/answer" => json => { answer => 'accepted' })->status_is(409);
is $store->event($id{'ann@home.test'}, $uid), undef, 'no longer an open invitation';

# deleting one event with guests: a cancel; notify=false: none
$ann->post_ok('/app/api/events' => json => { calendar => 'family', title => 'Tea', start => '2026-03-01T15:00:00+01:00', attendees => [ 'carol@example.net' ] })->status_is(201);
my $tea = $ann->tx->res->json->{file};
$ann->delete_ok("/app/api/events/family/$tea")->status_is(200)->json_is('/invitations/cancelled' => [ 'carol@example.net' ]);
is last_mail()->{method}, 'CANCEL';
$ann->post_ok('/app/api/events' => json => { calendar => 'family', title => 'Tea 2', start => '2026-03-01T15:00:00+01:00', attendees => [ 'carol@example.net' ], notify => Mojo::JSON->false })->status_is(201)->json_is('/invitations/sent' => []);
$before = @{ $post->{sent} };
$ann->delete_ok('/app/api/events/family/' . $ann->tx->res->json->{file} . '?notify=false')->status_is(200);
is scalar @{ $post->{sent} }, $before, 'notify=false: no cancel';

# ---- the pages ------------------------------------------------------------------------------------------------------------------
$ann->get_ok('/app/new')->status_is(200)->element_exists('select[name=reminder] option[value=15]')->element_exists('input[name=invite]')->element_exists('input[name=guests_shown]');
$ann->post_ok('/app/new' => \%origin => form => { cal => 'family', title => 'Picnic', start_date => '2027-04-04', start_time => '12:00', end_date => '2027-04-04', end_time => '14:00',
                                                  repeat => 'none', invite => 'carol@example.net, Dave <dave@home.test>', reminder => '60', reminder_how => 'email', guests_shown => 1 })
    ->status_is(302);
my ($pic) = grep { $dav->text('ann@home.test', 'family', $_) =~ /SUMMARY:Picnic/ } keys %{ $dav->{acct}{'ann@home.test'}{family}{items} };
my $pt = unfold($dav->text('ann@home.test', 'family', $pic));
like $pt, qr/ATTENDEE[^\r]*mailto:carol\@example\.net/; like $pt, qr/CN="Dave"[^\r]*mailto:dave\@home\.test/; like $pt, qr/ACTION:EMAIL\r\n.*TRIGGER:-PT1H/s, 'an hour before, by mail';
like last_mail()->{subject}, qr/^Invitation: Picnic/;
$ann->get_ok("/app/e/family/$pic")->status_is(200)->element_exists('select[name=reminder] option[value=60][selected]')->element_exists('select[name=reminder_how] option[value=email][selected]')
    ->element_exists('input[name=guest][value="carol@example.net"][checked]')->element_exists('form[action$="/invite"]', 'Send the invitation again')->content_like(qr/no answer yet/);
# unticking a guest on the page: a cancel to them
$ann->post_ok("/app/e/family/$pic" => \%origin => form => { title => 'Picnic', start_date => '2027-04-04', start_time => '12:00', end_date => '2027-04-04', end_time => '14:00', repeat => 'none',
                                                          etag => $dav->{acct}{'ann@home.test'}{family}{items}{$pic}{etag}, guests_shown => 1, guest => 'dave@home.test', reminder => '60', reminder_how => 'email' })->status_is(302);
is last_mail()->{method}, 'CANCEL'; is_deeply last_mail()->{to}, [ 'carol@example.net' ];
unlike unfold($dav->text('ann@home.test', 'family', $pic)), qr/carol/, 'carol is off the event';
# bob's invitations on the page; answering there
$dav->add_cal('dave@home.test', 'davecal', name => 'Dave');
my $dave = as('dave@home.test');
$dave->get_ok('/app/suggestions')->status_is(200)->text_is('h2#invitations' => 'Invitations')->content_like(qr/Picnic/)->element_exists('form[action^="/app/invitations/"] input[name=answer][value=accepted]')
    ->content_like(qr{2027-04-04 12:00<br>}, 'when, in words a person reads');
$dave->get_ok('/app/?m=2027-04')->status_is(200)->text_is('a[href="/app/suggestions#invitations"]' => 'Invitations (1)', 'the side link counts what waits');
$dave->get_ok('/app/api/invitations')->json_is('/items/0/title' => 'Picnic');
my $did = $dave->tx->res->json->{items}[0]{invitation_id};
$dave->post_ok("/app/invitations/$did/answer" => \%origin => form => { answer => 'tentative' })->status_is(302)->header_is(Location => '/app/suggestions');
like unfold($dav->text('ann@home.test', 'family', $pic)), qr/PARTSTAT=TENTATIVE[^\r]*:mailto:dave\@home\.test/, 'dave\'s maybe on ann\'s event';
# the calendars page
$ann->get_ok('/app/calendars')->status_is(200)->element_exists('form[action="/app/calendars/family/edit"] input[name=color][value="#2e8b57"]')->element_exists('form[action="/app/calendars/family/delete"]');
$ann->post_ok('/app/calendars/sport/edit' => \%origin => form => { name => 'Sports', color => '#00ff00' })->status_is(302); is $dav->{acct}{'ann@home.test'}{sport}{name}, 'Sports'; is $dav->{acct}{'ann@home.test'}{sport}{color}, '#00FF00';
$ann->post_ok('/app/calendars/sport/delete' => \%origin => form => {})->status_is(302); ok $dav->{acct}{'ann@home.test'}{sport}, 'not without the box ticked';
$ann->post_ok('/app/calendars/sport/delete' => \%origin => form => { confirm => 1 })->status_is(302); ok !$dav->{acct}{'ann@home.test'}{sport}, 'deleted';

# ---- an account with no calendar at all (a phone that never opened the calendar) says yes: its first calendar is made for it
($id{'erin@home.test'}) = $dbh->selectrow_array("INSERT INTO identity.accounts (email, display_name) VALUES ('erin\@home.test', 'Erin') RETURNING account_id");
my $erin = as('erin@home.test');
$ann->post_ok('/app/api/events' => json => { calendar => 'family', title => 'Board game night', start => '2027-05-01T19:00:00+02:00', end => '2027-05-01T22:00:00+02:00',
                                             attendees => [ 'erin@home.test' ], alarms => [ '1h', '1d email' ] })->status_is(201)->json_is('/invitations/sent' => [ 'erin@home.test' ]);
my $board = $ann->tx->res->json->{file};
$erin->get_ok('/app/api/calendars')->status_is(200)->json_is('/total' => 0, 'erin has no calendar');
$erin->get_ok('/app/api/invitations')->status_is(200)->json_is('/items/0/title' => 'Board game night');
my $eid = $erin->tx->res->json->{items}[0]{invitation_id};
$erin->post_ok("/app/api/invitations/$eid/answer" => json => { answer => 'yes' })->status_is(200, 'accepted, not "No calendar yet"')->json_is('/state' => 'accepted')
     ->json_is('/calendar' => 'calendar')->json_is('/calendar_made' => 'calendar', 'the answer says a calendar was made')->json_is('/organizer_told' => Mojo::JSON->true);
is $dav->{acct}{'erin@home.test'}{calendar}{name}, 'Calendar', 'named "Calendar", as the page\'s "No calendar yet" form suggests';
my $efile = $erin->tx->res->json->{file};
my $ecopy = unfold($dav->text('erin@home.test', 'calendar', $efile));
like $ecopy, qr/PARTSTAT=ACCEPTED[^\r]*:mailto:erin\@home\.test/, 'the event in it, with her answer';
like $ecopy, qr/TRIGGER:-PT1H/, 'ann\'s one-hour reminder copied'; like $ecopy, qr/ACTION:EMAIL\r\n(?:[^\r]*\r\n)*?ATTENDEE:mailto:erin\@home\.test\r\n/, 'the email reminder mails erin, not ann';
unlike $ecopy, qr/ATTENDEE:mailto:ann\@home\.test\r\n/, 'no reminder of ann\'s mails ann from erin\'s calendar';
like unfold($dav->text('ann@home.test', 'family', $board)), qr/PARTSTAT=ACCEPTED[^\r]*:mailto:erin\@home\.test/, 'ann sees her yes';
$erin->get_ok('/app/api/calendars')->json_is('/total' => 1);
# a second answer finds the calendar there: none made again
$erin->post_ok("/app/api/invitations/$eid/answer" => json => { answer => 'maybe' })->status_is(200)->json_is('/state' => 'tentative')->json_is('/calendar' => 'calendar')->json_hasnt('/calendar_made');
like unfold($dav->text('erin@home.test', 'calendar', $efile)), qr/TRIGGER:-PT1H/, 'the reminder kept on a second answer';
# no says no without a calendar: nothing made
($id{'finn@home.test'}) = $dbh->selectrow_array("INSERT INTO identity.accounts (email, display_name) VALUES ('finn\@home.test', 'Finn') RETURNING account_id");
my $finn = as('finn@home.test');
$ann->post_ok('/app/api/events' => json => { calendar => 'family', title => 'Quiz', start => '2027-05-02T19:00:00+02:00', attendees => [ 'finn@home.test' ] })->status_is(201);
$finn->get_ok('/app/api/invitations'); my $fid = $finn->tx->res->json->{items}[0]{invitation_id};
$finn->post_ok("/app/api/invitations/$fid/answer" => json => { answer => 'no' })->status_is(200)->json_is('/state' => 'declined')->json_hasnt('/calendar_made');
ok !$dav->{acct}{'finn@home.test'}, 'no calendar made for a no';

done_testing;
