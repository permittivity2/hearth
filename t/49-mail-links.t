# The calendar's mail links: "Add this to your calendar" in inbound mail. The plain reading and the gate
# (Hearth::Calendar::MailExtract, pure), the third consent notice, the milter's row + header + footer
# (Hearth::Mail::BlockLink with a fake database and milter context), the proposal request for a mail, the
# arrival runner's claim and gate (Hearth::Calendar::Runner, fake store and AI client; the claim's SQL against a fake
# handle), and the calendar's pages: /app/m/<token>, Suggestions, the switches (Test::Mojo, fake CalDAV and store).
use v5.36;
use utf8;
use Test::More;
use FindBin ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib";
use Hearth;
use JSON::PP ();
use Hearth::Calendar::ICal qw(valid_timezone);
use Hearth::Calendar::MailExtract qw(guess event_score looks_like_event sender_address clean_subject text_excerpt);
use Hearth::Calendar::AI;
use Hearth::Calendar::AI::Consent;
use Hearth::Calendar::MailLinks;
use Hearth::Calendar::Runner;
use Hearth::Mail::BlockLink;

plan skip_all => 'no tzdata for Europe/Berlin here' unless valid_timezone('Europe/Berlin');
my $NOW = 1_798_000_000;          # 2026-12-23 04:26 UTC: a Wednesday

# ---- the plain reading: guess
{
    my $g = guess(subject => 'Re: Fwd: Dentist', text => "See you on Tuesday at 3:30 pm.\nLocation: 12 Main St\n", zone => 'Europe/Berlin', now => $NOW);
    is $g->{title}, 'Dentist', 'Re:/Fwd: cleaned from the subject'; is $g->{all_day}, 0; is $g->{start}, '2026-12-29T15:30:00', 'next Tuesday, 15:30'; is $g->{end}, '2026-12-29T16:30:00', 'an hour long';
    is $g->{location}, '12 Main St', 'a Location: line'; is $g->{source}, 'weekday';
    $g = guess(subject => 'Game', text => 'Saturday, January 9, 2027 from 2 to 4 pm', zone => 'UTC', now => $NOW);
    is "$g->{start} $g->{end}", '2027-01-09T14:00:00 2027-01-09T16:00:00', 'a month name date with a range'; is $g->{source}, 'month name';
    $g = guess(subject => 'Webinar', text => 'on 2026-12-24', zone => 'UTC', now => $NOW);
    is $g->{all_day}, 1, 'no time: all day'; is "$g->{start} $g->{end}", '2026-12-24 2026-12-25', 'the end is the day after'; is $g->{source}, 'iso date';
    $g = guess(subject => 'x', text => 'dinner at 7', zone => 'UTC', now => $NOW); is $g->{start}, '2026-12-24T19:00:00', '"at 7" is the evening; no date: tomorrow'; is $g->{source}, 'default: tomorrow';
    $g = guess(subject => 'x', text => 'see you 3/45', zone => 'UTC', now => $NOW); is $g->{source}, 'default: tomorrow', 'not a date: no credit for one';
    $g = guess(subject => 'x', text => 'Feb 3', zone => 'UTC', now => $NOW); is $g->{start}, '2027-02-03', 'a month and day: the coming one';
    $g = guess(subject => 'x', text => 'Oct 3', zone => 'UTC', now => $NOW); is $g->{start}, '2027-10-03', 'one well past means next year';
    $g = guess(subject => 'x', text => 'tomorrow noon', zone => 'UTC', now => $NOW); is $g->{start}, '2026-12-24T12:00:00', 'tomorrow, noon';
    $g = guess(subject => '', text => '', zone => 'UTC', now => $NOW); is $g->{title}, 'Event from email', 'no subject: a title'; is $g->{all_day}, 1;
    # the shape an AI proposal has, so to_form takes it
    my $f = Hearth::Calendar::AI::to_form({ %{ guess(subject => 'D', text => 'tomorrow at 9am', zone => 'Europe/Berlin', now => $NOW) }, timezone => 'Europe/Berlin' }, 'Europe/Berlin');
    is "$f->{start_date} $f->{start_time} $f->{end_time}", '2026-12-24 09:00 10:00', 'to_form takes a guess';
    is clean_subject('RE: Re[2]: [list] Hello  there'), 'Hello there', 'subject cleaning';
    is sender_address('Ann B <Ann@Example.org>'), 'ann@example.org', 'the bare address'; is sender_address('bob@x.test'), 'bob@x.test'; is sender_address('nobody'), '';
}

# ---- the gate: event_score
{
    my %o = (zone => 'UTC', now => $NOW);
    my ($s, $why) = event_score('Dentist appointment', 'Tuesday 2026-12-29 at 3:30 pm', %o, from => 'Dr <dr@clinic.test>');
    is $s, 7, 'an event word, a date, a time, a day'; like $why, qr/event word.*date.*time.*day/;
    ok looks_like_event('Lunch tomorrow at 1 pm', '', %o), 'a lunch tomorrow passes';
    ($s) = event_score('Your receipt', 'Thanks for your order on 12/25', %o, from => 'no-reply@shop.test'); ok $s < 2, 'a receipt from no-reply stays home';
    ($s) = event_score('Your receipt and tickets for the game', 'Saturday 2:00 PM at the stadium, 2026-12-26', %o, from => 'tickets@club.test'); ok $s >= 2, 'a receipt with tickets for a game still goes (a weight, not a veto)';
    ($s, $why) = event_score('Meeting Friday at 3 pm', 'agenda', %o, from => 'ann@x.test', dismissed_before => 3); like $why, qr/3 dismissed from this sender/; is $s, 5 - 2 - 0 + 0, 'three dismissals cost two';
    ($s, $why) = event_score('Reminder: Haircut at 1:30 PM today', 'x', %o, from => 'noreply@home.test', own_from => 'noreply@home.test'); is $s, -99, "the calendar's own reminder"; like $why, qr/own mail/;
    ($s, $why) = event_score('[hearth] 2 problems on web31', 'meeting at 3 pm', %o, from => 'Hearth <noreply@home.test>', own_from => 'noreply@home.test'); is $s, -99, "the suite's own alert"; like $why, qr/alert/;
    ($s) = event_score('Reminder: x', 'meeting 3 pm', %o, from => 'someone@else.test', own_from => 'noreply@home.test'); ok $s > 0, 'the same subject from anyone else is just mail';
    is_deeply [ event_score('', '', %o) ], [ 0, 'empty' ], 'nothing at all';
    ($s, $why) = event_score('Hello', 'how are you', %o); is $s, 0; is $why, 'nothing date-like';
}

# ---- the excerpt
SKIP: {
    skip 'Email::MIME is not installed (apt install libemail-mime-perl)', 8 unless eval { require Email::MIME; 1 };
    is text_excerpt("Content-Type: text/plain; charset=utf-8\r\n", "Hello  there,\r\n\r\n\r\n\r\nthe   body.\r\n"), "Hello there,\n\nthe body.", 'plain: CR dropped, runs collapsed';
    is text_excerpt('', "just text\r\n"), 'just text', 'no headers: text/plain';
    my $alt = "MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"bb\"\r\n";
    is text_excerpt($alt, "--bb\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\ncaf=C3=A9 at 3\r\n--bb\r\nContent-Type: text/html\r\n\r\n<p>html version</p>\r\n--bb--\r\n"), "caf\x{e9} at 3", 'the first text/plain leaf, decoded';
    is text_excerpt("Content-Type: text/html\r\n", "<style>p{}</style><p>Dinner &amp; drinks</p><div>at 7<br>pm</div>"), "Dinner & drinks\nat 7\npm", 'html only: tags stripped, entities unescaped' or diag text_excerpt("Content-Type: text/html\r\n", "<style>p{}</style><p>Dinner &amp; drinks</p><div>at 7<br>pm</div>");
    is length text_excerpt('', 'x' x 20000, 100), 100, 'cut to the limit';
    is text_excerpt("Content-Type: multipart/mixed; boundary=\"m\"\r\n", "--m\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n--m--\r\n"), '', 'an attachment only: nothing';
    is text_excerpt('', ''), '', 'empty body';
    is text_excerpt("Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=\"s\"\r\n", "--s\r\nContent-Type: text/plain\r\n\r\nsigned text\r\n--s\r\nContent-Type: application/pgp-signature\r\n\r\nSIG\r\n--s--\r\n"), 'signed text', 'a signed message: its text part';
}

# ---- the third notice
{
    my ($b, $a) = (Hearth::Calendar::AI::Consent::notice_body(), Hearth::Calendar::AI::Consent::notice_body('auto'));
    isnt $a, $b, 'the arrival notice has its own words'; like $a, qr/as it arrives/; like $a, qr/subject, sender, date and the first part of its text/; like $a, qr/Anthropic/;
    like $b, qr/Nothing is sent until you press one of those buttons/, 'the first notice still promises nothing before a click: it must not cover the runner';
    isnt Hearth::Calendar::AI::Consent::notice_sha256('auto'), Hearth::Calendar::AI::Consent::notice_sha256(), 'two hashes';
    is Hearth::Calendar::AI::Consent::notice_sha256('research'), Hearth::Calendar::AI::Consent::notice_sha256('propose'), 'every other kind is the first notice';
    like Hearth::Calendar::AI::Consent::tag('auto'), qr/^calendar:auto:[0-9a-f]{16}$/, 'the tag: calendar:auto:<sha16>';
    is Hearth::Calendar::AI::Consent::tag('auto'), 'calendar:auto:' . substr(Hearth::Calendar::AI::Consent::notice_sha256('auto'), 0, 16), 'of the arrival notice';
    like Hearth::Calendar::AI::Consent::tag('propose'), qr/^calendar:propose:[0-9a-f]{16}$/, 'the others as before';
    is Hearth::Calendar::AI::Consent::tag('propose'), 'calendar:propose:' . substr(Hearth::Calendar::AI::Consent::notice_sha256(), 0, 16);
}

# ---- the AI request for a mail
{
    package FakeClient;
    sub new { bless { calls => [], queue => [], configured => 1 }, shift }
    sub configured ($self) { $self->{configured} }
    sub text ($self, $t) { push @{ $self->{queue} }, { status => 200, headers => {}, body => '', json => { model => 'fake', content => [ { type => 'text', text => (ref $t ? JSON::PP->new->canonical->encode($t) : $t) } ], usage => { input_tokens => 1 } } }; return $self }
    sub answer ($self, $r) { push @{ $self->{queue} }, $r; return $self }
    sub messages ($self, $req, %o) { push @{ $self->{calls} }, { req => $req, %o }; my $r = shift @{ $self->{queue} } // die "no answer scripted\n"; die "$r->{die}\n" if $r->{die}; return $r }
    sub messages_p ($self, $req, %o) { require Mojo::Promise; my $r = eval { $self->messages($req, %o) }; return $@ ? Mojo::Promise->reject($@) : Mojo::Promise->resolve($r) }
}
sub proposal (%o) { return { event => JSON::PP::true, why => 'an appointment', kind => 'appointment', title => 'Dentist', all_day => JSON::PP::false, start => '2026-12-29T15:00:00', end => '2026-12-29T16:00:00',
                             location => '12 Main Street', timezone => 'Europe/Berlin', description => 'Bring the card.', confidence => 'high', note => undef, research => { worth_it => JSON::PP::false }, %o } }
{
    my $c = FakeClient->new; my $ai = Hearth::Calendar::AI->new(client => $c);
    $c->text(proposal());
    my $r = $ai->propose(text => 'See you Tuesday at 3 pm.', from => 'Dr <dr@clinic.test>', date => 'Tue, 22 Dec 2026 10:00:00 +0100', subject => 'Appointment', dismissed_before => 2, zone => 'Europe/Berlin', now => $NOW, account_key => 5, kind => 'auto');
    ok $r->{ok}, 'propose for a mail';
    like $c->{calls}[0]{req}{messages}[0]{content}, qr/\ATime zone: Europe\/Berlin\nReference date and time: \w+day 2026-12-23 \d\d:\d\d\nContext: the recipient dismissed 2 earlier proposals made from this sender's emails; weigh that, it is not a rule\.\n\nFrom: Dr <dr\@clinic\.test>\nDate: Tue, 22 Dec 2026 10:00:00 \+0100\nSubject: Appointment\n\nSee you Tuesday at 3 pm\.\z/, 'the user message: zone, reference, the dismissal hint, From/Date/Subject, the excerpt';
    is $c->{calls}[0]{consent}, Hearth::Calendar::AI::Consent::tag('auto'), 'the auto consent tag';
    like $c->{calls}[0]{req}{system}[0]{text}, qr/"event" \(true or false.*"why".*"kind"/s, 'the system prompt asks for event, why and kind';
    $c->text(proposal());
    $ai->propose(text => 'x', zone => 'UTC', now => $NOW, from => 'a@b.test', subject => 'S', dismissed_before => 1);
    like $c->{calls}[1]{req}{messages}[0]{content}, qr/dismissed 1 earlier proposal made from/, 'one is singular'; is $c->{calls}[1]{consent}, Hearth::Calendar::AI::Consent::tag('propose'), 'a click is the first notice';
    $c->text(proposal()); $ai->propose(text => 'pasted', zone => 'UTC', now => $NOW);
    like $c->{calls}[2]{req}{messages}[0]{content}, qr/\ATime zone: UTC\nReference date and time: [^\n]+\n\npasted\z/, 'a pasted text is as it was: no mail header';
    $c->text(proposal()); $ai->propose(text => 'x', zone => 'UTC', kind => 'research;drop');
    is $c->{calls}[3]{consent}, Hearth::Calendar::AI::Consent::tag('propose'), 'an unknown kind is a click';
}

# ---- the milter: a row, a header, a line in the footer
{
    package FakeDBH;
    sub new { bless { accounts => { 'ann@home.test' => 1, 'bob@home.test' => 2, 'cy@home.test' => 3 }, enabled => { 1 => 1 }, optout => {}, cal_table => 1, links => [], block => {}, fail_insert => 0, ping => 1 }, shift }
    sub ping { 1 }
    sub selectrow_array ($self, $sql, $attr = undef, @b) {
        return ($self->{cal_table} ? 1 : 0) if $sql =~ /to_regclass\('calendar\.mail_links'\)/;
        return () if $sql =~ /FROM mail\.block_link_optout/ && !$self->{optout}{ $b[0] };
        return (1) if $sql =~ /FROM mail\.block_link_optout/;
        return () if $sql =~ /FROM identity\.aliases/;
        if ($sql =~ /SELECT account_id FROM identity\.accounts WHERE lower\(email\) = \?/) { my $id = $self->{accounts}{ $b[0] }; return $id ? ($id) : () }
        return () if $sql =~ /replace\(lower\(email\)/;
        die "unexpected query: $sql";
    }
    sub selectcol_arrayref ($self, $sql, @) { my ($in) = $sql =~ /IN \(([\d,]+)\)/; return [ grep { $self->{enabled}{$_} } split /,/, $in ] }
    sub do ($self, $sql, $attr = undef, @b) {
        if ($sql =~ /INSERT INTO calendar\.mail_links/) { die "insert refused\n" if $self->{fail_insert}; push @{ $self->{links} }, { token => $b[0], accounts => $b[1], message_id => $b[2], subject => $b[3], sender => $b[4], sent_at => $b[5], excerpt => $b[6], days => $b[7] }; return 1 }
        if ($sql =~ /INSERT INTO mail\.block_links/) { $self->{block}{ $b[0] } = $b[1]; return 1 }
        die "unexpected do: $sql";
    }
}
{
    package FakeCtx;
    sub new { bless { priv => undef, sym => {}, headers => [], body => [] }, $_[0] }
    sub setpriv ($s, $p) { $s->{priv} = $p; 1 } sub getpriv ($s) { $s->{priv} }
    sub getsymval ($s, $k) { $s->{sym}{$k} }
    sub addheader ($s, $n, $v) { push @{ $s->{headers} }, [ $n, $v ]; 1 }
    sub replacebody ($s, $data) { push @{ $s->{body} }, $data; 1 }
}
my $dbh = FakeDBH->new;
my @log;
sub bl (%o) { Hearth::Mail::BlockLink->new(config => { base_domain => 'home.test', features => { mail => { block_link => 'off', calendar_links => 1, %{ $o{mail} // {} } } }, database => { host => 'x' } }, dbh => $dbh, log => sub (@l) { push @log, @l }, %{ $o{more} // {} }) }
my @HDR = ([ 'Message-ID', '<abc@elsewhere.test>' ], [ 'From', '=?UTF-8?Q?Dr=2E_Caf=C3=A9?= <dr@clinic.test>' ], [ 'To', 'ann@home.test' ], [ 'Subject', '=?UTF-8?Q?Dentist_=E2=80=93_Tuesday?=' ],
           [ 'Date', 'Tue, 22 Dec 2026 10:00:00 +0100' ], [ 'Content-Type', 'text/plain; charset=utf-8' ]);
sub feed ($b, %m) {
    my $cb = $b->callbacks;
    my $ctx = FakeCtx->new;
    my @rc;
    push @rc, $cb->{connect}->($ctx, 'client.test', undef), $cb->{envfrom}->($ctx, '<s@elsewhere.test>');
    push @rc, $cb->{envrcpt}->($ctx, "<$_>") for @{ $m{rcpt} };
    push @rc, $cb->{data}->($ctx);
    push @rc, $cb->{header}->($ctx, @$_) for @{ $m{headers} // \@HDR };
    push @rc, $cb->{eoh}->($ctx);
    push @rc, $cb->{body}->($ctx, $_, length $_) for @{ $m{body} // [ "See you on Tuesday at 3 pm.\r\n", "Bring the card.\r\n" ] };
    push @rc, $cb->{eom}->($ctx), $cb->{close}->($ctx);
    return ($ctx, [ grep { $_ != 100 } @rc ]);
}
{
    my $s = Hearth::Mail::BlockLink::calendar_settings({ calendar_links => 1 }, 'home.test');
    is_deeply $s, { url => 'https://calendar.home.test', ttl_days => 30, excerpt_chars => 16000 }, 'true: the defaults from base_domain';
    is_deeply Hearth::Mail::BlockLink::calendar_settings({ calendar_links => { url => 'https://cal.example.net/', ttl_days => 7, excerpt_chars => 500 } }, 'home.test'), { url => 'https://cal.example.net', ttl_days => 7, excerpt_chars => 500 }, 'a hash overrides; the slash goes';
    is Hearth::Mail::BlockLink::calendar_settings({}, 'home.test'), undef, 'unset: off'; is Hearth::Mail::BlockLink::calendar_settings({ calendar_links => 0 }, 'home.test'), undef, 'false: off';
    is Hearth::Mail::BlockLink::calendar_settings({ calendar_links => { enabled => 'false' } }, 'home.test'), undef, 'enabled: false: off';
    is Hearth::Mail::BlockLink::calendar_settings({ calendar_links => { ttl_days => 'x', excerpt_chars => -1 } }, 'home.test')->{ttl_days}, 30, 'a bad number is the default';
    is Hearth::Mail::BlockLink::footer_text('L', 'C'), "\n\n-- \nThis message was sent to one of your addresses. To block that address:\nL\nAdd this to your calendar: C\n", 'both lines in one footer';
    is Hearth::Mail::BlockLink::footer_text(undef, 'C'), "\n\n-- \nAdd this to your calendar: C\n", 'the calendar line alone';
    is Hearth::Mail::BlockLink::footer_text('L'), "\n\n-- \nThis message was sent to one of your addresses. To block that address:\nL\n", 'the block line alone, as before';
    like Hearth::Mail::BlockLink::footer_html(undef, 'https://c/?a=1&b=2'), qr{^<div style="[^"]+"><a href="https://c/\?a=1&amp;b=2">Add this to your calendar</a></div>$}, 'html: a muted div with the link';
    like Hearth::Mail::BlockLink::footer_html('L', 'C'), qr{To block that address</a><br><a href="C">Add this to your calendar</a></div>$}, 'html: both, one div';
}
SKIP: {
    skip 'Email::MIME is not installed', 38 unless eval { require Email::MIME; 1 };
    my $inj = \&Hearth::Mail::BlockLink::inject_footer;
    my $out = $inj->("Content-Type: text/plain; charset=utf-8\r\n", "Hello\r\n", undef, 'https://calendar.home.test/app/m/T');
    is $out, "Hello\r\n\r\n\r\n-- \r\nAdd this to your calendar: https://calendar.home.test/app/m/T\r\n", 'text/plain: the calendar line in the footer block';
    $out = $inj->("Content-Type: multipart/alternative; boundary=\"bb\"\r\n", "--bb\r\nContent-Type: text/plain\r\n\r\nhi\r\n--bb\r\nContent-Type: text/html\r\n\r\n<html><body><p>hi</p></body></html>\r\n--bb--\r\n", 'LINK', 'CAL');
    like $out, qr{<p>hi</p><div style="[^"]+">This message was sent to one of your addresses\. <a href="LINK">To block that address</a><br><a href="CAL">Add this to your calendar</a></div></body>}, 'text/html: one muted div, both links';
    like $out, qr/hi\r\n\r\n-- \r\nThis message was sent to one of your addresses\. To block that address:\r\nLINK\r\nAdd this to your calendar: CAL\r\n/, 'and the plain leaf too';
    is $inj->("Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=\"s\"\r\n", "--s\r\nContent-Type: text/plain\r\n\r\nx\r\n--s--\r\n", undef, 'CAL'), undef, 'signed: no body rewrite';

    # a message to ann (switched on): one row, the header, the footer; block_link off
    @log = (); $dbh->{links} = [];
    my ($ctx, $bad) = feed(bl(), rcpt => ['ann@home.test']);
    is_deeply $bad, [], 'every callback continued';
    is scalar @{ $dbh->{links} }, 1, 'one row'; my $row = $dbh->{links}[0];
    like $row->{token}, qr/^[0-9a-f]{64}$/, 'a 64-hex token'; is $row->{accounts}, '[1]', 'the consenting account ids as JSON';
    is $row->{message_id}, '<abc@elsewhere.test>', 'Message-ID'; is $row->{subject}, "Dentist \x{2013} Tuesday", 'the Subject, decoded'; is $row->{sender}, 'Dr. Caf' . "\x{e9}" . ' <dr@clinic.test>', 'the From, decoded'; is $row->{sent_at}, 'Tue, 22 Dec 2026 10:00:00 +0100', 'the Date header';
    is $row->{excerpt}, "See you on Tuesday at 3 pm.\nBring the card.", 'the excerpt of the text part'; is $row->{days}, 30, 'for 30 days';
    is_deeply $ctx->{headers}, [ [ 'X-Hearth-Calendar', "https://calendar.home.test/app/m/$row->{token}" ] ], 'the header, and no List-Unsubscribe (block_link is off)';
    my $new = join '', @{ $ctx->{body} };
    like $new, qr{^See you on Tuesday at 3 pm\.\r\nBring the card\.\r\n\r\n\r\n-- \r\nAdd this to your calendar: https://calendar\.home\.test/app/m/$row->{token}\r\n$}, 'the footnote line in the body';
    is scalar keys %{ $dbh->{block} }, 0, 'no block link row';
    unlike join("\n", @log), qr/$row->{token}|Dentist|Tuesday/, 'no token, no subject, no text in the log'; like join("\n", @log), qr/calendar link for 1 account/;

    # block_link both: the block line and the calendar line, one footer, one link
    @log = (); $dbh->{links} = []; $dbh->{block} = {};
    $dbh->{aliases_ok} = 1;
    ($ctx, $bad) = feed(bl(mail => { block_link => 'both' }), rcpt => ['ann@home.test', 'bob@home.test']);
    is scalar @{ $dbh->{links} }, 1, 'two recipients, one calendar row'; is $dbh->{links}[0]{accounts}, '[1]', 'only the consenting one on it (bob did not switch it on)';
    is scalar keys %{ $dbh->{block} }, 0, 'primary addresses only: no block link, as before';
    my %h = map { $_->[0] => 1 } @{ $ctx->{headers} }; ok $h{'X-Hearth-Calendar'}, 'the calendar header'; ok !$h{'List-Unsubscribe'}, 'no unsubscribe header without a block link';
    like join('', @{ $ctx->{body} }), qr/Add this to your calendar: /, 'the footer carries the line even so (block mode body/both, no alias)';

    # a message nobody consented to: nothing, and nothing buffered
    $dbh->{links} = [];
    ($ctx, $bad) = feed(bl(), rcpt => ['bob@home.test', 'cy@home.test']);
    is scalar @{ $dbh->{links} }, 0, 'no consenting recipient: no row'; is scalar @{ $ctx->{headers} }, 0, 'no header'; is scalar @{ $ctx->{body} }, 0, 'no body rewrite';
    # two consenting accounts: one link for both
    $dbh->{enabled} = { 1 => 1, 3 => 1 }; $dbh->{links} = [];
    ($ctx, $bad) = feed(bl(), rcpt => ['ann@home.test', 'cy@home.test']);
    is scalar @{ $dbh->{links} }, 1, 'one link shared by every consenting recipient'; is $dbh->{links}[0]{accounts}, '[1,3]', 'both accounts on it'; is scalar(grep { $_->[0] eq 'X-Hearth-Calendar' } @{ $ctx->{headers} }), 1, 'one header';
    $dbh->{enabled} = { 1 => 1 };
    # an account that opted out of the block link still gets its calendar link
    $dbh->{optout}{1} = 1; $dbh->{links} = [];
    ($ctx, $bad) = feed(bl(mail => { block_link => 'both' }), rcpt => ['ann@home.test']); is scalar @{ $dbh->{links} }, 1, 'the block-link opt-out is its own switch'; delete $dbh->{optout}{1};
    # the calendar tables missing (a suite without the calendar): the message is untouched
    $dbh->{cal_table} = 0; $dbh->{links} = [];
    ($ctx, $bad) = feed(bl(), rcpt => ['ann@home.test']); is_deeply $bad, [], 'no calendar schema: continues'; is scalar @{ $dbh->{links} }, 0, 'no row'; is scalar @{ $ctx->{headers} }, 0, 'no header'; $dbh->{cal_table} = 1;
    # off by default: the milter does nothing for the calendar
    @log = (); $dbh->{links} = [];
    ($ctx, $bad) = feed(bl(mail => { calendar_links => 0 }), rcpt => ['ann@home.test']); is scalar @{ $dbh->{links} }, 0, 'calendar_links off: no row'; is scalar @{ $ctx->{body} }, 0, 'and no rewrite';
    # signed: header and row, no body rewrite
    $dbh->{links} = [];
    ($ctx, $bad) = feed(bl(), rcpt => ['ann@home.test'], headers => [ @HDR[0 .. 4], [ 'Content-Type', 'multipart/signed; protocol="application/pgp-signature"; boundary="s"' ] ],
                        body => [ "--s\r\nContent-Type: text/plain\r\n\r\nsigned text\r\n--s\r\nContent-Type: application/pgp-signature\r\n\r\nSIG\r\n--s--\r\n" ]);
    is scalar @{ $dbh->{links} }, 1, 'signed: a row'; is $dbh->{links}[0]{excerpt}, 'signed text', 'with the text'; is scalar(grep { $_->[0] eq 'X-Hearth-Calendar' } @{ $ctx->{headers} }), 1, 'and the header'; is scalar @{ $ctx->{body} }, 0, 'but the body is left alone';
    # a database that refuses the row: the message goes through, the block link (if any) is unharmed
    @log = (); $dbh->{links} = []; $dbh->{fail_insert} = 1;
    ($ctx, $bad) = feed(bl(), rcpt => ['ann@home.test']); is_deeply $bad, [], 'a refused insert: continues'; is scalar @{ $ctx->{headers} }, 0, 'no header'; like join("\n", @log), qr/calendar link: insert refused/, 'logged'; $dbh->{fail_insert} = 0;
    # too big: the header and the row go, the footer does not
    $dbh->{links} = [];
    ($ctx, $bad) = feed(bl(more => { max_body => 10 }), rcpt => ['ann@home.test']); is scalar @{ $dbh->{links} }, 1, 'a big body: a row'; is $dbh->{links}[0]{excerpt}, '', 'without an excerpt'; is scalar @{ $ctx->{body} }, 0, 'no footer'; is scalar @{ $ctx->{headers} }, 1, 'the header still goes';
    # authenticated submission: nothing
    $dbh->{links} = [];
    { my $cb = bl()->callbacks; my $c = FakeCtx->new; $c->{sym}{'{auth_authen}'} = 'ann@home.test'; $cb->{connect}->($c, 'x', undef); $cb->{envfrom}->($c, '<a@home.test>'); $cb->{envrcpt}->($c, '<ann@home.test>'); $cb->{eom}->($c); is scalar @{ $dbh->{links} }, 0, 'mail a client submits gets no link' }
}

# ---- the claim: FOR UPDATE SKIP LOCKED, and what it asks for
{
    package SqlDBH;
    sub new { bless { sql => [], rows => [] }, shift }
    sub selectall_arrayref ($self, $sql, $attr, @b) { push @{ $self->{sql} }, [ $sql, @b ]; return $self->{rows} }
    sub selectcol_arrayref ($self, $sql, $attr, @b) { push @{ $self->{sql} }, [ $sql, @b ]; return [ 4, 9 ] }
    sub do ($self, $sql, $attr = undef, @b) { push @{ $self->{sql} }, [ $sql, @b ]; return 3 }
    sub selectrow_array ($self, $sql, $attr, @b) { push @{ $self->{sql} }, [ $sql, @b ]; return (0) }
}
{
    my $d = SqlDBH->new; my $s = Hearth::Calendar::MailLinks->new(dbh => $d);
    $d->{rows} = [ { token => 'a' x 64, accounts => '[1,2]', subject => 'S' } ];
    my $rows = $s->claim(consent => 'abc', exclude => [ 7, 8 ], limit => 5);
    my ($sql, @b) = @{ $d->{sql}[0] };
    like $sql, qr/FOR UPDATE OF m SKIP LOCKED/, 'the claim skips rows another runner holds'; like $sql, qr/m\.proposal IS NULL AND m\.job_state IS NULL/, 'no proposal, not running'; like $sql, qr/NOT EXISTS \(SELECT 1 FROM calendar\.mail_link_events/, 'no event made yet';
    like $sql, qr/m\.created_at > now\(\) - interval '2 days'/, 'under two days old'; like $sql, qr/m\.expires_at > now\(\)/, 'unexpired'; like $sql, qr/s\.mail_links_enabled AND s\.auto_propose AND s\.auto_consent = \? AND m\.created_at >= s\.auto_consent_at AND s\.account_id <> ALL/, 'links on, auto on, today\'s arrival notice, mail after the agreement, not a capped account';
    like $sql, qr/job_state = 'running', job_claimed_at = now\(\), job_attempts = l\.job_attempts \+ 1/, 'the claim marks them running and counts the attempt';
    is_deeply \@b, [ 'abc', '{7,8}', 5 ], 'binds: the consent sha, the capped accounts, the limit'; is_deeply $rows->[0]{accounts}, [ 1, 2 ], 'accounts decoded';
    $s->capped_accounts(50); like $d->{sql}[1][0], qr/proposed_at > now\(\) - interval '24 hours'.*HAVING count\(\*\) >= \?/s, 'the daily cap counts the last 24 hours'; is $d->{sql}[1][1], 50;
    is_deeply [ $s->capped_accounts(0) ], [], 'no cap: nobody is capped'; is $s->reclaim_stale, 3; like $d->{sql}[-1][0], qr/job_state = 'running' AND job_claimed_at < now\(\) - interval '10 minutes'/, 'ten minutes';
    like $d->{sql}[-1][0], qr/CASE WHEN job_attempts >= 3 THEN 'failed' ELSE NULL END/, 'failed at the third attempt, else freed';
    $s->purge; like $d->{sql}[-3][0], qr/DELETE FROM calendar\.mail_links WHERE expires_at < now\(\)/, 'purge drops the expired';
    ok !$s->tables_ok, 'tables_ok';
}

# ---- the runner
{
    package FakeStore;
    sub new ($c, %o) { bless { rows => $o{rows} // [], eligible => $o{eligible} // [7], capped => $o{capped} // [], dismissed => $o{dismissed} // 0, calls => [], stale => 0 }, $c }
    sub reclaim_stale ($s) { push @{ $s->{calls} }, [ 'reclaim_stale' ]; $s->{stale} }
    sub capped_accounts ($s, $cap) { push @{ $s->{calls} }, [ 'capped', $cap ]; @{ $s->{capped} } }
    sub claim ($s, %o) { push @{ $s->{calls} }, [ 'claim', \%o ]; my $r = $s->{rows}; $s->{rows} = []; $r }
    sub eligible_accounts ($s, $t, %o) { push @{ $s->{calls} }, [ 'eligible', $t, \%o ]; @{ $s->{eligible} } }
    sub dismissed_from_sender ($s, $id, $sender) { push @{ $s->{calls} }, [ 'dismissed', $id, $sender ]; $s->{dismissed} }
    sub complete ($s, $t, $p) { push @{ $s->{calls} }, [ 'complete', $t, $p ] }
    sub skip ($s, $t, $why) { push @{ $s->{calls} }, [ 'skip', $t, $why ] }
    sub fail ($s, $t, $e) { push @{ $s->{calls} }, [ 'fail', $t, $e ] }
    sub release ($s, $t, $n) { push @{ $s->{calls} }, [ 'release', $t, $n ] }
    sub of ($s, $k) { [ grep { $_->[0] eq $k } @{ $s->{calls} } ] }
}
sub row ($n, %o) { return { token => sprintf('%064x', $n), accounts => [7], subject => 'Dentist appointment', sender => 'Dr <dr@clinic.test>', sent_at => 'Tue, 22 Dec 2026 10:00:00 +0100', excerpt => 'Tuesday 2026-12-29 at 3:30 pm', %o } }
{
    my $c = FakeClient->new; my $ai = Hearth::Calendar::AI->new(client => $c); my @log;
    my $st = FakeStore->new(rows => [ row(1), row(2, subject => 'Your receipt', sender => 'no-reply@shop.test', excerpt => 'Thanks for your order'), row(3) ], dismissed => 1);
    my $run = Hearth::Calendar::Runner->new(store => $st, ai => $ai, zone => 'Europe/Berlin', own_from => 'noreply@home.test', cap => 4, limit => 3, now => sub { $NOW }, log => sub (@l) { push @log, @l });
    $c->text(proposal()); $c->answer({ status => 502, json => { error => { type => 'overloaded' } }, body => '', headers => {} });
    my $r = $run->run;
    is_deeply { %$r }, { claimed => 3, proposed => 1, skipped => 1, failed => 1, released => 0 }, 'one proposed, one skipped by the gate, one failed';
    is $st->of('claim')->[0][1]{consent}, Hearth::Calendar::AI::Consent::notice_sha256('auto'), 'the claim asks for today\'s arrival notice'; is $st->of('claim')->[0][1]{limit}, 3; is_deeply $st->of('capped')->[0], [ 'capped', 4 ], 'the cap is asked for';
    is_deeply $st->of('complete')->[0][2]{for}, 7, 'the proposal is stored with the account it was made for'; is $st->of('complete')->[0][2]{zone}, 'Europe/Berlin'; is $st->of('complete')->[0][2]{title}, 'Dentist';
    like $st->of('skip')->[0][2], qr/^gate: score -?\d+ \(a transactional subject, an automated sender\)$/, 'the gate\'s reason is kept'; is $st->of('fail')->[0][2], 'the AI service answered with an error', 'a failure is kept (the row is freed there)';
    is scalar @{ $c->{calls} }, 2, 'the skipped mail never reached the AI service';
    like $c->{calls}[0]{req}{messages}[0]{content}, qr/dismissed 1 earlier proposal made from this sender's emails.*\nFrom: Dr <dr\@clinic\.test>\nDate: Tue, 22 Dec 2026 10:00:00 \+0100\nSubject: Dentist appointment\n\nTuesday 2026-12-29 at 3:30 pm\z/s, 'the mail as the AI sees it, with the dismissal hint';
    is $c->{calls}[0]{consent}, Hearth::Calendar::AI::Consent::tag('auto'), 'under the arrival notice tag'; like $c->{calls}[0]{account}, qr/^[0-9a-f]{64}$/, 'an opaque account key';
    unlike join("\n", @log), qr/Dentist|clinic|Tuesday|receipt/i, 'the log names nothing of any mail'; like join("\n", @log), qr/skipped by the gate \(score -\d+/;
}
{
    # a budget used up: the row is released without counting, and the run stops
    my $c = FakeClient->new; my $ai = Hearth::Calendar::AI->new(client => $c);
    my $st = FakeStore->new(rows => [ row(1), row(2) ]);
    $c->answer({ status => 429, json => { error => 'daily budget' }, body => '', headers => {} });
    my $r = Hearth::Calendar::Runner->new(store => $st, ai => $ai, now => sub { $NOW })->run;
    is $r->{released}, 1, 'released'; is scalar @{ $st->of('release') }, 1; is scalar @{ $c->{calls} }, 1, 'and the run stopped: the second link was not tried'; like $r->{note}, qr/budget/; is scalar @{ $st->of('fail') }, 0, 'not a failure';
    # no eligible account any more (settings changed between the claim and now): released, nothing sent
    $c = FakeClient->new; $st = FakeStore->new(rows => [ row(1) ], eligible => []);
    $r = Hearth::Calendar::Runner->new(store => $st, ai => Hearth::Calendar::AI->new(client => $c), now => sub { $NOW })->run;
    is $r->{released}, 1, 'nobody to propose for: released'; is scalar @{ $c->{calls} }, 0, 'nothing sent';
    # no AI service: nothing is claimed
    $st = FakeStore->new(rows => [ row(1) ]); $c = FakeClient->new; $c->{configured} = 0;
    $r = Hearth::Calendar::Runner->new(store => $st, ai => Hearth::Calendar::AI->new(client => $c), now => sub { $NOW })->run;
    is $r->{claimed}, 0, 'not configured: no claim'; is scalar @{ $st->of('claim') }, 0; like $r->{note}, qr/no AI service/;
    # a stale job is freed first
    $st = FakeStore->new; $st->{stale} = 2; Hearth::Calendar::Runner->new(store => $st, ai => Hearth::Calendar::AI->new(client => FakeClient->new), log => sub (@l) { push @log, @l })->run; is $st->{calls}[0][0], 'reclaim_stale', 'stale jobs first';
}

# ---- the calendar's pages
plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::Calendar::App;
require Hearth::Calendar;
{
    package FakeDAV;
    sub new { bless { acct => {}, calls => [], seq => 0 }, shift }
    sub base ($self) { 'http://fake:5232' }
    sub ping { 1 }
    sub add_cal ($self, $email, $slug, %o) { $self->{acct}{$email}{$slug} = { name => $o{name} // ucfirst $slug, items => {} } }
    sub _href ($email, $slug, $file = undef) { return '/' . Hearth::Calendar::DAV::esc($email) . "/$slug/" . (defined $file ? Hearth::Calendar::DAV::esc($file) : '') }
    sub _split ($self, $email, $href) { my ($u, $slug, $file) = $href =~ m{^/([^/]+)/([^/]+)/([^/]*)$} or return (); return () unless Hearth::Calendar::DAV::unesc($u) eq lc $email; return ($slug, Hearth::Calendar::DAV::unesc($file)) }
    sub calendars ($self, $email) { my $acct = $self->{acct}{ lc $email } // {}; return [ sort { lc $a->{name} cmp lc $b->{name} } map { { href => _href(lc $email, $_), slug => $_, name => $acct->{$_}{name}, color => undef } } keys %$acct ] }
    sub events ($self, $email, $href, $from, $to) { my ($slug) = $self->_split($email, $href); my $c = $self->{acct}{ lc $email }{$slug}; return [ map { { href => _href(lc $email, $slug, $_), etag => $c->{items}{$_}{etag}, ics => $c->{items}{$_}{ics} } } sort keys %{ $c->{items} } ] }
    sub get ($self, $email, $href) { my ($slug, $file) = $self->_split($email, $href) or return undef; my $it = $self->{acct}{ lc $email }{$slug}{items}{$file} or return undef; return { etag => $it->{etag}, ics => $it->{ics} } }
    sub put ($self, $email, $href, $ics, %o) {
        push @{ $self->{calls} }, [ 'PUT', $email, $href, $ics, \%o ];
        my ($slug, $file) = $self->_split($email, $href) or die "the calendar server answered 403 to PUT\n";
        my $c = $self->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to PUT\n";
        my $it = $c->{items}{$file};
        return { status => 412, stale => 1 } if $o{create} && $it; return { status => 412, stale => 1 } if defined $o{etag} && (!$it || $it->{etag} ne $o{etag});
        $c->{items}{$file} = { ics => $ics, etag => '"e' . ++$self->{seq} . '"' };
        return { status => ($it ? 204 : 201), etag => $c->{items}{$file}{etag} };
    }
}
{
    # the links' store as the pages use it, in memory
    package FakeLinks;
    sub new { bless { links => {}, events => [], dismissed => [], settings => {}, ok => 1 }, shift }
    sub tables_ok ($s) { $s->{ok} }
    sub add ($s, $token, %o) { $s->{links}{$token} = { token => $token, accounts => [ 7 ], message_id => '<m@x>', subject => 'Dentist appointment', sender => 'Dr <dr@clinic.test>', sent_at => 'Tue, 22 Dec 2026 10:00:00 +0100',
                                                      excerpt => 'See you on Tuesday at 3:30 pm. Location: 12 Main St', expires => 1, proposal => undef, facts => undef, job_state => undef, %o } }
    sub link_for ($s, $t, $id) { my $l = $s->{links}{$t // ''} or return undef; return undef unless $l->{expires} && grep { $_ == $id } @{ $l->{accounts} }; return $l }
    sub events_for ($s, $t, $id) { [ grep { $_->{token} eq $t && $_->{account_id} == $id } @{ $s->{events} } ] }
    sub record_event ($s, $t, $id, $slug, $file, $uid) { return 1 if grep { $_->{token} eq $t && $_->{account_id} == $id && $_->{uid} eq $uid } @{ $s->{events} }; push @{ $s->{events} }, { token => $t, account_id => $id, cal_slug => $slug, file => $file, uid => $uid }; 1 }
    sub dismiss ($s, $t, $id, $sender) { push @{ $s->{dismissed} }, [ $t, $id, $sender ]; 1 }
    sub dismissed_from_sender ($s, $id, $sender) { scalar grep { $_->[1] == $id && $_->[2] eq $sender } @{ $s->{dismissed} } }
    sub _sugg ($s, $id) { [ grep { my $l = $_; $l->{expires} && $l->{proposal} && ($l->{proposal}{event} // 1) && (grep { $_ == $id } @{ $l->{accounts} }) && !(grep { $_->{token} eq $l->{token} && $_->{account_id} == $id } @{ $s->{events} }) && !(grep { $_->[0] eq $l->{token} && $_->[1] == $id } @{ $s->{dismissed} }) } values %{ $s->{links} } ] }
    sub suggestions ($s, $id) { $s->_sugg($id) } sub suggestion_count ($s, $id) { scalar @{ $s->_sugg($id) } }
    sub settings ($s, $id) { return { mail_links_enabled => 0, auto_propose => 0, auto_consent => undef, %{ $s->{settings}{$id} // {} } } }
    sub set_links ($s, $id, $on) { $s->{settings}{$id}{mail_links_enabled} = $on ? 1 : 0; 1 }
    sub set_auto ($s, $id, $sha) { $s->{settings}{$id}{auto_propose} = defined $sha ? 1 : 0; $s->{settings}{$id}{auto_consent} = $sha; 1 }
    sub counts ($s) { return { waiting => 2, done => 1, failed => 1 } }
}
{
    package FakeConsentDBH;
    sub new { bless { rows => {} }, shift }
    sub ping { 1 }
    sub selectrow_hashref ($self, $sql, $attr, @b) { return exists $self->{rows}{ $b[0] } ? { consent => $self->{rows}{ $b[0] } } : undef }
    sub do ($self, $sql, $attr, @b) { if ($sql =~ /^INSERT/) { $self->{rows}{ $b[0] } = $b[1] } elsif ($sql =~ /^DELETE/) { delete $self->{rows}{ $b[0] } } return 1 }
}
my $dav = FakeDAV->new; $dav->add_cal('ann@home.test', 'family', name => 'Family'); $dav->add_cal('ann@home.test', 'work', name => 'Work');
my %origin = (Origin => 'https://calendar.home.test');
my $TOKEN = 'a1' x 32; my $TOKEN2 = 'b2' x 32; my $OTHER = 'c3' x 32;
my ($links, $fc, $cdb);
sub fresh (%o) {
    $links = FakeLinks->new; $fc = FakeClient->new; $cdb = FakeConsentDBH->new;
    my $t = Test::Mojo->new('Hearth::Calendar::App');
    $t->app->hearth({ base_domain => 'home.test', features => { calendar => { timezone => 'Europe/Berlin', ($o{noai} ? () : (ai => { enabled => 1 })) }, login => {} } });
    $t->app->dav($dav);
    $t->app->ai(Hearth::Calendar::AI->new(client => $fc));
    $t->app->store_for('calendar_ai', undef, Hearth::Calendar::AI::Consent->new(dbh => $cdb));
    $t->app->store_for('calendar_links', undef, $links);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'calendar.home.test'); if ($o{as} // 'ann@home.test') { $tx->req->headers->header('X-Hearth-Email' => ($o{as} // 'ann@home.test')); $tx->req->headers->header('X-Hearth-Account' => ($o{id} // 7)) } });
    return $t;
}
my $sha1 = Hearth::Calendar::AI::Consent::notice_sha256(); my $sha_auto = Hearth::Calendar::AI::Consent::notice_sha256('auto');
{
    # who may open a link
    my $t = fresh(as => '');
    $t->get_ok("/app/m/$TOKEN")->status_is(302)->header_like(Location => qr{^http://login\.home\.test/login\?next=}, 'a stranger is sent to sign in first (nginx does it too; the app never looks the token up)');
    $t = fresh(); $links->add($TOKEN); $links->add($TOKEN2, accounts => [ 99 ]); $links->add($OTHER, expires => 0);
    $t->get_ok("/app/m/$TOKEN2")->status_is(404)->content_like(qr/This link is not valid/, 'another account\'s link: 404');
    $t->get_ok("/app/m/$OTHER")->status_is(404, 'an expired link: 404'); $t->get_ok('/app/m/' . ('d4' x 32))->status_is(404, 'an unknown token: 404'); $t->get_ok('/app/m/short')->status_is(404, 'not a token: 404');
    $t->get_ok("/app/m/$TOKEN")->status_is(200)->element_exists('section.maillink')->text_like('section.maillink strong' => qr/Dentist appointment/)->content_like(qr/Dr &lt;dr\@clinic\.test&gt;/, 'the From, escaped')
      ->element_exists(qq{form#event input[name=mail_link][value="$TOKEN"]}, 'the form carries the link')->element_exists_not('#propose', 'no box for pasted text here');
    $t->get_ok("/app/m/$TOKEN")->element_exists('form#event[action="/app/new"]')->element_exists('input[name=location][value="12 Main St"]', 'pre-filled from the plain reading: the Location line');
    my $body = $t->tx->res->body;
    like $body, qr/name="title" value="Dentist appointment"/, 'the subject is the title'; like $body, qr/name="start_time" value="15:30"/, 'the time found'; like $body, qr/name="start_date" value="\d{4}-\d\d-\d\d"/, 'a date';
    like $body, qr/The form below holds a plain reading|Agree/, 'with no consent yet the AI is offered behind the notice';
    $t->get_ok('/app/')->status_is(200)->element_exists('a[href="/app/settings"]')->element_exists('a[href="/app/suggestions"]', 'the side links');
}
{
    # a stored proposal pre-fills the form, said so; "not an event" is said too
    my $t = fresh(); $links->add($TOKEN, proposal => { %{ proposal() }, event => JSON::PP::true, zone => 'Europe/Berlin', for => 7 }); $links->add($TOKEN2, proposal => { %{ proposal(title => 'Newsletter', why => 'a digest') }, event => JSON::PP::false });
    $t->get_ok("/app/m/$TOKEN")->status_is(200)->element_exists('input[name=title][value="Dentist"]')->element_exists('input[name=start_date][value="2026-12-29"]')->element_exists('input[name=start_time][value="15:00"]')->element_exists('input[name=location][value="12 Main Street"]')
      ->content_like(qr/Proposed by the AI when the mail arrived/);
    $links->{links}{$TOKEN2}{accounts} = [ 7 ];
    $t->get_ok("/app/m/$TOKEN2")->status_is(200)->content_like(qr/read it as not an event: a digest\. The form holds its best reading anyway/);
}
{
    # Propose with AI: the consent first, then the mail's excerpt with From/Date/Subject, as the account
    my $t = fresh(); $links->add($TOKEN);
    $t->post_ok("/app/m/$TOKEN/propose" => \%origin)->status_is(403)->json_is('/consent_required' => JSON::PP::true); is scalar @{ $fc->{calls} }, 0, 'nothing sent before the account agreed';
    $t->post_ok('/app/ai/consent' => \%origin => form => { sha => $sha1 })->status_is(200);
    $t->get_ok("/app/m/$TOKEN")->element_exists('button#ml-go')->text_is('button#ml-go' => 'Propose with AI');
    $fc->text(proposal());
    $t->post_ok("/app/m/$TOKEN/propose" => \%origin)->status_is(200)->json_is('/ok' => JSON::PP::true)->json_is('/fields/title' => 'Dentist')->json_is('/fields/start_time' => '15:00')->json_is('/event' => JSON::PP::true);
    like $fc->{calls}[0]{req}{messages}[0]{content}, qr/\nFrom: Dr <dr\@clinic\.test>\nDate: Tue, 22 Dec 2026 10:00:00 \+0100\nSubject: Dentist appointment\n\nSee you on Tuesday at 3:30 pm\. Location: 12 Main St\z/, 'the stored excerpt with its From/Date/Subject';
    is $fc->{calls}[0]{consent}, Hearth::Calendar::AI::Consent::tag('propose'), 'a click is the first notice';
    $links->add($TOKEN2, accounts => [ 99 ]); $t->post_ok("/app/m/$TOKEN2/propose" => \%origin)->status_is(404)->json_like('/error' => qr/not valid/); is scalar @{ $fc->{calls} }, 1, 'another account\'s link sends nothing';
    $t->post_ok("/app/m/$TOKEN/propose")->status_is(403, 'a POST needs our Origin');
    $links->{dismissed} = [ [ 'x', 7, 'dr@clinic.test' ], [ 'y', 7, 'dr@clinic.test' ] ]; $fc->text(proposal());
    $t->post_ok("/app/m/$TOKEN/propose" => \%origin)->status_is(200); like $fc->{calls}[1]{req}{messages}[0]{content}, qr/dismissed 2 earlier proposals made from this sender/, 'the dismissals of this sender are told';
    $links->{links}{$TOKEN}{proposal} = proposal(); $t->get_ok("/app/m/$TOKEN")->text_is('button#ml-go' => 'Propose again');
    # no AI on this server: the plain form still works
    $t = fresh(noai => 1); $links->add($TOKEN); $t->get_ok("/app/m/$TOKEN")->status_is(200)->element_exists_not('button#ml-go')->content_like(qr/plain reading/);
    $t->post_ok("/app/m/$TOKEN/propose" => \%origin)->status_is(404, 'AI off: the route says so');
}
{
    # Save: the event as the account, remembered against the link; a reused link offers Open / Update / Add another
    my $t = fresh(); $links->add($TOKEN, proposal => { %{ proposal() }, zone => 'Europe/Berlin', for => 7 });
    $t->post_ok('/app/new' => \%origin => form => { mail_link => $TOKEN, cal => 'family', title => 'Dentist', start_date => '2026-12-29', start_time => '15:00', end_date => '2026-12-29', end_time => '16:00', location => '12 Main Street', notes => 'Bring the card.', repeat => 'none', back => '/app/' })
      ->status_is(302);
    my @put = grep { $_->[0] eq 'PUT' } @{ $dav->{calls} }; is scalar @put, 1, 'one event written'; like $put[0][3], qr/SUMMARY:Dentist/; is $put[0][1], 'ann@home.test', 'as the account';
    is scalar @{ $links->{events} }, 1, 'remembered against the link'; is $links->{events}[0]{cal_slug}, 'family'; like $links->{events}[0]{file}, qr/^[0-9a-f]+\.ics$/; is $links->{events}[0]{account_id}, 7;
    $t->post_ok('/app/new' => \%origin => form => { mail_link => $OTHER, cal => 'family', title => 'Other', start_date => '2026-12-30', start_time => '10:00', end_date => '2026-12-30', end_time => '11:00', repeat => 'none' })->status_is(302);
    is scalar @{ $links->{events} }, 1, 'a link that is not this account\'s is not remembered';
    $t->get_ok("/app/m/$TOKEN")->status_is(200)->text_like('.panel h4' => qr/Already in your calendar/)->element_exists('.panel a[href^="/app/e/family/"]')->element_exists(qq{.panel a[href="/app/m/$TOKEN?u=1"]})->text_like('.panel strong' => qr/Dentist/);
    $t->get_ok("/app/m/$TOKEN")->element_exists('form#event[action="/app/new"]', 'and the form to add another');
    $t->get_ok("/app/m/$TOKEN?u=1")->status_is(200)->element_exists('form#event[action^="/app/e/family/"]', 'Update from this email: the made event\'s own form')->element_exists('input[name=etag]')->element_exists(qq{input[name=mail_link][value="$TOKEN"]});
    $t->get_ok("/app/m/$TOKEN?u=9")->status_is(404);
    # the update posts to the event's own form
    my ($file) = $links->{events}[0]{file};
    $t->get_ok("/app/e/family/$file")->status_is(200); my $etag = $t->tx->res->dom->at('input[name=etag]')->attr('value');
    $t->post_ok("/app/e/family/$file" => \%origin => form => { mail_link => $TOKEN, etag => $etag, title => 'Dentist (moved)', start_date => '2026-12-30', start_time => '15:00', end_date => '2026-12-30', end_time => '16:00', repeat => 'none' })->status_is(302);
    like $dav->{acct}{'ann@home.test'}{family}{items}{$file}{ics}, qr/SUMMARY:Dentist \(moved\)/, 'updated in place'; is scalar @{ $links->{events} }, 1, 'still one event against the link (the same file)';
}
{
    # Suggestions
    my $t = fresh(); $links->add($TOKEN, proposal => { %{ proposal() }, zone => 'Europe/Berlin', for => 7 }, job_state => 'done'); $links->add($TOKEN2, proposal => { %{ proposal(title => 'Digest') }, event => JSON::PP::false }); $links->add($OTHER, accounts => [ 99 ], proposal => proposal());
    $t->get_ok('/app/suggestions')->status_is(200)->element_exists('ul.sugg li')->text_like('ul.sugg strong' => qr/Dentist/)->content_like(qr/2026-12-29 15:00/)->element_exists(qq{form[action="/app/suggestions/$TOKEN/save"]})->element_exists(qq{form[action="/app/suggestions/$TOKEN/dismiss"]});
    is scalar @{ $t->tx->res->dom->find('ul.sugg li') }, 1, 'only an event proposal, only for this account';
    $t->get_ok('/app/')->content_like(qr{Suggestions \(1\)}, 'the count in the side');
    $t->post_ok("/app/suggestions/$TOKEN/save" => \%origin)->status_is(302)->header_is(Location => '/app/suggestions');
    my @put = grep { $_->[0] eq 'PUT' } @{ $dav->{calls} }; like $put[-1][2], qr{/ann%40home\.test/(family|work)/}, 'written in the first calendar (by name)'; like $put[-1][3], qr/SUMMARY:Dentist/; like $put[-1][3], qr/DTSTART;TZID=Europe\/Berlin:20261229T150000/, 'the proposed time';
    is scalar @{ $links->{events} }, 1, 'remembered against the link'; $t->get_ok('/app/suggestions')->element_exists_not('ul.sugg li', 'a saved one leaves the list');
    $t->post_ok("/app/suggestions/$TOKEN/save" => \%origin)->status_is(302); is scalar(grep { $_->[0] eq 'PUT' } @{ $dav->{calls} }) , scalar(@put), 'a second Save writes nothing (409 in effect: already made)';
    $links->add($TOKEN2, proposal => proposal(title => 'Sale'), accounts => [ 7 ]); $links->{links}{$TOKEN2}{sender} = 'Shop <deals@shop.test>';
    $t->post_ok("/app/suggestions/$TOKEN2/dismiss" => \%origin)->status_is(302); is_deeply $links->{dismissed}, [ [ $TOKEN2, 7, 'deals@shop.test' ] ], 'dismissed, counted against the sender';
    $t->get_ok('/app/suggestions')->element_exists_not('ul.sugg li');
    $t->post_ok("/app/suggestions/$OTHER/save" => \%origin)->status_is(404); $t->post_ok("/app/suggestions/$OTHER/dismiss" => \%origin)->status_is(404, 'not this account\'s');
    $t->post_ok("/app/suggestions/$TOKEN2/dismiss")->status_is(403, 'a POST needs our Origin');
    # a proposal without a date cannot be saved as it is
    $links->add($TOKEN2, accounts => [ 7 ], proposal => proposal(start => undef, end => undef)); delete $links->{dismissed}; $links->{dismissed} = [];
    $t->post_ok("/app/suggestions/$TOKEN2/save" => \%origin)->status_is(302); $t->get_ok('/app/suggestions')->content_like(qr/cannot be saved as it is/, 'said, and the proposal stays');
}
{
    # the switches
    my $t = fresh();
    $t->get_ok('/app/settings')->status_is(200)->element_exists('input[name=mail_links]:not([checked])')->element_exists('input[name=auto]')->element_exists('pre.ai-notice')->content_like(qr/sends your incoming mail to Anthropic as it arrives/)->element_exists(qq{input[name=auto_sha][value="$sha_auto"]});
    $t->post_ok('/app/settings' => \%origin => form => { mail_links => 1 })->status_is(302); is $links->settings(7)->{mail_links_enabled}, 1, 'links on'; is $links->settings(7)->{auto_propose}, 0, 'auto still off';
    $t->post_ok('/app/settings' => \%origin => form => { mail_links => 1, auto => 1 })->status_is(302); is $links->settings(7)->{auto_propose}, 0, 'auto without the notice\'s hash is refused (a stale page cannot agree to words it never showed)';
    $t->post_ok('/app/settings' => \%origin => form => { mail_links => 1, auto => 1, auto_sha => $sha1 })->status_is(302); is $links->settings(7)->{auto_propose}, 0, 'the first notice is not the arrival notice';
    $t->post_ok('/app/settings' => \%origin => form => { mail_links => 1, auto => 1, auto_sha => $sha_auto })->status_is(302); is $links->settings(7)->{auto_propose}, 1, 'agreed to the arrival notice'; is $links->settings(7)->{auto_consent}, $sha_auto, 'recorded with its hash';
    $t->get_ok('/app/settings')->element_exists('input[name=mail_links][checked]')->element_exists('input[name=auto][checked]')->element_exists_not('pre.ai-notice', 'the notice is gone once agreed');
    $t->post_ok('/app/settings' => \%origin => form => { mail_links => 1, auto => 1 })->status_is(302); is $links->settings(7)->{auto_propose}, 1, 'staying on needs nothing new';
    $t->post_ok('/app/settings' => \%origin => form => { mail_links => 1 })->status_is(302); is $links->settings(7)->{auto_propose}, 0, 'unticked: off'; is $links->settings(7)->{auto_consent}, undef, 'and the agreement forgotten';
    $t->post_ok('/app/settings' => \%origin => form => { mail_links => 1, auto => 1, auto_sha => $sha_auto }); $t->post_ok('/app/settings' => \%origin => form => { auto => 1, auto_sha => $sha_auto })->status_is(302);
    is $links->settings(7)->{mail_links_enabled}, 0, 'links off'; is $links->settings(7)->{auto_propose}, 0, 'and auto with it (it needs the links)';
    $t->post_ok('/app/settings' => form => { mail_links => 1 })->status_is(403, 'a POST needs our Origin');
    # no AI: the links switch only
    $t = fresh(noai => 1); $t->get_ok('/app/settings')->status_is(200)->element_exists('input[name=mail_links]')->element_exists_not('input[name=auto]')->content_like(qr/not available on this server/);
    $t->post_ok('/app/settings' => \%origin => form => { mail_links => 1, auto => 1, auto_sha => $sha_auto })->status_is(302); is $links->settings(7)->{auto_propose}, 0, 'auto cannot be turned on without the AI';
    # the metrics: the links by state
    $t->get_ok('/metrics')->status_is(200)->content_like(qr/hearth_calendar_mail_links\{app="calendar",job_state="waiting"\} 2/)->content_like(qr/job_state="failed"\} 1/)->content_like(qr/job_state="running"\} 0/);
    $links->{ok} = 0; $t->get_ok('/metrics')->status_is(200)->content_unlike(qr/hearth_calendar_mail_links/, 'no tables: no lines');
}

done_testing;
