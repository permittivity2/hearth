# The calendar's AI (Hearth::Calendar::AI, ::Consent, the /app/ai/* routes and the box on the new-event form), all against a
# fake Hearth::AI::Client: nothing is sent before the account agreed; propose returns sanitised fields for the form; research
# is capped per call; relate returns only events it was shown; zone_for_place; the blocking and the promise forms.
use v5.36;
use utf8;
use Test::More;
use FindBin ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Calendar::ICal qw(valid_timezone);
use JSON::PP ();
use Digest::SHA ();

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
plan skip_all => 'no tzdata for Europe/Berlin and America/New_York here' unless valid_timezone('Europe/Berlin') && valid_timezone('America/New_York');
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::Calendar::App;
require Hearth::Calendar::AI;
require Hearth::Calendar::AI::Consent;
require Mojo::Promise;

{
    # Hearth::AI::Client as the contract describes it: configured, messages, messages_p; every call kept, answers scripted
    package FakeClient;
    sub new { bless { calls => [], queue => [], configured => 1 }, shift }
    sub configured ($self) { $self->{configured} }
    sub answer ($self, $res) { push @{ $self->{queue} }, $res; return $self }
    sub text ($self, $t, %o) { return $self->answer({ status => 200, headers => {}, body => '', json => { model => 'fake', content => [ { type => 'text', text => (ref $t ? JSON::PP->new->canonical->encode($t) : $t) } ], usage => { input_tokens => 1, %{ $o{usage} // {} } } } }) }
    sub messages ($self, $req, %o) {
        push @{ $self->{calls} }, { req => $req, %o };
        my $r = shift @{ $self->{queue} } // die "no answer scripted\n";
        die "$r->{die}\n" if ref $r eq 'HASH' && $r->{die};
        return $r;
    }
    sub messages_p ($self, $req, %o) { my $r = eval { $self->messages($req, %o) }; return $@ ? Mojo::Promise->reject($@) : Mojo::Promise->resolve($r) }
}
{
    # the database, as far as the consent goes: calendar.ai_consent in a hash
    package FakeDBH;
    sub new { bless { rows => {}, log => [] }, shift }
    sub ping { 1 }
    sub selectrow_hashref ($self, $sql, $attr, @b) { push @{ $self->{log} }, $sql; return exists $self->{rows}{ $b[0] } ? { consent => $self->{rows}{ $b[0] } } : undef }
    sub do ($self, $sql, $attr, @b) { push @{ $self->{log} }, $sql; if ($sql =~ /^INSERT/) { $self->{rows}{ $b[0] } = $b[1] } elsif ($sql =~ /^DELETE/) { delete $self->{rows}{ $b[0] } } return 1 }
}
{
    package FakeDAV;
    sub new { bless { acct => {}, seq => 0 }, shift }
    sub base ($self) { 'http://fake:5232' }
    sub ping { 1 }
    sub add_cal ($self, $email, $slug, %o) { $self->{acct}{$email}{$slug} = { name => $o{name} // ucfirst $slug, items => {} } }
    sub add ($self, $email, $slug, $file, $ics) { $self->{acct}{$email}{$slug}{items}{$file} = { ics => $ics, etag => '"e' . ++$self->{seq} . '"' } }
    sub calendars ($self, $email) { my $a = $self->{acct}{ lc $email } // {}; return [ map { { href => "/ann%40home.test/$_/", slug => $_, name => $a->{$_}{name}, color => undef } } sort keys %$a ] }
    sub get ($self, $email, $href) { my ($slug, $file) = $href =~ m{/([^/]+)/([^/]+)$}; return $self->{acct}{ lc $email }{$slug}{items}{$file} }
    sub events ($self, $email, $href, $from, $to) { my ($slug) = $href =~ m{/([^/]+)/$}; my $c = $self->{acct}{ lc $email }{$slug}; return [ map { { href => "$href$_", etag => $c->{items}{$_}{etag}, ics => $c->{items}{$_}{ics} } } sort keys %{ $c->{items} } ] }
}

my $NOW = 1_798_000_000;      # a fixed "now" for the pure module
sub fakeai (%o) { my $c = FakeClient->new; $c->{configured} = $o{configured} // 1; return ($c, Hearth::Calendar::AI->new(client => $c, %{ $o{ai} // {} })) }
sub proposal_answer (%o) { return { event => JSON::PP::true, why => 'an appointment', kind => 'appointment', title => 'Dentist', all_day => JSON::PP::false, start => '2026-12-29T15:00:00', end => '2026-12-29T16:00:00',
                                    location => '12 Main Street', timezone => 'Europe/Berlin', description => 'Bring the card.', confidence => 'high', note => undef,
                                    research => { worth_it => JSON::PP::false, about => undef, query => undef }, %o } }

# ---- the consent notice and its record
my $sha = Hearth::Calendar::AI::Consent::notice_sha256();
like $sha, qr/^[0-9a-f]{64}$/, 'the notice has a sha256'; like Hearth::Calendar::AI::Consent::notice_body(), qr/Anthropic/, 'the notice names the third party';
like Hearth::Calendar::AI::Consent::tag('research'), qr/^calendar:research:[0-9a-f]{16}$/, 'the tag: the kind and the first 16 hex of the notice hash (a header value the service accepts)';
like Hearth::Calendar::AI::Consent::tag('x y'), qr/^calendar:other:/, 'a kind that is not a plain word is "other"';
my $db = FakeDBH->new; my $cons = Hearth::Calendar::AI::Consent->new(dbh => $db);
is_deeply $cons->state(7), { agreed => 0, current => 0, consent => undef }, 'nobody has agreed';
is $cons->record(7, 'f' x 64), 0, 'a stale page cannot agree to words it never showed'; is $cons->record(undef, $sha), 0, 'no account, no record'; is $cons->record('7; drop', $sha), 0, 'an account id is digits';
is $cons->record(7, $sha), 1, 'agreed to today\'s words'; is $cons->state(7)->{agreed}, 1; like $db->{log}[-2], qr/INSERT INTO calendar\.ai_consent \(account_id, consent, agreed_at\)/, 'one row per account, the hash as the consent';
$db->{rows}{7} = 'old wording hash'; is_deeply $cons->state(7), { agreed => 0, current => 0, consent => 'old wording hash' }, 'a changed notice asks again';
$cons->record(7, $sha); is $cons->withdraw(7), 1; is $cons->state(7)->{agreed}, 0, 'withdrawn';

# ---- propose: the request, the answer, the sanitising
{
    my ($c, $ai) = fakeai(ai => { model => 'claude-sonnet-5-5' });
    $c->text(proposal_answer());
    my $r = $ai->propose(text => "See you Tuesday 3 pm at the dentist.\nMain Street 12", zone => 'America/New_York', now => $NOW, account_key => 42);
    ok $r->{ok}, 'propose ok' or diag $r->{error};
    my $call = $c->{calls}[0];
    is $call->{client}, 'calendar', 'the client name'; like $call->{consent}, qr/^calendar:propose:[0-9a-f]{16}$/, 'the consent tag'; like $call->{account}, qr/^[0-9a-f]{64}$/, 'an opaque account key';
    unlike $call->{account}, qr/42/, 'never the account itself'; isnt $call->{account}, Digest::SHA::sha256_hex('42'), 'not a bare hash of it either';
    is $call->{req}{model}, 'claude-sonnet-5-5', 'the model'; is $call->{req}{system}[0]{cache_control}{type}, 'ephemeral', 'the system prompt is the cached prefix';
    like $call->{req}{messages}[0]{content}, qr/^Time zone: America\/New_York\nReference date and time: \w+day 20\d\d-\d\d-\d\d \d\d:\d\d\n\nSee you Tuesday/, 'zone, reference date, then the text';
    ok !exists $call->{req}{tools}, 'no web search for a proposal';
    my $p = $r->{proposal};
    is_deeply [ sort keys %$p ], [ sort qw(event why kind research title all_day start end location timezone description confidence note) ], 'exactly the known keys';
    is $p->{title}, 'Dentist'; is $p->{start}, '2026-12-29T15:00:00'; is $p->{timezone}, 'Europe/Berlin'; ok $p->{event}, 'an event'; is $p->{research}{worth_it}, 0;
    my $same = Hearth::Calendar::AI::canonical_json($call->{req});
    $c->text(proposal_answer()); $ai->propose(text => "See you Tuesday 3 pm at the dentist.\nMain Street 12", zone => 'America/New_York', now => $NOW, account_key => 42);
    is Hearth::Calendar::AI::canonical_json($c->{calls}[1]{req}), $same, 'the same request encodes to the same bytes (the cached prefix holds)';
    like $same, qr/^\{"max_tokens":1024,"messages":\[/, 'keys sorted: canonical JSON';

    # the model's text is data: odd shapes, extra keys, bad values
    $c->text('Here you go: ' . JSON::PP->new->encode({ event => 'false', title => "  A\n  long   title  " . ('x' x 400), all_day => 'true', start => '2026-02-30', end => '2026-13-01T10:00', location => { a => 1 },
        timezone => '../../etc/passwd', description => ['x'], confidence => 'certain', note => 'n', kind => 'party', extra => 'ignored', research => { worth_it => 1, about => 'A', query => 'q' } }) . ' hope it helps');
    my $o = $ai->propose(text => 'x', zone => 'Europe/Berlin', now => $NOW, account_key => 1)->{proposal};
    ok !$o->{event}, 'event "false" as a string is false'; is length $o->{title}, 200, 'the title cut to what the form takes'; like $o->{title}, qr/^A long title x/, 'whitespace squeezed';
    is $o->{start}, undef, 'a date that is not one is nothing'; is $o->{end}, undef; is $o->{location}, undef, 'an object is not a location'; is $o->{timezone}, undef, 'a zone that is not one'; is $o->{description}, undef;
    is $o->{confidence}, 'low', 'an unknown confidence is low'; is $o->{kind}, undef; ok !exists $o->{extra}, 'extra keys dropped'; is $o->{all_day}, 1; is $o->{research}{worth_it}, 0, 'research hints only for an event';
    $c->text({ title => 'T', all_day => JSON::PP::true, start => '2026-12-24T18:00:00', end => '2026-12-26' });
    my $d = $ai->propose(text => 'x', zone => 'UTC', now => $NOW)->{proposal};
    is $d->{start}, '2026-12-24', 'all day: a date'; is $d->{end}, '2026-12-26', 'the day after the last one';

    # errors in plain lines
    $c->text('no json here'); is_deeply $ai->propose(text => 'x', zone => 'UTC'), { ok => 0, error => 'the AI answer was not usable' }, 'not JSON';
    $c->answer({ status => 429, json => { error => 'daily budget used' }, body => '', headers => {} }); is $ai->propose(text => 'x')->{error}, 'the AI budget for today is used up', 'a refused budget';
    $c->answer({ status => 502, json => { error => { type => 'overloaded' } }, body => '', headers => {} }); is $ai->propose(text => 'x')->{error}, 'the AI service answered with an error';
    $c->answer({ die => 'no AI node answered at 203.0.113.9 (timeout)' }); like $ai->propose(text => 'x')->{error}, qr/^the AI service could not be reached: no AI node answered/, 'the client\'s one-line reason';
    my ($c2, $off) = fakeai(configured => 0);
    is_deeply $off->propose(text => 'x'), { ok => 0, error => 'AI proposals are not configured on this server' }, 'not configured: said, nothing sent'; is scalar @{ $c2->{calls} }, 0;
    is_deeply Hearth::Calendar::AI->new->propose(text => 'x'), { ok => 0, error => 'AI proposals are not configured on this server' }, 'no client at all';
}

# ---- the promise forms
{
    my ($c, $ai) = fakeai();
    $c->text(proposal_answer(title => 'Promised'));
    my $got; $ai->propose_p(text => 'x', zone => 'UTC', now => $NOW, account_key => 1)->then(sub { $got = shift })->wait; is $got->{proposal}{title}, 'Promised', 'propose_p';
    $c->answer({ die => 'down' }); undef $got; $ai->propose_p(text => 'x')->then(sub { $got = shift })->wait; like $got->{error}, qr/^the AI service could not be reached: down/, 'a failure is an answer, not a rejection';
    $c->text({ summary => 's', facts => [] }); undef $got; $ai->research_p(text => 'x', about => 'y')->then(sub { $got = shift })->wait; is $got->{ok}, 1, 'research_p';
    $c->text({ matches => [] }); undef $got; $ai->relate_p(query => 'q', candidates => [ { id => 1, title => 'A' } ])->then(sub { $got = shift })->wait; is $got->{ok}, 1, 'relate_p';
    $c->text({ timezone => 'Europe/Paris', confidence => 'high', place => 'Paris' }); undef $got; $ai->zone_for_place_p(place => 'Paris')->then(sub { $got = shift })->wait; is $got->{timezone}, 'Europe/Paris', 'zone_for_place_p';
}

# ---- research: capped per call, facts sanitised
{
    my ($c, $ai) = fakeai(ai => { research_model => 'claude-opus-5-5', research_max_uses => 99 });
    is $ai->research_max_uses, 5, 'the cap per call can not be raised past five';
    is Hearth::Calendar::AI->new(research_max_uses => 0)->research_max_uses, 1, 'nor below one'; is Hearth::Calendar::AI->new->research_max_uses, 5, 'default five';
    $c->{queue} = [ { status => 200, headers => {}, body => '', json => { model => 'm', content => [ { type => 'server_tool_use', name => 'web_search' }, { type => 'web_search_tool_result', content => [] },
        { type => 'text', text => 'I looked. ```json' . "\n" . JSON::PP->new->encode({ summary => 'Found the stadium.', facts => [
            { label => 'Address', value => '1 Stadium Way', field => 'location', source => 'https://example.com/stadium', confidence => 'high' },
            { label => 'Click', value => 'x', field => 'description', source => 'javascript:alert(1)', confidence => 'maybe' },
            { label => 'Odd', value => 'y', field => 'start' }, { label => 'Empty', value => '' }, 'junk', ] }) . "\n```" } ],
        usage => { server_tool_use => { web_search_requests => 3 } } } } ];
    my $r = $ai->research(text => 'Home game, Saturday', about => 'the stadium', query => 'stadium address', zone => 'UTC', now => $NOW, account_key => 5);
    ok $r->{ok}, 'research ok' or diag $r->{error};
    my $call = $c->{calls}[0];
    like $call->{consent}, qr/^calendar:research:/, 'its own consent kind'; is $call->{req}{model}, 'claude-opus-5-5', 'the research model';
    is_deeply $call->{req}{tools}, [ { type => 'web_search_20250305', name => 'web_search', max_uses => 5 } ], 'the web-search server tool, capped'; like $call->{req}{messages}[0]{content}, qr/Look into: the stadium\nSuggested search: stadium address/;
    is $r->{searches}, 3; is $r->{summary}, 'Found the stadium.'; is scalar @{ $r->{facts} }, 3, 'empty and junk facts dropped';
    is $r->{facts}[0]{source}, 'https://example.com/stadium'; is $r->{facts}[1]{source}, undef, 'a javascript: link is not a source'; is $r->{facts}[1]{confidence}, 'low'; is $r->{facts}[2]{field}, 'description', 'an unknown field lands in the notes';
    $c->text('plain words, no json'); is $ai->research(text => 'x', about => 'y')->{error}, 'the research answer was not usable';
}

# ---- relate: only the events it was shown
{
    my ($c, $ai) = fakeai();
    my @cand = map { { id => $_, when => "2026-12-0$_ 09:00", title => "Event $_", location => 'Somewhere', description => 'd' } } 1 .. 4;
    $c->text({ matches => [ { id => 3, why => 'a hospital visit' }, { id => 99, why => 'not shown' }, { id => 3, why => 'twice' }, { id => '2', why => 'ok' }, { id => 'x' }, { id => 1.5 }, 'junk' ] });
    my $r = $ai->relate(query => 'doctor', candidates => \@cand, zone => 'UTC', now => $NOW, account_key => 5);
    is_deeply $r->{matches}, [ { id => 3, why => 'a hospital visit' }, { id => 2, why => 'ok' } ], 'only ids it was shown, once each, in its order';
    my $call = $c->{calls}[0]; like $call->{consent}, qr/^calendar:relate:/; like $call->{req}{messages}[0]{content}, qr/Search: doctor\n\nEvents:\n1 \| 2026-12-01 09:00 \| Event 1 \| Somewhere \| d\n2 \|/, 'one line per event';
    is_deeply $ai->relate(query => 'x', candidates => []), { ok => 1, matches => [] }, 'nothing to look through: no call'; is scalar @{ $c->{calls} }, 1;
    $c->text({ matches => [ map { { id => $_ } } 1 .. 4 ] }); is scalar @{ $ai->relate(query => 'x', candidates => [ map { { id => $_, title => 't' } } 1 .. 400 ])->{matches} }, 4, 'at most 300 events shown';
    $c->text({ matches => [ map { { id => $_ } } 1 .. 20 ] }); is scalar @{ $ai->relate(query => 'x', candidates => [ map { { id => $_, title => 't' } } 1 .. 30 ])->{matches} }, 10, 'at most ten back';
    $c->text({ nope => 1 }); is $ai->relate(query => 'x', candidates => \@cand)->{error}, 'the AI answer was not usable';
}

# ---- zone_for_place
{
    my ($c, $ai) = fakeai();
    $c->text({ timezone => 'America/Chicago', confidence => 'high', place => 'Overland Park, Kansas' });
    my $r = $ai->zone_for_place(place => '11849 College Blvd, Overland Park, KS 66210', zone => 'Europe/Berlin', account_key => 3);
    is_deeply { %$r{qw(ok timezone confidence place)} }, { ok => 1, timezone => 'America/Chicago', confidence => 'high', place => 'Overland Park, Kansas' }, 'the zone of an address';
    like $c->{calls}[0]{consent}, qr/^calendar:zone:/; like $c->{calls}[0]{req}{messages}[0]{content}, qr/^Location field: 11849 College Blvd/;
    $c->text({ timezone => 'Mars/Olympus', confidence => 'sure', place => 'x' }); my $b = $ai->zone_for_place(place => 'x'); is $b->{timezone}, undef, 'a zone that does not exist is none'; is $b->{confidence}, 'low';
    $c->text({ timezone => undef, confidence => 'low', place => undef }); is $ai->zone_for_place(place => 'home')->{timezone}, undef, 'no place on Earth: null';
}

# ---- a proposal as the form's fields
{
    my %p = (title => 'Dentist', all_day => 0, start => '2026-12-29T15:00:00', end => '2026-12-29T16:30:00', location => 'Main St', description => 'Card', timezone => 'Europe/Berlin');
    is_deeply Hearth::Calendar::AI::to_form({ %p }, 'Europe/Berlin'), { title => 'Dentist', allday => 0, location => 'Main St', notes => 'Card', start_date => '2026-12-29', start_time => '15:00', end_date => '2026-12-29', end_time => '16:30' }, 'the same zone: as written';
    my $ny = Hearth::Calendar::AI::to_form({ %p }, 'America/New_York'); is "$ny->{start_date} $ny->{start_time} $ny->{end_time}", '2026-12-29 09:00 10:30', 'times given in Berlin, shown in New York';
    my $noend = Hearth::Calendar::AI::to_form({ %p, end => undef }, 'Europe/Berlin'); is "$noend->{end_date} $noend->{end_time}", '2026-12-29 16:00', 'no end: an hour on';
    my $back = Hearth::Calendar::AI::to_form({ %p, end => '2026-12-29T10:00:00' }, 'Europe/Berlin'); is $back->{end_time}, '16:00', 'an end before the start: an hour on';
    my $nz = Hearth::Calendar::AI::to_form({ %p, timezone => undef }, 'America/New_York'); is $nz->{start_time}, '15:00', 'no zone given: the account\'s';
    my $day = Hearth::Calendar::AI::to_form({ %p, all_day => 1, start => '2026-12-24', end => '2026-12-27' }, 'America/New_York'); is_deeply [ @$day{qw(allday start_date end_date start_time)} ], [ 1, '2026-12-24', '2026-12-26', '' ], 'whole days: the form\'s end is the last day, not the day after';
    my $one = Hearth::Calendar::AI::to_form({ %p, all_day => 1, start => '2026-12-24', end => '2026-12-25' }, 'UTC'); is $one->{end_date}, '2026-12-24', 'one whole day';
    my $none = Hearth::Calendar::AI::to_form({ title => 'T' }, 'UTC'); is $none->{start_date}, '', 'no date proposed: left for the person';
}

# ---- the web: the box, the consent, the routes
my $dav = FakeDAV->new;
$dav->add_cal('ann@home.test', 'family', name => 'Family');
sub ics (@l) { join '', map { "$_\r\n" } 'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//test//EN', @l, 'END:VCALENDAR' }
sub ev (@l) { ics('BEGIN:VEVENT', @l, 'END:VEVENT') }
my ($d1, $d2) = (1_798_000_000, 0);
my @tm = gmtime(time + 3 * 86400); my $soon = sprintf('%04d%02d%02d', $tm[5] + 1900, $tm[4] + 1, $tm[3]);
$dav->add('ann@home.test', 'family', 'infusion.ics', ev('UID:inf', 'DTSTAMP:20250101T000000Z', "DTSTART:${soon}T100000Z", "DTEND:${soon}T110000Z", 'SUMMARY:Infusion', 'LOCATION:County Hospital'));
$dav->add('ann@home.test', 'family', 'pizza.ics', ev('UID:piz', 'DTSTAMP:20250101T000000Z', "DTSTART;VALUE=DATE:$soon", 'SUMMARY:Pizza night'));
my %origin = (Origin => 'https://calendar.home.test');
sub fresh (%o) {
    my $t = Test::Mojo->new('Hearth::Calendar::App');
    $t->app->hearth({ base_domain => 'home.test', features => { calendar => { timezone => 'Europe/Berlin', ($o{ai} ? (ai => $o{ai}) : ()) }, login => {} } });
    $t->app->dav($dav);
    $t->app->ai($o{aiobj}) if $o{aiobj};
    $t->app->store_for('calendar_ai', undef, $o{store}) if $o{store};
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'calendar.home.test'); $tx->req->headers->header('X-Hearth-Email' => $o{as}) if $o{as}; $tx->req->headers->header('X-Hearth-Account' => ($o{id} // 7)) if $o{as} });
    return $t;
}

# off (the default): no box, no link, the routes are not there
{
    my $t = fresh(as => 'ann@home.test');
    $t->get_ok('/app/new')->status_is(200)->element_exists_not('#propose')->content_unlike(qr/Propose from text/);
    $t->get_ok('/app/')->status_is(200)->element_exists_not('a[href="/app/new#propose"]', 'no link when the AI is off');
    $t->post_ok('/app/ai/propose' => \%origin => form => { text => 'x' })->status_is(404)->json_like('/error' => qr/not turned on/)->json_is('/ok' => JSON::PP::false);
    my ($c) = fakeai(); $t = fresh(as => 'ann@home.test', ai => { enabled => JSON::PP::false });
    $t->post_ok('/app/ai/consent' => \%origin => form => { sha => $sha })->status_is(404, 'enabled: false is off');
}
# on, but no AI service on this server: a plain line, no form, no notice
{
    my $t = fresh(as => 'ann@home.test', ai => { enabled => 1 });      # the real client (or none): no fleet.ai in this config
    $t->get_ok('/app/new')->status_is(200)->element_exists('#propose h3')->text_is('#propose h3' => 'Propose from text')->text_like('#propose .ai-off' => qr/not set up on this server/)->element_exists_not('#ai-text')->element_exists_not('form[action="/app/ai/consent"]');
    $t->get_ok('/app/')->status_is(200)->element_exists('a[href="/app/new#propose"]', 'the month points at the box');
    $t->post_ok('/app/ai/propose' => \%origin => form => { text => 'x' })->status_is(503)->json_like('/error' => qr/not set up/);
    my ($c, $ai) = fakeai(configured => 0); $t = fresh(as => 'ann@home.test', ai => { enabled => 1 }, aiobj => $ai, store => Hearth::Calendar::AI::Consent->new(dbh => FakeDBH->new));
    $t->get_ok('/app/new')->text_like('#propose .ai-off' => qr/not set up/); $t->post_ok('/app/ai/propose' => \%origin => form => { text => 'x' })->status_is(503); is scalar @{ $c->{calls} }, 0, 'nothing sent';
}
# on and configured: the notice first; nothing goes out before Agree
{
    my ($c, $ai) = fakeai(); my $db = FakeDBH->new;
    my $t = fresh(as => 'ann@home.test', ai => { enabled => 1 }, aiobj => $ai, store => Hearth::Calendar::AI::Consent->new(dbh => $db));
    $t->get_ok('/app/new')->status_is(200)->element_exists('#propose pre.ai-notice')->text_like('#propose pre.ai-notice' => qr/sends text to Anthropic/)
      ->element_exists(qq{#propose form[action="/app/ai/consent"] input[name=sha][value="$sha"]})->element_exists('#propose form button.btn-primary')->element_exists_not('#ai-text', 'no box before agreeing')->element_exists_not('#ai-go');
    for my $route (qw(propose research relate)) {
        $t->post_ok("/app/ai/$route" => \%origin => form => { text => 'Dentist Tuesday 3pm', about => 'a', query => 'q' })->status_is(403, "$route: refused before consent")->json_is('/consent_required' => JSON::PP::true)->json_like('/error' => qr/agree/);
    }
    is scalar @{ $c->{calls} }, 0, 'nothing was sent to the AI service';
    $t->post_ok('/app/ai/consent' => form => { sha => $sha })->status_is(403, 'a POST needs our Origin');
    $t->post_ok('/app/ai/consent' => \%origin => form => { sha => 'e' x 64 })->status_is(400)->json_like('/error' => qr/notice has changed/); is_deeply $db->{rows}, {}, 'a wrong notice records nothing';
    $t->post_ok('/app/ai/consent' => \%origin => form => { sha => $sha, back => '/app/new#propose' })->status_is(302)->header_is(Location => '/app/new#propose'); is $db->{rows}{7}, $sha, 'agreed: the notice\'s hash for account 7';
    $t->get_ok('/app/new')->status_is(200)->element_exists('#propose textarea#ai-text')->element_exists('#ai-go')->element_exists_not('#propose pre.ai-notice', 'the notice is gone once agreed')->element_exists('#propose form[action="/app/ai/consent"] input[name=action][value=withdraw]', 'and can be turned off')
      ->content_like(qr/Agreed|agreed to the notice/, 'a line says so');
    # propose
    $c->text(proposal_answer(title => 'Dentist', start => '2026-12-29T15:00:00', end => '2026-12-29T16:00:00', research => { worth_it => JSON::PP::true, about => 'Main Street clinic', query => 'clinic Main Street hours' }));
    $t->post_ok('/app/ai/propose' => \%origin => form => { text => "Your appointment is Tuesday at 3 pm\nMain Street 12" })->status_is(200)->json_is('/ok' => JSON::PP::true)->json_is('/event' => JSON::PP::true)
      ->json_is('/fields' => { title => 'Dentist', allday => 0, location => '12 Main Street', notes => 'Bring the card.', start_date => '2026-12-29', start_time => '15:00', end_date => '2026-12-29', end_time => '16:00' }, 'the form\'s fields')
      ->json_is('/research/worth_it' => 1)->json_is('/research/about' => 'Main Street clinic')->json_is('/why' => 'an appointment')->header_is('Cache-Control' => 'no-store');
    my $call = $c->{calls}[-1]; like $call->{consent}, qr/^calendar:propose:/; like $call->{req}{messages}[0]{content}, qr/^Time zone: Europe\/Berlin\n/, 'in the account\'s zone'; like $call->{account}, qr/^[0-9a-f]{64}$/;
    $c->text(proposal_answer(timezone => 'America/New_York', start => '2026-12-29T09:00:00', end => '2026-12-29T10:00:00'));
    $t->post_ok('/app/ai/propose' => \%origin => form => { text => 'x' })->json_is('/fields/start_time' => '15:00')->json_is('/converted_from' => 'America/New_York', 'converted into the account\'s zone, and said');
    $t->post_ok('/app/ai/propose' => \%origin => form => { text => '   ' })->status_is(400)->json_like('/error' => qr/Paste some text/);
    $c->answer({ status => 429, json => { error => 'budget' }, body => '', headers => {} }); $t->post_ok('/app/ai/propose' => \%origin => form => { text => 'x' })->status_is(502)->json_is('/error' => 'the AI budget for today is used up');
    $c->answer({ die => 'timeout' }); $t->post_ok('/app/ai/propose' => \%origin => form => { text => 'x' })->status_is(502)->json_like('/error' => qr/could not be reached: timeout/);
    # research
    $c->text({ summary => 'The clinic is open to 5.', facts => [ { label => 'Hours', value => 'to 5 pm', field => 'description', source => 'https://example.com/clinic', confidence => 'high' } ] }, usage => { server_tool_use => { web_search_requests => 2 } });
    $t->post_ok('/app/ai/research' => \%origin => form => { about => 'Main Street clinic', query => 'clinic hours', text => 'the pasted text' })->status_is(200)->json_is('/summary' => 'The clinic is open to 5.')->json_is('/facts/0/value' => 'to 5 pm')->json_is('/searches' => 2);
    is $c->{calls}[-1]{req}{tools}[0]{max_uses}, 5, 'capped at five searches per call'; like $c->{calls}[-1]{consent}, qr/^calendar:research:/;
    $t->post_ok('/app/ai/research' => \%origin => form => { text => 'x' })->status_is(400)->json_like('/error' => qr/what to look into/);
    # relate: the account's own events, answered as events
    $c->text({ matches => [ { id => 99, why => 'not shown' } ] });
    $t->post_ok('/app/ai/relate' => \%origin => form => { query => 'doctor' })->status_is(200)->json_is('/matches' => [], 'an id it was not shown is dropped');
    my $req = $c->{calls}[-1]{req}{messages}[0]{content}; like $req, qr/Search: doctor\n\nEvents:\n/; like $req, qr/\| Infusion \| County Hospital \|/, 'the account\'s events went in'; like $req, qr/\| Pizza night \|/;
    my ($inf) = $req =~ /^(\d+) \| [\d-]+ [\d:]+ \| Infusion \|/m; ok $inf, 'the infusion has a line id';
    $c->text({ matches => [ { id => $inf + 0, why => 'a hospital visit' } ] });
    $t->post_ok('/app/ai/relate' => { %origin, 'Content-Type' => 'application/json' } => json => { query => 'doctor' })->status_is(200)->json_is('/matches/0/title' => 'Infusion')->json_is('/matches/0/location' => 'County Hospital')->json_is('/matches/0/why' => 'a hospital visit')
      ->json_is('/matches/0/calendar' => 'Family')->json_like('/matches/0/url' => qr{^/app/e/family/infusion\.ics})->json_is('/considered' => 2);
    like $c->{calls}[-1]{consent}, qr/^calendar:relate:/;
    $t->post_ok('/app/ai/relate' => \%origin => form => { query => '' })->status_is(400);
    # an account never sees another's agreement; a request without an account is refused
    my $bob = fresh(as => 'bob@home.test', id => 8, ai => { enabled => 1 }, aiobj => $ai, store => Hearth::Calendar::AI::Consent->new(dbh => $db));
    my $before = @{ $c->{calls} }; $bob->post_ok('/app/ai/propose' => \%origin => form => { text => 'x' })->status_is(403)->json_is('/consent_required' => JSON::PP::true); is scalar @{ $c->{calls} }, $before, 'Bob has not agreed: nothing sent';
    my $nobody = fresh(); $nobody->post_ok('/app/ai/propose' => \%origin => form => { text => 'x' })->status_is(302, 'no account: off to the login');
    # withdraw
    $t->post_ok('/app/ai/consent' => \%origin => form => { action => 'withdraw' })->status_is(200)->json_is('/agreed' => JSON::PP::false); is_deeply $db->{rows}, {}, 'the agreement is gone';
    $t->post_ok('/app/ai/propose' => \%origin => form => { text => 'x' })->status_is(403);
    $t->get_ok('/app/new')->element_exists('#propose pre.ai-notice', 'asked again');
}
# the database does not answer: said, not a crash, nothing sent
{
    my ($c, $ai) = fakeai();
    my $broken = bless {}, 'BrokenConsent'; { package BrokenConsent; sub dbh { return bless {}, 'BrokenDBH' } sub state { die "connection refused\n" } }
    { package BrokenDBH; sub ping { 1 } }
    my $t = fresh(as => 'ann@home.test', ai => { enabled => 1 }, aiobj => $ai, store => $broken);
    $t->get_ok('/app/new')->status_is(200)->text_like('#propose .ai-off' => qr/not available right now/);
    $t->post_ok('/app/ai/propose' => \%origin => form => { text => 'x' })->status_is(503)->json_like('/error' => qr/database did not answer/); is scalar @{ $c->{calls} }, 0;
}
# editing an event shows no box
{
    my ($c, $ai) = fakeai();
    my $t = fresh(as => 'ann@home.test', ai => { enabled => 1 }, aiobj => $ai, store => Hearth::Calendar::AI::Consent->new(dbh => FakeDBH->new));
    $t->get_ok('/app/e/family/infusion.ics')->status_is(200)->element_exists_not('#propose', 'the box is for a new event');
}

done_testing;
