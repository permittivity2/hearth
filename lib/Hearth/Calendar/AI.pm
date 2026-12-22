package Hearth::Calendar::AI;
use v5.36;
use JSON::PP ();
use Digest::SHA qw(sha256_hex);
use Hearth::Calendar::ICal qw(valid_timezone days_from_ymd ymd_from_days weekday days_in_month local_epoch epoch_local);

# The calendar's AI: a text in, an event's fields out (propose); a look at the web for facts about
# it (research, "find out more"); the events of a calendar related to a question by meaning
# (relate, for the search's Ask mode); the zone of a place (zone_for_place). A port of the old
# fleet's calendar AI, onto Hearth's AI service: every call goes through Hearth::AI::Client
# (`fleet.ai`, docs/ai.md) -- this module holds no key and never talks to Anthropic itself.
#
# Called only after the person agreed to the notice (Hearth::Calendar::AI::Consent) and pressed the
# button; the tag of that consent travels with every call, so the service records which words the
# call was made under. The app (Hearth::Calendar::App) checks the consent; this module only builds
# the request and reads the answer, so a test hands it a fake client.
#
# Every call has a blocking form (propose, research, relate, zone_for_place: a request handler) and a
# promise form (propose_p ...: a runner that must not stop the event loop while it waits). Both share
# the request builder and the answer parser, so there is one prompt and one shape.
#
#   my $ai = Hearth::Calendar::AI->new(client => $client, model => 'claude-sonnet-5-5', research_model => 'claude-opus-5-5');
#   my $r = $ai->propose(text => $text, zone => 'Europe/Berlin', now => time, account_key => $account_id);
#       -> { ok => 1, proposal => { event, why, kind, title, all_day, start, end, location, timezone,
#                                   description, confidence, note, research => { worth_it, about, query } } }
#       or { ok => 0, error => 'one plain line' }
#
# The request hash is handed to the client as it is: the client encodes it ONCE, canonically
# (sorted keys), so the system prompt -- the cached prefix -- is the same bytes on every call.

sub new ($class, %o) {
    return bless {
        client => $o{client}, log => $o{log},
        model => $o{model} // 'claude-sonnet-5-5', max_tokens => $o{max_tokens} // 1024,
        # "Find out more" reads web pages: a model with more room, and the web-search server tool, capped per call
        research_model => $o{research_model} // 'claude-opus-5-5', research_max_tokens => $o{research_max_tokens} // 2048,
        research_max_uses => _clamp($o{research_max_uses} // 5, 1, 5),
    }, $class;
}
sub client ($self) { return $self->{client} }
sub model ($self) { return $self->{model} }
sub research_model ($self) { return $self->{research_model} }
sub research_max_uses ($self) { return $self->{research_max_uses} }
sub configured ($self) { return ($self->{client} && eval { $self->{client}->configured }) ? 1 : 0 }
sub _clamp ($n, $lo, $hi) { $n = $lo unless defined $n && $n =~ /^\d+$/; return $n < $lo ? $lo : $n > $hi ? $hi : $n + 0 }

# The one encoding of a request, for anyone who needs the bytes (a test; the client does the same).
sub canonical_json ($req) { return JSON::PP->new->canonical(1)->utf8(1)->encode($req) }

my $SYSTEM = <<'PROMPT';
You read one piece of text for one person -- an email, a message, a note they pasted -- and say whether it holds a calendar event for them and, if so, what the event is. Answer with a single JSON object and nothing else, with exactly these keys:
"event" (true or false. True only when the text is about something in the person's FUTURE that they would attend, do, or need to be ready for: an appointment, a meeting, a game or show they hold tickets for, a trip, a deadline, a renewal that will charge them, a delivery window. False for a record of something that already happened (a payment, a sign-in, a backup, an alert, a device notice), a daily digest, a policy or terms notice, a promotion or newsletter unless it names a dated occasion the person signed up for),
"why" (one short sentence: what made it an event, or not),
"kind" (one of "appointment", "meeting", "deadline", "travel", "tickets", "delivery", "promotion", "other"; null when event is false),
"title" (short, no "Re:"), "all_day" (true/false), "start" ("YYYY-MM-DDTHH:MM:SS" wall-clock time as written in the text, or "YYYY-MM-DD" when all_day), "end" (same form; for all_day the day AFTER the last day), "location" (string or null), "timezone" (the IANA time zone the text's times are in: the zone of the location when the text gives a place whose zone is clear from a city, state, postcode or country, e.g. "America/Chicago" for a town in Kansas; otherwise the given time zone), "description" (one or two sentences from the text that matter for the event, or null), "confidence" ("high", "medium" or "low": how sure you are of the FIELDS, not of whether it is an event), "note" (one short sentence on what was unclear, or null),
"research" (an object: "worth_it" true only when event is true and the text names something a web search could add facts about -- a venue, a team, a public event, an organisation -- and the facts would help the event (an address, who is playing, a schedule); "about" a few words naming that thing; "query" the single best web search to run; all three null when worth_it is false).
Rules: use the text's own dates and times; resolve relative words ("Friday", "tomorrow") against the reference date given; if no time is given, make it all_day; never invent a place. A time that only records when the text was sent or when something happened is NOT the event's time. A receipt or confirmation for something that happens later is about that later thing (the game, the flight, the delivery), not the purchase. When event is false, still fill the other keys with your best reading (they are kept for the person to check) and set confidence "low".
Examples: "Your Daily Digest for Sat, 11/21 is ready to view" -> event false (a digest). "See you at the salon for your 1:30 PM appointment" -> event true, kind appointment. "Your receipt and tickets for the home game, Saturday 2:00 PM at the stadium" -> event true, kind tickets, the game on Saturday. "You spent $67.16 at the market" -> event false (a payment that happened). "A sound was played on your phone at 6:18 PM" -> event false (a device notice). "Webinar: The State of AI, December 8, register now" -> event true, kind promotion.
PROMPT

my $RESEARCH_SYSTEM = <<'PROMPT';
You help fill in one calendar event made from one piece of text. Use the web_search tool (at most a few searches) to find facts about the thing named, then answer. Your final message must end with a JSON object inside a ```json fence, with exactly these keys:
"summary" (one sentence on what you found or did not find),
"facts" (an array of at most 8 objects: "label" (two or three words, e.g. "Address", "Opponent", "Schedule"), "value" (the fact, short), "field" (where it belongs in the event: "location" for an address or place, "title" for a better event name, otherwise "description"), "source" (the URL you got it from, or null), "confidence" ("high", "medium" or "low")).
Rules: only facts you actually found on a page; never guess an address or an opponent; when the searches find nothing relevant, answer with an empty facts array and say so in the summary; prefer the official page of a venue, team or organisation as the source; keep the reference date in mind when choosing which schedule entry matters.
PROMPT

my $RELATE_SYSTEM = <<'PROMPT';
You help someone find events in their own calendar. You get what they typed and a list of their events, one per line: "id | date | title | place | notes". Answer with a single JSON object and nothing else: {"matches": [{"id": N, "why": "..."}]}.
List only events a reasonable person would consider relevant to what they typed by MEANING, not spelling: "doctor" matches a hospital infusion, a dentist or a physical; "car" matches an oil change or an inspection; a person's first name matches events with that person; "trip" matches a flight or a hotel. Most relevant first, at most 10. Exact word matches are already shown to the person, so you may leave them out. "why" is at most eight plain words saying what links the event to the search. When nothing is related, answer {"matches": []}.
PROMPT

my $ZONE_SYSTEM = <<'PROMPT';
You name the time zone of a place. You get an address, a town, a venue or a region as a person typed it into a calendar's location field. Answer with a single JSON object and nothing else: {"timezone": "...", "confidence": "high" | "medium" | "low", "place": "..."}.
"timezone" is the IANA zone the place keeps (e.g. "America/Chicago", "America/Denver", "Europe/Berlin"), or null when the text does not name a place on Earth clearly enough (a room number, a web link, "home"). "place" is the place as you understood it, in at most six words. Use "low" when you had to guess between zones (a state split between two, a town name found in several places).
PROMPT

# --- shared plumbing --------------------------------------------------------------------------------

sub _zone ($z) { return (defined $z && valid_timezone($z)) ? $z : 'UTC' }
# "Tuesday 2026-12-22 14:05" in the zone, the reference the model resolves "Friday" against
my @DAYS = qw(Monday Tuesday Wednesday Thursday Friday Saturday Sunday);
sub _ref ($zone, $now) {
    return '' unless defined $now && $now =~ /^\d+$/;
    my $w = epoch_local($zone, $now);
    return sprintf('%s %04d-%02d-%02d %02d:%02d', $DAYS[ weekday(days_from_ymd(@$w[0 .. 2])) ], @$w[0 .. 4]);
}
sub _str ($v, $max) { return (defined $v && !ref $v && length $v) ? substr($v =~ s/\s+/ /gr =~ s/^\s+|\s+$//gr, 0, $max) : undef }
# a request in the Messages API's shape: the system prompt is the cached prefix
sub _req ($model, $max_tokens, $system, $user, %extra) {
    return { model => $model, max_tokens => $max_tokens + 0,
             system => [ { type => 'text', text => $system, cache_control => { type => 'ephemeral' } } ],
             messages => [ { role => 'user', content => $user } ], %extra };
}
# opaque, stable per account, never the account itself
sub _account ($key) { return (defined $key && length $key) ? sha256_hex("hearth-calendar-ai:$key") : undef }
sub _tag ($kind) { require Hearth::Calendar::AI::Consent; return Hearth::Calendar::AI::Consent::tag($kind) }

# one call through the client: ($req, $kind, $account_key) -> the client's answer, or dies with a plain line
sub _call ($self, $req, $kind, $account_key) {
    return $self->{client}->messages($req, client => 'calendar', consent => _tag($kind), account => _account($account_key));
}
sub _call_p ($self, $req, $kind, $account_key) {
    return $self->{client}->messages_p($req, client => 'calendar', consent => _tag($kind), account => _account($account_key));
}
sub _unreachable ($e) { my $m = _line($e); return { ok => 0, error => length $m ? "the AI service could not be reached: $m" : 'the AI service could not be reached' } }
sub _line ($e) { $e = "$e"; $e =~ s/\s+/ /g; $e =~ s/\s*at \S+ line \d+\.?\s*$//; $e =~ s/^\s+|\s+$//g; return substr($e, 0, 200) }

# the service's answer: a non-200 is a plain line (its own errors are strings or Anthropic's objects)
sub _service_error ($self, $res, $research = 0) {
    return { ok => 0, error => 'the AI service gave no answer' } unless ref $res eq 'HASH';
    return undef if ($res->{status} // 0) == 200;
    my $body = ref $res->{json} eq 'HASH' ? $res->{json} : {};
    my $e = $body->{error};
    my $msg = ref $e eq 'HASH' ? ($e->{message} // $e->{type} // '') : (defined $e && !ref $e ? $e : '');
    $self->{log}->warn('calendar ' . ($research ? 'research' : 'ai') . ': service answered ' . ($res->{status} // '?') . " $msg") if $self->{log};
    return { ok => 0, error => ($res->{status} // 0) == 429
        ? ($msg =~ /search/ ? 'the web-search budget for today is used up' : 'the AI budget for today is used up')
        : 'the AI service answered with an error' };
}
sub _text_of ($res, $sep = '') {
    my $body = ref $res->{json} eq 'HASH' ? $res->{json} : {};
    return join $sep, map { $_->{text} // '' } grep { ref $_ eq 'HASH' && ($_->{type} // '') eq 'text' } @{ ref $body->{content} eq 'ARRAY' ? $body->{content} : [] };
}
sub _json_object ($text) {
    my ($json) = $text =~ /(\{.*\})/s;
    my $p = $json ? eval { JSON::PP->new->decode($json) } : undef;
    return ref $p eq 'HASH' ? $p : undef;
}
my $NOT_USABLE = 'the AI answer was not usable';

# --- propose ----------------------------------------------------------------------------------------

sub _propose_request ($self, %a) {
    my $zone = _zone($a{zone});
    my $text = substr($a{text} // '', 0, 12000);
    # a mail (the link's page, the arrival runner) comes with its From, Date and Subject; a pasted text has none of them
    my $mail = (defined $a{from} || defined $a{subject} || defined $a{date})
        ? 'From: ' . (_str($a{from}, 300) // '') . "\nDate: " . (_str($a{date}, 100) // '') . "\nSubject: " . (_str($a{subject}, 300) // '') . "\n\n" : '';
    my $n = ($a{dismissed_before} // 0) =~ /^(\d+)$/ ? $1 + 0 : 0;
    my $hint = $n > 0 ? "Context: the recipient dismissed $n earlier proposal" . ($n == 1 ? '' : 's') . " made from this sender's emails; weigh that, it is not a rule.\n" : '';
    my $user = "Time zone: $zone\nReference date and time: " . _ref($zone, $a{now}) . "\n$hint\n$mail$text";
    return (_req($self->{model}, $self->{max_tokens}, $SYSTEM, $user), $zone);
}
sub _parse_propose ($self, $res, $zone) {
    my $err = $self->_service_error($res);
    return $err if $err;
    my $text_out = _text_of($res);
    my $p = _json_object($text_out) or return { ok => 0, error => $NOT_USABLE };
    my $body = $res->{json};
    return { ok => 1, proposal => _sanitise($p, $zone), model => $body->{model}, usage => $body->{usage} };
}

# the consent tag a propose call is made under: 'auto' (the arrival runner, its own notice) or 'propose' (a person pressed the button)
sub _kind ($a) { return ($a->{kind} // '') eq 'auto' ? 'auto' : 'propose' }

# propose(%args) -> { ok => 1, proposal => {...} } or { ok => 0, error => '...' }
#   text, zone (the account's), now (epoch), account_key (opaque, optional)
#   a mail also gives from, date, subject (the user message then opens with them) and dismissed_before (how many proposals
#   from this sender the person dismissed: a hint to weigh, not a rule); kind => 'auto' for the arrival runner's calls
sub propose ($self, %a) {
    return { ok => 0, error => 'AI proposals are not configured on this server' } unless $self->configured;
    my ($req, $zone) = $self->_propose_request(%a);
    my $res = eval { $self->_call($req, _kind(\%a), $a{account_key}) } // return _unreachable($@);
    return $self->_parse_propose($res, $zone);
}
# the same, without blocking the event loop
sub propose_p ($self, %a) {
    require Mojo::Promise;
    return Mojo::Promise->resolve({ ok => 0, error => 'AI proposals are not configured on this server' }) unless $self->configured;
    my ($req, $zone) = $self->_propose_request(%a);
    my $p = eval { $self->_call_p($req, _kind(\%a), $a{account_key}) } or return Mojo::Promise->resolve(_unreachable($@));
    return $p->then(sub ($res) { $self->_parse_propose($res, $zone) })->catch(sub ($e) { _unreachable($e) });
}

# --- research ("find out more") ---------------------------------------------------------------------

sub _research_request ($self, %a) {
    my $zone = _zone($a{zone});
    my $text = substr($a{text} // '', 0, 6000);
    my $user = "Time zone: $zone\nReference date and time: " . _ref($zone, $a{now}) . "\nLook into: " . (_str($a{about}, 200) // '') . "\nSuggested search: " . (_str($a{query}, 300) // '')
             . "\n\n" . $text;
    # the search tool is a server tool of the API: the model runs the searches, capped per call
    return _req($self->{research_model}, $self->{research_max_tokens}, $RESEARCH_SYSTEM, $user,
                tools => [ { type => 'web_search_20250305', name => 'web_search', max_uses => $self->{research_max_uses} } ]);
}
sub _parse_research ($self, $res) {
    my $err = $self->_service_error($res, 1);
    return $err if $err;
    # with the search tool the answer is several blocks (searches, results, text with citations); the JSON is in the text, fenced at the end
    my $text_out = _text_of($res, "\n");
    my ($json) = $text_out =~ /```json\s*(\{.*?\})\s*```/s;
    ($json) = $text_out =~ /(\{\s*"(?:summary|facts)".*\})/s unless $json;
    my $p = $json ? eval { JSON::PP->new->decode($json) } : undef;
    return { ok => 0, error => 'the research answer was not usable' } unless ref $p eq 'HASH';
    my $body = $res->{json};
    my $searches = (ref $body->{usage} eq 'HASH' && ref $body->{usage}{server_tool_use} eq 'HASH') ? ($body->{usage}{server_tool_use}{web_search_requests} // 0) : 0;
    return { ok => 1, summary => _str($p->{summary}, 300) // '', facts => _facts($p->{facts}), searches => $searches + 0, model => $body->{model}, usage => $body->{usage} };
}
# research(%args) -> { ok => 1, summary, facts => [...], searches => N } or { ok => 0, error }
#   text, about, query, zone, now, account_key
sub research ($self, %a) {
    return { ok => 0, error => 'research is not configured on this server' } unless $self->configured;
    my $res = eval { $self->_call($self->_research_request(%a), 'research', $a{account_key}) } // return _unreachable($@);
    return $self->_parse_research($res);
}
sub research_p ($self, %a) {
    require Mojo::Promise;
    return Mojo::Promise->resolve({ ok => 0, error => 'research is not configured on this server' }) unless $self->configured;
    my $p = eval { $self->_call_p($self->_research_request(%a), 'research', $a{account_key}) } or return Mojo::Promise->resolve(_unreachable($@));
    return $p->then(sub ($res) { $self->_parse_research($res) })->catch(sub ($e) { _unreachable($e) });
}

# --- search by meaning -------------------------------------------------------------------------------
# "doctor" should find the infusion at the hospital. The literal search cannot; the model can, given the
# words and a short list of the person's events.

sub _relate_request ($self, %a) {
    my $zone = _zone($a{zone});
    my @lines;
    for my $e (@{ $a{candidates} // [] }) {
        next unless ref $e eq 'HASH' && defined $e->{id} && $e->{id} =~ /^\d+$/;
        push @lines, join(' | ', $e->{id}, _str($e->{when}, 40) // '', _str($e->{title}, 120) // '', _str($e->{location}, 120) // '', _str($e->{description}, 160) // '');
        last if @lines >= 300;
    }
    my $user = "Time zone: $zone\nReference date and time: " . _ref($zone, $a{now}) . "\nSearch: " . (_str($a{query}, 200) // '') . "\n\nEvents:\n" . join("\n", @lines);
    return _req($self->{model}, 600, $RELATE_SYSTEM, $user);
}
sub _parse_relate ($self, $res, $allowed) {
    my $err = $self->_service_error($res);
    return $err if $err;
    my $p = _json_object(_text_of($res));
    return { ok => 0, error => $NOT_USABLE } unless $p && ref $p->{matches} eq 'ARRAY';
    my (@out, %seen);
    for my $m (@{ $p->{matches} }) {
        next unless ref $m eq 'HASH' && defined $m->{id} && !ref $m->{id} && $m->{id} =~ /\A\d+\z/;
        next unless $allowed->{ $m->{id} } && !$seen{ $m->{id} }++;      # only ids it was shown, once each
        push @out, { id => $m->{id} + 0, why => _str($m->{why}, 80) // '' };
        last if @out >= 10;
    }
    return { ok => 1, matches => \@out, model => $res->{json}{model}, usage => $res->{json}{usage} };
}
# relate(%args) -> { ok => 1, matches => [ { id, why } ] } or { ok => 0, error }
#   query, candidates => [ { id, when, title, location, description } ], zone, now, account_key
sub relate ($self, %a) {
    return { ok => 0, error => 'AI search is not configured on this server' } unless $self->configured;
    my @c = grep { ref $_ eq 'HASH' && defined $_->{id} && $_->{id} =~ /^\d+$/ } @{ $a{candidates} // [] };
    return { ok => 1, matches => [] } unless @c;
    my $res = eval { $self->_call($self->_relate_request(%a, candidates => \@c), 'relate', $a{account_key}) } // return _unreachable($@);
    return $self->_parse_relate($res, { map { $_->{id} => 1 } @c[ 0 .. ($#c < 299 ? $#c : 299) ] });
}
sub relate_p ($self, %a) {
    require Mojo::Promise;
    return Mojo::Promise->resolve({ ok => 0, error => 'AI search is not configured on this server' }) unless $self->configured;
    my @c = grep { ref $_ eq 'HASH' && defined $_->{id} && $_->{id} =~ /^\d+$/ } @{ $a{candidates} // [] };
    return Mojo::Promise->resolve({ ok => 1, matches => [] }) unless @c;
    my $p = eval { $self->_call_p($self->_relate_request(%a, candidates => \@c), 'relate', $a{account_key}) } or return Mojo::Promise->resolve(_unreachable($@));
    my %allowed = map { $_->{id} => 1 } @c[ 0 .. ($#c < 299 ? $#c : 299) ];
    return $p->then(sub ($res) { $self->_parse_relate($res, \%allowed) })->catch(sub ($e) { _unreachable($e) });
}

# --- the zone of a place -----------------------------------------------------------------------------
# "11849 College Blvd, Overland Park, KS 66210" is Central time. The model knows that for any address or
# town a person would type; it is a guess and is shown as one.

sub _zone_request ($self, %a) {
    return _req($self->{model}, 200, $ZONE_SYSTEM, 'Location field: ' . (_str($a{place}, 300) // '') . "\nThe person's own zone, for context only: " . _zone($a{zone}));
}
sub _parse_zone ($self, $res) {
    my $err = $self->_service_error($res);
    return $err if $err;
    my $p = _json_object(_text_of($res)) or return { ok => 0, error => $NOT_USABLE };
    my $zone = (defined $p->{timezone} && !ref $p->{timezone} && valid_timezone($p->{timezone})) ? $p->{timezone} : undef;
    return { ok => 1, timezone => $zone, confidence => (($p->{confidence} // '') =~ /^(high|medium|low)$/) ? $1 : 'low',
             place => _str($p->{place}, 80), model => $res->{json}{model}, usage => $res->{json}{usage} };
}
# zone_for_place(%args) -> { ok => 1, timezone => 'America/Chicago' | undef, confidence, place } or { ok => 0, error }
#   place, zone (the viewer's), account_key
sub zone_for_place ($self, %a) {
    return { ok => 0, error => 'AI is not configured on this server' } unless $self->configured;
    my $res = eval { $self->_call($self->_zone_request(%a), 'zone', $a{account_key}) } // return _unreachable($@);
    return $self->_parse_zone($res);
}
sub zone_for_place_p ($self, %a) {
    require Mojo::Promise;
    return Mojo::Promise->resolve({ ok => 0, error => 'AI is not configured on this server' }) unless $self->configured;
    my $p = eval { $self->_call_p($self->_zone_request(%a), 'zone', $a{account_key}) } or return Mojo::Promise->resolve(_unreachable($@));
    return $p->then(sub ($res) { $self->_parse_zone($res) })->catch(sub ($e) { _unreachable($e) });
}

# --- reading the model's answer -----------------------------------------------------------------------

sub _facts ($list) {
    my @out;
    for my $f (@{ ref $list eq 'ARRAY' ? $list : [] }) {
        next unless ref $f eq 'HASH';
        my $value = _str($f->{value}, 300) or next;
        my $field = ($f->{field} // '') =~ /^(location|title|description)$/ ? $1 : 'description';
        my $source = _str($f->{source}, 500);
        $source = undef unless defined $source && $source =~ m{^https?://\S+$}i;      # a link or nothing: never a script: URL
        push @out, { label => _str($f->{label}, 60) // 'Fact', value => $value, field => $field, source => $source,
                     confidence => (($f->{confidence} // '') =~ /^(high|medium|low)$/) ? $1 : 'low' };
        last if @out >= 8;
    }
    return \@out;
}

# a wall-clock string as the model wrote it -> [y, m, d, H, M, S] (a date alone: [y, m, d]), or undef
sub parse_wall ($v) {
    return undef unless defined $v && !ref $v;
    my ($y, $m, $d, $rest) = $v =~ /^\s*(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d:\d\d(?::\d\d)?))?\s*$/ or return undef;
    return undef unless $m >= 1 && $m <= 12 && $d >= 1 && $d <= days_in_month($y, $m);
    return [ $y + 0, $m + 0, $d + 0 ] unless defined $rest;
    my ($H, $M, $S) = split /:/, $rest;
    return undef unless $H <= 23 && $M <= 59 && ($S // 0) <= 59;
    return [ $y + 0, $m + 0, $d + 0, $H + 0, $M + 0, ($S // 0) + 0 ];
}

# Only the fields the editor knows, in shapes it accepts. The model's text is data: nothing of it is
# kept but these keys, cut to length.
sub _sanitise ($p, $zone) {
    my %o;
    # is there an event at all? JSON true/false; a model that omits the key is read as "yes"
    my $e = $p->{event};
    my $yes = (!defined $e) ? 1 : (ref $e ? ($e ? 1 : 0) : ("$e" =~ /^(?:false|0|no)$/i ? 0 : 1));
    $o{event} = $yes ? JSON::PP::true : JSON::PP::false;
    $o{why}   = _str($p->{why}, 300);
    $o{kind}  = (defined $p->{kind} && !ref $p->{kind} && lc($p->{kind}) =~ /^(appointment|meeting|deadline|travel|tickets|delivery|promotion|other)$/) ? $1 : undef;
    # is there anything a web search could add?
    my $r = ref $p->{research} eq 'HASH' ? $p->{research} : {};
    my ($about, $query) = (_str($r->{about}, 120), _str($r->{query}, 200));
    $o{research} = ($r->{worth_it} && $yes && (defined $about || defined $query)) ? { worth_it => 1, about => $about // '', query => $query // $about // '' } : { worth_it => 0 };
    $o{title} = _str($p->{title}, 200) // '';
    $o{all_day} = ($p->{all_day} && (!ref $p->{all_day} || ref $p->{all_day} eq 'JSON::PP::Boolean') && "$p->{all_day}" !~ /^(?:false|0|no)$/i) ? 1 : 0;
    for my $k (qw(start end)) {
        my $w = parse_wall($p->{$k});
        $o{$k} = !$w ? undef : $o{all_day} ? sprintf('%04d-%02d-%02d', @$w[0 .. 2]) : @$w == 3 ? sprintf('%04d-%02d-%02dT00:00:00', @$w) : sprintf('%04d-%02d-%02dT%02d:%02d:%02d', @$w);
    }
    $o{location}    = _str($p->{location}, 200);
    # the zone the times are in: the place's when the text names one, so an appointment in another zone lands at the right
    # instant; only a real zone gets through, anything else means "the given one"
    $o{timezone}    = (defined $p->{timezone} && !ref $p->{timezone} && valid_timezone($p->{timezone})) ? $p->{timezone} : undef;
    $o{description} = _str($p->{description}, 2000);
    $o{confidence}  = (($p->{confidence} // '') =~ /^(high|medium|low)$/) ? $1 : 'low';
    $o{note}        = _str($p->{note}, 300);
    return \%o;
}

# A proposal as the new-event form's fields, in the account's zone $tz: what the page puts in the inputs.
# Times the text gave in another zone are converted (the form types in the account's zone); a whole
# day's end is the day AFTER its last day in a proposal and the last day itself in the form.
sub to_form ($p, $tz) {
    my %f = (title => $p->{title} // '', allday => $p->{all_day} ? 1 : 0, location => $p->{location} // '', notes => $p->{description} // '');
    my ($s, $e) = map { parse_wall($p->{$_}) } qw(start end);
    return { %f, start_date => '', start_time => '', end_date => '', end_time => '' } unless $s;
    if ($f{allday}) {
        $e = undef if $e && days_from_ymd(@$e[0 .. 2]) <= days_from_ymd(@$s[0 .. 2]);
        my $last = $e ? [ ymd_from_days(days_from_ymd(@$e[0 .. 2]) - 1) ] : $s;
        return { %f, start_date => sprintf('%04d-%02d-%02d', @$s[0 .. 2]), start_time => '', end_date => sprintf('%04d-%02d-%02d', @$last[0 .. 2]), end_time => '' };
    }
    my $from = valid_timezone($p->{timezone}) ? $p->{timezone} : $tz;
    my $move = sub ($w) { my @w = (@$w, 0, 0, 0)[0 .. 5]; return $from eq $tz ? \@w : epoch_local($tz, local_epoch($from, @w)) };
    my $ws = $move->($s);
    my $we = $e ? $move->($e) : [ @$ws ];
    # no end, or one before the start: an hour after the start (or the start itself when none was given)
    if (!$e || local_epoch($tz, @$we) < local_epoch($tz, @$ws)) { $we = epoch_local($tz, local_epoch($tz, @$ws) + 3600) }
    return { %f, start_date => sprintf('%04d-%02d-%02d', @$ws[0 .. 2]), start_time => sprintf('%02d:%02d', @$ws[3, 4]),
                 end_date => sprintf('%04d-%02d-%02d', @$we[0 .. 2]), end_time => sprintf('%02d:%02d', @$we[3, 4]) };
}

1;
