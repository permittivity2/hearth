package Hearth::Calendar::AI::Consent;
use v5.36;
use Digest::SHA qw(sha256_hex);

# Informed consent for the calendar's AI, recorded rather than assumed: the record says WHICH WORDS
# the person agreed to, by hash (calendar.ai_consent, schema/calendar/001). Change a word below and
# every account is asked again with the new wording, which is the point -- fix typos deliberately.
# The tag every request to the AI service carries (X-Hearth-Consent) is built from that hash, so the
# service's own accounting shows which wording a call was made under.
#
#   my $c = Hearth::Calendar::AI::Consent->new(dbh => $dbh);
#   $c->state($account_id)            { agreed => 0|1, current => 0|1, consent => $recorded_or_undef }
#   $c->record($account_id, $sha)     1 when $sha is today's wording (anything else is refused: a stale
#                                     page cannot consent to words it never showed), else 0
#   $c->withdraw($account_id)         the record goes; nothing more is sent (what was sent is not recalled)
#   Hearth::Calendar::AI::Consent::tag('propose')   'calendar:propose:<first 16 hex of the sha>'
#
# A second notice, kind 'auto' (notice_body('auto'), notice_sha256('auto'), tag('auto') = 'calendar:auto:<sha16>'), covers the
# arrival runner: mail read as it comes in. Its record is calendar.account_settings.auto_consent (Hearth::Calendar::MailLinks
# set_auto), not this class's table, because it is a setting of its own and a person can hold one agreement without the other.

my $BODY = <<'NOTICE';
The calendar's AI sends text to Anthropic, a third party.

"Propose from text" sends the text you paste, and "Find out more" sends that text and what the proposal
suggested looking up, to Anthropic's API, through this server's own AI service. The model proposes an
event (a title, a start, an end, a place, a note); for "Find out more" it also runs up to five web
searches, built from that text, through Anthropic's search provider, reads the pages it finds and
answers with facts for you to pick, each with its source. When you use the search box's "Ask" mode,
the titles, dates, places and notes of some of your events may be sent too, to find the ones related
to your question by meaning.

Nothing is sent until you press one of those buttons, and nothing is saved in your calendar until you
press Save on the event's form.

Your personal information is NOT removed first. It is sent as it appears in the text or the events.
We do not tell Anthropic or the search provider whose it is: requests carry an opaque key, not your
name or address; the contents themselves may still identify you.

You can turn this off at any time from the calendar page. Turning it off stops all further sending; it
does not recall what was already sent.
NOTICE

# The third notice, for mail the calendar reads AS IT ARRIVES, before anyone presses anything: the first notice promises the
# opposite ("nothing is sent until you press"), so this one has its own words and its own record (calendar.account_settings.
# auto_consent, schema/calendar/002), and the calls it covers carry its own tag, calendar:auto:<sha16>.
my $AUTO = <<'NOTICE';
"Propose automatically" sends your incoming mail to Anthropic as it arrives, before you click anything.

With this on, every message delivered to you that LOOKS like it has an event in it (a date, a time, or words like meeting, appointment, game) has its subject, sender, date and the first part of its text sent to Anthropic's API, through this server's own AI service, within about a minute of arriving, to propose an event. The proposal waits for you in the calendar's Suggestions and behind the message's "Add this to your calendar" link; nothing is saved in your calendar until you press Save. Mail that does not look like an event is not sent.

Only mail that arrives after you agree is read. Your personal information is NOT removed first: it is sent as it appears in each such message. We do not tell Anthropic whose mail it is: requests carry an opaque key, not your name or address; the contents themselves may still identify you.

A message addressed to several people of this server is read once, for the first of them who turned this on, and the proposal is shown to each of them who has the link switched on.

You can turn this off at any time in the calendar's settings. Turning it off stops all further sending; it does not recall what was already sent.
NOTICE

# kind 'auto' is the arrival notice; every other kind (propose, research, relate, zone) is the first one
sub notice_body ($kind = 'propose') { return $kind eq 'auto' ? $AUTO : $BODY }
sub notice_sha256 ($kind = 'propose') { return sha256_hex(notice_body($kind)) }
# the tag for one kind of call (propose, research, relate, zone, auto): letters, digits and `:` only
sub tag ($kind = 'propose') { return 'calendar:' . ($kind =~ /^[a-z]{1,20}$/ ? $kind : 'other') . ':' . substr(notice_sha256($kind), 0, 16) }

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { return $self->{dbh} }

sub state ($self, $account_id) {
    return { agreed => 0, current => 0, consent => undef } unless defined $account_id && $account_id =~ /^\d+$/;
    my $row = $self->{dbh}->selectrow_hashref('SELECT consent FROM calendar.ai_consent WHERE account_id = ?', undef, $account_id) // {};
    my $sha = $row->{consent};
    my $current = (defined $sha && $sha eq notice_sha256()) ? 1 : 0;
    return { agreed => $current, current => $current, consent => $sha };
}

sub record ($self, $account_id, $sha) {
    return 0 unless defined $account_id && $account_id =~ /^\d+$/ && defined $sha && $sha eq notice_sha256();
    $self->{dbh}->do(q{INSERT INTO calendar.ai_consent (account_id, consent, agreed_at) VALUES (?, ?, now())
                       ON CONFLICT (account_id) DO UPDATE SET consent = EXCLUDED.consent, agreed_at = now()}, undef, $account_id, $sha);
    return 1;
}

sub withdraw ($self, $account_id) {
    return 0 unless defined $account_id && $account_id =~ /^\d+$/;
    $self->{dbh}->do('DELETE FROM calendar.ai_consent WHERE account_id = ?', undef, $account_id);
    return 1;
}

1;
