package Hearth::Contacts::AI::Consent;
use v5.36;
use Digest::SHA qw(sha256_hex);

# Informed consent for the contacts' AI (the "The AI thinks" tier of Merge & fix and "Suggest the merged card"),
# recorded rather than assumed, the calendar's way (Hearth::Calendar::AI::Consent): the record says WHICH WORDS
# the person agreed to, by hash (contacts.ai_consent, schema/contacts/001). Change a word below and every account
# is asked again with the new wording, which is the point -- fix typos deliberately. The tag every request to the
# AI service carries (X-Hearth-Consent) is built from that hash, so the service's own accounting shows which
# wording a call was made under.
#
#   my $c = Hearth::Contacts::AI::Consent->new(dbh => $dbh);
#   $c->state($account_id)            { agreed => 0|1, current => 0|1, consent => $recorded_or_undef }
#   $c->record($account_id, $sha)     1 when $sha is today's wording (anything else is refused: a stale page cannot
#                                     consent to words it never showed), else 0
#   $c->withdraw($account_id)         the record goes; nothing more is sent (what was sent is not recalled)
#   Hearth::Contacts::AI::Consent::notice_body()     the words
#   Hearth::Contacts::AI::Consent::notice_sha256()   their sha256, hex
#   Hearth::Contacts::AI::Consent::tag('merge')      'contacts:merge:<first 16 hex of the sha>' (kinds: merge, suggest)

my $BODY = <<'NOTICE';
The contacts' AI sends parts of your address book to Anthropic, a third party.

"Ask the AI" on the Merge & fix page sends, for every contact you have, the name, the nickname, the email
addresses, the phone numbers, the company and the birthday, to Anthropic's API, through this server's own AI
service. The model answers with the pairs of contacts it thinks are one person, each with how sure it is and
why, and with its view of the pairs the rules here found already. "Suggest the merged card" sends those same
fields of the two contacts you chose and the model answers with which name, addresses, numbers and company it
would keep. Notes, postal addresses, photos, labels and websites are never sent.

Nothing is sent until you press one of those buttons, and nothing is merged by the AI: every merge happens
when you press Merge, and the suggestion is only shown.

Your personal information is NOT removed first. It is sent as it appears on the cards. We do not tell
Anthropic whose it is: requests carry an opaque key, not your name or address; the contents themselves may
still identify you and the people in your address book.

You can turn this off at any time from the Merge & fix page. Turning it off stops all further sending; it
does not recall what was already sent.
NOTICE

sub notice_body () { return $BODY }
sub notice_sha256 () { return sha256_hex($BODY) }
# the tag for one kind of call (merge: the pairs; suggest: the merged card): letters, digits and `:` only
sub tag ($kind = 'merge') { return 'contacts:' . ($kind =~ /^[a-z]{1,20}$/ ? $kind : 'other') . ':' . substr(notice_sha256(), 0, 16) }

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { return $self->{dbh} }

sub state ($self, $account_id) {
    return { agreed => 0, current => 0, consent => undef } unless defined $account_id && $account_id =~ /^\d+$/;
    my $row = $self->{dbh}->selectrow_hashref('SELECT consent FROM contacts.ai_consent WHERE account_id = ?', undef, $account_id) // {};
    my $sha = $row->{consent};
    my $current = (defined $sha && $sha eq notice_sha256()) ? 1 : 0;
    return { agreed => $current, current => $current, consent => $sha };
}

sub record ($self, $account_id, $sha) {
    return 0 unless defined $account_id && $account_id =~ /^\d+$/ && defined $sha && $sha eq notice_sha256();
    $self->{dbh}->do(q{INSERT INTO contacts.ai_consent (account_id, consent, agreed_at) VALUES (?, ?, now())
                       ON CONFLICT (account_id) DO UPDATE SET consent = EXCLUDED.consent, agreed_at = now()}, undef, $account_id, $sha);
    return 1;
}

sub withdraw ($self, $account_id) {
    return 0 unless defined $account_id && $account_id =~ /^\d+$/;
    $self->{dbh}->do('DELETE FROM contacts.ai_consent WHERE account_id = ?', undef, $account_id);
    return 1;
}

1;
