package Hearth::AI::Consents;
use v5.36;
use Hearth::Search::AI ();
use Hearth::Calendar::AI::Consent ();
use Hearth::Calendar::MailLinks ();
use Hearth::Contacts::AI::Consent ();
use Hearth::Util ();

# Every agreement an account gives to the realm's AI, in one place (docs/ai.md "Your AI approvals"): what the API's
# ai-consents | ai-consent-agree | ai-consent-withdraw and the account page's "AI approvals" read and change -- the
# apps show it in their Settings. Each use keeps its own record where it always has, written through its own class, so
# the page of the feature and this list never disagree:
#
#   search          Ask on the search page                   search.ai_consent (the tag search:<sha>)    Hearth::Search::AI
#   calendar        Propose from text, Find out more, Ask    calendar.ai_consent                         Hearth::Calendar::AI::Consent
#   calendar-auto   Propose automatically (mail as it comes) calendar.account_settings.auto_consent      Hearth::Calendar::MailLinks
#   contacts        Merge & fix's AI tier, the merged card   contacts.ai_consent                         Hearth::Contacts::AI::Consent
#
# An agreement is to WORDS: agree() takes the sha256 of the notice the person read (list() gives both) and refuses any
# other, so a stale copy cannot agree to words it never showed; a notice changed since asks again (`agreed` false,
# `stale` true). withdraw() stops all further sending (what was sent is not recalled).
#
#   my $k = Hearth::AI::Consents->new(dbh => $dbh, available => $ai_in_suite);
#   $k->list($account_id)                 [ { use, name, what, where, notice, sha, agreed, stale, agreed_at, available } ]
#   $k->agree($account_id, $use, $sha)    the use's item afterwards (dies { status, error }: 400 stale words, 404 no such use, 503)
#   $k->withdraw($account_id, $use)       the item afterwards
#   Hearth::AI::Consents::uses()          the use names, in order

my @USES = (
    { use => 'search', name => 'Ask, in the search', table => 'search.ai_consent',
      what => 'Ask a question in the search box: your question and what the search finds for it go to the AI, which writes the answer.',
      where => 'search' },
    { use => 'calendar', name => 'The calendar\'s AI', table => 'calendar.ai_consent',
      what => 'Propose an event from text you paste, Find out more about it, and Ask with your events: that text, and some of your events, go to the AI when you press the button.',
      where => 'calendar' },
    { use => 'calendar-auto', name => 'Propose events from incoming mail', table => 'calendar.account_settings',
      what => 'Mail that looks like it has an event in it goes to the AI as it arrives, before you click anything; the proposal waits in the calendar\'s Suggestions. Agreeing turns the mail links on too.',
      where => 'calendar' },
    { use => 'contacts', name => 'Merge & fix, in the contacts', table => 'contacts.ai_consent',
      what => 'The AI tier of Merge & fix and "Suggest the merged card": the names, emails, phones, companies and birthdays of your contacts go to the AI when you press the button.',
      where => 'contacts' },
);
my %USE = map { $_->{use} => $_ } @USES;
sub uses () { return map { $_->{use} } @USES }

sub notice ($use) {
    return $use eq 'search' ? Hearth::Search::AI::notice_text() : $use eq 'calendar' ? Hearth::Calendar::AI::Consent::notice_body()
         : $use eq 'calendar-auto' ? Hearth::Calendar::AI::Consent::notice_body('auto') : $use eq 'contacts' ? Hearth::Contacts::AI::Consent::notice_body() : undef;
}
sub sha ($use) {
    return $use eq 'search' ? Hearth::Search::AI::notice_sha256() : $use eq 'calendar' ? Hearth::Calendar::AI::Consent::notice_sha256()
         : $use eq 'calendar-auto' ? Hearth::Calendar::AI::Consent::notice_sha256('auto') : $use eq 'contacts' ? Hearth::Contacts::AI::Consent::notice_sha256() : undef;
}

sub new ($class, %o) { return bless { dbh => $o{dbh}, available => ($o{available} // 1) ? 1 : 0 }, $class }
sub dbh ($self) { return $self->{dbh} }
sub fail ($status, $msg) { die { status => $status, error => $msg } }

sub _table_ok ($self, $use) {
    my $t = $USE{$use}{table};
    my ($ok) = eval { $self->{dbh}->selectrow_array('SELECT to_regclass(?) IS NOT NULL', undef, $t) };
    return $ok ? 1 : 0;
}
# what is recorded for one use: (the words agreed to -- a sha, or search's tag -- and when), or () for none
sub _record ($self, $id, $use) {
    my $sql = $use eq 'calendar-auto'
        ? q{SELECT CASE WHEN auto_propose THEN auto_consent END, to_char(auto_consent_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') FROM calendar.account_settings WHERE account_id = ?}
        : "SELECT consent, to_char(agreed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM $USE{$use}{table} WHERE account_id = ?";
    my ($c, $at) = $self->{dbh}->selectrow_array($sql, undef, $id);
    return defined $c ? ($c, $at) : ();
}
# today's words as the record keeps them: the sha, or for search its tag (search:<sha>)
sub _current ($use) { return $use eq 'search' ? Hearth::Search::AI::consent_tag() : sha($use) }

sub item ($self, $id, $use) {
    my $u = $USE{$use} or fail(404, "no such use of the AI: $use (they are " . join(', ', uses()) . ')');
    my $table = $self->_table_ok($use);
    my ($rec, $at) = $table ? $self->_record($id, $use) : ();
    my $agreed = (defined $rec && $rec eq _current($use)) ? 1 : 0;
    return { use => $use, name => $u->{name}, what => $u->{what}, where => $u->{where}, notice => notice($use), sha => sha($use),
             agreed => $agreed, stale => (defined $rec && !$agreed) ? 1 : 0, agreed_at => ($agreed ? $at : undef),
             available => ($self->{available} && $table) ? 1 : 0 };
}
sub list ($self, $id) { return [ map { $self->item($id, $_) } uses() ] }

sub agree ($self, $id, $use, $sha) {
    $USE{$use} or fail(404, "no such use of the AI: $use (they are " . join(', ', uses()) . ')');
    fail(503, 'This realm has no AI service: there is nothing to agree to.') unless $self->{available};
    fail(404, "The $USE{$use}{where} feature is not set up in this realm: there is nothing to agree to.") unless $self->_table_ok($use);
    fail(400, 'The notice has changed since you read it: read it again (ai-consents) and send its sha.') unless defined $sha && !ref $sha && lc $sha eq sha($use);
    my $dbh = $self->{dbh};
    if ($use eq 'search') { Hearth::Search::AI::Store->new(dbh => $dbh)->agree($id, Hearth::Search::AI::consent_tag()) }
    elsif ($use eq 'calendar') { Hearth::Calendar::AI::Consent->new(dbh => $dbh)->record($id, sha($use)) }
    elsif ($use eq 'contacts') { Hearth::Contacts::AI::Consent->new(dbh => $dbh)->record($id, sha($use)) }
    else { my $m = Hearth::Calendar::MailLinks->new(dbh => $dbh); $m->set_links($id, 1); $m->set_auto($id, sha($use)) }      # as the calendar's settings page: the links on, then the proposals
    return $self->item($id, $use);
}

sub withdraw ($self, $id, $use) {
    $USE{$use} or fail(404, "no such use of the AI: $use (they are " . join(', ', uses()) . ')');
    return $self->item($id, $use) unless $self->_table_ok($use);
    my $dbh = $self->{dbh};
    if ($use eq 'search') { Hearth::Search::AI::Store->new(dbh => $dbh)->withdraw($id) }
    elsif ($use eq 'calendar') { Hearth::Calendar::AI::Consent->new(dbh => $dbh)->withdraw($id) }
    elsif ($use eq 'contacts') { Hearth::Contacts::AI::Consent->new(dbh => $dbh)->withdraw($id) }
    else { Hearth::Calendar::MailLinks->new(dbh => $dbh)->set_auto($id, undef) }       # the mail links stay as they are
    return $self->item($id, $use);
}

# is there an AI service in the realm: the ai feature here, fleet.ai naming its nodes, or a node of the fleet overview running it
sub in_suite ($cfg, $ov = undef) {
    my $f = ref $cfg->{features} eq 'HASH' ? $cfg->{features}{ai} : undef;
    return 1 if ref $f eq 'HASH' && Hearth::Util::bool($f->{enabled});
    my $fl = ref $cfg->{fleet} eq 'HASH' ? $cfg->{fleet}{ai} : undef;
    return 1 if (ref $fl eq 'ARRAY' && @$fl) || (defined $fl && !ref $fl && length $fl);
    return (ref $ov eq 'HASH' && grep { $_ eq 'ai' } @{ $ov->{features} // [] }) ? 1 : 0;
}

1;
