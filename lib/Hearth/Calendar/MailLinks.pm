package Hearth::Calendar::MailLinks;
use v5.36;
use JSON::PP ();
use Hearth::Util ();

# The SQL behind the calendar's mail links (schema/calendar/002): "Add this to your calendar" in inbound mail
# (docs/calendar.md, "Mail links"). One object per database handle, used by three callers:
#   * the mail feature's milter (Hearth::Mail::BlockLink): which of a message's recipients switched links on, and one
#     row per message (create) -- on nodes that do not run the calendar, so every query is behind tables_ok;
#   * the calendar's web view (Hearth::Calendar::App): a link opened by an account (link_for), the events made from
#     it, the Suggestions, the switches;
#   * the arrival runner (Hearth::Calendar::Runner, `hearth calendar propose-links`): claim / complete / fail, and
#     the daily cap, so two runner processes (a pool of calendar nodes) never take the same row.
# A link is good for ttl days (30 by default, set per row); purge() drops the expired ones, and their proposals.
#
#   my $s = Hearth::Calendar::MailLinks->new(dbh => $dbh);
#   $s->tables_ok                                   the schema is migrated (0 on a node or realm without the calendar)
#   $s->enabled_among(@account_ids)                 the ids that switched mail links on
#   $s->create(accounts => [..], message_id =>, subject =>, sender =>, sent_at =>, excerpt =>, ttl_days =>)   the token
#   $s->link_for($token, $account_id)               the row, or undef: unknown, expired, or not this account's
#   $s->settings($id) / set_links($id, $on) / set_auto($id, $sha or undef)   the switches (auto: the sha of the words agreed to)
#   $s->events_for / record_event / suggestions / dismiss / dismissed_from_sender
#   $s->claim(...) / eligible_accounts / complete / fail / release / reclaim_stale / capped_accounts / purge / counts

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { return $self->{dbh} }
sub _json { return JSON::PP->new->canonical(1)->utf8(0) }
sub _decode ($t) { my $v = defined $t ? eval { _json()->decode($t) } : undef; return $v }

sub tables_ok ($self) {
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('calendar.mail_links') IS NOT NULL AND to_regclass('calendar.account_settings') IS NOT NULL") };
    return $ok ? 1 : 0;
}

# ---- the switches ------------------------------------------------------------------------------
sub enabled_among ($self, @ids) {
    @ids = grep { defined $_ && /^\d+$/ } @ids or return ();
    my $in = join ',', map { $_ + 0 } @ids;
    my $rows = $self->{dbh}->selectcol_arrayref("SELECT account_id FROM calendar.account_settings WHERE mail_links_enabled AND account_id IN ($in)") // [];
    return map { $_ + 0 } @$rows;
}
sub settings ($self, $id) {
    my $r = $self->{dbh}->selectrow_hashref('SELECT mail_links_enabled, auto_propose, auto_consent, auto_consent_at::text AS auto_consent_at FROM calendar.account_settings WHERE account_id = ?', undef, $id) // {};
    return { mail_links_enabled => ($r->{mail_links_enabled} ? 1 : 0), auto_propose => ($r->{auto_propose} ? 1 : 0), auto_consent => $r->{auto_consent}, auto_consent_at => $r->{auto_consent_at} };
}
# the links switch, on its own: the auto-propose fields stay as they are
sub set_links ($self, $id, $on) {
    $self->{dbh}->do('INSERT INTO calendar.account_settings (account_id, mail_links_enabled) VALUES (?, ?::int::boolean) ON CONFLICT (account_id) DO UPDATE SET mail_links_enabled = EXCLUDED.mail_links_enabled, updated_at = now()', undef, $id, $on ? 1 : 0);
    return 1;
}
# arrival proposals: on under the words with this sha (the time of the agreement is kept while the words stay the same), or off
# (undef: the agreement is forgotten, so turning it on again shows the notice again)
sub set_auto ($self, $id, $sha) {
    if (defined $sha) {
        $self->{dbh}->do(<<'SQL', undef, $id, $sha);
INSERT INTO calendar.account_settings (account_id, auto_propose, auto_consent, auto_consent_at) VALUES (?, true, ?, now())
ON CONFLICT (account_id) DO UPDATE SET auto_consent_at = CASE WHEN calendar.account_settings.auto_propose AND calendar.account_settings.auto_consent IS NOT DISTINCT FROM EXCLUDED.auto_consent THEN calendar.account_settings.auto_consent_at ELSE now() END,
    auto_propose = true, auto_consent = EXCLUDED.auto_consent, updated_at = now()
SQL
    }
    else { $self->{dbh}->do('UPDATE calendar.account_settings SET auto_propose = false, auto_consent = NULL, auto_consent_at = NULL, updated_at = now() WHERE account_id = ?', undef, $id) }
    return 1;
}

# ---- the links ---------------------------------------------------------------------------------------
# a new link; the token is 32 random bytes as 64 hex characters (the row is the authority, the token is no credential)
sub create ($self, %o) {
    my $token = Hearth::Util::random_token(64, 'hex');
    my $d = $o{ttl_days} // 30;
    my $days = $d =~ /^\d+$/ && $d > 0 ? $d + 0 : 30;
    $self->{dbh}->do(<<'SQL', undef, $token, _json()->encode([ map { $_ + 0 } @{ $o{accounts} } ]), @o{qw(message_id subject sender sent_at)}, $o{excerpt} // '', $days);
INSERT INTO calendar.mail_links (token, accounts, message_id, subject, sender, sent_at, excerpt, expires_at)
VALUES (?, ?::jsonb, ?, ?, ?, ?, ?, now() + make_interval(days => ?))
SQL
    return $token;
}
my $COLS = 'token, accounts::text AS accounts, message_id, subject, sender, sent_at, excerpt, created_at::text AS created_at, expires_at::text AS expires_at, proposal::text AS proposal, facts::text AS facts, proposed_at::text AS proposed_at, job_state, job_attempts';
sub _row ($r) {
    return undef unless $r;
    $r->{accounts} = _decode($r->{accounts}) // [];
    for my $k (qw(proposal facts)) { $r->{$k} = defined $r->{$k} ? _decode($r->{$k}) : undef }
    return $r;
}
sub link_for ($self, $token, $id) {
    return undef unless defined $token && $token =~ /^[0-9a-f]{64}$/ && defined $id && $id =~ /^\d+$/;
    return _row($self->{dbh}->selectrow_hashref("SELECT $COLS FROM calendar.mail_links WHERE token = ? AND expires_at > now() AND accounts @> ?::jsonb", undef, $token, "[$id]"));
}

# ---- what an account made from a link, and what it dismissed -------------------------------------------
sub events_for ($self, $token, $id) {
    return $self->{dbh}->selectall_arrayref('SELECT cal_slug, file, uid FROM calendar.mail_link_events WHERE token = ? AND account_id = ? ORDER BY created_at', { Slice => {} }, $token, $id) // [];
}
sub record_event ($self, $token, $id, $slug, $file, $uid) {
    $self->{dbh}->do('INSERT INTO calendar.mail_link_events (token, account_id, cal_slug, file, uid) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING', undef, $token, $id, $slug, $file, $uid);
    return 1;
}
sub dismiss ($self, $token, $id, $sender) {
    $self->{dbh}->do('INSERT INTO calendar.mail_link_dismissals (token, account_id, sender) VALUES (?, ?, ?) ON CONFLICT DO NOTHING', undef, $token, $id, $sender // '');
    return 1;
}
# how many suggestions from this sender the account dismissed in the last 60 days
sub dismissed_from_sender ($self, $id, $sender) {
    return 0 unless defined $sender && length $sender;
    my ($n) = $self->{dbh}->selectrow_array(q{SELECT count(*) FROM calendar.mail_link_dismissals WHERE account_id = ? AND sender = ? AND dismissed_at > now() - interval '60 days'}, undef, $id, $sender);
    return ($n // 0) + 0;
}
# the proposals waiting for this account: a proposal that says event, not made into an event by this account, not dismissed by it; newest 50
my $SUGGESTED = <<'SQL';
 WHERE m.accounts @> ?::jsonb AND m.expires_at > now() AND m.proposal IS NOT NULL AND coalesce(m.proposal->>'event', 'true') <> 'false'
   AND NOT EXISTS (SELECT 1 FROM calendar.mail_link_events e WHERE e.token = m.token AND e.account_id = ?)
   AND NOT EXISTS (SELECT 1 FROM calendar.mail_link_dismissals d WHERE d.token = m.token AND d.account_id = ?)
SQL
sub suggestions ($self, $id) {
    my $rows = $self->{dbh}->selectall_arrayref("SELECT $COLS FROM calendar.mail_links m $SUGGESTED ORDER BY m.created_at DESC LIMIT 50", { Slice => {} }, "[$id]", $id, $id) // [];
    return [ map { _row($_) } @$rows ];
}
sub suggestion_count ($self, $id) {
    my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM calendar.mail_links m $SUGGESTED", undef, "[$id]", $id, $id);
    return ($n // 0) > 50 ? 50 : ($n // 0) + 0;
}

# ---- the arrival runner -------------------------------------------------------------------------------
# the accounts that already used their share of the day (the cap counts proposals made for them in the last 24 hours)
sub capped_accounts ($self, $cap) {
    return () unless $cap && $cap > 0;
    my $rows = $self->{dbh}->selectcol_arrayref(q{SELECT (proposal->>'for')::bigint FROM calendar.mail_links WHERE proposed_at > now() - interval '24 hours' AND proposal->>'for' IS NOT NULL GROUP BY 1 HAVING count(*) >= ?}, undef, $cap + 0) // [];
    return map { $_ + 0 } grep { defined } @$rows;
}
sub _eligible_sql { return <<'SQL' }
s.mail_links_enabled AND s.auto_propose AND s.auto_consent = ? AND m.created_at >= s.auto_consent_at AND s.account_id <> ALL (?::bigint[])
SQL
sub _pg_array (@ids) { return '{' . join(',', map { $_ + 0 } @ids) . '}' }
# running longer than 10 minutes: the process died; freed for another try, or failed once it had its three
sub reclaim_stale ($self) {
    my $n = $self->{dbh}->do(q{UPDATE calendar.mail_links SET job_state = CASE WHEN job_attempts >= 3 THEN 'failed' ELSE NULL END, job_error = coalesce(job_error, 'the runner stopped before it finished')
                               WHERE job_state = 'running' AND job_claimed_at < now() - interval '10 minutes'});
    return $n eq '0E0' ? 0 : $n + 0;
}
# Take up to $limit links nobody has proposed for: no proposal, not running, no event made, unexpired, under two days old, and
# some account on it has links and auto-propose on with the CURRENT arrival consent and the mail came after it. FOR UPDATE
# SKIP LOCKED: another runner's rows are passed over. Returns the rows (job_state is 'running' now).
sub claim ($self, %o) {
    my $limit = $o{limit} // 10;
    my @bind = ($o{consent}, _pg_array(@{ $o{exclude} // [] }), $limit + 0);
    my $rows = $self->{dbh}->selectall_arrayref(<<"SQL", { Slice => {} }, @bind) // [];
WITH c AS (
    SELECT m.token FROM calendar.mail_links m
     WHERE m.proposal IS NULL AND m.job_state IS NULL AND m.expires_at > now() AND m.created_at > now() - interval '2 days'
       AND NOT EXISTS (SELECT 1 FROM calendar.mail_link_events e WHERE e.token = m.token)
       AND EXISTS (SELECT 1 FROM calendar.account_settings s WHERE m.accounts @> to_jsonb(ARRAY[s.account_id]) AND @{[ _eligible_sql() ]})
     ORDER BY m.created_at LIMIT ? FOR UPDATE OF m SKIP LOCKED)
UPDATE calendar.mail_links l SET job_state = 'running', job_claimed_at = now(), job_attempts = l.job_attempts + 1
  FROM c WHERE l.token = c.token
RETURNING l.token, l.accounts::text AS accounts, l.message_id, l.subject, l.sender, l.sent_at, l.excerpt, l.created_at::text AS created_at, l.job_attempts
SQL
    return [ map { $_->{accounts} = _decode($_->{accounts}) // []; $_ } @$rows ];
}
# the accounts on a claimed link the arrival applies to, lowest id first (the first one's zone and cap are used)
sub eligible_accounts ($self, $token, %o) {
    my $rows = $self->{dbh}->selectcol_arrayref(<<"SQL", undef, $token, $o{consent}, _pg_array(@{ $o{exclude} // [] })) // [];
SELECT s.account_id FROM calendar.mail_links m JOIN calendar.account_settings s ON m.accounts @> to_jsonb(ARRAY[s.account_id])
 WHERE m.token = ? AND @{[ _eligible_sql() ]} ORDER BY s.account_id
SQL
    return map { $_ + 0 } @$rows;
}
sub complete ($self, $token, $proposal) {
    $self->{dbh}->do(q{UPDATE calendar.mail_links SET proposal = ?::jsonb, proposed_at = now(), job_state = 'done', job_error = NULL WHERE token = ?}, undef, _json()->encode($proposal), $token);
    return 1;
}
# the gate said no: nothing is sent, and the row is not looked at again
sub skip ($self, $token, $why) {
    $self->{dbh}->do(q{UPDATE calendar.mail_links SET job_state = 'skipped', job_error = ? WHERE token = ?}, undef, substr($why // '', 0, 300), $token);
    return 1;
}
# a failure: freed for the next run, or failed for good at the third attempt
sub fail ($self, $token, $error) {
    $self->{dbh}->do(q{UPDATE calendar.mail_links SET job_state = CASE WHEN job_attempts >= 3 THEN 'failed' ELSE NULL END, job_error = ? WHERE token = ?}, undef, substr($error // '', 0, 300), $token);
    return 1;
}
# not the row's fault (a budget used up, no eligible account left): freed, and the attempt not counted
sub release ($self, $token, $note = undef) {
    $self->{dbh}->do(q{UPDATE calendar.mail_links SET job_state = NULL, job_attempts = greatest(job_attempts - 1, 0), job_error = ? WHERE token = ? AND job_state = 'running'}, undef, $note, $token);
    return 1;
}

# ---- the housekeeping ------------------------------------------------------------------------------
sub purge ($self) {
    my $n = $self->{dbh}->do('DELETE FROM calendar.mail_links WHERE expires_at < now()');
    $self->{dbh}->do(q{DELETE FROM calendar.mail_link_dismissals WHERE dismissed_at < now() - interval '60 days'});
    $self->{dbh}->do('DELETE FROM calendar.mail_link_events WHERE created_at < now() - interval \'90 days\'');
    return $n eq '0E0' ? 0 : $n + 0;
}
# job_state -> how many unexpired links ('waiting' for NULL), for the metrics and the doctor
sub counts ($self) {
    my $rows = $self->{dbh}->selectall_arrayref(q{SELECT coalesce(job_state, CASE WHEN proposal IS NULL THEN 'waiting' ELSE 'done' END) AS st, count(*) AS n FROM calendar.mail_links WHERE expires_at > now() GROUP BY 1}, { Slice => {} }) // [];
    return { map { $_->{st} => $_->{n} + 0 } @$rows };
}
# links whose last try failed in the last day, newest reason first, for the doctor
sub failures ($self) {
    my ($n, $why) = $self->{dbh}->selectrow_array(q{SELECT count(*), max(job_error) FROM calendar.mail_links WHERE job_state = 'failed' AND created_at > now() - interval '1 day'});
    return ($n // 0, $why);
}

1;
