package Hearth::Calendar::Invites;
use v5.36;

# The SQL behind invitations (schema/calendar/004_invites.sql; docs/calendar.md "Guests and invitations"). Three callers:
#   * the calendar's web view (Hearth::Calendar::App): an event with guests saved -> sent() records it; deleted -> gone();
#     a guest of the suite -> deliver() puts the invitation in that account's inbox; the inbox's list and answers;
#   * the reply runner (Hearth::Calendar::Replies, `hearth calendar invite-replies`): the organizers with open events, the
#     cursor in each one's INBOX, the event a REPLY names;
#   * the doctor (counts).
# Every query is behind tables_ok where a caller may meet a database the schema is not migrated on.
#
#   my $s = Hearth::Calendar::Invites->new(dbh => $dbh);
#   $s->tables_ok
#   $s->sent($account_id, uid => ..., cal_slug =>, file =>, sequence =>, summary =>, guests => N, ends_at => epoch|undef)
#   $s->moved($account_id, $uid, $cal_slug, $file)   $s->gone($account_id, $uid)   $s->event($account_id, $uid)
#   $s->open_organizers(days => 7)                  [ { account_id, email } ]: an event with guests not ended `days` ago
#   $s->cursor($account_id)  $s->set_cursor($account_id, $uidvalidity, $last_uid)
#   $s->resolve($address)                            { account_id, email } of the suite account mail to it reaches, or undef
#   $s->deliver(account_id =>, address =>, organizer_id =>, organizer =>, uid =>, sequence =>, ics =>, summary =>, starts_at =>, method =>)
#   $s->inbox($account_id, all => 0|1)  $s->inbox_item($account_id, $invite_id)  $s->inbox_by_uid($account_id, $uid)
#   $s->answered($account_id, $invite_id, $state, cal_slug =>, file =>)   $s->inbox_count($account_id)

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { return $self->{dbh} }
sub tables_ok ($self) {
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('calendar.invites') IS NOT NULL AND to_regclass('calendar.inbox') IS NOT NULL AND to_regclass('calendar.reply_cursor') IS NOT NULL") };
    return $ok ? 1 : 0;
}

# ---- the organizer's side ------------------------------------------------------------------------------------------
sub sent ($self, $id, %e) {
    $self->{dbh}->do(<<'SQL', undef, $id, $e{uid}, $e{cal_slug}, $e{file}, $e{sequence} // 0, $e{summary}, $e{guests} // 0, $e{ends_at});
INSERT INTO calendar.invites (account_id, uid, cal_slug, file, sequence, summary, guests, ends_at, sent_at)
VALUES (?, ?, ?, ?, ?, ?, ?, to_timestamp(?::float8), now())
ON CONFLICT (account_id, uid) DO UPDATE SET cal_slug = EXCLUDED.cal_slug, file = EXCLUDED.file, sequence = GREATEST(calendar.invites.sequence, EXCLUDED.sequence),
    summary = EXCLUDED.summary, guests = EXCLUDED.guests, ends_at = EXCLUDED.ends_at, sent_at = now()
SQL
    return 1;
}
sub moved ($self, $id, $uid, $slug, $file) { return $self->{dbh}->do('UPDATE calendar.invites SET cal_slug = ?, file = ? WHERE account_id = ? AND uid = ?', undef, $slug, $file, $id, $uid) + 0 }
sub gone ($self, $id, $uid) { return $self->{dbh}->do('DELETE FROM calendar.invites WHERE account_id = ? AND uid = ?', undef, $id, $uid) + 0 }
sub event ($self, $id, $uid) {
    return $self->{dbh}->selectrow_hashref('SELECT account_id, uid, cal_slug, file, sequence, summary, guests, extract(epoch FROM ends_at)::bigint AS ends_at FROM calendar.invites WHERE account_id = ? AND uid = ?', undef, $id, $uid);
}
sub open_organizers ($self, %o) {
    my $days = ($o{days} // 7) =~ /^\d+$/ ? ($o{days} // 7) : 7;
    return $self->{dbh}->selectall_arrayref(<<"SQL", { Slice => {} });
SELECT a.account_id, a.email FROM identity.accounts a
 WHERE a.status = 'active' AND EXISTS (SELECT 1 FROM calendar.invites i WHERE i.account_id = a.account_id AND i.guests > 0
                                        AND (i.ends_at IS NULL OR i.ends_at > now() - interval '$days days'))
 ORDER BY a.account_id
SQL
}
sub cursor ($self, $id) { return $self->{dbh}->selectrow_hashref('SELECT uidvalidity, last_uid FROM calendar.reply_cursor WHERE account_id = ?', undef, $id) }
sub set_cursor ($self, $id, $validity, $last) {
    $self->{dbh}->do('INSERT INTO calendar.reply_cursor (account_id, uidvalidity, last_uid, checked_at) VALUES (?, ?, ?, now()) ON CONFLICT (account_id) DO UPDATE SET uidvalidity = EXCLUDED.uidvalidity, last_uid = EXCLUDED.last_uid, checked_at = now()',
                     undef, $id, $validity, $last);
    return 1;
}

# ---- who an address is ---------------------------------------------------------------------------------------------
# the account mail to the address reaches, as Postfix delivers it (Hearth::Mail::BlockLink::resolve_any's order: an enabled
# alias, an account's own address, a catch-all, an account's own domain); active accounts only
sub resolve ($self, $address) {
    my $addr = lc($address // '');
    return undef unless $addr =~ /^[^\s@]+@([^\s@]+)$/;
    my $domain = $1;
    my $dbh = $self->{dbh};
    for my $q (["SELECT a.account_id, a.email FROM identity.aliases l JOIN identity.accounts a USING (account_id) WHERE lower(l.address) = ? AND l.enabled AND a.status = 'active'", $addr],
               ["SELECT account_id, email FROM identity.accounts WHERE lower(email) = ? AND status = 'active'", $addr],
               ["SELECT a.account_id, a.email FROM identity.aliases l JOIN identity.accounts a USING (account_id) WHERE lower(l.address) = ? AND l.enabled AND a.status = 'active'", "\@$domain"],
               ["SELECT account_id, email FROM identity.accounts WHERE replace(lower(email), '\@', '.') = ? AND status = 'active'", $domain]) {
        my $r = $dbh->selectrow_hashref($q->[0], undef, $q->[1]);
        return { account_id => $r->{account_id} + 0, email => lc $r->{email} } if $r;
    }
    return undef;
}

# ---- the guest's side: the inbox -----------------------------------------------------------------------------------
# a REQUEST makes or refreshes the row (an answer given stays: a changed time is shown with it); a CANCEL marks it cancelled.
# An older SEQUENCE than the row's changes nothing. The row as it is now, or undef when nothing changed.
sub deliver ($self, %r) {
    my $dbh = $self->{dbh};
    my $have = $self->inbox_by_uid($r{account_id}, $r{uid});
    return undef if $have && $have->{sequence} > ($r{sequence} // 0);
    if (($r{method} // 'REQUEST') eq 'CANCEL') {
        return undef unless $have;
        $dbh->do("UPDATE calendar.inbox SET state = 'cancelled', sequence = ?, received_at = now() WHERE invite_id = ?", undef, $r{sequence} // 0, $have->{invite_id});
        return $self->inbox_item($r{account_id}, $have->{invite_id});
    }
    $dbh->do(<<'SQL', undef, @r{qw(account_id address organizer_id organizer uid)}, $r{sequence} // 0, @r{qw(ics summary starts_at)});
INSERT INTO calendar.inbox (account_id, address, organizer_id, organizer, uid, sequence, ics, summary, starts_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, to_timestamp(?::float8))
ON CONFLICT (account_id, uid) DO UPDATE SET address = EXCLUDED.address, organizer_id = EXCLUDED.organizer_id, organizer = EXCLUDED.organizer, sequence = EXCLUDED.sequence,
    ics = EXCLUDED.ics, summary = EXCLUDED.summary, starts_at = EXCLUDED.starts_at, received_at = now(),
    state = CASE WHEN calendar.inbox.state = 'cancelled' THEN 'new' ELSE calendar.inbox.state END
SQL
    my $row = $self->inbox_by_uid($r{account_id}, $r{uid});
    return $row;
}
my $COLS = "invite_id, account_id, address, organizer_id, organizer, uid, sequence, ics, summary, extract(epoch FROM starts_at)::bigint AS starts_at, state, cal_slug, file,
            extract(epoch FROM received_at)::bigint AS received_at, extract(epoch FROM answered_at)::bigint AS answered_at";
sub inbox ($self, $id, %o) {
    my $where = $o{all} ? '' : "AND state <> 'cancelled' AND (starts_at IS NULL OR starts_at > now() - interval '1 day' OR state = 'new')";
    return $self->{dbh}->selectall_arrayref("SELECT $COLS FROM calendar.inbox WHERE account_id = ? $where ORDER BY (state = 'new') DESC, starts_at NULLS LAST, invite_id LIMIT 200", { Slice => {} }, $id);
}
sub inbox_count ($self, $id) {
    my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM calendar.inbox WHERE account_id = ? AND state = 'new' AND (starts_at IS NULL OR starts_at > now() - interval '1 day')", undef, $id);
    return $n + 0;
}
sub inbox_item ($self, $id, $iid) { return $self->{dbh}->selectrow_hashref("SELECT $COLS FROM calendar.inbox WHERE account_id = ? AND invite_id = ?", undef, $id, $iid) }
sub inbox_by_uid ($self, $id, $uid) { return $self->{dbh}->selectrow_hashref("SELECT $COLS FROM calendar.inbox WHERE account_id = ? AND uid = ?", undef, $id, $uid) }
sub answered ($self, $id, $iid, $state, %o) {
    return $self->{dbh}->do('UPDATE calendar.inbox SET state = ?, cal_slug = ?, file = ?, answered_at = now() WHERE account_id = ? AND invite_id = ?', undef, $state, $o{cal_slug}, $o{file}, $id, $iid) + 0;
}

1;
