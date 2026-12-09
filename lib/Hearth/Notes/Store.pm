package Hearth::Notes::Store;
use v5.36;
use JSON::PP ();

# The SQL behind the notes app and `hearth notes`. One object per database
# handle; every method is one statement, scoped to one account (a note is only
# ever read or changed by the account that owns it). Rows are hashes with the
# columns of notes.notes; list rows carry a preview instead of the body.

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }

my $COLS = 'note_id, account_id, title, body, pinned, revision, created_at, updated_at, deleted_at';
my $LIST = 'note_id, account_id, title, left(body, 200) AS preview, length(body) AS size, pinned, revision, created_at, updated_at, deleted_at';

# the account's notes, pinned first then newest change first; trash => 1 for
# the trash (newest deletion first); q => words for a search (full text over
# title and body, or a title containing the words as typed)
sub list ($self, $acct, %o) {
    my @where = ('account_id = ?', $o{trash} ? 'deleted_at IS NOT NULL' : 'deleted_at IS NULL');
    my @bind = ($acct);
    if (defined $o{q} && $o{q} =~ /\S/) {
        push @where, "(search @@ websearch_to_tsquery('simple', ?) OR title ILIKE ?)";
        push @bind, $o{q}, '%' . ($o{q} =~ s/([%_\\])/\\$1/gr) . '%';
    }
    my $order = $o{trash} ? 'deleted_at DESC' : 'pinned DESC, updated_at DESC';
    my $limit = int($o{limit} // 500);
    return @{ $self->{dbh}->selectall_arrayref("SELECT $LIST FROM notes.notes WHERE " . join(' AND ', @where) . " ORDER BY $order, note_id DESC LIMIT $limit", { Slice => {} }, @bind) };
}

sub get ($self, $acct, $id) {
    return $self->{dbh}->selectrow_hashref("SELECT $COLS FROM notes.notes WHERE account_id = ? AND note_id = ?", undef, $acct, $id);
}

sub create ($self, $acct, %f) {
    return $self->{dbh}->selectrow_hashref("INSERT INTO notes.notes (account_id, title, body, pinned) VALUES (?, ?, ?, ?) RETURNING $COLS",
                                           undef, $acct, $f{title} // '', $f{body} // '', $f{pinned} ? 1 : 0);
}

# save title and body when the caller's revision is still the current one;
# undef when the note is gone, in the trash, or was saved by someone else first
sub save ($self, $acct, $id, %f) {
    return $self->{dbh}->selectrow_hashref(<<"SQL", undef, $f{title} // '', $f{body} // '', $acct, $id, $f{revision});
UPDATE notes.notes SET title = ?, body = ?, revision = revision + 1, updated_at = now()
 WHERE account_id = ? AND note_id = ? AND deleted_at IS NULL AND revision = ?
RETURNING $COLS
SQL
}

sub set_pinned ($self, $acct, $id, $on) {
    return $self->{dbh}->do('UPDATE notes.notes SET pinned = ? WHERE account_id = ? AND note_id = ? AND deleted_at IS NULL', undef, ($on ? 1 : 0), $acct, $id) + 0;
}
sub trash ($self, $acct, $id) {
    return $self->{dbh}->do('UPDATE notes.notes SET deleted_at = now(), pinned = false WHERE account_id = ? AND note_id = ? AND deleted_at IS NULL', undef, $acct, $id) + 0;
}
sub restore ($self, $acct, $id) {
    return $self->{dbh}->do('UPDATE notes.notes SET deleted_at = NULL, updated_at = now() WHERE account_id = ? AND note_id = ? AND deleted_at IS NOT NULL', undef, $acct, $id) + 0;
}
# gone for good -- only from the trash
sub destroy ($self, $acct, $id) {
    return $self->{dbh}->do('DELETE FROM notes.notes WHERE account_id = ? AND note_id = ? AND deleted_at IS NOT NULL', undef, $acct, $id) + 0;
}
sub empty_trash ($self, $acct) {
    return $self->{dbh}->do('DELETE FROM notes.notes WHERE account_id = ? AND deleted_at IS NOT NULL', undef, $acct) + 0;
}
# everyone's trash older than $days days (the timer)
sub purge ($self, $days) {
    return $self->{dbh}->do(q{DELETE FROM notes.notes WHERE deleted_at < now() - make_interval(days => ?)}, undef, int $days) + 0;
}
sub purgeable ($self, $days) {
    my ($n) = $self->{dbh}->selectrow_array(q{SELECT count(*) FROM notes.notes WHERE deleted_at < now() - make_interval(days => ?)}, undef, int $days);
    return $n + 0;
}

sub count ($self, $acct) {
    my $r = $self->{dbh}->selectrow_hashref(<<'SQL', undef, $acct);
SELECT count(*) FILTER (WHERE deleted_at IS NULL) AS notes, count(*) FILTER (WHERE deleted_at IS NOT NULL) AS trash FROM notes.notes WHERE account_id = ?
SQL
    return { notes => ($r->{notes} // 0) + 0, trash => ($r->{trash} // 0) + 0 };
}
sub count_all ($self) { my ($n) = $self->{dbh}->selectrow_array('SELECT count(*) FROM notes.notes'); return $n + 0 }

# per account: how many notes, how many in the trash, the last change -- no content
sub accounts ($self) {
    return @{ $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }) };
SELECT a.account_id, a.email, count(n.note_id) FILTER (WHERE n.deleted_at IS NULL) AS notes,
       count(n.note_id) FILTER (WHERE n.deleted_at IS NOT NULL) AS trash, max(n.updated_at) AS last_change
  FROM notes.notes n JOIN identity.accounts a USING (account_id)
 GROUP BY a.account_id, a.email ORDER BY lower(a.email)
SQL
}

# a row as the app's JSON and the export's: numbers as numbers, pinned a boolean
sub as_json ($n) {
    return { note_id => $n->{note_id} + 0, title => $n->{title}, pinned => ($n->{pinned} ? JSON::PP::true : JSON::PP::false), revision => $n->{revision} + 0,
             created_at => "$n->{created_at}", updated_at => "$n->{updated_at}", (defined $n->{deleted_at} ? (deleted_at => "$n->{deleted_at}") : ()),
             (exists $n->{preview} ? (preview => $n->{preview}, size => $n->{size} + 0) : (body => $n->{body})) };
}

# every note of the account, trash included, oldest first -- an export
sub all_of ($self, $acct) {
    return @{ $self->{dbh}->selectall_arrayref("SELECT $COLS FROM notes.notes WHERE account_id = ? ORDER BY note_id", { Slice => {} }, $acct) };
}

1;
