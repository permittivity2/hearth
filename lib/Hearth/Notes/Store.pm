package Hearth::Notes::Store;
use v5.36;
use JSON::PP ();

# The SQL behind the notes app and `hearth notes`. One object per database
# handle; every method is one statement, scoped to one account (a note is only
# ever read or changed by the account that owns it). Rows are hashes with the
# columns of notes.notes; list rows carry a preview instead of the body. The
# one exception to the scope is shared(): a public share link, looked up by its
# token alone.

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }

my $COLS = 'note_id, account_id, title, body, notebook, pinned, revision, created_at, updated_at, deleted_at';
my $LIST = 'note_id, account_id, title, left(body, 200) AS preview, length(body) AS size, notebook, pinned, revision, created_at, updated_at, deleted_at';

# the account's notes, pinned first then newest change first; trash => 1 for
# the trash (newest deletion first); q => words for a search (full text over
# title and body, or a title containing the words as typed); notebook => name
# for one notebook; pinned => 1 for the pinned ones
sub list ($self, $acct, %o) {
    my @where = ('account_id = ?', $o{trash} ? 'deleted_at IS NOT NULL' : 'deleted_at IS NULL');
    my @bind = ($acct);
    if (defined $o{q} && $o{q} =~ /\S/) {
        push @where, "(search @@ websearch_to_tsquery('simple', ?) OR title ILIKE ?)";
        push @bind, $o{q}, '%' . ($o{q} =~ s/([%_\\])/\\$1/gr) . '%';
    }
    if (defined $o{notebook} && length $o{notebook}) { push @where, 'notebook = ?'; push @bind, $o{notebook} }
    push @where, 'pinned' if $o{pinned};
    my $order = $o{trash} ? 'deleted_at DESC' : 'pinned DESC, updated_at DESC';
    my $limit = int($o{limit} // 500);
    return @{ $self->{dbh}->selectall_arrayref("SELECT $LIST FROM notes.notes WHERE " . join(' AND ', @where) . " ORDER BY $order, note_id DESC LIMIT $limit", { Slice => {} }, @bind) };
}

sub get ($self, $acct, $id) {
    return $self->{dbh}->selectrow_hashref("SELECT $COLS FROM notes.notes WHERE account_id = ? AND note_id = ?", undef, $acct, $id);
}

sub create ($self, $acct, %f) {
    return $self->{dbh}->selectrow_hashref("INSERT INTO notes.notes (account_id, title, body, notebook, pinned) VALUES (?, ?, ?, ?, ?) RETURNING $COLS",
                                           undef, $acct, $f{title} // '', $f{body} // '', _nb($f{notebook}), $f{pinned} ? 1 : 0);
}
sub _nb ($n) { return defined $n && length $n ? $n : undef }     # no notebook is NULL, never ''

# an import: a note with the stamps it had on the system it comes from (undef: now; no
# updated_at: created_at). The app's own notes take the schema's defaults through create().
sub create_at ($self, $acct, %f) {
    return $self->{dbh}->selectrow_hashref(<<"SQL", undef, $acct, $f{title} // '', $f{body} // '', _nb($f{notebook}), $f{pinned} ? 1 : 0, $f{created_at}, $f{updated_at}, $f{created_at});
INSERT INTO notes.notes (account_id, title, body, notebook, pinned, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, coalesce(?::timestamptz, now()), coalesce(?::timestamptz, ?::timestamptz, now()))
RETURNING $COLS
SQL
}
# the id of a note of the account with this very title and body (the trash included), or
# undef -- what an import checks before adding, so running it twice adds nothing
sub find_same ($self, $acct, $title, $body) {
    my ($id) = $self->{dbh}->selectrow_array('SELECT note_id FROM notes.notes WHERE account_id = ? AND title = ? AND body = ? ORDER BY note_id LIMIT 1', undef, $acct, $title // '', $body // '');
    return $id;
}

# save title, body and notebook when the caller's revision is still the current one;
# undef when the note is gone, in the trash, or was saved by someone else first
sub save ($self, $acct, $id, %f) {
    return $self->{dbh}->selectrow_hashref(<<"SQL", undef, $f{title} // '', $f{body} // '', _nb($f{notebook}), $acct, $id, $f{revision});
UPDATE notes.notes SET title = ?, body = ?, notebook = ?, revision = revision + 1, updated_at = now()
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
SELECT count(*) FILTER (WHERE deleted_at IS NULL) AS notes, count(*) FILTER (WHERE deleted_at IS NOT NULL) AS trash,
       count(*) FILTER (WHERE deleted_at IS NULL AND pinned) AS pinned FROM notes.notes WHERE account_id = ?
SQL
    return { notes => ($r->{notes} // 0) + 0, trash => ($r->{trash} // 0) + 0, pinned => ($r->{pinned} // 0) + 0 };
}
sub count_all ($self) { my ($n) = $self->{dbh}->selectrow_array('SELECT count(*) FROM notes.notes'); return $n + 0 }

# ---- notebooks: a name on the note, nothing more ----------------------------------------------

# the account's notebooks with how many notes each holds (the trash not counted), by name
sub notebooks ($self, $acct) {
    return @{ $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }, $acct) };
SELECT notebook, count(*) AS notes FROM notes.notes WHERE account_id = ? AND deleted_at IS NULL AND notebook IS NOT NULL
 GROUP BY notebook ORDER BY lower(notebook), notebook
SQL
}
# every note of the notebook (the trash too) moves to the new name; '' takes them out of any notebook
sub rename_notebook ($self, $acct, $from, $to) {
    return $self->{dbh}->do('UPDATE notes.notes SET notebook = ? WHERE account_id = ? AND notebook = ?', undef, _nb($to), $acct, $from) + 0;
}

# ---- share links ------------------------------------------------------------------------------

my @ALPHABET = ('a' .. 'z', 'A' .. 'Z', 0 .. 9, '-', '_');     # 64: a byte maps to one character without bias
sub new_token ($n = 24) {
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $ALPHABET[ ord($_) % 64 ] } split //, $bytes;
}

my $SHARE_COLS = 'token, account_id, note_id, created_at, expires_at';
my $SHARE = join ', ', map { "s.$_" } split /, /, $SHARE_COLS;
# share one note by a fresh link, replacing any link it had; days 0 (or undef): no expiry
sub share ($self, $acct, $id, $days = 0) {
    my $note = $self->get($acct, $id);
    return undef unless $note && !$note->{deleted_at};
    $self->{dbh}->do('DELETE FROM notes.shares WHERE account_id = ? AND note_id = ?', undef, $acct, $id);
    $days = int($days // 0);
    return $self->{dbh}->selectrow_hashref(<<"SQL", undef, new_token(), $acct, $id, $days, $days);
INSERT INTO notes.shares (token, account_id, note_id, expires_at) VALUES (?, ?, ?, CASE WHEN ?::int > 0 THEN now() + make_interval(days => ?::int) ELSE NULL END)
RETURNING $SHARE_COLS
SQL
}
# the note's current link, if any (expired ones included: the owner sees it as expired)
sub share_of ($self, $acct, $id) {
    return $self->{dbh}->selectrow_hashref("SELECT $SHARE, (s.expires_at IS NOT NULL AND s.expires_at <= now()) AS expired FROM notes.shares s WHERE s.account_id = ? AND s.note_id = ?", undef, $acct, $id);
}
sub unshare_note ($self, $acct, $id) {
    return $self->{dbh}->do('DELETE FROM notes.shares WHERE account_id = ? AND note_id = ?', undef, $acct, $id) + 0;
}
# the public side: the note behind a live token -- title, body, updated_at and nothing about
# the owner; undef when the token is unknown, expired, or the note is in the trash
sub shared ($self, $token) {
    return undef unless defined $token && $token =~ /^[A-Za-z0-9_-]{16,128}$/;
    return $self->{dbh}->selectrow_hashref(<<'SQL', undef, $token);
SELECT n.note_id, n.title, n.body, n.updated_at, s.expires_at
  FROM notes.shares s JOIN notes.notes n USING (note_id)
 WHERE s.token = ? AND (s.expires_at IS NULL OR s.expires_at > now()) AND n.deleted_at IS NULL
SQL
}
# for the operator: every link (or one account's), whose and to which note, its state -- never the content
sub shares ($self, %o) {
    my ($where, @bind) = ('', ());
    if (defined $o{account_id}) { $where = 'WHERE s.account_id = ?'; @bind = ($o{account_id}) }
    return @{ $self->{dbh}->selectall_arrayref(<<"SQL", { Slice => {} }, @bind) };
SELECT $SHARE, a.email,
       CASE WHEN n.deleted_at IS NOT NULL THEN 'trashed' WHEN s.expires_at IS NOT NULL AND s.expires_at <= now() THEN 'expired' ELSE 'live' END AS state
  FROM notes.shares s JOIN identity.accounts a USING (account_id) JOIN notes.notes n USING (note_id)
 $where ORDER BY s.created_at, s.token
SQL
}
sub unshare ($self, $token) {
    return $self->{dbh}->do('DELETE FROM notes.shares WHERE token = ?', undef, $token) + 0;
}

# per account: how many notes, how many in the trash, how many notebooks, the last change -- no content
sub accounts ($self) {
    return @{ $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }) };
SELECT a.account_id, a.email, count(n.note_id) FILTER (WHERE n.deleted_at IS NULL) AS notes,
       count(n.note_id) FILTER (WHERE n.deleted_at IS NOT NULL) AS trash,
       count(DISTINCT n.notebook) FILTER (WHERE n.deleted_at IS NULL) AS notebooks, max(n.updated_at) AS last_change
  FROM notes.notes n JOIN identity.accounts a USING (account_id)
 GROUP BY a.account_id, a.email ORDER BY lower(a.email)
SQL
}

# a row as the app's JSON and the export's: numbers as numbers, pinned a boolean, notebook null when none
sub as_json ($n) {
    return { note_id => $n->{note_id} + 0, title => $n->{title}, notebook => _nb($n->{notebook}), pinned => ($n->{pinned} ? JSON::PP::true : JSON::PP::false), revision => $n->{revision} + 0,
             created_at => "$n->{created_at}", updated_at => "$n->{updated_at}", (defined $n->{deleted_at} ? (deleted_at => "$n->{deleted_at}") : ()),
             (exists $n->{preview} ? (preview => $n->{preview}, size => $n->{size} + 0) : (body => $n->{body})) };
}

# every note of the account, trash included, oldest first -- an export
sub all_of ($self, $acct) {
    return @{ $self->{dbh}->selectall_arrayref("SELECT $COLS FROM notes.notes WHERE account_id = ? ORDER BY note_id", { Slice => {} }, $acct) };
}

1;
