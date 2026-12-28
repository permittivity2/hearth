package Hearth::Notes::Store;
use v5.36;
use JSON::PP ();
use Hearth::Util ();

# The SQL behind the notes app and `hearth notes`. One object per database
# handle; every method is one statement (a save is one transaction), scoped to
# one account (a note is only ever read or changed by the account that owns
# it). Rows are hashes with the columns of notes.notes; list rows carry a
# preview instead of the body. The one exception to the scope is shared(): a
# public share link, looked up by its token alone.

sub new ($class, %o) { return bless { dbh => $o{dbh}, versions_kept => $o{versions_kept} // 20 }, $class }
sub dbh ($self) { $self->{dbh} }

my $COLS = 'note_id, account_id, title, body, format, notebook, folder, pinned, revision, created_at, updated_at, deleted_at';
my $LIST = 'note_id, account_id, title, left(body, 200) AS preview, length(body) AS size, format, notebook, folder, pinned, revision, created_at, updated_at, deleted_at';

sub _like ($s) { return $s =~ s/([%_\\])/\\$1/gr }

# the account's notes, pinned first then newest change first; trash => 1 for
# the trash (newest deletion first); q => words for a search (full text over
# title and body, or a title containing the words as typed); notebook => name
# for one notebook, folder => path for one folder of it and what is under it;
# pinned => 1 for the pinned ones
sub list ($self, $acct, %o) {
    my @where = ('account_id = ?', $o{trash} ? 'deleted_at IS NOT NULL' : 'deleted_at IS NULL');
    my @bind = ($acct);
    if (defined $o{q} && $o{q} =~ /\S/) {
        push @where, "(search @@ websearch_to_tsquery('simple', ?) OR title ILIKE ?)";
        push @bind, $o{q}, '%' . _like($o{q}) . '%';
    }
    if (defined $o{notebook} && length $o{notebook}) {
        push @where, 'notebook = ?'; push @bind, $o{notebook};
        if (defined $o{folder} && length $o{folder}) { push @where, '(folder = ? OR folder LIKE ?)'; push @bind, $o{folder}, _like($o{folder}) . '/%' }
    }
    push @where, 'pinned' if $o{pinned};
    my $order = $o{trash} ? 'deleted_at DESC' : 'pinned DESC, updated_at DESC';
    my $limit = int($o{limit} // 500);
    return @{ $self->{dbh}->selectall_arrayref("SELECT $LIST FROM notes.notes WHERE " . join(' AND ', @where) . " ORDER BY $order, note_id DESC LIMIT $limit", { Slice => {} }, @bind) };
}

sub get ($self, $acct, $id) {
    return $self->{dbh}->selectrow_hashref("SELECT $COLS FROM notes.notes WHERE account_id = ? AND note_id = ?", undef, $acct, $id);
}

sub _nb ($n) { return defined $n && length $n ? $n : undef }     # no notebook (no folder) is NULL, never ''
sub _fmt ($f) { return defined $f && length $f ? $f : 'markdown' }
# a folder lives inside a notebook: without one there is none
sub _place ($f) { my $nb = _nb($f->{notebook}); return ($nb, defined $nb ? _nb($f->{folder}) : undef) }

sub create ($self, $acct, %f) {
    my ($nb, $folder) = _place(\%f);
    return $self->{dbh}->selectrow_hashref("INSERT INTO notes.notes (account_id, title, body, format, notebook, folder, pinned) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING $COLS",
                                           undef, $acct, $f{title} // '', $f{body} // '', _fmt($f{format}), $nb, $folder, $f{pinned} ? 1 : 0);
}

# an import: a note with the stamps it had on the system it comes from (undef: now; no
# updated_at: created_at). The app's own notes take the schema's defaults through create().
sub create_at ($self, $acct, %f) {
    my ($nb, $folder) = _place(\%f);
    return $self->{dbh}->selectrow_hashref(<<"SQL", undef, $acct, $f{title} // '', $f{body} // '', _fmt($f{format}), $nb, $folder, $f{pinned} ? 1 : 0, $f{created_at}, $f{updated_at}, $f{created_at});
INSERT INTO notes.notes (account_id, title, body, format, notebook, folder, pinned, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, coalesce(?::timestamptz, now()), coalesce(?::timestamptz, ?::timestamptz, now()))
RETURNING $COLS
SQL
}
# the id of a note of the account with this very title and body (the trash included), or
# undef -- what an import checks before adding, so running it twice adds nothing
sub find_same ($self, $acct, $title, $body) {
    my ($id) = $self->{dbh}->selectrow_array('SELECT note_id FROM notes.notes WHERE account_id = ? AND title = ? AND body = ? ORDER BY note_id LIMIT 1', undef, $acct, $title // '', $body // '');
    return $id;
}
# the oldest live note of the account with exactly this title in this notebook (undef: none),
# or undef -- what `import --replace` matches on
sub find_titled ($self, $acct, $title, $notebook) {
    return undef unless defined $title && length $title;
    my ($id) = $self->{dbh}->selectrow_array('SELECT note_id FROM notes.notes WHERE account_id = ? AND deleted_at IS NULL AND title = ? AND notebook IS NOT DISTINCT FROM ? ORDER BY note_id LIMIT 1', undef, $acct, $title, _nb($notebook));
    return $id;
}
# the live note a [[Title]] link means: this title (case ignored), the given notebook's first,
# then the last edited; undef when none
sub by_title ($self, $acct, $title, $notebook = undef) {
    $title = ($title // '') =~ s/\s+/ /gr =~ s/^ | $//gr;
    return undef unless length $title;
    return $self->{dbh}->selectrow_hashref(<<'SQL', undef, $acct, $title, _nb($notebook));
SELECT note_id, title, notebook, folder FROM notes.notes
 WHERE account_id = ? AND deleted_at IS NULL AND lower(title) = lower(?)
 ORDER BY (notebook IS NOT DISTINCT FROM ?) DESC, updated_at DESC, note_id LIMIT 1
SQL
}

# save title, body, format, notebook and folder when the caller's revision is still the current
# one, keeping what was there as a version when the title, body or format changes; undef when
# the note is gone, in the trash, or was saved by someone else first
sub save ($self, $acct, $id, %f) {
    my $rev = defined $f{revision} && $f{revision} =~ /^\d+$/ ? $f{revision} : -1;
    my ($nb, $folder) = _place(\%f);
    return $self->_change($acct, $id, $rev, [ $f{title} // '', $f{body} // '', _fmt($f{format}) ], <<"SQL", $nb, $folder, $acct, $id, $rev);
UPDATE notes.notes SET title = ?, body = ?, format = ?, notebook = ?, folder = ?, revision = revision + 1, updated_at = now()
 WHERE account_id = ? AND note_id = ? AND deleted_at IS NULL AND revision = ?
RETURNING $COLS
SQL
}
# an import over a note that is there (`import --replace`): everything the line carries, the
# stamps too, no revision check; a version kept when the content changes
sub replace_at ($self, $acct, $id, %f) {
    my ($nb, $folder) = _place(\%f);
    return $self->_change($acct, $id, undef, [ $f{title} // '', $f{body} // '', _fmt($f{format}) ], <<"SQL", $nb, $folder, $f{pinned} ? 1 : 0, $f{created_at}, $f{updated_at}, $f{created_at}, $acct, $id);
UPDATE notes.notes SET title = ?, body = ?, format = ?, notebook = ?, folder = ?, pinned = ?,
       revision = revision + 1, created_at = coalesce(?::timestamptz, created_at), updated_at = coalesce(?::timestamptz, ?::timestamptz, now())
 WHERE account_id = ? AND note_id = ? AND deleted_at IS NULL
RETURNING $COLS
SQL
}
# one transaction: the version row first (title, body and format as they were, when any of the
# three changes -- and, with a revision to check, only if it is still the current one), then the
# UPDATE ($content = [title, body, format] are its first three binds); nothing stays when the
# UPDATE changes no row
sub _change ($self, $acct, $id, $rev, $content, $sql, @bind) {
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    my $row = eval {
        $dbh->do('INSERT INTO notes.versions (note_id, account_id, revision, title, format, body) SELECT note_id, account_id, revision, title, format, body FROM notes.notes'
               . ' WHERE account_id = ? AND note_id = ? AND deleted_at IS NULL AND (title <> ? OR body <> ? OR format <> ?)' . (defined $rev ? ' AND revision = ?' : ''),
                 undef, $acct, $id, @$content, (defined $rev ? ($rev) : ()));
        my $r = $dbh->selectrow_hashref($sql, undef, @$content, @bind);
        $dbh->do('DELETE FROM notes.versions WHERE note_id = ? AND version_id NOT IN (SELECT version_id FROM notes.versions WHERE note_id = ? ORDER BY version_id DESC LIMIT ?)',
                 undef, $id, $id, int $self->{versions_kept}) if $r;
        $r;
    };
    my $e = $@;
    if ($e || !$row) { eval { $dbh->rollback }; die $e if $e; return undef }
    $dbh->commit;
    return $row;
}

# ---- versions: what a save replaced -------------------------------------------------------------

# the note's earlier versions, newest first, without their bodies (a size instead)
sub versions ($self, $acct, $id) {
    return @{ $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }, $acct, $id) };
SELECT version_id, note_id, revision, title, format, length(body) AS size, saved_at
  FROM notes.versions WHERE account_id = ? AND note_id = ? ORDER BY version_id DESC
SQL
}
sub version ($self, $acct, $id, $vid) {
    return $self->{dbh}->selectrow_hashref('SELECT version_id, note_id, revision, title, format, body, saved_at FROM notes.versions WHERE account_id = ? AND note_id = ? AND version_id = ?', undef, $acct, $id, $vid);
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

# ---- notebooks and folders: names on the note, nothing more ---------------------------------------

# the account's notebooks with how many notes each holds (the trash not counted), by name
sub notebooks ($self, $acct) {
    return @{ $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }, $acct) };
SELECT notebook, count(*) AS notes FROM notes.notes WHERE account_id = ? AND deleted_at IS NULL AND notebook IS NOT NULL
 GROUP BY notebook ORDER BY lower(notebook), notebook
SQL
}
# every note of the notebook (the trash too) moves to the new name; '' takes them out of any
# notebook (and out of their folders: a folder lives inside a notebook)
sub rename_notebook ($self, $acct, $from, $to) {
    my $nb = _nb($to);
    return $self->{dbh}->do('UPDATE notes.notes SET notebook = ?, folder = CASE WHEN ?::text IS NULL THEN NULL ELSE folder END WHERE account_id = ? AND notebook = ?', undef, $nb, $nb, $acct, $from) + 0;
}

# the folders of one notebook as a tree in reading order: { folder => 'Taxes/2025', name => '2025',
# depth => 1, notes => 3 } each (notes: the ones in that very folder; a folder named only as
# part of a path counts 0)
sub folders ($self, $acct, $notebook) {
    return () unless defined $notebook && length $notebook;
    my $rows = $self->{dbh}->selectall_arrayref('SELECT folder, count(*) AS notes FROM notes.notes WHERE account_id = ? AND deleted_at IS NULL AND notebook = ? AND folder IS NOT NULL GROUP BY folder', { Slice => {} }, $acct, $notebook);
    return folder_tree(map { ($_->{folder}, $_->{notes} + 0) } @$rows);
}
# (folder => count, ...) to the tree rows above, the implied parents added
sub folder_tree (%count) {
    my %all = %count;
    for my $f (keys %count) { my @p = split m{/}, $f; pop @p; while (@p) { $all{ join '/', @p } //= 0; pop @p } }
    my $key = sub ($f) { join "\x00", map { lc } split m{/}, $f };
    return map { my @p = split m{/}, $_; { folder => $_, name => $p[-1], depth => $#p, notes => $all{$_} } } sort { $key->($a) cmp $key->($b) } keys %all;
}
# every note in the folder and under it (the trash too) moves to the new path; '' takes them to
# the notebook's root
sub rename_folder ($self, $acct, $notebook, $from, $to) {
    my $nb = _nb($notebook) // return 0;
    my $new = _nb($to);
    return $self->{dbh}->do(<<'SQL', undef, $new, $new, length($from) + 1, $acct, $nb, $from, _like($from) . '/%') + 0;
UPDATE notes.notes SET folder = CASE WHEN ?::text IS NULL THEN NULL ELSE ? || substr(folder, ?) END
 WHERE account_id = ? AND notebook = ? AND (folder = ? OR folder LIKE ?)
SQL
}

# ---- share links ------------------------------------------------------------------------------

sub new_token ($n = 24) { return Hearth::Util::random_token($n, 'url') }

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
# the public side: the note behind a live token -- title, body, format, updated_at and nothing
# about the owner; undef when the token is unknown, expired, or the note is in the trash
sub shared ($self, $token) {
    return undef unless defined $token && $token =~ /^[A-Za-z0-9_-]{16,128}$/;
    return $self->{dbh}->selectrow_hashref(<<'SQL', undef, $token);
SELECT n.note_id, n.account_id, n.title, n.body, n.format, n.updated_at, s.expires_at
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

# a row as the app's JSON and the export's: numbers as numbers, pinned a boolean, notebook and
# folder null when none, the stamps ISO 8601 UTC (2026-12-20T10:00:00Z: what every other family of the API says, and what
# `hearth notes import` takes back)
sub as_json ($n) {
    return { note_id => $n->{note_id} + 0, title => $n->{title}, format => _fmt($n->{format}), notebook => _nb($n->{notebook}), folder => _nb($n->{folder}),
             pinned => ($n->{pinned} ? JSON::PP::true : JSON::PP::false), revision => $n->{revision} + 0,
             created_at => stamp_iso($n->{created_at}), updated_at => stamp_iso($n->{updated_at}), (defined $n->{deleted_at} ? (deleted_at => stamp_iso($n->{deleted_at})) : ()),
             (exists $n->{preview} ? (preview => $n->{preview}, size => $n->{size} + 0) : (body => $n->{body})) };
}

# a timestamptz as the database spells it ('2026-12-20 10:00:00+00') -> ISO 8601 UTC; a stamp that is not one is given as it is
sub stamp_iso ($t) { return undef unless defined $t; return Hearth::Util::iso_time("$t") // "$t" }

# every note of the account, trash included, oldest first -- an export
sub all_of ($self, $acct) {
    return @{ $self->{dbh}->selectall_arrayref("SELECT $COLS FROM notes.notes WHERE account_id = ? ORDER BY note_id", { Slice => {} }, $acct) };
}

1;
