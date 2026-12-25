package Hearth::Drive::Store;
use v5.36;
use File::Find ();
use File::Copy ();
use Unicode::Normalize qw(NFC);
use JSON::PP ();
use Hearth::Drive::Extract ();

# The SQL behind the drive (schema drive): quotas (001: one row per account that
# has its own limit; everyone else has features.drive.quota), share links (002),
# the running usage total (003), grants (004: a file or folder shared with a
# named account) -- and, since 007, the tree itself: drive.items as the truth about
# what an account has and how it is arranged, the bytes on disk under ids (the
# second half of this file: "the tree"). count_folder is the one walk both halves
# (the daemon and the CLI) share, so it lives here too.
#
#   Hearth::Drive::Store->new(dbh => $dbh, root => '/srv/hearth/drive')
#
# root is where the blobs live (needed by the blob, layout and convert methods only).

sub new ($class, %o) { return bless { dbh => $o{dbh}, root => $o{root} }, $class }
sub dbh ($self) { $self->{dbh} }
sub root ($self, @set) { $self->{root} = $set[0] if @set; return $self->{root} }
# the marker file in an account's folder that says it is in the blobs-v1 layout (layout_of, below)
use constant LAYOUT_MARKER => '.hearth-layout';

# is the drive schema in place? (the daemon may run before the first apply migrated it);
# drive.grants is the newest table: when it is there, everything before it is too
sub table_ok ($self) {
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('drive.grants') IS NOT NULL") };
    return $ok ? 1 : 0;
}

# is the tree (007: drive.locks is its newest table) in place?
sub tree_ok ($self) {
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('drive.locks') IS NOT NULL") };
    return $ok ? 1 : 0;
}

# ---- quotas ---------------------------------------------------------------------------
sub quota_for ($self, $id) {
    my ($mb) = $self->{dbh}->selectrow_array('SELECT quota_mb FROM drive.quotas WHERE account_id = ?', undef, $id);
    return defined $mb ? $mb + 0 : undef;
}
sub set_quota ($self, $id, $mb) {
    $self->{dbh}->do('INSERT INTO drive.quotas (account_id, quota_mb) VALUES (?, ?) ON CONFLICT (account_id) DO UPDATE SET quota_mb = EXCLUDED.quota_mb, updated_at = now()', undef, $id, int $mb);
    return 1;
}
sub clear_quota ($self, $id) { return $self->{dbh}->do('DELETE FROM drive.quotas WHERE account_id = ?', undef, $id) + 0 }
sub quotas ($self) {
    return { map { $_->[0] => $_->[1] + 0 } @{ $self->{dbh}->selectall_arrayref('SELECT account_id, quota_mb FROM drive.quotas') } };
}

# ---- usage: the running total ------------------------------------------------------------
use constant USAGE_MAX_AGE => 6 * 3600;    # a row older than this is recounted on its next use
use Hearth::Util ();

# files and bytes under a path: a file counts itself, a folder is walked, a symlink is nothing.
# The trash's record (.Trash/.meta.json) is the page's own bookkeeping, written and removed
# without a delta, so it is left out here too -- else every purge would drift the total by one
sub count_folder ($path) {
    return (0, 0) if -l $path;
    return (1, -s $path) if -f $path;
    return (0, 0) unless -d $path;
    my ($files, $bytes) = (0, 0);
    File::Find::find({ wanted => sub { return if -l $_; return unless -f $_; return if m{/\.Trash/\.meta\.json$} || m{/\.hearth-(?:layout|store)$}; $files++; $bytes += -s _ }, no_chdir => 1 }, $path);   # (nor the blobs-v1 layout's own markers)
    return ($files, $bytes);
}
# the row: { bytes, files, age (seconds since the count), stale } or undef. For an account in the blobs-v1 layout (its root row is
# in drive.items) the rows are the truth, not the running total -- the page and the WebDAV daemon write through the Store without
# touching drive.usage -- so Hearth::Quotas::usage_source sums its file rows (the trash included, as the total counted it), and
# every reader here and on the login nodes agrees; drive.usage stays the tree layout's mechanism
sub _usage_from ($self) { require Hearth::Quotas; return Hearth::Quotas::usage_source('drive', $self->{tree_ok} ||= $self->tree_ok) }
sub usage_for ($self, $id) {
    my $r = $self->{dbh}->selectrow_hashref('SELECT bytes, files, stale, extract(epoch FROM now() - counted_at)::bigint AS age FROM ' . $self->_usage_from . ' AS us WHERE account_id = ?', undef, $id) or return undef;
    return { bytes => $r->{bytes} + 0, files => $r->{files} + 0, age => $r->{age} + 0, stale => ($r->{stale} ? 1 : 0) };
}
sub set_usage ($self, $id, $bytes, $files) {
    $self->{dbh}->do('INSERT INTO drive.usage (account_id, bytes, files) VALUES (?, ?, ?) ON CONFLICT (account_id) DO UPDATE SET bytes = EXCLUDED.bytes, files = EXCLUDED.files, counted_at = now(), stale = false', undef, $id, $bytes, $files);
    return 1;
}
# what the caller wrote or removed itself; a row that is not there is made by the next fresh_usage
sub add_usage ($self, $id, $bytes, $files = 0) {
    return $self->{dbh}->do('UPDATE drive.usage SET bytes = greatest(0, bytes + ?), files = greatest(0, files + ?) WHERE account_id = ?', undef, int $bytes, int $files, $id) + 0;
}
sub mark_stale   ($self, $id) { return $self->{dbh}->do('UPDATE drive.usage SET stale = true WHERE account_id = ?', undef, $id) + 0 }
sub forget_usage ($self, $id) { return $self->{dbh}->do('DELETE FROM drive.usage WHERE account_id = ?', undef, $id) + 0 }
sub usages ($self) {
    return { map { $_->{account_id} => { bytes => $_->{bytes} + 0, files => $_->{files} + 0, age => $_->{age} + 0, stale => ($_->{stale} ? 1 : 0) } }
             @{ $self->{dbh}->selectall_arrayref('SELECT account_id, bytes, files, stale, extract(epoch FROM now() - counted_at)::bigint AS age FROM ' . $self->_usage_from . ' AS us', { Slice => {} }) } };
}
# the total, trusted when the row is there, not stale and young enough -- else one recount, written back, so the
# next caller trusts it (the SQL above is what the fakes replace in tests; this policy is not, so it sits above
# them). force => 1 recounts regardless. The recount is a walk of the folder in the tree layout; a folder in the
# blobs-v1 layout (its marker is in $dir) is summed from its rows instead -- a walk of blobs/ would count the
# bytes right but every write in progress under tmp/ with them.
sub fresh_usage ($self, $id, $dir, %o) {
    my $u = $self->usage_for($id);
    return $u if $u && !$o{force} && !$u->{stale} && $u->{age} < ($o{max_age} // USAGE_MAX_AGE);
    my ($files, $bytes);
    # a converted account (the database says so first: root may not read the marker on a shared store) is summed from its rows
    if ($self->{dbh} && eval { $self->tree_ok } && $self->layout_of($id) eq 'blobs-v1') { ($bytes, $files) = $self->usage($id) }
    else { ($files, $bytes) = count_folder($dir) }
    $self->set_usage($id, $bytes, $files);
    return { bytes => $bytes, files => $files, age => 0, stale => 0, counted => 1 };
}

# ---- share links -----------------------------------------------------------------------------
# A share names a path (rel) and, since 007, the row it is about (item_id): a share of a converted account follows a
# rename or a move, because every read below takes the item's current rel over the share's own (coalesce), and the
# row's cascade takes the share with the item when that is destroyed. On a folder still in the tree layout item_id is
# NULL and rel is all there is, as before.
sub _token () { return Hearth::Util::random_token(24, 'alnum') }     # 24 of 62: ~143 bits
# a new link for <rel> of the account, good for <days> days (0: for ever); item_id => the row (a converted account); returns the token
sub create_share ($self, $id, $rel, $kind, $days = 0, %o) {
    my $token = _token();
    $self->{dbh}->do('INSERT INTO drive.shares (token, account_id, rel, kind, item_id, expires_at) VALUES (?, ?, ?, ?, ?, CASE WHEN ?::int > 0 THEN now() + make_interval(days => ?::int) END)', undef, $token, $id, $rel, $kind, $o{item_id}, int $days, int $days);
    return $token;
}
# a link that works now: the share with its owner's id, or undef (unknown, expired, owner not active)
sub share ($self, $token) {
    return $self->{dbh}->selectrow_hashref(<<'SQL', undef, $token);
SELECT s.token, s.account_id, coalesce(i.rel, s.rel) AS rel, s.item_id, s.kind, s.created_at, s.expires_at, s.downloads
  FROM drive.shares s JOIN identity.accounts a USING (account_id) LEFT JOIN drive.items i ON i.item_id = s.item_id
 WHERE s.token = ? AND a.status = 'active' AND (s.expires_at IS NULL OR s.expires_at > now())
SQL
}
sub count_download ($self, $token) { return $self->{dbh}->do('UPDATE drive.shares SET downloads = downloads + 1 WHERE token = ?', undef, $token) + 0 }
# the owner's links, newest first, expired ones flagged (they stay listed until revoked or purged)
sub shares_of ($self, $id) {
    return $self->{dbh}->selectall_arrayref('SELECT s.token, coalesce(i.rel, s.rel) AS rel, s.item_id, s.kind, s.created_at, s.expires_at, s.downloads, (s.expires_at IS NOT NULL AND s.expires_at <= now()) AS expired FROM drive.shares s LEFT JOIN drive.items i ON i.item_id = s.item_id WHERE s.account_id = ? ORDER BY s.created_at DESC, s.token', { Slice => {} }, $id);
}
# every link (one account's with $id), with the owner's address, for the operator
sub all_shares ($self, $id = undef) {
    return $self->{dbh}->selectall_arrayref('SELECT s.token, s.account_id, a.email, coalesce(i.rel, s.rel) AS rel, s.item_id, s.kind, s.created_at, s.expires_at, s.downloads, (s.expires_at IS NOT NULL AND s.expires_at <= now()) AS expired FROM drive.shares s JOIN identity.accounts a USING (account_id) LEFT JOIN drive.items i ON i.item_id = s.item_id'
                                            . (defined $id ? ' WHERE s.account_id = ?' : '') . ' ORDER BY lower(a.email), s.created_at DESC, s.token', { Slice => {} }, (defined $id ? ($id) : ()));
}
# the owner takes a link back (scoped to the account, so nobody revokes another's); the operator any
sub revoke_share ($self, $token, $id = undef) {
    return $self->{dbh}->do('DELETE FROM drive.shares WHERE token = ?' . (defined $id ? ' AND account_id = ?' : ''), undef, $token, (defined $id ? ($id) : ())) + 0;
}
sub drop_expired_shares ($self) { return $self->{dbh}->do('DELETE FROM drive.shares WHERE expires_at IS NOT NULL AND expires_at <= now()') + 0 }

# ---- grants: sharing with a person -------------------------------------------------------------
# The owner (account_id) shares <rel> with another account (grantee_id), named by <address> --
# the account's own or an alias, kept as typed so the owner's page never shows whose alias it
# was. Returns the new grant_id, or undef when that path is shared with that address already (the same account under
# another of its addresses is another row: telling the owner otherwise would say whose alias it is).
sub create_grant ($self, $id, $rel, $kind, $grantee, $address, %o) {
    my ($gid) = $self->{dbh}->selectrow_array('INSERT INTO drive.grants (account_id, rel, kind, grantee_id, address, item_id) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (account_id, rel, address) DO NOTHING RETURNING grant_id', undef, $id, $rel, $kind, $grantee, $address, $o{item_id});
    return $gid;
}
# what the owner shared with people, newest first: { grant_id, rel, item_id, kind, grantee_id, address, created_at }
# (rel is the item's current path where the grant names its row, the grant's own otherwise -- as with the links)
sub grants_of ($self, $id) {
    return $self->{dbh}->selectall_arrayref('SELECT g.grant_id, coalesce(i.rel, g.rel) AS rel, g.item_id, g.kind, g.grantee_id, g.address, g.created_at FROM drive.grants g LEFT JOIN drive.items i ON i.item_id = g.item_id WHERE g.account_id = ? ORDER BY g.created_at DESC, g.grant_id DESC', { Slice => {} }, $id);
}
# what others shared with this account, newest first, with the owner's address; an owner who is
# not active shares nothing (as with links): { grant_id, account_id, owner, rel, item_id, kind, created_at }
sub grants_for ($self, $grantee) {
    return $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }, $grantee);
SELECT g.grant_id, g.account_id, a.email AS owner, coalesce(i.rel, g.rel) AS rel, g.item_id, g.kind, g.created_at
  FROM drive.grants g JOIN identity.accounts a USING (account_id) LEFT JOIN drive.items i ON i.item_id = g.item_id
 WHERE g.grantee_id = ? AND a.status = 'active'
 ORDER BY g.created_at DESC, g.grant_id DESC
SQL
}
# one grant that works now (the owner active), with both ends, or undef
sub grant ($self, $gid) {
    return $self->{dbh}->selectrow_hashref(<<'SQL', undef, $gid);
SELECT g.grant_id, g.account_id, a.email AS owner, coalesce(i.rel, g.rel) AS rel, g.item_id, g.kind, g.grantee_id, g.address, g.created_at
  FROM drive.grants g JOIN identity.accounts a USING (account_id) LEFT JOIN drive.items i ON i.item_id = g.item_id
 WHERE g.grant_id = ? AND a.status = 'active'
SQL
}
# the owner takes a grant back (scoped to the account, so nobody revokes another's); the operator any
sub revoke_grant ($self, $gid, $id = undef) {
    return $self->{dbh}->do('DELETE FROM drive.grants WHERE grant_id = ?' . (defined $id ? ' AND account_id = ?' : ''), undef, $gid, (defined $id ? ($id) : ())) + 0;
}
# every grant (one account's with $id), with the owner's address and the other account's own, for the operator
sub all_grants ($self, $id = undef) {
    return $self->{dbh}->selectall_arrayref('SELECT g.grant_id, g.account_id, o.email, coalesce(i.rel, g.rel) AS rel, g.item_id, g.kind, g.grantee_id, g.address, w.email AS grantee, g.created_at FROM drive.grants g JOIN identity.accounts o ON o.account_id = g.account_id JOIN identity.accounts w ON w.account_id = g.grantee_id LEFT JOIN drive.items i ON i.item_id = g.item_id'
                                            . (defined $id ? ' WHERE g.account_id = ?' : '') . ' ORDER BY lower(o.email), g.created_at DESC, g.grant_id', { Slice => {} }, (defined $id ? ($id) : ()));
}


# ---- maintenance: the page and WebDAV answer 503 while the store is being converted -----------------
# a row in drive.settings (006) every node reads: key 'maintenance', value 'on'; absent or anything else = off
sub maintenance_on ($self) {
    my ($v) = eval { $self->{dbh}->selectrow_array("SELECT value FROM drive.settings WHERE key = 'maintenance'") };
    return (defined $v && $v eq 'on') ? 1 : 0;
}
sub set_maintenance ($self, $on) {
    if ($on) { $self->{dbh}->do("INSERT INTO drive.settings (key, value) VALUES ('maintenance', 'on') ON CONFLICT (key) DO UPDATE SET value = 'on', updated_at = now()") }
    else     { $self->{dbh}->do("DELETE FROM drive.settings WHERE key = 'maintenance'") }
    return 1;
}
# the text and the wait the page and the API give while it is on
use constant MAINTENANCE_TEXT  => 'Drive is being upgraded, back in a few minutes';
use constant MAINTENANCE_RETRY => 120;

# ---- the last fsck (hearth drive fsck): its counts, kept in drive.settings for the daemon's metrics and the doctor -------------
# { at (epoch), accounts (checked, in blobs-v1), orphans, tmp_stale, missing, size_mismatch, strays, ok } or undef when it never ran
sub fsck_result ($self) {
    my ($v) = eval { $self->{dbh}->selectrow_array("SELECT value FROM drive.settings WHERE key = 'fsck'") };
    my $r = defined $v ? eval { JSON::PP::decode_json($v) } : undef;
    return ref $r eq 'HASH' ? $r : undef;
}
sub set_fsck_result ($self, $r) {
    my $v = JSON::PP->new->canonical->encode({ %$r, at => $r->{at} // time });
    $self->{dbh}->do("INSERT INTO drive.settings (key, value) VALUES ('fsck', ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()", undef, $v);
    return 1;
}

# ==== the tree (schema 007) =====================================================================================
# Every item is a hashref row of drive.items:
#   { item_id, account_id, parent_id, name, is_dir (0|1), blob (uuid text|undef), size, mtime (epoch), kind,
#     mime_type, mime_subtype, deleted_at (epoch|undef: trashed), deleted_from, created_at (epoch), rel }
# Names are characters (Perl strings), stored in Unicode NFC and compared without regard to case within a
# folder (the partial unique index of 007 enforces it; `child` asks the same way). The bytes of a file are at
#   <root>/<account id>/blobs/<ab>/<uuid>     (ab = the uuid's first two hex characters)
# and a write in progress at <root>/<account id>/tmp/<uuid>, renamed into blobs/ when whole. Blob paths are
# ASCII, so the byte/character dance of the tree layout (names encoded for the disk, decoded for the page)
# disappears here: nothing of a name ever touches the filesystem.
# `rel` ('Work/Reports/q3.pdf', the path from the account's root) is kept on every row this release because the
# search, the shares and the metadata code read it: the Store maintains it on every rename, move, trash and
# restore, the subtree included. A trashed item's rel is '.Trash/<item_id>/<name>' (unique, out of every
# live path's way, and what the search skips); its subtree hangs under that.
# $parent and $item may be a row or an item_id wherever a method takes one.

use constant NAME_MAX => 1024;
my $ROW_COLS = 'item_id, account_id, parent_id, name, is_dir, blob::text AS blob, size, mtime, kind, mime_type, mime_subtype, rel, deleted_from, '
             . 'extract(epoch FROM deleted_at)::bigint AS deleted_at, extract(epoch FROM created_at)::bigint AS created_at';

sub _id ($x) { return ref $x eq 'HASH' ? $x->{item_id} : $x }
sub _fix ($r) { return undef unless $r; $r->{is_dir} = $r->{is_dir} ? 1 : 0; $_ = defined $_ ? $_ + 0 : undef for @$r{qw(item_id parent_id size mtime deleted_from deleted_at created_at)}; $r->{account_id} += 0; return $r }
# always read afresh: a caller's row may be older than a rename or a move it did not see
sub _row ($self, $x) { return $self->item(_id($x)) }
# the row of one item (any state), or undef
sub item ($self, $id) {
    return undef unless defined $id && $id =~ /^\d+$/;
    return _fix($self->{dbh}->selectrow_hashref("SELECT $ROW_COLS FROM drive.items WHERE item_id = ?", undef, $id));
}
# a usable name: characters, 1..1024 of them, no '/', no control character, not '.' or '..' -- normalised to NFC
sub name_ok ($n) { return defined $n && length $n && length($n) <= NAME_MAX && $n !~ m{[/\x00-\x1f\x7f]} && $n ne '.' && $n ne '..' ? 1 : 0 }
sub norm_name ($n) { my $c = NFC($n // ''); die "bad name\n" unless name_ok($c); return $c }
sub _rel_of ($parent, $name) { return length($parent->{rel} // '') ? "$parent->{rel}/$name" : $name }
sub _like_esc ($s) { return $s =~ s/([\\%_])/\\$1/gr }

# the account's root row, made on first use: is_dir, parent_id NULL, name ''
sub root_of ($self, $id) {
    my $dbh = $self->{dbh};
    my $r = $dbh->selectrow_hashref("SELECT $ROW_COLS FROM drive.items WHERE account_id = ? AND parent_id IS NULL AND name = ''", undef, $id);
    unless ($r) {
        # a new account's folder is born in this layout: the directory and the marker, so the tools that read the disk agree
        if (defined $self->{root} && !-d $self->home_of($id)) { _mkdir($self->home_of($id)); eval { $self->set_layout($id, 'blobs-v1') } }
        $dbh->do("INSERT INTO drive.items (account_id, parent_id, rel, name, is_dir, mtime, haystack) VALUES (?, NULL, '', '', true, ?, '') ON CONFLICT (account_id) WHERE parent_id IS NULL AND name = '' DO NOTHING", undef, $id, time);
        $r = $dbh->selectrow_hashref("SELECT $ROW_COLS FROM drive.items WHERE account_id = ? AND parent_id IS NULL AND name = ''", undef, $id);
    }
    return _fix($r);
}
# the live child of that name (case-insensitively, NFC) or undef
sub child ($self, $parent, $name) {
    my $c = NFC($name // '');
    return undef unless length $c;
    return _fix($self->{dbh}->selectrow_hashref("SELECT $ROW_COLS FROM drive.items WHERE parent_id = ? AND deleted_at IS NULL AND lower(name) = lower(?)", undef, _id($parent), $c));
}
# the live children: folders first, then files, each by name regardless of case; kinds => folders|files, offset, limit.
# trashed => 1: the trash -- the first argument is then the account_id, the rows those with deleted_at, newest first
sub children ($self, $parent, %o) {
    my (@w, @b);
    if ($o{trashed}) { push @w, 'account_id = ?', 'deleted_at IS NOT NULL'; push @b, $parent }
    else { push @w, 'parent_id = ?', 'deleted_at IS NULL'; push @b, _id($parent) }
    push @w, ($o{kinds} eq 'folders' ? 'is_dir' : 'NOT is_dir') if defined $o{kinds} && $o{kinds} =~ /^(?:folders|files)$/;
    my $order = $o{trashed} ? 'deleted_at DESC, lower(name), name, item_id' : 'is_dir DESC, lower(name), name, item_id';
    my $sql = "SELECT $ROW_COLS FROM drive.items WHERE " . join(' AND ', @w) . " ORDER BY $order";
    if (defined $o{limit})  { $sql .= ' LIMIT ?';  push @b, int $o{limit} }
    if (defined $o{offset}) { $sql .= ' OFFSET ?'; push @b, int $o{offset} }
    return [ map { _fix($_) } @{ $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, @b) } ];
}
sub count_children ($self, $parent, %o) {
    my @w = ('parent_id = ?', 'deleted_at IS NULL');
    push @w, ($o{kinds} eq 'folders' ? 'is_dir' : 'NOT is_dir') if defined $o{kinds} && $o{kinds} =~ /^(?:folders|files)$/;
    return ($self->{dbh}->selectrow_array('SELECT count(*) FROM drive.items WHERE ' . join(' AND ', @w), undef, _id($parent)))[0] + 0;
}
sub count_trash ($self, $id) { return ($self->{dbh}->selectrow_array('SELECT count(*) FROM drive.items WHERE account_id = ? AND deleted_at IS NOT NULL', undef, $id))[0] + 0 }
# the live sub-folders of a folder, by name regardless of case, each row with `children` (has it live sub-folders of its
# own: the tree's arrow) -- one query, for the page's tree and /api/tree
sub subfolders ($self, $parent) {
    return [ map { my $r = _fix($_); $r->{children} = $r->{children} ? 1 : 0; $r } @{ $self->{dbh}->selectall_arrayref(
        "SELECT $ROW_COLS, EXISTS (SELECT 1 FROM drive.items k WHERE k.parent_id = i.item_id AND k.is_dir AND k.deleted_at IS NULL) AS children FROM drive.items i WHERE parent_id = ? AND is_dir AND deleted_at IS NULL ORDER BY lower(name), name, item_id",
        { Slice => {} }, _id($parent)) } ];
}
# the trashed items of the account with that name (any case, NFC), newest first -- the trash may hold several
sub trashed_by_name ($self, $id, $name) {
    my $c = NFC($name // '');
    return [] unless length $c;
    return [ map { _fix($_) } @{ $self->{dbh}->selectall_arrayref("SELECT $ROW_COLS FROM drive.items WHERE account_id = ? AND deleted_at IS NOT NULL AND lower(name) = lower(?) ORDER BY deleted_at DESC, item_id DESC", { Slice => {} }, $id, $c) } ];
}
# is the item live: not in the trash and not under something that is (a trashed folder's children carry no mark of their
# own; their rel does)
sub is_live ($r) { return ($r && !defined $r->{deleted_at} && ($r->{rel} // '') !~ m{^\.Trash/}) ? 1 : 0 }
# the segments of a path ('' or '/' = the root), or undef when it will not do: '..', '.', control characters, empty segments
sub path_parts ($path) {
    my $p = $path // '';
    $p =~ s{^/+}{}; $p =~ s{/+$}{};
    return [] unless length $p;
    my @parts = split m{/}, $p, -1;
    for (@parts) { return undef unless name_ok($_) }
    return [ map { NFC($_) } @parts ];
}
# the live row at a path, or undef
sub resolve ($self, $id, $path) {
    my $parts = path_parts($path) // return undef;
    my $row = $self->root_of($id);
    for my $n (@$parts) { $row = $self->child($row, $n) or return undef }
    return $row;
}
# 'Work/Reports/q3.pdf' ('' for the root): from the parent chain (a trashed item's path is its name under what it hangs from)
sub path_to ($self, $item) {
    my $rows = $self->{dbh}->selectall_arrayref(<<'SQL', undef, _id($item));
WITH RECURSIVE up AS (SELECT item_id, parent_id, name, 0 AS depth FROM drive.items WHERE item_id = ?
                      UNION ALL SELECT i.item_id, i.parent_id, i.name, up.depth + 1 FROM drive.items i JOIN up ON i.item_id = up.parent_id AND up.depth < 1000)
SELECT name FROM up WHERE name <> '' ORDER BY depth DESC
SQL
    return join '/', map { $_->[0] } @$rows;
}
# the item_ids of an item and everything under it (any state)
sub _subtree_ids ($self, $item) {
    return [ map { $_->[0] } @{ $self->{dbh}->selectall_arrayref('WITH RECURSIVE down AS (SELECT item_id FROM drive.items WHERE item_id = ? UNION ALL SELECT i.item_id FROM drive.items i JOIN down ON i.parent_id = down.item_id) SELECT item_id FROM down', undef, _id($item)) } ];
}
# is $b $a or under it?
sub _is_within ($self, $a, $b) {
    my $aid = _id($a);
    my $r = $self->_row($b) // return 0;
    for (1 .. 1000) { return 1 if $r->{item_id} == $aid; return 0 unless defined $r->{parent_id}; $r = $self->item($r->{parent_id}) // return 0 }
    return 0;
}
# a name free in a folder: $name, else "$base (2)$ext", (3) ...; %taken: names the caller has promised already (lower-cased)
sub free_name ($self, $parent, $name, %taken) {
    my $busy = sub ($n) { return $taken{ lc $n } || $self->child($parent, $n) ? 1 : 0 };
    return $name unless $busy->($name);
    my ($base, $ext) = $name =~ /^(.+?)(\.[^.]*)?$/;
    $ext //= '';
    for my $i (2 .. 9999) { my $n = "$base ($i)$ext"; return $n unless $busy->($n) }
    return "$base " . time . $ext;
}
# rel and haystack of an item and its subtree move from one prefix to another (a rename, a move, the trash, a restore)
sub _move_rel ($self, $item, $from, $to) {
    my $like = _like_esc($from) . '/%';
    return $self->{dbh}->do(<<'SQL', undef, $to, length($from) + 1, _id($item), $from, $like) + 0;
UPDATE drive.items SET haystack = lower($1 || substr(rel, $2)) || substr(haystack, char_length(rel) + 1), rel = $1 || substr(rel, $2)
 WHERE (item_id = $3 OR rel = $4 OR rel LIKE $5) AND account_id = (SELECT account_id FROM drive.items WHERE item_id = $3)
SQL
}
# any row at that rel but this item makes way (a stale row of the index; the live tree cannot have one)
sub _clear_rel ($self, $account_id, $rel, $keep) {
    $self->{dbh}->do('DELETE FROM drive.items WHERE account_id = ? AND (rel = ? OR rel LIKE ?) AND item_id <> ? AND parent_id IS NULL AND deleted_at IS NULL AND name <> ?', undef, $account_id, $rel, _like_esc($rel) . '/%', $keep // 0, '');
}
sub _exists ($e) { return ($e // '') =~ /items_name_idx|duplicate key/ ? 1 : 0 }

# a new folder under $parent; dies "exists\n" when a live sibling has the name
sub make_folder ($self, $parent, $name) {
    my $p = $self->_row($parent) // die "no such folder\n";
    die "not a folder\n" unless $p->{is_dir} && !defined $p->{deleted_at};
    my $n = norm_name($name);
    die "exists\n" if $self->child($p, $n);
    my $rel = _rel_of($p, $n);
    $self->_clear_rel($p->{account_id}, $rel, undef);
    my ($id) = eval { $self->{dbh}->selectrow_array('INSERT INTO drive.items (account_id, parent_id, rel, name, is_dir, mtime, haystack) VALUES (?, ?, ?, ?, true, ?, lower(?)) RETURNING item_id', undef, $p->{account_id}, $p->{item_id}, $rel, $n, time, $rel) };
    if (!defined $id) { my $e = $@; die "exists\n" if _exists($e); die $e }
    return $self->item($id);
}

# ---- blobs ---------------------------------------------------------------------------------------------------
sub home_of ($self, $id) { die "the store has no root\n" unless defined $self->{root}; return "$self->{root}/$id" }
sub _mkdir ($dir) { return 1 if -d $dir; mkdir $dir, 0770 or -d $dir or die "cannot create $dir: $!\n"; return 1 }
# where a write in progress goes: <root>/<id>/tmp/<uuid> (the directory made on the way)
sub tmp_path ($self, $id, $uuid) { my $d = $self->home_of($id) . '/tmp'; _mkdir($d); return "$d/$uuid" }
# where the bytes live: <root>/<id>/blobs/<ab>/<uuid>; undef for a folder or a row without a blob
sub blob_path_of ($self, $id, $uuid) { return undef unless defined $uuid && $uuid =~ /^([0-9a-f]{2})[0-9a-f-]{34}$/; return $self->home_of($id) . "/blobs/$1/$uuid" }
sub blob_path ($self, $item) { my $r = $self->_row($item) // return undef; return $self->blob_path_of($r->{account_id}, $r->{blob}) }
sub lost_dir ($self, $id) { my $d = $self->home_of($id) . '/lost'; _mkdir($d); return $d }
sub fresh_uuid ($self) { return ($self->{dbh}->selectrow_array('SELECT gen_random_uuid()::text'))[0] }
sub _kind_of ($name) { return Hearth::Drive::Extract::kind_of($name) }
sub _mime_of ($name) { my $m = Hearth::Drive::Extract::mime_of($name); return defined $m ? split(m{/}, $m, 2) : (undef, undef) }

# a new file row under $parent with a fresh blob uuid: the caller writes the bytes to tmp_path($row->{account_id}, $row->{blob})
# and calls commit_blob($row) -- or abandon_blob($row). size, mtime, mime_type, kind from %o or filled at the commit.
# replace => 1: a live file of that name keeps its row (its item_id, its shares, its facts until re-read) and gets the new
# blob at the commit, the old one unlinked then; without it a live sibling of the name dies "exists\n".
sub new_file ($self, $parent, $name, %o) {
    my $p = $self->_row($parent) // die "no such folder\n";
    die "not a folder\n" unless $p->{is_dir} && !defined $p->{deleted_at};
    my $n = norm_name($name);
    my $uuid = $self->fresh_uuid;
    if (my $have = $self->child($p, $n)) {
        die "exists\n" unless $o{replace} && !$have->{is_dir};
        return { %$have, blob => $uuid, _old_blob => $have->{blob}, _replacing => 1, size => $o{size} // $have->{size}, mtime => $o{mtime} // $have->{mtime} };
    }
    my $rel = _rel_of($p, $n);
    my ($mt, $ms) = defined $o{mime_type} ? split(m{/}, $o{mime_type}, 2) : _mime_of($n);
    $self->_clear_rel($p->{account_id}, $rel, undef);
    my ($id) = eval { $self->{dbh}->selectrow_array('INSERT INTO drive.items (account_id, parent_id, rel, name, is_dir, blob, size, mtime, kind, mime_type, mime_subtype, haystack) VALUES (?, ?, ?, ?, false, ?::uuid, ?, ?, ?, ?, ?, lower(?)) RETURNING item_id',
                                                     undef, $p->{account_id}, $p->{item_id}, $rel, $n, $uuid, $o{size} // 0, $o{mtime} // time, $o{kind} // _kind_of($n), $mt, $ms, $rel) };
    if (!defined $id) { my $e = $@; die "exists\n" if _exists($e); die $e }
    return $self->item($id);
}
# the bytes are whole: tmp -> blobs/<ab>/<uuid>, size and mtime read from the file, kind and mime from the name; the row re-read
sub commit_blob ($self, $row) {
    my $tmp = $self->tmp_path($row->{account_id}, $row->{blob});
    my @st = stat $tmp or die "nothing was written for $row->{name}: $!\n";
    my $dest = $self->blob_path_of($row->{account_id}, $row->{blob});
    _mkdir($self->home_of($row->{account_id}) . '/blobs');
    _mkdir($dest =~ s{/[^/]+$}{}r);
    CORE::rename($tmp, $dest) or die "cannot place the bytes of $row->{name}: $!\n";
    my ($mt, $ms) = _mime_of($row->{name});
    $self->{dbh}->do('UPDATE drive.items SET blob = ?::uuid, size = ?, mtime = ?, kind = ?, mime_type = ?, mime_subtype = ?, extractor_version = NULL, haystack = lower(rel), sha256 = NULL WHERE item_id = ?',
                     undef, $row->{blob}, $st[7], $st[9], _kind_of($row->{name}), $mt, $ms, $row->{item_id});
    if (my $old = $row->{_old_blob}) { my $op = $self->blob_path_of($row->{account_id}, $old); unlink $op if defined $op && $old ne $row->{blob} }
    return $self->item($row->{item_id});
}
# the write did not finish: the tmp file goes, and the row too when it was new (a replaced file keeps what it had)
sub abandon_blob ($self, $row) {
    my $tmp = $self->tmp_path($row->{account_id}, $row->{blob});
    unlink $tmp;
    $self->{dbh}->do('DELETE FROM drive.items WHERE item_id = ?', undef, $row->{item_id}) unless $row->{_replacing};
    return 1;
}

# ---- rename, move, trash, restore, destroy, copy ----------------------------------------------------------------
sub rename ($self, $item, $new_name) {
    my $r = $self->_row($item) // die "no such item\n";
    die "the root has no name\n" unless defined $r->{parent_id} || defined $r->{deleted_at};
    my $n = norm_name($new_name);
    return $r if $n eq $r->{name};
    if (defined $r->{parent_id}) { my $c = $self->child($r->{parent_id}, $n); die "exists\n" if $c && $c->{item_id} != $r->{item_id} }
    my $new_rel = $r->{rel} =~ s{[^/]*$}{$n}r;
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    eval {
        $self->_clear_rel($r->{account_id}, $new_rel, $r->{item_id});
        $dbh->do('UPDATE drive.items SET name = ? WHERE item_id = ?', undef, $n, $r->{item_id});
        $self->_move_rel($r, $r->{rel}, $new_rel);
        $dbh->commit; 1;
    } or do { my $e = $@; eval { $dbh->rollback }; die "exists\n" if _exists($e); die $e };
    return $self->item($r->{item_id});
}
# into another folder (name => a new name on the way); overwrite => 1 trashes a live item in the way, else "exists\n";
# never into itself or under itself, never to another account
sub move ($self, $item, $new_parent, %o) {
    my $r = $self->_row($item) // die "no such item\n";
    my $p = $self->_row($new_parent) // die "no such folder\n";
    die "the root cannot be moved\n" unless defined $r->{parent_id} || defined $r->{deleted_at};
    die "not a folder\n" unless $p->{is_dir} && !defined $p->{deleted_at};
    die "not the same account\n" unless $p->{account_id} == $r->{account_id};
    die "a folder cannot be moved into itself\n" if $self->_is_within($r, $p);
    my $n = defined $o{name} ? norm_name($o{name}) : $r->{name};
    if (my $c = $self->child($p, $n)) {
        if ($c->{item_id} != $r->{item_id}) {
            die "exists\n" unless $o{overwrite};
            die "a folder is in the way\n" if $c->{is_dir} && !$r->{is_dir};
            $self->trash($c);
        }
    }
    my $new_rel = _rel_of($p, $n);
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    eval {
        $self->_clear_rel($r->{account_id}, $new_rel, $r->{item_id});
        $dbh->do('UPDATE drive.items SET parent_id = ?, name = ?, deleted_at = NULL, deleted_from = NULL WHERE item_id = ?', undef, $p->{item_id}, $n, $r->{item_id});
        $self->_move_rel($r, $r->{rel}, $new_rel);
        $dbh->commit; 1;
    } or do { my $e = $@; eval { $dbh->rollback }; die "exists\n" if _exists($e); die $e };
    return $self->item($r->{item_id});
}
# to the trash: deleted_at now, deleted_from the folder it was in, detached from it; its children stay attached to it
sub trash ($self, $item) {
    my $r = $self->_row($item) // die "no such item\n";
    return $r if defined $r->{deleted_at};
    die "the root cannot be trashed\n" unless defined $r->{parent_id};
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    eval {
        $dbh->do('UPDATE drive.items SET deleted_at = now(), deleted_from = parent_id, parent_id = NULL WHERE item_id = ?', undef, $r->{item_id});
        $self->_move_rel($r, $r->{rel}, ".Trash/$r->{item_id}/$r->{name}");
        $dbh->do('DELETE FROM drive.locks WHERE item_id = ANY(?::bigint[])', undef, '{' . join(',', @{ $self->_subtree_ids($r) }) . '}');
        $dbh->commit; 1;
    } or do { my $e = $@; eval { $dbh->rollback }; die $e };
    return $self->item($r->{item_id});
}
# back where it came from if that folder still lives, else the root; "name (2)" when the name is taken
sub restore ($self, $item) {
    my $r = $self->_row($item) // die "no such item\n";
    die "not in the trash\n" unless defined $r->{deleted_at};
    my $to = defined $r->{deleted_from} ? $self->item($r->{deleted_from}) : undef;
    $to = $self->root_of($r->{account_id}) unless $to && $to->{is_dir} && !defined $to->{deleted_at} && $to->{account_id} == $r->{account_id} && $to->{rel} !~ m{^\.Trash/};
    my $n = $self->free_name($to, $r->{name});
    my $new_rel = _rel_of($to, $n);
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    eval {
        $self->_clear_rel($r->{account_id}, $new_rel, $r->{item_id});
        $dbh->do('UPDATE drive.items SET parent_id = ?, name = ?, deleted_at = NULL, deleted_from = NULL WHERE item_id = ?', undef, $to->{item_id}, $n, $r->{item_id});
        $self->_move_rel($r, $r->{rel}, $new_rel);
        $dbh->commit; 1;
    } or do { my $e = $@; eval { $dbh->rollback }; die $e };
    return $self->item($r->{item_id});
}
# gone for good: the rows (a folder's whole subtree) and their blobs; returns (files, bytes) that went
sub destroy ($self, $item) {
    my $r = $self->_row($item) // die "no such item\n";
    die "the root cannot be destroyed\n" unless defined $r->{parent_id} || defined $r->{deleted_at};
    my $ids = $self->_subtree_ids($r);
    my $list = '{' . join(',', @$ids) . '}';
    my $blobs = $self->{dbh}->selectall_arrayref('SELECT blob::text, size FROM drive.items WHERE item_id = ANY(?::bigint[]) AND blob IS NOT NULL', undef, $list);
    $self->{dbh}->do('DELETE FROM drive.items WHERE item_id = ?', undef, $r->{item_id});     # the subtree goes by cascade
    my ($files, $bytes) = (0, 0);
    for my $b (@$blobs) { my $p = $self->blob_path_of($r->{account_id}, $b->[0]); unlink $p if defined $p; $files++; $bytes += $b->[1] // 0 }
    return ($files, $bytes);
}
# a copy under $new_parent as $name (the item's own name by default): new rows, a file's bytes copied to a fresh blob
sub copy ($self, $item, $new_parent, $name = undef) {
    my $r = $self->_row($item) // die "no such item\n";
    my $p = $self->_row($new_parent) // die "no such folder\n";
    die "not the same account\n" unless $p->{account_id} == $r->{account_id};
    die "a folder cannot be copied into itself\n" if $r->{is_dir} && $self->_is_within($r, $p);
    my $n = norm_name($name // $r->{name});
    if ($r->{is_dir}) {
        my $f = $self->make_folder($p, $n);
        $self->copy($_, $f) for @{ $self->children($r) };
        return $f;
    }
    my $src = $self->blob_path($r) // die "no bytes to copy\n";
    my $new = $self->new_file($p, $n, size => $r->{size}, mtime => $r->{mtime});
    my $tmp = $self->tmp_path($new->{account_id}, $new->{blob});
    unless (File::Copy::copy($src, $tmp)) { my $e = $!; $self->abandon_blob($new); die "cannot copy the bytes: $e\n" }
    utime $r->{mtime}, $r->{mtime}, $tmp;
    return $self->commit_blob($new);
}

# ---- usage, find ---------------------------------------------------------------------------------------------
# (bytes, files) over every file row of the account, the trash included (what is on disk)
sub usage ($self, $id) {
    my ($bytes, $files) = $self->{dbh}->selectrow_array('SELECT coalesce(sum(size), 0), count(*) FROM drive.items WHERE account_id = ? AND NOT is_dir AND blob IS NOT NULL', undef, $id);
    return ($bytes + 0, $files + 0);
}
# live rows (folders and files, nothing in the trash) whose name contains $q, by name; limit (default 500)
sub find ($self, $id, $q, %o) {
    my $limit = int($o{limit} // 500);
    return [ map { _fix($_) } @{ $self->{dbh}->selectall_arrayref("SELECT $ROW_COLS FROM drive.items WHERE account_id = ? AND parent_id IS NOT NULL AND deleted_at IS NULL AND rel NOT LIKE '.Trash/%' AND name ILIKE ? ESCAPE '\\' ORDER BY is_dir DESC, lower(name), name LIMIT ?",
                                                                    { Slice => {} }, $id, '%' . _like_esc(NFC($q // '')) . '%', $limit) } ];
}

# what has sat in the trash longer than $days goes for good (the timer's purge for a converted account); dry_run => 1 counts.
# Returns (items, files, bytes).
sub purge_trash ($self, $id, $days, %o) {
    my $old = $self->{dbh}->selectall_arrayref("SELECT item_id FROM drive.items WHERE account_id = ? AND deleted_at IS NOT NULL AND deleted_at <= now() - make_interval(days => ?) ORDER BY deleted_at", undef, $id, int $days);
    my ($items, $files, $bytes) = (0, 0, 0);
    for my $r (@$old) {
        $items++;
        if ($o{dry_run}) {
            my ($b, $f) = $self->{dbh}->selectrow_array('SELECT coalesce(sum(size), 0), count(*) FROM drive.items WHERE item_id = ANY(?::bigint[]) AND blob IS NOT NULL', undef, '{' . join(',', @{ $self->_subtree_ids($r->[0]) }) . '}');
            ($files, $bytes) = ($files + $f, $bytes + $b);
            next;
        }
        my ($f, $b) = $self->destroy($r->[0]);
        ($files, $bytes) = ($files + $f, $bytes + $b);
    }
    return ($items, $files, $bytes);
}
# the accounts with something in the trash older than $days (so the purge forks for those alone)
sub accounts_with_old_trash ($self, $days) {
    return [ map { $_->[0] + 0 } @{ $self->{dbh}->selectall_arrayref("SELECT DISTINCT account_id FROM drive.items WHERE deleted_at IS NOT NULL AND deleted_at <= now() - make_interval(days => ?) ORDER BY 1", undef, int $days) } ];
}

# ---- locks (drive.locks): WebDAV's, shared by the pool ------------------------------------------------------------
use constant { LOCK_DEFAULT_S => 600, LOCK_MAX_S => 3600 };
sub _lock_fix ($l) { return undef unless $l; $l->{inherited} //= 0; $_ += 0 for @$l{qw(item_id account_id expires_at)}; return $l }
my $LOCK_COLS = 'token, item_id, account_id, owner, depth, scope, extract(epoch FROM expires_at)::bigint AS expires_at, extract(epoch FROM created_at)::bigint AS created_at';
sub sweep_locks ($self) { return $self->{dbh}->do('DELETE FROM drive.locks WHERE expires_at <= now()') + 0 }
sub _timeout ($t) { my $s = (defined $t && $t =~ /^\d+$/ && $t > 0) ? $t + 0 : LOCK_DEFAULT_S; return $s > LOCK_MAX_S ? LOCK_MAX_S : $s }
# lock($item, owner => $string, depth => 0|'infinity', timeout => seconds) -> { token => 'urn:uuid:...', expires_at (epoch) };
# dies "locked\n" when a live lock is in the way: on the item, on an ancestor with depth infinity, or (asking for
# infinity) anywhere under it
sub lock ($self, $item, %o) {
    my $r = $self->_row($item) // die "no such item\n";
    $self->sweep_locks;
    die "locked\n" if @{ $self->locks_on($r, inherited => 1) };
    my $depth = (($o{depth} // 0) eq 'infinity') ? 'infinity' : '0';
    if ($depth eq 'infinity' && $r->{is_dir}) {
        my ($n) = $self->{dbh}->selectrow_array('SELECT count(*) FROM drive.locks WHERE item_id = ANY(?::bigint[]) AND expires_at > now()', undef, '{' . join(',', @{ $self->_subtree_ids($r) }) . '}');
        die "locked\n" if $n;
    }
    my $secs = _timeout($o{timeout});
    my ($token, $exp) = $self->{dbh}->selectrow_array("INSERT INTO drive.locks (token, item_id, account_id, owner, depth, expires_at) VALUES ('urn:uuid:' || gen_random_uuid()::text, ?, ?, ?, ?, now() + make_interval(secs => ?)) RETURNING token, extract(epoch FROM expires_at)::bigint",
                                                      undef, $r->{item_id}, $r->{account_id}, $o{owner}, $depth, $secs);
    return { token => $token, expires_at => $exp + 0, depth => $depth, timeout => $secs };
}
# a live lock by its token (the If: header), or undef
sub lock_by_token ($self, $token) {
    return undef unless defined $token && length $token;
    return _lock_fix($self->{dbh}->selectrow_hashref("SELECT $LOCK_COLS FROM drive.locks WHERE token = ? AND expires_at > now()", undef, $token));
}
# a new deadline for a live lock -> the lock (expires_at), or undef when it is not there
sub refresh_lock ($self, $token, $timeout = undef) {
    my $secs = _timeout($timeout);
    my $l = $self->{dbh}->selectrow_hashref("UPDATE drive.locks SET expires_at = now() + make_interval(secs => ?) WHERE token = ? AND expires_at > now() RETURNING $LOCK_COLS", undef, $secs, $token // '');
    return _lock_fix($l);
}
sub unlock ($self, $token) { return $self->{dbh}->do('DELETE FROM drive.locks WHERE token = ?', undef, $token // '') + 0 ? 1 : 0 }
# the live locks on an item; inherited => 1 adds the ancestors' locks of depth infinity (inherited => 1 on each)
sub locks_on ($self, $item, %o) {
    my $r = $self->_row($item) // return [];
    my @out = map { _lock_fix($_) } @{ $self->{dbh}->selectall_arrayref("SELECT $LOCK_COLS FROM drive.locks WHERE item_id = ? AND expires_at > now() ORDER BY created_at", { Slice => {} }, $r->{item_id}) };
    if ($o{inherited}) {
        my $up = $self->{dbh}->selectall_arrayref(<<"SQL", { Slice => {} }, $r->{item_id});
WITH RECURSIVE up AS (SELECT item_id, parent_id, 0 AS depth FROM drive.items WHERE item_id = ?
                      UNION ALL SELECT i.item_id, i.parent_id, up.depth + 1 FROM drive.items i JOIN up ON i.item_id = up.parent_id AND up.depth < 1000)
SELECT $LOCK_COLS FROM drive.locks l WHERE l.item_id IN (SELECT item_id FROM up WHERE depth > 0) AND l.depth = 'infinity' AND l.expires_at > now() ORDER BY l.created_at
SQL
        push @out, map { my $l = _lock_fix($_); $l->{inherited} = 1; $l } @$up;
    }
    return \@out;
}

# ---- the layout marker: which layout an account's folder is in (LAYOUT_MARKER, declared at the top) -----------------------
# 'tree' (the old layout: names on the disk) or 'blobs-v1' (<root>/<id>/.hearth-layout says so); absent = tree
# Decided from the database first: set_layout writes the key layout:<id> in drive.settings beside the marker file, so a verb
# run as root on a shared store it cannot read still knows (a root row alone is not enough: the convert makes it before the
# files move, and an interrupted run must still read as a tree so the next run finishes it). Else the marker in the folder
# says. Else -- no marker and no folder at all -- a new account: the suite's layout (suite_layout, recorded by a full
# `hearth drive convert`), so an account made after the conversion is born in blobs-v1 and never gets a tree to convert.
sub layout_of ($self, $id) {
    return 'blobs-v1' if $self->layout_key($id) eq 'blobs-v1';
    my $home = $self->home_of($id);
    my $p = "$home/" . LAYOUT_MARKER;
    if (open my $fh, '<', $p) {
        my $l = <$fh> // ''; close $fh;
        $l =~ s/\s+$//;
        return $l eq 'blobs-v1' ? 'blobs-v1' : 'tree';
    }
    return 'tree' if -d $home;
    return $self->suite_layout;
}
sub layout_key ($self, $id) {
    return '' unless $self->{dbh};
    my ($v) = eval { $self->{dbh}->selectrow_array("SELECT value FROM drive.settings WHERE key = ?", undef, "layout:$id") };
    return (defined $v && $v eq 'blobs-v1') ? 'blobs-v1' : '';
}
sub has_root_row ($self, $id) {
    return 0 unless $self->{dbh} && eval { $self->tree_ok };
    my ($n) = eval { $self->{dbh}->selectrow_array("SELECT count(*) FROM drive.items WHERE account_id = ? AND parent_id IS NULL AND name = ''", undef, $id) };
    return $n ? 1 : 0;
}
sub has_home ($self, $id) { return -d $self->home_of($id) ? 1 : 0 }
# the suite's layout for folders that do not exist yet (drive.settings 'layout'): 'tree' until a full convert records 'blobs-v1'
sub suite_layout ($self) {
    my ($v) = eval { $self->{dbh}->selectrow_array("SELECT value FROM drive.settings WHERE key = 'layout'") };
    return (defined $v && $v eq 'blobs-v1') ? 'blobs-v1' : 'tree';
}
sub set_suite_layout ($self, $layout) {
    if (($layout // 'tree') eq 'tree') { $self->{dbh}->do("DELETE FROM drive.settings WHERE key = 'layout'"); return 1 }
    die "unknown layout '$layout'\n" unless $layout eq 'blobs-v1';
    $self->{dbh}->do("INSERT INTO drive.settings (key, value) VALUES ('layout', 'blobs-v1') ON CONFLICT (key) DO UPDATE SET value = 'blobs-v1', updated_at = now()");
    return 1;
}
sub set_layout ($self, $id, $layout) {
    my $p = $self->home_of($id) . '/' . LAYOUT_MARKER;
    if (($layout // 'tree') eq 'tree') {
        unlink $p;
        eval { $self->{dbh}->do("DELETE FROM drive.settings WHERE key = ?", undef, "layout:$id") } if $self->{dbh};
        return 1;
    }
    die "unknown layout '$layout'\n" unless $layout eq 'blobs-v1';
    open my $fh, '>', "$p.new" or die "cannot write $p: $!\n";
    print {$fh} "$layout\n"; close $fh;
    chmod 0660, "$p.new";
    CORE::rename("$p.new", $p) or die "cannot write $p: $!\n";
    eval { $self->{dbh}->do("INSERT INTO drive.settings (key, value) VALUES (?, 'blobs-v1') ON CONFLICT (key) DO UPDATE SET value = 'blobs-v1', updated_at = now()", undef, "layout:$id") } if $self->{dbh};
    return 1;
}

1;
