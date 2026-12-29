package Hearth::Drive::Store;
use v5.36;
use File::Copy ();
use Unicode::Normalize qw(NFC);
use JSON::PP ();
use Hearth::Drive::Extract ();
use Hearth::Drive::Crypt ();

# The SQL behind the drive (schema drive): quotas (001: one row per account that
# has its own limit; everyone else has features.drive.quota), share links (002),
# grants (004: a file or folder shared with a named account) -- and the tree itself
# (007): drive.items as the truth about what an account has and how it is arranged,
# the bytes on disk under ids (the second half of this file: "the tree"). drive.usage
# (003) was the old tree layout's running total; the rows are summed instead (usage).
#
#   Hearth::Drive::Store->new(dbh => $dbh, root => '/srv/hearth/drive')
#
# root is where the blobs live (needed by the blob, layout and convert methods only).
#
# What is on the disk is the daemon's (hearth-drive) and readable by nginx (group www-data: it serves the
# blobs by X-Accel-Redirect), never writable by the group: directories MODE_DIR 0750 (the setgid bit comes
# from the root, 2750, so the group stays www-data), blobs MODE_FILE 0640, tmp/ and lost/ the daemon's
# alone (MODE_PRIVATE 0700). The group-write bit of the old layout (0660/2770) was for nginx's dav module,
# which wrote files itself; it is gone with it.

# encrypt => 1: new blobs are written encrypted (features.drive.encrypt; "encryption at rest" below); key => the realm key's 32
# bytes (a verb that reads the key as root before it becomes hearth-drive hands it over), else read from key_file
# (/etc/hearth/secrets/drive.key) at first need. Reading an encrypted blob needs the key whatever encrypt says.
sub new ($class, %o) { return bless { dbh => $o{dbh}, root => $o{root}, encrypt => ($o{encrypt} ? 1 : 0), key => $o{key}, key_file => $o{key_file} }, $class }
sub dbh ($self) { $self->{dbh} }
sub root ($self, @set) { $self->{root} = $set[0] if @set; return $self->{root} }
sub encrypt ($self, @set) { $self->{encrypt} = $set[0] ? 1 : 0 if @set; return $self->{encrypt} }
# the marker file in an account's folder that says it is in the blobs-v1 layout (layout_of, below)
use constant LAYOUT_MARKER => '.hearth-layout';
use constant { MODE_DIR => 0750, MODE_FILE => 0640, MODE_PRIVATE => 0700, MODE_ROOT => 02750 };
# the internal nginx location the daemons hand a download to (X-Accel-Redirect: nginx does sendfile and the ranges, the
# daemon decides and names the file); the drive site and the webdav site each carry exactly this one block
use constant ACCEL_PREFIX => '/_hearth/blob';
sub blob_location ($root) {
    return <<"EOT";
    location ^~ ${\ ACCEL_PREFIX }/ {
        internal;
        alias $root/;
        etag off;
        add_header X-Content-Type-Options nosniff always;
        add_header X-Frame-Options SAMEORIGIN always;
        add_header Referrer-Policy strict-origin-when-cross-origin always;
        add_header ETag \$upstream_http_etag;
        add_header Content-Security-Policy \$upstream_http_content_security_policy;
        add_header Cache-Control \$upstream_http_cache_control;
    }
EOT
}
# the X-Accel-Redirect for a file row: <prefix>/<account id>/blobs/<ab>/<uuid>, the blob's path under the root
sub accel_uri ($row) { my ($ab) = ($row->{blob} // '') =~ /^([0-9a-f]{2})/; return ACCEL_PREFIX . "/$row->{account_id}/blobs/$ab/$row->{blob}" }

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

# ---- usage: the rows are the truth; drive.usage (003) was the tree layout's running total -----------------
# a legacy row of the running total goes with the account (account_purge); nothing writes the table any more
sub forget_usage ($self, $id) { return $self->{dbh}->do('DELETE FROM drive.usage WHERE account_id = ?', undef, $id) + 0 }
# how many file rows each account has: { account_id => files } (the doctor's "who has files")
sub file_counts ($self) {
    return { map { $_->[0] => $_->[1] + 0 } @{ $self->{dbh}->selectall_arrayref('SELECT account_id, count(*) FROM drive.items WHERE blob IS NOT NULL GROUP BY account_id') } };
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
# `rel` ('Work/Reports/q3.pdf', the path from the account's root) is kept on every row because the search's
# haystack, the shares and the metadata code read it: the Store maintains it on every rename, move, trash and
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
# a name a person types on the page or the API: name_ok, no backslash, not a dot name (those are a synced device's, stored but hidden), at most 255
sub user_name_ok ($n) { return name_ok($n) && $n !~ /^\./ && $n !~ /\\/ && length($n) <= 255 ? 1 : 0 }
sub _rel_of ($parent, $name) { return length($parent->{rel} // '') ? "$parent->{rel}/$name" : $name }
sub _like_esc ($s) { return $s =~ s/([\\%_])/\\$1/gr }

# the account's root row, made on first use: is_dir, parent_id NULL, name ''
sub root_of ($self, $id) {
    my $dbh = $self->{dbh};
    my $r = $dbh->selectrow_hashref("SELECT $ROW_COLS FROM drive.items WHERE account_id = ? AND parent_id IS NULL AND name = ''", undef, $id);
    unless ($r) {
        # a new account's folder is born in this layout: the directory and the marker, so the tools that read the disk agree
        if (defined $self->{root} && !-d $self->home_of($id)) {
            _mkdir($self->home_of($id)); eval { $self->set_layout($id, 'blobs-v1') };    # MODE_DIR; the setgid bit and the group from the root
            eval { $self->set_encrypted($id, 1) } if $self->{encrypt};                  # with encryption on, born encrypted
        }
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
# is $b $a or under it? (the parent chain is walked from $b up: a trashed folder on the way is detached from its parent, so
# nothing under it is within anything live -- what confines an id to a shared folder, `within`)
sub _is_within ($self, $a, $b) {
    my $aid = _id($a);
    my $r = $self->_row($b) // return 0;
    for (1 .. 1000) { return 1 if $r->{item_id} == $aid; return 0 unless defined $r->{parent_id}; $r = $self->item($r->{parent_id}) // return 0 }
    return 0;
}
sub within ($self, $top, $item) { return $self->_is_within($top, $item) }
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
# a directory of the store: MODE_DIR unless told otherwise (mkdir, never a chmod asking for the setgid bit: the unit's
# RestrictSUIDSGID forbids that -- the bit comes down from the root on its own)
sub _mkdir ($dir, $mode = MODE_DIR) { return 1 if -d $dir; mkdir $dir, $mode or -d $dir or die "cannot create $dir: $!\n"; return 1 }
# where a write in progress goes: <root>/<id>/tmp/<uuid> (the directory made on the way, the daemon's alone)
sub tmp_path ($self, $id, $uuid) { my $d = $self->home_of($id) . '/tmp'; _mkdir($d, MODE_PRIVATE); return "$d/$uuid" }
# where the bytes live: <root>/<id>/blobs/<ab>/<uuid>; undef for a folder or a row without a blob
sub blob_path_of ($self, $id, $uuid) { return undef unless defined $uuid && $uuid =~ /^([0-9a-f]{2})[0-9a-f-]{34}$/; return $self->home_of($id) . "/blobs/$1/$uuid" }
sub blob_path ($self, $item) { my $r = $self->_row($item) // return undef; return $self->blob_path_of($r->{account_id}, $r->{blob}) }
sub lost_dir ($self, $id) { my $d = $self->home_of($id) . '/lost'; _mkdir($d, MODE_PRIVATE); return $d }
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
# The bytes come one of two ways: through blob_writer($row) (encrypted as they arrive when the store encrypts), or as plain
# bytes the caller put at tmp_path -- then, when the store encrypts, the commit encrypts them in one pass first. The row's size
# is the plaintext's either way.
sub commit_blob ($self, $row) {
    my $tmp = $self->tmp_path($row->{account_id}, $row->{blob});
    my $size;
    if (my $w = delete $row->{_writer}) { $size = $w->close }
    elsif ($self->{encrypt} && -f $tmp) {
        my @pst = stat $tmp;
        my $w = $self->_writer_for($row->{account_id}, $row->{blob}, "$tmp.enc");
        my $ok = eval { my $r = Hearth::Drive::Crypt::PlainReader->new(path => $tmp, name => $row->{blob}); Hearth::Drive::Crypt::pump($r, $w); $r->close; $size = $w->close; 1 };
        unless ($ok) { my $e = $@; $w->abort; die $e }
        utime $pst[8], $pst[9], "$tmp.enc";
        CORE::rename("$tmp.enc", $tmp) or die "cannot place the bytes of $row->{name}: $!\n";
    }
    my @st = stat $tmp or die "nothing was written for $row->{name}: $!\n";
    $size //= $st[7];
    my $dest = $self->blob_path_of($row->{account_id}, $row->{blob});
    _mkdir($self->home_of($row->{account_id}) . '/blobs');
    _mkdir($dest =~ s{/[^/]+$}{}r);
    chmod MODE_FILE, $tmp;                                          # nginx (group www-data) reads it, nobody but the daemon writes
    CORE::rename($tmp, $dest) or die "cannot place the bytes of $row->{name}: $!\n";
    my ($mt, $ms) = _mime_of($row->{name});
    $self->{dbh}->do('UPDATE drive.items SET blob = ?::uuid, size = ?, mtime = ?, kind = ?, mime_type = ?, mime_subtype = ?, extractor_version = NULL, haystack = lower(rel), sha256 = NULL WHERE item_id = ?',
                     undef, $row->{blob}, $size, $st[9], _kind_of($row->{name}), $mt, $ms, $row->{item_id});
    if (my $old = $row->{_old_blob}) { my $op = $self->blob_path_of($row->{account_id}, $old); unlink $op if defined $op && $old ne $row->{blob} }
    return $self->item($row->{item_id});
}
# the write did not finish: the tmp file goes, and the row too when it was new (a replaced file keeps what it had)
sub abandon_blob ($self, $row) {
    my $tmp = $self->tmp_path($row->{account_id}, $row->{blob});
    if (my $w = delete $row->{_writer}) { eval { $w->abort } }
    unlink $tmp, "$tmp.enc";
    $self->{dbh}->do('DELETE FROM drive.items WHERE item_id = ?', undef, $row->{item_id}) unless $row->{_replacing};
    return 1;
}

# ---- uploads in parts (the API's drive-upload-start|part|finish|cancel; docs/drive.md "Large files") -----------------------
# A file too big for one request comes in parts: upload_start makes <home>/tmp/uploads/<upload_id>/ (the daemon's alone,
# MODE_PRIVATE) with a manifest -- the folder, the name, the size, the sha256 when the client gave one, the part size, how
# many parts, when it expires -- and the client PUTs each part into <n>.part (any order, any one again: a part is written
# beside itself and renamed into place, so a part that arrives twice is simply the same bytes). upload_finish puts the
# parts together into the blob's tmp path and commits it exactly as an upload of one request does (new_file with replace,
# commit_blob), checking the size and the sha256 on the way; the upload's directory goes with it, or with upload_cancel,
# or when it has outlived UPLOAD_SECONDS (purge_uploads, run by the daemon every hour and by `hearth drive purge`). The
# part size is the caller's (the app's features.drive.upload_part_mb, 32 by default); the last part is what is left.
use constant { UPLOAD_PART_BYTES => 32 * 1048576, UPLOAD_SECONDS => 86400 };
sub uploads_dir ($self, $id) { return $self->home_of($id) . '/tmp/uploads' }
# the directories on the way, made (upload_start alone makes anything: a look at an upload never leaves a directory behind)
sub _uploads_dir_made ($self, $id) { my $t = $self->home_of($id) . '/tmp'; _mkdir($t, MODE_PRIVATE); my $d = "$t/uploads"; _mkdir($d, MODE_PRIVATE); return $d }
sub upload_dir ($self, $id, $uid) { die "bad upload id\n" unless defined $uid && $uid =~ /^[A-Za-z0-9]{24}$/; return $self->uploads_dir($id) . "/$uid" }
sub _manifest_path ($dir) { return "$dir/manifest.json" }
sub _write_manifest ($dir, $m) { my $p = _manifest_path($dir); open my $fh, '>', "$p.new" or die "cannot write the manifest: $!\n"; print {$fh} JSON::PP->new->canonical->encode($m); close $fh; chmod 0600, "$p.new"; CORE::rename("$p.new", $p) or die "cannot write the manifest: $!\n"; return $m }
# a new upload into $parent as $name, $size bytes: the manifest, with upload_id, part_size, parts and expires (epoch)
sub upload_start ($self, $parent, $name, $size, %o) {
    my $p = $self->_row($parent) // die "no such folder\n";
    die "not a folder\n" unless $p->{is_dir} && !defined $p->{deleted_at};
    my $n = norm_name($name);
    die "bad size\n" unless defined $size && $size =~ /^[1-9]\d{0,15}$/;
    my $sha = $o{sha256}; $sha = defined $sha && length $sha ? lc $sha : undef;
    die "bad sha256\n" if defined $sha && $sha !~ /^[0-9a-f]{64}$/;
    if (my $have = $self->child($p, $n)) { die "a folder stands where the file would go\n" if $have->{is_dir} && ($o{on_conflict} // '') ne 'rename' }
    my $part = $o{part_size} && $o{part_size} =~ /^\d+$/ && $o{part_size} >= 1048576 ? $o{part_size} + 0 : UPLOAD_PART_BYTES;
    my $uid = Hearth::Util::random_token(24, 'alnum');
    my $dir = $self->_uploads_dir_made($p->{account_id}) . "/$uid";
    _mkdir($dir, MODE_PRIVATE);
    my $now = $o{now} // time;
    my $m = _write_manifest($dir, { upload_id => $uid, account_id => $p->{account_id} + 0, parent_id => $p->{item_id} + 0, name => $n, size => $size + 0, sha256 => $sha,
                                    part_size => $part, parts => int(($size + $part - 1) / $part), created => $now, expires => $now + ($o{seconds} // UPLOAD_SECONDS),
                                    (defined $o{on_conflict} ? (on_conflict => $o{on_conflict}) : ()) });
    return { %$m, dir => $dir, expired => 0 };     # as upload() answers it
}
# the manifest of an upload of the account, or undef (unknown, another account's, gone); expired => 1 on one past its time
sub upload ($self, $id, $uid) {
    my $dir = eval { $self->upload_dir($id, $uid) } // return undef;
    open my $fh, '<', _manifest_path($dir) or return undef;
    my $m = eval { JSON::PP->new->decode(do { local $/; <$fh> }) }; close $fh;
    return undef unless ref $m eq 'HASH' && ($m->{account_id} // -1) == $id;
    $m->{expired} = ($m->{expires} // 0) < time ? 1 : 0;
    $m->{dir} = $dir;
    return $m;
}
sub _part_bytes ($m, $n) { return $n < $m->{parts} ? $m->{part_size} : $m->{size} - ($m->{parts} - 1) * $m->{part_size} }
# the parts in place: [ n ... ] whose file is there and of the right length
sub upload_received ($self, $m) {
    my @have;
    for my $n (1 .. $m->{parts}) { my @st = stat "$m->{dir}/$n.part"; push @have, $n if @st && $st[7] == _part_bytes($m, $n) }
    return \@have;
}
sub upload_missing ($self, $m) { my %have = map { $_ => 1 } @{ $self->upload_received($m) }; return [ grep { !$have{$_} } 1 .. $m->{parts} ] }
# part $n from $asset (a Mojo::Asset, moved into place) or from a file path; dies on a part number out of range or a length that is
# not the part's: "part n is X bytes, got Y"
sub upload_part ($self, $m, $n, $asset) {
    die "no part $n: the upload has $m->{parts}\n" unless defined $n && $n =~ /^[1-9]\d*$/ && $n <= $m->{parts};
    my $want = _part_bytes($m, $n);
    my $tmp = "$m->{dir}/$n.part.new";
    if (ref $asset) { $asset->move_to($tmp) }
    else { File::Copy::copy($asset, $tmp) or die "cannot write the part: $!\n" }
    my $got = -s $tmp // 0;
    if ($got != $want) { unlink $tmp; die "part $n is $want bytes, got $got\n" }
    chmod 0600, $tmp;
    CORE::rename($tmp, "$m->{dir}/$n.part") or die "cannot place the part: $!\n";
    return 1;
}
# every part in place -> the parts put together, checked (the size, the sha256 when given) and committed as a file row of the
# folder (replace: a live file of the name keeps its row); the upload's directory goes. Dies "missing parts: 2, 4" when some are
# not there, "the folder is gone", "the bytes do not match the sha256 given" (the row is abandoned then). Returns the row, with
# sha256 (hex) beside it. %o: name => the file's name instead of the one start was given (on_conflict=rename's free name).
sub upload_finish ($self, $m, %o) {
    require Digest::SHA;
    my $missing = $self->upload_missing($m);
    die 'missing parts: ' . join(', ', @$missing) . "\n" if @$missing;
    my $parent = $self->item($m->{parent_id});
    die "the folder is gone\n" unless $parent && $parent->{is_dir} && is_live($parent) && $parent->{account_id} == $m->{account_id};
    my $row = $self->new_file($parent, $o{name} // $m->{name}, replace => 1, size => $m->{size});
    my $sha = Digest::SHA->new(256);
    my $ok = eval {
        my $out = $self->blob_writer($row);           # the parts put together and, with encryption on, encrypted in the same pass
        my $total = 0;
        for my $n (1 .. $m->{parts}) {
            open my $in, '<', "$m->{dir}/$n.part" or die "part $n is gone\n";
            binmode $in;
            while (my $r = read $in, my $buf, 1048576) { $out->write($buf); $sha->add($buf); $total += $r }
            close $in;
        }
        die "the parts add up to $total bytes, not $m->{size}\n" unless $total == $m->{size};
        1;
    };
    unless ($ok) { my $e = $@; eval { $self->abandon_blob($row) }; die $e }
    my $hex = $sha->hexdigest;
    if (defined $m->{sha256} && $hex ne $m->{sha256}) { eval { $self->abandon_blob($row) }; die "the bytes do not match the sha256 given\n" }
    my $done = eval { $self->commit_blob($row) };
    unless ($done) { my $e = $@; eval { $self->abandon_blob($row) }; die $e }
    eval { $self->{dbh}->do('UPDATE drive.items SET sha256 = decode(?, \'hex\') WHERE item_id = ?', undef, $hex, $done->{item_id}) };
    $self->upload_cancel($m);
    $done->{sha256} = $hex;
    return $done;
}
# the upload's directory and everything in it go (a cancel, a finish, a purge)
sub upload_cancel ($self, $m) {
    my $dir = $m->{dir} // return 0;
    return 0 unless -d $dir;
    if (opendir my $dh, $dir) { for my $f (grep { !/^\.\.?$/ } readdir $dh) { unlink "$dir/$f" } closedir $dh }
    rmdir $dir;
    return 1;
}
# the uploads of the account that have outlived their time (or lost their manifest and sat a day) go; returns how many
sub purge_uploads ($self, $id, %o) {
    my $now = $o{now} // time;
    my $dir = $self->uploads_dir($id);
    opendir my $dh, $dir or return 0;
    my $n = 0;
    for my $uid (grep { /^[A-Za-z0-9]{24}$/ } readdir $dh) {
        my $m = $self->upload($id, $uid);
        my $old = $m ? ($m->{expires} // 0) < $now : ((stat "$dir/$uid")[9] // 0) < $now - UPLOAD_SECONDS;
        next unless $old;
        $n++ if $self->upload_cancel({ dir => "$dir/$uid" });
    }
    closedir $dh;
    return $n;
}
# every account's folder under the root: the expired uploads go (what the daemon runs every hour, as the owner of it all)
sub sweep_uploads ($self, %o) {
    my $root = $self->{root} // return 0;
    opendir my $rh, $root or return 0;
    my $n = 0;
    for my $id (grep { /^\d+$/ } readdir $rh) { $n += $self->purge_uploads($id, %o) if -d "$root/$id/tmp/uploads" }
    closedir $rh;
    return $n;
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
# a copy under $new_parent as $name (the item's own name by default): new rows, a file's bytes copied to a fresh blob. One
# implementation for every door (the page's /copy, the API's drive-copy, WebDAV's COPY). A copy is fresh and private: new
# item_ids, a new blob uuid per file (the bytes read through open_blob and written through blob_writer, so an encrypted
# blob is decrypted with its own key and written again under the new uuid's key -- or plain, as the store writes now;
# never a hard link), no shares, grants, locks or index facts of the original; a file keeps its modified time, a folder
# made by the copy is modified now. A name taken in $new_parent dies "exists\n" (the caller picks a free one: free_name).
# A folder is copied whole or not at all: when anything under it fails, what was made so far is destroyed again.
sub copy ($self, $item, $new_parent, $name = undef) {
    my @made;
    my $r = eval { $self->_copy($item, $new_parent, $name, \@made) };
    return $r if $r;
    my $e = $@;
    eval { $self->destroy($made[0]) } if @made;
    die $e;
}
sub _copy ($self, $item, $new_parent, $name, $made) {
    my $r = $self->_row($item) // die "no such item\n";
    my $p = $self->_row($new_parent) // die "no such folder\n";
    die "not the same account\n" unless $p->{account_id} == $r->{account_id};
    die "a folder cannot be copied into itself\n" if $r->{is_dir} && $self->_is_within($r, $p);
    my $n = norm_name($name // $r->{name});
    if ($r->{is_dir}) {
        my $f = $self->make_folder($p, $n);
        push @$made, $f;
        $self->_copy($_, $f, undef, $made) for @{ $self->children($r) };
        return $f;
    }
    $self->blob_path($r) // die "no bytes to copy\n";
    my $new = $self->new_file($p, $n, size => $r->{size}, mtime => $r->{mtime});
    my $ok = eval { my $in = $self->open_blob($r); my $w = $self->blob_writer($new); Hearth::Drive::Crypt::pump($in, $w); $in->close; $w->close; 1 };
    unless ($ok) { my $e = $@ =~ s/\s+$//r; $self->abandon_blob($new); die "cannot copy the bytes: $e\n" }
    utime $r->{mtime}, $r->{mtime}, $self->tmp_path($new->{account_id}, $new->{blob});
    return $self->commit_blob($new);
}
# what a copy of the item would add: (bytes, files, items) over it and everything live under it (a folder counts as an item)
sub subtree_size ($self, $item) {
    my ($bytes, $files, $items) = $self->{dbh}->selectrow_array(<<'SQL', undef, _id($item));
WITH RECURSIVE down AS (SELECT item_id, is_dir, blob, size FROM drive.items WHERE item_id = ?
                        UNION ALL SELECT i.item_id, i.is_dir, i.blob, i.size FROM drive.items i JOIN down ON i.parent_id = down.item_id AND i.deleted_at IS NULL)
SELECT coalesce(sum(size) FILTER (WHERE NOT is_dir AND blob IS NOT NULL), 0), count(*) FILTER (WHERE NOT is_dir AND blob IS NOT NULL), count(*) FROM down
SQL
    return (($bytes // 0) + 0, ($files // 0) + 0, ($items // 0) + 0);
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

# ---- encryption at rest (Hearth::Drive::Crypt has the format; docs/drive.md "Encryption at rest") -------------------------------
# The realm key (drive.key) wraps one key per account in drive.keys (008); a blob's key is derived from its account's key and its
# uuid. Writes encrypt when the store does ($self->{encrypt}: features.drive.encrypt); reads tell the two kinds apart by the
# header and the size, so plain and encrypted blobs are served side by side (an account half way through `hearth drive encrypt`).
sub key_file ($self) { return $self->{key_file} // (($ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets') . '/drive.key') }
sub keys_ok ($self) { my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('drive.keys') IS NOT NULL") }; return $ok ? 1 : 0 }
# the realm key's 32 bytes; dies with the words an operator needs when it is not there
sub suite_key ($self) {
    return $self->{key} if defined $self->{key} && length $self->{key} == Hearth::Drive::Crypt::KEY_LEN;
    my $f = $self->key_file;
    open my $fh, '<', $f or die "the drive key $f cannot be read ($!): encrypted files cannot be read or written until it is back (hearth export | hearth import from a node of the realm, or the backup of /etc/hearth)\n";
    my $text = do { local $/; <$fh> }; close $fh;
    return $self->{key} = Hearth::Drive::Crypt::key_from_text($text);
}
# (key_id, key) of the account, made on first need: 32 random bytes wrapped by the realm key, one row per account
sub account_key ($self, $id) {
    if (my $c = $self->{akeys_by_account}{$id}) { return @$c }
    my $suite = $self->suite_key;
    my $row = $self->{dbh}->selectrow_arrayref('SELECT key_id, wrapped FROM drive.keys WHERE account_id = ?', undef, $id);
    unless ($row) {
        my $k = Hearth::Drive::Crypt::random_key();
        my $sth = $self->{dbh}->prepare('INSERT INTO drive.keys (account_id, wrapped) VALUES (?, ?) ON CONFLICT (account_id) DO NOTHING');
        $sth->bind_param(1, $id); $sth->bind_param(2, Hearth::Drive::Crypt::wrap($suite, $id, $k), { pg_type => 17 });     # 17: bytea
        $sth->execute;
        $row = $self->{dbh}->selectrow_arrayref('SELECT key_id, wrapped FROM drive.keys WHERE account_id = ?', undef, $id) or die "the key of account $id could not be made\n";
    }
    my $key = Hearth::Drive::Crypt::unwrap($suite, $id, $row->[1]);
    $self->{akeys}{ $row->[0] } = [ $id, $key ];
    $self->{akeys_by_account}{$id} = [ $row->[0] + 0, $key ];
    return ($row->[0] + 0, $key);
}
# the account key a blob's header names; it must be the blob's own account's (a blob copied under another account opens nothing)
sub key_by_id ($self, $key_id, $id) {
    my $c = $self->{akeys}{$key_id};
    unless ($c) {
        my $row = $self->{dbh}->selectrow_arrayref('SELECT account_id, wrapped FROM drive.keys WHERE key_id = ?', undef, $key_id) or die "no drive key $key_id (the database and the files are not of one realm)\n";
        $c = $self->{akeys}{$key_id} = [ $row->[0] + 0, Hearth::Drive::Crypt::unwrap($self->suite_key, $row->[0], $row->[1]) ];
    }
    die "the drive key $key_id is not account ${id}'s\n" unless $c->[0] == $id;
    return $c->[1];
}
sub _writer_for ($self, $id, $uuid, $path, %o) {
    my ($key_id, $akey) = $self->account_key($id);
    return Hearth::Drive::Crypt::Writer->new(path => $path, key => Hearth::Drive::Crypt::blob_key($akey, $uuid), key_id => $key_id, sync => $o{sync});
}
# where the bytes of a new file row go: a writer into tmp/ (encrypting when the store encrypts) that commit_blob closes
sub blob_writer ($self, $row) {
    my $tmp = $self->tmp_path($row->{account_id}, $row->{blob});
    my $w = $self->{encrypt} ? $self->_writer_for($row->{account_id}, $row->{blob}, $tmp) : Hearth::Drive::Crypt::PlainWriter->new(path => $tmp);
    return $row->{_writer} = $w;
}
# a source into a new file row's writer: a path, a Mojo asset (anything with ->path or ->slurp), or a file handle; returns the writer
sub write_blob ($self, $row, $src) {
    my $w = $self->blob_writer($row);
    $src = $src->asset if ref $src && $src->can('asset');                                   # a Mojo::Upload
    if (ref $src && !($src->can('is_file') && $src->is_file)) { $w->write($src->slurp); return $w }   # a Mojo::Asset::Memory
    my $path = ref $src ? $src->path : $src;
    open my $fh, '<:raw', $path or die "cannot read the bytes: $!\n";
    while (1) { my $n = sysread $fh, my $buf, 4 * Hearth::Drive::Crypt::CHUNK; die "cannot read the bytes: $!\n" unless defined $n; last unless $n; $w->write($buf) }
    close $fh;
    return $w;
}
# is the row's blob encrypted? (1 | 0; undef when there is no blob on the disk)
sub blob_encrypted ($self, $row) {
    my $r = ref $row eq 'HASH' && exists $row->{blob} && exists $row->{size} ? $row : ($self->_row($row) // return undef);
    my $p = $self->blob_path_of($r->{account_id}, $r->{blob}) // return undef;
    return undef unless -f $p;
    return Hearth::Drive::Crypt::is_encrypted($p, $r->{size});
}
# the row's bytes to read: a Hearth::Drive::Crypt reader (plain or decrypting) with size, read, seek_to, close, encrypted.
# Dies naming the blob (its uuid, never the person's file name) when it is missing, damaged or the key does not open it.
sub open_blob ($self, $row) {
    my $r = ref $row eq 'HASH' && exists $row->{blob} && exists $row->{size} ? $row : ($self->_row($row) // die "no such item\n");
    my $p = $self->blob_path_of($r->{account_id}, $r->{blob}) // die "the file has no bytes\n";
    die "the file $r->{blob} is missing from the store\n" unless -f $p;
    return Hearth::Drive::Crypt::PlainReader->new(path => $p, name => $r->{blob}) unless Hearth::Drive::Crypt::is_encrypted($p, $r->{size});
    my $h = Hearth::Drive::Crypt::read_header($p);
    my $akey = eval { $self->key_by_id($h->{key_id}, $r->{account_id}) } // die "the file $r->{blob} cannot be read: " . ($@ =~ s/\s+$//r) . "\n";
    return Hearth::Drive::Crypt::Reader->new(path => $p, key => Hearth::Drive::Crypt::blob_key($akey, $r->{blob}), name => $r->{blob}, size => $r->{size});
}
# $code->($path) over a plain file of the row's bytes: the blob itself when it is plain, else a decrypted copy under the account's
# tmp/ (0600, the daemon's alone) removed when $code returns or dies (ExifTool wants a file)
sub with_plain_file ($self, $row, $code) {
    my $r = ref $row eq 'HASH' && exists $row->{blob} && exists $row->{size} ? $row : ($self->_row($row) // die "no such item\n");
    my $p = $self->blob_path_of($r->{account_id}, $r->{blob}) // die "the file has no bytes\n";
    return $code->($p) unless Hearth::Drive::Crypt::is_encrypted($p, $r->{size});
    my $tmp = $self->tmp_path($r->{account_id}, "$r->{blob}.plain-$$");
    my @out = eval {
        my $in = $self->open_blob($r);
        my $w = Hearth::Drive::Crypt::PlainWriter->new(path => $tmp);
        Hearth::Drive::Crypt::pump($in, $w); $in->close; $w->close;
        $code->($tmp);
    };
    my $e = $@;
    unlink $tmp;
    die $e if $e;
    return wantarray ? @out : $out[0];
}
# one blob of the account to the other kind, in place: encrypted (back => 0) or plain (back => 1), through tmp/ with an fsync and a
# rename over the old bytes, the mtime kept. Returns 1 when it changed it, 0 when it was that kind already (what makes the migration
# resumable), dies on a blob it cannot read.
sub recrypt_blob ($self, $row, %o) {
    my $p = $self->blob_path_of($row->{account_id}, $row->{blob}) // return 0;
    die "the file $row->{blob} is missing from the store\n" unless -f $p;
    my $enc = Hearth::Drive::Crypt::is_encrypted($p, $row->{size});
    return 0 if $o{back} ? !$enc : $enc;
    my @st = stat $p;
    my $tmp = $self->tmp_path($row->{account_id}, "$row->{blob}.crypt-$$");     # this process's own: two runs never write one file
    my $w = $o{back} ? Hearth::Drive::Crypt::PlainWriter->new(path => $tmp, sync => 1) : $self->_writer_for($row->{account_id}, $row->{blob}, $tmp, sync => 1);
    my $ok = eval {
        my $in = $self->open_blob($row);
        Hearth::Drive::Crypt::pump($in, $w); $in->close;
        my $n = $w->close;
        die "the file $row->{blob} holds $n bytes, the drive says $row->{size}\n" unless $n == ($row->{size} // -1);
        1;
    };
    unless ($ok) { my $e = $@; $w->abort; die $e }
    chmod MODE_FILE, $tmp;
    utime $st[8], $st[9], $tmp;
    CORE::rename($tmp, $p) or do { my $e = $!; unlink $tmp; die "cannot put the file $row->{blob} in place: $e\n" };
    return 1;
}
# the account's state in drive.settings: encrypted:<id> = 'yes' once every blob of it is (hearth drive encrypt's last step, root_of's
# first for a new account with encryption on); --back removes it
sub set_encrypted ($self, $id, $on) {
    if ($on) { $self->{dbh}->do("INSERT INTO drive.settings (key, value) VALUES (?, 'yes') ON CONFLICT (key) DO UPDATE SET value = 'yes', updated_at = now()", undef, "encrypted:$id") }
    else     { $self->{dbh}->do('DELETE FROM drive.settings WHERE key = ?', undef, "encrypted:$id") }
    return 1;
}
sub encrypted_flag ($self, $id) { my ($v) = eval { $self->{dbh}->selectrow_array('SELECT value FROM drive.settings WHERE key = ?', undef, "encrypted:$id") }; return (defined $v && $v eq 'yes') ? 1 : 0 }
# how many accounts carry the flag and how many have a key (the doctor: keys in the database mean files the realm key must open)
sub encryption_counts ($self) {
    my ($flagged) = eval { $self->{dbh}->selectrow_array("SELECT count(*) FROM drive.settings s JOIN identity.accounts a ON s.key = 'encrypted:' || a.account_id WHERE s.value = 'yes'") };
    my ($keys) = $self->keys_ok ? eval { $self->{dbh}->selectrow_array('SELECT count(*) FROM drive.keys') } : (0);
    return { accounts => ($flagged // 0) + 0, keys => ($keys // 0) + 0 };
}

# ---- the layout marker: which layout an account's folder is in (LAYOUT_MARKER, declared at the top) -----------------
# 'blobs-v1' (this layout: the rows and the blobs) or 'tree' (the old layout, names on the disk, which nothing serves any
# more: a realm upgraded from 0.98 that never ran `hearth drive convert`). Decided from the database first: set_layout
# writes the key layout:<id> in drive.settings beside the marker file, so a verb run as root on a shared store it cannot
# read still knows (a root row alone is not enough: the convert makes it before the files move, and an interrupted run
# must still read as a tree so the next run finishes it). Else the marker in the folder says. Else a folder that exists
# without either is a tree, and a folder that does not exist yet is blobs-v1: a new account is born in this layout
# (root_of makes its folder with the marker and the key) and never has a tree to convert.
sub layout_of ($self, $id) {
    return 'blobs-v1' if $self->layout_key($id) eq 'blobs-v1';
    my $home = $self->home_of($id);
    my $p = "$home/" . LAYOUT_MARKER;
    if (open my $fh, '<', $p) {
        my $l = <$fh> // ''; close $fh;
        $l =~ s/\s+$//;
        return $l eq 'blobs-v1' ? 'blobs-v1' : 'tree';
    }
    return -d $home ? 'tree' : 'blobs-v1';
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
# the marker and the key: 'blobs-v1' writes both (the convert's last step, root_of's first), 'tree' removes both (a test's
# way of making an unconverted folder)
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
    chmod MODE_FILE, "$p.new";
    CORE::rename("$p.new", $p) or die "cannot write $p: $!\n";
    eval { $self->{dbh}->do("INSERT INTO drive.settings (key, value) VALUES (?, 'blobs-v1') ON CONFLICT (key) DO UPDATE SET value = 'blobs-v1', updated_at = now()", undef, "layout:$id") } if $self->{dbh};
    return 1;
}

# ---- the modes under an account's folder (the comment at the top): what is loose, tightened with fix => 1 ------------------
# Returns (loose, fixed): directories not MODE_DIR (tmp/ and lost/ not MODE_PRIVATE), blobs and markers not MODE_FILE. The
# setgid bit on a directory is left as it is (inherited from the root, never asked for here).
sub check_modes ($self, $id, %o) {
    my $home = $self->home_of($id);
    return (0, 0) unless -d $home;
    my ($loose, $fixed) = (0, 0);
    my $want = sub ($path, $mode) {
        my @st = lstat $path or return;
        return if -l _;
        my $have = $st[2] & 0777;
        return if $have == $mode;
        $loose++;
        $fixed++ if $o{fix} && chmod((($st[2] & 02000) | $mode), $path);
    };
    $want->($home, MODE_DIR);
    $want->("$home/" . LAYOUT_MARKER, MODE_FILE) if -f "$home/" . LAYOUT_MARKER;
    for my $d (qw(tmp lost)) { $want->("$home/$d", MODE_PRIVATE) if -d "$home/$d" }
    if (-d "$home/blobs") {
        $want->("$home/blobs", MODE_DIR);
        $want->("$home/blobs/.hearth-store", MODE_FILE) if -f "$home/blobs/.hearth-store";
        if (opendir my $bh, "$home/blobs") {
            for my $ab (grep { /^[0-9a-f]{2}$/ } readdir $bh) {
                $want->("$home/blobs/$ab", MODE_DIR);
                opendir my $dh, "$home/blobs/$ab" or next;
                $want->("$home/blobs/$ab/$_", MODE_FILE) for grep { !/^\./ } readdir $dh;
                closedir $dh;
            }
            closedir $bh;
        }
    }
    return ($loose, $fixed);
}

1;
