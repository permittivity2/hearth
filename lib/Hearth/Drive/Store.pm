package Hearth::Drive::Store;
use v5.36;
use File::Find ();

# The SQL behind the drive (schema drive): quotas (001: one row per account that
# has its own limit; everyone else has features.drive.quota), share links (002)
# and the running usage total (003). count_folder is the one walk both halves
# (the daemon and the CLI) share, so it lives here too.

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }

# is the drive schema in place? (the daemon may run before the first apply migrated it);
# drive.usage is the newest table: when it is there, everything before it is too
sub table_ok ($self) {
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('drive.usage') IS NOT NULL") };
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

# files and bytes under a path: a file counts itself, a folder is walked, a symlink is nothing.
# The trash's record (.Trash/.meta.json) is the page's own bookkeeping, written and removed
# without a delta, so it is left out here too -- else every purge would drift the total by one
sub count_folder ($path) {
    return (0, 0) if -l $path;
    return (1, -s $path) if -f $path;
    return (0, 0) unless -d $path;
    my ($files, $bytes) = (0, 0);
    File::Find::find({ wanted => sub { return if -l $_; return unless -f $_; return if m{/\.Trash/\.meta\.json$}; $files++; $bytes += -s _ }, no_chdir => 1 }, $path);
    return ($files, $bytes);
}
# the row: { bytes, files, age (seconds since the count), stale } or undef
sub usage_for ($self, $id) {
    my $r = $self->{dbh}->selectrow_hashref('SELECT bytes, files, stale, extract(epoch FROM now() - counted_at)::bigint AS age FROM drive.usage WHERE account_id = ?', undef, $id) or return undef;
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
             @{ $self->{dbh}->selectall_arrayref('SELECT account_id, bytes, files, stale, extract(epoch FROM now() - counted_at)::bigint AS age FROM drive.usage', { Slice => {} }) } };
}
# the total, trusted when the row is there, not stale and young enough -- else one recount of
# the folder, written back, so the next caller trusts it (the SQL above is what the fakes
# replace in tests; this policy is not, so it sits above them). force => 1 recounts regardless.
sub fresh_usage ($self, $id, $dir, %o) {
    my $u = $self->usage_for($id);
    return $u if $u && !$o{force} && !$u->{stale} && $u->{age} < ($o{max_age} // USAGE_MAX_AGE);
    my ($files, $bytes) = count_folder($dir);
    $self->set_usage($id, $bytes, $files);
    return { bytes => $bytes, files => $files, age => 0, stale => 0, counted => 1 };
}

# ---- share links -----------------------------------------------------------------------------
sub _token () {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, 24 or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;     # 24 of 62: ~143 bits
}
# a new link for <rel> of the account, good for <days> days (0: for ever); returns the token
sub create_share ($self, $id, $rel, $kind, $days = 0) {
    my $token = _token();
    $self->{dbh}->do('INSERT INTO drive.shares (token, account_id, rel, kind, expires_at) VALUES (?, ?, ?, ?, CASE WHEN ?::int > 0 THEN now() + make_interval(days => ?::int) END)', undef, $token, $id, $rel, $kind, int $days, int $days);
    return $token;
}
# a link that works now: the share with its owner's id, or undef (unknown, expired, owner not active)
sub share ($self, $token) {
    return $self->{dbh}->selectrow_hashref(<<'SQL', undef, $token);
SELECT s.token, s.account_id, s.rel, s.kind, s.created_at, s.expires_at, s.downloads
  FROM drive.shares s JOIN identity.accounts a USING (account_id)
 WHERE s.token = ? AND a.status = 'active' AND (s.expires_at IS NULL OR s.expires_at > now())
SQL
}
sub count_download ($self, $token) { return $self->{dbh}->do('UPDATE drive.shares SET downloads = downloads + 1 WHERE token = ?', undef, $token) + 0 }
# the owner's links, newest first, expired ones flagged (they stay listed until revoked or purged)
sub shares_of ($self, $id) {
    return $self->{dbh}->selectall_arrayref('SELECT token, rel, kind, created_at, expires_at, downloads, (expires_at IS NOT NULL AND expires_at <= now()) AS expired FROM drive.shares WHERE account_id = ? ORDER BY created_at DESC, token', { Slice => {} }, $id);
}
# every link (one account's with $id), with the owner's address, for the operator
sub all_shares ($self, $id = undef) {
    return $self->{dbh}->selectall_arrayref('SELECT s.token, s.account_id, a.email, s.rel, s.kind, s.created_at, s.expires_at, s.downloads, (s.expires_at IS NOT NULL AND s.expires_at <= now()) AS expired FROM drive.shares s JOIN identity.accounts a USING (account_id)'
                                            . (defined $id ? ' WHERE s.account_id = ?' : '') . ' ORDER BY lower(a.email), s.created_at DESC, s.token', { Slice => {} }, (defined $id ? ($id) : ()));
}
# the owner takes a link back (scoped to the account, so nobody revokes another's); the operator any
sub revoke_share ($self, $token, $id = undef) {
    return $self->{dbh}->do('DELETE FROM drive.shares WHERE token = ?' . (defined $id ? ' AND account_id = ?' : ''), undef, $token, (defined $id ? ($id) : ())) + 0;
}
sub drop_expired_shares ($self) { return $self->{dbh}->do('DELETE FROM drive.shares WHERE expires_at IS NOT NULL AND expires_at <= now()') + 0 }

1;
