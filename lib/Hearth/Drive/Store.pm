package Hearth::Drive::Store;
use v5.36;

# The SQL behind the drive's quotas (drive.quotas): one row per account that
# has its own limit; everyone else has features.drive.quota.

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }

# is the drive schema in place? (the daemon may run before the first apply migrated it)
sub table_ok ($self) {
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('drive.quotas') IS NOT NULL") };
    return $ok ? 1 : 0;
}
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

1;
