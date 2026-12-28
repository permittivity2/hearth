package Hearth::Quotas;
use v5.36;

# The limits of mail and the drive as the suite's database holds them, for whoever reads them from
# another node: the login daemon's admin page runs on nodes that run neither mail nor the drive
# (docs/login.md, "Limits"), and all three share one database. Two features, one shape each:
#
#   <f>.quotas    account_id, quota_mb        one row per account with a limit of its own (0 = unlimited);
#                                              everyone else has the feature's default (mail 001, drive 001)
#   <f>.usage     account_id, bytes, ...       what each account holds: the mailboxes as Dovecot last reported them
#                                              (mail 004: bytes, messages, counted_at); the drive's is the sum of its
#                                              file rows (usage_source below; drive.usage, 003, is the old tree
#                                              layout's running total and is read only for a folder not converted yet)
#   <f>.settings  key, value                   default_quota_mb: the feature's effective default
#                                              (features.<f>.quota, 100 GB unless set), recorded by the
#                                              feature's node at every apply so a node without its config can
#                                              show it (mail 004, drive 006)
#
# Everything here is SQL on a handle the caller owns (the suite's role, which owns the tables); a schema that
# is not in the database (the suite runs no mail) answers undef, never dies. The mail and drive modules keep
# their own stores for what only they do; this is the view both share with the admin page, the doctor and
# the exporter.

my %ITEMS = (mail => 'messages', drive => 'files');     # what the usage table counts beside the bytes
sub features () { return sort keys %ITEMS }
sub items_word ($f) { return $ITEMS{$f} }

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }

sub _feature ($f) { die "Hearth::Quotas: unknown feature '$f'\n" unless $ITEMS{ $f // '' }; return $f }
sub _reg ($self, $table) { my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('$table') IS NOT NULL") }; return $ok ? 1 : 0 }

# is the feature's quota table in the database? (the suite runs the feature somewhere and it applied at least once)
sub table_ok    ($self, $f) { return $self->_reg(_feature($f) . '.quotas') }
sub usage_ok    ($self, $f) { return $self->_reg(_feature($f) . '.usage') }
# the drive's rows (drive 007: the tree in drive.items) are in the database -- once seen, for the life of the handle
sub drive_rows_ok ($self) { return $self->{drive_rows_ok} ||= $self->_reg('drive.locks') }
# where a feature's usage is read from: <f>.usage -- except the drive's, whose rows ARE the truth (docs/drive.md, "The layout
# on disk"): an account with a root row in drive.items is summed from its file rows (the trash included); a drive.usage row is
# read only for an account without one (a folder a suite upgraded from 0.98 has not converted yet, which serves nothing until
# it is). A table expression with the columns of <f>.usage (account_id, bytes, <items>, counted_at); it needs an alias in a FROM.
sub usage_source ($f, $rows_ok = 0) {
    return "$f.usage" unless $f eq 'drive' && $rows_ok;
    return <<'SQL';
(SELECT u.account_id, u.bytes, u.files, u.counted_at, u.stale FROM drive.usage u
  WHERE NOT EXISTS (SELECT 1 FROM drive.items r WHERE r.account_id = u.account_id AND r.parent_id IS NULL AND r.name = '')
 UNION ALL
 SELECT r.account_id, coalesce(sum(i.size), 0)::bigint AS bytes, count(i.item_id)::bigint AS files, now() AS counted_at, false AS stale
   FROM drive.items r LEFT JOIN drive.items i ON i.account_id = r.account_id AND NOT i.is_dir AND i.blob IS NOT NULL
  WHERE r.parent_id IS NULL AND r.name = '' GROUP BY r.account_id)
SQL
}
sub _usage_from ($self, $f) { return usage_source($f, $f eq 'drive' ? $self->drive_rows_ok : 0) }
sub settings_ok ($self, $f) { return $self->_reg(_feature($f) . '.settings') }

# ---- the default: what the feature's config says, recorded where other nodes can read it -----------------------
sub default_mb ($self, $f) {
    _feature($f);
    my ($v) = eval { $self->{dbh}->selectrow_array("SELECT value FROM $f.settings WHERE key = 'default_quota_mb'") };
    return defined $v && $v =~ /^\d+$/ ? $v + 0 : undef;
}
# 1 when the row was written or changed, 0 when it said this already, undef without the settings table
sub record_default ($self, $f, $mb) {
    _feature($f);
    return undef unless $self->settings_ok($f);
    my $have = $self->default_mb($f);
    return 0 if defined $have && $have == int $mb;
    $self->{dbh}->do("INSERT INTO $f.settings (key, value) VALUES ('default_quota_mb', ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()", undef, '' . int $mb);
    return 1;
}

# ---- the per-account rows ------------------------------------------------------------------------------------
sub quotas ($self, $f) {
    _feature($f);
    return { map { $_->[0] => $_->[1] + 0 } @{ $self->{dbh}->selectall_arrayref("SELECT account_id, quota_mb FROM $f.quotas") } };
}
sub quota_for ($self, $f, $id) {
    _feature($f);
    my ($mb) = $self->{dbh}->selectrow_array("SELECT quota_mb FROM $f.quotas WHERE account_id = ?", undef, $id);
    return defined $mb ? $mb + 0 : undef;
}
sub set_quota ($self, $f, $id, $mb) {
    _feature($f);
    $self->{dbh}->do("INSERT INTO $f.quotas (account_id, quota_mb) VALUES (?, ?) ON CONFLICT (account_id) DO UPDATE SET quota_mb = EXCLUDED.quota_mb, updated_at = now()", undef, $id, int $mb);
    return 1;
}
sub clear_quota ($self, $f, $id) { _feature($f); return $self->{dbh}->do("DELETE FROM $f.quotas WHERE account_id = ?", undef, $id) + 0 }

# when the feature's usage was last counted, as an epoch: the newest counted_at of its rows; undef without rows or the table
sub last_counted ($self, $f) {
    _feature($f);
    my ($t) = eval { $self->{dbh}->selectrow_array("SELECT extract(epoch FROM max(counted_at))::bigint FROM $f.usage") };
    return defined $t && $t =~ /^\d+$/ ? $t + 0 : undef;
}
# { account_id => { bytes, items, age } }: age in seconds since the count; {} without the usage table
sub usages ($self, $f) {
    my $items = $ITEMS{ _feature($f) };
    my $rows = eval { $self->{dbh}->selectall_arrayref("SELECT account_id, bytes, $items AS items, extract(epoch FROM now() - counted_at)::bigint AS age FROM " . $self->_usage_from($f) . " AS us", { Slice => {} }) } // [];
    return { map { $_->{account_id} => { bytes => $_->{bytes} + 0, items => $_->{items} + 0, age => $_->{age} + 0 } } @$rows };
}
# one account's row: { bytes, items, age (seconds since the count) }, or undef (never counted, or no usage table)
sub usage_for ($self, $f, $id) {
    my $items = $ITEMS{ _feature($f) };
    my $r = eval { $self->{dbh}->selectrow_hashref("SELECT bytes, $items AS items, extract(epoch FROM now() - counted_at)::bigint AS age FROM " . $self->_usage_from($f) . " AS us WHERE account_id = ?", undef, $id) } or return undef;
    return { bytes => $r->{bytes} + 0, items => $r->{items} + 0, age => $r->{age} + 0 };
}
# the mail feature's record of one mailbox (the drive keeps its own running total through Hearth::Drive::Store)
sub set_usage ($self, $f, $id, $bytes, $items) {
    my $col = $ITEMS{ _feature($f) };
    $self->{dbh}->do("INSERT INTO $f.usage (account_id, bytes, $col) VALUES (?, ?, ?) ON CONFLICT (account_id) DO UPDATE SET bytes = EXCLUDED.bytes, $col = EXCLUDED.$col, counted_at = now()", undef, $id, int $bytes, int $items);
    return 1;
}

# the limit that holds for an account: its own row, else the default given (or the recorded one); 0 = unlimited
sub limit_mb ($self, $own, $default) { return $own // $default // 0 }
# over the limit? (a limit of 0 is no limit)
sub over ($limit_mb, $bytes) { return ($limit_mb && defined $bytes && $bytes > $limit_mb * 1048576) ? 1 : 0 }
# how full a limit is, in percent: one decimal under 10 (0.4), whole above (37); undef for no limit (0) or no count
sub percent ($limit_mb, $bytes) {
    return undef unless $limit_mb && defined $bytes;
    my $p = $bytes / ($limit_mb * 1048576) * 100;
    return $p >= 10 ? int($p + 0.5) : int($p * 10 + 0.5) / 10;
}

# one account's own space -- what the account page's "Your space" block and the API's account answer say (docs/login.md,
# "Your space"): { mail => { bytes, items, age, limit_mb, own (1: a limit of its own, 0: the suite's default), default_mb,
# percent, over }, drive => { ... } }. A feature whose tables are not in the database is absent; bytes, items and age are
# undef for one never counted; limit_mb 0 is unlimited (also when no node of the feature has recorded its default yet).
sub space ($self, $id) {
    my %out;
    for my $f (features()) {
        next unless eval { $self->table_ok($f) };
        my $own = eval { $self->quota_for($f, $id) };
        my $default = eval { $self->default_mb($f) };
        my $u = eval { $self->usage_for($f, $id) };
        my $limit = $self->limit_mb($own, $default);
        my $bytes = $u ? $u->{bytes} : undef;
        $out{$f} = { bytes => $bytes, items => ($u ? $u->{items} : undef), age => ($u ? $u->{age} : undef), limit_mb => $limit + 0,
                     own => defined $own ? 1 : 0, default_mb => $default, percent => percent($limit, $bytes), over => over($limit, $bytes) };
    }
    return \%out;
}

# everything the admin page shows for a feature, or undef when the feature's schema is not in the database:
# { default_mb (undef until a node of the feature applied since 0.88.0), rows => { account_id => { quota_mb (the account's
# own, or undef), bytes, items, age, limit_mb, over } } } -- rows for every account with a quota or a usage row
sub summary ($self, $f) {
    return undef unless $self->table_ok(_feature($f));
    my $default = $self->default_mb($f);
    my $q = eval { $self->quotas($f) } // {};
    my $u = $self->usages($f);
    my %rows;
    for my $id (keys %$q, keys %$u) {
        next if $rows{$id};
        my $limit = $self->limit_mb($q->{$id}, $default);
        $rows{$id} = { quota_mb => $q->{$id}, bytes => $u->{$id}{bytes}, items => $u->{$id}{items}, age => $u->{$id}{age}, limit_mb => $limit, over => over($limit, $u->{$id}{bytes}) };
    }
    return { default_mb => $default, rows => \%rows };
}

# the accounts over their limit, with their addresses: [ { account_id, email, bytes, limit_mb } ] sorted by address --
# for the doctor on a node of the feature, which passes its own default (its config is the truth there)
sub over_quota ($self, $f, $default_mb) {
    _feature($f);
    my $q = $self->quotas($f);
    my $u = $self->usages($f);
    my %email = map { $_->[0] => $_->[1] } @{ $self->{dbh}->selectall_arrayref("SELECT account_id, lower(email) FROM identity.accounts WHERE status = 'active'") };
    my @over;
    for my $id (sort keys %$u) {
        my $limit = $self->limit_mb($q->{$id}, $default_mb);
        next unless over($limit, $u->{$id}{bytes}) && defined $email{$id};
        push @over, { account_id => $id, email => $email{$id}, bytes => $u->{$id}{bytes}, items => $u->{$id}{items}, limit_mb => $limit };
    }
    return sort { $a->{email} cmp $b->{email} } @over;
}

1;
