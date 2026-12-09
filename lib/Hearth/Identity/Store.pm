package Hearth::Identity::Store;
use v5.36;
use Digest::SHA qw(sha256_hex);
use JSON::PP ();

# The SQL behind `hearth account`. One object per database handle; every method
# is one small statement or transaction. Emails are matched case-insensitively.

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }

sub find ($self, $email) {
    return $self->{dbh}->selectrow_hashref(
        'SELECT account_id, email, display_name, status, created_at, updated_at, disabled_at, deleted_at FROM identity.accounts WHERE lower(email) = lower(?)',
        undef, $email);
}

sub list ($self, %o) {
    my $where = $o{all} ? '' : "WHERE a.status <> 'deleted'";
    return $self->{dbh}->selectall_arrayref(<<"SQL", { Slice => {} });
SELECT a.account_id, a.email, a.display_name, a.status, a.created_at,
       coalesce(string_agg(r.role, ',' ORDER BY r.role), '') AS roles
  FROM identity.accounts a LEFT JOIN identity.account_roles r USING (account_id)
  $where
 GROUP BY a.account_id ORDER BY lower(a.email)
SQL
}

sub roles_of ($self, $id) {
    return map { $_->[0] } @{ $self->{dbh}->selectall_arrayref('SELECT role FROM identity.account_roles WHERE account_id = ? ORDER BY role', undef, $id) };
}
sub known_roles ($self) {
    return @{ $self->{dbh}->selectall_arrayref('SELECT role, description FROM identity.roles ORDER BY role', { Slice => {} }) };
}

sub create ($self, %a) {
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    my $id = eval {
        my ($id) = $dbh->selectrow_array('INSERT INTO identity.accounts (email, display_name) VALUES (?, ?) RETURNING account_id', undef, $a{email}, $a{display_name});
        $dbh->do('INSERT INTO identity.credentials (account_id, kind, secret_hash) VALUES (?, ?, ?)', undef, $id, 'password', $a{secret_hash}) if defined $a{secret_hash};
        $dbh->do('INSERT INTO identity.account_roles (account_id, role) VALUES (?, ?)', undef, $id, $_) for @{ $a{roles} // [] };
        $self->_audit($id, 'account.created', { email => $a{email}, roles => $a{roles} // [] });
        $dbh->commit;
        $id;
    };
    if (!defined $id) { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" }
    return $id;
}

sub set_password ($self, $id, $hash) {
    $self->{dbh}->do(<<'SQL', undef, $id, $hash);
INSERT INTO identity.credentials (account_id, kind, secret_hash) VALUES (?, 'password', ?)
ON CONFLICT (account_id, kind) DO UPDATE SET secret_hash = EXCLUDED.secret_hash, created_at = now()
SQL
    $self->_audit($id, 'password.set', {});
    return 1;
}

sub password_hash ($self, $id) {
    my ($h) = $self->{dbh}->selectrow_array("SELECT secret_hash FROM identity.credentials WHERE account_id = ? AND kind = 'password'", undef, $id);
    return $h;
}

sub set_status ($self, $id, $status) {
    my $dbh = $self->{dbh};
    my $stamp = $status eq 'disabled' ? 'disabled_at = now()' : $status eq 'deleted' ? 'deleted_at = now()' : 'disabled_at = NULL, deleted_at = NULL';
    $dbh->begin_work;
    eval {
        $dbh->do("UPDATE identity.accounts SET status = ?, updated_at = now(), $stamp WHERE account_id = ?", undef, $status, $id);
        if ($status ne 'active') {
            $dbh->do('DELETE FROM identity.sessions WHERE account_id = ?', undef, $id);
            $dbh->do('DELETE FROM identity.credentials WHERE account_id = ?', undef, $id) if $status eq 'deleted';
        }
        $self->_audit($id, "account.$status", {});
        $dbh->commit;
        1;
    } or do { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" };
    return 1;
}

sub grant  ($self, $id, $role) { $self->{dbh}->do('INSERT INTO identity.account_roles (account_id, role) VALUES (?, ?) ON CONFLICT DO NOTHING', undef, $id, $role); $self->_audit($id, 'role.granted', { role => $role }); 1 }
sub revoke ($self, $id, $role) { $self->{dbh}->do('DELETE FROM identity.account_roles WHERE account_id = ? AND role = ?', undef, $id, $role); $self->_audit($id, 'role.revoked', { role => $role }); 1 }

# ---- sessions (the login service) ----
sub create_session ($self, %s) {
    $self->{dbh}->do('INSERT INTO identity.sessions (session_id, account_id, expires_at, client) VALUES (?, ?, now() + make_interval(days => ?), ?)',
        undef, $s{session_id}, $s{account_id}, $s{days} // 30, $s{client});
    $self->_audit($s{account_id}, 'login.ok', { client => $s{client} });
    return 1;
}
# the live session with its account, or undef (expired, unknown, or the account is not active)
sub session ($self, $id) {
    return $self->{dbh}->selectrow_hashref(<<'SQL', undef, $id);
SELECT s.session_id, s.account_id, s.expires_at, s.created_at, s.last_seen_at, s.client, a.email, a.display_name, a.status,
       coalesce((SELECT string_agg(r.role, ',' ORDER BY r.role) FROM identity.account_roles r WHERE r.account_id = a.account_id), '') AS roles
  FROM identity.sessions s JOIN identity.accounts a USING (account_id)
 WHERE s.session_id = ? AND s.expires_at > now() AND a.status = 'active'
SQL
}
sub touch_session ($self, $id) { $self->{dbh}->do('UPDATE identity.sessions SET last_seen_at = now() WHERE session_id = ? AND last_seen_at < now() - interval \'5 minutes\'', undef, $id); 1 }
sub delete_session ($self, $id) {
    my $s = $self->{dbh}->selectrow_hashref('SELECT account_id FROM identity.sessions WHERE session_id = ?', undef, $id);
    return 0 unless $s;
    $self->{dbh}->do('DELETE FROM identity.sessions WHERE session_id = ?', undef, $id);
    $self->_audit($s->{account_id}, 'logout', {});
    return 1;
}
sub login_failed ($self, $email, $client) { $self->_audit(undef, 'login.failed', { email => lc $email, client => $client }); 1 }
# failed sign-ins in the last N minutes for this address or from this client (the throttle)
sub recent_failures ($self, $email, $client, $minutes = 15) {
    my ($n) = $self->{dbh}->selectrow_array(<<'SQL', undef, $minutes, lc $email, $client // '');
SELECT count(*) FROM identity.audit
 WHERE event = 'login.failed' AND at > now() - make_interval(mins => ?)
   AND (details->>'email' = ? OR details->>'client' = ?)
SQL
    return $n + 0;
}
sub login_throttled ($self, $email, $client) { $self->_audit(undef, 'login.throttled', { email => lc $email, client => $client }); 1 }
sub basic_ok ($self, $id, $client) { $self->_audit($id, 'login.basic', { client => $client }); 1 }
# an account's live sessions, newest first
sub sessions_of ($self, $id) {
    return @{ $self->{dbh}->selectall_arrayref('SELECT session_id, created_at, expires_at, last_seen_at, client FROM identity.sessions WHERE account_id = ? AND expires_at > now() ORDER BY last_seen_at DESC', { Slice => {} }, $id) };
}
# "sign out everywhere else": every session of the account but one; returns how many went
sub delete_other_sessions ($self, $id, $keep) {
    my $n = $self->{dbh}->do('DELETE FROM identity.sessions WHERE account_id = ? AND session_id <> ?', undef, $id, $keep // '') + 0;
    $self->_audit($id, 'sessions.cleared', { count => $n }) if $n;
    return $n;
}
sub count_sessions ($self) { my ($n) = $self->{dbh}->selectrow_array('SELECT count(*) FROM identity.sessions WHERE expires_at > now()'); return $n + 0 }

# ---- aliases ----
sub aliases_of ($self, $id) {
    return @{ $self->{dbh}->selectall_arrayref('SELECT alias_id, address, forward_to, enabled, created_at FROM identity.aliases WHERE account_id = ? ORDER BY lower(address)', { Slice => {} }, $id) };
}
sub all_aliases ($self) {
    return @{ $self->{dbh}->selectall_arrayref('SELECT l.alias_id, l.address, l.forward_to, l.enabled, l.created_at, a.email FROM identity.aliases l JOIN identity.accounts a USING (account_id) ORDER BY lower(l.address)', { Slice => {} }) };
}
sub find_alias ($self, $address) {
    return $self->{dbh}->selectrow_hashref('SELECT l.alias_id, l.address, l.account_id, l.forward_to, l.enabled, a.email FROM identity.aliases l JOIN identity.accounts a USING (account_id) WHERE lower(l.address) = lower(?)', undef, $address);
}
# pause (mail to it is refused) or resume an alias
sub set_alias_enabled ($self, $address, $enabled) {
    my $a = $self->find_alias($address) or return 0;
    $self->{dbh}->do('UPDATE identity.aliases SET enabled = ? WHERE alias_id = ?', undef, ($enabled ? 1 : 0), $a->{alias_id});
    $self->_audit($a->{account_id}, $enabled ? 'alias.enabled' : 'alias.disabled', { address => $a->{address} });
    return 1;
}
sub add_alias ($self, $id, $address, $forward_to = undef) {
    my ($aid) = $self->{dbh}->selectrow_array('INSERT INTO identity.aliases (address, account_id, forward_to) VALUES (?, ?, ?) RETURNING alias_id', undef, $address, $id, $forward_to);
    $self->_audit($id, 'alias.added', { address => $address, forward_to => $forward_to });
    return $aid;
}
# The click-to-block link: pause the alias a message came to, or -- for an address only the
# account's catch-all matched -- add it as an exact alias, paused (exact beats catch-all, so the
# catch-all no longer takes it). One event, alias.blocked, says how it came about. Returns
# 'paused' or 'added'; dies when the alias is somebody else's or the address is an account.
sub block_alias ($self, $id, $address) {
    my $addr = lc $address;
    my $dbh = $self->{dbh};
    my $a = $self->find_alias($addr);
    die "$addr is not your alias\n" if $a && $a->{account_id} != $id;
    die "$addr is an account's own address\n" if !$a && $self->find($addr);
    $dbh->begin_work;
    my $how = eval {
        my $how;
        if ($a) { $dbh->do('UPDATE identity.aliases SET enabled = false WHERE alias_id = ?', undef, $a->{alias_id}); $how = 'paused' }
        else    { $dbh->do('INSERT INTO identity.aliases (address, account_id, enabled) VALUES (?, ?, false)', undef, $addr, $id); $how = 'added' }
        $self->_audit($id, 'alias.blocked', { address => $addr, via => 'block_link', how => $how });
        $dbh->commit;
        $how;
    };
    if (!defined $how) { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" }
    return $how;
}
sub remove_alias ($self, $address) {
    my $a = $self->find_alias($address) or return 0;
    $self->{dbh}->do('DELETE FROM identity.aliases WHERE alias_id = ?', undef, $a->{alias_id});
    $self->_audit($a->{account_id}, 'alias.removed', { address => $a->{address} });
    return 1;
}

# the audit log, newest first: everything, or one account's (by id, or by the address an
# event names -- failed sign-ins carry the email, not an account id)
sub audit_rows ($self, %o) {
    my (@where, @bind);
    if (defined $o{email}) {
        push @where, "(acc.email IS NOT NULL AND lower(acc.email) = lower(?) OR a.details->>'email' = lower(?))";
        push @bind, $o{email}, $o{email};
    }
    my $sql = 'SELECT a.audit_id, a.at, a.event, a.account_id, a.details::text AS details, acc.email FROM identity.audit a LEFT JOIN identity.accounts acc USING (account_id)'
            . (@where ? ' WHERE ' . join(' AND ', @where) : '') . ' ORDER BY a.at DESC, a.audit_id DESC LIMIT ?';
    return @{ $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, @bind, $o{limit} // 50) };
}

sub purge_sessions ($self) {
    return $self->{dbh}->do('DELETE FROM identity.sessions WHERE expires_at < now()') + 0;
}

# ---- one-time links: a password reset asked for on the sign-in page, an invitation to a new account ----
# Only the token's SHA-256 is stored; the token travels in the mail (or is handed over) and is
# spent on first use. One live link of a kind per account: a new one ends the earlier ones.
sub create_token ($self, $id, $kind, $hours) {
    my $raw = _random(48);
    $self->{dbh}->do('UPDATE identity.tokens SET used_at = now() WHERE account_id = ? AND kind = ? AND used_at IS NULL', undef, $id, $kind);
    $self->{dbh}->do('INSERT INTO identity.tokens (token_hash, account_id, kind, expires_at) VALUES (?, ?, ?, now() + make_interval(hours => ?))', undef, sha256_hex($raw), $id, $kind, $hours + 0);
    $self->_audit($id, "token.$kind", { hours => $hours + 0 });
    return $raw;
}
# the live token with its account, or undef (unknown, spent, expired)
sub token ($self, $raw) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/;
    return $self->{dbh}->selectrow_hashref(<<'SQL', undef, sha256_hex($raw));
SELECT t.token_hash, t.account_id, t.kind, t.expires_at, a.email, a.display_name, a.status
  FROM identity.tokens t JOIN identity.accounts a USING (account_id)
 WHERE t.token_hash = ? AND t.used_at IS NULL AND t.expires_at > now()
SQL
}
sub spend_token ($self, $raw) {
    my $n = $self->{dbh}->do('UPDATE identity.tokens SET used_at = now() WHERE token_hash = ? AND used_at IS NULL', undef, sha256_hex($raw // ''));
    return ($n && $n ne '0E0') ? 1 : 0;
}
sub purge_tokens ($self) {
    my $n = $self->{dbh}->do("DELETE FROM identity.tokens WHERE expires_at < now() - interval '7 days' OR used_at < now() - interval '7 days'");
    return $n eq '0E0' ? 0 : $n + 0;
}
sub reset_requested ($self, $email, $client) { $self->_audit(undef, 'reset.requested', { email => lc $email, client => $client }); 1 }
# reset links asked for from this client lately (the throttle on /forgot)
sub recent_token_requests ($self, $client, $minutes = 15) {
    my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM identity.audit WHERE event = 'reset.requested' AND at > now() - make_interval(mins => ?) AND details->>'client' = ?", undef, $minutes, $client // '');
    return $n + 0;
}
sub mail_failed ($self, $id, $what, $error) { $self->_audit($id, 'mail.failed', { what => $what, error => "$error" =~ s/\s+$//r }); 1 }

sub _random ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

# The deprovision walk: every table with a foreign key to identity.accounts,
# with its ON DELETE rule and how many rows belong to this account.
sub owned_rows ($self, $id) {
    my $fks = $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} });
SELECT n.nspname AS schema, c.relname AS table, a.attname AS column,
       CASE con.confdeltype WHEN 'c' THEN 'CASCADE' WHEN 'n' THEN 'SET NULL' WHEN 'a' THEN 'NO ACTION' WHEN 'r' THEN 'RESTRICT' WHEN 'd' THEN 'SET DEFAULT' END AS on_delete
  FROM pg_constraint con
  JOIN pg_class c ON c.oid = con.conrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = con.conkey[1]
 WHERE con.contype = 'f' AND con.confrelid = 'identity.accounts'::regclass AND array_length(con.conkey, 1) = 1
 ORDER BY 1, 2
SQL
    for my $fk (@$fks) {
        my ($n) = $self->{dbh}->selectrow_array(sprintf('SELECT count(*) FROM %s.%s WHERE %s = ?', _q($fk->{schema}), _q($fk->{table}), _q($fk->{column})), undef, $id);
        $fk->{rows} = $n + 0;
    }
    return $fks;
}

# Tables anywhere with an account_id column that do NOT reference
# identity.accounts with CASCADE or SET NULL: the §K rule's offenders.
sub schema_offenders ($self) {
    return $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} });
SELECT n.nspname AS schema, c.relname AS table,
       (SELECT CASE con.confdeltype WHEN 'c' THEN 'CASCADE' WHEN 'n' THEN 'SET NULL' ELSE 'other' END
          FROM pg_constraint con
         WHERE con.conrelid = c.oid AND con.contype = 'f' AND con.confrelid = 'identity.accounts'::regclass
           AND a.attnum = ANY (con.conkey) LIMIT 1) AS on_delete
  FROM pg_attribute a
  JOIN pg_class c ON c.oid = a.attrelid AND c.relkind = 'r'
  JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE a.attname = 'account_id' AND NOT a.attisdropped
   AND n.nspname NOT IN ('pg_catalog', 'information_schema')
   AND NOT (n.nspname = 'identity' AND c.relname = 'accounts')
   AND coalesce((SELECT CASE con.confdeltype WHEN 'c' THEN 1 WHEN 'n' THEN 1 ELSE 0 END
                   FROM pg_constraint con
                  WHERE con.conrelid = c.oid AND con.contype = 'f' AND con.confrelid = 'identity.accounts'::regclass
                    AND a.attnum = ANY (con.conkey) LIMIT 1), 0) = 0
 ORDER BY 1, 2
SQL
}

sub purge ($self, $id) {
    $self->_audit($id, 'account.purged', {});
    return $self->{dbh}->do('DELETE FROM identity.accounts WHERE account_id = ?', undef, $id) + 0;
}

sub count ($self) {
    my ($all, $active) = $self->{dbh}->selectrow_array("SELECT count(*), count(*) FILTER (WHERE status = 'active') FROM identity.accounts");
    return ($all + 0, $active + 0);
}

sub _audit ($self, $id, $event, $details) {
    $self->{dbh}->do('INSERT INTO identity.audit (account_id, event, details) VALUES (?, ?, ?::jsonb)', undef, $id, $event, JSON::PP->new->canonical->encode($details));
}
sub _q ($ident) { return '"' . ($ident =~ s/"/""/gr) . '"' }
sub _clean ($e) { $e = "$e"; $e =~ s/\s+/ /g; $e =~ s/\s*at \S+ line \d+\.?\s*$//; $e =~ s/^DBD::Pg::\S+ failed: //; return $e }

1;
