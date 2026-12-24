package Hearth::Identity::Store;
use v5.36;
use Digest::SHA qw(sha256_hex);
use JSON::PP ();
use Hearth::Util ();

# The SQL behind `hearth account`. One object per database handle; every method
# is one small statement or transaction. Emails are matched case-insensitively.

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }

sub find ($self, $email) {
    return $self->{dbh}->selectrow_hashref(
        'SELECT account_id, email, display_name, status, created_at, updated_at, disabled_at, deleted_at' . ($self->archived_col ? ', archived_at' : '')
        . ' FROM identity.accounts WHERE lower(email) = lower(?)', undef, $email);
}
# ...and by id (the API names an account by its id in admin paths)
sub find_by_id ($self, $id) {
    return undef unless defined $id && $id =~ /^\d+$/;
    my $a = $self->{dbh}->selectrow_hashref('SELECT email FROM identity.accounts WHERE account_id = ?', undef, $id) or return undef;
    return $self->find($a->{email});
}
# the row carries archived_at since identity 009; a database not migrated yet (a login node reading ahead of the
# leader's apply) is read without it. Checked once per handle.
sub archived_col ($self) {
    return $self->{archived_col} if defined $self->{archived_col};
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'archived_at'") };
    return $self->{archived_col} = $ok ? 1 : 0;
}

# the accounts: the active and disabled ones by default -- an archived account is out of the day-to-day lists, a
# deprovisioned one gone; status => 'archived' (any one status) lists those alone, all => 1 everything
sub list ($self, %o) {
    my (@where, @bind);
    if (defined $o{status}) { push @where, 'a.status = ?'; push @bind, $o{status} }
    elsif (!$o{all}) { push @where, "a.status IN ('active', 'disabled')" }
    my $where = @where ? 'WHERE ' . join(' AND ', @where) : '';
    return $self->{dbh}->selectall_arrayref(<<"SQL", { Slice => {} }, @bind);
SELECT a.account_id, a.email, a.display_name, a.status, a.created_at,
       coalesce(string_agg(r.role, ',' ORDER BY r.role), '') AS roles
  FROM identity.accounts a LEFT JOIN identity.account_roles r USING (account_id)
  $where
 GROUP BY a.account_id ORDER BY lower(a.email)
SQL
}
# the accounts whose address or name contains the text (case ignored): the ones whose address starts with it first,
# then by address, at most limit (10) -- what the admin page's search box asks for, two characters at a time.
# Deprovisioned accounts only with all => 1.
sub search ($self, $q, %o) {
    my $t = lc($q // '') =~ s/^\s+|\s+$//gr;
    return [] unless length $t;
    my $esc = $t =~ s/([\\%_])/\\$1/gr;
    my $where = $o{all} ? '' : "AND a.status <> 'deleted'";
    return $self->{dbh}->selectall_arrayref(<<"SQL", { Slice => {} }, "%$esc%", "%$esc%", "$esc%", int($o{limit} // 10) || 10);
SELECT a.account_id, a.email, a.display_name, a.status, a.created_at,
       coalesce(string_agg(r.role, ',' ORDER BY r.role), '') AS roles
  FROM identity.accounts a LEFT JOIN identity.account_roles r USING (account_id)
 WHERE (lower(a.email) LIKE ? OR lower(a.display_name) LIKE ?) $where
 GROUP BY a.account_id ORDER BY (lower(a.email) LIKE ?) DESC, lower(a.email) LIMIT ?
SQL
}
# how many accounts there are in each status: { active, disabled, archived, deleted }, every key present
sub counts ($self) {
    my %n = (active => 0, disabled => 0, archived => 0, deleted => 0);
    $n{ $_->[0] } = $_->[1] + 0 for @{ $self->{dbh}->selectall_arrayref('SELECT status, count(*) FROM identity.accounts GROUP BY status') };
    return \%n;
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
    # archived (identity 009) is a disabled account meant to stay so: the same lock, its own stamp, out of the lists
    my $stamp = $status eq 'disabled' ? 'disabled_at = now()' : $status eq 'archived' ? 'archived_at = now()' : $status eq 'deleted' ? 'deleted_at = now()'
              : 'disabled_at = NULL, deleted_at = NULL' . ($self->archived_col ? ', archived_at = NULL' : '');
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

# the display name, as the API's set-account changes it (the login page has no form for it); undef or '' clears it. The
# caller audits (account.renamed), saying through what.
sub set_display_name ($self, $id, $name) {
    $name = undef unless defined $name && length $name;
    $self->{dbh}->do('UPDATE identity.accounts SET display_name = ?, updated_at = now() WHERE account_id = ?', undef, $name, $id);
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
# the row carries where a block came from since identity 008 (blocked_at, blocked_via, blocked_link); a database
# not migrated yet (a login node reading ahead of the leader's apply) is read without them. Checked once per handle.
sub blocked_cols ($self) {
    return $self->{blocked_cols} if defined $self->{blocked_cols};
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'aliases' AND column_name = 'blocked_at'") };
    return $self->{blocked_cols} = $ok ? 1 : 0;
}
sub _alias_cols ($self, $prefix = '') { return $self->blocked_cols ? ", ${prefix}blocked_at, ${prefix}blocked_via, ${prefix}blocked_link" : '' }
sub aliases_of ($self, $id) {
    return @{ $self->{dbh}->selectall_arrayref('SELECT alias_id, address, forward_to, enabled, created_at' . $self->_alias_cols . ' FROM identity.aliases WHERE account_id = ? ORDER BY lower(address)', { Slice => {} }, $id) };
}
sub all_aliases ($self) {
    return @{ $self->{dbh}->selectall_arrayref('SELECT l.alias_id, l.address, l.forward_to, l.enabled, l.created_at, a.email FROM identity.aliases l JOIN identity.accounts a USING (account_id) ORDER BY lower(l.address)', { Slice => {} }) };
}
sub find_alias ($self, $address) {
    return $self->{dbh}->selectrow_hashref('SELECT l.alias_id, l.address, l.account_id, l.forward_to, l.enabled, a.email' . $self->_alias_cols('l.') . ' FROM identity.aliases l JOIN identity.accounts a USING (account_id) WHERE lower(l.address) = lower(?)', undef, $address);
}
# pause (mail to it is refused) or resume an alias. `via` (cli: hearth account alias disable) is recorded with the
# time as where the block came from; without it (an import carrying old blocks) nothing is said about that.
sub set_alias_enabled ($self, $address, $enabled, %o) {
    my $a = $self->find_alias($address) or return 0;
    $self->{dbh}->do('UPDATE identity.aliases SET enabled = ?' . $self->_blocked_set($enabled ? undef : $o{via}) . ' WHERE alias_id = ?', undef, ($enabled ? 1 : 0), $a->{alias_id});
    $self->_audit($a->{account_id}, $enabled ? 'alias.enabled' : 'alias.disabled', { address => $a->{address} });
    return 1;
}
sub add_alias ($self, $id, $address, $forward_to = undef) {
    my ($aid) = $self->{dbh}->selectrow_array('INSERT INTO identity.aliases (address, account_id, forward_to) VALUES (?, ?, ?) RETURNING alias_id', undef, $address, $id, $forward_to);
    $self->_audit($id, 'alias.added', { address => $address, forward_to => $forward_to });
    return $aid;
}
# What an address is to an account, as Postfix resolves it (Hearth::Mail's maps), or undef when it is
# not the account's: 'primary' (its own address), 'alias' (an exact row of its own, with the row),
# 'domain' (at the account's own domain -- ann@example.com owns everything @ann.example.com, when
# example.com is one of the mail domains given), 'catchall' (a catch-all row of its own covers the
# domain). An exact row of another account, or another account's address, is never the account's,
# whatever domain it sits at. The rule the block link, the account page and `hearth account alias`
# agree on; Hearth::Util::own_domain is the same rule for the domain.
sub address_kind ($self, $id, $address, $domains = undef) {
    my $addr = lc($address // '');
    return undef unless $addr =~ /^[^\s@]+@([^\s@]+\.[^\s@]+)$/;
    my $domain = $1;
    my $me = $self->{dbh}->selectrow_hashref('SELECT account_id, email FROM identity.accounts WHERE account_id = ?', undef, $id) or return undef;
    return { kind => 'primary' } if lc($me->{email}) eq $addr;
    return undef if $self->find($addr);                                    # another account's address
    if (my $a = $self->find_alias($addr)) { return $a->{account_id} == $id ? { kind => 'alias', alias => $a } : undef }
    # an explicit, enabled catch-all row for the domain wins over the own-domain rule, as in Postfix's alias map
    if (my $c = $self->find_alias("\@$domain")) { return $c->{account_id} == $id ? { kind => 'catchall', alias => $c } : undef if $c->{enabled} // 1 }
    my ($mine_domain) = lc($me->{email}) =~ /@(.+)$/;
    return { kind => 'domain' } if $domain eq Hearth::Util::own_domain($me->{email}) && (!$domains || grep { $_ eq $mine_domain } @$domains);
    return undef;
}

# Block an address of the account's: pause the alias a message came to, or -- for an address at the
# account's own domain, or one only its catch-all matched -- add it as an exact alias, paused (the
# exact address beats the domain and the catch-all, so they go on working for everything else).
# One event, alias.blocked, says how it came about and through what (via: block_link, the mail's
# link; page, the account page; cli), and the row remembers the same with the time (identity 008) and,
# via a link, the link's token (`link`), so the link's page can say "blocked <when> from this message's
# link". Returns 'paused' or 'added'; dies when the address is not the account's to block ($domains: the
# mail domains, as address_kind takes them).
sub block_alias ($self, $id, $address, %o) {
    my $addr = lc $address;
    my $dbh = $self->{dbh};
    my $k = $self->address_kind($id, $addr, $o{domains});
    die "$addr is an account's own address\n" if $k && $k->{kind} eq 'primary';
    die "$addr is not one of your addresses\n" unless $k;
    my $a = $k->{alias} && $k->{kind} eq 'alias' ? $k->{alias} : undef;
    $dbh->begin_work;
    my $via = $o{via} // 'block_link';
    my $link = ($via eq 'block_link' && defined $o{link} && $o{link} =~ /^[0-9a-f]{64}$/) ? $o{link} : undef;
    my $how = eval {
        my $how;
        if ($a) { $dbh->do('UPDATE identity.aliases SET enabled = false' . $self->_blocked_set($via, $link) . ' WHERE alias_id = ?', undef, $a->{alias_id}); $how = 'paused' }
        elsif ($self->blocked_cols) { $dbh->do('INSERT INTO identity.aliases (address, account_id, enabled, blocked_at, blocked_via, blocked_link) VALUES (?, ?, false, now(), ?, ?)', undef, $addr, $id, $via, $link); $how = 'added' }
        else    { $dbh->do('INSERT INTO identity.aliases (address, account_id, enabled) VALUES (?, ?, false)', undef, $addr, $id); $how = 'added' }
        $self->_audit($id, 'alias.blocked', { address => $addr, via => $via, how => $how, ($k->{kind} ne 'alias' ? (kind => $k->{kind}) : ()), (defined $link ? (link => substr($link, 0, 8)) : ()) });
        $dbh->commit;
        $how;
    };
    if (!defined $how) { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" }
    return $how;
}
# ...and let it through again: the paused row of the account's is resumed. Returns 1, or 0 when there
# is no such paused row of theirs (nothing was blocked).
sub unblock_alias ($self, $id, $address, %o) {
    my $addr = lc $address;
    my $a = $self->find_alias($addr);
    return 0 unless $a && $a->{account_id} == $id && !($a->{enabled} // 1);
    $self->{dbh}->do('UPDATE identity.aliases SET enabled = true' . $self->_blocked_set(undef) . ' WHERE alias_id = ?', undef, $a->{alias_id});
    $self->_audit($id, 'alias.unblocked', { address => $addr, via => ($o{via} // 'page') });
    return 1;
}
# the SET clause for where a block came from: via and (a link's) token with the time, or cleared (undef via: an
# unblock, or a pause that says nothing of itself); nothing before identity 008. The values are literals of ours.
sub _blocked_set ($self, $via, $link = undef) {
    return '' unless $self->blocked_cols;
    return ', blocked_at = NULL, blocked_via = NULL, blocked_link = NULL' unless defined $via;
    die "bad via '$via'\n" unless $via =~ /^[a-z_]{1,32}$/;
    return ", blocked_at = now(), blocked_via = '$via', blocked_link = " . (defined $link && $link =~ /^[0-9a-f]{64}$/ ? "'$link'" : 'NULL');
}
sub remove_alias ($self, $address) {
    my $a = $self->find_alias($address) or return 0;
    $self->{dbh}->do('DELETE FROM identity.aliases WHERE alias_id = ?', undef, $a->{alias_id});
    $self->_audit($a->{account_id}, 'alias.removed', { address => $a->{address} });
    return 1;
}

# the audit log, newest first: everything, or one account's (by the address an event names -- failed sign-ins carry
# the email, not an account id); before => an audit_id gives the rows older than that one (the API pages with it)
sub _audit_where ($self, %o) {
    my (@where, @bind);
    if (defined $o{email}) {
        push @where, "(acc.email IS NOT NULL AND lower(acc.email) = lower(?) OR a.details->>'email' = lower(?))";
        push @bind, $o{email}, $o{email};
    }
    if (defined $o{before} && $o{before} =~ /^\d+$/) { push @where, 'a.audit_id < ?'; push @bind, $o{before} + 0 }
    return (\@where, \@bind);
}
sub audit_rows ($self, %o) {
    my ($w, $b) = $self->_audit_where(%o);
    my (@where, @bind) = (@$w, @$b);
    my $sql = 'SELECT a.audit_id, a.at, a.event, a.account_id, a.details::text AS details, acc.email FROM identity.audit a LEFT JOIN identity.accounts acc USING (account_id)'
            . (@where ? ' WHERE ' . join(' AND ', @where) : '') . ' ORDER BY a.at DESC, a.audit_id DESC LIMIT ?';
    return @{ $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, @bind, $o{limit} // 50) };
}
# how many rows there are of the same selection (the API's envelope says the total)
sub audit_count ($self, %o) {
    my ($w, $b) = $self->_audit_where(%o);
    my ($n) = $self->{dbh}->selectrow_array('SELECT count(*) FROM identity.audit a LEFT JOIN identity.accounts acc USING (account_id)' . (@$w ? ' WHERE ' . join(' AND ', @$w) : ''), undef, @$b);
    return $n + 0;
}

sub purge_sessions ($self) {
    my $n = $self->{dbh}->do('DELETE FROM identity.sessions WHERE expires_at < now()') + 0;
    eval { $self->{dbh}->do('DELETE FROM identity.oauth_codes WHERE expires_at < now()'); $self->{dbh}->do('DELETE FROM identity.oauth_tokens WHERE expires_at < now()') };
    return $n;
}

# ---- OAuth2: the login service is the provider, Roundcube the first client (schema 007) ----
# Clients are registered by the feature that needs one (webmail at prepare); codes live minutes and are
# taken once; tokens are bound to the session that issued them and die with it.
# 1: the tables exist, 0: they do not (an older identity schema), undef: the database could not be asked (the
# handle is dead, the server away) -- a caller must not take undef for 0 and undo something on it.
sub oauth_table_ok ($self) {
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('identity.oauth_clients') IS NOT NULL") };
    return undef if $@;
    return $ok ? 1 : 0;
}
# is the handle still connected (a fresh store is made when not)
sub alive ($self) { return eval { $self->{dbh}->ping } ? 1 : 0 }
sub oauth_client ($self, $id) {
    return $self->{dbh}->selectrow_hashref('SELECT client_id, name, secret_hash, redirect_uri, created_at FROM identity.oauth_clients WHERE client_id = ?', undef, $id);
}
sub oauth_clients ($self) {
    return @{ $self->{dbh}->selectall_arrayref('SELECT client_id, name, redirect_uri, created_at FROM identity.oauth_clients ORDER BY client_id', { Slice => {} }) };
}
sub set_oauth_client ($self, %c) {
    $self->{dbh}->do(<<'SQL', undef, $c{client_id}, $c{name}, sha256_hex($c{secret}), $c{redirect_uri});
INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES (?, ?, ?, ?)
ON CONFLICT (client_id) DO UPDATE SET name = EXCLUDED.name, secret_hash = EXCLUDED.secret_hash, redirect_uri = EXCLUDED.redirect_uri
SQL
    return 1;
}
sub remove_oauth_client ($self, $id) { return $self->{dbh}->do('DELETE FROM identity.oauth_clients WHERE client_id = ?', undef, $id) + 0 }
sub oauth_client_ok ($self, $id, $secret) {
    my $c = $self->oauth_client($id) or return undef;
    return (defined $secret && Hearth::Util::same_string(sha256_hex($secret), $c->{secret_hash})) ? $c : undef;
}
sub create_oauth_code ($self, %c) {
    $self->{dbh}->do('INSERT INTO identity.oauth_codes (code_hash, client_id, session_id, account_id, redirect_uri, expires_at) VALUES (?, ?, ?, ?, ?, now() + make_interval(mins => ?))',
        undef, sha256_hex($c{code}), $c{client_id}, $c{session_id}, $c{account_id}, $c{redirect_uri}, ($c{minutes} // 5) + 0);
    return 1;
}
# the code is spent as it is read: a second exchange of the same code gets nothing
sub take_oauth_code ($self, $raw) {
    return undef unless defined $raw && length $raw;
    return $self->{dbh}->selectrow_hashref('DELETE FROM identity.oauth_codes WHERE code_hash = ? AND expires_at > now() RETURNING client_id, session_id, account_id, redirect_uri', undef, sha256_hex($raw));
}
sub create_oauth_token ($self, %t) {
    $self->{dbh}->do('INSERT INTO identity.oauth_tokens (token_hash, kind, client_id, session_id, account_id, expires_at) VALUES (?, ?, ?, ?, ?, now() + make_interval(secs => ?))',
        undef, sha256_hex($t{token}), $t{kind}, $t{client_id}, $t{session_id}, $t{account_id}, $t{seconds} + 0);
    return 1;
}
# a live token of that kind with its account: the token, its session and the account must all be good
sub oauth_token ($self, $raw, $kind) {
    return undef unless defined $raw && length $raw;
    return $self->{dbh}->selectrow_hashref(<<'SQL', undef, sha256_hex($raw), $kind);
SELECT t.token_hash, t.kind, t.client_id, t.session_id, t.account_id, extract(epoch FROM t.expires_at)::bigint AS expires, a.email, a.display_name
  FROM identity.oauth_tokens t JOIN identity.sessions s USING (session_id) JOIN identity.accounts a ON a.account_id = t.account_id
 WHERE t.token_hash = ? AND t.kind = ? AND t.expires_at > now() AND s.expires_at > now() AND a.status = 'active'
SQL
}
sub delete_oauth_token ($self, $raw) { return $self->{dbh}->do('DELETE FROM identity.oauth_tokens WHERE token_hash = ?', undef, sha256_hex($raw // '')) + 0 }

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

sub _random ($n) { return Hearth::Util::random_token($n, 'alnum') }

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
 ORDER BY 1, 2, 3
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
