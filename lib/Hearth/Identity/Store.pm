package Hearth::Identity::Store;
use v5.36;
use Digest::SHA qw(sha256_hex);
use JSON::PP ();
use Hearth::Util ();
use Hearth::Identity::TOTP ();
use Crypt::PRNG ();

# The SQL behind `hearth account`. One object per database handle; every method
# is one small statement or transaction. Emails are matched case-insensitively.

# key => the login secret (the tests): what the second factor's app keys are sealed with; read from its file otherwise
sub new ($class, %o) { return bless { dbh => $o{dbh}, key => $o{key} }, $class }
sub dbh ($self) { $self->{dbh} }

sub find ($self, $email) {
    return $self->{dbh}->selectrow_hashref(
        'SELECT account_id, email, display_name, status, created_at, updated_at, disabled_at, deleted_at' . ($self->archived_col ? ', archived_at' : '') . ($self->api_cols ? ', recovery_email' : '')
        . ($self->mf_cols ? ', recovery_email_confirmed_at, second_factor_required' : '')
        . ($self->grace_cols ? ', second_factor_required_since, floor(extract(epoch FROM second_factor_required_since))::bigint AS second_factor_required_epoch' : '')
        . ($self->standing_col ? ', standing, standing_reason, standing_at, invited_by' : '')
        . ($self->lock_cols ? ', locked_at, locked_why' : '')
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
# ...and recovery_email, with sessions.via and user_agent and the token columns, since identity 010 (the API). Checked
# once per handle.
sub api_cols ($self) {
    return $self->{api_cols} if defined $self->{api_cols};
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'sessions' AND column_name = 'via'") };
    return $self->{api_cols} = $ok ? 1 : 0;
}
# ...and sessions.second_factor_at (the second factor's tables with it) since identity 011. Checked once per handle.
sub sf_cols ($self) {
    return $self->{sf_cols} if defined $self->{sf_cols};
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'sessions' AND column_name = 'second_factor_at'") };
    return $self->{sf_cols} = $ok ? 1 : 0;
}
# ...and accounts.recovery_email_confirmed_at and second_factor_required (the mail factor's and the trusted browsers'
# tables with them) since identity 013. Checked once per handle.
sub mf_cols ($self) {
    return $self->{mf_cols} if defined $self->{mf_cols};
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'recovery_email_confirmed_at'") };
    return $self->{mf_cols} = $ok ? 1 : 0;
}
# ...and accounts.second_factor_required_since with sessions.enrol_only (the grace period and the enrolment-only session)
# since identity 014. Checked once per handle.
sub grace_cols ($self) {
    return $self->{grace_cols} if defined $self->{grace_cols};
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'second_factor_required_since'") };
    return $self->{grace_cols} = $ok ? 1 : 0;
}
# ...and accounts.standing (good, limited, banned: docs/invites.md) with invited_by and the invites' tables since identity 015.
# Checked once per handle.
sub standing_col ($self) {
    return $self->{standing_col} if defined $self->{standing_col};
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'standing'") };
    return $self->{standing_col} = $ok ? 1 : 0;
}
# ...and identity.settings with sessions.second_factor_until (the realm's settings, the step-up's own expiry) since
# identity 019. Checked once per handle.
sub settings_cols ($self) {
    return $self->{settings_cols} if defined $self->{settings_cols};
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'sessions' AND column_name = 'second_factor_until'") };
    return $self->{settings_cols} = $ok ? 1 : 0;
}
# ...and accounts.locked_at (the lock; Hearth::Identity::Lock) with the security notices' tables since identity 030. Checked
# once per handle. Every door that signs someone in asks it: a locked account opens nothing
sub lock_cols ($self) {
    return $self->{lock_cols} if defined $self->{lock_cols};
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'locked_at'") };
    return $self->{lock_cols} = $ok ? 1 : 0;
}
sub _not_locked ($self, $p = 'a.') { return $self->lock_cols ? " AND ${p}locked_at IS NULL" : '' }
# ...and identity.devices with sessions.device_id and oauth_tokens.device_id since identity 029 (Hearth::Identity::Devices).
# Checked once per handle.
sub devices_col ($self) {
    return $self->{devices_col} if defined $self->{devices_col};
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'oauth_tokens' AND column_name = 'device_id'") };
    return $self->{devices_col} = $ok ? 1 : 0;
}
# an account's standing by its id: good, limited or banned ('good' before identity 015, or for no such row) -- the share
# links ask it, a limited or banned owner's links are paused
sub standing_of ($self, $id) {
    return 'good' unless defined $id && $self->standing_col;
    my ($s) = $self->{dbh}->selectrow_array('SELECT standing FROM identity.accounts WHERE account_id = ?', undef, $id);
    return $s // 'good';
}
# the second factor's columns a list row carries since identity 014: required, since when (as unix seconds), and the
# confirmed kinds as 'totp,mail' -- the admin page marks an account that must enrol and has not
sub _sf_list_cols ($self) {
    return '' unless $self->grace_cols;
    return ", a.second_factor_required, floor(extract(epoch FROM a.second_factor_required_since))::bigint AS second_factor_required_epoch,\n"
         . "       (SELECT string_agg(f.kind, ',' ORDER BY f.kind) FROM identity.second_factors f WHERE f.account_id = a.account_id AND f.confirmed_at IS NOT NULL) AS second_factor_kinds";
}

# the accounts: the active and disabled ones by default -- an archived account is out of the day-to-day lists, a
# deprovisioned one gone; status => 'archived' (any one status) lists those alone, all => 1 everything
sub list ($self, %o) {
    my (@where, @bind);
    if (defined $o{status}) { push @where, 'a.status = ?'; push @bind, $o{status} }
    elsif (!$o{all}) { push @where, "a.status IN ('active', 'disabled')" }
    my $where = @where ? 'WHERE ' . join(' AND ', @where) : '';
    my $sf = $self->_sf_list_cols;
    return $self->{dbh}->selectall_arrayref(<<"SQL", { Slice => {} }, @bind);
SELECT a.account_id, a.email, a.display_name, a.status, a.created_at,
       coalesce(string_agg(r.role, ',' ORDER BY r.role), '') AS roles$sf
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
    my $sf = $self->_sf_list_cols;
    return $self->{dbh}->selectall_arrayref(<<"SQL", { Slice => {} }, "%$esc%", "%$esc%", "$esc%", int($o{limit} // 10) || 10);
SELECT a.account_id, a.email, a.display_name, a.status, a.created_at,
       coalesce(string_agg(r.role, ',' ORDER BY r.role), '') AS roles$sf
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

# the accounts (not deleted) and the alias rows (and how many of those are blocked) by the domain of the address: { 'example.com'
# => { accounts, aliases, blocked }, 'ann.example.com' => { aliases, blocked }, ... } -- the admin's list of mail domains adds up a
# domain and the own domains under it
sub domain_counts ($self) {
    my %n;
    for my $r (@{ $self->{dbh}->selectall_arrayref(q{SELECT lower(split_part(email, '@', 2)), count(*) FROM identity.accounts WHERE status <> 'deleted' GROUP BY 1}) }) { $n{ $r->[0] }{accounts} = $r->[1] + 0 }
    for my $r (@{ $self->{dbh}->selectall_arrayref(q{SELECT lower(split_part(address, '@', 2)), count(*), count(*) FILTER (WHERE NOT enabled) FROM identity.aliases GROUP BY 1}) }) { $n{ $r->[0] }{aliases} = $r->[1] + 0; $n{ $r->[0] }{blocked} = $r->[2] + 0 }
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
        # an administrator is required to have a second factor from the start (admin_second_factor => 0: the realm switched that off)
        $self->require_second_factor($id, reason => 'the admin role', _via(%a)) if (grep { $_ eq 'admin' } @{ $a{roles} // [] }) && ($a{admin_second_factor} // 1) && $self->grace_cols;
        $dbh->commit;
        $id;
    };
    if (!defined $id) { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" }
    return $id;
}

# %o: via => 'api' (and token => its name, for a personal token) says the API did it; the page and the cli say nothing
sub set_password ($self, $id, $hash, %o) {
    $self->{dbh}->do(<<'SQL', undef, $id, $hash);
INSERT INTO identity.credentials (account_id, kind, secret_hash) VALUES (?, 'password', ?)
ON CONFLICT (account_id, kind) DO UPDATE SET secret_hash = EXCLUDED.secret_hash, created_at = now()
SQL
    $self->touch_access($id);
    $self->_audit($id, 'password.set', { _via(%o) });
    # a mail program signed in with the old password keeps its open connection until Dovecot is told (docs/login.md "What a
    # new password ends"): the mail vip holder ends them within the minute
    $self->kick_mail($id, 'password') unless $o{no_kick} || ($o{link} // '') eq 'invite';
    return 1;
}
# accounts.updated_at moves whenever the account's row OR its credentials change (a new password, a revocation, a lock, a
# status change): a daemon that remembers an answer about a credential for a while (the webdav daemon's 60 s) reads it
# once per request and drops its memory when it moved (docs/login.md "What a new password ends")
sub touch_access ($self, $id) { $self->{dbh}->do('UPDATE identity.accounts SET updated_at = now() WHERE account_id = ?', undef, $id); 1 }
# { status, locked_at, updated_at } of an account, as text -- what a cache compares (undef: no such account)
sub access_stamp ($self, $id) {
    return undef unless defined $id && $id =~ /^\d+$/;
    return $self->{dbh}->selectrow_hashref('SELECT status, locked_at::text AS locked_at, updated_at::text AS updated_at FROM identity.accounts WHERE account_id = ?', undef, $id);
}
# The open IMAP and submission connections of the account end: a request of kind mail.kick-account for the node that holds
# the mail vip (Hearth::Mail::request_kick_account runs `doveadm kick` and flushes Dovecot's auth cache there, within the
# minute). Queued by every path that ends credentials -- a new password, revoke_access (a reset, a lock, "also disconnect",
# an administrator), a suspension -- once: a queued row for the same address is not doubled. Never dies, never fails the
# caller (a realm without the fleet schema has no queue: nothing happens). Answers the request's id, or undef.
sub kick_mail ($self, $id, $reason = 'access') {
    return undef unless defined $id;
    my $dbh = $self->{dbh};
    return undef unless $dbh->{AutoCommit};      # inside a caller's transaction: it queues after its commit (revoke_access does)
    my $rid = eval {
        my ($ok) = $dbh->selectrow_array("SELECT to_regclass('fleet.requests') IS NOT NULL");
        return undef unless $ok;
        my ($email) = $dbh->selectrow_array('SELECT lower(email) FROM identity.accounts WHERE account_id = ?', undef, $id);
        return undef unless defined $email;
        my ($queued) = $dbh->selectrow_array(q{SELECT request_id FROM fleet.requests WHERE kind = 'mail.kick-account' AND state = 'queued' AND args->>'email' = ? LIMIT 1}, undef, $email);
        return $queued if $queued;
        require Hearth::Fleet::Requests;
        Hearth::Fleet::Requests->new(dbh => $dbh)->add(kind => 'mail.kick-account', args => { email => $email, account_id => $id + 0, reason => $reason }, asked_by => 'hearth');
    };
    return $rid;
}
# the via/token/link details of an audit row, from a verb's options (via => 'api', token => a personal token's name,
# link => the one-time link's kind that set a password): only what was given
sub _via (%o) { return map { defined $o{$_} ? ($_ => $o{$_}) : () } qw(via token link) }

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
    # a suspended, archived or deleted account's open mail connections end too (its next sign-in is refused already)
    $self->kick_mail($id, $status) if $status ne 'active';
    return 1;
}

# the display name, as the API's set-account changes it (the login page has no form for it); undef or '' clears it. The
# caller audits (account.renamed), saying through what.
sub set_display_name ($self, $id, $name) {
    $name = undef unless defined $name && length $name;
    $self->{dbh}->do('UPDATE identity.accounts SET display_name = ?, updated_at = now() WHERE account_id = ?', undef, $name, $id);
    return 1;
}

# grant: the admin role brings the second factor's requirement with it (docs/login.md "The second factor": the grace runs from
# now) unless admin_second_factor => 0 says the realm asks its administrators for none; revoke leaves the mark as it is (an
# operator lifts it with hearth account 2fa require --off)
sub grant  ($self, $id, $role, %o) {
    $self->{dbh}->do('INSERT INTO identity.account_roles (account_id, role) VALUES (?, ?) ON CONFLICT DO NOTHING', undef, $id, $role);
    $self->_audit($id, 'role.granted', { role => $role, _via(%o) });
    $self->require_second_factor($id, reason => 'the admin role', _via(%o)) if $role eq 'admin' && ($o{admin_second_factor} // 1) && $self->grace_cols;
    return 1;
}
sub revoke ($self, $id, $role, %o) { $self->{dbh}->do('DELETE FROM identity.account_roles WHERE account_id = ? AND role = ?', undef, $id, $role); $self->_audit($id, 'role.revoked', { role => $role, _via(%o) }); 1 }

# ---- sessions (the login service) ----
# A session's id at rest (docs/login.md "Sessions"): the cookie holds a random id; the row may hold the id itself (every
# session made before, and every one made while the realm's setting session_ids_hashed is off) or 'sha256:' and the
# hex SHA-256 of it, so a copy of the database (a dump, a backup, a reader of the table) holds nothing a browser can
# present: a cookie is letters and digits only, never the colon. Every lookup by a cookie asks for both forms, so the
# two live side by side; `hearth account sessions hash` turns the setting on (once every node of the realm runs this
# version) and rewrites the plain rows in place. Every other method takes the row's own session_id, which matches the
# second form of the pair.
sub session_key ($id) { return 'sha256:' . sha256_hex($id // '') }
sub _sid_pair ($id) { return (session_key($id), $id // '') }
# whether new sessions are stored hashed: the realm's setting (identity 019), off until `hearth account sessions hash`
sub sessions_hashed ($self) { return (($self->setting('session_ids_hashed') // '') eq '1') ? 1 : 0 }
# via ('api') and user_agent (identity 010) are the API's: written only when given, so a page sign-in reads nothing
# ahead of a migration. Answers the id as stored (the row's session_id: what a token or a challenge hangs from).
sub create_session ($self, %s) {
    my $api = (defined $s{via} || defined $s{user_agent}) ? 1 : 0;
    # enrol_only (identity 014): the account must have a second factor, the grace has run, and it has none -- this session may
    # do nothing but enrol one (written only when asked for, so nothing is read ahead of the migration)
    my $limited = $s{enrol_only} ? 1 : 0;
    # device_id (identity 029): the device the client named at the sign-in -- written only when given
    my $dev = defined $s{device_id} ? 1 : 0;
    my $stored = $self->sessions_hashed ? session_key($s{session_id}) : $s{session_id};
    $self->{dbh}->do('INSERT INTO identity.sessions (session_id, account_id, expires_at, client' . ($api ? ', via, user_agent' : '') . ($limited ? ', enrol_only' : '') . ($dev ? ', device_id' : '') . ') VALUES (?, ?, now() + make_interval(days => ?), ?' . ($api ? ', ?, ?' : '') . ($limited ? ', true' : '') . ($dev ? ', ?' : '') . ')',
        undef, $stored, $s{account_id}, $s{days} // 30, $s{client}, ($api ? ($s{via}, $s{user_agent}) : ()), ($dev ? ($s{device_id}) : ()));
    # factor: how the sign-in proved the second factor (totp | mail | recovery), or 'trusted' when a trusted browser stood in for it
    $self->_audit($s{account_id}, 'login.ok', { client => $s{client}, (defined $s{via} ? (via => $s{via}) : ()), (defined $s{factor} ? (factor => $s{factor}) : ()), ($limited ? (enrol_only => 1) : ()) });
    return $stored;
}
# the enrolment-only session is through: a factor was confirmed on it
sub clear_enrol_only ($self, $sid) { return $self->grace_cols ? $self->{dbh}->do('UPDATE identity.sessions SET enrol_only = false WHERE session_id IN (?, ?) AND enrol_only', undef, _sid_pair($sid)) + 0 : 0 }
# the session proved the second factor at its sign-in: its second_factor_at is now (the admin page's gate and the API's
# step-up read it), no audit row of its own -- the login.ok row says how (factor => ...)
sub session_proved ($self, $sid) {
    return $self->{dbh}->do('UPDATE identity.sessions SET second_factor_at = now(), second_factor_until = now() + make_interval(secs => ?) WHERE session_id IN (?, ?)', undef, $self->step_up_seconds, _sid_pair($sid)) && 1 if $self->settings_cols;
    $self->{dbh}->do('UPDATE identity.sessions SET second_factor_at = now() WHERE session_id IN (?, ?)', undef, _sid_pair($sid)); 1
}
# the live session with its account, or undef (expired, unknown, or the account is not active); second_factor_epoch
# (identity 011) says when the session last proved the second factor, as unix seconds, undef when it never did;
# second_factor_until_epoch (identity 019) when that proof runs out (step_up_live reads the two). $id is the cookie's
# value: a stored hash ('sha256:...') presented as a cookie never resolves
sub session ($self, $id) {
    return undef unless defined $id && length $id && $id !~ /:/;
    my $recovery = $self->api_cols ? 'a.recovery_email, ' : '';
    my $sf = $self->sf_cols ? 'extract(epoch FROM s.second_factor_at)::bigint AS second_factor_epoch, ' : '';
    $sf .= 'extract(epoch FROM s.second_factor_until)::bigint AS second_factor_until_epoch, ' if $sf && $self->settings_cols;
    my $mf = $self->mf_cols ? 'a.recovery_email_confirmed_at, a.second_factor_required, ' : '';
    my $gr = $self->grace_cols ? 's.enrol_only, a.second_factor_required_since, floor(extract(epoch FROM a.second_factor_required_since))::bigint AS second_factor_required_epoch, ' : '';
    my $sd = $self->standing_col ? 'a.standing, a.standing_reason, ' : '';
    return $self->{dbh}->selectrow_hashref(<<"SQL", undef, _sid_pair($id));
SELECT s.session_id, s.account_id, s.expires_at, s.created_at, extract(epoch FROM s.created_at)::bigint AS created_epoch, s.last_seen_at, s.client, a.email, a.display_name, a.status, $recovery$sf$mf$gr$sd
       coalesce((SELECT string_agg(r.role, ',' ORDER BY r.role) FROM identity.account_roles r WHERE r.account_id = a.account_id), '') AS roles
  FROM identity.sessions s JOIN identity.accounts a USING (account_id)
 WHERE s.session_id IN (?, ?) AND s.expires_at > now() AND a.status = 'active'@{[ $self->_not_locked ]}
 LIMIT 1
SQL
}
sub touch_session ($self, $id) { $self->{dbh}->do('UPDATE identity.sessions SET last_seen_at = now() WHERE session_id IN (?, ?) AND last_seen_at < now() - interval \'5 minutes\'', undef, _sid_pair($id)); 1 }
sub delete_session ($self, $id, %o) {
    my $s = $self->{dbh}->selectrow_hashref('SELECT session_id, account_id FROM identity.sessions WHERE session_id IN (?, ?) LIMIT 1', undef, _sid_pair($id));
    return 0 unless $s;
    $self->{dbh}->do('DELETE FROM identity.sessions WHERE session_id = ?', undef, $s->{session_id});
    $self->_audit($s->{account_id}, 'logout', { _via(%o) });
    return 1;
}
# `hearth account sessions hash`: new sessions are stored hashed from now on, and every live session still stored as
# its plain id is rewritten as its hash -- in one transaction per session, the row copied under the new id, the tokens,
# codes and second-factor challenges that hang from it moved over, the old row deleted (the foreign keys have no ON
# UPDATE, so the id is never updated in place). Nobody is signed out: the cookie still finds its row. Expired rows are
# deleted rather than rewritten. Answers { hashed, left, expired }.
sub hash_sessions ($self) {
    die "the realm's settings are not in the database yet (identity 019): sudo hearth apply on an identity node\n" unless $self->settings_cols;
    my $dbh = $self->{dbh};
    $dbh->do("INSERT INTO identity.settings (name, value, updated_at, updated_by) VALUES ('session_ids_hashed', '1', now(), 'hearth account sessions hash') ON CONFLICT (name) DO UPDATE SET value = '1', updated_at = now(), updated_by = EXCLUDED.updated_by");
    my $expired = $dbh->do("DELETE FROM identity.sessions WHERE expires_at < now() AND session_id NOT LIKE 'sha256:%'") + 0;
    my $plain = $dbh->selectcol_arrayref("SELECT session_id FROM identity.sessions WHERE session_id NOT LIKE 'sha256:%'");
    my @cols = map { $_->[0] } @{ $dbh->selectall_arrayref("SELECT column_name FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'sessions' AND column_name <> 'session_id' ORDER BY ordinal_position") };
    my $list = join ', ', map { qq{"$_"} } @cols;
    my @children = grep { my $t = $_; scalar $dbh->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = ? AND column_name = 'session_id'", undef, $t) } qw(oauth_codes oauth_tokens second_factor_challenges);
    my ($n, $left) = (0, 0);
    for my $old (@$plain) {
        my $new = session_key($old);
        $dbh->begin_work;
        my $ok = eval {
            my $moved = $dbh->do("INSERT INTO identity.sessions (session_id, $list) SELECT ?, $list FROM identity.sessions WHERE session_id = ?", undef, $new, $old) + 0;
            if ($moved) {
                $dbh->do("UPDATE identity.$_ SET session_id = ? WHERE session_id = ?", undef, $new, $old) for @children;
                $dbh->do('DELETE FROM identity.sessions WHERE session_id = ?', undef, $old);
            }
            $dbh->commit; $moved;
        };
        if (!defined $ok) { eval { $dbh->rollback }; $left++ } elsif ($ok) { $n++ }
    }
    $self->_audit(undef, 'sessions.hashed', { hashed => $n, left => $left, expired => $expired });
    return { hashed => $n, left => $left, expired => $expired };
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
# the failures from this client alone: whether the person at this address is the guesser (the throttle above counts
# the account's too, so an account under attack from elsewhere is throttled for its owner as well)
sub recent_failures_from ($self, $client, $minutes = 15) {
    my ($n) = $self->{dbh}->selectrow_array(<<'SQL', undef, $minutes, $client // '');
SELECT count(*) FROM identity.audit
 WHERE event = 'login.failed' AND at > now() - make_interval(mins => ?) AND details->>'client' = ?
SQL
    return $n + 0;
}
# the failures for this address alone, from any client: the account-wide limit (features.login.max_failures_account, 50 by
# default -- Hearth::Identity::Throttle), counted apart from the client's own so that guesses from many addresses cannot
# lock an account out at the client's number (security review 2026-12-30, #6)
sub recent_failures_for ($self, $email, $minutes = 15) {
    my ($n) = $self->{dbh}->selectrow_array(<<'SQL', undef, $minutes, lc($email // ''));
SELECT count(*) FROM identity.audit
 WHERE event = 'login.failed' AND at > now() - make_interval(mins => ?) AND details->>'email' = ?
SQL
    return $n + 0;
}
sub login_throttled ($self, $email, $client) { $self->_audit(undef, 'login.throttled', { email => lc $email, client => $client }); 1 }
# a good HTTP Basic check (remembered ten minutes); %more says what opened it: app_password => <id>, service => (identity 031)
sub basic_ok ($self, $id, $client, %more) { $self->_audit($id, 'login.basic', { client => $client, %more }); 1 }
# an account's live sessions, newest first
sub sessions_of ($self, $id) {
    return @{ $self->{dbh}->selectall_arrayref('SELECT session_id, created_at, expires_at, last_seen_at, client' . ($self->api_cols ? ', via, user_agent' : '') . ' FROM identity.sessions WHERE account_id = ? AND expires_at > now() ORDER BY last_seen_at DESC', { Slice => {} }, $id) };
}
# "sign out everywhere else": every session of the account but one; returns how many went
sub delete_other_sessions ($self, $id, $keep, %o) {
    my $n = $self->{dbh}->do('DELETE FROM identity.sessions WHERE account_id = ? AND session_id <> ?', undef, $id, $keep // '') + 0;
    $self->_audit($id, 'sessions.cleared', { count => $n, _via(%o) }) if $n;
    return $n;
}
# What a new password takes with it (docs/login.md "What a new password ends"; security review 2026-12-30, #2): every
# session but keep (the row's own id; '' keeps none) with the sign-in, admin and webmail tokens that hang from them,
# every personal API token, every app the account allowed in through OAuth (consent, tokens, refresh tokens, codes),
# every trusted browser and every open second-factor challenge but the kept session's -- in one transaction. Answers
# { sessions, tokens, apps, browsers } (how many of each went) and audits access.revoked with those counts and the
# reason (reset | change | admin | cli), via and the like riding along. A table a database does not have yet (an older
# schema) counts 0. tokens => 0, apps => 0, browsers => 0 leave that kind alone (a reset under the realm's settings,
# Hearth::Identity::Security: reset_revokes_*); the sessions always go.
sub revoke_access ($self, $id, %o) {
    my $keep = $o{keep} // '';
    my $dbh = $self->{dbh};
    my %n = (sessions => 0, tokens => 0, apps => 0, browsers => 0);
    my $did = sub ($sql, @b) { my $r = $dbh->do($sql, undef, @b); return (!$r || $r eq '0E0') ? 0 : $r + 0 };
    # inside a caller's transaction (Hearth::Identity::Lock::lock) it writes in that one: the lock and its revocations hold or
    # fall together
    my $own = $dbh->{AutoCommit};
    $dbh->begin_work if $own;
    eval {
        $n{sessions} = $did->('DELETE FROM identity.sessions WHERE account_id = ? AND session_id <> ?', $id, $keep);
        # a reset link still in some mailbox must not set a password after this: whoever asked for it (an intruder holding
        # the mailbox open) is what the revocation is for (the review of 2026-12-31, S9)
        $n{reset_links} = $did->("UPDATE identity.tokens SET used_at = now() WHERE account_id = ? AND kind = 'reset' AND used_at IS NULL", $id);
        my %on = map { $_ => ($o{$_} // 1) ? 1 : 0 } qw(tokens apps browsers);
        $n{tokens} = $did->("DELETE FROM identity.oauth_tokens WHERE account_id = ? AND kind = 'personal'", $id) if $on{tokens} && $self->api_cols;
        # app passwords (identity 031) go with the personal tokens: credentials a program holds, made while signed in -- a lock,
        # a reset (reset_revokes_tokens) or "also disconnect" must not leave one an intruder made behind
        if ($on{tokens} && eval { require Hearth::Identity::AppPasswords; Hearth::Identity::AppPasswords::ready($dbh) }) {
            $n{app_passwords} = $did->('UPDATE identity.app_passwords SET revoked_at = now(), revoked_why = ? WHERE account_id = ? AND revoked_at IS NULL', 'revoked with the account\'s ' . ($o{reason} // 'access'), $id);
        }
        if ($on{apps} && $self->oauth_app_cols) {
            ($n{apps}) = $dbh->selectrow_array('SELECT count(*) FROM identity.oauth_consents WHERE account_id = ?', undef, $id);
            $n{apps} += 0;
            my $apps = "(SELECT client_id FROM identity.oauth_clients WHERE kind = 'app')";
            $did->("DELETE FROM identity.oauth_tokens WHERE account_id = ? AND (kind = 'app' OR client_id IN $apps)", $id);
            $did->("DELETE FROM identity.oauth_codes WHERE account_id = ? AND client_id IN $apps", $id);
            $did->('DELETE FROM identity.oauth_consents WHERE account_id = ?', $id);
        }
        if ($self->mf_cols) {
            $n{browsers} = $did->('DELETE FROM identity.trusted_browsers WHERE account_id = ?', $id) if $on{browsers};
            # an open sign-in challenge was made on the old password: it goes whatever the settings say
            $did->('DELETE FROM identity.second_factor_challenges WHERE account_id = ? AND (session_id IS NULL OR session_id <> ?)', $id, $keep);
        }
        $self->touch_access($id);
        $self->_audit($id, 'access.revoked', { %n, (map { defined $o{$_} ? ($_ => $o{$_}) : () } qw(reason by)), _via(%o) });
        $dbh->commit if $own;
        1;
    } or do { my $e = $@; eval { $dbh->rollback } if $own; die _clean($e) . "\n" };
    # the open mail connections go with the rest (the vip holder ends them within the minute); inside a caller's transaction
    # the caller queues it after its commit (Lock::lock does)
    $self->kick_mail($id, $o{reason} // 'access') if $own;
    return \%n;
}
# The owner's own password change WITHOUT "also disconnect" (docs/login.md "What a new password ends"): the sessions go
# as before, and so do the personal API tokens and app passwords made in the last `hours` (24): the time someone else
# holding the password could have made one. Older ones -- the owner's long-standing programs -- stay. Answers
# { tokens, app_passwords } (how many went); audited access.revoked with reason change-recent. Nothing is kicked here:
# the caller's set_password did.
sub revoke_recent_credentials ($self, $id, %o) {
    my $hours = ($o{hours} // 24) + 0;
    my $dbh = $self->{dbh};
    my %n = (tokens => 0, app_passwords => 0);
    my $did = sub ($sql, @b) { my $r = $dbh->do($sql, undef, @b); return (!$r || $r eq '0E0') ? 0 : $r + 0 };
    $n{tokens} = $did->("DELETE FROM identity.oauth_tokens WHERE account_id = ? AND kind = 'personal' AND created_at > now() - make_interval(hours => ?)", $id, $hours) if $self->api_cols;
    if (eval { require Hearth::Identity::AppPasswords; Hearth::Identity::AppPasswords::ready($dbh) }) {
        $n{app_passwords} = $did->('UPDATE identity.app_passwords SET revoked_at = now(), revoked_why = ? WHERE account_id = ? AND revoked_at IS NULL AND created_at > now() - make_interval(hours => ?)',
                                   "made in the $hours hours before the password changed", $id, $hours);
    }
    $self->touch_access($id) if $n{tokens} || $n{app_passwords};
    $self->_audit($id, 'access.revoked', { %n, reason => 'change-recent', hours => $hours, _via(%o) }) if $n{tokens} || $n{app_passwords};
    return \%n;
}
# the same counts in words, for a page or a terminal: "2 other sessions signed out, 1 personal API token revoked, ..."
# ('nothing else was signed in' when all are 0)
sub revoked_words ($n, %o) {
    my $s = $o{all} ? 'session' : 'other session';
    my @w = map { my ($k, $one, $what) = @$_; my $v = $n->{$k} // 0; $v ? "$v $one" . ($v == 1 ? '' : 's') . " $what" : () }
            [sessions => $s, 'signed out'], [tokens => 'personal API token', 'revoked'], [app_passwords => 'app password', 'revoked'], [apps => 'connected app', 'disconnected'], [browsers => 'trusted browser', 'forgotten'];
    return @w ? join(', ', @w) : 'nothing else was signed in';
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
# the email, not an account id); before => an audit_id gives the rows older than that one (the API pages with it);
# event => one event alone (the account page's last step-ups)
sub _audit_where ($self, %o) {
    my (@where, @bind);
    if (defined $o{email}) {
        push @where, "(acc.email IS NOT NULL AND lower(acc.email) = lower(?) OR a.details->>'email' = lower(?))";
        push @bind, $o{email}, $o{email};
    }
    if (defined $o{event}) { push @where, 'a.event = ?'; push @bind, $o{event} }
    if (defined $o{before} && $o{before} =~ /^\d+$/) { push @where, 'a.audit_id < ?'; push @bind, $o{before} + 0 }
    if (defined $o{since} && $o{since} =~ /^\d+$/) { push @where, 'a.at >= to_timestamp(?)'; push @bind, $o{since} + 0 }   # unix seconds: the rows since that moment (the security facts count a day)
    return (\@where, \@bind);
}
sub audit_rows ($self, %o) {
    my ($w, $b) = $self->_audit_where(%o);
    my @where = @$w; my @bind = @$b;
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
# how many rows of each event the same selection holds: { event => count } (hearth security facts: the last day by event)
sub audit_event_counts ($self, %o) {
    my ($w, $b) = $self->_audit_where(%o);
    my $rows = $self->{dbh}->selectall_arrayref('SELECT a.event, count(*) FROM identity.audit a LEFT JOIN identity.accounts acc USING (account_id)' . (@$w ? ' WHERE ' . join(' AND ', @$w) : '') . ' GROUP BY a.event ORDER BY a.event', undef, @$b);
    return { map { $_->[0] => $_->[1] + 0 } @$rows };
}
# how many accounts hold each role: { role => count }
sub role_counts ($self) {
    return { map { $_->[0] => $_->[1] + 0 } @{ $self->{dbh}->selectall_arrayref('SELECT role, count(*) FROM identity.account_roles GROUP BY role ORDER BY role') } };
}
# the live tokens by kind (personal, access, refresh, admin, app ...): { kind => count }; {} on a database without the table
sub token_counts ($self) {
    my $rows = eval { $self->{dbh}->selectall_arrayref('SELECT kind, count(*) FROM identity.oauth_tokens WHERE expires_at > now() GROUP BY kind ORDER BY kind') } // [];
    return { map { $_->[0] => $_->[1] + 0 } @$rows };
}

sub purge_sessions ($self) {
    my $n = $self->{dbh}->do('DELETE FROM identity.sessions WHERE expires_at < now()') + 0;
    eval { $self->{dbh}->do('DELETE FROM identity.oauth_codes WHERE expires_at < now()'); $self->{dbh}->do('DELETE FROM identity.oauth_tokens WHERE expires_at < now()') };
    # the second factor's leftovers (identity 013): a challenge an hour past its end, a trusted browser past its 30 days
    eval { $self->{dbh}->do("DELETE FROM identity.second_factor_challenges WHERE expires_at < now() - interval '1 hour'"); $self->{dbh}->do('DELETE FROM identity.trusted_browsers WHERE expires_at < now()') };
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
# the client row; since identity 012 (oauth_app_cols) with kind (suite | app), public, redirect_uris (a list: the one URI of a
# suite client, every one a registered app gave), client_uri, logo_uri, scope, registered_by, last_used_at
sub oauth_client ($self, $id) {
    my $c = $self->{dbh}->selectrow_hashref('SELECT client_id, name, secret_hash, redirect_uri, created_at' . ($self->oauth_app_cols ? ', kind, public, redirect_uris::text AS redirect_uris, client_uri, logo_uri, scope, registered_by, last_used_at' : '') . ' FROM identity.oauth_clients WHERE client_id = ?', undef, $id) or return undef;
    return _client_row($c);
}
# a row as the callers read it: kind suite unless said, redirect_uris a list (decoded; the one redirect_uri when the row has none)
sub _client_row ($c) {
    $c->{kind} //= 'suite';
    $c->{public} = ($c->{public} // 0) ? 1 : 0;
    my $list = defined $c->{redirect_uris} && !ref $c->{redirect_uris} ? eval { JSON::PP->new->decode($c->{redirect_uris}) } : $c->{redirect_uris};
    $c->{redirect_uris} = ref $list eq 'ARRAY' && @$list ? $list : [ grep { defined && length } $c->{redirect_uri} ];
    return $c;
}
# the OAuth 2.1 columns for apps (identity 012: oauth_clients.kind, oauth_consents, the PKCE columns); a database not migrated
# yet is read without them. Checked once per handle.
sub oauth_app_cols ($self) {
    return $self->{oauth_app_cols} if defined $self->{oauth_app_cols};
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'oauth_clients' AND column_name = 'kind'") };
    return $self->{oauth_app_cols} = $ok ? 1 : 0;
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
# the PKCE challenge, the scope and the resource (identity 012) are an app's: named only when given, so the realm's own
# clients write nothing ahead of the migration
sub create_oauth_code ($self, %c) {
    my $app = (defined $c{code_challenge} || defined $c{scope} || defined $c{resource}) ? 1 : 0;
    $self->{dbh}->do('INSERT INTO identity.oauth_codes (code_hash, client_id, session_id, account_id, redirect_uri, expires_at' . ($app ? ', code_challenge, scope, resource' : '') . ') VALUES (?, ?, ?, ?, ?, now() + make_interval(mins => ?)' . ($app ? ', ?, ?, ?' : '') . ')',
        undef, sha256_hex($c{code}), $c{client_id}, $c{session_id}, $c{account_id}, $c{redirect_uri}, ($c{minutes} // 5) + 0, ($app ? ($c{code_challenge}, $c{scope}, $c{resource}) : ()));
    return 1;
}
# the code is spent as it is read: a second exchange of the same code gets nothing
sub take_oauth_code ($self, $raw) {
    return undef unless defined $raw && length $raw;
    return $self->{dbh}->selectrow_hashref('DELETE FROM identity.oauth_codes WHERE code_hash = ? AND expires_at > now() RETURNING client_id, session_id, account_id, redirect_uri' . ($self->oauth_app_cols ? ', code_challenge, scope, resource' : ''), undef, sha256_hex($raw));
}
# scope (identity 010) is the API's: named only when given, so the login's and the search daemon's tokens read
# nothing ahead of a migration (the column's default, write, is what they get)
# device_id (identity 029) the same: named only when given -- a session-less token (an app's) tied to the device it was made for
sub create_oauth_token ($self, %t) {
    my $scoped = defined $t{scope} ? 1 : 0;
    my $dev = defined $t{device_id} ? 1 : 0;
    $self->{dbh}->do('INSERT INTO identity.oauth_tokens (token_hash, kind, client_id, session_id, account_id, expires_at' . ($scoped ? ', scope' : '') . ($dev ? ', device_id' : '') . ') VALUES (?, ?, ?, ?, ?, now() + make_interval(secs => ?)' . ($scoped ? ', ?' : '') . ($dev ? ', ?' : '') . ')',
        undef, sha256_hex($t{token}), $t{kind}, $t{client_id}, $t{session_id}, $t{account_id}, $t{seconds} + 0, ($scoped ? ($t{scope}) : ()), ($dev ? ($t{device_id}) : ()));
    return 1;
}
# a live token of that kind with its account: the token, its session and the account must all be good. A token with no
# session is one Hearth minted for itself -- the API's two-minute mail tokens for a personal token, which has no session
# (Hearth::API::Mail) -- and stands on its own expiry; the login's code flow always binds a session.
sub oauth_token ($self, $raw, $kind) {
    return undef unless defined $raw && length $raw;
    # a banned account's tokens open nothing (docs/invites.md): Roundcube's and Dovecot's XOAUTH2 ask through here
    my $sd = ($self->standing_col ? " AND a.standing <> 'banned'" : '') . $self->_not_locked;
    return $self->{dbh}->selectrow_hashref(<<"SQL", undef, sha256_hex($raw), $kind);
SELECT t.token_hash, t.kind, t.client_id, t.session_id, t.account_id, extract(epoch FROM t.expires_at)::bigint AS expires, a.email, a.display_name
  FROM identity.oauth_tokens t JOIN identity.accounts a ON a.account_id = t.account_id LEFT JOIN identity.sessions s ON s.session_id = t.session_id
 WHERE t.token_hash = ? AND t.kind = ? AND t.expires_at > now() AND (t.session_id IS NULL OR s.expires_at > now()) AND a.status = 'active'$sd
SQL
}
sub delete_oauth_token ($self, $raw) { return $self->{dbh}->do('DELETE FROM identity.oauth_tokens WHERE token_hash = ?', undef, sha256_hex($raw // '')) + 0 }

# ---- the API's tokens (schema 010 and 011; docs/api.md) ----
# api.<base_domain> signs a client in for a session of its own and hands it an access token (client `hearth-api`,
# kind access, scope write, a day by default) with a refresh token (kind refresh, the session's life) -- the page's
# session machinery underneath, so one logout ends everything -- or a person mints a personal token (kind personal, no
# session, a name and a scope: read or write) that outlives sign-ins. An administrator steps up with the second factor
# (below) for an admin token (kind admin, scope admin, an hour, the same session): the one token the admin abilities
# take. Only SHA-256 hashes are stored; a token is shown once. The API's daemon calls these; its handlers read the
# config (the lives) and pass them in.
use constant API_CLIENT => 'hearth-api';
use constant ADMIN_TOKEN_SECONDS => 3600;     # the step-up's life by default: the admin token's, and how long a session's proof holds on the admin page
# the step-up's life is the realm's setting second_factor_minutes (identity 019: the admin page's Settings, the API's
# second-factor-lifetime, `hearth account 2fa lifetime`), within these bounds; written into each step-up as it is made
use constant STEP_UP_MINUTES_DEFAULT => 60;
use constant STEP_UP_MINUTES_MIN     => 5;
use constant STEP_UP_MINUTES_MAX     => 1440;
use constant ADMIN_NOT_PERSONAL => 'admin abilities run on a one-hour admin token from /auth/admin-token, never on a personal token';
use constant SECOND_FACTOR_TRIES => 5;        # wrong codes per account in ten minutes before the next try is refused (the second factor, below)

# the token behind `Authorization: Bearer`, or undef: an access or admin token of the API's client whose session is
# alive, a personal token, or an app's token (kind app, any registered client, OAuth 2.1 -- docs/login.md "Apps and AI
# clients"), not expired, of an active account (its status is read every time: suspended or archived is refused at
# once). { account_id, email, display_name, roles => [..], status, kind => 'session' | 'personal' | 'admin' | 'app',
# scope, token_hash, session_id (undef for personal and app), name (a personal token's; an app's is its client's name),
# client_id, expires_at }. Says when the token was last used, at most once a minute (every call would be a write
# otherwise); a session token keeps its session's last_seen_at too, an app token its consent's last_used_at.
sub api_token_resolve ($self, $raw, %o) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/;
    my $sd = $self->standing_col ? 'a.standing, a.standing_reason, ' : '';
    $sd .= '(a.locked_at IS NOT NULL) AS locked, ' if $self->lock_cols;
    # the device the token belongs to (identity 029): its own, else its session's; undef before the migration or for none
    $sd .= 'coalesce(t.device_id, s.device_id) AS device_id, ' if $self->devices_col;
    my $t = $self->{dbh}->selectrow_hashref(<<"SQL", undef, sha256_hex($raw), API_CLIENT) or return undef;
SELECT t.token_hash, t.kind, t.scope, t.name, t.session_id, t.account_id, t.expires_at, t.client_id, c.name AS client_name, a.email, a.display_name, a.status, $sd
       coalesce((SELECT string_agg(r.role, ',' ORDER BY r.role) FROM identity.account_roles r WHERE r.account_id = a.account_id), '') AS roles
  FROM identity.oauth_tokens t JOIN identity.accounts a ON a.account_id = t.account_id
  LEFT JOIN identity.sessions s ON s.session_id = t.session_id
  LEFT JOIN identity.oauth_clients c ON c.client_id = t.client_id
 WHERE t.token_hash = ? AND ((t.client_id = ? AND t.kind IN ('access', 'personal', 'admin')) OR t.kind = 'app') AND t.expires_at > now()
   AND (t.kind IN ('personal', 'app') OR (s.session_id IS NOT NULL AND s.expires_at > now()))
SQL
    return undef unless ($t->{status} // '') eq 'active';
    # a locked account's token opens nothing (identity 030); locked => 1 (the API's own resolver) answers it marked, so the
    # API can say why
    if ($t->{locked}) { return undef unless $o{locked}; $t->{locked} = 1 } else { delete $t->{locked} }
    $t->{kind} = $t->{kind} eq 'access' ? 'session' : $t->{kind};
    $t->{roles} = [ grep { length } split /,/, $t->{roles} // '' ];
    $t->{name} = delete $t->{client_name} if $t->{kind} eq 'app';
    delete $t->{client_name};
    $self->{dbh}->do("UPDATE identity.oauth_tokens SET last_used_at = now() WHERE token_hash = ? AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')", undef, $t->{token_hash});
    $self->touch_session($t->{session_id}) if $t->{kind} !~ /^(?:personal|app)$/;
    $self->touch_consent($t->{account_id}, $t->{client_id}) if $t->{kind} eq 'app';
    return $t;
}
# the public handle of a personal token, as the lists and the revoke verb name it: the first 12 characters of its hash
sub personal_token_id ($raw) { return substr(sha256_hex($raw // ''), 0, 12) }

# a sign-in through the API: undef when the address and password do not match an active account (the caller counts
# the failure, as the sign-in page does), else a new session (via 'api', with the client's address and user agent) and
# its first pair: { token, refresh_token, expires_in, account_id, email, roles, scope }. Options: ip, ua, token_seconds
# (the access token's life, 86400), session_days (the session's and the refresh token's, 30).
# A sign-in token has the scope write, an administrator's too: the admin abilities take the one-hour admin token the
# step-up mints (admin_step_up), never a token that lives a day on a password alone. A refresh keeps the scope.
sub api_login ($self, $email, $password, %o) {
    my $a = $self->check_credentials($email, $password) or return undef;
    return $self->api_session($a, %o);
}
# the address and password of an active account: its row, or undef (the API's sign-in checks them before it decides
# whether the second factor stands between the password and the session: Hearth::API::Auth)
# A locked account (identity 030) answers undef too -- unless locked => 1: then its row, with locked_at set, when the password
# is right (the API's sign-in tells it why and how to unlock, never a stranger)
sub check_credentials ($self, $email, $password, %o) {
    require Hearth::Identity::Password;
    my $a = (defined $email && $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/) ? $self->find($email) : undef;
    # an unknown address or an inactive account costs the same check as a wrong password (security review 2026-12-30, #10)
    unless ($a && $a->{status} eq 'active') { Hearth::Identity::Password::check($password, undef); return undef }
    return undef unless Hearth::Identity::Password::check($password, $self->password_hash($a->{account_id}));
    return undef if defined $a->{locked_at} && !$o{locked};
    return $a;
}
# a credential the lock revoked (identity.lock_tombstones), presented again while its account is still locked: the account's
# row (what the API answers it: the locked words), else undef
sub lock_tombstone ($self, $raw) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/ && $self->lock_cols;
    my ($id) = eval { $self->{dbh}->selectrow_array(q{SELECT t.account_id FROM identity.lock_tombstones t JOIN identity.accounts a USING (account_id) WHERE t.token_hash = ? AND t.expires_at > now() AND a.locked_at IS NOT NULL AND a.status = 'active'}, undef, sha256_hex($raw)) };
    return defined $id ? $self->find_by_id($id) : undef;
}
# the session and the first pair for an account whose password (and second factor, when it has one) checked: what
# api_login answers. factor => how the second factor was proved (the login.ok row says it), proved => 1 sets the
# session's second_factor_at (a sign-in that proved the factor is fresh for the admin step-up's hour), device_id => the
# device the client named (identity 029: the session and every token of it belong to it)
sub api_session ($self, $a, %o) {
    my ($secs, $days) = (int($o{token_seconds} // 86400) || 86400, int($o{session_days} // 30) || 30);
    my ($sid, $access, $refresh) = (_random(48), _random(48), _random(48));
    my @roles = $self->roles_of($a->{account_id});
    my $scope = 'write';
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    eval {
        $sid = $self->create_session(session_id => $sid, account_id => $a->{account_id}, days => $days, client => $o{ip}, via => 'api', user_agent => $o{ua}, factor => $o{factor}, (defined $o{device_id} ? (device_id => $o{device_id}) : ()));
        $self->session_proved($sid) if $o{proved};
        $self->create_oauth_token(token => $access,  kind => 'access',  client_id => API_CLIENT, session_id => $sid, account_id => $a->{account_id}, seconds => $secs, scope => $scope);
        $self->create_oauth_token(token => $refresh, kind => 'refresh', client_id => API_CLIENT, session_id => $sid, account_id => $a->{account_id}, seconds => $days * 86400, scope => $scope);
        $dbh->commit;
        1;
    } or do { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" };
    return { token => $access, refresh_token => $refresh, expires_in => $secs, account_id => $a->{account_id}, email => $a->{email}, roles => \@roles, scope => $scope };
}

# A refresh token traded for a new pair, in one transaction: undef when it is unknown, expired, not the API's, its
# session gone (a logout) or its account not active; else { token, refresh_token, expires_in, recovered }. The spent
# token's row stays until it expires, with successor_hash and rotated_at saying what replaced it and when.
#
# The grace window (300 s), and why it mints rather than repeats. The old system lost 14 of 51 clients in one night
# when a rotation's answer was dropped on the wire: the client still held the spent token, the server had forgotten it.
# Here a spent token presented again within the window is honoured -- but only hashes are stored, so the successor
# itself cannot be handed out again. Instead: when the successor is still alive and itself unrotated (nobody has used
# it, so the answer that carried it was indeed lost), a NEW pair is minted, both the old row and the stale successor
# are pointed at it (the successor marked rotated now; the old row keeps its first rotated_at, so the window never
# stretches), and the answer says recovered. The property that matters holds: a client that lost the answer converges
# on a working pair; a replay later than the window, of a token whose successor was used, or of a logged-out token
# (its session is gone) fails -- and is audited as token.replayed, so a burst of them is visible.
sub api_refresh ($self, $raw, %o) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/;
    my $secs = int($o{token_seconds} // 86400) || 86400;
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    my $out = eval {
        my $t = $dbh->selectrow_hashref(<<"SQL", undef, sha256_hex($raw), API_CLIENT);
SELECT t.token_hash, t.session_id, t.account_id, t.successor_hash, t.scope,
       (t.rotated_at IS NOT NULL AND t.rotated_at > now() - interval '300 seconds') AS in_grace,
       greatest(extract(epoch FROM s.expires_at - now())::bigint, 60) AS session_left
  FROM identity.oauth_tokens t JOIN identity.sessions s USING (session_id) JOIN identity.accounts a ON a.account_id = t.account_id
 WHERE t.token_hash = ? AND t.client_id = ? AND t.kind = 'refresh' AND t.expires_at > now() AND s.expires_at > now() AND a.status = 'active'@{[ $self->_not_locked ]}
   FOR UPDATE OF t
SQL
        return { none => 1 } unless $t;
        my $recovered = 0;
        if (defined $t->{successor_hash}) {
            # spent already: honour it only within the window and while the successor is unused
            my $next = $t->{in_grace} ? $dbh->selectrow_hashref('SELECT token_hash FROM identity.oauth_tokens WHERE token_hash = ? AND expires_at > now() AND successor_hash IS NULL FOR UPDATE', undef, $t->{successor_hash}) : undef;
            unless ($next) { $self->_audit($t->{account_id}, 'token.replayed', { in_grace => ($t->{in_grace} ? 1 : 0) }); return { none => 1 } }
            $recovered = 1;
        }
        my ($access, $refresh) = (_random(48), _random(48));
        my $scope = $t->{scope} // 'write';                                                    # the new pair keeps the scope of the one it replaces
        $self->create_oauth_token(token => $access,  kind => 'access',  client_id => API_CLIENT, session_id => $t->{session_id}, account_id => $t->{account_id}, seconds => $secs, scope => $scope);
        $self->create_oauth_token(token => $refresh, kind => 'refresh', client_id => API_CLIENT, session_id => $t->{session_id}, account_id => $t->{account_id}, seconds => $t->{session_left}, scope => $scope);
        if ($recovered) {
            $dbh->do('UPDATE identity.oauth_tokens SET successor_hash = ?, rotated_at = now() WHERE token_hash = ?', undef, sha256_hex($refresh), $t->{successor_hash});
            $dbh->do('UPDATE identity.oauth_tokens SET successor_hash = ? WHERE token_hash = ?', undef, sha256_hex($refresh), $t->{token_hash});
        }
        else { $dbh->do('UPDATE identity.oauth_tokens SET successor_hash = ?, rotated_at = now() WHERE token_hash = ?', undef, sha256_hex($refresh), $t->{token_hash}) }
        $self->_audit($t->{account_id}, 'token.refreshed', { recovered => $recovered });
        { token => $access, refresh_token => $refresh, expires_in => $secs, recovered => $recovered };
    };
    if (!$out) { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" }
    $dbh->commit;
    return $out->{none} ? undef : $out;
}

# a sign-out through the API: the session behind an access, admin or refresh token of the API's goes, and with it every
# token of that session (the CASCADE). 1, or 0 when the token is not one of those (unknown, or a personal token --
# those are revoked, not signed out).
sub end_session_of_token ($self, $raw) {
    return 0 unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/;
    my $t = $self->{dbh}->selectrow_hashref("SELECT session_id, account_id FROM identity.oauth_tokens WHERE token_hash = ? AND client_id = ? AND kind IN ('access', 'refresh', 'admin') AND session_id IS NOT NULL", undef, sha256_hex($raw), API_CLIENT) or return 0;
    $self->{dbh}->do('DELETE FROM identity.sessions WHERE session_id = ?', undef, $t->{session_id});
    $self->_audit($t->{account_id}, 'logout', { via => 'api' });
    return 1;
}

# a personal token: name (up to 64 characters), scope (read | write; write by default -- admin is refused: admin
# abilities run on the one-hour admin token, never on a token that outlives sign-ins), days (its life, 365 by default,
# 3650 at most). Returns the token itself, to be shown once.
sub create_personal_token ($self, $id, %o) {
    my $name = ($o{name} // '') =~ s/^\s+|\s+$//gr;
    die "a token needs a name\n" unless length $name;
    die "a token's name is at most 64 characters\n" if length $name > 64;
    my $scope = $o{scope} // 'write';
    die ADMIN_NOT_PERSONAL . "\n" if $scope eq 'admin';
    die "a token's scope is read or write\n" unless $scope =~ /^(read|write)$/;
    my $days = $o{days} // 365;
    die "a token lives between 1 and 3650 days\n" unless $days =~ /^\d+$/ && $days >= 1 && $days <= 3650;
    my $raw = _random(48);
    # device_id (identity 029): the device of the token that made it -- removing that device revokes this one too
    my $dev = (defined $o{device_id} && $o{device_id} =~ /^\d+$/ && $self->devices_col) ? 1 : 0;
    $self->{dbh}->do("INSERT INTO identity.oauth_tokens (token_hash, kind, client_id, session_id, account_id, name, scope, expires_at" . ($dev ? ', device_id' : '') . ") VALUES (?, 'personal', ?, NULL, ?, ?, ?, now() + make_interval(days => ?)" . ($dev ? ', ?' : '') . ')',
        undef, sha256_hex($raw), API_CLIENT, $id, $name, $scope, $days + 0, ($dev ? ($o{device_id}) : ()));
    $self->_audit($id, 'token.created', { id => personal_token_id($raw), name => $name, scope => $scope, days => $days + 0 });
    return $raw;
}
# the account's live personal tokens, newest first: [ { id, name, scope, created_at, last_used_at, expires_at } ]
sub personal_tokens_of ($self, $id) {
    return $self->{dbh}->selectall_arrayref("SELECT left(token_hash, 12) AS id, name, scope, created_at, last_used_at, expires_at FROM identity.oauth_tokens WHERE account_id = ? AND kind = 'personal' AND expires_at > now() ORDER BY created_at DESC, token_hash", { Slice => {} }, $id);
}
# ...and one of them revoked by its handle: 1, or 0 when the account has no such token
sub revoke_personal_token ($self, $id, $tid) {
    return 0 unless defined $tid && $tid =~ /^[0-9a-f]{12}$/;
    my $row = $self->{dbh}->selectrow_hashref("SELECT token_hash, name FROM identity.oauth_tokens WHERE account_id = ? AND kind = 'personal' AND left(token_hash, 12) = ?", undef, $id, $tid) or return 0;
    $self->{dbh}->do('DELETE FROM identity.oauth_tokens WHERE token_hash = ?', undef, $row->{token_hash});
    $self->touch_access($id);
    $self->_audit($id, 'token.revoked', { id => $tid, name => $row->{name} });
    return 1;
}

# the recovery address: where a forgot-password link goes when set (undef or '' clears it). Another address than the
# account's own, or there would be no point.
sub set_recovery_email ($self, $id, $email) {
    $email = defined $email ? lc($email =~ s/^\s+|\s+$//gr) : undef;
    $email = undef if defined $email && !length $email;
    die "a recovery address looks like name\@domain\n" if defined $email && $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (defined $email) { my ($own) = $self->{dbh}->selectrow_array('SELECT lower(email) FROM identity.accounts WHERE account_id = ?', undef, $id); die "the recovery address must be another address than the account's own\n" if defined $own && $own eq $email }
    # the address it replaces, and whether that one was confirmed: the security notice goes there too (Hearth::Security::Notice)
    my $was = $self->lock_cols ? eval { $self->recovery_address($id) } : undef;
    $self->{dbh}->do('UPDATE identity.accounts SET recovery_email = ?, updated_at = now() WHERE account_id = ?', undef, $email, $id);
    # another address is not confirmed yet (identity 013): its confirmation and the mail factor built on the old one go, and so
    # does a confirmation link still in the mail
    if ($self->mf_cols) {
        $self->{dbh}->do('UPDATE identity.accounts SET recovery_email_confirmed_at = NULL WHERE account_id = ?', undef, $id);
        $self->{dbh}->do("UPDATE identity.tokens SET used_at = now() WHERE account_id = ? AND kind = 'confirm' AND used_at IS NULL", undef, $id);
        my $gone = $self->{dbh}->do("DELETE FROM identity.second_factors WHERE account_id = ? AND kind = 'mail'", undef, $id);
        $self->_audit($id, 'second_factor.removed', { kind => 'mail', reason => 'the recovery address changed' }) if $gone && $gone ne '0E0';
    }
    $self->_audit($id, defined $email ? 'recovery.set' : 'recovery.cleared', { (defined $email ? (address => $email) : ()), ($was ? (old => $was->{address}, old_confirmed => ($was->{confirmed} ? 1 : 0)) : ()) });
    return 1;
}

# ---- the second factor and the admin step-up (schema 011; docs/login.md "The second factor") ----
# An authenticator app (TOTP, RFC 6238: Hearth::Identity::TOTP) per account, with ten one-time recovery codes. The
# app's key is kept sealed under the realm's login secret -- /etc/hearth/secrets/login.secret, which every login and
# api node holds (hearth export | import carries it) -- so a copy of the database alone gives up no keys; the recovery
# codes are hashed like the other one-time secrets. An unconfirmed enrolment counts for nothing until the first code
# proves the app has the key. An administrator proves the factor to step up: sessions.second_factor_at says when the
# session last did (the admin page asks again after an hour), and the API's admin abilities take the one-hour admin
# token the step-up mints. Wrong codes are audit rows (second_factor.failed); the throttle counts them, like the
# sign-in's. The daemons and `hearth account 2fa` call these.

# the key the app keys are sealed with: the login secret, read once per store (a test hands one in: key => '...')
sub second_factor_key ($self) {
    return $self->{key} if defined $self->{key};
    my $f = ($ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets') . '/login.secret';
    return $self->{key} = Hearth::Util::read_secret($f);
}
# the account's authenticator app, confirmed or pending, or undef when none is enrolled: { kind, enrolled_at,
# confirmed_at, last_used_at, confirmed => 1|0 } -- never the key
sub second_factor_of ($self, $id) {
    my $f = $self->{dbh}->selectrow_hashref("SELECT kind, enrolled_at, confirmed_at, last_used_at FROM identity.second_factors WHERE account_id = ? AND kind = 'totp'", undef, $id) or return undef;
    $f->{confirmed} = defined $f->{confirmed_at} ? 1 : 0;
    return $f;
}
# the key of an enrolment not yet confirmed (the page shows its QR again), or undef
sub pending_totp ($self, $id) {
    my ($sealed) = $self->{dbh}->selectrow_array("SELECT secret FROM identity.second_factors WHERE account_id = ? AND kind = 'totp' AND confirmed_at IS NULL", undef, $id);
    return defined $sealed ? Hearth::Identity::TOTP::unseal($sealed, $self->second_factor_key) : undef;
}
# start enrolling an authenticator app: a new key, sealed, in an unconfirmed row (an earlier unconfirmed one is
# replaced), and ten fresh recovery codes (the earlier ones go). Refused while a confirmed app is enrolled: turn that
# one off first (an attacker holding a token must not swap the factor). Returns { secret => the base32 key,
# recovery_codes => [ten] }, shown once.
sub enrol_totp ($self, $id) {
    my $cur = $self->second_factor_of($id);
    die "a second factor is enrolled already: turn it off first\n" if $cur && $cur->{confirmed};
    my $secret = Hearth::Identity::TOTP::new_secret();
    my $sealed = Hearth::Identity::TOTP::seal($secret, $self->second_factor_key);
    my @codes = map { Hearth::Identity::TOTP::recovery_code() } 1 .. 10;
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    eval {
        $dbh->do(<<'SQL', undef, $id, $sealed);
INSERT INTO identity.second_factors (account_id, kind, secret, enrolled_at, confirmed_at, last_used_at, last_code_at) VALUES (?, 'totp', ?, now(), NULL, NULL, NULL)
ON CONFLICT (account_id, kind) DO UPDATE SET secret = EXCLUDED.secret, enrolled_at = now(), confirmed_at = NULL, last_used_at = NULL, last_code_at = NULL
SQL
        $dbh->do('DELETE FROM identity.recovery_codes WHERE account_id = ?', undef, $id);
        $dbh->do('INSERT INTO identity.recovery_codes (code_hash, account_id) VALUES (?, ?)', undef, _recovery_hash($id, $_), $id) for @codes;
        $dbh->commit;
        1;
    } or do { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" };
    return { secret => $secret, recovery_codes => \@codes };
}
# the first code from the app confirms the enrolment: 1 and the factor counts from now on (audited), 0 when the code is
# wrong or nothing is pending
sub confirm_totp ($self, $id, $code, %o) {
    my $row = $self->{dbh}->selectrow_hashref("SELECT secret FROM identity.second_factors WHERE account_id = ? AND kind = 'totp' AND confirmed_at IS NULL", undef, $id) or return 0;
    my $step = Hearth::Identity::TOTP::verify(Hearth::Identity::TOTP::unseal($row->{secret}, $self->second_factor_key), $code, $o{time} // time) // return 0;
    $self->{dbh}->do("UPDATE identity.second_factors SET confirmed_at = now(), last_used_at = now(), last_code_at = ? WHERE account_id = ? AND kind = 'totp'", undef, $step, $id);
    $self->_audit($id, 'second_factor.enrolled', { kind => 'totp', _via(%o) });
    return 1;
}
# a code from the confirmed app: 1 when it is right for this half-minute (one step of drift either way) and was not
# accepted before -- the row's last_code_at moves to the code's step in the same statement, so two requests with one
# code cannot both pass -- else 0. Nothing is audited here: the caller records the failure (second_factor_failed) or
# what the success bought (admin_step_up).
sub verify_totp ($self, $id, $code, %o) {
    my $row = $self->{dbh}->selectrow_hashref("SELECT secret, last_code_at FROM identity.second_factors WHERE account_id = ? AND kind = 'totp' AND confirmed_at IS NOT NULL", undef, $id) or return 0;
    my $step = Hearth::Identity::TOTP::verify(Hearth::Identity::TOTP::unseal($row->{secret}, $self->second_factor_key), $code, $o{time} // time, $row->{last_code_at}) // return 0;
    my $n = $self->{dbh}->do("UPDATE identity.second_factors SET last_used_at = now(), last_code_at = ? WHERE account_id = ? AND kind = 'totp' AND (last_code_at IS NULL OR last_code_at < ?)", undef, $step, $id, $step);
    return ($n && $n ne '0E0') ? 1 : 0;
}
# a code from the confirmed app that is right for this half-minute but was accepted before (its step is not past
# last_code_at): the reason a step-up says "used already" rather than "wrong" (Hearth::Identity::StepUp). Changes nothing.
sub totp_code_reused ($self, $id, $code, %o) {
    my $row = $self->{dbh}->selectrow_hashref("SELECT secret, last_code_at FROM identity.second_factors WHERE account_id = ? AND kind = 'totp' AND confirmed_at IS NOT NULL", undef, $id) or return 0;
    return 0 unless defined $row->{last_code_at};
    my $step = Hearth::Identity::TOTP::verify(Hearth::Identity::TOTP::unseal($row->{secret}, $self->second_factor_key), $code, $o{time} // time) // return 0;
    return $step <= $row->{last_code_at} ? 1 : 0;
}
# a recovery code of the account that was spent already (the same reason). Changes nothing.
sub recovery_code_spent ($self, $id, $code) {
    return 0 unless length Hearth::Identity::TOTP::normalize_recovery($code);
    my ($n) = $self->{dbh}->selectrow_array('SELECT count(*) FROM identity.recovery_codes WHERE code_hash = ? AND account_id = ? AND used_at IS NOT NULL', undef, _recovery_hash($id, $code), $id);
    return $n ? 1 : 0;
}
sub _recovery_hash ($id, $code) { return sha256_hex("$id\n" . Hearth::Identity::TOTP::normalize_recovery($code)) }
# how many of the account's recovery codes are unspent
sub recovery_codes_left ($self, $id) {
    my ($n) = $self->{dbh}->selectrow_array('SELECT count(*) FROM identity.recovery_codes WHERE account_id = ? AND used_at IS NULL', undef, $id);
    return $n + 0;
}
# a recovery code typed in place of the app's: spent in the same statement that checks it (1), or 0 -- only while a
# confirmed app is enrolled (the codes belong to it). Audited, with how many are left.
sub spend_recovery_code ($self, $id, $code, %o) {
    return 0 unless length Hearth::Identity::TOTP::normalize_recovery($code);
    my $f = $self->second_factor_of($id); return 0 unless $f && $f->{confirmed};
    my $n = $self->{dbh}->do('UPDATE identity.recovery_codes SET used_at = now() WHERE code_hash = ? AND account_id = ? AND used_at IS NULL', undef, _recovery_hash($id, $code), $id);
    return 0 unless $n && $n ne '0E0';
    $self->_audit($id, 'recovery_code.used', { left => $self->recovery_codes_left($id), _via(%o) });
    return 1;
}
# what a person typed, taken as the app's code (six digits) or a recovery code (anything else): 'totp', 'recovery' or
# undef. The one door the API and the page use; the caller records a failure with second_factor_failed.
sub second_factor_ok ($self, $id, $code, %o) {
    return undef unless defined $code && $code =~ /\S/;
    return $self->verify_totp($id, $code, %o) ? 'totp' : undef if Hearth::Identity::TOTP::normalize($code) =~ /^\d{6}$/;
    return $self->spend_recovery_code($id, $code, %o) ? 'recovery' : undef;
}
# the factor and its recovery codes go: a person turning it off (via page|api, audited second_factor.removed), or an
# operator resetting it (reset => 1: second_factor.reset, the person told by the caller). 1, or 0 when nothing was enrolled.
sub remove_second_factor ($self, $id, %o) {
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    my $n = eval {
        my $n = $dbh->do("DELETE FROM identity.second_factors WHERE account_id = ?", undef, $id);
        $n = 0 if !$n || $n eq '0E0';
        $dbh->do('DELETE FROM identity.recovery_codes WHERE account_id = ?', undef, $id);
        $dbh->do('UPDATE identity.sessions SET second_factor_at = NULL WHERE account_id = ?', undef, $id);
        $self->_audit($id, $o{reset} ? 'second_factor.reset' : 'second_factor.removed', { _via(%o) }) if $n;
        $dbh->commit;
        $n + 0;
    };
    if (!defined $n) { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" }
    return $n ? 1 : 0;
}
# the step-up, once the code was right: the session's second_factor_at is now (the admin page's gate reads it), and --
# unless token => 0 (the page needs none) -- an admin token of the API's client is minted on the same session:
# kind admin, scope admin, step_up_seconds (the realm's setting), dying with the session like an access token. Audited admin.step_up
# with method (totp | recovery | none, when the realm asks for no factor) and via. Returns { token, expires_in,
# expires_at (epoch) } -- token undef when none was asked for.
sub admin_step_up ($self, $id, $session_id, %o) {
    my $secs = $self->step_up_seconds;
    my $until = $self->settings_cols ? ', second_factor_until = now() + make_interval(secs => ' . ($secs + 0) . ')' : '';
    my $raw = (exists $o{token} && !$o{token}) ? undef : _random(48);
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    eval {
        $dbh->do("UPDATE identity.sessions SET second_factor_at = now()$until WHERE session_id = ?", undef, $session_id);
        $self->create_oauth_token(token => $raw, kind => 'admin', client_id => API_CLIENT, session_id => $session_id, account_id => $id, seconds => $secs, scope => 'admin') if defined $raw;
        $self->_audit($id, 'admin.step_up', { method => $o{method} // 'totp', (defined $raw ? (token => 'admin', seconds => $secs) : ()), _via(via => $o{via}), (defined $o{client} ? (client => $o{client}) : ()) });
        $dbh->commit;
        1;
    } or do { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" };
    return { token => $raw, expires_in => $secs, expires_at => time + $secs };
}
# whether a session row's second-factor proof still holds: its own expiry when the step-up wrote one (identity 019),
# else the hour from when it was proved (a step-up made before 019)
sub step_up_live ($s, $now = time) {
    return 0 unless ref $s eq 'HASH' && defined $s->{second_factor_epoch};
    return $s->{second_factor_until_epoch} > $now ? 1 : 0 if defined $s->{second_factor_until_epoch};
    return $s->{second_factor_epoch} > $now - ADMIN_TOKEN_SECONDS ? 1 : 0;
}
# the realm's settings (identity 019): one value by name, undef when unset or before 019
sub setting ($self, $name) {
    return undef unless $self->settings_cols;
    my ($v) = eval { $self->{dbh}->selectrow_array('SELECT value FROM identity.settings WHERE name = ?', undef, $name) };
    return $v;
}
# the step-up's life in minutes: the setting second_factor_minutes, else the default (a value out of bounds is clamped)
sub step_up_minutes ($self) {
    my $v = $self->setting('second_factor_minutes');
    return STEP_UP_MINUTES_DEFAULT unless defined $v && $v =~ /^\d+$/;
    return $v < STEP_UP_MINUTES_MIN ? STEP_UP_MINUTES_MIN : $v > STEP_UP_MINUTES_MAX ? STEP_UP_MINUTES_MAX : $v + 0;
}
sub step_up_seconds ($self) { return $self->step_up_minutes * 60 }
# the setting's facts for the page, the API and the CLI: { minutes, default, min, max, custom, updated_at, updated_by }
sub step_up_setting ($self) {
    my $row = $self->settings_cols ? eval { $self->{dbh}->selectrow_hashref("SELECT value, updated_by, to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS updated_at FROM identity.settings WHERE name = 'second_factor_minutes'") } : undef;
    return { minutes => $self->step_up_minutes, default => STEP_UP_MINUTES_DEFAULT, min => STEP_UP_MINUTES_MIN, max => STEP_UP_MINUTES_MAX,
             custom => ($row ? 1 : 0), updated_at => ($row ? $row->{updated_at} : undef), updated_by => ($row ? $row->{updated_by} : undef), stored => ($self->settings_cols ? 1 : 0) };
}
# a minutes value as typed: a whole number in bounds, or 'default'; returns the number (undef = default) or dies with the sentence
sub parse_step_up_minutes ($v) {
    $v = '' unless defined $v; $v =~ s/^\s+|\s+$//g;
    return undef if lc $v eq 'default';
    die 'the lifetime is a whole number of minutes, from ' . STEP_UP_MINUTES_MIN . ' to ' . STEP_UP_MINUTES_MAX . " (or default)\n"
        unless $v =~ /^\d{1,6}$/ && $v >= STEP_UP_MINUTES_MIN && $v <= STEP_UP_MINUTES_MAX;
    return $v + 0;
}
# set the step-up's life (undef: back to the default), audited settings.changed on the administrator (by => {account_id,
# email}) with from and to; the step-ups made before keep their expiry. Returns step_up_setting after it.
sub set_step_up_minutes ($self, $minutes, %o) {
    die "the realm's settings are not in the database yet (identity 019): sudo hearth apply on an identity node\n" unless $self->settings_cols;
    my $to = defined $minutes ? parse_step_up_minutes($minutes) : undef;
    my $from = $self->step_up_minutes;
    my $by = ref $o{by} eq 'HASH' ? $o{by} : {};
    my $who = $by->{email} // $o{via} // '';
    if (defined $to) { $self->{dbh}->do('INSERT INTO identity.settings (name, value, updated_at, updated_by) VALUES (?, ?, now(), ?) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by', undef, 'second_factor_minutes', $to, $who) }
    else { $self->{dbh}->do("DELETE FROM identity.settings WHERE name = 'second_factor_minutes'") }
    $self->_audit($by->{account_id}, 'settings.changed', { name => 'second_factor_minutes', from => $from, to => (defined $to ? $to : STEP_UP_MINUTES_DEFAULT), (defined $to ? () : (default => JSON::PP::true)), _via(via => $o{via}) });
    return $self->step_up_setting;
}
# wrong codes for the account in the last N minutes (the throttle: SECOND_FACTOR_TRIES, then the next try is refused)
sub second_factor_tries ($self, $id, $minutes = 10) {
    my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM identity.audit WHERE event = 'second_factor.failed' AND account_id = ? AND at > now() - make_interval(mins => ?)", undef, $id, $minutes);
    return $n + 0;
}
sub second_factor_failed ($self, $id, %o) { $self->_audit($id, 'second_factor.failed', { (defined $o{client} ? (client => $o{client}) : ()), _via(%o) }); 1 }
# the account's last step-ups, newest first (the Security block shows them)
sub step_ups ($self, $email, $limit = 5) { return $self->audit_rows(email => $email, event => 'admin.step_up', limit => $limit) }

# ---- the mail factor, the challenge a sign-in or a step-up waits in, trusted browsers (schema 013; docs/login.md "The second factor") ----
# A second kind of factor: a ten-digit code mailed to the account's recovery address -- confirmed by its own link first,
# and outside the realm's domains (a mailbox the password opens cannot be the second factor) -- with an approve link in
# the same mail that lands on a page with a button (never a sign-in on a GET: scanners fetch links). The attempt that
# waits for it is a challenge row: a sign-in's (kind login: the browser's or the client's attempt token, hashed; no
# session exists yet) or a step-up's (kind step-up: the session's). Three mails an hour per account, five tries per
# mailed code, ten minutes; a challenge is spent once (used_at). A browser the person trusted for 30 days skips the
# sign-in's factor (a hashed token in a cookie, bound to the account); the admin step-up never skips it.

use constant MAIL_CODE_MINUTES   => 10;     # a mailed code's life, and a challenge's
use constant MAIL_CODE_TRIES     => 5;      # wrong mailed codes per challenge before it is dead
use constant MAIL_CODES_PER_HOUR => 3;      # mails per account per hour
use constant MAIL_CODE_GAP_SECONDS => 30;   # between two mails to one account: Send again waits this long
use constant TRUSTED_BROWSER_DAYS => 30;

# every factor of the account, confirmed or pending: { kind, enrolled_at, confirmed_at, last_used_at, confirmed, address
# (the mail factor's) } each; never a key
sub factors_of ($self, $id) {
    my $rows = $self->{dbh}->selectall_arrayref('SELECT kind, secret, enrolled_at, confirmed_at, last_used_at FROM identity.second_factors WHERE account_id = ? ORDER BY kind', { Slice => {} }, $id);
    return map { my %f = (kind => $_->{kind}, enrolled_at => $_->{enrolled_at}, confirmed_at => $_->{confirmed_at}, last_used_at => $_->{last_used_at}, confirmed => defined $_->{confirmed_at} ? 1 : 0);
                 $f{address} = $_->{secret} if $_->{kind} eq 'mail'; \%f } @$rows;
}
sub mail_factor_of ($self, $id) { my ($m) = grep { $_->{kind} eq 'mail' } $self->factors_of($id); return $m }
# does the account have a confirmed factor of any kind (the sign-in asks before it decides whether to challenge)
sub has_factor ($self, $id) { return (grep { $_->{confirmed} } $self->factors_of($id)) ? 1 : 0 }
# the kinds confirmed, as the API lists them: ('totp', 'mail')
sub factor_kinds ($self, $id) { return map { $_->{kind} } grep { $_->{confirmed} } $self->factors_of($id) }
# a***@example.net: the address as a mail or a page may name it to someone who may not be its owner
sub mask_address ($email) { my ($l, $d) = ($email // '') =~ /^(.*)@(.*)$/ or return ''; return substr($l, 0, 1) . '***@' . $d }

# the recovery address with its confirmation: { address, confirmed_at, confirmed, settled }, or undef when none is set.
# settled: confirmed RECOVERY_SETTLE_DAYS ago or more -- a forgot-password link and the lock's unlock code go to the address
# only then (a change of the address clears the confirmation, so a freshly pointed address waits those days: the owner is
# told of the change and can lock the account first; the review of 2026-12-31, S1)
use constant RECOVERY_SETTLE_DAYS => 7;
sub recovery_address ($self, $id) {
    my $r = $self->{dbh}->selectrow_hashref('SELECT recovery_email' . ($self->mf_cols ? ', recovery_email_confirmed_at, (recovery_email_confirmed_at <= now() - make_interval(days => ' . RECOVERY_SETTLE_DAYS . ')) AS settled' : '') . ' FROM identity.accounts WHERE account_id = ?', undef, $id) or return undef;
    return undef unless defined $r->{recovery_email} && length $r->{recovery_email};
    return { address => $r->{recovery_email}, confirmed_at => $r->{recovery_email_confirmed_at}, confirmed => defined $r->{recovery_email_confirmed_at} ? 1 : 0, settled => ($r->{settled} ? 1 : 0) };
}
# the confirmation link for the recovery address: a one-time token (kind confirm, a day), mailed by the caller to that
# address; an earlier link still out is ended. Dies when no recovery address is set.
sub recovery_confirm_token ($self, $id) {
    $self->recovery_address($id) or die "no recovery address is set\n";
    return $self->create_token($id, 'confirm', 24);
}
# the link's Confirm button pressed: the address counts as confirmed from now on (1), or nothing to confirm (0)
sub confirm_recovery_email ($self, $id, %o) {
    my $n = $self->{dbh}->do('UPDATE identity.accounts SET recovery_email_confirmed_at = now(), updated_at = now() WHERE account_id = ? AND recovery_email IS NOT NULL', undef, $id);
    return 0 unless $n && $n ne '0E0';
    $self->_audit($id, 'recovery.confirmed', { _via(%o) });
    return 1;
}
# is the address inside the realm's own domains: its domain is one of them, or under one (every account's own domain,
# <local>.<domain>); such a mailbox opens with the password and cannot be the second factor
sub in_suite ($email, $domains) {
    my ($d) = lc($email // '') =~ /@(.+)$/ or return 0;
    for my $m (map { lc } @{ $domains // [] }) { return 1 if $d eq $m || $d =~ /\.\Q$m\E$/ }
    return 0;
}
# the mail factor on: the recovery address, confirmed, outside the realm (domains => [base_domain, the mail domains]);
# { address }. Dies plainly when it cannot be: no address, not confirmed, or inside the realm.
sub enrol_mail_factor ($self, $id, %o) {
    my $r = $self->recovery_address($id) or die "set a recovery address first (Recovery address on the account page)\n";
    die "confirm the recovery address first: a confirmation mail with a link goes to it\n" unless $r->{confirmed};
    die "the recovery address $r->{address} is inside this realm's own domains: a mailbox the password opens cannot be the second factor\n" if in_suite($r->{address}, $o{domains});
    $self->{dbh}->do(<<'SQL', undef, $id, $r->{address});
INSERT INTO identity.second_factors (account_id, kind, secret, enrolled_at, confirmed_at, last_used_at, last_code_at) VALUES (?, 'mail', ?, now(), now(), NULL, NULL)
ON CONFLICT (account_id, kind) DO UPDATE SET secret = EXCLUDED.secret, enrolled_at = now(), confirmed_at = now(), last_used_at = NULL, last_code_at = NULL
SQL
    $self->_audit($id, 'second_factor.enrolled', { kind => 'mail', address => $r->{address}, _via(%o) });
    return { address => $r->{address} };
}
# the mail factor off (the authenticator app, if any, stays): 1, or 0 when it was not on
sub remove_mail_factor ($self, $id, %o) {
    my $n = $self->{dbh}->do("DELETE FROM identity.second_factors WHERE account_id = ? AND kind = 'mail'", undef, $id);
    return 0 unless $n && $n ne '0E0';
    $self->_audit($id, 'second_factor.removed', { kind => 'mail', _via(%o) });
    return 1;
}
# the authenticator app off, with its recovery codes (the mail factor, if any, stays): 1, or 0 when none was enrolled.
# remove_second_factor above takes every factor and is the operator's reset.
sub remove_totp ($self, $id, %o) {
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    my $n = eval {
        my $n = $dbh->do("DELETE FROM identity.second_factors WHERE account_id = ? AND kind = 'totp'", undef, $id);
        $n = 0 if !$n || $n eq '0E0';
        $dbh->do('DELETE FROM identity.recovery_codes WHERE account_id = ?', undef, $id);
        $self->_audit($id, 'second_factor.removed', { kind => 'totp', _via(%o) }) if $n;
        $dbh->commit;
        $n + 0;
    };
    if (!defined $n) { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" }
    return $n ? 1 : 0;
}
# ten fresh recovery codes for the confirmed app (the earlier ones go), shown once: [ten]. Dies without a confirmed app.
sub new_recovery_codes ($self, $id, %o) {
    my $f = $self->second_factor_of($id);
    die "no authenticator app is enrolled: the recovery codes belong to one\n" unless $f && $f->{confirmed};
    my @codes = map { Hearth::Identity::TOTP::recovery_code() } 1 .. 10;
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    eval {
        $dbh->do('DELETE FROM identity.recovery_codes WHERE account_id = ?', undef, $id);
        $dbh->do('INSERT INTO identity.recovery_codes (code_hash, account_id) VALUES (?, ?)', undef, _recovery_hash($id, $_), $id) for @codes;
        $self->_audit($id, 'recovery_codes.renewed', { _via(%o) });
        $dbh->commit;
        1;
    } or do { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" };
    return \@codes;
}
# an operator's mark: the account must have a second factor (the page says so and sends it to enrol; the API's `required`).
# Since identity 014 the mark carries its clock, second_factor_required_since: set when the mark goes on (kept when it is on
# already, so a second `require` does not restart the grace), cleared when it goes off
sub set_second_factor_required ($self, $id, $on, %o) {
    if ($self->grace_cols) {
        $self->{dbh}->do($on ? 'UPDATE identity.accounts SET second_factor_required = true, second_factor_required_since = coalesce(CASE WHEN second_factor_required THEN second_factor_required_since END, now()), updated_at = now() WHERE account_id = ?'
                             : 'UPDATE identity.accounts SET second_factor_required = false, second_factor_required_since = NULL, updated_at = now() WHERE account_id = ?', undef, $id);
    }
    else { $self->{dbh}->do('UPDATE identity.accounts SET second_factor_required = ?, updated_at = now() WHERE account_id = ?', undef, ($on ? 1 : 0), $id) }
    $self->_audit($id, $on ? 'second_factor.required' : 'second_factor.optional', { _via(%o) });
    return 1;
}
# the mark put on by the admin role (grant, create, the login's apply): only where it is not on yet -- then the clock starts
# and an audit row says why (reason => 'the admin role'); an account marked already is left alone. 1 when it changed.
sub require_second_factor ($self, $id, %o) {
    my $n = $self->{dbh}->do('UPDATE identity.accounts SET second_factor_required = true, second_factor_required_since = now(), updated_at = now() WHERE account_id = ? AND NOT second_factor_required', undef, $id) + 0;
    $self->_audit($id, 'second_factor.required', { (defined $o{reason} ? (reason => $o{reason}) : ()), _via(%o) }) if $n;
    return $n;
}
# every account holding the admin role that is not marked yet (the login feature's apply, with features.login.admin_second_factor
# on): marked now, the grace running from this moment; the list of the addresses it touched, each audited. Nothing to do the
# second time: idempotent. dry_run => 1 lists without marking.
sub require_admins ($self, %o) {
    return () unless $self->grace_cols;
    my $rows = $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} });
SELECT a.account_id, a.email FROM identity.accounts a
 WHERE NOT a.second_factor_required AND a.status <> 'deleted'
   AND EXISTS (SELECT 1 FROM identity.account_roles r WHERE r.account_id = a.account_id AND r.role = 'admin')
 ORDER BY lower(a.email)
SQL
    return map { $_->{email} } @$rows if $o{dry_run};
    my @done;
    for my $r (@$rows) { push @done, $r->{email} if $self->require_second_factor($r->{account_id}, reason => 'the admin role', via => $o{via} // 'apply') }
    return @done;
}
# the grace of an account that must have a second factor, from its row (second_factor_required, second_factor_required_epoch)
# and the realm's features.login.second_factor_grace_days: undef when nothing is required; else { since_epoch, ends_epoch,
# days_left, over }. over: the grace has run -- a sign-in without a factor gets an enrolment-only session. A required row with
# no clock (marked before identity 014, the migration not applied here yet) has an open grace: nothing is refused on it.
sub second_factor_grace ($a, $days, $now = time) {
    return undef unless ref $a eq 'HASH' && $a->{second_factor_required};
    my $since = $a->{second_factor_required_epoch};
    return { open => 1, over => 0, days_left => undef, since_epoch => undef, ends_epoch => undef } unless defined $since && $since =~ /^\d+$/;
    $days = 7 unless defined $days && $days =~ /^\d+$/;
    my $ends = $since + $days * 86400;
    my $left = $ends > $now ? int(($ends - $now + 86399) / 86400) : 0;
    return { since_epoch => $since + 0, ends_epoch => $ends, days_left => $left, over => (($days == 0 || $now >= $ends) ? 1 : 0), open => 0 };
}

# -- the challenge
my $CHALLENGE_COLS = 'challenge_id, account_id, kind, session_id, client, user_agent, next_path, sent_to, tries, approved_via, '
                   . 'extract(epoch FROM created_at)::bigint AS created_epoch, extract(epoch FROM expires_at)::bigint AS expires_epoch, extract(epoch FROM sent_at)::bigint AS sent_epoch, '
                   . '(approved_at IS NOT NULL) AS approved, (refused_at IS NOT NULL) AS refused, (used_at IS NOT NULL) AS used, (code_hash IS NOT NULL) AS sent, (expires_at > now()) AS alive, '
                   . 'greatest(0, extract(epoch FROM expires_at - now()))::int AS expires_in';
# a challenge: kind login (attempt => the raw token the browser's cookie or the client holds; one is made when none is
# given) or step-up (session_id => the session's; an open one of the session is replaced). client, user_agent and
# next (where the sign-in goes afterwards) are kept for the approve page and the mail. { challenge_id, attempt }.
sub create_challenge ($self, $id, %o) {
    my $kind = $o{kind} // 'login';
    my $attempt = $kind eq 'login' ? ($o{attempt} // _random(48)) : undef;
    $self->{dbh}->do('DELETE FROM identity.second_factor_challenges WHERE session_id = ? AND used_at IS NULL', undef, $o{session_id}) if defined $o{session_id};
    my ($cid) = $self->{dbh}->selectrow_array(<<'SQL', undef, $id, $kind, (defined $attempt ? sha256_hex($attempt) : undef), $o{session_id}, $o{client}, $o{user_agent}, $o{next}, MAIL_CODE_MINUTES);
INSERT INTO identity.second_factor_challenges (account_id, kind, attempt_hash, session_id, client, user_agent, next_path, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, now() + make_interval(mins => ?)) RETURNING challenge_id
SQL
    return { challenge_id => $cid, attempt => $attempt };
}
# the row with its status: open (nothing mailed yet), sent, approved, refused, used, expired
sub _challenge ($r) {
    return undef unless $r;
    $r->{status} = $r->{used} ? 'used' : $r->{refused} ? 'refused' : !$r->{alive} ? 'expired' : $r->{approved} ? 'approved' : $r->{sent} ? 'sent' : 'open';
    $r->{expires_in} = $r->{alive} ? ($r->{expires_in} // 0) + 0 : 0;
    return $r;
}
sub challenge_by_attempt ($self, $raw) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/;
    return _challenge($self->{dbh}->selectrow_hashref("SELECT $CHALLENGE_COLS FROM identity.second_factor_challenges WHERE attempt_hash = ?", undef, sha256_hex($raw)));
}
# the session's open challenge (the step-up's, or the one the Security block's "Send me a code" made), newest
sub challenge_of_session ($self, $sid) {
    return undef unless defined $sid && length $sid;
    return _challenge($self->{dbh}->selectrow_hashref("SELECT $CHALLENGE_COLS FROM identity.second_factor_challenges WHERE session_id = ? AND used_at IS NULL ORDER BY created_at DESC LIMIT 1", undef, $sid));
}
sub challenge_by_link ($self, $raw) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/;
    return _challenge($self->{dbh}->selectrow_hashref("SELECT $CHALLENGE_COLS FROM identity.second_factor_challenges WHERE link_hash = ?", undef, sha256_hex($raw)));
}
sub challenge ($self, $cid) {
    return undef unless defined $cid && $cid =~ /^\d+$/;
    return _challenge($self->{dbh}->selectrow_hashref("SELECT $CHALLENGE_COLS FROM identity.second_factor_challenges WHERE challenge_id = ?", undef, $cid));
}
sub _code_hash ($cid, $code) { return sha256_hex("$cid\n" . (($code // '') =~ s/\D//gr)) }
sub _digits ($n) { return Crypt::PRNG::random_string_from('0123456789', $n) }
# a code for the challenge, to mail: ten digits and the approve link's token (both kept hashed), the address; the
# challenge's clock restarts. Three an hour per account; dies plainly over the limit, without the mail factor, or
# for a challenge that is not open any more. { code, link, to }
sub mail_code_for ($self, $cid, %o) {
    my $ch = $self->challenge($cid) or die "no such sign-in attempt\n";
    die "this attempt is $ch->{status}: sign in again\n" if $ch->{status} =~ /^(?:approved|refused|used|expired)$/;
    my $m = $self->mail_factor_of($ch->{account_id}) or die "the mail factor is not enrolled for this account\n";
    # the limit counts mails, not attempts (the audit row each leaves): "Send another" on one attempt is a mail like any other
    my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM identity.audit WHERE event = 'second_factor.mailed' AND account_id = ? AND at > now() - make_interval(mins => ?)", undef, $ch->{account_id}, 60);
    die "three codes an hour: wait before asking for another\n" if $n >= MAIL_CODES_PER_HOUR;
    my ($gap) = $self->{dbh}->selectrow_array("SELECT ceil(? - extract(epoch FROM now() - max(at)))::int FROM identity.audit WHERE event = 'second_factor.mailed' AND account_id = ? AND at > now() - make_interval(secs => ?)", undef, MAIL_CODE_GAP_SECONDS, $ch->{account_id}, MAIL_CODE_GAP_SECONDS);
    die "a code was just mailed: wait $gap seconds before asking for another\n" if defined $gap && $gap > 0;
    my ($code, $link) = (_digits(10), _random(48));
    $self->{dbh}->do('UPDATE identity.second_factor_challenges SET code_hash = ?, link_hash = ?, sent_to = ?, sent_at = now(), tries = 0, expires_at = now() + make_interval(mins => ?) WHERE challenge_id = ?',
                     undef, _code_hash($cid, $code), sha256_hex($link), $m->{address}, MAIL_CODE_MINUTES, $cid);
    $self->_audit($ch->{account_id}, 'second_factor.mailed', { kind => $ch->{kind}, to => mask_address($m->{address}), (defined $o{client} ? (client => $o{client}) : ()), _via(%o) });
    return { code => $code, link => $link, to => $m->{address} };
}
# the mailed code typed back: 1 and the challenge is approved (via code), in the one statement that checks it; 0 and a
# try counted -- after MAIL_CODE_TRIES wrong ones nothing passes until a new code is mailed. Spaces are dropped.
sub check_mail_code ($self, $cid, $code) {
    my $c = ($code // '') =~ s/\D//gr;
    return 0 unless length $c == 10 && defined $cid && $cid =~ /^\d+$/;
    my $n = $self->{dbh}->do("UPDATE identity.second_factor_challenges SET approved_at = now(), approved_via = 'code' WHERE challenge_id = ? AND code_hash = ? AND approved_at IS NULL AND refused_at IS NULL AND used_at IS NULL AND expires_at > now() AND tries < ?", undef, $cid, _code_hash($cid, $c), MAIL_CODE_TRIES);
    return 1 if $n && $n ne '0E0';
    $self->{dbh}->do('UPDATE identity.second_factor_challenges SET tries = tries + 1 WHERE challenge_id = ?', undef, $cid);
    return 0;
}
# the approve link's Approve button: the challenge is approved (via link) and the link spent; a few minutes are added
# so the page that waits can finish. The row (account_id, kind, client) or undef when the link opens nothing.
sub approve_challenge ($self, $raw, %o) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/;
    my $r = $self->{dbh}->selectrow_hashref(<<'SQL', undef, sha256_hex($raw)) or return undef;
UPDATE identity.second_factor_challenges SET approved_at = now(), approved_via = 'link', link_hash = NULL, expires_at = greatest(expires_at, now() + interval '3 minutes')
 WHERE link_hash = ? AND approved_at IS NULL AND refused_at IS NULL AND used_at IS NULL AND expires_at > now() RETURNING challenge_id, account_id, kind, client
SQL
    $self->_audit($r->{account_id}, 'second_factor.approved', { kind => $r->{kind}, via => 'link', (defined $o{client} ? (client => $o{client}) : ()) });
    return $r;
}
# ..."This wasn't me": the attempt is ended and the link spent (an expired challenge too: the word still counts)
sub refuse_challenge ($self, $raw, %o) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/;
    my $r = $self->{dbh}->selectrow_hashref(<<'SQL', undef, sha256_hex($raw)) or return undef;
UPDATE identity.second_factor_challenges SET refused_at = now(), link_hash = NULL WHERE link_hash = ? AND refused_at IS NULL AND used_at IS NULL RETURNING challenge_id, account_id, kind, client
SQL
    $self->_audit($r->{account_id}, 'second_factor.refused', { kind => $r->{kind}, (defined $r->{client} ? (attempt_from => $r->{client}) : ()), (defined $o{client} ? (client => $o{client}) : ()) });
    return $r;
}
# a login challenge settled by the app's code or a recovery code (the mailed code and the link approve it themselves): approved
# via totp | recovery, so the one completion below spends it
sub mark_challenge_approved ($self, $cid, $via) {
    my $n = $self->{dbh}->do('UPDATE identity.second_factor_challenges SET approved_at = now(), approved_via = ? WHERE challenge_id = ? AND approved_at IS NULL AND refused_at IS NULL AND used_at IS NULL', undef, $via, $cid);
    return ($n && $n ne '0E0') ? 1 : 0;
}
# the approved challenge spent by the sign-in or step-up it bought: 1 once, 0 when it is not approved, is gone, or was spent
sub complete_challenge ($self, $cid) {
    my $n = $self->{dbh}->do('UPDATE identity.second_factor_challenges SET used_at = now() WHERE challenge_id = ? AND approved_at IS NOT NULL AND refused_at IS NULL AND used_at IS NULL AND expires_at > now()', undef, $cid);
    return ($n && $n ne '0E0') ? 1 : 0;
}
sub cancel_challenge ($self, $cid) { return $self->{dbh}->do('DELETE FROM identity.second_factor_challenges WHERE challenge_id = ?', undef, $cid) + 0 }

# -- trusted browsers
# a browser (or a hearth-cli device) the person trusts for TRUSTED_BROWSER_DAYS: the raw token for its cookie, the row
# hashed and bound to the account, named from the user agent
sub trust_browser ($self, $id, %o) {
    my $raw = _random(48);
    my $name = $o{name} // browser_name($o{user_agent});
    $self->{dbh}->do('INSERT INTO identity.trusted_browsers (token_hash, account_id, name, client, user_agent, expires_at) VALUES (?, ?, ?, ?, ?, now() + make_interval(days => ?))',
                     undef, sha256_hex($raw), $id, $name, $o{client}, $o{user_agent}, $o{days} // TRUSTED_BROWSER_DAYS);
    $self->_audit($id, 'browser.trusted', { name => $name, (defined $o{client} ? (client => $o{client}) : ()), _via(%o) });
    return $raw;
}
my $BROWSER_COLS = 'left(token_hash, 12) AS id, token_hash, account_id, name, client, user_agent, created_at, last_seen_at, expires_at';
# the row the cookie's token names, for this account, still in its days -- or undef; last_seen_at moves (once in five minutes)
sub trusted_browser ($self, $raw, $id) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/ && defined $id;
    my $r = $self->{dbh}->selectrow_hashref("SELECT $BROWSER_COLS FROM identity.trusted_browsers WHERE token_hash = ? AND account_id = ? AND expires_at > now()", undef, sha256_hex($raw), $id) or return undef;
    $self->{dbh}->do("UPDATE identity.trusted_browsers SET last_seen_at = now() WHERE token_hash = ? AND last_seen_at < now() - interval '5 minutes'", undef, $r->{token_hash});
    delete $r->{token_hash};
    return $r;
}
# the account's trusted browsers, the most recently seen first: { id, name, client, user_agent, created_at, last_seen_at, expires_at }
sub trusted_browsers_of ($self, $id) {
    my $rows = $self->{dbh}->selectall_arrayref("SELECT $BROWSER_COLS FROM identity.trusted_browsers WHERE account_id = ? AND expires_at > now() ORDER BY last_seen_at DESC, token_hash", { Slice => {} }, $id);
    delete $_->{token_hash} for @$rows;
    return @$rows;
}
# the handle of a browser's cookie token (the first twelve characters of its hash), to mark "this one" in a list
sub browser_handle ($raw) { return defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/ ? substr(sha256_hex($raw), 0, 12) : undef }
sub forget_browser ($self, $id, $handle, %o) {
    return 0 unless defined $handle && $handle =~ /^[0-9a-f]{12}$/;
    my $n = $self->{dbh}->do('DELETE FROM identity.trusted_browsers WHERE account_id = ? AND left(token_hash, 12) = ?', undef, $id, $handle);
    return 0 unless $n && $n ne '0E0';
    $self->_audit($id, 'browser.forgotten', { id => $handle, _via(%o) });
    return 1;
}
sub forget_browsers ($self, $id, %o) {
    my $n = $self->{dbh}->do('DELETE FROM identity.trusted_browsers WHERE account_id = ?', undef, $id);
    $n = 0 if !$n || $n eq '0E0';
    $self->_audit($id, 'browsers.forgotten', { count => $n + 0, _via(%o) }) if $n;
    return $n + 0;
}
# a browser's name from its user agent, as the Security block and the mail say it: "Chrome on Android", "Safari on an
# iPhone", "hearth-cli on Linux", "curl"; "a browser" when nothing is recognised
sub browser_name ($ua) {
    $ua //= '';
    my $b = $ua =~ m{^hearth-cli/} ? 'hearth-cli' : $ua =~ m{^curl/} ? 'curl' : $ua =~ /\bEdg(?:e|A|iOS)?\//i ? 'Edge' : $ua =~ /\bOPR\//i ? 'Opera' : $ua =~ /\bFirefox\//i ? 'Firefox'
         : $ua =~ /\bChrom(?:e|ium)\//i ? 'Chrome' : $ua =~ /\bSafari\//i ? 'Safari' : $ua =~ /\bMojolicious\b/ ? 'a Mojolicious client' : '';
    my $os = $ua =~ /\biPhone\b/ ? 'an iPhone' : $ua =~ /\biPad\b/ ? 'an iPad' : $ua =~ /\bAndroid\b/ ? 'Android' : $ua =~ /\bWindows\b/ ? 'Windows' : $ua =~ /\bMac OS X\b|\bMacintosh\b/ ? 'macOS'
          : $ua =~ /\bCrOS\b/ ? 'ChromeOS' : $ua =~ /\bLinux\b/ ? 'Linux' : '';
    return 'a browser' unless length $b || length $os;
    return length $b && length $os ? "$b on $os" : length $b ? $b : "a browser on $os";
}
# an operator's reset takes the trusted browsers and the open challenges too (remove_second_factor leaves them: a person
# turning one factor off keeps their trusted browsers)
sub forget_all_proofs ($self, $id) {
    eval { $self->{dbh}->do('DELETE FROM identity.trusted_browsers WHERE account_id = ?', undef, $id); $self->{dbh}->do('DELETE FROM identity.second_factor_challenges WHERE account_id = ?', undef, $id) };
    return 1;
}

# ---- OAuth 2.1 for apps and AI clients (schema 012; docs/login.md "Apps and AI clients") ----
# A client that registered itself with the login service (RFC 7591: kind app, public -- no secret, PKCE in its place),
# the consent an account gave it (identity.oauth_consents: the scopes, when, last used), and its tokens: an access token
# of kind app and, with offline_access, a refresh token of kind refresh, both under the app's client id and bound to no
# session -- signing out of a browser must not disconnect a phone's Claude; disconnecting the app (revoke_consent) does.
# The login daemon calls these from Hearth::Login::OAuth; the API's connected-apps abilities and the account page read
# consents_of and call revoke_consent; the administrator's abilities read oauth_apps and call remove_oauth_app.

use constant APP_SCOPES => [qw(read write offline_access)];     # what an app may ask for: the API's two scopes, and a refresh token

# a registered app: client_id, name, redirect_uris (a list), client_uri, logo_uri, scope (the scopes it may ask for, space
# separated), registered_by (the client address), metadata (the registration document, a hash). Audited app.registered.
sub register_oauth_app ($self, %m) {
    die "the realm's database has no OAuth 2.1 tables yet (identity 012): sudo hearth apply\n" unless $self->oauth_app_cols;
    my $uris = $m{redirect_uris}; die "an app needs at least one redirect URI\n" unless ref $uris eq 'ARRAY' && @$uris;
    my $json = JSON::PP->new->canonical;
    $self->{dbh}->do(<<'SQL', undef, $m{client_id}, $m{name}, $uris->[0], $json->encode($uris), $m{client_uri}, $m{logo_uri}, $m{scope} // join(' ', @{ +APP_SCOPES }), $m{registered_by}, $json->encode($m{metadata} // {}));
INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri, kind, public, redirect_uris, client_uri, logo_uri, scope, registered_by, metadata)
VALUES (?, ?, NULL, ?, 'app', true, ?::jsonb, ?, ?, ?, ?, ?::jsonb)
SQL
    $self->_audit(undef, 'app.registered', { client => $m{client_id}, name => $m{name}, (defined $m{registered_by} ? (by => $m{registered_by}) : ()) });
    return $self->oauth_client($m{client_id});
}
# how many apps this client address registered in the last N minutes (the cap on self-registration)
sub registrations_from ($self, $client, $minutes = 60) {
    my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM identity.audit WHERE event = 'app.registered' AND at > now() - make_interval(mins => ?) AND details->>'by' = ?", undef, $minutes, $client // '');
    return $n + 0;
}
# the registered apps, for an administrator: each with how many accounts allowed it, newest first
sub oauth_apps ($self) {
    return [] unless $self->oauth_app_cols;
    return [ map { _client_row($_) } @{ $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }) } ];
SELECT c.client_id, c.name, c.kind, c.public, c.redirect_uri, c.redirect_uris::text AS redirect_uris, c.client_uri, c.logo_uri, c.scope, c.registered_by, c.created_at, c.last_used_at,
       (SELECT count(*) FROM identity.oauth_consents k WHERE k.client_id = c.client_id) AS accounts,
       (SELECT count(*) FROM identity.oauth_tokens t WHERE t.client_id = c.client_id AND t.expires_at > now()) AS tokens
  FROM identity.oauth_clients c WHERE c.kind = 'app' ORDER BY c.created_at DESC, c.client_id
SQL
}
# an administrator removes a registered app: its consents, codes and tokens go with it (the CASCADEs). 1, or 0 when there is
# no app of that id (the realm's own clients are the features' and are not removed here). Audited app.removed.
sub remove_oauth_app ($self, $id, %o) {
    my $c = $self->oauth_client($id);
    return 0 unless $c && ($c->{kind} // 'suite') eq 'app';
    $self->{dbh}->do('DELETE FROM identity.oauth_clients WHERE client_id = ?', undef, $id);
    $self->_audit(undef, 'app.removed', { client => $id, name => $c->{name}, _via(%o) });
    return 1;
}

# what the account allowed the client, or undef: { account_id, client_id, scope, granted_at, last_used_at }
sub consent ($self, $account_id, $client_id) {
    return undef unless $self->oauth_app_cols;
    return $self->{dbh}->selectrow_hashref('SELECT account_id, client_id, scope, granted_at, last_used_at FROM identity.oauth_consents WHERE account_id = ? AND client_id = ?', undef, $account_id, $client_id);
}
# the account allows the client these scopes (space separated): a new row, or the union with what it allowed before.
# Audited app.connected with the client's id, name and scope (via => 'page' | 'api' rides along).
sub grant_consent ($self, $account_id, $client_id, $scope, %o) {
    my %s = map { $_ => 1 } grep { length } split /\s+/, $scope // '';
    my $have = $self->consent($account_id, $client_id);
    $s{$_} = 1 for grep { length } split /\s+/, ($have ? $have->{scope} : '');
    my $all = join ' ', grep { $s{$_} } @{ +APP_SCOPES };
    $self->{dbh}->do(<<'SQL', undef, $account_id, $client_id, $all);
INSERT INTO identity.oauth_consents (account_id, client_id, scope) VALUES (?, ?, ?)
ON CONFLICT (account_id, client_id) DO UPDATE SET scope = EXCLUDED.scope
SQL
    my $c = $self->oauth_client($client_id);
    $self->_audit($account_id, 'app.connected', { client => $client_id, name => ($c ? $c->{name} : undef), scope => $all, _via(%o) });
    return $all;
}
# does the consent cover every scope asked for
sub consent_covers ($consent, $scope) {
    return 0 unless $consent;
    my %have = map { $_ => 1 } split /\s+/, $consent->{scope} // '';
    return (grep { !$have{$_} } grep { length } split /\s+/, $scope // '') ? 0 : 1;
}
# the apps the account allowed, newest first: [ { client_id, name, client_uri, logo_uri, scope, granted_at, last_used_at,
# tokens (live ones) } ] -- what the account page's "Connected apps" and GET /auth/apps list
sub consents_of ($self, $account_id) {
    return [] unless $self->oauth_app_cols;
    return $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }, $account_id);
SELECT k.client_id, c.name, c.client_uri, c.logo_uri, k.scope, k.granted_at, k.last_used_at,
       (SELECT count(*) FROM identity.oauth_tokens t WHERE t.client_id = k.client_id AND t.account_id = k.account_id AND t.expires_at > now()) AS tokens
  FROM identity.oauth_consents k JOIN identity.oauth_clients c ON c.client_id = k.client_id
 WHERE k.account_id = ? ORDER BY k.granted_at DESC, k.client_id
SQL
}
# the account disconnects the app: the consent and every token and code of that client for the account go, in one
# transaction. 1, or 0 when the account never allowed it. Audited app.revoked.
sub revoke_consent ($self, $account_id, $client_id, %o) {
    my $have = $self->consent($account_id, $client_id) or return 0;
    my $c = $self->oauth_client($client_id);
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    eval {
        $dbh->do('DELETE FROM identity.oauth_tokens WHERE client_id = ? AND account_id = ?', undef, $client_id, $account_id);
        $dbh->do('DELETE FROM identity.oauth_codes WHERE client_id = ? AND account_id = ?', undef, $client_id, $account_id);
        $dbh->do('DELETE FROM identity.oauth_consents WHERE account_id = ? AND client_id = ?', undef, $account_id, $client_id);
        $self->_audit($account_id, 'app.revoked', { client => $client_id, name => ($c ? $c->{name} : undef), _via(%o) });
        $dbh->commit;
        1;
    } or do { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" };
    return 1;
}
# the consent's last_used_at, at most once a minute (the resolver calls this for an app token)
sub touch_consent ($self, $account_id, $client_id) {
    return 0 unless $self->oauth_app_cols;
    $self->{dbh}->do("UPDATE identity.oauth_consents SET last_used_at = now() WHERE account_id = ? AND client_id = ? AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')", undef, $account_id, $client_id);
    $self->{dbh}->do("UPDATE identity.oauth_clients SET last_used_at = now() WHERE client_id = ? AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')", undef, $client_id);
    return 1;
}

# the tokens an app gets at the end of the code flow, in one transaction: an access token (kind app, scope read and/or
# write as consented, access_seconds -- 3600 by default) and, when the scope holds offline_access, a refresh token (kind
# refresh, refresh_days -- 90 by default), both under the app's client id with no session. { token, refresh_token (or
# undef), expires_in, scope }.
sub issue_app_tokens ($self, %o) {
    my ($secs, $days) = (int($o{access_seconds} // 3600) || 3600, int($o{refresh_days} // 90) || 90);
    my @scopes = grep { length } split /\s+/, $o{scope} // '';
    my $offline = grep { $_ eq 'offline_access' } @scopes;
    my $scope = (grep { $_ eq 'write' } @scopes) ? 'write' : 'read';           # the token's own scope: the API's ranking
    my ($access, $refresh) = (_random(48), $offline ? _random(48) : undef);
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    eval {
        my @dev = defined $o{device_id} ? (device_id => $o{device_id}) : ();     # the device the app named at the exchange (identity 029)
        $self->create_oauth_token(token => $access, kind => 'app', client_id => $o{client_id}, session_id => undef, account_id => $o{account_id}, seconds => $secs, scope => $scope, @dev);
        $self->create_oauth_token(token => $refresh, kind => 'refresh', client_id => $o{client_id}, session_id => undef, account_id => $o{account_id}, seconds => $days * 86400, scope => $scope, @dev) if defined $refresh;
        $dbh->commit;
        1;
    } or do { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" };
    return { token => $access, refresh_token => $refresh, expires_in => $secs, scope => join(' ', $scope, ($offline ? 'offline_access' : ())) };
}
# an app's refresh token traded for a new pair, with the same rotation and grace window as the API's own (api_refresh has
# the reasoning): undef when it is unknown, expired, not this client's, or its account not active -- or its consent gone (a
# disconnected app stays disconnected); else { token, refresh_token, expires_in, scope, recovered }. No session is
# involved: the new refresh token lives refresh_days from now, so an app in use never falls off and one left alone does.
sub app_refresh ($self, $raw, $client_id, %o) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/ && defined $client_id;
    my ($secs, $days) = (int($o{access_seconds} // 3600) || 3600, int($o{refresh_days} // 90) || 90);
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    my $out = eval {
        my $dv = $self->devices_col ? ', t.device_id' : '';                # the new pair stays the device's (identity 029)
        my $t = $dbh->selectrow_hashref(<<"SQL", undef, sha256_hex($raw), $client_id);
SELECT t.token_hash, t.account_id, t.successor_hash, t.scope$dv,
       (t.rotated_at IS NOT NULL AND t.rotated_at > now() - interval '300 seconds') AS in_grace
  FROM identity.oauth_tokens t JOIN identity.accounts a ON a.account_id = t.account_id
  JOIN identity.oauth_consents k ON k.account_id = t.account_id AND k.client_id = t.client_id
 WHERE t.token_hash = ? AND t.client_id = ? AND t.kind = 'refresh' AND t.session_id IS NULL AND t.expires_at > now() AND a.status = 'active'@{[ $self->_not_locked ]}
   FOR UPDATE OF t
SQL
        return { none => 1 } unless $t;
        my $recovered = 0;
        if (defined $t->{successor_hash}) {
            my $next = $t->{in_grace} ? $dbh->selectrow_hashref('SELECT token_hash FROM identity.oauth_tokens WHERE token_hash = ? AND expires_at > now() AND successor_hash IS NULL FOR UPDATE', undef, $t->{successor_hash}) : undef;
            unless ($next) { $self->_audit($t->{account_id}, 'token.replayed', { in_grace => ($t->{in_grace} ? 1 : 0), client => $client_id }); return { none => 1 } }
            $recovered = 1;
        }
        my ($access, $refresh) = (_random(48), _random(48));
        my $scope = $t->{scope} // 'write';
        my @dev = defined $t->{device_id} ? (device_id => $t->{device_id}) : ();
        $self->create_oauth_token(token => $access,  kind => 'app',     client_id => $client_id, session_id => undef, account_id => $t->{account_id}, seconds => $secs, scope => $scope, @dev);
        $self->create_oauth_token(token => $refresh, kind => 'refresh', client_id => $client_id, session_id => undef, account_id => $t->{account_id}, seconds => $days * 86400, scope => $scope, @dev);
        if ($recovered) {
            $dbh->do('UPDATE identity.oauth_tokens SET successor_hash = ?, rotated_at = now() WHERE token_hash = ?', undef, sha256_hex($refresh), $t->{successor_hash});
            $dbh->do('UPDATE identity.oauth_tokens SET successor_hash = ? WHERE token_hash = ?', undef, sha256_hex($refresh), $t->{token_hash});
        }
        else { $dbh->do('UPDATE identity.oauth_tokens SET successor_hash = ?, rotated_at = now() WHERE token_hash = ?', undef, sha256_hex($refresh), $t->{token_hash}) }
        $self->_audit($t->{account_id}, 'token.refreshed', { recovered => $recovered, client => $client_id });
        { token => $access, refresh_token => $refresh, expires_in => $secs, scope => "$scope offline_access", recovered => $recovered };
    };
    if (!$out) { my $e = $@; eval { $dbh->rollback }; die _clean($e) . "\n" }
    $dbh->commit;
    return $out->{none} ? undef : $out;
}
# an app revokes one of its own tokens (RFC 7009): an access token of kind app or a refresh token, under its client id.
# 1 when one went, 0 otherwise -- the caller answers 200 either way, as the RFC has it.
sub revoke_app_token ($self, $raw, $client_id) {
    return 0 unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/ && defined $client_id;
    my $n = $self->{dbh}->do("DELETE FROM identity.oauth_tokens WHERE token_hash = ? AND client_id = ? AND kind IN ('app', 'refresh')", undef, sha256_hex($raw), $client_id);
    return ($n && $n ne '0E0') ? 1 : 0;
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
# the live token with its account, or undef (unknown, spent, expired); locked_at (identity 030) says the account is locked:
# a reset link sets no password on a locked account (the caller refuses with the locked words)
sub token ($self, $raw) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/;
    my $lk = $self->lock_cols ? ', a.locked_at' : '';
    return $self->{dbh}->selectrow_hashref(<<"SQL", undef, sha256_hex($raw));
SELECT t.token_hash, t.account_id, t.kind, t.expires_at, a.email, a.display_name, a.status$lk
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
    # chat (schema chat, where the realm has it): the account's rows cascade with it, but a conversation is nobody's own
    # -- the ones it was in are noted first, and those nobody is left in go right after (Hearth::Chat::Store::leftovers,
    # which also takes the key packages its devices claimed and the reports that name no account any more)
    my $dbh = $self->{dbh};
    my $gids = eval {
        return undef unless $dbh->selectrow_array(q{SELECT to_regclass('chat.groups') IS NOT NULL});
        my $m1 = $dbh->selectrow_array(q{SELECT to_regclass('chat.member_spans') IS NOT NULL});
        $dbh->selectcol_arrayref('SELECT DISTINCT x.group_id FROM (SELECT gm.group_id, gm.device_id FROM chat.group_members gm'
                                 . ($m1 ? ' UNION ALL SELECT s.group_id, s.device_id FROM chat.member_spans s' : '')
                                 . ') x JOIN chat.devices d ON d.device_id = x.device_id WHERE d.account_id = ?'
                                 . ($m1 ? ' UNION SELECT group_id FROM chat.group_accounts WHERE account_id = ?' : ''), undef, $id, ($m1 ? $id : ()));
    };
    my $n = $dbh->do('DELETE FROM identity.accounts WHERE account_id = ?', undef, $id) + 0;
    if ($gids) {
        require Hearth::Chat::Store;
        eval { Hearth::Chat::Store->new(dbh => $dbh)->leftovers(groups => $gids); 1 }
            or warn 'chat: the conversations the account was in are left to the minute\'s clean-up (' . _clean($@) . ")\n";
    }
    return $n;
}

sub count ($self) {
    my ($all, $active) = $self->{dbh}->selectrow_array("SELECT count(*), count(*) FILTER (WHERE status = 'active') FROM identity.accounts");
    return ($all + 0, $active + 0);
}

# a credential sent to the API that opened nothing (no such token, expired, its session gone): one audit row a minute per
# client address -- token.refused, with the address and the first six characters of the credential's SHA-256 (a prefix of
# the id a personal token is listed by), never the credential -- so a scan that sends thousands leaves a line a minute, not
# a table. 1 when the row was written, 0 when this minute's row for the client is there already.
sub token_refused ($self, $client, $raw) {
    my $n = $self->{dbh}->do(<<'SQL', undef, $client // '', substr(sha256_hex($raw // ''), 0, 6), $client // '');
INSERT INTO identity.audit (account_id, event, details)
SELECT NULL, 'token.refused', jsonb_build_object('client', ?::text, 'hash', ?::text)
 WHERE NOT EXISTS (SELECT 1 FROM identity.audit WHERE event = 'token.refused' AND at > now() - interval '1 minute' AND details->>'client' = ?)
SQL
    return (($n // 0) + 0) > 0 ? 1 : 0;
}

# an event of an account's (or of nobody's: undef), with its details: what every verb here records; the API's daemon
# records its own through this
sub audit ($self, $id, $event, $details = {}) { $self->_audit($id, $event, $details); 1 }
sub _audit ($self, $id, $event, $details) {
    my $r = $self->{dbh}->do('INSERT INTO identity.audit (account_id, event, details) VALUES (?, ?, ?::jsonb)', undef, $id, $event, JSON::PP->new->canonical->encode($details));
    # the audit rows that are security notices queue one (Hearth::Security::Notice::from_audit: identity 030) -- every door
    # that changes something of an account comes through here, so none is missed
    if (defined $id && $self->lock_cols) { require Hearth::Security::Notice; eval { Hearth::Security::Notice::from_audit($self, $id, $event, $details); 1 } }
    return $r;
}
sub _q ($ident) { return '"' . ($ident =~ s/"/""/gr) . '"' }
sub _clean ($e) { $e = "$e"; $e =~ s/\s+/ /g; $e =~ s/\s*at \S+ line \d+\.?\s*$//; $e =~ s/^DBD::Pg::\S+ failed: //; return $e }

1;
