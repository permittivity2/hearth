package Hearth::Identity::Lock;
use v5.36;
use Digest::SHA qw(sha256_hex);
use Scalar::Util ();
use JSON::PP ();
use Crypt::PRNG ();
use Hearth::Util ();
use Hearth::Identity::Store ();

# The account lock (docs/login.md "Locking an account"; docs/glossary.md "lock"), identity 030. Not a suspension: a
# suspended account (status disabled) is an administrator's harsh stop -- no sign-in and no mail in or out; a LOCKED
# account (accounts.locked_at) cannot sign in on any door and sends nothing, but mail TO it is still delivered, and its
# owner can lock it themselves in one click from a notice mail (Hearth::Security::Notice) and unlock it again:
#
#   lock($store, $id, how => link|page|api|admin|cli, by => <who>, why => <words>, client => <address>)
#       locked_at set first (every door asks it), then every credential of the account written into identity.lock_tombstones
#       (a call that still sends one is answered with the locked words, not a bare 401) and revoked with Store::revoke_access
#       (sessions, personal tokens, apps, trusted browsers, challenges); audited account.locked -- the notice 'locked'
#       follows from the audit row. { locked => 1, already => 0|1, revoked => {...} }
#   unlock($store, $id, how => code|admin|request|cli, by => <who>)
#       locked_at cleared, the tombstones and a pending code gone, open requests closed; audited account.unlocked (the
#       notice 'unlocked'). { unlocked => 1, already => 0|1 }
#   The ways back: (a) a code mailed to the account's CONFIRMED recovery address (send_code / unlock_with_code; an ordinary
#   account only), (b) a request to the administrators (request; requests / answer for them), (c) an administrator: another
#   one over the API or the page, or root's `sudo hearth account unlock <email>` -- the only way for a locked ADMIN
#   account on its own, which every door tells it in one sentence (words()).
#
# Every public door (the lock link, the code, the request) answers the same words whether or not the address is an account
# and whatever its state, and is throttled per client address (CLIENT_TRIES in CLIENT_MINUTES).

use constant TOKEN_HOURS    => 168;    # the lock link and the request link: 7 days
use constant CODE_MINUTES   => 10;
use constant CODE_TRIES     => 5;
use constant CODES_PER_HOUR => 3;
use constant CODE_GAP_SECONDS => 30;
use constant CLIENT_TRIES   => 10;     # public asks (lock links, codes, requests, wrong codes) per client address
use constant CLIENT_MINUTES => 15;
use constant TOMBSTONE_DAYS => 90;

sub _dbh ($h) { return (Scalar::Util::blessed($h) && !$h->isa('DBI::db') && $h->can('dbh')) ? $h->dbh : $h }
sub _store ($h) {
    return $h if Scalar::Util::blessed($h) && $h->isa('Hearth::Identity::Store');
    require Hearth::Identity::Store;
    return Hearth::Identity::Store->new(dbh => _dbh($h));
}

# identity 030 there? (a store keeps the answer)
sub ready ($store) {
    return 0 unless $store;
    return $store->lock_cols if Scalar::Util::blessed($store) && $store->can('lock_cols');
    my ($ok) = eval { _dbh($store)->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'locked_at'") };
    return $ok ? 1 : 0;
}
sub is_locked ($store, $id) {
    return 0 unless defined $id && ready($store);
    my ($at) = eval { _dbh($store)->selectrow_array('SELECT locked_at FROM identity.accounts WHERE account_id = ?', undef, $id) };
    return defined $at ? 1 : 0;
}
sub is_admin_account ($store, $id) {
    my ($n) = eval { _dbh($store)->selectrow_array("SELECT count(*) FROM identity.account_roles WHERE account_id = ? AND role = 'admin'", undef, $id) };
    return $n ? 1 : 0;
}

sub lock ($store, $id, %o) {
    $store = _store($store);
    die "the lock is not in the database yet (identity 030): sudo hearth apply on an identity node\n" unless ready($store);
    my $dbh = $store->dbh;
    my $how = $o{how} // 'cli';
    # one transaction: the flag, the tombstones, the revocations and the audit row hold or fall together -- a lock that
    # revoked nothing (and an unlock that would bring everything back) cannot happen (the review of 2026-12-31, L23)
    $dbh->begin_work;
    my ($already, $r) = eval {
        my ($locked) = $dbh->selectrow_array('UPDATE identity.accounts SET locked_at = now(), locked_why = ?, updated_at = now() WHERE account_id = ? AND locked_at IS NULL RETURNING account_id', undef, (defined $o{why} && length $o{why} ? substr($o{why}, 0, 500) : undef), $id);
        my $already = defined $locked ? 0 : 1;
        # the credentials that are about to go, remembered by their hash: a call that still carries one hears why it stopped
        $dbh->do(<<'SQL', undef, TOMBSTONE_DAYS, $id);
INSERT INTO identity.lock_tombstones (token_hash, account_id, expires_at)
SELECT token_hash, account_id, least(expires_at, now() + make_interval(days => ?)) FROM identity.oauth_tokens WHERE account_id = ? AND expires_at > now()
ON CONFLICT (token_hash) DO NOTHING
SQL
        my $r = $store->revoke_access($id, keep => '', reason => 'lock', (defined $o{via} ? (via => $o{via}) : ()), (defined $o{by} ? (by => $o{by}) : ()));
        $store->audit($id, 'account.locked', { how => $how, (defined $o{by} ? (by => $o{by}) : ()), (defined $o{why} && length $o{why} ? (why => $o{why}) : ()), (defined $o{client} ? (client => $o{client}) : ()) }) unless $already;
        $dbh->commit;
        ($already, $r);
    };
    unless (defined $r) { my $e = $@; eval { $dbh->rollback }; die(($e =~ s/\s+$//r) . "\n") }
    # the open mail connections end with the rest (the mail vip holder: within the minute)
    $store->kick_mail($id, 'lock') if $store->can('kick_mail');
    device_hint($store, $id, 'lock', 'locked') unless $already;
    return { locked => 1, already => $already, revoked => $r };
}

sub unlock ($store, $id, %o) {
    $store = _store($store);
    die "the lock is not in the database yet (identity 030): sudo hearth apply on an identity node\n" unless ready($store);
    my $dbh = $store->dbh;
    my $n = $dbh->do('UPDATE identity.accounts SET locked_at = NULL, locked_why = NULL, updated_at = now() WHERE account_id = ? AND locked_at IS NOT NULL', undef, $id);
    my $already = (!$n || $n eq '0E0') ? 1 : 0;
    $dbh->do('DELETE FROM identity.lock_tombstones WHERE account_id = ?', undef, $id);
    $dbh->do('DELETE FROM identity.unlock_codes WHERE account_id = ?', undef, $id);
    my $how = $o{how} // 'cli';
    $dbh->do("UPDATE identity.unlock_requests SET state = ?, answered_at = now(), answered_by = ? WHERE account_id = ? AND state = 'open'",
             undef, ($how eq 'request' || $how eq 'admin' ? 'approved' : 'closed'), $o{by} // $how, $id);
    $store->audit($id, 'account.unlocked', { how => $how, (defined $o{by} ? (by => $o{by}) : ()), (defined $o{client} ? (client => $o{client}) : ()) }) unless $already;
    device_hint($store, $id, 'unlock', 'unlocked') unless $already;
    return { unlocked => 1, already => $already };
}
# the account's devices told (identity 029; docs/notifications.md): a device-control notification to every live device --
# only a hint, the revocation above is what holds (a locked account's devices have no token left to read it with until it is
# unlocked and they sign in again). Never fails the lock.
sub device_hint ($store, $id, $action, $event) {
    my $r = eval {
        require Hearth::Notifications;
        return undef unless Hearth::Notifications::ready($store);
        Hearth::Notifications::notify($store, $id, kind => 'device-control', payload => { action => $action, event => $event, reason => "the account was $event" });
    };
    return $r ? $r->{devices} : 0;
}

# ---- the words --------------------------------------------------------------------------------------------------------
# the operator node a locked administrator is sent to: features.login.controller, else none named
sub controller ($cfg) {
    my $l = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' && ref $cfg->{features}{login} eq 'HASH' ? $cfg->{features}{login} : {};
    my $c = $l->{controller};
    return (defined $c && !ref $c && $c =~ /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/) ? $c : undef;
}
sub admin_words ($cfg, $email) {
    my $c = controller($cfg);
    return 'Your account is locked. ' . (defined $c ? "ssh to $c and run: sudo hearth account unlock $email" : "ssh to an operator node of this realm and run: sudo hearth account unlock $email");
}
# how to unlock, for a mail or a page: an administrator's root line; a code to the confirmed recovery address; the request
sub unlock_how ($store, $cfg, $a, %o) {
    my $bd = ref $cfg eq 'HASH' ? $cfg->{base_domain} // 'example.com' : 'example.com';
    my $base = $o{base} // "https://login.$bd";
    if (is_admin_account($store, $a->{account_id})) {
        my $c = controller($cfg);
        return 'To unlock it: ' . (defined $c ? "ssh to $c" : 'ssh to an operator node of this realm') . " and run: sudo hearth account unlock $a->{email} (or another administrator unlocks it).";
    }
    my $rec = eval { _store($store)->recovery_address($a->{account_id}) };
    return "To unlock it: $base/unlock -- a code goes to your recovery address " . Hearth::Identity::Store::mask_address($rec->{address}) . ', or ask the administrators there.' if $rec && $rec->{confirmed} && $rec->{settled};
    return "To unlock it, ask the administrators: $base/unlock" . ($rec && $rec->{confirmed} ? ' (a code to the recovery address only once it has been confirmed for ' . Hearth::Identity::Store::RECOVERY_SETTLE_DAYS . ' days)' : '');
}
# What a door says to a locked account that proved who it is (the password, or a credential the lock revoked): an
# administrator's account hears the one line of admin_words and nothing else; an ordinary one what happened and how back.
# (error => sentence, how => url | undef, admin => 0|1)
sub words ($store, $cfg, $a, %o) {
    return (error => admin_words($cfg, $a->{email}), admin => 1) if is_admin_account($store, $a->{account_id});
    my $bd = ref $cfg eq 'HASH' ? $cfg->{base_domain} // 'example.com' : 'example.com';
    my $base = $o{base} // "https://login.$bd";
    return (error => 'Your account is locked: nothing can sign in to it and nothing is sent from it; mail to it still arrives. ' . unlock_how($store, $cfg, $a, base => $base), how => "$base/unlock", admin => 0);
}
# the API's answer to a locked account: { error, locked: true } for an administrator; + how for anyone else
sub api_answer ($store, $cfg, $a, %o) {
    my %w = words($store, $cfg, $a, %o);
    return { error => $w{error}, locked => JSON::PP::true() } if $w{admin};
    return { error => $w{error}, locked => JSON::PP::true(), how => $w{how} };
}

# ---- one-time links: lock (a notice mail's Lock button), unlockreq (the lock mail's request link) ------------------------
# A token of its own per mail: an earlier one stays good (a later mail must not void the link in the first).
sub make_token ($store, $id, $kind) {
    die "unknown token kind $kind\n" unless $kind =~ /^(?:lock|unlockreq)$/;
    my $raw = Hearth::Util::random_token(48, 'alnum');
    _dbh($store)->do('INSERT INTO identity.tokens (token_hash, account_id, kind, expires_at) VALUES (?, ?, ?, now() + make_interval(hours => ?))', undef, sha256_hex($raw), $id, $kind, TOKEN_HOURS);
    return $raw;
}
# the live token of that kind, with its account: { account_id, email, kind } or undef
sub token ($store, $raw, $kind) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/;
    return _dbh($store)->selectrow_hashref(<<'SQL', undef, sha256_hex($raw), $kind);
SELECT t.account_id, t.kind, a.email, a.status FROM identity.tokens t JOIN identity.accounts a USING (account_id)
 WHERE t.token_hash = ? AND t.kind = ? AND t.used_at IS NULL AND t.expires_at > now() AND a.status <> 'deleted'
SQL
}
sub spend ($store, $raw) { my $n = _dbh($store)->do('UPDATE identity.tokens SET used_at = now() WHERE token_hash = ? AND used_at IS NULL', undef, sha256_hex($raw // '')); return ($n && $n ne '0E0') ? 1 : 0 }

# the public doors' throttle: asks from this client in the window (every kind counts)
sub throttled ($store, $client) {
    my ($n) = eval { _dbh($store)->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'unlock.asked' AND at > now() - make_interval(mins => ?) AND details->>'client' = ?}, undef, CLIENT_MINUTES, $client // '') };
    return ($n // 0) >= CLIENT_TRIES ? 1 : 0;
}
sub asked ($store, $client, $what, $id = undef) { eval { _store($store)->audit($id, 'unlock.asked', { client => $client // '', what => $what }) }; 1 }

# The lock link pressed: the account behind the token is locked (how link) and the token spent. (locked => 1, email) or
# undef (an unknown, spent or expired token). The caller checks throttled() first.
sub lock_by_link ($store, $raw, %o) {
    $store = _store($store);
    asked($store, $o{client}, 'lock');
    my $t = token($store, $raw, 'lock') or return undef;
    spend($store, $raw) or return undef;
    my $r = lock($store, $t->{account_id}, how => 'link', client => $o{client}, by => 'the link in a notice mail');
    return { %$r, email => $t->{email}, account_id => $t->{account_id} };
}

sub _code_hash ($id, $code) { return sha256_hex("unlock\n$id\n" . (($code // '') =~ s/\D//gr)) }
# A code to unlock: mailed to the account's confirmed recovery address when the address is a locked ordinary account
# that has one -- else nothing happens, and the caller says the same words either way. 1 when a code went out, 0
# otherwise (the reason in $@ for the logs, never for the asker). mailer => an object with send.
sub send_code ($store, $cfg, $email, %o) {
    $store = _store($store);
    my $a = (defined $email && $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/) ? $store->find($email) : undef;
    asked($store, $o{client}, 'code', $a ? $a->{account_id} : undef);
    return 0 unless $a && $a->{status} eq 'active' && defined $a->{locked_at};
    return 0 if is_admin_account($store, $a->{account_id});
    # a confirmed recovery address, and one confirmed RECOVERY_SETTLE_DAYS ago or more: an address pointed elsewhere and
    # confirmed from there just before the lock must not be the way back in (the review of 2026-12-31, S1); the
    # administrators are the way back meanwhile
    my $rec = $store->recovery_address($a->{account_id});
    return 0 unless $rec && $rec->{confirmed} && $rec->{settled};
    my $dbh = $store->dbh;
    my ($n) = $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'unlock.code_sent' AND account_id = ? AND at > now() - interval '1 hour'}, undef, $a->{account_id});
    return 0 if $n >= CODES_PER_HOUR;
    my ($gap) = $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'unlock.code_sent' AND account_id = ? AND at > now() - make_interval(secs => ?)}, undef, $a->{account_id}, CODE_GAP_SECONDS);
    return 0 if $gap;
    my $code = Crypt::PRNG::random_string_from('0123456789', 10);
    $dbh->do(<<'SQL', undef, $a->{account_id}, _code_hash($a->{account_id}, $code), CODE_MINUTES);
INSERT INTO identity.unlock_codes (account_id, code_hash, sent_at, expires_at, tries) VALUES (?, ?, now(), now() + make_interval(mins => ?), 0)
ON CONFLICT (account_id) DO UPDATE SET code_hash = EXCLUDED.code_hash, sent_at = now(), expires_at = EXCLUDED.expires_at, tries = 0
SQL
    my $bd = $cfg->{base_domain} // 'example.com';
    my $base = $o{base} // "https://login.$bd";
    require Hearth::Identity::FactorMail;
    $o{mailer}->send(to => $rec->{address}, subject => "Your code to unlock $a->{email}",
        body => "Hello,\n\nSomeone -- hopefully you -- asked to unlock the account $a->{email} at $bd" . (defined $o{client} ? ", from $o{client}" : '') . ".\n\n"
              . 'The code: ' . Hearth::Identity::FactorMail::spaced($code) . "\n\nType it at $base/unlock with the address. It works once, for " . CODE_MINUTES . " minutes.\n\n"
              . "If this was not you, do nothing: the account stays locked.\n");
    $store->audit($a->{account_id}, 'unlock.code_sent', { to => Hearth::Identity::Store::mask_address($rec->{address}), (defined $o{client} ? (client => $o{client}) : ()) });
    return 1;
}
# the code typed back with the address: the account is unlocked (how code) and its row answered, or undef (a wrong code,
# none out, expired, five wrong ones already: all the same to the asker)
sub unlock_with_code ($store, $email, $code, %o) {
    $store = _store($store);
    my $a = (defined $email && $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/) ? $store->find($email) : undef;
    asked($store, $o{client}, 'unlock', $a ? $a->{account_id} : undef);
    return undef unless $a && defined $a->{locked_at};
    my $c = ($code // '') =~ s/\D//gr;
    my $dbh = $store->dbh;
    my $n = length $c == 10 ? $dbh->do('DELETE FROM identity.unlock_codes WHERE account_id = ? AND code_hash = ? AND expires_at > now() AND tries < ?', undef, $a->{account_id}, _code_hash($a->{account_id}, $c), CODE_TRIES) : 0;
    unless ($n && $n ne '0E0') { $dbh->do('UPDATE identity.unlock_codes SET tries = tries + 1 WHERE account_id = ?', undef, $a->{account_id}); return undef }
    unlock($store, $a->{account_id}, how => 'code', client => $o{client});
    return $a;
}

# A request to the administrators: by the token of the lock mail (token => raw), or by the address (email =>); note =>
# a few words. Recorded when the account is locked and has no open request (a second ask adds nothing); the caller
# answers the same words in every case. The request's id, or undef.
sub request ($store, %o) {
    $store = _store($store);
    my $a;
    if (defined $o{token}) { my $t = token($store, $o{token}, 'unlockreq'); $a = $t ? $store->find_by_id($t->{account_id}) : undef }
    elsif (defined $o{email} && $o{email} =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/) { $a = $store->find($o{email}) }
    asked($store, $o{client}, 'request', $a ? $a->{account_id} : undef);
    return undef unless $a && defined $a->{locked_at} && $a->{status} ne 'deleted';
    my $dbh = $store->dbh;
    my ($open) = $dbh->selectrow_array("SELECT id FROM identity.unlock_requests WHERE account_id = ? AND state = 'open'", undef, $a->{account_id});
    return $open if $open;
    my $note = defined $o{note} ? substr($o{note} =~ s/[\x00-\x08\x0b-\x1f\x7f]//gr, 0, 1000) : '';
    my ($rid) = $dbh->selectrow_array('INSERT INTO identity.unlock_requests (account_id, via, client, note) VALUES (?, ?, ?, ?) RETURNING id', undef, $a->{account_id}, ($o{token} ? 'link' : $o{via} // 'page'), $o{client}, $note);
    spend($store, $o{token}) if defined $o{token};
    $store->audit($a->{account_id}, 'unlock.requested', { id => $rid + 0, via => ($o{token} ? 'link' : $o{via} // 'page'), (defined $o{client} ? (client => $o{client}) : ()) });
    return $rid;
}
# the requests for the administrators, newest first: state => open (default) | all
sub requests ($store, %o) {
    return [] unless ready($store);
    my $where = ($o{state} // 'open') eq 'all' ? '' : 'WHERE r.state = ?';
    my $lim = int($o{limit} // 100) || 100;
    return _dbh($store)->selectall_arrayref(<<"SQL", { Slice => {} }, ($where ? ($o{state} // 'open') : ()), $lim);
SELECT r.id, r.account_id, a.email, a.locked_at IS NOT NULL AS locked, to_char(a.locked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS locked_at, a.locked_why,
       to_char(r.at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS at, r.via, r.client, r.note, r.state,
       to_char(r.answered_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS answered_at, r.answered_by, r.answer_note,
       EXISTS (SELECT 1 FROM identity.account_roles x WHERE x.account_id = a.account_id AND x.role = 'admin') AS admin
  FROM identity.unlock_requests r JOIN identity.accounts a USING (account_id) $where
 ORDER BY r.at DESC LIMIT ?
SQL
}
# an administrator's answer: approve (the account is unlocked, how request) or deny (the request closed; the account told).
# The row after it, or dies with the sentence.
sub answer ($store, $rid, $answer, %o) {
    $store = _store($store);
    die "the answer is approve or deny\n" unless ($answer // '') =~ /^(?:approve|deny)$/;
    my $dbh = $store->dbh;
    my $r = (defined $rid && $rid =~ /^\d+$/) ? $dbh->selectrow_hashref('SELECT id, account_id, state FROM identity.unlock_requests WHERE id = ?', undef, $rid) : undef;
    die "no such unlock request\n" unless $r;
    die "that request was $r->{state} already\n" unless $r->{state} eq 'open';
    my $note = defined $o{note} ? substr($o{note}, 0, 1000) : undef;
    if ($answer eq 'approve') { unlock($store, $r->{account_id}, how => 'request', by => $o{by}) }
    $dbh->do('UPDATE identity.unlock_requests SET state = ?, answered_at = coalesce(answered_at, now()), answered_by = ?, answer_note = ? WHERE id = ?', undef, ($answer eq 'approve' ? 'approved' : 'denied'), $o{by} // '', $note, $rid);
    $store->audit($r->{account_id}, 'unlock.answered', { id => $rid + 0, answer => $answer, (defined $o{by} ? (by => $o{by}) : ()), (defined $o{via} ? (via => $o{via}) : ()) });
    my ($row) = grep { $_->{id} == $rid } @{ requests($store, state => 'all', limit => 1000) };
    return $row;
}

1;
