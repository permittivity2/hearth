package Hearth::Identity::Devices;
use v5.36;
use Hearth::Util ();

# An account's devices (identity 029; docs/notifications.md "Devices"): every phone app, terminal (a hearth-cli profile) and
# browser that signs in and says who it is. The device makes its own uuid and sends it with the sign-in -- `device`
# {uuid, name, kind} on the API's sign-in and its second step, device_uuid/device_name/device_kind on the OAuth token
# exchange -- and the session (or the app's tokens) is tied to it. A device is a LABEL, never a credential: its uuid opens
# nothing, and every ability that names one still needs the account's own token. Removing a device ends its sessions and
# deletes its tokens at once (and its app passwords: the hook below, Hearth::Identity::AppPasswords); the device's own copy is told by a
# notification of kind device-control, which is only a hint.
#
# Functions, each taking the identity store (Hearth::Identity::Store) or a DBI handle:
#
#   ready($s)                                  1 when identity 029 is in the database (checked once per handle)
#   register($s, $account_id, uuid => , name => , kind => , addr => )   the row (made, or touched and brought back when it
#                                              was removed); dies with the reason in words (a bad uuid, too many devices)
#   list($s, $account_id, all => 0|1)          the rows, newest seen first (all: the removed ones too)
#   get($s, $account_id, $uuid)                one row (removed ones too), or undef
#   by_id($s, $device_id)                      one row by its internal id, or undef
#   set_name($s, $account_id, $uuid, $name)    the row, or undef when the account has no such device
#   remove($s, $account_id, $uuid, %why)       { device => row, sessions => n, tokens => n }, or undef; audited
#   link_session($s, $session_id, $device_id)  a session (and so its tokens) belongs to the device
#   link_token($s, $token_hash, $device_id)    a session-less token (personal, an app's) belongs to the device
#   touch($s, $device_id, $addr)               last_seen_at/addr, at most once a minute
#   on_remove(sub ($dbh, $device) { ... })     a hook run inside remove's transaction (app passwords hang here)
#   row_out($row, $current_id)                 the row as the API answers it
#   purge($s)                                  devices removed more than REMOVED_DAYS ago: deleted (their notifications go with them)

our $MAX_DEVICES = 100;                # live devices per account (a variable: a test lowers it)
use constant REMOVED_DAYS => 90;        # a removed device's row is kept this long (the account page and the audit name it), then deleted
use constant KINDS => qw(cli android ios web other);
use constant COLS  => 'device_id, account_id, device_uuid::text AS uuid, name, kind, created_at, last_seen_at, last_seen_addr, revoked_at, notify_seq, (push_token IS NOT NULL) AS push';

my @REMOVE_HOOKS;
sub on_remove ($code) { push @REMOVE_HOOKS, $code; return scalar @REMOVE_HOOKS }

sub _dbh ($s) { return ref $s && eval { $s->can('dbh') } ? $s->dbh : $s }
sub _audit ($s, $id, $event, $d) {
    return $s->audit($id, $event, $d) if eval { $s->can('audit') };
    require JSON::PP;
    _dbh($s)->do('INSERT INTO identity.audit (account_id, event, details) VALUES (?, ?, ?::jsonb)', undef, $id, $event, JSON::PP->new->canonical->encode($d));
}

# identity 029 is there: checked once per store (or handle) -- a node reading ahead of the leader's apply does without devices
sub ready ($s) {
    my $slot = ref $s eq 'HASH' || (ref $s && eval { $s->isa('Hearth::Identity::Store') }) ? $s : undef;
    return $slot->{devices_ready} if $slot && defined $slot->{devices_ready};
    my ($ok) = eval { _dbh($s)->selectrow_array("SELECT to_regclass('identity.devices') IS NOT NULL") };
    $ok = $ok ? 1 : 0;
    $slot->{devices_ready} = $ok if $slot && !$@;
    return $ok;
}

sub valid_uuid ($u) { return defined $u && !ref $u && $u =~ /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i ? 1 : 0 }
sub clean_name ($n) {
    return '' unless defined $n && !ref $n;
    $n =~ s/[\x00-\x1f\x7f]+/ /g; $n =~ s/^\s+|\s+$//g; $n =~ s/\s{2,}/ /g;
    return length $n > 100 ? substr($n, 0, 100) : $n;
}
sub default_name ($kind) { return { cli => 'a terminal', android => 'an Android phone', ios => 'an iPhone or iPad', web => 'a browser', other => 'a device' }->{$kind} // 'a device' }

# a client's `device` as it came (a hash from JSON, or the OAuth form's three fields): { uuid, name, kind } checked, or dies
sub parse ($d) {
    die "device is an object: {uuid, name, kind}\n" unless ref $d eq 'HASH';
    my $uuid = $d->{uuid};
    die "device.uuid must be a UUID (8-4-4-4-12 hexadecimal digits), made by the device\n" unless valid_uuid($uuid);
    my $kind = lc(defined $d->{kind} && !ref $d->{kind} && length $d->{kind} ? $d->{kind} : 'other');
    die 'device.kind is one of ' . join(', ', KINDS) . "\n" unless grep { $_ eq $kind } KINDS;
    die "device.name is at most 100 characters\n" if defined $d->{name} && !ref $d->{name} && length $d->{name} > 100;
    return { uuid => lc $uuid, name => clean_name($d->{name}), kind => $kind };
}

# resurrect => 1 (the sign-in paths: the password, and the second factor, were just proved): a removed device that signs in
# again is back; 0 (device-register, a token alone): a removed device stays removed and the call dies with the reason (the
# review of 2026-12-31, S7)
sub register ($s, $account_id, %d) {
    my $p = parse({ uuid => $d{uuid}, name => $d{name}, kind => $d{kind} });
    my $dbh = _dbh($s);
    my $old = $dbh->selectrow_hashref('SELECT ' . COLS . ' FROM identity.devices WHERE account_id = ? AND device_uuid = ?', undef, $account_id, $p->{uuid});
    die "this device was removed from the account: only a sign-in with the password (and the second factor) brings it back\n" if $old && defined $old->{revoked_at} && !($d{resurrect} // 1);
    if (!$old || defined $old->{revoked_at}) {
        my ($n) = $dbh->selectrow_array('SELECT count(*) FROM identity.devices WHERE account_id = ? AND revoked_at IS NULL', undef, $account_id);
        die 'the account has ' . $MAX_DEVICES . " devices already: remove one first (devices, device-remove)\n" if $n >= $MAX_DEVICES;
    }
    # a new device takes the name and kind it was given (or a word for its kind); a known one keeps the person's name -- the
    # client only suggests one -- unless it had none, and keeps its kind (a phone's row is not made a terminal's by a later
    # caller). A removed device that signs in again is back.
    my $row = $dbh->selectrow_hashref(<<'SQL', undef, $account_id, $p->{uuid}, (length $p->{name} ? $p->{name} : default_name($p->{kind})), $p->{kind}, $d{addr});
INSERT INTO identity.devices (account_id, device_uuid, name, kind, last_seen_addr) VALUES (?, ?, ?, ?, ?)
ON CONFLICT (account_id, device_uuid) DO UPDATE
   SET last_seen_at = now(), last_seen_addr = coalesce(EXCLUDED.last_seen_addr, identity.devices.last_seen_addr), revoked_at = NULL,
       name = CASE WHEN identity.devices.name = '' THEN EXCLUDED.name ELSE identity.devices.name END
RETURNING device_id
SQL
    my $out = by_id($s, $row->{device_id});
    _audit($s, $account_id, 'device.registered', { uuid => $out->{uuid}, name => $out->{name}, kind => $out->{kind}, (defined $d{addr} ? (client => $d{addr}) : ()), ($d{via} ? (via => $d{via}) : ()) })
        if !$old || defined $old->{revoked_at};
    $out->{new} = $old ? 0 : 1;
    $out->{returned} = ($old && defined $old->{revoked_at}) ? 1 : 0;
    # a security notice (identity 030; Hearth::Security::Notice): a device added -- or a removed one back -- on an account that
    # had a device or signed in before; never for the very first device of a new account. Never fails the registration.
    if (($out->{new} || $out->{returned}) && _had_history($s, $account_id, $out->{device_id})) {
        my $name = "$out->{name} ($out->{kind}" . ($out->{returned} ? ', removed before and signed in again' : '') . ')';
        eval { require Hearth::Security::Notice; Hearth::Security::Notice::new_device($s, $account_id, name => $name, (defined $d{addr} ? (client => $d{addr}) : ()), ($d{via} ? (via => $d{via}) : ())) };
    }
    return $out;
}
# the account had another device (live or removed), or signed in before this sign-in: a login.ok audit row older than
# HISTORY_MINUTES (the sign-in that brings a device -- the page's, before an app's code exchange -- is minutes old at most)
use constant HISTORY_MINUTES => 15;
sub _had_history ($s, $account_id, $device_id) {
    my $dbh = _dbh($s);
    my ($other) = eval { $dbh->selectrow_array('SELECT 1 FROM identity.devices WHERE account_id = ? AND device_id <> ? LIMIT 1', undef, $account_id, $device_id) };
    return 1 if $other;
    my ($seen) = eval { $dbh->selectrow_array("SELECT 1 FROM identity.audit WHERE account_id = ? AND event = 'login.ok' AND at < now() - make_interval(mins => ?) LIMIT 1", undef, $account_id, HISTORY_MINUTES) };
    return $seen ? 1 : 0;
}

sub list ($s, $account_id, %o) {
    return @{ _dbh($s)->selectall_arrayref('SELECT ' . COLS . ' FROM identity.devices WHERE account_id = ?' . ($o{all} ? '' : ' AND revoked_at IS NULL')
                                           . ' ORDER BY revoked_at IS NOT NULL, last_seen_at DESC, device_id DESC', { Slice => {} }, $account_id) };
}
sub get ($s, $account_id, $uuid) {
    return undef unless valid_uuid($uuid);
    return _dbh($s)->selectrow_hashref('SELECT ' . COLS . ' FROM identity.devices WHERE account_id = ? AND device_uuid = ?', undef, $account_id, lc $uuid);
}
sub by_id ($s, $device_id) {
    return undef unless defined $device_id && $device_id =~ /^\d+$/;
    return _dbh($s)->selectrow_hashref('SELECT ' . COLS . ' FROM identity.devices WHERE device_id = ?', undef, $device_id);
}
sub set_name ($s, $account_id, $uuid, $name, %o) {
    my $n = clean_name($name);
    die "a device needs a name\n" unless length $n;
    die "a device's name is at most 100 characters\n" if length($name // '') > 100;
    my $d = get($s, $account_id, $uuid) or return undef;
    _dbh($s)->do('UPDATE identity.devices SET name = ? WHERE device_id = ?', undef, $n, $d->{device_id});
    _audit($s, $account_id, 'device.renamed', { uuid => $d->{uuid}, from => $d->{name}, to => $n, ($o{via} ? (via => $o{via}) : ()) });
    return by_id($s, $d->{device_id});
}

# the device removed: its sessions end (their tokens with them, the CASCADE), its session-less tokens and its notifications are
# deleted, the hooks run
# (its app passwords revoked: Hearth::Identity::AppPasswords), all in one transaction; the row stays, marked, for REMOVED_DAYS. Removing a removed device again
# revokes whatever was tied to it since (nothing, unless it signed in again -- which brings it back) and answers the same.
sub remove ($s, $account_id, $uuid, %o) {
    my $d = get($s, $account_id, $uuid) or return undef;
    my $dbh = _dbh($s);
    my $own = $dbh->{AutoCommit};
    $dbh->begin_work if $own;
    my %n;
    eval {
        $dbh->do('UPDATE identity.devices SET revoked_at = coalesce(revoked_at, now()), push_token = NULL WHERE device_id = ?', undef, $d->{device_id});
        $n{sessions} = $dbh->do('DELETE FROM identity.sessions WHERE device_id = ?', undef, $d->{device_id}) + 0;
        $n{tokens}   = $dbh->do('DELETE FROM identity.oauth_tokens WHERE device_id = ?', undef, $d->{device_id}) + 0;
        $dbh->do('DELETE FROM identity.notifications WHERE device_id = ?', undef, $d->{device_id});      # nothing waits for a device that is gone
        require Hearth::Identity::AppPasswords;       # its hook: the device's app passwords are revoked with it (identity 031)
        $_->($dbh, $d) for @REMOVE_HOOKS;
        $dbh->do('UPDATE identity.accounts SET updated_at = now() WHERE account_id = ?', undef, $account_id);     # the stamp a remembered answer is compared with (Store::touch_access)
        _audit($s, $account_id, 'device.removed', { uuid => $d->{uuid}, name => $d->{name}, sessions => $n{sessions}, tokens => $n{tokens}, ($o{via} ? (via => $o{via}) : ()), ($o{by} ? (by => $o{by}) : ()) });
        $dbh->commit if $own;
        1;
    } or do { my $e = $@; eval { $dbh->rollback } if $own; die $e };
    return { device => by_id($s, $d->{device_id}), %n };
}

sub link_session ($s, $session_id, $device_id) {
    return 0 unless defined $session_id && defined $device_id;
    return _dbh($s)->do('UPDATE identity.sessions SET device_id = ? WHERE session_id = ?', undef, $device_id, $session_id) + 0;
}
# family => { account_id, client_id } (an app's token): the app's session-less tokens of that account not tied to any device
# yet -- the refresh token that came with this access token -- belong to the device too, so removing it ends the pair and
# every rotation of it (the review of 2026-12-31, S4)
sub link_token ($s, $token_hash, $device_id, %o) {
    return 0 unless defined $token_hash && defined $device_id;
    my $dbh = _dbh($s);
    my $n = $dbh->do('UPDATE identity.oauth_tokens SET device_id = ? WHERE token_hash = ?', undef, $device_id, $token_hash) + 0;
    if (ref $o{family} eq 'HASH' && defined $o{family}{account_id} && defined $o{family}{client_id}) {
        $n += $dbh->do("UPDATE identity.oauth_tokens SET device_id = ? WHERE account_id = ? AND client_id = ? AND session_id IS NULL AND device_id IS NULL AND kind IN ('app', 'refresh')",
                       undef, $device_id, $o{family}{account_id}, $o{family}{client_id}) + 0;
    }
    return $n;
}
sub touch ($s, $device_id, $addr = undef) {
    return 0 unless defined $device_id;
    return _dbh($s)->do("UPDATE identity.devices SET last_seen_at = now(), last_seen_addr = coalesce(?, last_seen_addr) WHERE device_id = ? AND revoked_at IS NULL AND last_seen_at < now() - interval '1 minute'", undef, $addr, $device_id) + 0;
}
sub purge ($s) {
    return _dbh($s)->do('DELETE FROM identity.devices WHERE revoked_at < now() - make_interval(days => ?)', undef, REMOVED_DAYS) + 0;
}

sub row_out ($r, $current = undef) {
    return undef unless $r;
    my $iso = \&Hearth::Util::iso_time;
    return { uuid => $r->{uuid}, name => $r->{name}, kind => $r->{kind}, created_at => $iso->($r->{created_at}), last_seen_at => $iso->($r->{last_seen_at}),
             last_seen_addr => $r->{last_seen_addr}, revoked_at => $iso->($r->{revoked_at}), push => ($r->{push} ? \1 : \0),
             current => ((defined $current && $current eq ($r->{device_id} // '')) ? \1 : \0) };
}

1;
