package Hearth::Chat::Store;
use v5.36;
use Hearth::Util ();

# The SQL behind Hearth Chat's relay (schema chat, docs/chat.md "What the server stores"). The server orders and
# stores bytes it cannot read: MLS key packages, commits, Welcomes and application messages that the people's own
# devices made with hearth-chat-core. Nothing here parses, inspects or logs a body -- a body goes into a bytea column
# and comes back out the same, and that is all that ever happens to it. Every method acts as one DEVICE of one
# ACCOUNT (the API's token says the account, X-Hearth-Device the device; Hearth::Chat::App checks both before it
# calls here).
#
#   my $s = Hearth::Chat::Store->new(dbh => $dbh, epoch_lag => 5, max_body => 1048576);
#   $s->device_add($account_id, label => 'Pixel', kind => 'android')       -> the row (device_id made here: 22 base64url)
#   $s->devices($account_id)  $s->device_for($account_id, $device_id)  $s->device_revoke($account_id, $device_id)
#   $s->kp_upload($device, \@bodies, $last_resort_body)  $s->kp_count($device)  $s->kp_claim($device, \@addresses)
#   $s->create($device, $gid, epoch => N, devices => [...], welcomes => { device_id => body })
#   $s->conversations($device)  $s->conversation($device, $gid)
#   $s->commit($device, $gid, epoch => N, body => ..., added => [...], removed => [...], welcomes => {...})
#   $s->send_message($device, $gid, epoch => N, body => ..., client_id => '...')
#   $s->changes($device, $since, $limit)  $s->ack($device, $seq)  $s->prune(retention_days => 30)  $s->counts
#
# $device is the device row device_for() answered (device_id, account_id, ...). Group ids and bodies are raw bytes
# (the app turns base64 into bytes and back). A refusal dies with a hash -- { status => 4xx, error => 'plain words',
# ... } -- that the app renders as it is; anything else that dies is a 500.
#
# The order. Every post (a conversation made, a commit, a message, a Welcome) takes one number from chat.seq inside
# a transaction that holds the advisory lock hashtext('hearth.chat.log'): the numbers become visible in the order
# they were given, so a device that has read up to N never later finds an N-1 appear behind its cursor. A commit
# also checks the conversation's epoch under that lock: the first commit at epoch E wins, every other one made at E
# is refused 409 with the epoch now (the client fetches, applies, makes its change again).

use constant LOCK => 'hearth.chat.log';
use constant MAX_KEY_PACKAGES => 200;      # free ones a device may keep in the directory
use constant MAX_UPLOAD => 100;            # per call, plus one last resort
use constant KINDS => qw(web android ios cli);

sub new ($class, %o) {
    return bless { dbh => $o{dbh}, epoch_lag => $o{epoch_lag} // 5, max_body => $o{max_body} // 1048576 }, $class;
}
sub dbh ($self) { $self->{dbh} }

sub refuse ($status, $error, %more) { die { status => $status, error => $error, %more } }

# a statement with its arguments: a scalar ref is bound as bytea (a body, a group id), everything else as it is
sub _exec ($self, $sql, @args) {
    my $sth = $self->{dbh}->prepare($sql);
    my $i = 0;
    for my $a (@args) {
        $i++;
        if (ref $a eq 'SCALAR') { $sth->bind_param($i, $$a, { pg_type => 17 }) }     # 17: bytea
        else { $sth->bind_param($i, $a) }
    }
    $sth->execute;
    return $sth;
}
sub _row ($self, $sql, @a) { my $sth = $self->_exec($sql, @a); my $r = $sth->fetchrow_hashref; $sth->finish; return $r }
sub _all ($self, $sql, @a) { my $sth = $self->_exec($sql, @a); return $sth->fetchall_arrayref({}) }

# one transaction holding the log's lock; a refusal (or any error) rolls it back
sub _posting ($self, $code) {
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    my @r = eval {
        $dbh->do('SELECT pg_advisory_xact_lock(hashtext(?))', undef, LOCK);
        my @x = $code->();
        $dbh->commit;
        @x;
    };
    if (my $e = $@) { eval { $dbh->rollback }; die $e }
    return wantarray ? @r : $r[0];
}

sub _random_id () {
    require MIME::Base64;
    open my $fh, '<:raw', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    my $b;
    read($fh, $b, 16) == 16 or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return MIME::Base64::encode_base64url($b);      # 22 characters
}

sub _body ($self, $b, $what) {
    refuse(400, "$what is missing") unless defined $b && length $b;
    refuse(413, "$what is " . length($b) . " bytes, more than the realm's limit of $self->{max_body}") if length($b) > $self->{max_body};
    return $b;
}

# ---- devices -------------------------------------------------------------------------------------------------------

my $DEV = 'device_id, account_id, label, kind, created_at, last_seen_at, revoked_at';

sub device_add ($self, $acct, %o) {
    my $kind = $o{kind} // 'cli';
    refuse(400, 'kind is one of: ' . join(', ', KINDS)) unless grep { $_ eq $kind } KINDS;
    my $label = $o{label} // '';
    refuse(400, 'the label is 100 characters at most') if length($label) > 100;
    my ($n) = $self->{dbh}->selectrow_array('SELECT count(*) FROM chat.devices WHERE account_id = ? AND revoked_at IS NULL', undef, $acct);
    refuse(409, 'this account has 20 devices already: remove one first') if $n >= 20;
    return $self->_row("INSERT INTO chat.devices (device_id, account_id, label, kind) VALUES (?, ?, ?, ?) RETURNING $DEV", _random_id(), $acct, $label, $kind);
}

# the account's devices, revoked ones too (the person sees what was removed and when), with each one's free key packages
sub devices ($self, $acct) {
    return @{ $self->_all("SELECT $DEV, (SELECT count(*) FROM chat.key_packages k WHERE k.device_id = d.device_id AND k.claimed_at IS NULL AND NOT k.last_resort) AS key_packages
                           FROM chat.devices d WHERE account_id = ? ORDER BY created_at, device_id", $acct) };
}

# the device a call acts as: the account's own and not revoked, else undef (the app says which)
sub device_for ($self, $acct, $id) {
    return undef unless defined $id && $id =~ /^[A-Za-z0-9_-]{16,64}$/;
    return $self->_row("SELECT $DEV FROM chat.devices WHERE device_id = ? AND account_id = ?", $id, $acct);
}

# seen now (once a minute at most: a busy device would otherwise write a row for every call)
sub touch ($self, $dev) {
    $self->{dbh}->do("UPDATE chat.devices SET last_seen_at = now() WHERE device_id = ? AND (last_seen_at IS NULL OR last_seen_at < now() - interval '1 minute')", undef, $dev->{device_id});
    return 1;
}

# revoke: the server delivers nothing to it any more and refuses its posts; its free key packages go (nobody may add
# it to a conversation); the members' clients commit its removal from their conversations at their next sync
sub device_revoke ($self, $acct, $id) {
    my $dev = $self->device_for($acct, $id) or refuse(404, 'no such device of yours');
    refuse(409, 'that device was removed already') if $dev->{revoked_at};
    $self->{dbh}->begin_work;
    eval {
        $self->{dbh}->do('UPDATE chat.devices SET revoked_at = now() WHERE device_id = ?', undef, $id);
        $self->{dbh}->do('DELETE FROM chat.key_packages WHERE device_id = ?', undef, $id);
        $self->{dbh}->do('DELETE FROM chat.welcomes WHERE device_id = ?', undef, $id);
        $self->{dbh}->commit;
        1;
    } or do { my $e = $@; eval { $self->{dbh}->rollback }; die $e };
    return $self->device_for($acct, $id);
}

# ---- the key package directory -----------------------------------------------------------------------------------

sub kp_upload ($self, $dev, $bodies, $last_resort = undef) {
    $bodies //= [];
    refuse(400, 'key_packages is a list') unless ref $bodies eq 'ARRAY';
    refuse(400, 'at most ' . MAX_UPLOAD . ' key packages a call, plus one last resort') if @$bodies > MAX_UPLOAD;
    refuse(400, 'nothing to store: key_packages, last_resort or both') unless @$bodies || defined $last_resort;
    for my $b (@$bodies, (defined $last_resort ? $last_resort : ())) { refuse(400, 'a key package is 64 to 16384 bytes') unless length($b) >= 64 && length($b) <= 16384 }
    my $have = $self->kp_count($dev)->{count};
    refuse(409, "this device keeps $have key packages in the directory already; " . MAX_KEY_PACKAGES . ' at most') if $have + @$bodies > MAX_KEY_PACKAGES;
    $self->{dbh}->begin_work;
    eval {
        $self->_exec('INSERT INTO chat.key_packages (device_id, body) VALUES (?, ?)', $dev->{device_id}, \$_) for @$bodies;
        if (defined $last_resort) {
            $self->{dbh}->do('DELETE FROM chat.key_packages WHERE device_id = ? AND last_resort', undef, $dev->{device_id});
            $self->_exec('INSERT INTO chat.key_packages (device_id, body, last_resort) VALUES (?, ?, true)', $dev->{device_id}, \$last_resort);
        }
        $self->{dbh}->commit;
        1;
    } or do { my $e = $@; eval { $self->{dbh}->rollback }; die $e };
    return { stored => scalar(@$bodies) + (defined $last_resort ? 1 : 0), %{ $self->kp_count($dev) } };
}

sub kp_count ($self, $dev) {
    my ($n, $lr) = $self->{dbh}->selectrow_array('SELECT count(*) FILTER (WHERE claimed_at IS NULL AND NOT last_resort), bool_or(last_resort) FROM chat.key_packages WHERE device_id = ?', undef, $dev->{device_id});
    return { count => $n + 0, last_resort => ($lr ? 1 : 0) };
}

# one key package per device of each address (the caller's own device left out): a free one, handed out once, or the
# device's last resort when none is left. An address with no active account, no device or no key package is in
# `missing`. Who claimed whose is recorded (it is who started a chat with whom: the plan's "Hearth does see").
sub kp_claim ($self, $dev, $addresses) {
    refuse(400, 'addresses is a list of 1 to 50 addresses') unless ref $addresses eq 'ARRAY' && @$addresses && @$addresses <= 50;
    my (@out, @missing, %seen);
    $self->{dbh}->begin_work;
    eval {
        for my $addr (@$addresses) {
            my $a = lc($addr // '');
            next if $seen{$a}++;
            my $acct = $self->{dbh}->selectrow_hashref("SELECT account_id, email FROM identity.accounts WHERE lower(email) = ? AND status = 'active' AND archived_at IS NULL", undef, $a);
            my @devs = $acct ? @{ $self->{dbh}->selectall_arrayref('SELECT device_id FROM chat.devices WHERE account_id = ? AND revoked_at IS NULL AND device_id <> ? ORDER BY device_id', { Slice => {} }, $acct->{account_id}, $dev->{device_id}) } : ();
            my $got = 0;
            for my $d (@devs) {
                my $kp = $self->_row('SELECT key_package_id, body, last_resort FROM chat.key_packages WHERE device_id = ? AND claimed_at IS NULL AND NOT last_resort ORDER BY key_package_id LIMIT 1 FOR UPDATE SKIP LOCKED', $d->{device_id})
                      // $self->_row('SELECT key_package_id, body, last_resort FROM chat.key_packages WHERE device_id = ? AND last_resort LIMIT 1', $d->{device_id});
                next unless $kp;
                $self->{dbh}->do('UPDATE chat.key_packages SET claimed_at = now(), claimed_by_device = ? WHERE key_package_id = ?', undef, $dev->{device_id}, $kp->{key_package_id});
                push @out, { address => lc $acct->{email}, device_id => $d->{device_id}, key_package => $kp->{body}, last_resort => ($kp->{last_resort} ? 1 : 0) };
                $got++;
            }
            push @missing, $a unless $got;
        }
        $self->{dbh}->commit;
        1;
    } or do { my $e = $@; eval { $self->{dbh}->rollback }; die $e };
    return { key_packages => \@out, missing => \@missing };
}

# ---- conversations -------------------------------------------------------------------------------------------------

# the devices named, each an active device of some account; dies with the first one that is not
sub _active_devices ($self, $ids, $what) {
    refuse(400, "$what is a list") unless ref $ids eq 'ARRAY';
    my %seen;
    for my $id (@$ids) {
        refuse(400, "$what names a device twice") if $seen{ $id // '' }++;
        refuse(400, "$what: '" . ($id // '') . "' is not a device id") unless defined $id && $id =~ /^[A-Za-z0-9_-]{16,64}$/;
        my $d = $self->{dbh}->selectrow_hashref('SELECT device_id, revoked_at FROM chat.devices WHERE device_id = ?', undef, $id);
        refuse(404, "no device $id") unless $d;
        refuse(409, "device $id was removed") if $d->{revoked_at};
    }
    return @$ids;
}
sub _welcomes ($self, $welcomes, @devices) {
    refuse(400, 'welcomes maps each added device to its Welcome') unless ref $welcomes eq 'HASH';
    for my $d (@devices) { refuse(400, "no Welcome for $d") unless defined $welcomes->{$d} }
    my %want = map { $_ => 1 } @devices;
    for my $d (keys %$welcomes) { refuse(400, "a Welcome for $d, who is not being added") unless $want{$d} }
    $self->_body($welcomes->{$_}, "the Welcome for $_") for @devices;
    return 1;
}
sub _post_welcomes ($self, $gid, $welcomes, @devices) {
    $self->_exec('INSERT INTO chat.welcomes (device_id, group_id, body) VALUES (?, ?, ?)', $_, \$gid, \$welcomes->{$_}) for @devices;
    return 1;
}
sub _group_ok ($gid) { refuse(400, 'a conversation id is 8 to 64 bytes') unless defined $gid && length($gid) >= 8 && length($gid) <= 64; return $gid }

# a new conversation: the creating device and the devices it added (each with its Welcome), at the epoch after the
# creator's own add commit (which nobody else needs: nobody else was in the group to read it)
sub create ($self, $dev, $gid, %o) {
    _group_ok($gid);
    my $epoch = $o{epoch};
    refuse(400, 'epoch is a whole number, 1 or more') unless defined $epoch && $epoch =~ /^\d{1,18}$/ && $epoch >= 1;
    my @devices = $self->_active_devices($o{devices} // [], 'devices');
    refuse(400, 'devices names who is added: at least one') unless @devices;
    refuse(400, 'the creating device is a member already: do not list it in devices') if grep { $_ eq $dev->{device_id} } @devices;
    $self->_welcomes($o{welcomes}, @devices);
    return $self->_posting(sub {
        refuse(409, 'a conversation with that id exists') if $self->_row('SELECT 1 AS x FROM chat.groups WHERE group_id = ?', \$gid);
        my ($s) = $self->{dbh}->selectrow_array(q{SELECT nextval('chat.seq')});
        $self->_exec('INSERT INTO chat.groups (group_id, epoch, created_by_device) VALUES (?, ?, ?)', \$gid, $epoch, $dev->{device_id});
        $self->_exec('INSERT INTO chat.group_members (group_id, device_id, joined_seq) VALUES (?, ?, ?)', \$gid, $_, $s) for ($dev->{device_id}, @devices);
        $self->_post_welcomes($gid, $o{welcomes}, @devices);
        return { seq => $s + 0, epoch => $epoch + 0 };
    });
}

sub _member ($self, $gid, $device_id) {
    return $self->_row('SELECT joined_seq, left_seq FROM chat.group_members WHERE group_id = ? AND device_id = ?', \$gid, $device_id);
}

# the conversations a device is in now: id, epoch, the member devices with their accounts, the last post's number
sub conversations ($self, $dev, $only = undef) {
    my @rows = @{ $self->_all('SELECT g.group_id, g.epoch, g.created_at, g.last_activity_at,
                                      (SELECT max(seq) FROM chat.messages m WHERE m.group_id = g.group_id) AS last_seq
                                 FROM chat.groups g JOIN chat.group_members me ON me.group_id = g.group_id AND me.device_id = ? AND me.left_seq IS NULL'
                               . (defined $only ? ' WHERE g.group_id = ?' : '') . ' ORDER BY g.last_activity_at DESC, g.group_id', $dev->{device_id}, (defined $only ? \$only : ())) };
    for my $g (@rows) {
        $g->{members} = $self->_all('SELECT gm.device_id, lower(a.email) AS address, d.kind, d.revoked_at IS NOT NULL AS revoked
                                       FROM chat.group_members gm JOIN chat.devices d ON d.device_id = gm.device_id JOIN identity.accounts a ON a.account_id = d.account_id
                                      WHERE gm.group_id = ? AND gm.left_seq IS NULL ORDER BY a.email, gm.device_id', \$g->{group_id});
    }
    return @rows;
}
sub conversation ($self, $dev, $gid) { my ($g) = $self->conversations($dev, $gid); return $g }

# a commit: made at the conversation's epoch now, by a member, adding devices that are not members (each with its
# Welcome) and removing members (never the poster: a device leaves with a proposal). 409 with the epoch now when it
# was made at another one. A removed device keeps receiving up to and including this commit, never past it.
sub commit ($self, $dev, $gid, %o) {
    _group_ok($gid);
    my $epoch = $o{epoch};
    refuse(400, 'epoch is a whole number') unless defined $epoch && $epoch =~ /^\d{1,18}$/;
    my $body = $self->_body($o{body}, 'the commit');
    my @added = $self->_active_devices($o{added} // [], 'added_devices');
    my $removed = $o{removed} // [];
    refuse(400, 'removed_devices is a list') unless ref $removed eq 'ARRAY';
    refuse(400, 'a commit removes the poster with a proposal (leave), never itself') if grep { ($_ // '') eq $dev->{device_id} } @$removed;
    $self->_welcomes($o{welcomes} // {}, @added);
    return $self->_posting(sub {
        my $g = $self->_row('SELECT epoch FROM chat.groups WHERE group_id = ? FOR UPDATE', \$gid);
        my $me = $g ? $self->_member($gid, $dev->{device_id}) : undef;
        refuse(404, 'no such conversation') unless $g && $me && !defined $me->{left_seq};
        refuse(409, 'the conversation moved on', epoch => $g->{epoch} + 0) if $epoch != $g->{epoch};
        for my $d (@added) { my $m = $self->_member($gid, $d); refuse(409, "device $d is in the conversation already") if $m && !defined $m->{left_seq} }
        for my $d (@$removed) { my $m = $self->_member($gid, $d // ''); refuse(409, "device " . ($d // '') . " is not in the conversation") unless $m && !defined $m->{left_seq} }
        my $row = $self->_row(q{INSERT INTO chat.messages (group_id, sender_device, kind, epoch, body, added_devices, removed_devices) VALUES (?, ?, 'commit', ?, ?, ?, ?) RETURNING seq},
                              \$gid, $dev->{device_id}, $epoch, \$body, [@added], [@$removed]);
        my $s = $row->{seq};
        $self->_exec('UPDATE chat.group_members SET left_seq = ? WHERE group_id = ? AND device_id = ?', $s, \$gid, $_) for @$removed;
        $self->_exec('INSERT INTO chat.group_members (group_id, device_id, joined_seq) VALUES (?, ?, ?) ON CONFLICT (group_id, device_id) DO UPDATE SET joined_seq = EXCLUDED.joined_seq, left_seq = NULL', \$gid, $_, $s) for @added;
        $self->_post_welcomes($gid, $o{welcomes} // {}, @added);
        $self->_exec('UPDATE chat.groups SET epoch = epoch + 1, last_activity_at = now() WHERE group_id = ?', \$gid);
        return { seq => $s + 0, epoch => $epoch + 1 };
    });
}

# an application message: by a member, made at the epoch now or up to epoch_lag epochs back (members still hold those
# keys); the same client_id from the same device again answers the first post's number (a retry after a lost answer)
sub send_message ($self, $dev, $gid, %o) {
    _group_ok($gid);
    my $epoch = $o{epoch};
    refuse(400, 'epoch is a whole number') unless defined $epoch && $epoch =~ /^\d{1,18}$/;
    my $body = $self->_body($o{body}, 'the message');
    my $cid = $o{client_id};
    refuse(400, 'client_id is 8 to 64 characters of base64url') unless defined $cid && $cid =~ /^[A-Za-z0-9_-]{8,64}$/;
    my $exp = $o{expires_at};
    refuse(400, 'expires_at is an ISO 8601 time') if defined $exp && $exp !~ /^\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)$/;
    return $self->_posting(sub {
        my $g = $self->_row('SELECT epoch FROM chat.groups WHERE group_id = ?', \$gid);
        my $me = $g ? $self->_member($gid, $dev->{device_id}) : undef;
        refuse(404, 'no such conversation') unless $g && $me && !defined $me->{left_seq};
        if (my $dup = $self->_row('SELECT seq FROM chat.messages WHERE sender_device = ? AND client_id = ?', $dev->{device_id}, $cid)) { return { seq => $dup->{seq} + 0, duplicate => 1 } }
        refuse(409, 'the message was made at an epoch the conversation has not reached', epoch => $g->{epoch} + 0) if $epoch > $g->{epoch};
        refuse(409, "the message was made at an epoch too far back (more than $self->{epoch_lag})", epoch => $g->{epoch} + 0) if $epoch < $g->{epoch} - $self->{epoch_lag};
        my $row = $self->_row(q{INSERT INTO chat.messages (group_id, sender_device, kind, epoch, body, client_id, expires_at) VALUES (?, ?, 'app', ?, ?, ?, ?) RETURNING seq},
                              \$gid, $dev->{device_id}, $epoch, \$body, $cid, $exp);
        $self->_exec('UPDATE chat.groups SET last_activity_at = now() WHERE group_id = ?', \$gid);
        return { seq => $row->{seq} + 0 };
    });
}

# ---- delivery --------------------------------------------------------------------------------------------------------

# everything after the device's cursor in every conversation it is (or was, up to its removal) in, and its Welcomes,
# in order: up to $limit items, `more` when there are others after them. Never the device's own posts.
sub changes ($self, $dev, $since = 0, $limit = 100) {
    $since = 0 unless defined $since && $since =~ /^\d{1,18}$/;
    $limit = 100 unless defined $limit && $limit =~ /^\d+$/ && $limit >= 1;
    $limit = 500 if $limit > 500;
    my $id = $dev->{device_id};
    my $rows = $self->_all(q{
        SELECT m.seq, m.kind, m.group_id, m.body, m.sender_device, m.epoch, m.added_devices, m.removed_devices, m.created_at
          FROM chat.messages m JOIN chat.group_members gm ON gm.group_id = m.group_id AND gm.device_id = ?
         WHERE m.seq > ? AND m.seq > gm.joined_seq AND (gm.left_seq IS NULL OR m.seq <= gm.left_seq)
           AND m.sender_device IS DISTINCT FROM ? AND (m.expires_at IS NULL OR m.expires_at > now())
        UNION ALL
        SELECT w.seq, 'welcome', w.group_id, w.body, NULL, NULL, NULL, NULL, w.created_at
          FROM chat.welcomes w WHERE w.device_id = ? AND w.seq > ?
        ORDER BY 1 LIMIT ?}, $id, $since, $id, $id, $since, $limit + 1);
    my $more = @$rows > $limit ? 1 : 0;
    splice @$rows, $limit if $more;
    my $cursor = @$rows ? $rows->[-1]{seq} : $since;
    return { items => $rows, cursor => $cursor + 0, more => $more };
}

# the device has everything up to $seq: its cursor moves (never back) and its Welcomes up to there go
sub ack ($self, $dev, $seq) {
    refuse(400, 'the cursor is not one this realm gave') unless defined $seq && $seq =~ /^\d{1,18}$/;
    my ($max) = $self->{dbh}->selectrow_array(q{SELECT last_value FROM chat.seq});
    refuse(400, 'the cursor is ahead of this realm') if $seq > $max;
    $self->{dbh}->do('INSERT INTO chat.cursors (device_id, acked_seq) VALUES (?, ?) ON CONFLICT (device_id) DO UPDATE SET acked_seq = GREATEST(chat.cursors.acked_seq, EXCLUDED.acked_seq), updated_at = now()',
                     undef, $dev->{device_id}, $seq);
    $self->{dbh}->do('DELETE FROM chat.welcomes WHERE device_id = ? AND seq <= ?', undef, $dev->{device_id}, $seq);
    my ($acked) = $self->{dbh}->selectrow_array('SELECT acked_seq FROM chat.cursors WHERE device_id = ?', undef, $dev->{device_id});
    return { acked => $acked + 0 };
}

# the clean-up (the plan's 2.2; the timer is M1): a post every current member device has acked past goes, and so does
# one older than retention_days whoever still lacks it; a Welcome older than retention_days; expired posts. Counts.
sub prune ($self, %o) {
    my $days = $o{retention_days} // 30;
    die "retention_days is a whole number\n" unless $days =~ /^\d+$/;
    my $dbh = $self->{dbh};
    my $acked = $dbh->do(q{DELETE FROM chat.messages m WHERE NOT EXISTS (
                               SELECT 1 FROM chat.group_members gm JOIN chat.devices d ON d.device_id = gm.device_id
                                 LEFT JOIN chat.cursors c ON c.device_id = gm.device_id
                                WHERE gm.group_id = m.group_id AND d.revoked_at IS NULL AND m.seq > gm.joined_seq
                                  AND (gm.left_seq IS NULL OR m.seq <= gm.left_seq) AND gm.device_id IS DISTINCT FROM m.sender_device
                                  AND coalesce(c.acked_seq, 0) < m.seq)});
    my $old = $dbh->do("DELETE FROM chat.messages WHERE created_at < now() - make_interval(days => ?) OR expires_at <= now()", undef, $days);
    my $w = $dbh->do("DELETE FROM chat.welcomes WHERE created_at < now() - make_interval(days => ?)", undef, $days);
    return { acked => $acked + 0, old => $old + 0, welcomes => $w + 0 };
}

# counts only, for `hearth chat status` and the doctor: never a body, never who talks to whom
sub counts ($self) {
    return $self->{dbh}->selectrow_hashref(q{SELECT
        (SELECT count(*) FROM chat.devices WHERE revoked_at IS NULL) AS devices,
        (SELECT count(*) FROM chat.groups) AS conversations,
        (SELECT count(*) FROM chat.messages) AS posts,
        (SELECT coalesce(sum(length(body)), 0) FROM chat.messages) + (SELECT coalesce(sum(length(body)), 0) FROM chat.welcomes) AS stored_bytes,
        (SELECT count(*) FROM chat.key_packages WHERE claimed_at IS NULL) AS key_packages});
}

1;
