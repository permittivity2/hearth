package Hearth::Chat::Store;
use v5.36;
use Hearth::Util ();
use JSON::PP ();
use List::Util ();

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
#   $s->changes($device, $since, $limit)  $s->ack($device, $seq)  $s->prune(retention_days => 30)  $s->leftovers(groups => [...])  $s->counts
#   (stage M1) $s->settings($account_id)  $s->settings_set($account_id, who_may_start => ..., message_requests => 0|1, block => [...], ...)
#   $s->lookup($device, $address)  $s->requests($account_id)  $s->request_answer($account_id, $gid, 'accept'|'decline'|'block')
#   $s->report($device, group_id => ..., reported_device => ..., reason => ..., comment => ..., proof => ...)
#   $s->reports(state => 'open', limit => 50)  $s->report_set($report_id, 'resolved'|'dismissed', by => $account_id)  $s->stats
#   $s->notify_accounts($gid, $poster_account_id)   the content-free `chat` notification (Hearth::Notifications) after a post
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
use constant CHANNEL => 'hearth_chat';     # NOTIFY hearth_chat, 'g.<conversation id, base64url>.<seq>' on every post: the daemons' live connections wake
use constant MAX_CONTACTS => 5000;         # an account's own list of addresses that may always start a chat with it
use constant STATES => qw(member request declined blocked);
# the per-account limits (features.chat.limits; 0: none) and the window each one counts in. claims_per_person_*: how often
# one account may claim another one's key packages (chat 003); identity_replacements_per_hour: how often an account
# WITHOUT a second factor may replace its chat identity key (one with a second factor types a code instead)
use constant LIMITS => { conversations_per_day => 50, messages_per_minute => 120, lookups_per_hour => 200, reports_per_day => 20,
                         claims_per_person_hour => 6, claims_per_person_day => 20, identity_replacements_per_hour => 1 };
my %RATE = (conversation => [ conversations_per_day => 'day' ], message => [ messages_per_minute => 'minute' ], lookup => [ lookups_per_hour => 'hour' ], report => [ reports_per_day => 'day' ],
            identity => [ identity_replacements_per_hour => 'hour' ]);
use constant MAX_KEY_PACKAGES => 200;      # free ones a device may keep in the directory
use constant MAX_UPLOAD => 100;            # per call, plus one last resort
use constant KINDS => qw(web android ios cli);
use constant MAX_PAGE => 100;              # items a page of chat-changes holds at most (the live connection pushes the same pages)
use constant PAGE_BYTES => 4 * 1048576;    # ...and bytes of ciphertext at most (the first item always goes, whatever its size)

# max_body: the largest commit or Welcome; max_message: the largest application message (the core pads a message to
# buckets of up to 1 MiB, but a text message is 64 KiB of text at most and pictures are attachments: 256 KiB leaves room);
# max_undelivered: the bytes of an account's posts the realm keeps for devices that have not fetched them yet (past it,
# the account's posts are refused 429 until they are fetched or pruned -- one account cannot fill the realm's database)
sub new ($class, %o) {
    return bless { dbh => $o{dbh}, epoch_lag => $o{epoch_lag} // 5, max_body => $o{max_body} // 1048576, max_message => $o{max_message} // 262144,
                   max_undelivered => $o{max_undelivered} // 64 * 1048576, max_members => $o{max_members} // 50,
                   limits => { %{ +LIMITS }, %{ $o{limits} // {} } }, notify => $o{notify} // 1 }, $class;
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

# an application message's cap: max_message, never more than max_body
sub _max_message ($self) { my ($m, $b) = ($self->{max_message} // 262144, $self->{max_body} // 1048576); return $m < $b ? $m : $b }
sub _body ($self, $b, $what, $max = undef) {
    $max //= $self->{max_body};
    refuse(400, "$what is missing") unless defined $b && length $b;
    refuse(413, "$what is " . length($b) . " bytes, more than the realm's limit of $max") if length($b) > $max;
    return $b;
}

# the bytes of the account's posts and Welcomes still stored (some member device has not fetched them, or the clean-up has
# not run): past max_undelivered the account posts nothing more until they are fetched or pruned (429, a minute to wait).
# One account can otherwise fill the realm's shared database by posting to a device of its own that never acks.
sub undelivered_bytes ($self, $acct) {
    my ($m) = $self->{dbh}->selectrow_array('SELECT coalesce(sum(length(m.body)), 0) FROM chat.messages m JOIN chat.devices d ON d.device_id = m.sender_device WHERE d.account_id = ?', undef, $acct);
    my ($w) = $self->m1 ? $self->{dbh}->selectrow_array('SELECT coalesce(sum(length(w.body)), 0) FROM chat.welcomes w JOIN chat.devices d ON d.device_id = w.sender_device WHERE d.account_id = ?', undef, $acct) : (0);
    return $m + $w;
}
sub _room ($self, $acct, $adding = 0) {
    my $max = $self->{max_undelivered} or return 1;
    my $have = $self->undelivered_bytes($acct);
    refuse(429, sprintf('this account has %d MB of chat posts stored that their recipients\' devices have not fetched yet (the realm keeps %d MB per account): wait until they fetch them, or until the clean-up frees them',
                        $have / 1048576, $max / 1048576), retry_after => 60) if $have + $adding > $max && $have > 0;
    return 1;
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

# is there a device row of this id at all (any account, revoked or not)? A wiped alpha device is not one: the client is
# told to reset (Hearth::Chat::App::device)
sub device_exists ($self, $id) {
    return 0 unless defined $id && $id =~ /^[A-Za-z0-9_-]{16,64}$/;
    my ($n) = $self->{dbh}->selectrow_array('SELECT count(*) FROM chat.devices WHERE device_id = ?', undef, $id);
    return $n ? 1 : 0;
}

# ---- the reset epoch (chat 004; docs/chat.md "The reset at upgrade") -------------------------------------------------

# the latest reset: { epoch, at, accounts, devices, groups, note }, or undef where chat 004 is not applied yet (then no
# epoch is told and none is asked for)
sub reset_info ($self) {
    return undef unless $self->m4;
    return $self->_row('SELECT epoch, at, accounts, devices, groups, note FROM chat.reset_epochs ORDER BY epoch DESC LIMIT 1');
}
# the epoch alone (0 where chat 004 is not there)
sub reset_epoch ($self) { my $r = $self->reset_info; return $r ? $r->{epoch} + 0 : 0 }
# chat 004 there?
sub m4 ($self) {
    return $self->{m4} //= (eval { $self->{dbh}->selectrow_array(q{SELECT to_regclass('chat.reset_epochs') IS NOT NULL}) } ? 1 : 0);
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
#
# How often one account may claim another one's (chat 003, chat.claims; the review's finding 4: a claim drained a whole
# directory at the lookup limit's pace and then the last resort again and again): claims_per_person_hour (6) and
# claims_per_person_day (20) per (claimer, target) -- a claim call counts once per target whatever the number of
# devices -- and a target's LAST RESORT goes to one claimer once an hour (a fresh key package once the owner refills).
# Past either: 429 with the seconds to wait, nothing of this call handed out.
sub kp_claim ($self, $dev, $addresses) {
    refuse(400, 'addresses is a list of 1 to 50 addresses') unless ref $addresses eq 'ARRAY' && @$addresses && @$addresses <= 50;
    refuse(400, 'an address is a string') if grep { ref } @$addresses;
    my %uniq = map { lc($_ // '') => 1 } @$addresses;
    my $mine = lc($self->_email_of($dev->{account_id}) // '');
    $self->_rate($dev->{account_id}, 'lookup', scalar(grep { $_ ne $mine } keys %uniq));
    my (@out, @missing, @refused, %seen);
    my $m3 = $self->m3;
    $self->{dbh}->begin_work;
    eval {
        for my $addr (@$addresses) {
            my $a = lc($addr // '');
            next if $seen{$a}++;
            my $acct = $self->{dbh}->selectrow_hashref("SELECT account_id, email FROM identity.accounts WHERE lower(email) = ? AND status = 'active' AND archived_at IS NULL", undef, $a);
            $self->_claim_rate($dev->{account_id}, $acct->{account_id}, $a) if $m3 && $acct && $acct->{account_id} != $dev->{account_id};
            # an account that does not take chats from the caller (a block, "contacts or chatted" only) is missing like one
            # the realm does not have: the caller learns nothing more
            if ($acct && $acct->{account_id} != $dev->{account_id} && $self->_disposition($acct->{account_id}, $dev->{account_id}) eq 'refused') {
                # one that takes chats only from people it knows is said `refused` (the relay contract); a block is never said
                if (!$self->_blocks($acct->{account_id}, $dev->{account_id})) { push @refused, $a; next }
                $acct = undef;
            }
            my @devs = $acct ? @{ $self->{dbh}->selectall_arrayref('SELECT device_id FROM chat.devices WHERE account_id = ? AND revoked_at IS NULL AND device_id <> ? ORDER BY device_id', { Slice => {} }, $acct->{account_id}, $dev->{device_id}) } : ();
            my ($got, $lr_ok) = (0, undef);
            for my $d (@devs) {
                my $kp = $self->_row('SELECT key_package_id, body, last_resort FROM chat.key_packages WHERE device_id = ? AND claimed_at IS NULL AND NOT last_resort ORDER BY key_package_id LIMIT 1 FOR UPDATE SKIP LOCKED', $d->{device_id});
                unless ($kp) {
                    $kp = $self->_row('SELECT key_package_id, body, last_resort FROM chat.key_packages WHERE device_id = ? AND last_resort LIMIT 1', $d->{device_id}) or next;
                    # the last resort: once an hour per claimer and target (the first device that needs it in this call marks the hour)
                    $lr_ok //= !$m3 || $acct->{account_id} == $dev->{account_id} || $self->_claim_last_resort($dev->{account_id}, $acct->{account_id}, $a);
                }
                $self->{dbh}->do('UPDATE chat.key_packages SET claimed_at = now(), claimed_by_device = ? WHERE key_package_id = ?', undef, $dev->{device_id}, $kp->{key_package_id});
                push @out, { address => lc $acct->{email}, device_id => $d->{device_id}, key_package => $kp->{body}, last_resort => ($kp->{last_resort} ? 1 : 0) };
                $got++;
            }
            push @missing, $a unless $got;
        }
        $self->{dbh}->commit;
        1;
    } or do { my $e = $@; eval { $self->{dbh}->rollback }; die $e };
    return { key_packages => \@out, missing => \@missing, refused => \@refused };
}
# one more claim of $target's key packages by $acct in this hour and this day (chat.claims); 429 past the limits
sub _claim_rate ($self, $acct, $target, $address) {
    for my $w ([ hour => 'claims_per_person_hour' ], [ day => 'claims_per_person_day' ]) {
        my ($unit, $key) = @$w;
        my $limit = $self->{limits}{$key} or next;
        my ($n, $left) = $self->{dbh}->selectrow_array(q{INSERT INTO chat.claims (account_id, target_account_id, what, window_start, n) VALUES (?, ?, ?, date_trunc(?, now()), 1)
            ON CONFLICT (account_id, target_account_id, what, window_start) DO UPDATE SET n = chat.claims.n + 1
            RETURNING n, ceil(extract(epoch FROM date_trunc(?, now()) + make_interval(hours => ?, days => ?) - now()))}, undef, $acct, $target, $unit, $unit, $unit, ($unit eq 'hour' ? 1 : 0), ($unit eq 'day' ? 1 : 0));
        refuse(429, "too many key package claims for $address ($limit " . ($unit eq 'hour' ? 'an hour' : 'a day') . '): wait a little', retry_after => ($left > 0 ? $left + 0 : 1)) if $n > $limit;
    }
    return 1;
}
# may $acct take $target's last-resort key package now: not when it had one this hour already (429 with the minutes left)
sub _claim_last_resort ($self, $acct, $target, $address) {
    my ($n, $left) = $self->{dbh}->selectrow_array(q{INSERT INTO chat.claims (account_id, target_account_id, what, window_start, n) VALUES (?, ?, 'last_resort', date_trunc('hour', now()), 1)
        ON CONFLICT (account_id, target_account_id, what, window_start) DO UPDATE SET n = chat.claims.n + 1
        RETURNING n, ceil(extract(epoch FROM date_trunc('hour', now()) + interval '1 hour' - now()))}, undef, $acct, $target);
    refuse(429, "$address has no fresh key package left and you had their last one this hour already: try again later", retry_after => ($left > 0 ? $left + 0 : 1)) if $n > 1;
    return 1;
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
    my $from = $self->{welcome_sender};
    if (defined $from && $self->m1) { $self->_exec('INSERT INTO chat.welcomes (device_id, group_id, body, sender_device) VALUES (?, ?, ?, ?)', $_, \$gid, \$welcomes->{$_}, $from) for @devices }
    else { $self->_exec('INSERT INTO chat.welcomes (device_id, group_id, body) VALUES (?, ?, ?)', $_, \$gid, \$welcomes->{$_}) for @devices }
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
    $self->may_send($dev->{account_id});
    $self->_room($dev->{account_id}, List::Util::sum0(map { length } values %{ $o{welcomes} }));
    my $acct_of = $self->_accounts_of(@devices);
    my %accts = map { $_ => 1 } ($dev->{account_id}, values %$acct_of);
    refuse(400, "a conversation holds $self->{max_members} people") if $self->{max_members} && keys(%accts) > $self->{max_members};
    $self->_rate($dev->{account_id}, 'conversation');
    my $r = $self->_posting(sub {
        refuse(409, 'a conversation with that id exists') if $self->_row('SELECT 1 AS x FROM chat.groups WHERE group_id = ?', \$gid);
        my ($s) = $self->{dbh}->selectrow_array(q{SELECT nextval('chat.seq')});
        $self->_exec('INSERT INTO chat.groups (group_id, epoch, created_by_device) VALUES (?, ?, ?)', \$gid, $epoch, $dev->{device_id});
        my %state = $self->_admit($gid, $dev->{account_id}, values %$acct_of);
        my ($in, $out) = _served(\%state, $acct_of, @devices);
        $self->_exec('INSERT INTO chat.group_members (group_id, device_id, joined_seq) VALUES (?, ?, ?)', \$gid, $_, $s) for ($dev->{device_id}, @$in);
        # a device of an account that does not take the chat is listed, never served: in from its first post to its last
        $self->_exec('INSERT INTO chat.group_members (group_id, device_id, joined_seq, left_seq) VALUES (?, ?, ?, ?)', \$gid, $_, $s, $s) for @$out;
        local $self->{welcome_sender} = $dev->{device_id};
        $self->_post_welcomes($gid, $o{welcomes}, @$in);
        $self->_wake($gid, $s);
        return { seq => $s + 0, epoch => $epoch + 0 };
    });
    $self->notify_accounts($gid, $dev->{account_id});
    return $r;
}

# the devices served (their account a member or asked) and the ones listed but never served
sub _served ($state, $acct_of, @devices) {
    my (@in, @out);
    for my $d (@devices) {
        my $st = $state->{ $acct_of->{$d} // '' } // '';
        push @{ $st =~ /^(?:member|request)$/ ? \@in : \@out }, $d;
    }
    return (\@in, \@out);
}

# the accounts of devices: { device_id => account_id }
sub _accounts_of ($self, @devices) {
    return {} unless @devices;
    my $rows = $self->{dbh}->selectall_arrayref('SELECT device_id, account_id FROM chat.devices WHERE device_id = ANY (?)', undef, [@devices]);
    return { map { $_->[0] => $_->[1] } @$rows };
}

# accounts joining a conversation through a post of $by's: each account's standing (group_accounts) for one new to it --
# member, request or blocked (does not take the chat; told nothing) -- and the "chatted" rows. Inside the posting
# transaction. Answers { account_id => state } for every account named (an account already in: its state now).
sub _admit ($self, $gid, $by, @accounts) {
    my %state;
    my %u = map { $_ => 1 } ($by, @accounts);
    return map { $_ => 'member' } keys %u unless $self->m1;      # before chat 002: everyone a member, as M0 had it
    for my $a (sort { $a <=> $b } keys %u) {
        if (my $have = $self->_row('SELECT state FROM chat.group_accounts WHERE group_id = ? AND account_id = ?', \$gid, $a)) { $state{$a} = $have->{state}; next }
        my $d = $a == $by ? 'member' : $self->_disposition($a, $by);
        my $st = $d eq 'refused' ? 'blocked' : $d;
        $self->_exec('INSERT INTO chat.group_accounts (group_id, account_id, state, added_by) VALUES (?, ?, ?, ?)', \$gid, $a, $st, ($a == $by ? undef : $by));
        $state{$a} = $st;
        next if $a == $by || $st eq 'blocked';
        $self->_knows($by, $a);                         # who adds someone has chatted with them
        $self->_knows($a, $by) if $st eq 'member';      # ...and they with the adder once they take it
    }
    return %state;
}
sub _knows ($self, $a, $b, $source = 'chatted') {
    return if !defined $a || !defined $b || $a == $b;
    $self->{dbh}->do('INSERT INTO chat.known (account_id, other_account_id, source) VALUES (?, ?, ?) ON CONFLICT DO NOTHING', undef, $a, $b, $source);
}

# a post by an account whose standing in the conversation is `request` takes the request (replying accepts it)
sub _accept_by_posting ($self, $gid, $acct) {
    return unless $self->m1;
    my $ga = $self->_row('SELECT state, added_by FROM chat.group_accounts WHERE group_id = ? AND account_id = ?', \$gid, $acct) or return;
    return unless $ga->{state} eq 'request';
    $self->_exec(q{UPDATE chat.group_accounts SET state = 'member', decided_at = now() WHERE group_id = ? AND account_id = ?}, \$gid, $acct);
    $self->_knows($acct, $ga->{added_by});
}

# NOTIFY on the realm's database: the chat daemons LISTEN and wake their live connections (delivered at the commit)
sub _wake ($self, $gid, $seq) {
    require MIME::Base64;
    $self->{dbh}->do('SELECT pg_notify(?, ?)', undef, CHANNEL, 'g.' . MIME::Base64::encode_base64url($gid) . ".$seq");
    return 1;
}

# a device added again: the span it had ends where it left -- kept (chat.member_spans) so its own past stays fetchable up to
# and including the commit that removed it; a span with nothing in it (joined and left at once) is not worth keeping
sub _keep_span ($self, $gid, $device_id) {
    return unless $self->m1;
    my $m = $self->_member($gid, $device_id) or return;
    return unless defined $m->{left_seq} && $m->{left_seq} > $m->{joined_seq};
    $self->_exec('INSERT INTO chat.member_spans (group_id, device_id, joined_seq, left_seq) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING', \$gid, $device_id, $m->{joined_seq}, $m->{left_seq});
}

sub _member ($self, $gid, $device_id) {
    return $self->_row('SELECT joined_seq, left_seq FROM chat.group_members WHERE group_id = ? AND device_id = ?', \$gid, $device_id);
}

# the conversations a device is in now: id, epoch, the member devices with their accounts, the last post's number
sub conversations ($self, $dev, $only = undef) {
    my $m1 = $self->m1;
    my @rows = @{ $self->_all(q{SELECT g.group_id, g.epoch, g.created_at, g.last_activity_at,
                                      (SELECT max(seq) FROM chat.messages m WHERE m.group_id = g.group_id) AS last_seq, }
                               . ($m1 ? q{coalesce(ga.state, 'member') AS state, lower(ab.email) AS added_by} : q{'member' AS state, NULL AS added_by})
                               . q{ FROM chat.groups g JOIN chat.group_members me ON me.group_id = g.group_id AND me.device_id = ? AND me.left_seq IS NULL }
                               . ($m1 ? q{LEFT JOIN chat.group_accounts ga ON ga.group_id = g.group_id AND ga.account_id = ? LEFT JOIN identity.accounts ab ON ab.account_id = ga.added_by} : q{ AND ? IS NOT NULL})
                               . (defined $only ? ' WHERE g.group_id = ?' : '') . ' ORDER BY g.last_activity_at DESC, g.group_id', $dev->{device_id}, $dev->{account_id}, (defined $only ? \$only : ())) };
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
    $self->may_send($dev->{account_id});
    $self->_room($dev->{account_id}, length($body) + List::Util::sum0(map { length } values %{ $o{welcomes} // {} }));
    my $acct_of = $self->_accounts_of(@added);
    $self->_rate($dev->{account_id}, 'message');
    my $r = $self->_posting(sub {
        my $g = $self->_row('SELECT epoch FROM chat.groups WHERE group_id = ? FOR UPDATE', \$gid);
        my $me = $g ? $self->_member($gid, $dev->{device_id}) : undef;
        refuse(404, 'no such conversation') unless $g && $me && !defined $me->{left_seq};
        refuse(409, 'the conversation moved on', epoch => $g->{epoch} + 0) if $epoch != $g->{epoch};
        for my $d (@added) { my $m = $self->_member($gid, $d); refuse(409, "device $d is in the conversation already") if $m && !defined $m->{left_seq} }
        for my $d (@$removed) { my $m = $self->_member($gid, $d // ''); refuse(409, "device " . ($d // '') . " is not in the conversation") unless $m && !defined $m->{left_seq} }
        if (@added && $self->{max_members}) {
            my $have = $self->_all(q{SELECT account_id FROM chat.group_accounts WHERE group_id = ? AND state IN ('member', 'request')}, \$gid);
            my %all = map { $_->{account_id} => 1 } @$have;
            $all{$_} = 1 for values %$acct_of;
            refuse(400, "a conversation holds $self->{max_members} people") if keys(%all) > $self->{max_members};
        }
        $self->_accept_by_posting($gid, $dev->{account_id});
        my $row = $self->_row(q{INSERT INTO chat.messages (group_id, sender_device, kind, epoch, body, added_devices, removed_devices) VALUES (?, ?, 'commit', ?, ?, ?, ?) RETURNING seq},
                              \$gid, $dev->{device_id}, $epoch, \$body, [@added], [@$removed]);
        my $s = $row->{seq};
        $self->_exec('UPDATE chat.group_members SET left_seq = ? WHERE group_id = ? AND device_id = ?', $s, \$gid, $_) for @$removed;
        my %state = $self->_admit($gid, $dev->{account_id}, values %$acct_of);
        my ($in, $out) = _served(\%state, $acct_of, @added);
        $self->_keep_span($gid, $_) for @added;
        $self->_exec('INSERT INTO chat.group_members (group_id, device_id, joined_seq) VALUES (?, ?, ?) ON CONFLICT (group_id, device_id) DO UPDATE SET joined_seq = EXCLUDED.joined_seq, left_seq = NULL', \$gid, $_, $s) for @$in;
        $self->_exec('INSERT INTO chat.group_members (group_id, device_id, joined_seq, left_seq) VALUES (?, ?, ?, ?) ON CONFLICT (group_id, device_id) DO UPDATE SET joined_seq = EXCLUDED.joined_seq, left_seq = EXCLUDED.left_seq', \$gid, $_, $s, $s) for @$out;
        local $self->{welcome_sender} = $dev->{device_id};
        $self->_post_welcomes($gid, $o{welcomes} // {}, @$in);
        $self->_exec('UPDATE chat.groups SET epoch = epoch + 1, last_activity_at = now() WHERE group_id = ?', \$gid);
        $self->_wake($gid, $s);
        return { seq => $s + 0, epoch => $epoch + 1 };
    });
    $self->notify_accounts($gid, $dev->{account_id});
    return $r;
}

# an application message: by a member, made at the epoch now or up to epoch_lag epochs back (members still hold those
# keys); the same client_id from the same device again answers the first post's number (a retry after a lost answer)
sub send_message ($self, $dev, $gid, %o) {
    _group_ok($gid);
    my $epoch = $o{epoch};
    refuse(400, 'epoch is a whole number') unless defined $epoch && $epoch =~ /^\d{1,18}$/;
    my $body = $self->_body($o{body}, 'the message', $self->_max_message);
    my $cid = $o{client_id};
    refuse(400, 'client_id is 8 to 64 characters of base64url') unless defined $cid && $cid =~ /^[A-Za-z0-9_-]{8,64}$/;
    my $exp = $o{expires_at};
    refuse(400, 'expires_at is an ISO 8601 time') if defined $exp && $exp !~ /^\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)$/;
    $self->may_send($dev->{account_id});
    # a retry of a post that went through is answered before the limit counts it again
    if (my $dup = $self->_row('SELECT seq FROM chat.messages WHERE sender_device = ? AND client_id = ?', $dev->{device_id}, $cid)) { return { seq => $dup->{seq} + 0, duplicate => 1 } }
    $self->_room($dev->{account_id}, length $body);
    $self->_rate($dev->{account_id}, 'message');
    my $r = $self->_posting(sub {
        my $g = $self->_row('SELECT epoch FROM chat.groups WHERE group_id = ?', \$gid);
        my $me = $g ? $self->_member($gid, $dev->{device_id}) : undef;
        refuse(404, 'no such conversation') unless $g && $me && !defined $me->{left_seq};
        if (my $dup = $self->_row('SELECT seq FROM chat.messages WHERE sender_device = ? AND client_id = ?', $dev->{device_id}, $cid)) { return { seq => $dup->{seq} + 0, duplicate => 1 } }
        refuse(409, 'the message was made at an epoch the conversation has not reached', epoch => $g->{epoch} + 0) if $epoch > $g->{epoch};
        refuse(409, "the message was made at an epoch too far back (more than $self->{epoch_lag})", epoch => $g->{epoch} + 0) if $epoch < $g->{epoch} - $self->{epoch_lag};
        $self->_accept_by_posting($gid, $dev->{account_id});
        my $row = $self->_row(q{INSERT INTO chat.messages (group_id, sender_device, kind, epoch, body, client_id, expires_at) VALUES (?, ?, 'app', ?, ?, ?, ?) RETURNING seq},
                              \$gid, $dev->{device_id}, $epoch, \$body, $cid, $exp);
        $self->_exec('UPDATE chat.groups SET last_activity_at = now() WHERE group_id = ?', \$gid);
        $self->_wake($gid, $row->{seq});
        return { seq => $row->{seq} + 0 };
    });
    $self->notify_accounts($gid, $dev->{account_id}) unless $r->{duplicate};
    return $r;
}

# ---- delivery --------------------------------------------------------------------------------------------------------

# everything after the device's cursor in every conversation it is (or was, up to its removal) in, and its Welcomes,
# in order: up to $limit items (MAX_PAGE at most) and PAGE_BYTES of ciphertext at most (the first item always goes), `more`
# when there are others after them. Never the device's own posts. The page is cut in the database: a page never carries,
# and the daemon never holds, more than that.
sub changes ($self, $dev, $since = 0, $limit = MAX_PAGE) {
    $since = 0 unless defined $since && $since =~ /^\d{1,18}$/;
    $limit = MAX_PAGE unless defined $limit && $limit =~ /^\d+$/ && $limit >= 1;
    $limit = MAX_PAGE if $limit > MAX_PAGE;
    my $id = $dev->{device_id};
    # a message (not a commit: those every member needs to keep the keys) from an account the device's account blocked is
    # not delivered to it; a Welcome says whether the conversation waits in the account's Requests
    my $m1 = $self->m1;
    my $rows = $self->_all(q{
        SELECT z.seq, z.kind, z.group_id, z.body, z.sender_device, z.epoch, z.added_devices, z.removed_devices, z.created_at, z.request, z.total FROM (
          SELECT q.*, count(*) OVER () AS total, coalesce(sum(length(q.body)) OVER (ORDER BY q.seq ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), 0) AS before_bytes FROM (
        SELECT m.seq, m.kind, m.group_id, m.body, m.sender_device, m.epoch, m.added_devices, m.removed_devices, m.created_at, NULL::boolean AS request
          FROM chat.messages m JOIN } . ($m1 ? q{(SELECT group_id, joined_seq, left_seq FROM chat.group_members WHERE device_id = ?
                                      UNION ALL SELECT group_id, joined_seq, left_seq FROM chat.member_spans WHERE device_id = ?)} : q{(SELECT group_id, joined_seq, left_seq FROM chat.group_members WHERE device_id = ?)})
        . q{ gm ON gm.group_id = m.group_id
         WHERE m.seq > ? AND m.seq > gm.joined_seq AND (gm.left_seq IS NULL OR m.seq <= gm.left_seq)
           AND m.sender_device IS DISTINCT FROM ? AND (m.expires_at IS NULL OR m.expires_at > now()) }
        . ($m1 ? q{AND NOT (m.kind = 'app' AND EXISTS (SELECT 1 FROM chat.devices sd JOIN chat.blocks b ON b.blocked_account_id = sd.account_id AND b.account_id = ?
                                                WHERE sd.device_id = m.sender_device)) } : q{AND ?::bigint IS NOT NULL })
        . q{UNION ALL
        SELECT w.seq, 'welcome', w.group_id, w.body, } . ($m1 ? 'w.sender_device' : 'NULL') . q{, NULL, NULL, NULL, w.created_at, }
        . ($m1 ? q{coalesce((SELECT ga.state = 'request' FROM chat.group_accounts ga WHERE ga.group_id = w.group_id AND ga.account_id = ?), false)} : q{(?::bigint IS NULL)})
        . q{ FROM chat.welcomes w WHERE w.device_id = ? AND w.seq > ?
        ORDER BY 1 LIMIT ?) q) z WHERE z.before_bytes = 0 OR z.before_bytes + length(z.body) <= ? ORDER BY z.seq}, ($m1 ? ($id, $id) : ($id)), $since, $id, $dev->{account_id}, $dev->{account_id}, $id, $since, $limit + 1, PAGE_BYTES);
    my $total = @$rows ? $rows->[0]{total} : 0;            # rows the limit allowed before the bytes cut any
    my $more = ($total > $limit || @$rows < ($total < $limit ? $total : $limit)) ? 1 : 0;
    splice @$rows, $limit if @$rows > $limit;
    delete $_->{total} for @$rows;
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
    my $spans = $self->m1 ? q{ UNION ALL SELECT s.group_id, s.device_id, s.joined_seq, s.left_seq FROM chat.member_spans s} : '';
    my $acked = $dbh->do(qq{DELETE FROM chat.messages m WHERE NOT EXISTS (
                               SELECT 1 FROM (SELECT group_id, device_id, joined_seq, left_seq FROM chat.group_members$spans) gm
                                 JOIN chat.devices d ON d.device_id = gm.device_id
                                 LEFT JOIN chat.cursors c ON c.device_id = gm.device_id
                                WHERE gm.group_id = m.group_id AND d.revoked_at IS NULL AND m.seq > gm.joined_seq
                                  AND (gm.left_seq IS NULL OR m.seq <= gm.left_seq) AND gm.device_id IS DISTINCT FROM m.sender_device
                                  AND coalesce(c.acked_seq, 0) < m.seq)});
    my $old = $dbh->do("DELETE FROM chat.messages WHERE created_at < now() - make_interval(days => ?) OR expires_at <= now()", undef, $days);
    my $w = $dbh->do("DELETE FROM chat.welcomes WHERE created_at < now() - make_interval(days => ?)", undef, $days);
    return { acked => $acked + 0, old => $old + 0, welcomes => $w + 0, %{ $self->leftovers(retention_days => $days, attachment_gone => $o{attachment_gone}) } } unless $self->m1;
    # stage M1: the rate counters' old windows; attachments past their day (M3 stores them: the hook deletes the blob)
    my $rate = $dbh->do("DELETE FROM chat.rate WHERE window_start < now() - interval '2 days'");
    $dbh->do("DELETE FROM chat.claims WHERE window_start < now() - interval '2 days'") if $self->m3;
    $dbh->do(q{DELETE FROM chat.member_spans s USING chat.cursors c WHERE c.device_id = s.device_id AND c.acked_seq >= s.left_seq});
    $dbh->do(q{DELETE FROM chat.member_spans WHERE created_at < now() - make_interval(days => ?)}, undef, $days);
    my $adays = $o{attachment_days} // 45;
    die "attachment_days is a whole number\n" unless $adays =~ /^\d+$/;
    my $gone = $dbh->selectall_arrayref(q{DELETE FROM chat.attachments WHERE expires_at <= now() OR (expires_at IS NULL AND created_at < now() - make_interval(days => ?))
                                          RETURNING attachment_id, drive_blob}, { Slice => {} }, $adays);
    $o{attachment_gone}->($_) for grep { $o{attachment_gone} } @$gone;
    # after the spans: the last span of a conversation may just have gone
    my $left = $self->leftovers(retention_days => $days, attachment_gone => $o{attachment_gone});
    return { acked => $acked + 0, old => $old + 0, welcomes => $w + 0, rate => $rate + 0, attachments => scalar(@$gone) + $left->{attachments},
             map { $_ => $left->{$_} } qw(groups key_packages reports) };
}

# what deleted accounts and left devices leave behind. An account's purge cascades its devices and with them its
# memberships, spans, Welcomes, key packages, cursors and push rows; what is the conversation's, not the account's,
# stays. So: a conversation nobody is in any more -- no member device (left or not) and no kept span -- goes with
# whatever rows of it are left (posts, Welcomes, requests, attachments: the hook is told each attachment, as for one
# past its day); a key package claimed more than retention_days ago or by a device that is gone (an MLS key package
# is used once: the row helps nobody), and the claimer's device id on a last resort whose claimer is gone; a report
# that names no account any more (its reporter and the reported account both purged: nobody to act on, nobody to
# answer). With groups => [ids]: only those conversations (hearth account deprovision --purge, at once), leaving one
# with an attachment in the drive to the minute's clean-up (that holds the hook that deletes the blob). Counts.
sub leftovers ($self, %o) {
    my $dbh = $self->{dbh};
    my $days = $o{retention_days} // 30;
    die "retention_days is a whole number\n" unless $days =~ /^\d+$/;
    my $spans = $self->m1 ? ' AND NOT EXISTS (SELECT 1 FROM chat.member_spans s WHERE s.group_id = g.group_id)' : '';
    my $empty = qq{SELECT g.group_id FROM chat.groups g WHERE NOT EXISTS (SELECT 1 FROM chat.group_members m WHERE m.group_id = g.group_id)$spans};
    my ($groups, $att) = (0, 0);
    if ($o{groups}) {
        for my $gid (@{ $o{groups} }) {
            next if $self->_row(q{SELECT 1 AS x FROM chat.attachments WHERE group_id = ? AND drive_blob IS NOT NULL LIMIT 1}, \$gid);
            $groups += $self->_exec("DELETE FROM chat.groups WHERE group_id = ? AND group_id IN ($empty)", \$gid)->rows;
        }
    }
    else {
        # an empty conversation's attachments first, through the hook; then the conversation (the rest cascades)
        my $gone = $dbh->selectall_arrayref(qq{DELETE FROM chat.attachments WHERE group_id IN ($empty) RETURNING attachment_id, drive_blob}, { Slice => {} });
        $o{attachment_gone}->($_) for grep { $o{attachment_gone} } @$gone;
        $att = scalar @$gone;
        $groups = $dbh->do("DELETE FROM chat.groups WHERE group_id IN ($empty)") + 0;
    }
    my $kp = $dbh->do(q{DELETE FROM chat.key_packages k WHERE k.claimed_at IS NOT NULL AND NOT k.last_resort
                           AND (k.claimed_at < now() - make_interval(days => ?)
                                OR (k.claimed_by_device IS NOT NULL AND NOT EXISTS (SELECT 1 FROM chat.devices d WHERE d.device_id = k.claimed_by_device)))}, undef, $days) + 0;
    $dbh->do(q{UPDATE chat.key_packages k SET claimed_by_device = NULL WHERE k.last_resort AND k.claimed_by_device IS NOT NULL
                 AND NOT EXISTS (SELECT 1 FROM chat.devices d WHERE d.device_id = k.claimed_by_device)});
    my $rep = $dbh->do(q{DELETE FROM chat.reports WHERE reporter_account IS NULL AND reported_account IS NULL}) + 0;
    return { groups => $groups, key_packages => $kp, reports => $rep, attachments => $att };
}

# chat 002 there? (the M1 tables; a store keeps the answer)
sub m1 ($self) {
    return $self->{m1} //= (eval { $self->{dbh}->selectrow_array(q{SELECT to_regclass('chat.group_accounts') IS NOT NULL}) } ? 1 : 0);
}
# chat 003 there? (the claim counters and the identity replacement's window; without it those limits are not counted)
sub m3 ($self) {
    return $self->{m3} //= (eval { $self->{dbh}->selectrow_array(q{SELECT to_regclass('chat.claims') IS NOT NULL}) } ? 1 : 0);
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

# the numbers the doctor, the metrics and the administrator's status read (stage M1): counts and ages only, never who
# talks to whom. undelivered = posts still stored (some member device has not acked them); oldest_undelivered_seconds
# their oldest one's age; table_bytes the schema's size on disk.
sub stats ($self) {
    my $c = $self->counts;
    my $r = $self->{dbh}->selectrow_hashref(q{SELECT
        (SELECT count(*) FROM chat.devices WHERE revoked_at IS NULL AND last_seen_at > now() - interval '30 days') AS active_devices,
        (SELECT coalesce(extract(epoch FROM now() - min(created_at))::bigint, 0) FROM chat.messages) AS oldest_undelivered_seconds,
        (SELECT count(*) FROM chat.welcomes) AS welcomes,
        (SELECT count(*) FROM chat.reports WHERE state = 'open') AS open_reports,
        (SELECT count(*) FROM chat.group_accounts WHERE state = 'request') AS requests,
        (SELECT coalesce(sum(pg_total_relation_size(c.oid)), 0) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'chat' AND c.relkind = 'r') AS table_bytes});
    return { %$c, undelivered => $c->{posts} + 0, map { $_ => ($r->{$_} // 0) + 0 } keys %$r };
}

# ---- stage M1: who may chat with whom, message requests, blocks, limits, reports ----------------------------------------

my $LOCK_COL;
sub _email_of ($self, $acct) { my ($e) = $self->{dbh}->selectrow_array('SELECT email FROM identity.accounts WHERE account_id = ?', undef, $acct); return $e }
sub _acct ($self, $id) {
    $LOCK_COL //= ($self->{dbh}->selectrow_array(q{SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'locked_at'}) ? 1 : 0);
    return $self->_row('SELECT account_id, lower(email) AS email, status, archived_at, ' . ($LOCK_COL ? 'locked_at' : 'NULL::timestamptz AS locked_at') . ' FROM identity.accounts WHERE account_id = ?', $id);
}
sub _acct_by_address ($self, $address) {
    return undef unless defined $address && !ref $address && length $address <= 320;
    my $row = $self->_row('SELECT account_id FROM identity.accounts WHERE lower(email) = ?', lc $address) or return undef;
    return $self->_acct($row->{account_id});
}

# an account that may post: active, not archived, not locked (docs/login.md "Locking an account": a locked account sends
# nothing). Dies 403 with the reason otherwise.
sub may_send ($self, $acct) {
    my $a = $self->_acct($acct) or refuse(403, 'no such account');
    refuse(403, 'this account is suspended: it cannot chat') unless ($a->{status} // '') eq 'active' && !defined $a->{archived_at};
    refuse(403, 'this account is locked: it cannot send until it is unlocked') if defined $a->{locked_at};
    return 1;
}

# count one more of $what for the account in its window; past the realm's limit 429 with the seconds to wait
sub _rate ($self, $acct, $what, $n = 1) {
    return 1 unless $n && $self->m1;
    return 1 if $what eq 'identity' && !$self->m3;       # chat 003 lets chat.rate count identity replacements
    my ($key, $unit) = @{ $RATE{$what} or die "no such limit: $what\n" };
    my $limit = $self->{limits}{$key};
    return 1 unless $limit;
    my ($count, $left) = $self->{dbh}->selectrow_array(q{INSERT INTO chat.rate (account_id, what, window_start, n) VALUES (?, ?, date_trunc(?, now()), ?)
        ON CONFLICT (account_id, what, window_start) DO UPDATE SET n = chat.rate.n + EXCLUDED.n
        RETURNING n, ceil(extract(epoch FROM date_trunc(?, now()) + make_interval(mins => ?, hours => ?, days => ?) - now()))},
        undef, $acct, $what, $unit, $n, $unit, ($unit eq 'minute' ? 1 : 0), ($unit eq 'hour' ? 1 : 0), ($unit eq 'day' ? 1 : 0));
    my $words = { conversation => "new conversations a day ($limit)", message => "posts a minute ($limit)", lookup => "addresses looked up an hour ($limit)", report => "reports a day ($limit)",
                  identity => "chat identity replacements an hour ($limit) for an account without a second factor" }->{$what};
    refuse(429, "too many $words: wait a little", retry_after => ($left > 0 ? $left + 0 : 1)) if $count > $limit;
    return 1;
}

sub _settings_row ($self, $acct) {
    return $self->_row('SELECT who_may_start, message_requests, updated_at FROM chat.settings WHERE account_id = ?', $acct) // { who_may_start => 'anyone', message_requests => 1, updated_at => undef };
}
sub _blocks ($self, $a, $b) { my ($x) = $self->{dbh}->selectrow_array('SELECT 1 FROM chat.blocks WHERE account_id = ? AND blocked_account_id = ?', undef, $a, $b); return $x ? 1 : 0 }
# does $a know $b: $a keeps $b on its chat contacts list, or the server wrote it (chat.known: a conversation $a started
# with $b, or took from $b), or they share a conversation $a is a MEMBER of (started it, accepted it, or posted in it) that
# $b is in or was asked into. A conversation $b started that $a has NOT answered counts for nothing: $a's own state there
# is `request`, and one unanswered request must never let the stranger skip Requests, or the `known`-only setting (the
# review's finding 1: before this, any shared row of state request made the two "known" to each other).
sub _known ($self, $a, $b) {
    my ($x) = $self->{dbh}->selectrow_array(q{SELECT 1 FROM chat.known WHERE account_id = ? AND other_account_id = ?
        UNION ALL SELECT 1 FROM chat.group_accounts x JOIN chat.group_accounts y ON y.group_id = x.group_id
         WHERE x.account_id = ? AND y.account_id = ? AND x.state = 'member' AND y.state IN ('member', 'request') LIMIT 1}, undef, $a, $b, $a, $b);
    return $x ? 1 : 0;
}

# may $from start (or add $target to) a conversation, and how does it land: 'member' (the target knows $from, or takes no
# requests), 'request' (in the target's Requests until it accepts), 'refused' (no such live account, a block, or the
# target takes chats only from people it knows) -- refused is never said to $from as such
sub _disposition ($self, $target, $from) {
    return 'member' if $target == $from;
    return 'request' unless $self->m1;           # before chat 002: as M0 had it
    my $t = $self->_acct($target);
    return 'refused' unless $t && ($t->{status} // '') eq 'active' && !defined $t->{archived_at};
    return 'refused' if $self->_blocks($target, $from);
    my $s = $self->_settings_row($target);
    my $known = $self->_known($target, $from);
    return 'refused' if $s->{who_may_start} eq 'known' && !$known;
    return 'member' if $known || !$s->{message_requests};
    return 'request';
}

sub _addresses ($self, $sql, $acct) { return [ map { $_->[0] } @{ $self->{dbh}->selectall_arrayref($sql, undef, $acct) } ] }
sub settings ($self, $acct) {
    my $s = $self->_settings_row($acct);
    return { who_may_start => $s->{who_may_start}, message_requests => ($s->{message_requests} ? 1 : 0), updated_at => $s->{updated_at},
             blocked => $self->_addresses('SELECT lower(a.email) FROM chat.blocks b JOIN identity.accounts a ON a.account_id = b.blocked_account_id WHERE b.account_id = ? ORDER BY 1', $acct),
             contacts => $self->_addresses(q{SELECT lower(a.email) FROM chat.known k JOIN identity.accounts a ON a.account_id = k.other_account_id WHERE k.account_id = ? AND k.source = 'contact' ORDER BY 1}, $acct) };
}

# change the account's chat settings: who_may_start, message_requests, and lists of addresses -- block, unblock,
# contacts_add, contacts_remove (100 / 1000 a call). An address the realm does not have is passed over without a word
# (the answer never says which addresses are accounts).
sub settings_set ($self, $acct, %o) {
    refuse(503, 'chat settings need the chat schema 002: sudo hearth apply on a chat node') unless $self->m1;
    my $who = $o{who_may_start};
    refuse(400, 'who_may_start is anyone or known') if defined $who && (ref $who || $who !~ /^(?:anyone|known|anyone_in_realm|contacts_or_chatted)$/);
    $who = { anyone_in_realm => 'anyone', contacts_or_chatted => 'known' }->{$who} // $who if defined $who;      # the plan's words for the same two
    my $mr = $o{message_requests};
    if (defined $mr) { $mr = Hearth::Util::bool($mr) ? 1 : 0 if !ref $mr || JSON::PP::is_bool($mr) }
    my %lists;
    for my $k (qw(block unblock contacts_add contacts_remove)) {
        my $l = $o{$k} // next;
        my $max = $k =~ /^contacts/ ? 1000 : 100;
        refuse(400, "$k is a list of addresses, $max at most") unless ref $l eq 'ARRAY' && @$l <= $max && !grep { !defined || ref } @$l;
        $lists{$k} = [ map { lc } @$l ];
    }
    my $me = lc($self->_email_of($acct) // '');
    my $ids = sub ($l) { return [ grep { defined && $_ != $acct } map { my $a = $self->_acct_by_address($_); $a ? $a->{account_id} : undef } grep { $_ ne $me } @$l ] };
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    eval {
        if (defined $who || defined $mr) {
            $dbh->do(q{INSERT INTO chat.settings (account_id, who_may_start, message_requests) VALUES (?, coalesce(?, 'anyone'), coalesce(?::boolean, true))
                       ON CONFLICT (account_id) DO UPDATE SET who_may_start = coalesce(?, chat.settings.who_may_start), message_requests = coalesce(?::boolean, chat.settings.message_requests), updated_at = now()},
                     undef, $acct, $who, (defined $mr ? ($mr ? 'true' : 'false') : undef), $who, (defined $mr ? ($mr ? 'true' : 'false') : undef));
        }
        $dbh->do('INSERT INTO chat.blocks (account_id, blocked_account_id) VALUES (?, ?) ON CONFLICT DO NOTHING', undef, $acct, $_) for @{ $ids->($lists{block} // []) };
        $dbh->do('DELETE FROM chat.blocks WHERE account_id = ? AND blocked_account_id = ?', undef, $acct, $_) for @{ $ids->($lists{unblock} // []) };
        $dbh->do(q{DELETE FROM chat.known WHERE account_id = ? AND other_account_id = ? AND source = 'contact'}, undef, $acct, $_) for @{ $ids->($lists{contacts_remove} // []) };
        if (my @add = @{ $ids->($lists{contacts_add} // []) }) {
            my ($have) = $dbh->selectrow_array(q{SELECT count(*) FROM chat.known WHERE account_id = ? AND source = 'contact'}, undef, $acct);
            refuse(409, 'the contacts list holds ' . MAX_CONTACTS . ' addresses at most') if $have + @add > MAX_CONTACTS;
            $self->_knows($acct, $_, 'contact') for @add;
        }
        $dbh->commit;
        1;
    } or do { my $e = $@; eval { $dbh->rollback }; die $e };
    return $self->settings($acct);
}

# an exact address (the relay contract's chat-lookup): { address, exists, accepts, has_identity, available }. exists: an
# active account of the realm THAT HAS A CHAT IDENTITY (an address that is an account but never set chat up answers as one
# the realm does not have: the lookup is no oracle for the realm's roster, the review's finding 5); accepts: the caller
# may start a conversation with it (its who_may_start); has_identity: the same as exists (kept for the apps); available:
# all that, and a chat device with a key package left (another account than the caller's). An account that BLOCKED the
# caller answers exactly as an address the realm does not have. Counted against lookups_per_hour.
sub lookup ($self, $dev, $address) {
    refuse(400, 'address is one address') unless defined $address && !ref $address && length $address && length $address <= 320;
    my $addr = lc $address;
    $self->_rate($dev->{account_id}, 'lookup');
    my $a = $self->_acct_by_address($addr);
    $a = undef if $a && (($a->{status} // '') ne 'active' || defined $a->{archived_at} || defined $a->{locked_at} || $self->_blocks($a->{account_id}, $dev->{account_id}));
    my ($ident) = $a ? $self->{dbh}->selectrow_array('SELECT 1 FROM chat.identities WHERE account_id = ?', undef, $a->{account_id}) : ();
    return { address => $addr, exists => 0, accepts => 0, has_identity => 0, available => 0 } unless $a && $ident;
    my $own = $a->{account_id} == $dev->{account_id};
    my $accepts = $own || $self->_disposition($a->{account_id}, $dev->{account_id}) ne 'refused';
    my $ok = !$own && $accepts
          && scalar $self->{dbh}->selectrow_array(q{SELECT 1 FROM chat.devices d WHERE d.account_id = ? AND d.revoked_at IS NULL
                                                    AND EXISTS (SELECT 1 FROM chat.key_packages k WHERE k.device_id = d.device_id AND (k.claimed_at IS NULL OR k.last_resort)) LIMIT 1}, undef, $a->{account_id});
    return { address => $addr, exists => 1, accepts => ($accepts ? 1 : 0), has_identity => 1, available => ($ok ? 1 : 0) };
}

# ---- the account's identity key and signed device list (the relay contract's chat-identity, chat-identity-set) -------
# Shapes only: the key is 32 bytes, the list 1..65536 bytes; the server never parses the list (every client checks it
# against the key). A new key replaces the old one like any change (a person who lost every device starts again) -- the
# daemon decides first whether the caller may (Hearth::Chat::App::identity_set: a code, or once an hour and the owner told).
sub identity_current ($self, $acct) { return $self->_row('SELECT identity_key, updated_at FROM chat.identities WHERE account_id = ?', $acct) }
sub identity_check ($self, $key, $list) {
    refuse(400, 'identity_key is 32 bytes, base64') unless defined $key && length($key) == 32;
    refuse(400, 'device_list is 1 to 65536 bytes, base64') unless defined $list && length($list) >= 1 && length($list) <= 65536;
    return 1;
}
sub identity_set ($self, $acct, $key, $list) {
    $self->identity_check($key, $list);
    my $old = $self->_row('SELECT identity_key FROM chat.identities WHERE account_id = ?', $acct);
    my $row = $self->_row(q{INSERT INTO chat.identities (account_id, identity_key, device_list) VALUES (?, ?, ?)
                            ON CONFLICT (account_id) DO UPDATE SET identity_key = EXCLUDED.identity_key, device_list = EXCLUDED.device_list, updated_at = now()
                            RETURNING updated_at}, $acct, \$key, \$list);
    return { updated_at => $row->{updated_at}, key_changed => ($old && $old->{identity_key} ne $key ? 1 : 0), first => ($old ? 0 : 1) };
}
# an address's identity, or undef -- the same for no identity, no such account, a suspended, archived or locked one, and
# an account that blocked the caller. Counted against the caller's lookups an hour (as chat-lookup is: the review's
# finding 5 found it unlimited).
sub identity_of ($self, $caller, $address) {
    my $a = $self->_acct_by_address($address);
    # the account's own identity is no lookup (every client reads it at start and after setting chat up again)
    $self->_rate($caller, 'lookup') unless $a && $a->{account_id} == $caller;
    return undef unless $a;
    return undef if ($a->{status} // '') ne 'active' || defined $a->{archived_at} || defined $a->{locked_at};
    return undef if $self->m1 && $a->{account_id} != $caller && $self->_blocks($a->{account_id}, $caller);
    my $r = $self->_row('SELECT identity_key, device_list, updated_at FROM chat.identities WHERE account_id = ?', $a->{account_id}) or return undef;
    return { address => $a->{email}, %$r };
}

# ---- a proposal (the relay contract's chat-proposal: in M1 a leave): a current member, at the current epoch only ------
sub proposal ($self, $dev, $gid, %o) {
    _group_ok($gid);
    my $epoch = $o{epoch};
    refuse(400, 'epoch is a whole number') unless defined $epoch && $epoch =~ /^\d{1,18}$/;
    my $body = $self->_body($o{body}, 'the proposal', $self->_max_message);
    $self->may_send($dev->{account_id});
    $self->_room($dev->{account_id}, length $body);
    $self->_rate($dev->{account_id}, 'message');
    my $r = $self->_posting(sub {
        my $g = $self->_row('SELECT epoch FROM chat.groups WHERE group_id = ?', \$gid);
        my $me = $g ? $self->_member($gid, $dev->{device_id}) : undef;
        refuse(403, 'this device is not a member of that conversation') unless $g && $me && !defined $me->{left_seq};
        refuse(409, 'the conversation moved on', epoch => $g->{epoch} + 0) if $epoch != $g->{epoch};
        my $row = $self->_row(q{INSERT INTO chat.messages (group_id, sender_device, kind, epoch, body) VALUES (?, ?, 'proposal', ?, ?) RETURNING seq}, \$gid, $dev->{device_id}, $epoch, \$body);
        $self->_exec('UPDATE chat.groups SET last_activity_at = now() WHERE group_id = ?', \$gid);
        $self->_wake($gid, $row->{seq});
        return { seq => $row->{seq} + 0 };
    });
    return $r;
}

# the conversations waiting in the account's Requests: who added it, when, the last activity
sub requests ($self, $acct) {
    return [] unless $self->m1;
    return $self->_all(q{SELECT ga.group_id, lower(a.email) AS added_by, ga.created_at, g.last_activity_at,
                                (SELECT count(*) FROM chat.group_accounts o WHERE o.group_id = ga.group_id AND o.state IN ('member', 'request')) AS people
                           FROM chat.group_accounts ga JOIN chat.groups g ON g.group_id = ga.group_id LEFT JOIN identity.accounts a ON a.account_id = ga.added_by
                          WHERE ga.account_id = ? AND ga.state = 'request' ORDER BY g.last_activity_at DESC, ga.group_id}, $acct);
}

# accept, decline or block a request. Accept: a member (and the adder is someone it has chatted with). Decline: nothing more
# of it reaches the account's devices (their membership ends at the last post; their Welcomes go). Block: decline, and the
# adder is blocked. The adder is told nothing either way. Accepting twice, declining twice: the same answer.
sub request_answer ($self, $acct, $gid, $answer) {
    refuse(503, 'message requests need the chat schema 002: sudo hearth apply on a chat node') unless $self->m1;
    _group_ok($gid);
    refuse(400, 'the answer is accept, decline or block') unless defined $answer && $answer =~ /^(?:accept|decline|block)$/;
    return $self->_posting(sub {
        my $ga = $self->_row('SELECT state, added_by, decided_at FROM chat.group_accounts WHERE group_id = ? AND account_id = ? FOR UPDATE', \$gid, $acct);
        # a conversation the account was never shown (it does not take chats from the adder) is no request of its
        refuse(404, 'no such request') unless $ga && !($ga->{state} eq 'blocked' && !defined $ga->{decided_at});
        my $want = { accept => 'member', decline => 'declined', block => 'blocked' }->{$answer};
        return { group_id => $gid, state => $ga->{state} } if $ga->{state} eq $want;
        refuse(409, "that conversation is not a request any more ($ga->{state})") unless $ga->{state} eq 'request';
        $self->_exec('UPDATE chat.group_accounts SET state = ?, decided_at = now() WHERE group_id = ? AND account_id = ?', $want, \$gid, $acct);
        if ($want eq 'member') { $self->_knows($acct, $ga->{added_by}); return { group_id => $gid, state => 'member' } }
        my ($last) = $self->{dbh}->selectrow_array('SELECT last_value FROM chat.seq');
        $self->_exec('UPDATE chat.group_members SET left_seq = ? WHERE group_id = ? AND left_seq IS NULL AND device_id IN (SELECT device_id FROM chat.devices WHERE account_id = ?)', $last, \$gid, $acct);
        $self->_exec('DELETE FROM chat.welcomes WHERE group_id = ? AND device_id IN (SELECT device_id FROM chat.devices WHERE account_id = ?)', \$gid, $acct);
        $self->{dbh}->do('INSERT INTO chat.blocks (account_id, blocked_account_id) VALUES (?, ?) ON CONFLICT DO NOTHING', undef, $acct, $ga->{added_by})
            if $want eq 'blocked' && defined $ga->{added_by} && $ga->{added_by} != $acct;
        return { group_id => $gid, state => $want };
    });
}

# ---- abuse reports (the plan's 2.9): the proof a member CHOSE to send; the server checks the signatures in stage M4 ----

use constant REASONS => qw(spam abuse harassment illegal other);
use constant MAX_PROOF => 65536;

sub report ($self, $dev, %o) {
    refuse(503, 'reports need the chat schema 002: sudo hearth apply on a chat node') unless $self->m1;
    my $gid = _group_ok($o{group_id});
    my $reason = $o{reason} // 'other';
    refuse(400, 'reason is one of: ' . join(', ', REASONS)) unless !ref $reason && grep { $_ eq $reason } REASONS;
    my $comment = $o{comment} // '';
    refuse(400, 'comment is up to 1000 characters') if ref $comment || length $comment > 1000;
    my $proof = $o{proof};
    refuse(400, 'proof is missing: the message, its signature and the sender\'s credential as the app packs them') unless defined $proof && length $proof;
    refuse(413, 'proof is ' . length($proof) . ' bytes; ' . MAX_PROOF . ' at most') if length $proof > MAX_PROOF;
    my $rd = $o{reported_device};
    refuse(400, 'reported_device is a device id') unless defined $rd && !ref $rd && $rd =~ /^[A-Za-z0-9_-]{16,64}$/;
    my $me = $self->_member($gid, $dev->{device_id});
    my $them = $self->_member($gid, $rd);
    my $acct_of = $self->_accounts_of($rd);
    refuse(404, 'no such conversation, or that device was never in it') unless $me && $them && defined $acct_of->{$rd};
    refuse(400, 'a report is about someone else') if $acct_of->{$rd} == $dev->{account_id};
    $self->_rate($dev->{account_id}, 'report');
    my $row = $self->_row(q{INSERT INTO chat.reports (reporter_account, reported_account, reported_device, group_id, proof, reason, comment) VALUES (?, ?, ?, ?, ?, ?, ?)
                            RETURNING report_id, state, verified, created_at}, $dev->{account_id}, $acct_of->{$rd}, $rd, \$gid, \$proof, $reason, $comment);
    return $row;
}

# the administrator's list (newest first): who reported whom, the conversation, the reason, the reporter's words and proof
sub reports ($self, %o) {
    return [] unless $self->m1;
    my $state = $o{state} // 'open';
    refuse(400, 'state is open, resolved, dismissed or all') unless $state =~ /^(?:open|resolved|dismissed|all)$/;
    my $limit = defined $o{limit} && $o{limit} =~ /^\d+$/ && $o{limit} >= 1 ? ($o{limit} > 200 ? 200 : $o{limit} + 0) : 50;
    return $self->_all(q{SELECT r.report_id, lower(ra.email) AS reporter, lower(rd.email) AS reported, r.reported_device, r.group_id, r.reason, r.comment, r.proof,
                                r.verified, r.state, r.created_at, r.resolved_at, lower(rb.email) AS resolved_by
                           FROM chat.reports r LEFT JOIN identity.accounts ra ON ra.account_id = r.reporter_account LEFT JOIN identity.accounts rd ON rd.account_id = r.reported_account
                           LEFT JOIN identity.accounts rb ON rb.account_id = r.resolved_by}
                       . ($state eq 'all' ? '' : ' WHERE r.state = ?') . ' ORDER BY r.created_at DESC, r.report_id DESC LIMIT ?',
                         ($state eq 'all' ? () : ($state)), $limit);
}
sub report_set ($self, $id, $state, %o) {
    refuse(400, 'state is resolved, dismissed or open') unless defined $state && $state =~ /^(?:resolved|dismissed|open)$/;
    refuse(404, 'no such report') unless defined $id && $id =~ /^\d{1,18}$/;
    my $n = $self->{dbh}->do(q{UPDATE chat.reports SET state = ?, resolved_at = CASE WHEN ? = 'open' THEN NULL ELSE now() END, resolved_by = CASE WHEN ? = 'open' THEN NULL ELSE ?::bigint END WHERE report_id = ?},
                             undef, $state, $state, $state, $o{by}, $id);
    refuse(404, 'no such report') unless $n && $n > 0;
    my ($r) = grep { $_->{report_id} == $id } @{ $self->reports(state => $state, limit => 200) };
    return $r;
}

# the content-free wake-up for the accounts of a conversation other than the poster's (Hearth::Notifications, kind chat:
# { event => 'new', conversation_id => <base64url> } -- never a word of the message, never who wrote it), so a device that
# holds no live connection can be told to look. One unread wake-up per account and conversation is enough: while one is
# waiting undelivered, no other is written. Best effort, after the post's own transaction; answers how many accounts.
sub notify_accounts ($self, $gid, $poster) {
    return 0 unless $self->{notify} && $self->m1;
    my $n = 0;
    eval {
        require Hearth::Notifications;
        require MIME::Base64;
        return 0 unless Hearth::Notifications::ready($self->{dbh});
        my $cid = MIME::Base64::encode_base64url($gid);
        my $to = $self->_all(q{SELECT account_id FROM chat.group_accounts WHERE group_id = ? AND state IN ('member', 'request') AND account_id <> ?}, \$gid, $poster);
        for my $a (map { $_->{account_id} } @$to) {
            next if $self->_blocks($a, $poster);
            my ($waiting) = $self->{dbh}->selectrow_array(q{SELECT 1 FROM identity.notifications WHERE account_id = ? AND kind = 'chat' AND delivered_at IS NULL AND expires_at > now()
                                                            AND payload->>'conversation_id' = ? LIMIT 1}, undef, $a, $cid);
            next if $waiting;
            my $r = Hearth::Notifications::notify($self->{dbh}, $a, kind => 'chat', payload => { event => 'new', conversation_id => $cid });
            $n++ if $r->{devices};
        }
        1;
    };
    return $n;
}

1;
