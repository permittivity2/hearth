package Hearth::Notifications;
use v5.36;
use JSON::PP ();
use Crypt::PRNG ();
use Hearth::Util ();
use Hearth::Identity::Devices ();
use Hearth::Notifications::Kinds ();

# Notifications to an account's devices (identity 029; docs/notifications.md). The one way in is notify(): any part of
# Hearth -- the security notices, the mail, the chat relay, an operator -- calls
#
#   Hearth::Notifications::notify($store, $account_id, kind => 'security', payload => { event => 'login.new-place', ... },
#                                 device => undef | <device id> | <device uuid>)
#
# and gets { uuid, kind, devices => N } back (N = 0: the account has no live device; nothing is stored), or dies with the
# reason in words (an unknown kind, a field the kind does not take, a payload over 4 KB, no such device of the account).
# $store is the identity store (Hearth::Identity::Store) or a DBI handle on the realm's database. Inside a transaction of the
# caller's (AutoCommit off) it writes in that transaction; otherwise in one of its own.
#
# device undef: every live device the account has NOW gets a row of its own (a fan-out at write time); a device registered
# later never sees it. A device's rows carry seq, the device's own counter (identity.devices.notify_seq, bumped under the
# device row's lock in the writing transaction): strictly growing per device and committed in order, so a reader that has
# seen seq N has seen every row below N that will ever be there. The cursor a check answers is that number, as a string --
# clients keep it as an opaque token. See docs/notifications.md "The cursor" for the resume contract.
#
#   check($store, $device_id, after => <cursor>, limit => N)   { items => [...], cursor, more }: the rows after the cursor, the
#                                                             first delivery stamped
#   pending($store, $device_id, $after)                       1 when a row after the cursor is there (the long poll's cheap look)
#   get($store, $device_id, $uuid)                            one row with its payload, or undef
#   ack($store, $device_id, $uuid)                            the row (acked_at set the first time), or undef
#   list($store, account_id => , device_id => , limit => )    the newest rows, for the operator (`hearth account notifications ls`)
#   purge($store)                                             expired rows (and long-removed devices) deleted: { notifications, devices }
#   item_out($row, %o)                                        a row as the API answers it (payload => 1: with the payload)
#
# The privacy rule: chat message content never goes through here, only wake-ups; a push ping (later) carries no content at all.

use constant EXPIRE_DAYS => 28;
use constant LIMIT_DEFAULT => 100;
use constant LIMIT_MAX => 500;

sub _dbh ($s) { return ref $s && eval { $s->can('dbh') } ? $s->dbh : $s }
sub ready ($s) { return Hearth::Identity::Devices::ready($s) }

sub new_uuid () {
    my @b = map { ord } split //, Crypt::PRNG::random_bytes(16);
    $b[6] = ($b[6] & 0x0f) | 0x40; $b[8] = ($b[8] & 0x3f) | 0x80;    # version 4, the RFC 4122 variant
    my $h = join '', map { sprintf '%02x', $_ } @b;
    return join '-', substr($h, 0, 8), substr($h, 8, 4), substr($h, 12, 4), substr($h, 16, 4), substr($h, 20, 12);
}

# the device a caller named: an internal id (digits) or the device's uuid, of this account, not removed; or undef
sub device_of ($s, $account_id, $d) {
    return undef unless defined $d && length $d;
    my $row = $d =~ /^\d+$/ ? Hearth::Identity::Devices::by_id($s, $d) : Hearth::Identity::Devices::get($s, $account_id, $d);
    return undef unless $row && $row->{account_id} == $account_id && !defined $row->{revoked_at};
    return $row;
}

sub notify ($s, $account_id, %o) {
    die "no account named for the notification\n" unless defined $account_id && $account_id =~ /^\d+$/;
    my $kind = $o{kind};
    my $text = Hearth::Notifications::Kinds::check($kind, $o{payload} // {});
    die "the devices are not in the database yet (identity 029): sudo hearth apply on an identity node\n" unless ready($s);
    my $dbh = _dbh($s);
    my @ids;
    if (defined $o{device} && length $o{device}) {
        my $d = device_of($s, $account_id, $o{device}) or die "no such device of the account: $o{device}\n";
        @ids = ($d->{device_id});
    }
    else {
        @ids = map { $_->[0] } @{ $dbh->selectall_arrayref('SELECT device_id FROM identity.devices WHERE account_id = ? AND revoked_at IS NULL ORDER BY device_id', undef, $account_id) };
    }
    my $uuid = new_uuid();
    return { uuid => $uuid, kind => $kind, devices => 0 } unless @ids;
    my $own = $dbh->{AutoCommit};
    $dbh->begin_work if $own;
    my $n = 0;
    eval {
        for my $id (@ids) {
            # the device row's lock orders the writers of one device: the counter and the row commit together
            my ($seq) = $dbh->selectrow_array('UPDATE identity.devices SET notify_seq = notify_seq + 1 WHERE device_id = ? AND revoked_at IS NULL RETURNING notify_seq', undef, $id);
            next unless defined $seq;
            $dbh->do('INSERT INTO identity.notifications (uuid, device_id, account_id, seq, kind, payload, expires_at) VALUES (?, ?, ?, ?, ?, ?::jsonb, now() + make_interval(days => ?))',
                     undef, $uuid, $id, $account_id, $seq, $kind, $text, EXPIRE_DAYS);
            $n++;
        }
        $dbh->commit if $own;
        1;
    } or do { my $e = $@; eval { $dbh->rollback } if $own; die $e };
    return { uuid => $uuid, kind => $kind, devices => $n };
}

# a cursor as a client sends it back: the number (a string of digits), '' or undef for the start; undef back for anything else
sub parse_cursor ($c) {
    return 0 unless defined $c && length $c;
    return undef if ref $c;
    return $c =~ /^\d{1,18}$/ ? $c + 0 : undef;
}

use constant ROW => 'uuid::text AS uuid, device_id, account_id, seq, kind, payload::text AS payload, created_at, expires_at, delivered_at, acked_at';

sub check ($s, $device_id, %o) {
    my $after = $o{after} // 0;
    my $limit = $o{limit} && $o{limit} =~ /^\d+$/ && $o{limit} >= 1 ? ($o{limit} > LIMIT_MAX ? LIMIT_MAX : $o{limit} + 0) : LIMIT_DEFAULT;
    my $dbh = _dbh($s);
    my $rows = $dbh->selectall_arrayref('SELECT ' . ROW . ' FROM identity.notifications WHERE device_id = ? AND seq > ? AND expires_at > now() ORDER BY seq LIMIT ?', { Slice => {} }, $device_id, $after, $limit + 1);
    my $more = @$rows > $limit ? 1 : 0;
    pop @$rows if $more;
    if (my @fresh = grep { !defined $_->{delivered_at} } @$rows) {
        $dbh->do('UPDATE identity.notifications SET delivered_at = now() WHERE device_id = ? AND seq = ANY (?) AND delivered_at IS NULL', undef, $device_id, [ map { $_->{seq} } @fresh ]);
    }
    $_->{delivered_at} //= time for @$rows;     # the answer says it is delivered now
    my $cursor = @$rows ? $rows->[-1]{seq} : $after;
    $_->{payload} = eval { JSON::PP->new->decode($_->{payload}) } // {} for @$rows;
    return { items => $rows, cursor => "$cursor", more => $more };
}
sub pending ($s, $device_id, $after) {
    my ($x) = _dbh($s)->selectrow_array('SELECT 1 FROM identity.notifications WHERE device_id = ? AND seq > ? AND expires_at > now() LIMIT 1', undef, $device_id, $after // 0);
    return $x ? 1 : 0;
}
# the newest seq of each of several devices in one query -- the long poll's shared look (Hearth::API::Devices): { device_id
# => seq } for those that have a live row; {} for none
sub newest ($s, $ids) {
    my @ids = grep { defined && /^\d+$/ } @{ $ids // [] };
    return {} unless @ids;
    my $rows = _dbh($s)->selectall_arrayref('SELECT device_id, max(seq) AS seq FROM identity.notifications WHERE device_id = ANY (?) AND expires_at > now() GROUP BY device_id', undef, [ map { $_ + 0 } @ids ]);
    return { map { $_->[0] => $_->[1] + 0 } @$rows };
}
sub valid_uuid ($u) { return Hearth::Identity::Devices::valid_uuid($u) }
sub get ($s, $device_id, $uuid) {
    return undef unless valid_uuid($uuid);
    my $r = _dbh($s)->selectrow_hashref('SELECT ' . ROW . ' FROM identity.notifications WHERE device_id = ? AND uuid = ? AND expires_at > now()', undef, $device_id, lc $uuid) or return undef;
    _dbh($s)->do('UPDATE identity.notifications SET delivered_at = now() WHERE device_id = ? AND uuid = ? AND delivered_at IS NULL', undef, $device_id, lc $uuid) unless defined $r->{delivered_at};
    $r->{payload} = eval { JSON::PP->new->decode($r->{payload}) } // {};
    return $r;
}
sub ack ($s, $device_id, $uuid) {
    return undef unless valid_uuid($uuid);
    my $dbh = _dbh($s);
    my $n = $dbh->do('UPDATE identity.notifications SET acked_at = coalesce(acked_at, now()), delivered_at = coalesce(delivered_at, now()) WHERE device_id = ? AND uuid = ? AND expires_at > now()', undef, $device_id, lc $uuid);
    return undef unless $n && $n > 0;
    return get($s, $device_id, $uuid);
}
sub list ($s, %o) {
    my (@w, @b);
    if (defined $o{account_id}) { push @w, 'n.account_id = ?'; push @b, $o{account_id} }
    if (defined $o{device_id})  { push @w, 'n.device_id = ?';  push @b, $o{device_id} }
    my $limit = $o{limit} && $o{limit} =~ /^\d+$/ ? $o{limit} + 0 : 50;
    my $sql = 'SELECT n.uuid::text AS uuid, n.seq, n.kind, n.payload::text AS payload, n.created_at, n.expires_at, n.delivered_at, n.acked_at, d.device_uuid::text AS device, d.name AS device_name, a.email'
            . ' FROM identity.notifications n JOIN identity.devices d USING (device_id) JOIN identity.accounts a ON a.account_id = n.account_id'
            . (@w ? ' WHERE ' . join(' AND ', @w) : '') . ' ORDER BY n.created_at DESC, n.seq DESC LIMIT ?';
    my $rows = _dbh($s)->selectall_arrayref($sql, { Slice => {} }, @b, $limit);
    $_->{payload} = eval { JSON::PP->new->decode($_->{payload}) } // {} for @$rows;
    return @$rows;
}
sub purge ($s) {
    return { notifications => 0, devices => 0 } unless ready($s);
    my $dbh = _dbh($s);
    my $n = $dbh->do('DELETE FROM identity.notifications WHERE expires_at < now()') + 0;
    my $d = Hearth::Identity::Devices::purge($s);
    return { notifications => $n, devices => $d };
}

sub item_out ($r, %o) {
    my $iso = \&Hearth::Util::iso_time;
    return { uuid => $r->{uuid}, kind => $r->{kind}, seq => $r->{seq} + 0, created_at => $iso->($r->{created_at}), expires_at => $iso->($r->{expires_at}),
             summary => Hearth::Notifications::Kinds::summary($r->{kind}, $r->{payload}), needs_ack => (Hearth::Notifications::Kinds::needs_ack($r->{kind}) ? \1 : \0),
             delivered_at => $iso->($r->{delivered_at}), acked_at => $iso->($r->{acked_at}), ($o{payload} ? (payload => $r->{payload}) : ()) };
}

1;
