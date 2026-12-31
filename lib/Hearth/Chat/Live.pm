package Hearth::Chat::Live;
use v5.36;
use Mojo::IOLoop;
use MIME::Base64 ();

# The chat daemon's live side (docs/chat.md "Delivery"): the long polls and the WebSockets it holds open, and the one
# extra database connection that LISTENs for the realm's posts. Every post (Hearth::Chat::Store::_wake) sends
# `NOTIFY hearth_chat, 'g.<conversation id, base64url>.<seq>'` inside its transaction, so PostgreSQL hands it to every
# chat daemon of the realm at the commit -- a post on one chat node wakes a waiter on another at once. A waiter whose
# device is a member of that conversation is woken (its own callback then reads the page from the database: the
# notification carries no content, only the conversation's id). Should the listening connection fail, every waiter falls
# back to looking once a second until it is back (reconnect every RECONNECT seconds while anyone waits); while it is up
# each waiter still looks every `fallback` seconds, in case a notification was lost.
#
#   my $live = Hearth::Chat::Live->new(connect => sub { DBI handle }, log => $app->log, max_node => 2000, max_account => 30);
#   my ($w, $status, $why) = $live->add(device => $dev_row, wake => sub { ... });   # undef + 503 (the node) or 429 (the account) past a cap
#   $live->remove($w);  $live->state;  # 'listening' | 'idle' (nobody waits: no connection held) | 'down'
#   $live->counts;      # { waiters, sockets, accounts }
#
# Nothing of a message passes through here: the payload is an id and a number.

use constant CHANNEL => 'hearth_chat';
use constant RECONNECT => 5;

sub new ($class, %o) {
    return bless { connect => $o{connect}, log => $o{log}, max_node => $o{max_node} // 2000, max_account => $o{max_account} // 30,
                   fallback => $o{fallback} // 5, waiters => {}, by_device => {}, per_account => {}, n => 0, state => 'idle', wakeups => 0, refused => 0 }, $class;
}

sub state ($self) { return $self->{state} }
sub fallback ($self) { return $self->{state} eq 'listening' ? $self->{fallback} : 1 }
sub counts ($self) {
    my $s = grep { $_->{socket} } values %{ $self->{waiters} };
    return { waiters => scalar(keys %{ $self->{waiters} }) - $s, sockets => $s + 0, accounts => scalar(keys %{ $self->{per_account} }), wakeups => $self->{wakeups}, refused => $self->{refused} };
}

# a waiter: { device => the device row, wake => sub, socket => 1 for a WebSocket }; answers the waiter's handle, or
# (undef, status, words) past the node's or the account's cap
sub add ($self, %o) {
    my $acct = $o{device}{account_id};
    if (keys %{ $self->{waiters} } >= $self->{max_node}) { $self->{refused}++; return (undef, 503, 'this chat node holds as many live connections as it may: try again in a moment') }
    if (($self->{per_account}{$acct} // 0) >= $self->{max_account}) { $self->{refused}++; return (undef, 429, "this account holds $self->{max_account} live connections already: close one") }
    my $id = ++$self->{n};
    my $w = { id => $id, device_id => $o{device}{device_id}, account_id => $acct, wake => $o{wake}, socket => $o{socket} ? 1 : 0 };
    $self->{waiters}{$id} = $w;
    $self->{by_device}{ $w->{device_id} }{$id} = $w;
    $self->{per_account}{$acct}++;
    $self->start;
    $self->_tick;
    return ($w);
}
sub remove ($self, $w) {
    return unless $w && delete $self->{waiters}{ $w->{id} };
    delete $self->{by_device}{ $w->{device_id} }{ $w->{id} };
    delete $self->{by_device}{ $w->{device_id} } unless %{ $self->{by_device}{ $w->{device_id} } };
    delete $self->{per_account}{ $w->{account_id} } unless --$self->{per_account}{ $w->{account_id} } > 0;
    unless (%{ $self->{waiters} }) { $self->stop; if (my $t = delete $self->{tick}) { Mojo::IOLoop->remove($t->[0]) } }
    return 1;
}

# the fallback look: every waiter woken every fallback() seconds -- every `fallback` while listening (a lost notification
# costs that much at most), every second while the connection is down; rescheduled when the state changes
sub _tick ($self) {
    my $every = $self->fallback;
    return if $self->{tick} && $self->{tick}[1] == $every;
    Mojo::IOLoop->remove($self->{tick}[0]) if $self->{tick};
    return delete $self->{tick} unless %{ $self->{waiters} };
    my $id = Mojo::IOLoop->recurring($every => sub {
        for my $w (values %{ $self->{waiters} }) { eval { $w->{wake}->(); 1 } or ($self->{log} && $self->{log}->error('chat: a waiter failed: ' . ($@ =~ s/\s+$//r))) }
    });
    $self->{tick} = [ $id, $every ];
    return 1;
}

# the listening connection: made with the first waiter, dropped with the last (a daemon nobody waits on holds no extra connection)
sub start ($self) {
    return 1 if $self->{dbh} || $self->{retry};
    my $dbh = eval { my $h = $self->{connect}->(); $h->do('LISTEN ' . CHANNEL); $h };
    unless ($dbh) {
        my $e = ($@ // 'no connection') =~ s/\s+$//r;
        $self->_down("chat: the live connection to the database failed ($e): every waiter looks once a second until it is back");
        return 0;
    }
    my $fd = $dbh->{pg_socket};
    # a DUPLICATE of the connection's socket for the watcher (never '<&=': closing that handle would close the
    # database's own descriptor a second time after the disconnect -- by then perhaps a client's socket reusing the number)
    open(my $fh, '<&', $fd) or do { $self->_down("chat: cannot watch the database socket: $!"); return 0 };
    $self->{dbh} = $dbh;
    $self->{fh} = $fh;
    Mojo::IOLoop->singleton->reactor->io($fh => sub ($reactor, $writable) { $self->_readable })->watch($fh, 1, 0);
    $self->{state} = 'listening';
    $self->_tick;
    return 1;
}
sub stop ($self) {
    if (my $fh = delete $self->{fh}) { Mojo::IOLoop->singleton->reactor->remove($fh); close $fh }
    if (my $dbh = delete $self->{dbh}) { eval { $dbh->do('UNLISTEN *') }; eval { $dbh->disconnect } }
    if (my $t = delete $self->{retry}) { Mojo::IOLoop->remove($t) }
    $self->{state} = 'idle';
    return 1;
}
sub _down ($self, $why) {
    $self->{log}->warn($why) if $self->{log} && ($self->{state} // '') ne 'down';
    if (my $fh = delete $self->{fh}) { Mojo::IOLoop->singleton->reactor->remove($fh); close $fh }
    if (my $dbh = delete $self->{dbh}) { eval { $dbh->disconnect } }
    $self->{state} = 'down';
    $self->_tick;
    $self->{retry} //= Mojo::IOLoop->timer(RECONNECT, sub { delete $self->{retry}; $self->start if %{ $self->{waiters} } });
    return 0;
}

# the connection has something: every notification since, then the waiters of each conversation named
sub _readable ($self) {
    my $dbh = $self->{dbh} or return;
    my %groups;
    my $ok = eval {
        while (my $n = $dbh->pg_notifies) {
            my ($chan, undef, $payload) = @$n;
            next unless $chan eq CHANNEL && defined $payload && $payload =~ /^g\.([A-Za-z0-9_-]{11,86})\.(\d+)$/;
            $groups{$1} = $2;
        }
        1;
    };
    # a socket readable with nothing to read twice over means the connection went away
    if (!$ok || (!%groups && !$dbh->ping)) { return $self->_down('chat: the live connection to the database dropped: ' . (($@ // 'gone') =~ s/\s+$//r)) }
    $self->wake_group($_, $dbh) for sort keys %groups;
    return 1;
}

# wake the waiters whose device is (or was, up to its removal) a member of the conversation; a test calls it directly
sub wake_group ($self, $gid64, $dbh = $self->{dbh}) {
    return 0 unless %{ $self->{waiters} };
    my $gid = MIME::Base64::decode_base64url($gid64);
    my $devs = eval {
        my $sth = $dbh->prepare('SELECT device_id FROM chat.group_members WHERE group_id = ?');
        $sth->bind_param(1, $gid, { pg_type => 17 });      # bytea
        $sth->execute;
        [ map { $_->[0] } @{ $sth->fetchall_arrayref } ];
    };
    # the members could not be read: wake everyone (each looks for itself; nothing is lost but a query)
    my @ids = $devs ? grep { $self->{by_device}{$_} } @$devs : keys %{ $self->{by_device} };
    my $n = 0;
    for my $d (@ids) {
        for my $w (values %{ $self->{by_device}{$d} // {} }) { $n++; $self->{wakeups}++; eval { $w->{wake}->(); 1 } or ($self->{log} && $self->{log}->error('chat: a waiter failed: ' . ($@ =~ s/\s+$//r))) }
    }
    return $n;
}

1;
