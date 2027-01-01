package Hearth::Chat;
use v5.36;
use parent 'Hearth::Daemon';
use Hearth::DB::Client;
use Hearth::DB::Schema;
use Hearth::Chat::Store ();
use Hearth::Util qw(bool);
use HTTP::Tiny ();
use JSON::PP ();
use Time::HiRes ();

# Feature module `chat`: chat.<base_domain>, behind the login, in the realm's look (the shared header with the app
# launcher and the account menu); the launcher shows a Chat tile wherever the feature runs in the realm
# (Hearth::Theme::sites). The daemon (Hearth::Chat::App behind /usr/bin/hearth-chat) serves the placeholder page
# ("Coming end of Q1 2027 or before") and, where `preview: true`, the end-to-end encrypted chat's relay: a JSON family
# that stores and hands out bytes it cannot read (schema chat, Hearth::Chat::Store; docs/chat.md). The schema is
# applied before the daemon first starts and again on every apply, as the notes' is. The daemon's status and url, the
# site, its DNS name and its certificate name come from Hearth::Daemon and the web feature, as every app's do.
#
#   features:
#     chat:
#       enabled: true
#       listen: http://127.0.0.1:8089   # where the daemon listens (loopback; nginx proxies to it)
#       balance: hash                   # how the edges share chat.<bd> over the chat nodes (default hash: sticky per client address)
#       preview: false                  # true: the relay answers (stage M0 of the chat plan: sandboxes only)
#       epoch_lag: 5                    # how many epochs back a message may be made and still be accepted
#       max_body_kb: 1024               # the largest commit or Welcome the relay stores
#       max_message_kb: 256             # the largest application message (the core's padded envelope of a 64 KiB text fits)
#       max_undelivered_mb: 64          # bytes of one account's posts kept for devices that have not fetched them; past it 429
#       retention_days: 30              # a post every device has not acked is deleted after this many days (DECIDE 8)
#       attachment_days: 45             # an attachment's ciphertext (stage M3) after this many
#       max_members: 50                 # people in one conversation
#       limits: { conversations_per_day: 50, messages_per_minute: 120, lookups_per_hour: 200, reports_per_day: 20,   # per account; 0 = none
#                 claims_per_person_hour: 6, claims_per_person_day: 20, identity_replacements_per_hour: 1 }
#       max_connections: 2000           # live connections (long polls + WebSockets) one chat daemon holds
#       max_connections_per_account: 30
#       notify: true                    # a content-free `chat` notification to the other accounts' devices on a post
#       web_dir: /usr/share/hearth/chat-web   # the web client's files and their manifest (Hearth::Chat::Web)
#       max_schema_mb: 2048             # the doctor notes a chat schema past 70 % of this and calls one past 90 % a problem
#
#   hearth chat status | url | prune
#
# The minute's housekeeping (minutely, run by `hearth fleet requests run` on every node with the feature; one node of
# the pool does it a minute, under an advisory lock): the clean-up of Hearth::Chat::Store::prune -- posts every member
# device has acked, posts and Welcomes past retention_days, the rate counters' old windows, attachments past their day,
# and what deleted accounts leave behind (conversations nobody is in any more, used key packages, reports naming nobody).

sub init ($self, %o) { $self->SUPER::init(%o); $self->{connect} = $o{connect}; $self->{migrate} = $o{migrate} }
sub default_port ($self) { return 8089 }
sub site_auth    ($self) { return 1 }
# the edges keep one client address on one chat node (docs/edge.md "Balance"): a client's long connections and its
# relay reads land where its last ones did, and a node leaving the pool moves only its own clients
sub default_balance ($self) { return 'hash' }
# the live connection (docs/chat.md "The live connection") is a WebSocket: nginx carries the upgrade on /api/live, with a read
# timeout well past the daemon's 25-second heartbeat
# the daemon sets the site's safety headers on every answer (Hearth::Chat::Web::safety_headers): nginx adds none of its own
# there and says the same ones on the answers it makes itself (the sign-in redirect), so each answer carries one of each
sub http_sites ($self) {
    require Hearth::Chat::Web;
    my $bd = $self->config->load->{base_domain} // 'localhost';
    return map { { %$_, websocket => ['/api/live'], daemon_headers => Hearth::Chat::Web::safety_headers($bd) } } $self->SUPER::http_sites;
}

sub dbh ($self) {
    return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load);
}

# the schema: before the daemon first starts (prepare), and again on every apply (reconcile)
sub migrate ($self) {
    return $self->{migrate}->($self) if $self->{migrate};
    my $schema = Hearth::DB::Schema->new(dbh => $self->dbh, cfg => $self->config->load);
    if ($self->dry_run) {
        my @p = $schema->pending('chat');
        return @p ? ('would migrate chat to ' . sprintf('%03d', $p[-1]{version})) : ();
    }
    $schema->ensure;
    my @d = $schema->apply('chat');
    return @d ? ('migrated chat to ' . sprintf('%03d', $d[-1]{version})) : ();
}
sub prepare ($self) {
    my @changed = $self->SUPER::prepare;
    my @m = eval { $self->migrate };       # no database yet: reconcile tries again, after the units
    $self->{migrated} = 1 unless $@;
    push @changed, @m;
    return @changed;
}
sub reconcile ($self) { return ((delete $self->{migrated} ? () : $self->migrate), $self->SUPER::reconcile) }

use constant NUMBERS => qw(epoch_lag max_body_kb max_message_kb max_undelivered_mb retention_days attachment_days max_members max_connections max_connections_per_account wake_fallback_seconds max_schema_mb);
use constant SLOW_DB_MS => 500;       # the doctor's note: one round trip to the realm's database slower than this
sub check ($self) {
    my $r = $self->SUPER::check;
    my $f = $self->fcfg;
    push @{ $r->{problems} }, "$_ must be a whole number" for grep { defined $f->{$_} && $f->{$_} !~ /^\d+$/ } NUMBERS;
    push @{ $r->{problems} }, 'preview must be true or false' if defined $f->{preview} && "$f->{preview}" !~ /^(?:true|false|yes|no|on|off|1|0)$/i;
    if (defined $f->{limits}) {
        if (ref $f->{limits} ne 'HASH') { push @{ $r->{problems} }, 'limits is a map: ' . join(', ', sort keys %{ +Hearth::Chat::Store::LIMITS }) }
        else {
            my %ok = map { $_ => 1 } keys %{ +Hearth::Chat::Store::LIMITS };
            push @{ $r->{problems} }, "limits.$_ is no limit (" . join(', ', sort keys %ok) . ')' for grep { !$ok{$_} } sort keys %{ $f->{limits} };
            push @{ $r->{problems} }, "limits.$_ must be a whole number" for grep { $ok{$_} && ($f->{limits}{$_} // '') !~ /^\d+$/ } sort keys %{ $f->{limits} };
        }
    }
    return $r unless bool($f->{preview});
    push @{ $r->{notes} }, 'preview is on: the chat relay answers here (a preview of the chat plan; see docs/chat.md)';
    # the relay's own health: its LISTEN connection (live wake-ups), the database's round trip, what waits undelivered, sizes
    my $h = $self->{http} ? $self->{http}->($self->listen =~ s{/+$}{}r . '/healthz') : HTTP::Tiny->new(timeout => 3)->get($self->listen =~ s{/+$}{}r . '/healthz');
    my $j = ($h->{content} // '') =~ /^\s*\{/ ? (eval { JSON::PP->new->decode($h->{content}) } // {}) : {};
    push @{ $r->{problems} }, 'the chat daemon\'s live connection to the database is down: live wake-ups fall back to looking once a second (it reconnects by itself; hearth apply restarts it)'
        if ($j->{live} // '') eq 'down';
    my $st = eval {
        my $dbh = $self->dbh;
        my $t0 = Time::HiRes::time();
        $dbh->selectrow_array('SELECT 1');
        my $ms = int((Time::HiRes::time() - $t0) * 1000);
        push @{ $r->{notes} }, "the realm's database answered in $ms ms (more than " . SLOW_DB_MS . ' ms): chat posts and wake-ups wait on it' if $ms > SLOW_DB_MS;
        require Hearth::Chat::Store;
        my $s = Hearth::Chat::Store->new(dbh => $dbh);
        $s->m1 ? $s->stats : undef;
    };
    if ($@) { push @{ $r->{problems} }, 'the chat schema could not be read: ' . Hearth::Util::errmsg($@); return $r }
    return $r unless $st;
    my $days = defined $f->{retention_days} && $f->{retention_days} =~ /^\d+$/ ? $f->{retention_days} : 30;
    my $age = $st->{oldest_undelivered_seconds} // 0;
    # older than retention + a day: the minute's clean-up is not running (it deletes those); a week: someone's device is away
    if ($age > ($days + 1) * 86400) { push @{ $r->{problems} }, sprintf('the oldest stored chat post is %d days old, past the retention of %d days: the minute\'s clean-up is not running (hearth fleet requests run)', $age / 86400, $days) }
    elsif ($age > 7 * 86400) { push @{ $r->{notes} }, sprintf('the oldest undelivered chat post is %d days old (%d posts wait for a device that has not come back; they go after %d days)', $age / 86400, $st->{undelivered}, $days) }
    # the schema's size against max_schema_mb: a problem from 90 % (one account's posts can fill the realm's shared database;
    # features.chat.max_undelivered_mb caps each account), a note from 70 %
    my $mb = defined $f->{max_schema_mb} && $f->{max_schema_mb} =~ /^\d+$/ ? $f->{max_schema_mb} : 2048;
    if ($mb && $st->{table_bytes} >= $mb * 1048576 * 0.9) {
        push @{ $r->{problems} }, sprintf('the chat schema takes %d MB, %d %% of max_schema_mb %d: raise it, or find who stores so much (hearth-cli admin chat status; features.chat.max_undelivered_mb caps one account)', $st->{table_bytes} / 1048576, 100 * $st->{table_bytes} / ($mb * 1048576), $mb);
    }
    elsif ($mb && $st->{table_bytes} >= $mb * 1048576 * 0.7) {
        push @{ $r->{notes} }, sprintf('the chat schema takes %d MB, %d %% of max_schema_mb %d', $st->{table_bytes} / 1048576, 100 * $st->{table_bytes} / ($mb * 1048576), $mb);
    }
    push @{ $r->{notes} }, "$st->{open_reports} chat abuse report" . ($st->{open_reports} == 1 ? '' : 's') . ' wait for an administrator (admin-chat-reports)' if $st->{open_reports};
    return $r;
}

# the minute's housekeeping (Hearth::Fleet::requests_run): one node of the pool a minute (an advisory lock the others
# skip), the clean-up of the chat schema. Lines for the journal; nothing when there was nothing to do.
sub minutely ($self) {
    my $f = $self->fcfg;
    return () unless bool($f->{preview});
    my $dbh = $self->dbh;
    my ($got) = $dbh->selectrow_array(q{SELECT pg_try_advisory_lock(hashtext('hearth.chat.prune'))});
    return () unless $got;
    my $p = eval { $self->prune };
    my $e = $@;
    $dbh->selectrow_array(q{SELECT pg_advisory_unlock(hashtext('hearth.chat.prune'))});
    die $e if $e;
    my $n = 0; $n += $_ // 0 for @{$p}{qw(acked old welcomes attachments groups key_packages reports)};
    return () unless $n;
    my $pl = sub ($k, $one, $many = "${one}s") { my $v = $p->{$k} // 0; "$v " . ($v == 1 ? $one : $many) };
    return (sprintf('deleted %s every device had, %d past retention, %s, %s, %s nobody is in any more, %s, %s that name%s no account any more',
                    $pl->('acked', 'chat post'), $p->{old}, $pl->('welcomes', 'old Welcome'), $pl->('attachments', 'attachment'),
                    $pl->('groups', 'conversation'), $pl->('key_packages', 'used key package'), $pl->('reports', 'report'), (($p->{reports} // 0) == 1 ? 's' : '')));
}
sub prune ($self) {
    require Hearth::Chat::Store;
    my $f = $self->fcfg;
    my $num = sub ($k, $d) { defined $f->{$k} && $f->{$k} =~ /^\d+$/ ? $f->{$k} : $d };
    # attachment_gone: stage M3 deletes the blob through the drive daemon here; until then there are none to delete
    return Hearth::Chat::Store->new(dbh => $self->dbh)->prune(retention_days => $num->('retention_days', 30), attachment_days => $num->('attachment_days', 45),
                                                              attachment_gone => sub ($row) { $self->{attachment_gone} ? $self->{attachment_gone}->($row) : () });
}

sub verbs ($self) {
    return ($self->SUPER::verbs,
            { name => 'prune', summary => 'the clean-up of the chat schema now (the minute\'s job does it): acked posts, posts past retention, old Welcomes, conversations nobody is in any more', code => 'cmd_prune', root => 1 },
            { name => 'reset-status', summary => 'the chat reset epoch: when chat was last reset (the alpha\'s setups were dumped at the 0.147.0 upgrade) and how many accounts had chat data then (read-only)', code => 'cmd_reset_status', root => 1 });
}

# hearth chat prune: the minute's clean-up by hand (counts only)
sub cmd_prune ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth chat prune [--json]\n" if @args;
    if ($self->dry_run) { $self->say('chat: would delete the posts every device has acked and the ones past retention'); return 0 }
    my $p = $self->prune;
    if ($self->opt('json')) { $self->json($p); return 0 }
    $self->say(sprintf('chat: deleted %d acked post(s), %d past retention, %d Welcome(s), %d rate window(s), %d attachment(s), %d conversation(s) nobody is in any more, %d used key package(s), %d report(s) that name no account any more',
                       map { $_ // 0 } @{$p}{qw(acked old welcomes rate attachments groups key_packages reports)}));
    return 0;
}

# hearth chat reset-status: read-only -- the reset epoch, when it was made, what was dumped (counts from the migration)
sub cmd_reset_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth chat reset-status [--json]\n" if @args;
    require Hearth::Chat::Store;
    my $r = Hearth::Chat::Store->new(dbh => $self->dbh)->reset_info;
    if ($self->opt('json')) { $self->json($r ? { reset_epoch => $r->{epoch} + 0, at => $r->{at}, accounts => $r->{accounts} + 0, devices => $r->{devices} + 0, conversations => $r->{groups} + 0, note => $r->{note} } : { reset_epoch => 0 }); return 0 }
    unless ($r) { $self->say('chat: no reset recorded (schema chat/004 is not applied here yet)'); return 0 }
    $self->say(sprintf('chat: reset epoch %d, made %s: %d account(s) had chat set up (%d device(s), %d conversation(s)); all of it was removed, people set chat up again on their devices', $r->{epoch}, $r->{at}, $r->{accounts}, $r->{devices}, $r->{groups}));
    return 0;
}

# forget: nothing on disk; the ciphertext and the routing are the database's
sub data ($self) { return ({ what => 'the chat relay\'s ciphertext and routing (schema chat)', db => 1 }) }

1;
