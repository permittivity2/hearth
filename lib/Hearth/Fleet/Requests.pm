package Hearth::Fleet::Requests;
use v5.36;
use JSON::PP ();
use Hearth::DB::Client;
use Hearth::Util ();

# The admin requests and the features' facts in the realm's database (docs/fleet.md, "Admin requests and
# facts"; schema/fleet/002_requests.sql). One object per database handle, like Hearth::Fleet::Store: the
# login daemon's admin page adds and lists, `hearth fleet requests run` (the worker every node with a
# database block runs each minute) claims, finishes, expires and purges, and writes the facts.
#
#   my $rq = Hearth::Fleet::Requests->new(dbh => $dbh);     # or ->for_config($cfg): undef without a database block
#   $rq->table_ok;                                            # fleet.requests exists (hearth apply migrates it; hearth db migrate fleet)
#   my $id  = $rq->add(kind => 'certificates.renew', args => { bundle => 'suite', force => 1 }, target => undef, asked_by => 'ann@example.com');
#   my @rows = $rq->list(limit => 50, state => undef | 'queued' | ..., kind => undef | 'certificates.renew');     # newest first
#   my $row = $rq->get($id);
#   my $row = $rq->claim(node => $hostname, kinds => [ ... ]);    # the oldest queued row of those kinds whose target is NULL or this node,
#                                                                  #  made running in the same statement (FOR UPDATE SKIP LOCKED); undef when none
#   $rq->finish($id, ok => 1 | 0, result => "the lines");          # done | failed
#   $rq->cancel($id);                                              # a queued row only -> cancelled; 1 when it was
#   $rq->expire(minutes => 60);                                    # queued longer than that -> failed, "no node took it within an hour"
#   $rq->purge(days => 30);                                        # done/failed/cancelled rows older than that go
#   $rq->set_facts(feature => 'certificates', node => $hostname, facts => {...});
#   my @f = $rq->facts(feature => 'certificates' | undef);         # [ { feature, node, facts (hashref), at } ], by node then feature
#   $rq->drop_facts(node => $hostname, keep => [ 'node', 'certificates', ... ]);    # a feature no longer enabled here: its row goes
#   $rq->in_flight;                                                # queued + running
#
# A row: { request_id, kind, args (a hashref), target, asked_by, asked_at, state, node, started_at, ended_at,
# result } -- every time a unix time (seconds), as the other stores give them. args and facts are jsonb in the
# table and encoded/decoded here with JSON::PP, canonical.

use constant KIND_RE => qr/^[a-z][a-z0-9-]*\.[a-z][a-z0-9-]*$/;      # <feature>.<verb-ish>
use constant STATES  => qw(queued running done failed cancelled);
use constant COLS    => q{request_id, kind, args::text AS args, target, asked_by, extract(epoch FROM asked_at)::bigint AS asked_at, state, node,
    extract(epoch FROM started_at)::bigint AS started_at, extract(epoch FROM ended_at)::bigint AS ended_at, result};

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }

# a store on a fresh connection from the config's database block, or undef where there is none (an edge, the
# backup server). A database that cannot be reached dies as Hearth::DB::Client does (one line, never the password).
sub for_config ($class, $cfg) {
    return undef unless ref $cfg eq 'HASH' && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    return $class->new(dbh => Hearth::DB::Client->connect($cfg));
}

sub table_ok ($self) { my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('fleet.requests') IS NOT NULL") }; return $ok ? 1 : 0 }

sub _json ($data) { return JSON::PP->new->canonical->encode($data) }
sub _row ($r) {
    return undef unless $r;
    my %r = %$r;
    $r{args} = eval { JSON::PP->new->decode($r{args} // '{}') };
    $r{args} = {} unless ref $r{args} eq 'HASH';
    return \%r;
}

# ---- the queue --------------------------------------------------------------------------------------

sub add ($self, %o) {
    my $kind = $o{kind} // '';
    die "a request kind is '<feature>.<verb>' (certificates.renew, backup.run); got '$kind'\n" unless $kind =~ KIND_RE;
    my $args = $o{args} // {};
    die "a request's args are a hash\n" unless ref $args eq 'HASH';
    my $by = $o{asked_by} // '';
    die "a request says who asked (an email, or cli)\n" unless length $by;
    my $target = defined $o{target} && length $o{target} ? $o{target} : undef;
    my ($id) = $self->{dbh}->selectrow_array('INSERT INTO fleet.requests (kind, args, target, asked_by) VALUES (?, ?::jsonb, ?, ?) RETURNING request_id', undef, $kind, _json($args), $target, $by);
    return $id;
}

sub list ($self, %o) {
    my (@where, @bind);
    if (defined $o{state}) { push @where, 'state = ?'; push @bind, $o{state} }
    if (defined $o{kind})  { push @where, 'kind = ?';  push @bind, $o{kind} }
    my $limit = ($o{limit} // 50) =~ /^\d+$/ ? $o{limit} // 50 : 50;
    my $sql = 'SELECT ' . COLS . ' FROM fleet.requests' . (@where ? ' WHERE ' . join(' AND ', @where) : '') . ' ORDER BY request_id DESC LIMIT ' . ($limit + 0);
    return map { _row($_) } @{ $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, @bind) // [] };
}

sub get ($self, $id) { return _row($self->{dbh}->selectrow_hashref('SELECT ' . COLS . ' FROM fleet.requests WHERE request_id = ?', undef, $id)) }

# The claim: the oldest queued row of the kinds this node serves, with no target or this node as its target, made
# running by this node in ONE statement -- the subselect locks the row it picks and skips any row another node's
# statement holds at that moment (FOR UPDATE SKIP LOCKED), so the three nodes of a pool, all running the worker in
# the same minute, never take the same request. The kinds travel as a text array literal (a quoted element each).
sub claim ($self, %o) {
    my @kinds = @{ $o{kinds} // [] };
    return undef unless @kinds && defined $o{node} && length $o{node};
    my $arr = '{' . join(',', map { '"' . (s/(["\\])/\\$1/gr) . '"' } @kinds) . '}';
    return _row($self->{dbh}->selectrow_hashref(<<'SQL', undef, $o{node}, $arr, $o{node}));
UPDATE fleet.requests SET state = 'running', node = ?, started_at = now()
 WHERE request_id = (SELECT request_id FROM fleet.requests
                      WHERE state = 'queued' AND kind = ANY(?::text[]) AND (target IS NULL OR target = ?)
                      ORDER BY asked_at, request_id LIMIT 1
                      FOR UPDATE SKIP LOCKED)
RETURNING request_id, kind, args::text AS args, target, asked_by, extract(epoch FROM asked_at)::bigint AS asked_at, state, node,
    extract(epoch FROM started_at)::bigint AS started_at, extract(epoch FROM ended_at)::bigint AS ended_at, result
SQL
}

# a sealed secret a request carried (a registrar key: sealed_key, key_ref) is for the node that serves it only: a row that
# ends -- done, failed, cancelled, expired -- keeps none of it (the review of 2026-12-30, F4)
use constant SCRUB => q{args = args - 'sealed_key' - 'key_ref'};
sub finish ($self, $id, %o) {
    my $n = $self->{dbh}->do("UPDATE fleet.requests SET state = ?, ended_at = now(), result = ?, " . SCRUB . " WHERE request_id = ? AND state = 'running'", undef, ($o{ok} ? 'done' : 'failed'), $o{result}, $id);
    return $n && $n > 0 ? 1 : 0;
}

sub cancel ($self, $id) {
    my $n = $self->{dbh}->do("UPDATE fleet.requests SET state = 'cancelled', ended_at = now(), " . SCRUB . " WHERE request_id = ? AND state = 'queued'", undef, $id);
    return $n && $n > 0 ? 1 : 0;
}

# a request nobody took: no node serves its kind (or the one it targets is away) -- failed, with the reason, so the
# page does not show it queued for ever; returns how many
sub expire ($self, %o) {
    my $m = $o{minutes} // 60;
    my $words = $m == 60 ? 'an hour' : $m % 60 == 0 ? ($m / 60) . ' hours' : "$m minutes";
    my $n = $self->{dbh}->do("UPDATE fleet.requests SET state = 'failed', ended_at = now(), result = ?, " . SCRUB . " WHERE state = 'queued' AND asked_at < now() - make_interval(mins => ?)", undef, "no node took it within $words", $m + 0);
    # and any row that ended before this release with a sealed secret still in it
    $self->{dbh}->do("UPDATE fleet.requests SET " . SCRUB . " WHERE state IN ('done', 'failed', 'cancelled') AND ((args -> 'sealed_key') IS NOT NULL OR (args -> 'key_ref') IS NOT NULL)");
    return $n && $n > 0 ? $n + 0 : 0;
}

sub purge ($self, %o) {
    my $days = $o{days} // 30;
    my $n = $self->{dbh}->do("DELETE FROM fleet.requests WHERE state IN ('done', 'failed', 'cancelled') AND coalesce(ended_at, asked_at) < now() - make_interval(days => ?)", undef, $days + 0);
    return $n && $n > 0 ? $n + 0 : 0;
}

# A purge-account request names an address: it is carried out only when that address is no live account any more -- the
# row gone or its status deleted (the delete walk sets that before it queues the purges). The worker asks this right
# before it runs one, as root, so a row nobody should have queued (a live account, or one made again under the same
# address since the delete) removes nothing. undef: no live account (go ahead); else the status that stands in the way,
# or 'unknown' with the reason when the table cannot be read (refused then too).
sub live_account ($self, $email) {
    return 'unknown (no address given)' unless defined $email && !ref $email && length $email;
    my ($st) = eval { $self->{dbh}->selectrow_array("SELECT status FROM identity.accounts WHERE lower(email) = lower(?) AND status <> 'deleted' LIMIT 1", undef, $email) };
    return 'unknown (the accounts table could not be read: ' . Hearth::Util::errmsg($@) . ')' if $@;
    return $st;
}

sub in_flight ($self) { my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM fleet.requests WHERE state IN ('queued', 'running')"); return $n + 0 }

# ---- the facts --------------------------------------------------------------------------------------

sub set_facts ($self, %o) {
    die "facts are a hash\n" unless ref $o{facts} eq 'HASH';
    $self->{dbh}->do(<<'SQL', undef, $o{feature}, $o{node}, _json($o{facts}));
INSERT INTO fleet.facts (feature, node, facts, at) VALUES (?, ?, ?::jsonb, now())
ON CONFLICT (feature, node) DO UPDATE SET facts = EXCLUDED.facts, at = now()
SQL
    return 1;
}

sub facts ($self, %o) {
    my $sql = 'SELECT feature, node, facts::text AS facts, extract(epoch FROM at)::bigint AS at FROM fleet.facts' . (defined $o{feature} ? ' WHERE feature = ?' : '') . ' ORDER BY node, feature';
    my @rows = @{ $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, (defined $o{feature} ? ($o{feature}) : ())) // [] };
    for my $r (@rows) { my $f = eval { JSON::PP->new->decode($r->{facts} // '{}') }; $r->{facts} = ref $f eq 'HASH' ? $f : {} }
    return @rows;
}

# the rows of this node for features not in `keep` (a feature disabled since): gone, so the page shows nothing stale
sub drop_facts ($self, %o) {
    my @keep = @{ $o{keep} // [] };
    my $arr = '{' . join(',', map { '"' . (s/(["\\])/\\$1/gr) . '"' } @keep) . '}';
    my $n = $self->{dbh}->do('DELETE FROM fleet.facts WHERE node = ? AND NOT (feature = ANY(?::text[]))', undef, $o{node}, $arr);
    return $n && $n > 0 ? $n + 0 : 0;
}

1;
