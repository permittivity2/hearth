package Hearth::Contacts::Merges;
use v5.36;
use JSON::PP ();

# The SQL behind a person's "Merge all" runs that go to the background (schema/contacts/003_merges.sql; docs/contacts.md
# "Merge & fix"), shaped like Hearth::Contacts::Imports: the page adds a row with the plan, lists and reads an account's own
# rows and cancels one; the requests worker (Hearth::Contacts::request_merge, the kind contacts.merge) takes a queued row
# under a lease, saves its place and the results after every pair, writes the end; the minute's housekeeping
# (Hearth::Contacts::minutely) queues again a run whose worker stopped; `hearth contacts purge` drops finished rows.
#
#   my $s = Hearth::Contacts::Merges->new(dbh => $dbh);
#   $s->tables_ok
#   my $id = $s->add(account_id =>, email =>, tier =>, plan => [ { keep, drop, keep_name, drop_name, why } ]);
#   $s->set_request($id, $request_id);
#   my @rows = $s->list($account_id, limit => 20);   my $row = $s->get($id, $account_id);   my $row = $s->get_any($id);
#   my $row = $s->take($id, node => $host, lease => 120);       queued, or running with its lease out -> running, leased
#   $s->save($id, position =>, merged =>, skipped =>, results => [...], reasons => [...], lease => 120)    0: not running any more
#   $s->release($id);  $s->finish($id, ok => 1|0, error => 'why');  $s->cancel($id, $account_id);  $s->in_flight($account_id)
#   my @ids = $s->stalled(minutes => 2);  $s->requeued($id, $request_id);  $s->purge(days => 30)
#
# A row: { merge_id, account_id, email, request_id, tier, state, pairs_found, position, merged, skipped, plan, results,
# reasons (arrays), attempts, node, error, asked_at, started_at, touched_at, ended_at, lease_until (unix times) }. list()
# leaves the plan and the results out (they may be long): get() and get_any() carry them.

use constant MAX_ATTEMPTS => 5;
use constant BRIEF => q{merge_id, account_id, email, request_id, tier, state, pairs_found, position, merged, skipped, reasons::text AS reasons, attempts, node, error,
    extract(epoch FROM asked_at)::bigint AS asked_at, extract(epoch FROM started_at)::bigint AS started_at, extract(epoch FROM touched_at)::bigint AS touched_at,
    extract(epoch FROM ended_at)::bigint AS ended_at, extract(epoch FROM lease_until)::bigint AS lease_until};
use constant COLS => BRIEF . q{, plan::text AS plan, results::text AS results};

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { return $self->{dbh} }
sub _json { return JSON::PP->new->canonical(1)->utf8(0) }
sub _row ($r) {
    return undef unless $r;
    my %r = %$r;
    for my $k (qw(plan results reasons)) { next unless exists $r{$k}; my $v = defined $r{$k} ? eval { _json()->decode($r{$k}) } : undef; $r{$k} = ref $v eq 'ARRAY' ? $v : [] }
    $r{$_} = ($r{$_} // 0) + 0 for qw(pairs_found position merged skipped attempts);
    return \%r;
}
sub _id ($id) { return (defined $id && $id =~ /^\d+$/) ? $id + 0 : undef }

sub tables_ok ($self) { my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('contacts.merges') IS NOT NULL") }; return $ok ? 1 : 0 }

sub add ($self, %o) {
    die "a merge run belongs to an account\n" unless defined _id($o{account_id});
    die "a merge run names the account's address\n" unless defined $o{email} && length $o{email};
    die "a merge run is of the sure or the likely tier\n" unless ($o{tier} // '') =~ /^(?:sure|likely)$/;
    my $plan = $o{plan} // [];
    my ($id) = $self->{dbh}->selectrow_array('INSERT INTO contacts.merges (account_id, email, tier, pairs_found, plan, results, reasons) VALUES (?, ?, ?, ?, ?::jsonb, ?::jsonb, ?::jsonb) RETURNING merge_id',
        undef, $o{account_id} + 0, lc $o{email}, $o{tier}, scalar @$plan, _json()->encode($plan), '[]', '[]');
    return $id;
}
sub set_request ($self, $id, $request_id) { $self->{dbh}->do('UPDATE contacts.merges SET request_id = ? WHERE merge_id = ?', undef, $request_id, $id + 0); return 1 }

sub list ($self, $account_id, %o) {
    my $limit = ($o{limit} // 20) =~ /^\d+$/ ? $o{limit} // 20 : 20;
    $limit = 200 if $limit > 200;
    $limit = 1 if $limit < 1;
    return map { _row($_) } @{ $self->{dbh}->selectall_arrayref('SELECT ' . BRIEF . ' FROM contacts.merges WHERE account_id = ? ORDER BY merge_id DESC LIMIT ' . ($limit + 0), { Slice => {} }, $account_id + 0) // [] };
}
sub get ($self, $id, $account_id) {
    return undef unless defined _id($id) && defined _id($account_id);
    return _row($self->{dbh}->selectrow_hashref('SELECT ' . COLS . ' FROM contacts.merges WHERE merge_id = ? AND account_id = ?', undef, $id + 0, $account_id + 0));
}
sub get_any ($self, $id) {
    return undef unless defined _id($id);
    return _row($self->{dbh}->selectrow_hashref('SELECT ' . COLS . ' FROM contacts.merges WHERE merge_id = ?', undef, $id + 0));
}
sub in_flight ($self, $account_id) {
    my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM contacts.merges WHERE account_id = ? AND state IN ('queued', 'running')", undef, $account_id + 0);
    return ($n // 0) + 0;
}

# ---- the worker's side -------------------------------------------------------------------------------------------
sub take ($self, $id, %o) {
    my $lease = ($o{lease} // 120) + 0;
    return _row($self->{dbh}->selectrow_hashref("UPDATE contacts.merges SET state = 'running', node = ?, started_at = coalesce(started_at, now()), touched_at = now(),
        lease_until = now() + make_interval(secs => ?) WHERE merge_id = ? AND (state = 'queued' OR (state = 'running' AND (lease_until IS NULL OR lease_until < now())))
        RETURNING " . COLS, undef, $o{node}, $lease, $id + 0));
}
sub save ($self, $id, %o) {
    my (@set, @bind);
    for my $k (qw(position merged skipped)) { next unless defined $o{$k}; push @set, "$k = ?"; push @bind, $o{$k} + 0 }
    for my $k (qw(results reasons)) { next unless exists $o{$k}; push @set, "$k = ?::jsonb"; push @bind, _json()->encode($o{$k} // []) }
    push @set, 'touched_at = now()', 'lease_until = now() + make_interval(secs => ?)'; push @bind, ($o{lease} // 120) + 0;
    my $n = $self->{dbh}->do('UPDATE contacts.merges SET ' . join(', ', @set) . " WHERE merge_id = ? AND state = 'running'", undef, @bind, $id + 0);
    return $n && $n > 0 ? 1 : 0;
}
sub release ($self, $id) { my $n = $self->{dbh}->do("UPDATE contacts.merges SET lease_until = NULL, touched_at = now() WHERE merge_id = ? AND state = 'running'", undef, $id + 0); return $n && $n > 0 ? 1 : 0 }
sub finish ($self, $id, %o) {
    my $n = $self->{dbh}->do("UPDATE contacts.merges SET state = ?, error = ?, ended_at = now(), touched_at = now(), lease_until = NULL WHERE merge_id = ? AND state IN ('queued', 'running')",
        undef, ($o{ok} ? 'done' : 'failed'), ($o{ok} ? undef : ($o{error} // 'failed')), $id + 0);
    return $n && $n > 0 ? 1 : 0;
}
sub cancel ($self, $id, $account_id) {
    return 0 unless defined _id($id) && defined _id($account_id);
    my $n = $self->{dbh}->do("UPDATE contacts.merges SET state = 'cancelled', ended_at = now(), touched_at = now(), lease_until = NULL WHERE merge_id = ? AND account_id = ? AND state IN ('queued', 'running')", undef, $id + 0, $account_id + 0);
    return $n && $n > 0 ? 1 : 0;
}
# the runs to queue again: running with the lease run out for $minutes, or waiting with no queued request behind it; past
# MAX_ATTEMPTS a run fails, said why (Hearth::Contacts::Imports::stalled, the same rule)
sub stalled ($self, %o) {
    my $m = ($o{minutes} // 2) + 0;
    my $dbh = $self->{dbh};
    my $old = q{coalesce(i.touched_at, i.asked_at) < now() - make_interval(mins => ?) AND (i.lease_until IS NULL OR i.lease_until < now() - make_interval(mins => ?))};
    my $has_requests = eval { $dbh->selectrow_array("SELECT to_regclass('fleet.requests') IS NOT NULL") } ? 1 : 0;
    my $waiting = $has_requests ? q{ AND NOT EXISTS (SELECT 1 FROM fleet.requests r WHERE r.request_id = i.request_id AND r.state = 'queued')} : '';
    $dbh->do("UPDATE contacts.merges i SET state = 'failed', error = 'the merge stopped ' || attempts || ' times without finishing; the pairs merged so far stay merged', ended_at = now(), lease_until = NULL
              WHERE i.state IN ('queued', 'running') AND i.attempts >= ? AND $old$waiting", undef, MAX_ATTEMPTS, $m, $m);
    return map { $_->[0] + 0 } @{ $dbh->selectall_arrayref("SELECT i.merge_id FROM contacts.merges i WHERE i.state IN ('queued', 'running') AND $old$waiting ORDER BY i.merge_id FOR UPDATE OF i SKIP LOCKED", undef, $m, $m) // [] };
}
sub requeued ($self, $id, $request_id) {
    my $n = $self->{dbh}->do('UPDATE contacts.merges SET attempts = attempts + 1, request_id = ?, touched_at = now() WHERE merge_id = ?', undef, $request_id, $id + 0);
    return $n && $n > 0 ? 1 : 0;
}
sub purge ($self, %o) {
    my $days = ($o{days} // 30) + 0;
    my $n = $self->{dbh}->do("DELETE FROM contacts.merges WHERE state IN ('done', 'failed', 'cancelled') AND coalesce(ended_at, asked_at) < now() - make_interval(days => ?)", undef, $days);
    return $n && $n > 0 ? $n + 0 : 0;
}

1;
