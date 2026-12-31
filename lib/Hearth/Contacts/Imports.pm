package Hearth::Contacts::Imports;
use v5.36;
use JSON::PP ();

# The SQL behind a person's contact imports (schema/contacts/002_imports.sql; docs/contacts.md "Importing"). One object
# per database handle, like Hearth::Calendar::Imports: the contacts page adds a row (with the upload's bytes when the
# import is queued), lists and reads an account's own rows and cancels one; the requests worker (Hearth::Contacts::
# request_import, the kind contacts.import) takes a queued row under a lease, keeps its place and counts as it goes,
# writes the end and drops the bytes; the minute's housekeeping (Hearth::Contacts::minutely) finds an import whose
# worker stopped (its lease ran out) and queues it again; `hearth contacts purge` drops finished rows after their days.
#
#   my $s = Hearth::Contacts::Imports->new(dbh => $dbh);
#   $s->tables_ok                                                  the schema is migrated
#   my $id = $s->add(account_id =>, email =>, file_name =>, size =>, kind =>, cards_found =>, with_email =>, with_phone =>,
#                    book => $slug | undef, bytes => $bytes | undef);
#   $s->set_request($id, $request_id)                              the fleet.requests row that carries it now
#   my @rows = $s->list($account_id, limit => 20);                 the account's, newest first
#   my $row = $s->get($id, $account_id);                           one of the account's, or undef (another account's rows do not exist to it)
#   my $row = $s->get_any($id);                                    the worker's view, any account
#   my $bytes = $s->bytes($id);                                    the upload (undef once dropped)
#   my $row = $s->take($id, node => $host, lease => 120);          the worker takes it: queued, or running with its lease run out -> running, leased
#   $s->save($id, position =>, added =>, skipped =>, failed =>, errors => [...], failed_cards => $text, book =>, book_name =>, lease => 120)
#                                                                  the place and the counts; 0 when the row is no longer running (cancelled)
#   $s->release($id)                                               the batch ends, the import goes on: the lease is let go
#   $s->finish($id, ok => 1|0, error => 'why')                     done or failed; the bytes go
#   $s->cancel($id, $account_id)                                   queued or running -> cancelled, the bytes go; 1 when it was
#   $s->in_flight($account_id)                                     queued + running rows of the account
#   my @ids = $s->stalled(minutes => 2)                            running with the lease out for that long, or waiting with no queued request: to queue again
#   $s->requeued($id, $request_id)                                 queued again (counted in attempts)
#   $s->purge(days => 30)                                          done/failed/cancelled rows older than that go; returns how many
#
# A row: { import_id, account_id, email, request_id, file_name, size, kind, cards_found, with_email, with_phone, book,
# book_name, state, position, added, skipped, updated, failed, errors (an array), attempts, node, error, asked_at,
# started_at, touched_at, ended_at, lease_until (unix times), has_bytes, has_failed_cards }.

use constant STATES => qw(queued running done failed cancelled);
use constant MAX_ATTEMPTS => 5;
use constant COLS => q{import_id, account_id, email, request_id, file_name, size, kind, cards_found, with_email, with_phone, book, book_name, state,
    position, added, skipped, updated, failed, errors::text AS errors, attempts, node, error,
    extract(epoch FROM asked_at)::bigint AS asked_at, extract(epoch FROM started_at)::bigint AS started_at, extract(epoch FROM touched_at)::bigint AS touched_at,
    extract(epoch FROM ended_at)::bigint AS ended_at, extract(epoch FROM lease_until)::bigint AS lease_until, (bytes IS NOT NULL) AS has_bytes, (failed_cards IS NOT NULL) AS has_failed_cards};

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { return $self->{dbh} }
sub _json { return JSON::PP->new->canonical(1)->utf8(0) }
sub _row ($r) {
    return undef unless $r;
    my %r = %$r;
    my $e = defined $r{errors} ? eval { _json()->decode($r{errors}) } : undef;
    $r{errors} = ref $e eq 'ARRAY' ? $e : [];
    $r{$_} = $r{$_} ? 1 : 0 for qw(has_bytes has_failed_cards);
    $r{$_} = ($r{$_} // 0) + 0 for qw(position added skipped updated failed cards_found with_email with_phone attempts size);
    return \%r;
}
sub _id ($id) { return (defined $id && $id =~ /^\d+$/) ? $id + 0 : undef }

sub tables_ok ($self) { my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('contacts.imports') IS NOT NULL") }; return $ok ? 1 : 0 }

sub add ($self, %o) {
    die "an import belongs to an account\n" unless defined _id($o{account_id});
    die "an import names the account's address\n" unless defined $o{email} && length $o{email};
    my $sth = $self->{dbh}->prepare('INSERT INTO contacts.imports (account_id, email, file_name, size, kind, cards_found, with_email, with_phone, book, bytes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING import_id');
    $sth->bind_param(1, $o{account_id} + 0);
    $sth->bind_param(2, lc $o{email});
    $sth->bind_param(3, $o{file_name} // 'contacts.vcf');
    $sth->bind_param(4, ($o{size} // length($o{bytes} // '')) + 0);
    $sth->bind_param(5, ($o{kind} // 'vcard') eq 'csv' ? 'csv' : 'vcard');
    $sth->bind_param($_->[0], ($o{ $_->[1] } // 0) + 0) for [ 6, 'cards_found' ], [ 7, 'with_email' ], [ 8, 'with_phone' ];
    $sth->bind_param(9, (defined $o{book} && length $o{book}) ? $o{book} : undef);
    if (defined $o{bytes}) { require DBD::Pg; $sth->bind_param(10, $o{bytes}, { pg_type => DBD::Pg::PG_BYTEA() }) } else { $sth->bind_param(10, undef) }
    $sth->execute;
    my ($id) = $sth->fetchrow_array;
    return $id;
}
sub set_request ($self, $id, $request_id) { $self->{dbh}->do('UPDATE contacts.imports SET request_id = ? WHERE import_id = ?', undef, $request_id, $id + 0); return 1 }

sub list ($self, $account_id, %o) {
    my $limit = ($o{limit} // 20) =~ /^\d+$/ ? $o{limit} // 20 : 20;
    $limit = 200 if $limit > 200;
    $limit = 1 if $limit < 1;
    return map { _row($_) } @{ $self->{dbh}->selectall_arrayref('SELECT ' . COLS . ' FROM contacts.imports WHERE account_id = ? ORDER BY import_id DESC LIMIT ' . ($limit + 0), { Slice => {} }, $account_id + 0) // [] };
}
sub get ($self, $id, $account_id) {
    return undef unless defined _id($id) && defined _id($account_id);
    return _row($self->{dbh}->selectrow_hashref('SELECT ' . COLS . ' FROM contacts.imports WHERE import_id = ? AND account_id = ?', undef, $id + 0, $account_id + 0));
}
sub get_any ($self, $id) {
    return undef unless defined _id($id);
    return _row($self->{dbh}->selectrow_hashref('SELECT ' . COLS . ' FROM contacts.imports WHERE import_id = ?', undef, $id + 0));
}
sub bytes ($self, $id) { my ($b) = $self->{dbh}->selectrow_array('SELECT bytes FROM contacts.imports WHERE import_id = ?', undef, $id + 0); return $b }
sub failed_cards ($self, $id, $account_id) {
    my ($t) = $self->{dbh}->selectrow_array('SELECT failed_cards FROM contacts.imports WHERE import_id = ? AND account_id = ?', undef, $id + 0, $account_id + 0);
    return $t;
}
sub in_flight ($self, $account_id) {
    my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM contacts.imports WHERE account_id = ? AND state IN ('queued', 'running')", undef, $account_id + 0);
    return ($n // 0) + 0;
}

# ---- the worker's side -------------------------------------------------------------------------------------------
# take: one statement, so two workers never hold the same import -- a queued row, or a running one whose worker's lease
# ran out (it stopped: a restart, a crash); its place and counts stay as they were saved
sub take ($self, $id, %o) {
    my $lease = ($o{lease} // 120) + 0;
    return _row($self->{dbh}->selectrow_hashref("UPDATE contacts.imports SET state = 'running', node = ?, started_at = coalesce(started_at, now()), touched_at = now(),
        lease_until = now() + make_interval(secs => ?) WHERE import_id = ? AND (state = 'queued' OR (state = 'running' AND (lease_until IS NULL OR lease_until < now())))
        RETURNING " . COLS, undef, $o{node}, $lease, $id + 0));
}
sub save ($self, $id, %o) {
    my (@set, @bind);
    for my $k (qw(position added skipped failed)) { next unless defined $o{$k}; push @set, "$k = ?"; push @bind, $o{$k} + 0 }
    if (exists $o{errors}) { push @set, 'errors = ?::jsonb'; push @bind, _json()->encode($o{errors} // []) }
    if (exists $o{failed_cards}) { push @set, 'failed_cards = ?'; push @bind, $o{failed_cards} }
    if (defined $o{book_name}) { push @set, 'book_name = ?'; push @bind, $o{book_name} }
    if (defined $o{book}) { push @set, 'book = ?'; push @bind, $o{book} }
    push @set, 'touched_at = now()', 'lease_until = now() + make_interval(secs => ?)'; push @bind, ($o{lease} // 120) + 0;
    my $n = $self->{dbh}->do('UPDATE contacts.imports SET ' . join(', ', @set) . " WHERE import_id = ? AND state = 'running'", undef, @bind, $id + 0);
    return $n && $n > 0 ? 1 : 0;
}
sub release ($self, $id) { my $n = $self->{dbh}->do("UPDATE contacts.imports SET lease_until = NULL, touched_at = now() WHERE import_id = ? AND state = 'running'", undef, $id + 0); return $n && $n > 0 ? 1 : 0 }
sub finish ($self, $id, %o) {
    my $n = $self->{dbh}->do("UPDATE contacts.imports SET state = ?, error = ?, ended_at = now(), touched_at = now(), bytes = NULL, lease_until = NULL WHERE import_id = ? AND state IN ('queued', 'running')",
        undef, ($o{ok} ? 'done' : 'failed'), ($o{ok} ? undef : ($o{error} // 'failed')), $id + 0);
    return $n && $n > 0 ? 1 : 0;
}
sub cancel ($self, $id, $account_id) {
    return 0 unless defined _id($id) && defined _id($account_id);
    my $n = $self->{dbh}->do("UPDATE contacts.imports SET state = 'cancelled', ended_at = now(), touched_at = now(), bytes = NULL, lease_until = NULL WHERE import_id = ? AND account_id = ? AND state IN ('queued', 'running')", undef, $id + 0, $account_id + 0);
    return $n && $n > 0 ? 1 : 0;
}
# the imports to queue again: running with its lease run out for $minutes (a worker that stopped mid-import: a live one
# renews its lease every few dozen cards, and a batch that ends lets it go and queues the next itself), or waiting with no
# queued request behind it (no node took it within the hour, the next batch's request could not be written). Each is
# queued again up to MAX_ATTEMPTS times (requeued counts them); past that it fails, said why.
sub stalled ($self, %o) {
    my $m = ($o{minutes} // 2) + 0;
    my $dbh = $self->{dbh};
    my $old = q{coalesce(i.touched_at, i.asked_at) < now() - make_interval(mins => ?) AND (i.lease_until IS NULL OR i.lease_until < now() - make_interval(mins => ?))};
    my $has_requests = eval { $dbh->selectrow_array("SELECT to_regclass('fleet.requests') IS NOT NULL") } ? 1 : 0;
    my $waiting = $has_requests ? q{ AND NOT EXISTS (SELECT 1 FROM fleet.requests r WHERE r.request_id = i.request_id AND r.state = 'queued')} : '';
    $dbh->do("UPDATE contacts.imports i SET state = 'failed', error = 'the import stopped ' || attempts || ' times without finishing; try again, or with a smaller file', ended_at = now(), bytes = NULL, lease_until = NULL
              WHERE i.state IN ('queued', 'running') AND i.attempts >= ? AND $old$waiting", undef, MAX_ATTEMPTS, $m, $m);
    return map { $_->[0] + 0 } @{ $dbh->selectall_arrayref("SELECT i.import_id FROM contacts.imports i WHERE i.state IN ('queued', 'running') AND $old$waiting ORDER BY i.import_id FOR UPDATE OF i SKIP LOCKED", undef, $m, $m) // [] };
}
# queued again by the minute's housekeeping: counted, and touched so the next minute does not take it again
sub requeued ($self, $id, $request_id) {
    my $n = $self->{dbh}->do('UPDATE contacts.imports SET attempts = attempts + 1, request_id = ?, touched_at = now() WHERE import_id = ?', undef, $request_id, $id + 0);
    return $n && $n > 0 ? 1 : 0;
}
sub purge ($self, %o) {
    my $days = ($o{days} // 30) + 0;
    my $n = $self->{dbh}->do("DELETE FROM contacts.imports WHERE state IN ('done', 'failed', 'cancelled') AND coalesce(ended_at, asked_at) < now() - make_interval(days => ?)", undef, $days);
    return $n && $n > 0 ? $n + 0 : 0;
}

1;
