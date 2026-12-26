package Hearth::Calendar::Imports;
use v5.36;
use JSON::PP ();

# The SQL behind a person's calendar imports (schema/calendar/003_imports.sql; docs/calendar.md "Importing a
# calendar"). One object per database handle, like Hearth::Calendar::MailLinks: the calendar's web view adds a row
# (with the upload's bytes when the import is queued), lists and reads an account's own rows; the requests worker
# (Hearth::Calendar::request_import) takes a queued row's bytes, keeps its progress, writes its result and drops the
# bytes; `hearth calendar purge` drops finished rows after their days.
#
#   my $s = Hearth::Calendar::Imports->new(dbh => $dbh);
#   $s->tables_ok                                                  the schema is migrated
#   my $id = $s->add(account_id =>, email =>, file_name =>, size =>, bytes => $bytes | undef, target => $slug | undef, replace => 0|1);
#   $s->set_request($id, $request_id)                              the fleet.requests row that carries it
#   my @rows = $s->list($account_id, limit => 20);                 the account's, newest first
#   my $row = $s->get($id, $account_id);                           one of the account's, or undef (another account's rows do not exist to it)
#   my $row = $s->get_any($id);                                    the worker's view, any account
#   my $bytes = $s->bytes($id);                                    the upload (undef once dropped)
#   $s->start($id, $node); $s->progress($id, $done, $total); $s->finish($id, ok => 1|0, result => {...})   (finish drops the bytes)
#   $s->in_flight($account_id)                                     queued + running rows of the account
#   $s->purge(days => 30)                                          done/failed rows older than that go; returns how many
#
# A row: { import_id, account_id, email, request_id, file_name, size, target, replace (0|1), state, progress (a hash or
# undef), result (a hash or undef), node, asked_at, started_at, ended_at (unix times), has_bytes }.

use constant STATES => qw(queued running done failed);
use constant COLS   => q{import_id, account_id, email, request_id, file_name, size, target, replace_existing, state, progress::text AS progress, result::text AS result, node,
    extract(epoch FROM asked_at)::bigint AS asked_at, extract(epoch FROM started_at)::bigint AS started_at, extract(epoch FROM ended_at)::bigint AS ended_at, (bytes IS NOT NULL) AS has_bytes};

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { return $self->{dbh} }
sub _json { return JSON::PP->new->canonical(1)->utf8(0) }
sub _decode ($t) { return undef unless defined $t; my $v = eval { _json()->decode($t) }; return ref $v eq 'HASH' ? $v : undef }
sub _row ($r) {
    return undef unless $r;
    my %r = %$r;
    $r{progress} = _decode($r{progress});
    $r{result} = _decode($r{result});
    $r{replace} = delete $r{replace_existing} ? 1 : 0;
    $r{has_bytes} = $r{has_bytes} ? 1 : 0;
    return \%r;
}

sub tables_ok ($self) { my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('calendar.imports') IS NOT NULL") }; return $ok ? 1 : 0 }

sub add ($self, %o) {
    die "an import belongs to an account\n" unless defined $o{account_id} && $o{account_id} =~ /^\d+$/;
    die "an import names the account's address\n" unless defined $o{email} && length $o{email};
    my $sth = $self->{dbh}->prepare('INSERT INTO calendar.imports (account_id, email, file_name, size, bytes, target, replace_existing) VALUES (?, ?, ?, ?, ?, ?, ?::int::boolean) RETURNING import_id');
    $sth->bind_param(1, $o{account_id} + 0);
    $sth->bind_param(2, lc $o{email});
    $sth->bind_param(3, $o{file_name} // 'calendar.ics');
    $sth->bind_param(4, ($o{size} // length($o{bytes} // '')) + 0);
    if (defined $o{bytes}) { require DBD::Pg; $sth->bind_param(5, $o{bytes}, { pg_type => DBD::Pg::PG_BYTEA() }) } else { $sth->bind_param(5, undef) }
    $sth->bind_param(6, (defined $o{target} && length $o{target}) ? $o{target} : undef);
    $sth->bind_param(7, $o{replace} ? 1 : 0);
    $sth->execute;
    my ($id) = $sth->fetchrow_array;
    return $id;
}
sub set_request ($self, $id, $request_id) { $self->{dbh}->do('UPDATE calendar.imports SET request_id = ? WHERE import_id = ?', undef, $request_id, $id); return 1 }

sub list ($self, $account_id, %o) {
    my $limit = ($o{limit} // 20) =~ /^\d+$/ ? $o{limit} // 20 : 20;
    $limit = 200 if $limit > 200;
    return map { _row($_) } @{ $self->{dbh}->selectall_arrayref('SELECT ' . COLS . ' FROM calendar.imports WHERE account_id = ? ORDER BY import_id DESC LIMIT ' . ($limit + 0), { Slice => {} }, $account_id + 0) // [] };
}
sub get ($self, $id, $account_id) {
    return undef unless defined $id && $id =~ /^\d+$/ && defined $account_id && $account_id =~ /^\d+$/;
    return _row($self->{dbh}->selectrow_hashref('SELECT ' . COLS . ' FROM calendar.imports WHERE import_id = ? AND account_id = ?', undef, $id + 0, $account_id + 0));
}
sub get_any ($self, $id) {
    return undef unless defined $id && $id =~ /^\d+$/;
    return _row($self->{dbh}->selectrow_hashref('SELECT ' . COLS . ' FROM calendar.imports WHERE import_id = ?', undef, $id + 0));
}
sub bytes ($self, $id) {
    my ($b) = $self->{dbh}->selectrow_array('SELECT bytes FROM calendar.imports WHERE import_id = ?', undef, $id + 0);
    return $b;
}
sub in_flight ($self, $account_id) {
    my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM calendar.imports WHERE account_id = ? AND state IN ('queued', 'running')", undef, $account_id + 0);
    return ($n // 0) + 0;
}

# ---- the worker's side -------------------------------------------------------------------------------------------
sub start ($self, $id, $node = undef) {
    my $n = $self->{dbh}->do("UPDATE calendar.imports SET state = 'running', node = ?, started_at = now(), progress = NULL WHERE import_id = ? AND state = 'queued'", undef, $node, $id + 0);
    return $n && $n > 0 ? 1 : 0;
}
sub progress ($self, $id, $done, $total) {
    $self->{dbh}->do("UPDATE calendar.imports SET progress = ?::jsonb WHERE import_id = ? AND state = 'running'", undef, _json()->encode({ done => $done + 0, total => $total + 0 }), $id + 0);
    return 1;
}
# done or failed, with the result (the counts, or { error }); the bytes go
sub finish ($self, $id, %o) {
    my $result = ref $o{result} eq 'HASH' ? $o{result} : { error => "$o{result}" };
    my $n = $self->{dbh}->do("UPDATE calendar.imports SET state = ?, result = ?::jsonb, ended_at = now(), bytes = NULL, progress = NULL WHERE import_id = ? AND state IN ('queued', 'running')", undef, ($o{ok} ? 'done' : 'failed'), _json()->encode($result), $id + 0);
    return $n && $n > 0 ? 1 : 0;
}
sub purge ($self, %o) {
    my $days = ($o{days} // 30) + 0;
    my $n = $self->{dbh}->do("DELETE FROM calendar.imports WHERE state IN ('done', 'failed') AND coalesce(ended_at, asked_at) < now() - make_interval(days => ?)", undef, $days);
    return $n && $n > 0 ? $n + 0 : 0;
}

1;
