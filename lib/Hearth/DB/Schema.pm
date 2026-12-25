package Hearth::DB::Schema;
use v5.36;
use Hearth::Util qw(slurp);

# Versioned schema migrations, per module. Files live in
# /usr/share/hearth/schema/<module>/NNN_<slug>.sql (NNN = 001, 002, ...), each a
# transaction's worth of SQL. Applied ones are recorded in hearth.schema_migrations
# (module, version, name, applied_at); a file is applied once, in order, inside a
# transaction, and never edited afterwards -- add the next number instead.
#
# Design-for-deletability (REWRITE-PLAN §K) is checked here too: every table a
# module creates with an account_id column must declare ON DELETE CASCADE to
# the accounts table -- that check comes with the identity module.
#
# Many nodes migrate at once (a pool's members in one `hearth fleet apply`, a fleet upgrade in waves) and
# only one may run a file: every migration runs under a PostgreSQL advisory lock for its module,
# pg_advisory_xact_lock(hashtext('hearth.schema.<module>')), taken inside the migration's own transaction.
# The node that gets it first applies the file and records it; the others wait at the lock, re-read the
# bookkeeping once they hold it, find the version there and leave it -- ten nodes migrating identity at once
# are one that migrates and nine that find nothing to do. The bookkeeping table itself is made under
# hashtext('hearth.schema') (two CREATE TABLE IF NOT EXISTS at the same moment can still collide).
# The lock is the transaction's: COMMIT or ROLLBACK releases it, and PostgreSQL drops every advisory lock
# when the holder's connection ends, so a hearth that crashed or was killed holds nothing. And no wait is
# open-ended: features.db.lock_wait_seconds (default 60, at least 5) is set on the transaction as
# lock_timeout, PostgreSQL itself cancels a longer wait -- at the advisory lock, or a migration's own
# statement waiting on a table some connection holds -- and the error names the lock and what to do.

use constant DEFAULT_DIR => '/usr/share/hearth/schema';
use constant LOCK_WAIT_DEFAULT => 60;    # seconds a node waits for another node's apply at a database lock ...
use constant LOCK_WAIT_MIN     => 5;     # ... never less than this: a migration of a few statements takes a moment

# new(dbh => $dbh, cfg => $loaded_config) -- the config for features.db.lock_wait_seconds (lock_wait => N sets it directly)
sub new ($class, %o) { return bless { dbh => $o{dbh}, dir => $o{dir} // $ENV{HEARTH_SCHEMA_DIR} // DEFAULT_DIR, lock_wait => $o{lock_wait} // lock_wait_seconds($o{cfg}) }, $class }

sub dbh ($self) { $self->{dbh} }
sub dir ($self) { $self->{dir} }
sub lock_wait ($self) { $self->{lock_wait} }

# ---- the deadline on every lock (features.db.lock_wait_seconds) -- Hearth::DB's catalog lock uses these too ----

# the seconds to wait, from a loaded config (features.db.lock_wait_seconds) or the value itself: a whole number,
# the default without one, never under the minimum (Hearth::DB::check says when the value is not a number)
sub lock_wait_seconds ($v = undef) {
    $v = (ref $v->{features} eq 'HASH' && ref $v->{features}{db} eq 'HASH') ? $v->{features}{db}{lock_wait_seconds} : undef if ref $v eq 'HASH';
    return LOCK_WAIT_DEFAULT unless defined $v && $v =~ /^\d+$/;
    return $v < LOCK_WAIT_MIN ? LOCK_WAIT_MIN : $v + 0;
}
# PostgreSQL's words when lock_timeout ran out (SQLSTATE 55P03), from DBD::Pg or psql
sub lock_timed_out ($err) { return ($err // '') =~ /canceling statement due to lock timeout/ ? 1 : 0 }
# the plain error for a wait that ran out: which lock, who holds it, what to do
sub lock_wait_error ($wait, $what) { return "waited $wait s for the database lock on $what, another node's hearth apply holds it -- run hearth apply again, or raise features.db.lock_wait_seconds" }

# inside a transaction: the deadline first (SET LOCAL ends with the transaction, the handle's other work keeps
# PostgreSQL's default), then the lock; a wait past the deadline dies with the plain error
sub _lock ($self, $key, $what) {
    my $dbh = $self->{dbh};
    $dbh->do("SET LOCAL lock_timeout = '$self->{lock_wait}s'");
    eval { $dbh->do('SELECT pg_advisory_xact_lock(hashtext(?))', undef, $key); 1 }
        or do { my $e = $@; die lock_wait_error($self->{lock_wait}, $what) . "\n" if lock_timed_out($e); die $e };
    return 1;
}

# The bookkeeping table itself (idempotent), made under the schema lock: two nodes' CREATE TABLE IF NOT
# EXISTS at the same moment can still collide on the catalog, one after the other cannot.
sub ensure ($self) {
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    eval {
        $self->_lock('hearth.schema', 'the schema bookkeeping table');
        $dbh->do(<<'SQL');
CREATE TABLE IF NOT EXISTS schema_migrations (
    module     text        NOT NULL,
    version    integer     NOT NULL,
    name       text        NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (module, version)
)
SQL
        $dbh->commit;
        1;
    } or do { my $e = $@; eval { $dbh->rollback }; die $e };
    return 1;
}

# Modules that ship migrations (directories under the schema dir).
# identity first: every other schema references identity.accounts (REWRITE-PLAN §K),
# so on a fresh database it must exist before drive, mail, notes ... are applied.
sub modules ($self) {
    opendir my $dh, $self->{dir} or return ();
    my @m = sort grep { /^[a-z][a-z0-9_-]*$/ && -d "$self->{dir}/$_" } readdir $dh;
    closedir $dh;
    return ((grep { $_ eq 'identity' } @m), (grep { $_ ne 'identity' } @m));
}

# [ { version => 1, name => 'init', file => '/.../001_init.sql' }, ... ] in order
sub available ($self, $module) {
    my $d = "$self->{dir}/$module";
    opendir my $dh, $d or return ();
    my @f = sort grep { /^\d{3}_[a-z0-9_-]+\.sql$/ } readdir $dh;
    closedir $dh;
    my (@out, %seen);
    for my $f (@f) {
        my ($v, $name) = $f =~ /^(\d{3})_([a-z0-9_-]+)\.sql$/;
        die "schema $module: two migrations numbered $v\n" if $seen{ $v + 0 }++;
        push @out, { version => $v + 0, name => $name, file => "$d/$f" };
    }
    return @out;
}

sub applied ($self, $module) {
    my $rows = $self->{dbh}->selectall_arrayref('SELECT version, name FROM schema_migrations WHERE module = ? ORDER BY version', { Slice => {} }, $module);
    return @$rows;
}

sub pending ($self, $module) {
    my %done = map { $_->{version} => 1 } $self->applied($module);
    return grep { !$done{ $_->{version} } } $self->available($module);
}

# is this one version recorded? (asked again under the lock, inside the transaction)
sub _recorded ($self, $module, $version) {
    my ($n) = $self->{dbh}->selectrow_array('SELECT count(*) FROM schema_migrations WHERE module = ? AND version = ?', undef, $module, $version);
    return $n ? 1 : 0;
}

# Apply everything pending for one module; returns the list applied. Each file
# runs in its own transaction with its bookkeeping row, so a failure leaves the
# database at the last good version and the error names the file. Each transaction
# takes the module's lock first and asks again whether the version is recorded: a
# node that waited at the lock while another node applied the file finds it there
# and skips it (nothing run, nothing recorded, the row is the other node's).
sub apply ($self, $module) {
    my $dbh = $self->{dbh};
    my @done;
    for my $m ($self->pending($module)) {
        my $sql = slurp($m->{file});
        my $applied = 0;
        $dbh->begin_work;
        eval {
            $self->_lock("hearth.schema.$module", "the schema migrations of $module");
            if ($self->_recorded($module, $m->{version})) { $dbh->rollback }
            else {
                $dbh->do($sql);
                $dbh->do('INSERT INTO schema_migrations (module, version, name) VALUES (?, ?, ?)', undef, $module, $m->{version}, $m->{name});
                $dbh->commit;
                $applied = 1;
            }
            1;
        } or do {
            my $e = $@;
            eval { $dbh->rollback };
            die $e if $e =~ /^waited \d+ s for the database lock/;      # the lock's own plain error, whole
            $e =~ s/\s+/ /g; $e =~ s/\s*at \S+ line \d+\.?\s*$//;
            # the migration's own statement waited the deadline out on a table some connection holds (a daemon's
            # transaction, another node's apply): the same deadline, the same way out
            $e = "waited $self->{lock_wait} s for a lock on a table another connection holds -- run hearth apply again, or raise features.db.lock_wait_seconds" if lock_timed_out($e);
            die sprintf("schema %s: migration %03d_%s failed: %s\n", $module, $m->{version}, $m->{name}, $e);
        };
        push @done, $m if $applied;
    }
    return @done;
}

sub apply_all ($self) {
    my %out;
    for my $mod ($self->modules) {
        my @d = $self->apply($mod);
        $out{$mod} = \@d if @d;
    }
    return \%out;
}

1;
