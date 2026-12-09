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

use constant DEFAULT_DIR => '/usr/share/hearth/schema';

sub new ($class, %o) { return bless { dbh => $o{dbh}, dir => $o{dir} // $ENV{HEARTH_SCHEMA_DIR} // DEFAULT_DIR }, $class }

sub dbh ($self) { $self->{dbh} }
sub dir ($self) { $self->{dir} }

# The bookkeeping table itself (idempotent).
sub ensure ($self) {
    $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS schema_migrations (
    module     text        NOT NULL,
    version    integer     NOT NULL,
    name       text        NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (module, version)
)
SQL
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

# Apply everything pending for one module; returns the list applied. Each file
# runs in its own transaction with its bookkeeping row, so a failure leaves the
# database at the last good version and the error names the file.
sub apply ($self, $module) {
    my $dbh = $self->{dbh};
    my @done;
    for my $m ($self->pending($module)) {
        my $sql = slurp($m->{file});
        $dbh->begin_work;
        eval {
            $dbh->do($sql);
            $dbh->do('INSERT INTO schema_migrations (module, version, name) VALUES (?, ?, ?)', undef, $module, $m->{version}, $m->{name});
            $dbh->commit;
            1;
        } or do {
            my $e = $@;
            eval { $dbh->rollback };
            $e =~ s/\s+/ /g; $e =~ s/\s*at \S+ line \d+\.?\s*$//;
            die sprintf("schema %s: migration %03d_%s failed: %s\n", $module, $m->{version}, $m->{name}, $e);
        };
        push @done, $m;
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
