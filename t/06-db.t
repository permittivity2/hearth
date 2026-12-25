# The db feature: per-manager packages, the connection settings, schema
# migrations against a fake handle, provisioning on reconcile with a fake
# runner (the password goes on psql's stdin, never on its command line), and
# the Apply hook that runs a module's reconcile after enable -- never at boot.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Features;
use Hearth::Systemd;
use Hearth::Node;
use Hearth::State;
use Hearth::Apply;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::DB;
use Hearth::DB::Client;
use Hearth::DB::Schema;

my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state secrets schema);
chmod 0700, "$d/secrets";
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets";
$ENV{HEARTH_SCHEMA_DIR}  = "$d/schema";
$ENV{HEARTH_PG_ETC} = "$d/pgetc";
$ENV{HEARTH_PG_LIB} = "$d/pglib";      # no server binaries: the host's own postgresql must not leak into the test
$ENV{HEARTH_TEXTFILE_DIR} = "$d/textfile";   # where db.prom would go; made in the connections block below
mkdir "$d/pgetc"; mkdir "$d/pgetc/18"; mkdir "$d/pgetc/18/main";
spew_atomic("$d/pgetc/18/main/pg_hba.conf", "local   all   all   peer\nhost    all   all   127.0.0.1/32   scram-sha-256\n");
spew_atomic("$d/features/db.yml", slurp("$FindBin::Bin/../features/db.yml"));
spew_atomic("$d/features/demo.yml", "name: demo\nsummary: d\nmodule: Hearth::Module::DemoDB\n");
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");

# ---- manifest: managers carry packages
my $f = Hearth::Features->new(dir => "$d/features");
ok $f->get('db'), 'db manifest valid';
is_deeply [ $f->packages_for('db') ], ['postgresql'], 'default manager packages';
is_deeply [ $f->packages_for('db', { manager => 'patroni' }) ], [qw(postgresql patroni etcd-server etcd-client python3-etcd)], 'patroni manager packages (the module names the units: t/47-patroni.t)';
my ($u, $mask, $mgr) = $f->units_for('db', { manager => 'patroni' });
is_deeply [ $u, $mask, $mgr ], [ [], ['postgresql.service'], 'patroni' ], 'patroni masks the stock unit; its own units come from the module';
like exception(sub { Hearth::Features::_validate({ name => 'x', managers => { a => { packages => 'nope' } }, default_manager => 'a' }, 'x') }), qr/packages must be a list/, 'manager packages validated';

# ---- connection settings
like exception(sub { Hearth::DB::Client::settings({}) }), qr/no database configured/, 'no block -> clear error';
my $s = Hearth::DB::Client::settings({ database => { host => 'db.home.test', name => 'suite' } });
is $s->{port}, 5432, 'port default'; is $s->{user}, 'hearth', 'user default';
is Hearth::DB::Client::dsn($s), 'dbi:Pg:dbname=suite;host=db.home.test;port=5432;connect_timeout=5', 'dsn (with a connect timeout: a dead host must not hang doctor)';
spew_atomic("$d/secrets/db.password", "pw\n", 0600);
is_deeply [ Hearth::DB::Client::validate({ host => '127.0.0.1', port => 5432, name => 'hearth', user => 'hearth', password_file => "$d/secrets/db.password" }) ], [], 'valid block';
like join("\n", Hearth::DB::Client::validate({ port => 70000, name => 'Bad Name', password_file => "$d/secrets/none" })), qr/port must be 1-65535.*not a plain identifier.*does not exist/s, 'block problems';

# ---- schema migrations against a fake handle
{
    package FakeDBH;
    sub new { bless { rows => [], sql => [], locks => [], tx => 0, fail_on => undef, rolled => 0 }, shift }
    sub do ($self, $sql, $attr = undef, @bind) {
        push @{ $self->{sql} }, $sql;
        die $self->{fail_with} // "boom: bad sql\n" if $self->{fail_on} && $sql =~ /\Q$self->{fail_on}\E/;
        if ($sql =~ /pg_advisory_xact_lock/) {
            push @{ $self->{locks} }, $bind[0];
            die "DBD::Pg::db do failed: ERROR:  canceling statement due to lock timeout\n" if $self->{lock_held};   # another node holds it past the deadline
            $self->{on_lock}->($self, $bind[0]) if $self->{on_lock};                                                 # what another node did while this one waited
        }
        if ($sql =~ /^INSERT INTO schema_migrations/) { push @{ $self->{pending_rows} }, { module => $bind[0], version => $bind[1], name => $bind[2] } }
        return 1;
    }
    sub selectall_arrayref ($self, $sql, $attr, @bind) { return [ grep { $_->{module} eq $bind[0] } @{ $self->{rows} } ] }
    sub selectrow_array ($self, $sql, $attr = undef, @bind) {
        return scalar(grep { $_->{module} eq $bind[0] && $_->{version} == $bind[1] } @{ $self->{rows} }) if $sql =~ /^SELECT count\(\*\) FROM schema_migrations/;   # the re-read under the lock
        return ('PostgreSQL 18.1 on x86_64, compiled by gcc');
    }
    sub begin_work ($self) { $self->{tx}++; $self->{pending_rows} = [] }
    sub commit ($self) { push @{ $self->{rows} }, @{ delete $self->{pending_rows} // [] }; $self->{tx}-- }
    sub rollback ($self) { delete $self->{pending_rows}; $self->{rolled}++; $self->{tx}-- }
}
mkdir "$d/schema/demo";
spew_atomic("$d/schema/demo/001_init.sql", "CREATE TABLE demo_things (id serial PRIMARY KEY);\n");
spew_atomic("$d/schema/demo/002_more.sql", "ALTER TABLE demo_things ADD COLUMN name text;\n");
my $dbh = FakeDBH->new;
my $schema = Hearth::DB::Schema->new(dbh => $dbh, dir => "$d/schema");
ok $schema->ensure, 'ensure runs';
is $dbh->{sql}[0], "SET LOCAL lock_timeout = '60s'", 'the deadline first (features.db.lock_wait_seconds, 60 by default), on the transaction only';
is $dbh->{sql}[1], 'SELECT pg_advisory_xact_lock(hashtext(?))', 'then the lock'; is_deeply $dbh->{locks}, ['hearth.schema'], '... on the bookkeeping table';
like $dbh->{sql}[2], qr/CREATE TABLE IF NOT EXISTS schema_migrations/, 'bookkeeping table';
is_deeply [ map { $_->{version} } $schema->available('demo') ], [ 1, 2 ], 'migrations found in order';
is_deeply [ $schema->modules ], ['demo'], 'modules with migrations';
{
    my $sd = $schema->dir;
    mkdir "$sd/$_" for qw(aaa identity zzz);
    is_deeply [ $schema->modules ], [qw(identity aaa demo zzz)], 'identity first (everyone references identity.accounts), then the rest in order';
    rmdir "$sd/$_" for qw(aaa identity zzz);
}
my @done = $schema->apply('demo');
is scalar @done, 2, 'both applied';
is_deeply $dbh->{locks}, [ 'hearth.schema', ('hearth.schema.demo') x 2 ], 'each file under the module\'s lock, in its own transaction';
is_deeply [ map { $_->{version} } $schema->applied('demo') ], [ 1, 2 ], 'recorded';
ok((grep { /CREATE TABLE demo_things/ } @{ $dbh->{sql} }), 'migration sql ran');
is scalar($schema->pending('demo')), 0, 'nothing pending';
is_deeply [ $schema->apply('demo') ], [], 'second apply is a no-op';
is $dbh->{tx}, 0, 'transactions balanced';
spew_atomic("$d/schema/demo/003_bad.sql", "THIS IS NOT SQL;\n");
$dbh->{fail_on} = 'NOT SQL';
like exception(sub { $schema->apply('demo') }), qr/schema demo: migration 003_bad failed: boom: bad sql/, 'failure names the file';
is $dbh->{rolled}, 1, 'rolled back';
is_deeply [ map { $_->{version} } $schema->applied('demo') ], [ 1, 2 ], 'failed one not recorded';
unlink "$d/schema/demo/003_bad.sql";
spew_atomic("$d/schema/demo/002_dup.sql", "x");
like exception(sub { $schema->available('demo') }), qr/two migrations numbered 002/, 'duplicate numbers refused';
unlink "$d/schema/demo/002_dup.sql";

# ---- the locks: many nodes migrating at once (docs/db.md "Two nodes applying at once")
{
    is Hearth::DB::Schema::lock_wait_seconds(undef), 60, 'lock_wait_seconds: 60 by default';
    is Hearth::DB::Schema::lock_wait_seconds({ features => { db => { lock_wait_seconds => 120 } } }), 120, '... from features.db.lock_wait_seconds';
    is Hearth::DB::Schema::lock_wait_seconds({ features => { db => { lock_wait_seconds => 2 } } }), 5, '... never under 5';
    is Hearth::DB::Schema::lock_wait_seconds({ features => { db => { lock_wait_seconds => 'soon' } } }), 60, '... a word is the default (check says so)';
    is Hearth::DB::Schema->new(dbh => undef, cfg => { features => { db => { lock_wait_seconds => 7 } } })->lock_wait, 7, 'the object takes it from the config';
    is Hearth::DB::Schema->new(dbh => undef, cfg => { base_domain => 'home.test' })->lock_wait, 60, '... and the default without the feature in it';
    # a second node: it saw the same pending file, waited at the lock while the first node applied it, and finds it recorded
    spew_atomic("$d/schema/demo/003_later.sql", "ALTER TABLE demo_things ADD COLUMN later text;\n");
    my $other = FakeDBH->new; $other->{rows} = [ @{ $dbh->{rows} } ];      # the same database: 001 and 002 recorded
    $other->{on_lock} = sub ($h, $key) { push @{ $h->{rows} }, { module => 'demo', version => 3, name => 'later' } if $key eq 'hearth.schema.demo' && !$h->{other_done}++ };
    my $second = Hearth::DB::Schema->new(dbh => $other, dir => "$d/schema");
    is scalar($second->pending('demo')), 1, 'the second node sees 003 pending before the lock';
    is_deeply [ $second->apply('demo') ], [], 'under the lock it re-reads, finds 003 recorded by the other node: nothing applied';
    ok !(grep { /ADD COLUMN later/ } @{ $other->{sql} }), 'the migration SQL did not run here';
    is $other->{rolled}, 1, 'the transaction was rolled back'; is $other->{tx}, 0, 'balanced';
    is_deeply [ map { $_->{version} } $second->applied('demo') ], [ 1, 2, 3 ], 'and 003 is recorded once';
    # the deadline: the lock is held past lock_wait_seconds
    my $held = FakeDBH->new; $held->{rows} = [ @{ $dbh->{rows} } ]; $held->{lock_held} = 1;
    my $late = Hearth::DB::Schema->new(dbh => $held, dir => "$d/schema", lock_wait => 5);
    is exception(sub { $late->apply('demo') }), "waited 5 s for the database lock on the schema migrations of demo, another node's hearth apply holds it -- run hearth apply again, or raise features.db.lock_wait_seconds\n", 'a wait past the deadline is the plain error';
    is $held->{sql}[0], "SET LOCAL lock_timeout = '5s'", 'the deadline was PostgreSQL\'s too'; is $held->{tx}, 0, 'rolled back';
    like exception(sub { $late->ensure }), qr/^waited 5 s for the database lock on the schema bookkeeping table, another node's hearth apply holds it/, 'the bookkeeping table is made under a lock of its own';
    # a migration's own statement that waited the deadline out (a table some connection holds)
    my $tbl = FakeDBH->new; $tbl->{rows} = [ @{ $dbh->{rows} } ]; $tbl->{fail_on} = 'ADD COLUMN later'; $tbl->{fail_with} = "DBD::Pg::db do failed: ERROR:  canceling statement due to lock timeout\n";
    is exception(sub { Hearth::DB::Schema->new(dbh => $tbl, dir => "$d/schema", lock_wait => 9)->apply('demo') }), "schema demo: migration 003_later failed: waited 9 s for a lock on a table another connection holds -- run hearth apply again, or raise features.db.lock_wait_seconds\n", '... names the file and says the same';
    unlink "$d/schema/demo/003_later.sql";
}

# ---- the module: clusters, status_text, check, reconcile
my @cmds;
my %pg = (lsclusters => "18  main    5432 online postgres /var/lib/postgresql/18/main /var/log/postgresql/postgresql-18-main.log\n");
my %have = (role => 0, db => 0, reads => 0);
my (%remote, %local_roles);                    # the remote superuser path (psql over the network); roles on the local cluster
my %survey = (max => 200, rows => '', pending => 0);   # what postgres answers the doctor's connection survey: the running limit, the client backends by role and client
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, { argv => [@cmd], stdin => $opt->{stdin}, pgpassword => $ENV{PGPASSWORD} };
    return (0, $pg{lsclusters}, '') if $cmd[0] eq 'pg_lsclusters';
    return (0, '', '') if $cmd[0] eq 'systemctl' || $cmd[0] eq 'pg_dropcluster';
    if ($cmd[0] eq 'runuser' && ($cmd[-1] // '') =~ /current_setting\('max_connections'\)/) { return (0, "$survey{max}|3\n", '') }
    if ($cmd[0] eq 'runuser' && ($cmd[-1] // '') =~ /FROM pg_stat_activity/) { return (0, $survey{rows}, '') }
    if ($cmd[0] eq 'runuser' && ($cmd[-1] // '') =~ /pending_restart/) { return (0, "$survey{pending}\n", '') }
    if ($cmd[0] eq 'psql') {
        my $q = $cmd[-1] // '';
        return (0, ($remote{roles}{$1} ? "1\n" : "0\n"), '') if $q =~ /rolname = '(\w+)'/;
        if ($remote{flaky}) { $remote{flaky}--; return (3, '', "ERROR:  tuple concurrently updated\n") }     # another node's GRANT on the same row at the same moment
        $remote{roles}{$1} = 1 if ($opt->{stdin} // '') =~ /CREATE ROLE (\w+)/;
        return ($remote{rc} // 0, '', $remote{err} // '');
    }
    if ($cmd[0] eq 'runuser') {
        my $q = $cmd[-1] // '';
        return (0, "$have{role}|$have{db}|$have{reads}\n", '') if $q =~ /SELECT \(SELECT count\(\*\) FROM pg_roles/;
        return (0, ($local_roles{$1} ? "1\n" : "0\n"), '') if $q =~ /rolname = '(\w+)'/;
        $local_roles{$1} = 1 if ($opt->{stdin} // '') =~ /CREATE ROLE (\w+) LOGIN PASSWORD/;
        $have{role} = 1 if ($opt->{stdin} // '') =~ /CREATE ROLE/;
        $have{db}   = 1 if ($opt->{stdin} // '') =~ /CREATE DATABASE/;
        $have{reads} = 1 if ($opt->{stdin} // '') =~ /GRANT pg_read_all_data TO hearth/;
        return (0, '', '');
    }
    return (127, '', 'not found');
};
my $fake = FakeDBH->new;
require Hearth::CLI;
sub cli_stub ($cfg) { return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI' }
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $mod = Hearth::DB->new(cli => cli_stub($cfg), name => 'db', config => $cfg, fcfg => { enabled => 1 }, runner => $runner, connect => sub { $fake });
is_deeply $mod->clusters, [ { version => 18, cluster => 'main', port => 5432, status => 'online', owner => 'postgres', data_dir => '/var/lib/postgresql/18/main', log => '/var/log/postgresql/postgresql-18-main.log' } ], 'pg_lsclusters parsed';
is $mod->status_text, 'pg 18/main :5432 online', 'status text';
like join("\n", @{ $mod->check->{notes} }), qr/no database: block yet/, 'note before provisioning';
unlink "$d/secrets/db.password";
my @ch = $mod->reconcile;
like "@ch", qr/wrote .*db\.password/, 'password written';
like "@ch", qr/created role hearth/, 'role creation reported'; like "@ch", qr/created database hearth/, 'database creation reported';
like "@ch", qr/granted the role pg_read_all_data \(dumps read every schema\)/, 'the read-all grant reported';
like $cmds[-1]{stdin} // join('', map { $_->{stdin} // '' } @cmds), qr/GRANT pg_read_all_data TO hearth;/, 'the grant is in the superuser SQL' if grep { ($_->{stdin} // '') =~ /CREATE ROLE/ } @cmds;
like "@ch", qr/database: block written/, 'config written';
like "@ch", qr/migrated demo to 002/, 'migrations applied on reconcile';
is((stat "$d/secrets/db.password")[2] & 0777, 0600, 'password file 0600');
my $pw = slurp("$d/secrets/db.password") =~ s/\s+$//r;
like $pw, qr/^[A-Za-z0-9]{32}$/, 'random password shape';
my ($psql) = grep { $_->{argv}[0] eq 'runuser' && ($_->{stdin} // '') =~ /CREATE ROLE hearth/ } @cmds;   # the SQL run, not the existence query
ok $psql, 'psql run as postgres';
# the cluster's superuser gets a password too, kept like a Patroni member's: a node elsewhere provisions its roles with it
like "@ch", qr/wrote \Q$d\E\/secrets\/db\.superuser\.password \(the cluster's superuser password: a node whose database: block points here provisions its roles with it; hearth export \| hearth import carries it\)/, 'the superuser password written and explained';
my $supw = slurp("$d/secrets/db.superuser.password") =~ s/\s+$//r;
like $supw, qr/^[A-Za-z0-9]{32}$/, 'random superuser password'; is((stat "$d/secrets/db.superuser.password")[2] & 0777, 0600, 'superuser password file 0600');
my ($sucmd) = grep { ($_->{stdin} // '') =~ /ALTER ROLE postgres/ } @cmds;
is $sucmd->{stdin}, locked("ALTER ROLE postgres WITH PASSWORD '$supw';\n"), 'set on the postgres role over the socket, the password on stdin, under the catalog lock';
is_deeply [ @{ $sucmd->{argv} }[0 .. 4] ], [ 'runuser', '-u', 'postgres', '--', 'psql' ], 'via runuser'; unlike "@{ $sucmd->{argv} }", qr/\Q$supw\E/, 'never on the command line';
ok !defined $sucmd->{pgpassword}, 'the local path never sets PGPASSWORD';
is_deeply [ @{ $psql->{argv} }[0 .. 4] ], [ 'runuser', '-u', 'postgres', '--', 'psql' ], 'via runuser';
unlike "@{ $psql->{argv} }", qr/\Q$pw\E/, 'password NOT on the command line';
like $psql->{stdin}, qr/ALTER ROLE hearth WITH LOGIN PASSWORD '\Q$pw\E'/, 'password on stdin';
like $psql->{stdin}, qr/CREATE DATABASE hearth OWNER hearth TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C\.UTF-8'/, 'database created from template0 as UTF-8 whatever the cluster default';
like $psql->{stdin}, qr/^BEGIN;\nSET LOCAL lock_timeout = '60s';\nSELECT pg_advisory_xact_lock\(hashtext\('hearth\.catalog'\)\) AS locked \\gset\n.*GRANT pg_read_all_data TO hearth;\nCOMMIT;\nCREATE DATABASE hearth /s, 'the role and the grant in one transaction under the catalog lock; CREATE DATABASE after the COMMIT (it cannot run in a transaction)';
ok -f "$d/config.d/database.yml", 'database drop-in written';
is_deeply $cfg->load->{database}, { host => '127.0.0.1', port => 5432, name => 'hearth', user => 'hearth', password_file => "$d/secrets/db.password" }, 'database block in the effective config';
is_deeply $mod->check->{problems}, [], 'no problems after provisioning' or diag explain $mod->check;
my @again = $mod->reconcile;
is_deeply \@again, [], 'second reconcile changes nothing at all' or diag explain \@again;
# other nodes: listen + allow -> conf.d/hearth.conf, a pg_hba block, a restart; and back
{
    my $mn = Hearth::DB->new(cli => cli_stub($cfg), name => 'db', config => $cfg, fcfg => { enabled => 1, listen => ['203.0.113.9'], allow => ['203.0.113.0/24', '198.51.100.0/24'] }, runner => $runner, connect => sub { $fake });
    is_deeply $mn->check->{problems}, [], 'listen/allow config ok';
    like join("\n", @{ Hearth::DB->new(cli => cli_stub($cfg), name => 'db', config => $cfg, fcfg => { enabled => 1, listen => ['nope'], allow => ['bad'] }, runner => $runner)->check->{problems} }), qr/listen address 'nope'.*allow network 'bad'/s, 'listen/allow checked';
    like join("\n", @{ Hearth::DB->new(cli => cli_stub($cfg), name => 'db', config => $cfg, fcfg => { enabled => 1, allow => ['203.0.113.0/24'] }, runner => $runner)->check->{problems} }), qr/allow lists networks but listen names no address/, 'allow without listen is pointless';
    @cmds = ();
    my @ch = $mn->reconcile;
    like "@ch", qr/postgres listens on localhost, 203\.0\.113\.9, allows 203\.0\.113\.0\/24, 198\.51\.100\.0\/24.*restarted postgresql/, 'access opened and postgres restarted' or diag explain \@ch;
    is slurp("$d/pgetc/18/main/conf.d/hearth.conf"), "# Managed by hearth (db feature) -- do not edit; change features.db.listen or features.db.max_connections and run `hearth apply`.\nlisten_addresses = 'localhost, 203.0.113.9'\n"
      . "# every Hearth daemon holds one idle connection: about three per node of the suite, plus the roles (docs/db.md, Connections)\nmax_connections = 200\n", 'conf.d written: the listen addresses and the connection limit (default 200)';
    like slurp("$d/pgetc/18/main/pg_hba.conf"), qr/^local   all   all   peer\nhost    all   all   127\.0\.0\.1\/32   scram-sha-256\n# BEGIN hearth .*\nhost    all             all             203\.0\.113\.0\/24\s+scram-sha-256\nhost\s+all\s+all\s+198\.51\.100\.0\/24\s+scram-sha-256\n# END hearth\n$/s, 'pg_hba block appended, the rest kept';
    ok((grep { "@{ $_->{argv} }" =~ /systemctl --no-ask-password restart -- postgresql\.service/ } @cmds), 'restart command');
    @cmds = ();
    is_deeply [ grep { /listens|restarted/ } $mn->reconcile ], [], 'second run: nothing' or diag explain [ $mn->reconcile ];
    my $back = Hearth::DB->new(cli => cli_stub($cfg), name => 'db', config => $cfg, fcfg => { enabled => 1 }, runner => $runner, connect => sub { $fake });
    @ch = $back->reconcile;
    like "@ch", qr/postgres listens on localhost only, max_connections 200.*restarted postgresql/, 'closed again when the config drops listen/allow';
    like slurp("$d/pgetc/18/main/conf.d/hearth.conf"), qr/^listen_addresses = 'localhost'\n.*\nmax_connections = 200\n$/m, 'conf.d stays, with the loopback and the limit'; unlike slurp("$d/pgetc/18/main/pg_hba.conf"), qr/hearth/, 'pg_hba block removed';
}
# ---- features.db.max_connections (docs/db.md "Connections"): into conf.d with a restart; the doctor's survey of the connections
# in use by role and client node (a note from 80 %, a problem from 95 %), the pending restart when postgres still runs the old
# limit, db.prom for the metrics server, and the verb that restarts
{
    my @journal;
    my $mc = sub (%f) { Hearth::DB->new(cli => cli_stub($cfg), name => 'db', config => $cfg, fcfg => { enabled => 1, %f }, runner => $runner, connect => sub { $fake }, journal => sub (@l) { push @journal, @l }) };
    like join("\n", @{ $mc->(max_connections => 'lots')->check->{problems} }), qr/^max_connections must be a whole number of connections, at least 10 \(the default is 200: about three per node of the suite, plus the roles\)$/m, 'a bad value is a problem';
    like join("\n", @{ $mc->(max_connections => 5)->check->{problems} }), qr/max_connections must be a whole number/, 'too small too';
    like join("\n", @{ $mc->(lock_wait_seconds => 'soon')->check->{problems} }), qr/^lock_wait_seconds must be a whole number of seconds, at least 5 \(the default is 60: how long an apply waits at a database lock that another node holds\)$/m, 'lock_wait_seconds: a word is a problem';
    like join("\n", @{ $mc->(lock_wait_seconds => 2)->check->{problems} }), qr/lock_wait_seconds must be a whole number/, 'under 5 too';
    is $mc->(lock_wait_seconds => 90)->lock_wait_seconds, 90, 'a good value is the deadline';
    is $mc->(max_connections => 300)->max_connections, 300, 'the value'; is $mc->()->max_connections, 200, 'the default';
    @cmds = ();
    my @ch = $mc->(max_connections => 300)->reconcile;
    like "@ch", qr/postgres listens on localhost only, max_connections 300.*restarted postgresql/, 'a changed limit: written and postgres restarted (the pool of one: seconds)' or diag explain \@ch;
    like slurp("$d/pgetc/18/main/conf.d/hearth.conf"), qr/^max_connections = 300\n$/m, 'conf.d carries it';
    ok((grep { "@{ $_->{argv} }" =~ /systemctl --no-ask-password restart -- postgresql\.service/ } @cmds), 'the restart ran');
    @cmds = ();
    is_deeply [ grep { /listens|restarted/ } $mc->(max_connections => 300)->reconcile ], [], 'again: nothing';
    $mc->()->reconcile;                                                   # back to 200
    # the survey: quiet below 80 %
    $survey{rows} = "hearth|203.0.113.5|60\npdns|203.0.113.7|40\nbadips|203.0.113.8|30\nhearth|203.0.113.9|20\n";   # 150 of 200
    my $r = $mc->()->check;
    is_deeply [ @$r{qw(problems notes)} ], [ [], [] ], '150 of 200: nothing to say' or diag explain $r;
    ok !-e "$d/textfile/db.prom", 'no textfile directory: no db.prom, no complaint';
    mkdir "$d/textfile";
    $mc->()->check;
    is slurp("$d/textfile/db.prom"), join("\n",
        '# HELP hearth_db_max_connections The max_connections this node\'s PostgreSQL runs with.', '# TYPE hearth_db_max_connections gauge', 'hearth_db_max_connections 200',
        '# HELP hearth_db_max_connections_configured features.db.max_connections as hearth apply set it; a difference from the running value is a pending restart.', '# TYPE hearth_db_max_connections_configured gauge', 'hearth_db_max_connections_configured 200',
        '# HELP hearth_db_connections_used Client connections open on this node\'s PostgreSQL (pg_stat_activity, client backends).', '# TYPE hearth_db_connections_used gauge', 'hearth_db_connections_used 150',
        '# HELP hearth_db_connections Client connections by database role and by the client\'s address (local: over the socket).', '# TYPE hearth_db_connections gauge',
        'hearth_db_connections{role="hearth",client="203.0.113.5"} 60', 'hearth_db_connections{role="pdns",client="203.0.113.7"} 40', 'hearth_db_connections{role="badips",client="203.0.113.8"} 30', 'hearth_db_connections{role="hearth",client="203.0.113.9"} 20') . "\n",
        'db.prom: the running and configured limits, the connections in use, one series per role and client' or diag slurp("$d/textfile/db.prom");
    # 80 %: a note with the five biggest holders and the rest counted
    $survey{rows} .= "mail|203.0.113.6|10\nhearth|local|5\n";          # 165 of 200
    $r = $mc->()->check;
    is_deeply $r->{problems}, [], '165 of 200: no problem';
    is_deeply $r->{notes}, [ "database connections: 165 of 200 in use (82 %; the last 3 are the superuser's): hearth from 203.0.113.5: 60, pdns from 203.0.113.7: 40, badips from 203.0.113.8: 30, hearth from 203.0.113.9: 20, mail from 203.0.113.6: 10 and 5 more -- features.db.max_connections raises the limit (about three per node of the suite, plus the roles)" ], 'a note from 80 %, the holders by role and client node' or diag explain $r;
    # 95 %: a problem
    $survey{rows} = "hearth|203.0.113.5|120\npdns|203.0.113.7|72\n";   # 192 of 200
    $r = $mc->()->check;
    is_deeply $r->{problems}, [ "database connections: 192 of 200 in use (96 %; the last 3 are the superuser's): hearth from 203.0.113.5: 120, pdns from 203.0.113.7: 72 -- features.db.max_connections raises the limit (about three per node of the suite, plus the roles)" ], 'a problem from 95 %' or diag explain $r;
    is_deeply $r->{notes}, [], 'and not a note as well';
    like slurp("$d/textfile/db.prom"), qr/^hearth_db_connections_used 192$/m, 'db.prom follows';
    # postgres still runs the old limit: a note while there is room, a problem past 80 % of what runs
    $survey{max} = 100; $survey{rows} = "hearth|203.0.113.5|30\n";
    $r = $mc->()->check;
    is_deeply [ @$r{qw(problems notes)} ], [ [], [ 'max_connections 200 is set but PostgreSQL still runs with 100: `sudo hearth db restart` applies it (postgresql restarts, a few seconds)' ] ], 'the configured limit not running yet: a note' or diag explain $r;
    my $prom = slurp("$d/textfile/db.prom");
    like $prom, qr/^hearth_db_max_connections 100$/m, 'db.prom shows the running limit...'; like $prom, qr/^hearth_db_max_connections_configured 200$/m, '... and the configured one';
    $survey{rows} = "hearth|203.0.113.5|85\n";
    $r = $mc->()->check;
    is_deeply $r->{problems}, [ 'max_connections 200 is set but PostgreSQL still runs with 100: `sudo hearth db restart` applies it (postgresql restarts, a few seconds)' ], 'past 80 % of the running limit the pending restart is a problem' or diag explain $r;
    is_deeply $r->{notes}, [ "database connections: 85 of 100 in use (85 %; the last 3 are the superuser's): hearth from 203.0.113.5: 85 -- features.db.max_connections raises the limit (about three per node of the suite, plus the roles)" ], 'and the 85 % stays a note (a problem from 95 %)';
    # the verb: a plain restart; --pending asks pg_settings first
    @cmds = (); @journal = ();
    is $mc->()->cmd_restart, 0, 'hearth db restart';
    is_deeply [ map { "@{ $_->{argv} }" } grep { $_->{argv}[0] eq 'systemctl' } @cmds ], [ 'systemctl --no-ask-password restart -- postgresql.service' ], 'restarts postgresql.service';
    is_deeply \@journal, [ 'restart: systemctl restart postgresql.service -> ok' ], 'and says so in the journal';
    @cmds = (); @journal = ();
    is $mc->()->cmd_restart('--pending'), 0, '--pending with nothing pending';
    ok !(grep { $_->{argv}[0] eq 'systemctl' } @cmds), 'no restart'; is_deeply \@journal, [], 'nothing journaled';
    $survey{pending} = 1; @cmds = ();
    $mc->()->cmd_restart('--pending');
    ok((grep { $_->{argv}[0] eq 'systemctl' } @cmds), '--pending with a setting waiting: restarts');
    like exception(sub { $mc->()->cmd_restart('--now') }), qr/usage: hearth db: unknown option '--now'/, 'a stray option is a usage error';
    %survey = (max => 200, rows => '', pending => 0);
    unlink "$d/textfile/db.prom";
}
my $pm = Hearth::DB->new(cli => cli_stub($cfg), name => 'db', config => $cfg, fcfg => { enabled => 1, manager => 'patroni' }, runner => $runner, http => sub { { status => 599 } });
like exception(sub { $pm->reconcile }), qr/not among features\.db\.cluster\.members/, 'patroni without a cluster block: reconcile refuses (the rest: t/47-patroni.t)';
is $pm->status_text, 'patroni: not running', 'patroni status text';
$pg{lsclusters} = '';
like exception(sub { $mod->reconcile }), qr/no online postgresql cluster yet/, 'reconcile waits for a cluster';
$pg{lsclusters} = "18  main    5432 down   postgres /var/lib/postgresql/18/main /var/log/x.log\n";
like exception(sub { $mod->reconcile }), qr/18\/main down/, 'reports a down cluster';
is $mod->status_text, 'pg 18/main :5432 down', 'status text shows down';

# ---- Apply runs a module's reconcile after enable, not at boot
{
    package Hearth::Module::DemoDB;
    use parent 'Hearth::Module';
    our @CALLS;
    our $FAIL = 0;
    sub reconcile ($self) { push @CALLS, 'reconcile'; die "demo setup broke\n" if $FAIL; return ('set up') }
}
$INC{'Hearth/Module/DemoDB.pm'} = 1;
my @sys;
my $sysrunner = sub (@cmd) {
    pop @cmd if ref $cmd[-1];
    push @sys, join ' ', @cmd;
    return (0, "LoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=\nFragmentPath=\n", '') if $cmd[0] eq 'systemctl' && grep { $_ eq 'show' } @cmd;
    return (1, '', 'no packages found') if $cmd[0] eq 'dpkg-query';
    return (0, '', '');
};
spew_atomic("$d/config.d/demo.yml", "features:\n  demo:\n    enabled: true\n");
my $demo = Hearth::Module::DemoDB->new(name => 'demo', config => $cfg, fcfg => { enabled => 1 });
sub world (%o) {
    my $c = Hearth::Config->new(conf_path => "$d/hearth.conf");
    return Hearth::Apply->new(config => $c, features => Hearth::Features->new(dir => "$d/features"),
        systemd => Hearth::Systemd->new(runner => $sysrunner, etc_dir => "$d/etc"), node => Hearth::Node->new(runner => $sysrunner, proc => "$d/noproc"),
        state => Hearth::State->new(path => "$d/state/state.yml"), only => ['demo'], modules => sub ($n) { $demo }, %o);
}
my $r = world()->run;
is_deeply $r->{errors}, [], 'no errors' or diag explain $r;
is_deeply \@Hearth::Module::DemoDB::CALLS, ['reconcile'], 'reconcile called after an interactive enable';
like "@{ $r->{changed} }", qr/demo: set up/, 'its changes reported';
@Hearth::Module::DemoDB::CALLS = ();
$r = world(install => 0)->run;
is_deeply \@Hearth::Module::DemoDB::CALLS, [], 'not called at boot (--boot / --no-install)';
$Hearth::Module::DemoDB::FAIL = 1;
$r = world()->run;
like "@{ $r->{errors} }", qr/^demo: demo setup broke$/m, 'a failing reconcile is an error, not a crash' or diag explain $r;

# a full apply runs the collecting features (web, dns) after the others
$Hearth::Module::DemoDB::FAIL = 0;
{
    package Hearth::Module::Collector;
    use parent 'Hearth::Module';
    sub reconcile_after_others { 1 }
    sub reconcile ($self) { push @Hearth::Module::DemoDB::CALLS, 'collector'; return () }
}
$INC{'Hearth/Module/Collector.pm'} = 1;
spew_atomic("$d/features/aaa.yml", "name: aaa\nsummary: sorts first\nmodule: Hearth::Module::Collector\n");
spew_atomic("$d/config.d/aaa.yml", "features:\n  aaa:\n    enabled: true\n");
my $collector = Hearth::Module::Collector->new(name => 'aaa', config => $cfg, fcfg => { enabled => 1 });
@Hearth::Module::DemoDB::CALLS = ();
world(only => undef, modules => sub ($n) { $n eq 'aaa' ? $collector : $demo })->run;
is_deeply \@Hearth::Module::DemoDB::CALLS, [ 'reconcile', 'collector' ], 'the collector reconciles after the feature that sorts before it';

sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }
# what superuser SQL looks like on psql's stdin: one transaction under the catalog lock, with the deadline (Hearth::DB::_under_catalog_lock)
sub locked ($sql, $wait = 60) { return "BEGIN;\nSET LOCAL lock_timeout = '${wait}s';\nSELECT pg_advisory_xact_lock(hashtext('hearth.catalog')) AS locked \\gset\n${sql}COMMIT;\n" }

# ---- liveness: postgresql running with no cluster online, or unreachable as the suite role
{
    local $pg{lsclusters} = "18  main    5432 online postgres /var/lib/postgresql/18/main /var/log/postgresql/postgresql-18-main.log\n";
    my $lm = Hearth::DB->new(cli => cli_stub($cfg), name => 'db', config => $cfg, fcfg => { enabled => 1 }, runner => $runner, connect => sub { $fake });
    is_deeply $lm->check->{problems}, [], 'online and reachable: no problem';
    { local $pg{lsclusters} = "18  main    5432 down   postgres /var/lib/postgresql/18/main /var/log/postgresql/postgresql-18-main.log\n";
      like join("\n", @{ $lm->check->{problems} }), qr/postgresql is running but no cluster is online/, 'no cluster online' }
    my $dead = Hearth::DB->new(cli => cli_stub($cfg), name => 'db', config => $cfg, fcfg => { enabled => 1 }, runner => $runner, connect => sub { die "cannot connect to the database hearth on 127.0.0.1:5432 as hearth: connection refused\n" });
    like join("\n", @{ $dead->check->{problems} }), qr/cannot connect to the database as the suite role: cannot connect to the database hearth on 127\.0\.0\.1:5432 as hearth: connection refused/, 'unreachable as the suite role';
}


# ---- an unprivileged `hearth status` cannot read the password: the connection check is skipped, not failed
{
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n  password_file: $d/secrets/nonexistent.password\n");
    my $cfgu = Hearth::Config->new(conf_path => "$d/hearth.conf");
    local $pg{lsclusters} = "18  main    5432 online postgres /var/lib/postgresql/18/main /var/log/postgresql/postgresql-18-main.log\n";
    my $um = Hearth::DB->new(cli => cli_stub($cfgu), name => 'db', config => $cfgu, fcfg => { enabled => 1 }, runner => $runner, connect => sub { die "must not be called\n" });
    is_deeply [ grep { /connect/ } @{ $um->check->{problems} } ], [], 'no connection check without a readable secret';
    ok !Hearth::DB::Client::secret_readable($cfgu->load), 'secret not readable';
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
}

# ---- forget: hearth's lines leave the cluster's files; the cluster is the data, dropped only with --data
{
    local $pg{lsclusters} = "18  main    5432 down postgres /var/lib/postgresql/18/main /var/log/postgresql/postgresql-18-main.log\n";
    mkdir "$d/pgetc/18/main/conf.d"; spew_atomic("$d/pgetc/18/main/conf.d/hearth.conf", "listen_addresses = 'localhost, 203.0.113.9'\n");
    spew_atomic("$d/pgetc/18/main/pg_hba.conf", "local all all peer\n# BEGIN hearth (features.db.allow) -- do not edit between the markers\nhost all all 203.0.113.0/24 scram-sha-256\n# END hearth\n");
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
    my $cfg2 = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $fm = Hearth::DB->new(cli => cli_stub($cfg2), name => 'db', config => $cfg2, fcfg => { enabled => 0 }, runner => $runner);
    my @c = $fm->forget;
    like "@c", qr/removed \Q$d\E\/pgetc\/18\/main\/conf\.d\/hearth\.conf removed hearth's lines from \Q$d\E\/pgetc\/18\/main\/pg_hba\.conf config\.d\/database\.yml still points at 127\.0\.0\.1/, 'file, hba block, a word about database.yml' or diag explain \@c;
    ok !-e "$d/pgetc/18/main/conf.d/hearth.conf", 'file gone'; is slurp("$d/pgetc/18/main/pg_hba.conf"), "local all all peer\n", 'only hearth\'s lines left the hba';
    my @data = $fm->data;
    is_deeply [ map { $_->{path} } @data ], [ '/var/lib/postgresql/18/main', "$d/secrets/db.password", "$d/secrets/db.superuser.password" ], 'the cluster, then the passwords (the role\'s, the superuser\'s)';
    like $data[0]{what}, qr/the suite's whole database, every feature's schema/, 'the cluster is explained';
    @cmds = ();
    my @fd = $fm->forget_data;
    like "@fd", qr/dropped cluster 18\/main \(\/var\/lib\/postgresql\/18\/main\) removed the hearth role's password/, '--data drops the cluster and the password' or diag explain \@fd;
    ok((grep { "@{$_->{argv}}" eq 'pg_dropcluster --stop 18 main' } @cmds), 'pg_dropcluster --stop');
    ok !-e "$d/secrets/db.password", 'password gone';
    like join("\n", map { $_->{what} } Hearth::DB->new(cli => cli_stub($cfg2), name => 'db', config => $cfg2, fcfg => { enabled => 0, manager => 'patroni' }, runner => $runner)->data), qr/this member's copy of the PostgreSQL cluster 18\/main \(the other members keep theirs\)/, 'under patroni the cluster is one member\'s copy';
    spew_atomic("$d/secrets/db.password", "pw\n", 0600);
}

# ---- the superuser of a database elsewhere (docs/db.md, "Roles of the features on a shared database"): psql over the
# network as postgres with the cluster's superuser password in that child's environment -- never on a command line --,
# the features' roles made with this node's password, never re-passworded on a database this node does not host
{
    local $pg{lsclusters} = '';                                                   # no cluster here
    delete $ENV{PGPASSWORD};
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 203.0.113.30\n  port: 5432\n  name: hearth\n  user: hearth\n  password_file: $d/secrets/db.password\n");
    my $cfgr = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my ($suf, $rolef) = ("$d/secrets/db.superuser.password", "$d/secrets/dns.password");
    unlink $suf;
    my (%role_err, @tried);
    my $rm = Hearth::DB->new(cli => cli_stub($cfgr), name => 'db', config => $cfgr, fcfg => {}, runner => $runner,
                             role_connect => sub ($role, $pw, $db) { push @tried, [ $role, $pw, $db ]; return $role_err{$role} });
    my ($su, $why) = $rm->superuser_access;
    ok !$su, 'no superuser without the secret';
    is $why, "no password for the superuser of the database on 203.0.113.30 here: hearth import from a node of the suite brings $suf", 'the reason names the fix';
    like exception(sub { $rm->superuser_sql('SELECT 1') }), qr/^cannot run SQL as the database superuser: no password for the superuser of the database on 203\.0\.113\.30 here: hearth import/, 'superuser SQL dies with it';
    is $rm->superuser_value('SELECT 1'), undef, 'superuser_value: undef'; is $rm->role_exists('pdns'), 0, 'role_exists: 0';
    spew_atomic($suf, "su-secret\n", 0600);
    ($su, $why) = $rm->superuser_access;
    is_deeply $su, { via => 'remote', host => '203.0.113.30', port => 5432, password_file => $suf }, 'with the secret: the configured database as postgres';
    @cmds = (); %remote = ();
    $rm->superuser_sql("CREATE SCHEMA x;\n", 'hearth');
    is_deeply $cmds[-1]{argv}, [ 'psql', '-X', '-q', '-v', 'ON_ERROR_STOP=1', '-h', '203.0.113.30', '-p', 5432, '-U', 'postgres', '-d', 'hearth', '-f', '-' ], 'psql over the network as postgres, the SQL on stdin';
    is $cmds[-1]{pgpassword}, 'su-secret', 'the superuser password in that child\'s environment';
    is $cmds[-1]{stdin}, locked("CREATE SCHEMA x;\n"), 'the SQL in one transaction: the deadline, the catalog lock (hearth.catalog), the statements, COMMIT';
    $rm->superuser_sql("CREATE DATABASE roundcube OWNER roundcube TEMPLATE template0;\n");
    is $cmds[-1]{stdin}, "CREATE DATABASE roundcube OWNER roundcube TEMPLATE template0;\n", 'CREATE DATABASE alone: no transaction, no lock (PostgreSQL refuses it inside one)';
    $rm->superuser_sql("CREATE ROLE rc LOGIN;\nCREATE DATABASE rc OWNER rc;\n");
    is $cmds[-1]{stdin}, locked("CREATE ROLE rc LOGIN;\n") . "CREATE DATABASE rc OWNER rc;\n", '... with other statements: those under the lock, the database after the COMMIT';
    {
        my $rw = Hearth::DB->new(cli => cli_stub($cfgr), name => 'db', config => $cfgr, fcfg => { lock_wait_seconds => 7 }, runner => $runner, sleep => sub { die "no wait\n" });
        $rw->superuser_sql("GRANT USAGE ON SCHEMA identity TO mail;\n", 'hearth');
        is $cmds[-1]{stdin}, locked("GRANT USAGE ON SCHEMA identity TO mail;\n", 7), 'features.db.lock_wait_seconds is the transaction\'s lock_timeout';
        @cmds = ();
        local $remote{rc} = 3; local $remote{err} = "psql:<stdin>:3: ERROR:  canceling statement due to lock timeout\n";
        is exception(sub { $rw->superuser_sql("GRANT USAGE ON SCHEMA identity TO mail;\n", 'hearth') }), "waited 7 s for the database lock on the roles and grants, another node's hearth apply holds it -- run hearth apply again, or raise features.db.lock_wait_seconds\n", 'the wait ran out: the plain error, which lock, what to do';
        is scalar(grep { $_->{argv}[0] eq 'psql' } @cmds), 1, '... once: a deadline is not a race, no retry';
    }
    unlike "@{ $cmds[-1]{argv} }", qr/su-secret/, 'never on the command line'; ok !exists $ENV{PGPASSWORD}, 'and gone from ours afterwards';
    is $rm->superuser_value("SELECT count(*) FROM pg_roles WHERE rolname = 'pdns'"), '0', 'a value the same way';
    is_deeply [ @{ $cmds[-1]{argv} }[0 .. 10] ], [ 'psql', '-X', '-At', '-h', '203.0.113.30', '-p', 5432, '-U', 'postgres', '-d', 'postgres' ], 'the value query over the network';
    { local $remote{rc} = 127; like exception(sub { $rm->superuser_sql('SELECT 1') }), qr/^superuser SQL failed: psql is not installed here: apt install postgresql-client/, 'psql missing on this node: says which package' }
    { local $remote{rc} = 3; local $remote{err} = "ERROR: syntax error at or near \"x\"\nLINE 1: CREATE ROLE x LOGIN PASSWORD 'hunter2'\n";
      like exception(sub { $rm->superuser_sql("CREATE ROLE x LOGIN PASSWORD 'hunter2';\n") }), qr/PASSWORD '\.\.\.'/, 'a password psql echoes back in an error is blanked'; }
    # two nodes applying at once: PostgreSQL refuses the loser of a catalog race with "tuple concurrently updated" -- the
    # statement is run again after a short wait, a few times, before it is an error (seen on two mail nodes, gap 1)
    {
        my @slept;
        my $rr = Hearth::DB->new(cli => cli_stub($cfgr), name => 'db', config => $cfgr, fcfg => {}, runner => $runner, sleep => sub { push @slept, $_[0] });
        @cmds = (); $remote{flaky} = 2;
        is $rr->superuser_sql("GRANT USAGE ON SCHEMA identity TO mail;\n", 'hearth'), '', 'the GRANT goes through on the third try';
        is scalar(grep { $_->{argv}[0] eq 'psql' } @cmds), 3, 'psql ran three times'; is_deeply \@slept, [ 0.5, 1 ], 'with a short wait between (0.5 s, then 1 s)';
        @cmds = (); @slept = (); $remote{flaky} = 99;
        like exception(sub { $rr->superuser_sql("GRANT USAGE ON SCHEMA identity TO mail;\n", 'hearth') }), qr/^superuser SQL failed: ERROR:  tuple concurrently updated \(another node was changing the same catalog row at the same moment, 4 retries; run hearth apply again\)$/, 'still racing after the retries: the error says what happened and what to do';
        is scalar(grep { $_->{argv}[0] eq 'psql' } @cmds), 5, 'one try and four retries'; is scalar @slept, 4, 'four waits';
        @cmds = (); @slept = (); $remote{flaky} = 0;
        { local $remote{rc} = 3; local $remote{err} = "ERROR:  syntax error at or near \"x\"\n"; like exception(sub { $rr->superuser_sql("x;\n") }), qr/syntax error/, 'any other error fails at once' }
        is scalar(grep { $_->{argv}[0] eq 'psql' } @cmds), 1, '... no retry'; is_deeply \@slept, [], 'no wait';
    }
    # ensure_role: made with this node's password when it is missing there
    @cmds = ();
    is_deeply [ $rm->ensure_role('pdns', password => 'rolepw', new => 1, file => $rolef, sql => "ALTER ROLE pdns SET search_path = pdns;\n") ], ['created database role pdns on 203.0.113.30'], 'remote: the role is made';
    is $cmds[-1]{stdin}, locked("CREATE ROLE pdns LOGIN PASSWORD 'rolepw';\nALTER ROLE pdns SET search_path = pdns;\n"), 'the password on stdin, the extra SQL after it, under the lock';
    # exists and this node's file opens it: nothing -- a file just made here included (never ALTER ROLE on a database elsewhere)
    @cmds = (); @tried = ();
    is_deeply [ $rm->ensure_role('pdns', password => 'rolepw', new => 1, file => $rolef) ], [], 'remote: exists and opens: nothing to do';
    ok !(grep { ($_->{stdin} // '') =~ /ALTER ROLE/ } @cmds), 'no ALTER ROLE on a database this node does not host';
    is_deeply \@tried, [ [ 'pdns', 'rolepw', undef ] ], 'the file was tried against the role instead';
    # exists with another password (another node made it; its secret is not here): refused, with the fix
    $role_err{pdns} = 'FATAL: password authentication failed for user "pdns"';
    like exception(sub { $rm->ensure_role('pdns', password => 'rolepw', new => 1, file => $rolef) }), qr/^the pdns role exists on 203\.0\.113\.30 with another password than \Q$rolef\E has: hearth import from a node that has it \(every node that uses the role carries the same password, docs\/db\.md\)$/, 'remote: another password is refused, with the fix';
    ok !(grep { ($_->{stdin} // '') =~ /ALTER ROLE/ } @cmds), 'still no ALTER ROLE';
    $role_err{pdns} = 'no pg_hba.conf entry for host "203.0.113.9", user "pdns"';
    like exception(sub { $rm->ensure_role('pdns', password => 'rolepw', file => $rolef) }), qr/^the pdns role exists on 203\.0\.113\.30 but cannot connect from here: no pg_hba\.conf entry/, 'remote: any other refusal is reported as it is';
    # the doctor's line, for the feature's check()
    spew_atomic($rolef, "rolepw\n", 0600);
    is_deeply [ $rm->role_doctor('pdns', file => $rolef) ], [ 'the pdns role cannot connect to the database on 203.0.113.30:5432 (no pg_hba.conf entry for host "203.0.113.9", user "pdns")' ], 'doctor: the role cannot connect, as it is';
    $role_err{pdns} = 'FATAL: password authentication failed for user "pdns"';
    is_deeply [ $rm->role_doctor('pdns', file => $rolef) ], [ 'the pdns role cannot connect to the database on 203.0.113.30:5432 (FATAL: password authentication failed for user "pdns"): sudo hearth apply makes the role, or says that it exists with another password' ], 'doctor: with the superuser at hand, apply is the fix';
    unlink $suf;
    is_deeply [ $rm->role_doctor('pdns', file => $rolef) ], [ "the pdns role cannot connect to the database on 203.0.113.30:5432 (FATAL: password authentication failed for user \"pdns\"); this node cannot make it: no password for the superuser of the database on 203.0.113.30 here: hearth import from a node of the suite brings $suf, then sudo hearth apply" ], 'doctor: without it, the import first';
    delete $role_err{pdns};
    is_deeply [ $rm->role_doctor('pdns', file => $rolef) ], [], 'doctor: quiet when the role connects';
    is_deeply [ $rm->role_doctor('pdns', file => "$d/secrets/none") ], [], 'doctor: quiet without a readable secret (an unprivileged hearth status)';
    # no superuser at all: the role must exist and open with the file
    is_deeply [ $rm->ensure_role('pdns', password => 'rolepw', file => $rolef) ], [], 'no superuser, the role opens: fine';
    $role_err{pdns} = 'FATAL: password authentication failed for user "pdns"';
    like exception(sub { $rm->ensure_role('pdns', password => 'rolepw', new => 1, file => $rolef) }), qr/^the pdns role cannot connect to the database on 203\.0\.113\.30:5432 \(FATAL: password authentication failed for user "pdns"\); this node cannot make or fix it: no password for the superuser of the database on 203\.0\.113\.30 here: hearth import from a node of the suite brings \Q$suf\E$/, 'no superuser, the role does not open: the import is the fix';
    delete $role_err{pdns};
    # the local path is as it was: a cluster here wins, runuser over the socket, a new file sets the password of a role that exists
    { local $pg{lsclusters} = "18  main    5432 online postgres /var/lib/postgresql/18/main /var/log/x.log\n";
      my ($l) = $rm->superuser_access; is_deeply $l, { via => 'local', port => 5432 }, 'a cluster here: local access';
      @cmds = (); %local_roles = ();
      is_deeply [ $rm->ensure_role('pdns', password => 'rolepw', new => 1, file => $rolef) ], ['created database role pdns'], 'local: made';
      is_deeply [ @{ $cmds[-1]{argv} }[0 .. 4] ], [ 'runuser', '-u', 'postgres', '--', 'psql' ], 'via runuser as before'; ok !defined $cmds[-1]{pgpassword}, 'no PGPASSWORD on the local path';
      is_deeply [ $rm->ensure_role('pdns', password => 'rolepw', new => 1, file => $rolef) ], ['set the pdns role password'], 'local: a new file sets the password of a role that exists (the other nodes import from here)';
      is $cmds[-1]{stdin}, locked("ALTER ROLE pdns WITH LOGIN PASSWORD 'rolepw';\n"), 'by ALTER ROLE on stdin';
      is_deeply [ $rm->ensure_role('pdns', password => 'rolepw', file => $rolef) ], [], 'local: exists, the file is not new: nothing';
      is_deeply [ $rm->role_doctor('pdns', file => $rolef) ], [], 'doctor: nothing on the node of the cluster (its own doctor speaks)';
    }
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
    unlink $rolef;
}

done_testing;
