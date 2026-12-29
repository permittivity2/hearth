package Hearth::DB::Client;
use v5.36;
use DBI;
use Hearth::Util qw(read_secret);

# The realm's database connection, from the top-level `database:` block of the
# config (written by `hearth db init`, or by hand for a remote cluster):
#
#   database:
#     host: 127.0.0.1            # or a pgbouncer/VIP address
#     port: 5432
#     name: hearth
#     user: hearth
#     password_file: /etc/hearth/secrets/db.password   # root, 0600; read at connect
#
# Every module that needs the database goes through here; nothing else builds a
# DSN. connect() dies with a one-line message (never the password).

sub settings ($cfg) {
    my $db = $cfg->{database};
    die "no database configured: `sudo hearth enable db` provisions a local one, or set database: in /etc/hearth/hearth.conf for a remote cluster\n"
        unless ref $db eq 'HASH' && %$db;
    return {
        host => $db->{host} // '127.0.0.1', port => $db->{port} // 5432,
        name => $db->{name} // 'hearth', user => $db->{user} // 'hearth',
        password_file => $db->{password_file},
    };
}

sub dsn ($s) { return "dbi:Pg:dbname=$s->{name};host=$s->{host};port=$s->{port};connect_timeout=5" }   # a dead host must not hang doctor

# Can this process read the password it would need? Unprivileged `hearth status` must not
# report "cannot connect" just because the secret is root-only.
sub secret_readable ($db) {
    my $s = settings($db);
    return 1 unless defined $s->{password_file};
    return -r $s->{password_file} ? 1 : 0;
}

# Problems with the block, offline (for `hearth status`); empty = fine.
sub validate ($db) {
    return ('database must be a mapping (host, port, name, user, password_file)') unless ref $db eq 'HASH';
    my @p;
    push @p, "database.host '$db->{host}' is not a host name or address"
        if defined $db->{host} && $db->{host} !~ /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?)+$|^[0-9a-fA-F:.]+$/;
    push @p, "database.port must be 1-65535" if defined $db->{port} && ($db->{port} !~ /^\d+$/ || $db->{port} < 1 || $db->{port} > 65535);
    for my $k (qw(name user)) {
        push @p, "database.$k '$db->{$k}' is not a plain identifier" if defined $db->{$k} && $db->{$k} !~ /^[a-z_][a-z0-9_]*$/;
    }
    if (defined $db->{password_file}) {
        my $f = $db->{password_file};
        my @st = stat $f;
        if (!@st) { push @p, "database.password_file $f does not exist" if $!{ENOENT} || $!{ENOTDIR} }   # EACCES: cannot tell
        elsif (!-f _) { push @p, "database.password_file $f is not a regular file" }
        elsif ($st[2] & 0027) { push @p, "database.password_file $f is readable by others or group-writable (chmod 0600, or 0640 for the hearth group)" }
    }
    return @p;
}

# %o: attr (DBI attributes), dbname (another database of the same cluster as the same role: the webmail's
# `roundcube`, where `hearth apply` on a webmail node grants the realm's role Roundcube's identities -- Hearth::Webmail::Identities)
sub connect ($class, $cfg, %o) {
    my $s = settings($cfg);
    $s->{name} = $o{dbname} if defined $o{dbname} && $o{dbname} =~ /^[a-z_][a-z0-9_]*$/;
    my $pw = defined $s->{password_file} ? read_secret($s->{password_file}) : undef;
    my $dbh = eval {
        # AutoInactiveDestroy: hearth forks for every command it runs (Hearth::Util::run_cmd) and a child that
        # ends as Perl instead of exec'ing (a missing binary, a failed dup) would otherwise close the parent's
        # connection on its way out -- seen as "no connection to the server" later in the same apply.
        DBI->connect(dsn($s), $s->{user}, $pw, { RaiseError => 1, PrintError => 0, AutoCommit => 1, AutoInactiveDestroy => 1, pg_enable_utf8 => 1, %{ $o{attr} // {} } });
    };
    die "cannot connect to the database $s->{name} on $s->{host}:$s->{port} as $s->{user}: " . clean_error($@ || $DBI::errstr // 'unknown error') . "\n" unless $dbh;
    $dbh->do('SET client_min_messages TO warning');     # no NOTICE chatter from IF NOT EXISTS and friends
    return $dbh;
}

# a DBI error as one line, without the DSN and the file/line
sub clean_error ($e) { $e = "$e"; $e =~ s/\s+/ /g; $e =~ s/\s*at \S+ line \d+\.?\s*$//; $e =~ s/^DBI connect\([^)]*\) failed: //; return $e }

1;
