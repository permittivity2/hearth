package Hearth::BadIPs;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use Hearth::Util qw(run_cmd slurp spew_atomic errmsg bool read_secret write_secret);

# Feature module `badips`: bad-ips -- the distributed ban list (attacks detected
# in the logs, the addresses dropped with nftables and shared between nodes
# through one database) -- on this node, driven by Hearth. The package is its
# own project (it is in the Hearth apt repo, next to hearthd):
# Hearth installs it, writes its role-mode configuration from the suite's
# config and the enabled features, gives it a login and a schema on the suite
# database, and gates its daemon like every other feature. Every Hearth node
# that points at the same suite database shares one ban list.
#
#   features:
#     badips:
#       enabled: true
#       role: block                # block:  detect, report, and drop listed addresses (default)
#                                  # watch:  block, but dry-run -- logs what it would drop
#                                  # report: detect and report to the shared list, never drop
#                                  # off:    installed and configured, switched off
#       interfaces: [eth0]         # block role: drop on these interfaces only (default: every interface)
#       never_block: [203.0.113.0/24]    # never banned -- besides the private and loopback ranges, the
#                                        # firewall feature's admin_nets and trusted_nets, fleet.nodes
#                                        # and the database host, which are never banned anyway
#       never_block_v6: [2001:db8::/32]
#
# Files under /usr/local/etc/badips.d/ (root:badips 0640): 94-role.conf (the
# name the fleet's orchestrator uses too, so hearth replaces its file on a node
# that had one), 95-hearth-never-block.conf, 96-hearth-db.conf (only when the
# role uses the list), 97-hearth-rules.conf (the shipped nginx rules pointed at
# the web feature's logs). The package's own 10-80 files stay as shipped; the
# fleet orchestrator's 95-fleet.conf / 96-fleet-db.conf leftovers are removed
# (they would set the same keys twice, which bad-ips refuses). There is no
# /usr/local/etc/badips.conf: that file means standalone mode, and the role
# file -- written before the package is installed -- keeps its postinst from
# setting that up.

use constant HDR => "# Managed by hearth (badips feature) -- do not edit: change features.badips in\n# /etc/hearth/config.d/badips.yml and run `hearth apply`.\n";
use constant NEVER_V4 => [qw(127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 240.0.0.0/4 0.0.0.0/8)];
use constant NEVER_V6 => [qw(::1/128 fe80::/10 fc00::/7 ff00::/8 ::/128)];
use constant ROLES => { block => 1, watch => 1, report => 1, off => 1 };
use constant LEFTOVERS => [qw(95-fleet.conf 96-fleet-db.conf)];     # the fleet orchestrator's files: same keys, so they must go
use constant OLD_OURS  => [qw(94-hearth-role.conf)];                # hearthd 0.28.0 wrote the role under this name
sub _orchestrators ($text) { return ($text // '') =~ /^# Written by \S+ install-orchestrators\/badips-orchestrate\.sh/m ? 1 : 0 }   # the fleet's orchestrator

sub conf_dir    ($self) { return $self->{conf_dir} // $ENV{HEARTH_BADIPS_CONF_DIR} // '/usr/local/etc/badips.d' }
sub conf_main   ($self) { return $self->{conf_main} // $ENV{HEARTH_BADIPS_CONF_MAIN} // '/usr/local/etc/badips.conf' }
sub bin         ($self) { return $self->{bin} // $ENV{HEARTH_BADIPS_BIN} // '/usr/local/sbin/bad_ips' }
sub schema_file ($self) { return $self->{schema_file} // $ENV{HEARTH_BADIPS_SCHEMA} // '/usr/local/share/bad_ips/schema.sql' }
sub secrets_dir { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub password_file { return secrets_dir() . '/badips.password' }
sub runner      ($self) { return $self->{runner} // \&run_cmd }
sub is_root     ($self) { return $self->{is_root} // ($> == 0) }
sub unit        { return 'bad_ips.service' }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner conf_dir conf_main bin schema_file db is_root counts hostname) }

sub verbs ($self) {
    return (
        { name => 'status', args => '[--json]', summary => 'role, the daemon, the shared list', code => 'cmd_status' },
        { name => 'test',   summary => 'bad_ips --test-config: what the daemon makes of its configuration', code => 'cmd_test', root => 1 },
        { name => 'list',   args => '[...]', summary => 'the bans (bad_ips list)', code => 'cmd_list', root => 1 },
        { name => 'ban',    args => '<address> [...]', summary => 'ban an address fleet-wide (bad_ips ban)', code => 'cmd_ban', root => 1 },
        { name => 'unban',  args => '<address> [--hours N] [--reason TEXT]', summary => 'lift a ban fleet-wide and exempt the address for a while (bad_ips unban)', code => 'cmd_unban', root => 1 },
        { name => 'why',    args => '<address>', summary => 'why an address is banned (bad_ips why)', code => 'cmd_why', root => 1 },
    );
}

# ---- config -----------------------------------------------------------------------------

sub _list ($v) { return ref $v eq 'ARRAY' ? @$v : (defined $v && length $v) ? ($v) : () }
sub role       ($self) { return lc($self->fcfg->{role} // 'block') }
sub interfaces ($self) { return _list($self->fcfg->{interfaces}) }
sub uses_list  ($self) { return $self->role ne 'off' }
sub hostname   ($self) { return $self->{hostname} // eval { $self->cli->node->hostname } // 'this node' }

sub db_module ($self) { return $self->{db} // $self->cli->module('db') }
sub firewall  ($self) {
    my $cli = $self->cli or return undef;
    return undef unless eval { $cli->config->is_enabled('firewall') };
    return eval { $cli->module('firewall') };
}
sub web_enabled ($self) { my $cli = $self->cli or return 0; return eval { $cli->config->is_enabled('web') } ? 1 : 0 }

sub _valid_net ($n) {
    return 0 unless defined $n && length $n;
    if ($n =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/) { return 0 if grep { $_ > 255 } $1, $2, $3, $4; return !defined $5 || $5 <= 32 }
    return 0 unless $n =~ /:/ && $n =~ /^[0-9a-f:]+(?:\/(\d{1,3}))?$/i;
    my $bits = $1;
    return (!defined $bits || $bits <= 128) ? 1 : 0;
}
sub _uniq (@l) { my %s; return grep { !$s{$_}++ } @l }

# what is never banned: the private and loopback ranges, the firewall feature's own
# networks, every fleet node, the database host, and what the config adds
sub never_block_v4 ($self) {
    my @n = @{ +NEVER_V4 };
    if (my $fw = $self->firewall) { push @n, grep { !/:/ } ($fw->admin_nets, $fw->trusted_nets) }
    my $cfg = eval { $self->config->load } // {};
    my $fleet = ref $cfg->{fleet} eq 'HASH' ? $cfg->{fleet}{nodes} : undef;
    push @n, grep { /^\d+\.\d+\.\d+\.\d+$/ } (ref $fleet eq 'ARRAY' ? @$fleet : defined $fleet ? ($fleet) : ());
    my $dbh = ref $cfg->{database} eq 'HASH' ? $cfg->{database}{host} : undef;
    push @n, $dbh if defined $dbh && $dbh =~ /^\d+\.\d+\.\d+\.\d+$/;
    push @n, grep { !/:/ } _list($self->fcfg->{never_block});
    return _uniq(map { lc } @n);
}
sub never_block_v6 ($self) {
    my @n = @{ +NEVER_V6 };
    if (my $fw = $self->firewall) { push @n, grep { /:/ } ($fw->admin_nets, $fw->trusted_nets) }
    push @n, grep { /:/ } _list($self->fcfg->{never_block}), _list($self->fcfg->{never_block_v6});
    return _uniq(map { lc } @n);
}

# ---- the files ---------------------------------------------------------------------------

sub role_file  ($self) { return $self->conf_dir . '/94-role.conf' }
sub never_file ($self) { return $self->conf_dir . '/95-hearth-never-block.conf' }
sub db_file    ($self) { return $self->conf_dir . '/96-hearth-db.conf' }
sub rules_file ($self) { return $self->conf_dir . '/97-hearth-rules.conf' }

sub role_text ($self, $role = undef) {
    $role //= $self->role;
    my %line = (block  => "role = block\ndry_run = 0\n", watch => "role = block\ndry_run = 1\n",
                report => "role = report\n", off => "role = off\n");
    my %why  = (block  => 'detects attacks in the logs, reports them to the shared list, drops every listed address',
                watch  => 'WATCH: detects and reports, drops nothing (dry run)',
                report => 'detects and reports to the shared list; never drops',
                off    => 'installed and configured, switched off');
    my @if = $self->interfaces;
    return HDR . "# $why{$role}.\n[global]\n" . $line{$role}
         . (($role eq 'block' || $role eq 'watch') ? 'block_interfaces = ' . join(', ', @if) . "\n" : '')
         . "metrics_dir =\n";
}
sub never_text ($self) {
    return HDR . "# Addresses that are never banned: the private and loopback ranges, the firewall\n# feature's networks, the fleet, the database host, features.badips.never_block.\n[global]\n"
         . 'never_block_cidrs = ' . join(',', $self->never_block_v4) . "\n"
         . 'never_block_cidrs_v6 = ' . join(',', $self->never_block_v6) . "\n";
}
sub db_text ($self, $pw) {
    require Hearth::DB::Client;
    my $s = Hearth::DB::Client::settings($self->config->load);
    return HDR . "# The shared ban list: the suite database, schema badips, as the badips login.\n[global]\n"
         . "db_host = $s->{host}\ndb_port = $s->{port}\ndb_name = $s->{name}\ndb_user = badips\ndb_password = $pw\ndb_schema = badips\ndb_ssl_mode = prefer\n";
}
# the shipped nginx rules, pointed at the web feature's logs: the landing site is the
# default server, so its log is the catch-all (a rule section replaces the shipped one whole)
sub rules_text ($self) {
    return '' unless $self->web_enabled;
    return HDR . "# The shipped nginx rules (60-rules.conf), with the web feature's logs: the landing\n# site is nginx's default server, so its log is the catch-all.\n"
         . "[rule:nginx-probe]\nsource  = /var/log/nginx/access.log, /var/log/nginx/hearth-landing.access.log\nformat  = nginx\n"
         . 'match   = ^(?<ip>[0-9A-Fa-f.:]+) \S+ \S+ \[[^\]]+\] "[A-Z]+ /(?:[A-Za-z0-9_.-]+/)?(?:\.env|\.git/|wp-login\.php|xmlrpc\.php|(?i:phpmyadmin)|cgi-bin/|vendor/phpunit|\.aws/|actuator|boaform|HNAP1)' . "\n"
         . "count   = 3\nwindow  = 600\nban     = 604800\nservice = http\n\n"
         . "[rule:nginx-catchall-flood]\nsource  = /var/log/nginx/hearth-landing.access.log\nformat  = nginx\n"
         . 'match   = ^(?<ip>[0-9A-Fa-f.:]+) \S+ \S+ \[[^\]]+\] "[^"]*" 404(?=\s)' . "\n"
         . "count   = 50\nwindow  = 600\nban     = 86400\nservice = http\n";
}

sub _ours ($text) { return ($text // '') =~ /^# Managed by hearth \(badips feature\)/m ? 1 : 0 }

# write a file when it differs (empty text = must not exist); root:badips 0640 once the group exists
sub _put ($self, $path, $text) {
    my $have = -f $path ? slurp($path) : undef;
    if ($text eq '') {
        return () unless defined $have;
        return ("would remove $path") if $self->dry_run;
        unlink $path or die "cannot remove $path: $!\n";
        return ("removed $path");
    }
    return () if defined $have && $have eq $text;
    return ((defined $have ? 'would update ' : 'would write ') . $path) if $self->dry_run;
    make_path($self->conf_dir) unless -d $self->conf_dir;
    my $gid = (getgrnam('badips'))[2];
    spew_atomic($path, $text, defined $gid ? 0640 : 0644);
    chown 0, $gid, $path if defined $gid && $> == 0;
    $self->{conf_changed} = 1;
    return ((defined $have ? 'updated ' : 'wrote ') . $path);
}

# ---- hooks --------------------------------------------------------------------------------

sub firewall_ports ($self) { return () }      # it opens nothing; it only drops

# a role file that is neither hearth's nor the fleet orchestrator's is somebody's: not touched
sub _role_file_ok ($self) {
    my $rf = $self->role_file;
    return 1 unless -f $rf;
    my $t = slurp($rf);
    return 1 if _ours($t) || _orchestrators($t);
    die "badips: $rf exists and is not hearth's (nor the fleet orchestrator's): look at it, then remove it\n";
}
# the fleet orchestrator's leftovers set the same keys (never_block_cidrs, db_*) and bad-ips
# refuses two files for one key; hearthd 0.28.0's own role file name is retired the same way
sub retire_leftovers ($self) {
    my @c;
    for my $name (@{ +LEFTOVERS }, @{ +OLD_OURS }) {
        my $p = $self->conf_dir . "/$name";
        next unless -f $p;
        my $t = slurp($p);
        next unless _orchestrators($t) || _ours($t);
        if ($self->dry_run) { push @c, "would remove $p"; next }
        unlink $p or die "cannot remove $p: $!\n";
        $self->{conf_changed} = 1;
        push @c, "removed " . (_ours($t) ? "hearth's old $p" : "the fleet orchestrator's leftover $p");
    }
    return @c;
}

# before the package: the role file, so the postinst sees role mode and sets up no standalone badips.conf
sub pre_install ($self, @missing) {
    return () unless grep { $_ eq 'bad-ips' } @missing;
    $self->_role_file_ok;
    my @c = $self->_put($self->role_file, $self->role_text);
    return @c ? ('wrote the role before the package (role mode: the postinst sets up no standalone badips.conf)') : ();
}

sub prepare ($self) {
    my @changed;
    my $cfg = $self->config->load;
    $self->_role_file_ok;
    push @changed, $self->retire_leftovers;
    my $pw;
    if ($self->uses_list) {
        die "badips: no database configured yet (hearth enable db provisions one)\n" unless ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
        my $pwf = password_file();
        my $new_pw;
        if (-f $pwf) { $pw = read_secret($pwf) }
        else { $pw = _random(32); write_secret($pwf, $pw) unless $self->dry_run; push @changed, "wrote $pwf"; $new_pw = 1 }
        my $db = $self->db_module;
        if (defined $db->local_port) {
            require Hearth::DB::Client;
            my $s = Hearth::DB::Client::settings($cfg);
            if (!$db->role_exists('badips')) {
                $db->superuser_sql("CREATE ROLE badips LOGIN PASSWORD '$pw';\nALTER ROLE badips SET search_path = badips;\n") unless $self->dry_run;
                push @changed, 'created database role badips';
            }
            elsif ($new_pw) { $db->superuser_sql("ALTER ROLE badips WITH LOGIN PASSWORD '$pw';\n") unless $self->dry_run; push @changed, 'set the badips role password' }
            my $has = $db->superuser_value("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'badips' AND table_name = 'jailed_ips'", $s->{name});
            if (!$has) {
                my $file = $self->schema_file;
                die "badips: the bad-ips schema file $file is missing (is bad-ips installed?)\n" unless -f $file;
                $db->superuser_sql("CREATE SCHEMA IF NOT EXISTS badips AUTHORIZATION badips;\nSET ROLE badips;\nSET search_path TO badips;\n" . slurp($file), $s->{name}) unless $self->dry_run;
                push @changed, 'created the badips schema in the suite database';
            }
        }
        elsif ($new_pw) {
            die "badips: the database is on another node; bring $pwf over from the node that runs it (hearth export | hearth import carries it) -- the badips role and schema exist once badips is enabled there\n";
        }
    }
    push @changed, $self->_put($self->role_file, $self->role_text);
    push @changed, $self->_put($self->never_file, $self->never_text);
    push @changed, $self->_put($self->db_file, $self->uses_list ? $self->db_text($pw) : '');
    push @changed, $self->_put($self->rules_file, $self->rules_text);
    if (-f $self->conf_main) {
        die 'badips: ' . $self->conf_main . " exists: that is standalone mode and it would shadow the role; remove it (hearth keeps everything in " . $self->conf_dir . ")\n";
    }
    if (!$self->dry_run && -x $self->bin) {
        my ($rc, $out, $err) = $self->test_config;
        die "badips: bad_ips --test-config refuses the configuration:\n" . _problems($err, $out) . "\n" if $rc != 0;
    }
    return @changed;
}
# the errors (stderr) first, then what it understood, at most a dozen lines
sub _problems ($err, $out) { my @l = grep { /\S/ } (split(/\n/, $err // ''), split(/\n/, $out // '')); return join("\n", map { "  $_" } @l[0 .. ($#l < 11 ? $#l : 11)]) }

# the daemon reads its files at start: a changed configuration restarts it (when it runs)
sub reconcile ($self) {
    my @changed;
    if ($self->{conf_changed} && $self->_active) {
        $self->runner->('systemctl', '--no-ask-password', 'restart', '--', unit()) unless $self->dry_run;
        push @changed, 'restarted bad_ips';
    }
    return @changed;
}

# the feature off: the daemon is stopped by apply; the role file says so and the login goes
# forget: hearth's files go (the package's own are the package's); the ban list is the fleet's
sub forget ($self) {
    my @changed;
    for my $p ($self->role_file, $self->never_file, $self->db_file, $self->rules_file) {
        next unless -f $p && _ours(slurp($p));
        if ($self->dry_run) { push @changed, "would remove $p"; next }
        unlink $p or die "cannot remove $p: $!\n";
        push @changed, "removed $p";
    }
    return @changed;
}

sub data ($self) {
    return ((-f password_file() ? { what => "the badips role's password (this node's copy)", path => password_file() } : ()),
            { what => 'the shared ban list (schema badips) and the badips role -- every node that runs badips uses them', db => 1 });
}

sub disabled ($self) {
    my @changed;
    my $rf = $self->role_file;
    return () unless -f $rf && _ours(slurp($rf));
    push @changed, $self->_put($rf, $self->role_text('off'));
    push @changed, $self->_put($self->db_file, '');
    return @changed;
}

# ---- state --------------------------------------------------------------------------------

sub _active ($self) { my ($rc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', unit()); return $rc == 0 ? 1 : 0 }
sub table_loaded ($self) { my ($rc) = $self->runner->('nft', 'list', 'table', 'inet', 'badips'); return $rc == 0 ? 1 : 0 }
sub test_config ($self) {
    return (1, '', 'bad_ips is not installed') unless -x $self->bin;
    my ($rc, $out, $err) = $self->runner->($self->bin, '--test-config');
    return ($rc, $out // '', $err // '');
}

# bans on the shared list: [active, from this node] -- as the badips login (root reads the secret)
sub counts ($self) {
    return $self->{counts}->() if $self->{counts};
    my $pwf = password_file();
    return undef unless -r $pwf;
    require Hearth::DB::Client; require DBI;
    my $s = Hearth::DB::Client::settings($self->config->load);
    my $host = $self->hostname;
    my $dbh = eval { DBI->connect(Hearth::DB::Client::dsn($s), 'badips', read_secret($pwf), { RaiseError => 1, PrintError => 0, AutoCommit => 1 }) } or return undef;
    my $r = eval { $dbh->selectrow_arrayref(
        'SELECT count(*), count(*) FILTER (WHERE originating_server = ?) FROM badips.jailed_ips WHERE expires_at > extract(epoch FROM now())', undef, $host) };
    $dbh->disconnect;
    return $r;
}

sub check ($self) {
    my (@problems, @notes);
    push @problems, "role '" . $self->role . "' is not one of block, watch, report, off" unless ROLES->{ $self->role };
    push @problems, "interfaces: '$_' is not an interface name" for grep { !/^[A-Za-z0-9_.-]{1,15}$/ } $self->interfaces;
    push @problems, "never_block: '$_' is not a network" for grep { !_valid_net($_) } _list($self->fcfg->{never_block}), _list($self->fcfg->{never_block_v6});
    return { problems => \@problems, notes => \@notes } if @problems || !$self->is_root;
    push @problems, $self->conf_main . ' exists: standalone mode would shadow the role (remove it)' if -f $self->conf_main;
    my ($rc, $out, $err) = $self->test_config;
    push @problems, 'bad_ips --test-config refuses the configuration: ' . ((grep { /\S/ } (split(/\n/, $err), split(/\n/, $out)))[0] // '?') if $rc != 0;
    if (!@problems && ($self->role eq 'block' || $self->role eq 'watch') && $self->_active && !$self->table_loaded) {
        push @notes, 'no table inet badips yet (the daemon builds it once it has the list)';
    }
    return { problems => \@problems, notes => \@notes };
}

sub status_text ($self) {
    my $r = $self->role;
    my $head = $r eq 'watch' ? 'watch (block, dry run)' : $r;
    return $head if $r eq 'off';
    return $head unless $self->is_root;            # the list needs the secret: root's business
    my $c = $self->counts;
    return "$head; shared list: " . (ref $c ? "$c->[0] active ban" . ($c->[0] == 1 ? '' : 's') . " ($c->[1] from here)" : 'not reachable');
}

# ---- verbs ---------------------------------------------------------------------------------

sub cmd_status ($self, @args) {
    my $o = @args ? $self->getopts(\@args, 'json') : {};
    die "usage: hearth badips status [--json]\n" if @args;
    my $root = $self->is_root;
    my ($rc) = $root ? $self->test_config : (undef);
    my $active = $root ? $self->_active : undef;
    my $table  = $root ? $self->table_loaded : undef;
    my $c = $root ? $self->counts : undef;
    if ($self->opt('json') || $o->{json}) {
        $self->json({ role => $self->role, interfaces => [ $self->interfaces ], never_block => [ $self->never_block_v4 ], never_block_v6 => [ $self->never_block_v6 ],
                      daemon => $active, table => $table, config_ok => (defined $rc ? ($rc == 0 ? 1 : 0) : undef),
                      bans => (ref $c ? { active => $c->[0] + 0, from_here => $c->[1] + 0 } : undef) });
        return 0;
    }
    $self->say('badips: role ' . $self->role . ($self->role eq 'watch' ? ' (block, dry run)' : '') . (($self->role eq 'block' || $self->role eq 'watch') && $self->interfaces ? ' on ' . join(', ', $self->interfaces) : ''));
    $self->say('  daemon:      ' . (defined $active ? ($active ? 'running' : 'not running') : 'needs root to tell'));
    $self->say('  config:      ' . (defined $rc ? ($rc == 0 ? 'accepted by bad_ips --test-config' : 'REFUSED (hearth badips test)') : 'needs root to tell'));
    $self->say('  table:       ' . ($table ? 'inet badips loaded' : 'not loaded')) if $root && $self->role ne 'off' && $self->role ne 'report';
    $self->say('  shared list: ' . (ref $c ? "$c->[0] active ban" . ($c->[0] == 1 ? '' : 's') . ", $c->[1] reported from here" : ($root ? 'not reachable' : 'needs root to read'))) if $self->uses_list;
    $self->say('  never block: ' . join(', ', $self->never_block_v4));
    $self->say('  never (v6):  ' . join(', ', $self->never_block_v6));
    return (defined $rc && $rc != 0) ? 1 : 0;
}

sub cmd_test ($self, @args) {
    die "usage: hearth badips test\n" if @args;
    my ($rc, $out, $err) = $self->test_config;
    $self->say($out =~ s/\s+$//r) if $out =~ /\S/;
    $self->say_err($err =~ s/\s+$//r) if $err =~ /\S/;
    return $rc == 0 ? 0 : 1;
}
sub _pass ($self, $verb, @args) {
    die "badips: " . $self->bin . " is not installed\n" unless -x $self->bin;
    my ($rc, $out, $err) = $self->runner->($self->bin, $verb, @args);
    $self->say($out =~ s/\s+$//r) if length $out;
    $self->say_err($err =~ s/\s+$//r) if length $err;
    return $rc == 0 ? 0 : 1;
}
sub cmd_list  ($self, @args) { return $self->_pass('list', @args) }
sub cmd_ban   ($self, @args) { die "usage: hearth badips ban <address> [...]\n" unless @args; return $self->_pass('ban', @args) }
sub cmd_unban ($self, @args) { die "usage: hearth badips unban <address> [--hours N] [--reason TEXT]\n" unless @args; return $self->_pass('unban', @args) }
sub cmd_why   ($self, @args) { die "usage: hearth badips why <address>\n" unless @args == 1; return $self->_pass('why', @args) }

sub _random ($n) { my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9); return join '', map { $c[int rand @c] } 1 .. $n }

1;
