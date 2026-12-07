package Hearth::Join;
use v5.36;
use POSIX qw(strftime);
use YAML::XS ();
use Hearth;
use Hearth::Util qw(read_secret write_secret slurp errmsg);

# Joining a node to the suite:
#
#   ssh node-a 'sudo hearth export' | ssh node-b 'sudo hearth import'
#
# `hearth export` on a node that has the suite's identity prints a YAML bundle:
# base_domain, how to reach the database (the exporter's own listen address, never
# 127.0.0.1), the suite's role passwords, the Hearth CA, the fleet list. `hearth
# import` on another node reads it on stdin and writes the config drop-ins and
# secrets, imports the CA (reissuing its certificate when the certificates feature
# is on) -- after which `hearth enable identity login mail ...` there joins the same
# accounts, mail and CA. Idempotent: a second import changes nothing.
#
# The bundle carries secrets: pipe it, never keep it.

use constant SECRETS => [qw(db.password mail.password dns.password webmail.password webmail.des_key badips.password)];

sub new ($class, %o) { return bless { cli => $o{cli} }, $class }
sub cli ($self) { $self->{cli} }
sub secrets_dir { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }

sub bundle ($self) {
    my $cli = $self->cli;
    my $cfg = $cli->config->load;
    my $db = $cfg->{database};
    die "export: no database: block here -- this node neither runs the suite's database (hearth enable db) nor points at one\n" unless ref $db eq 'HASH' && %$db;
    my %out = (hearth_export => 1, base_domain => $cfg->{base_domain});
    my $host = $db->{host} // '127.0.0.1';
    if ($host =~ /^(127\.|localhost$|::1$)/) {
        my $f = $cfg->{features}{db};
        my $l = ref $f eq 'HASH' ? $f->{listen} : undef;
        my ($addr) = ref $l eq 'ARRAY' ? @$l : defined $l ? ($l) : ();
        die "export: the database listens on localhost only. Set features.db.listen (an address the other nodes reach) and features.db.allow, run sudo hearth apply, then export again.\n" unless defined $addr;
        $host = $addr;
    }
    $out{database} = { host => $host, port => $db->{port} // 5432, name => $db->{name} // 'hearth', user => $db->{user} // 'hearth' };
    my %s;
    for my $name (@{ +SECRETS }) { my $p = secrets_dir() . "/$name"; $s{$name} = read_secret($p) if -f $p }
    $out{secrets} = \%s;
    my $ca = eval { $cli->module('certificates') };
    $out{ca} = { key => slurp($ca->ca_key), cert => slurp($ca->ca_cert) } if $ca && $ca->manager eq 'internal' && -f $ca->ca_key && -f $ca->ca_cert;
    $out{fleet} = $cfg->{fleet} if ref $cfg->{fleet} eq 'HASH' && %{ $cfg->{fleet} };
    my $host_name = eval { $cli->node->hostname } // 'this node';
    local $YAML::XS::Boolean = 'JSON::PP';
    return "# hearth export -- the suite's identity for another node; `sudo hearth import` reads it on stdin.\n"
         . "# CONTAINS SECRETS: pipe it, do not keep it. hearthd $Hearth::VERSION, " . strftime('%Y-%m-%d %H:%M', localtime) . " on $host_name.\n"
         . YAML::XS::Dump(\%out);
}

sub import_bundle ($self, $text) {
    my $cli = $self->cli;
    my $b = eval { YAML::XS::Load($text // '') };
    die "import: not a hearth export bundle" . (ref $b eq 'HASH' ? " (no hearth_export marker)\n" : $@ ? ' (' . errmsg($@) . ")\n" : "\n") unless ref $b eq 'HASH' && ($b->{hearth_export} // 0) == 1;
    die "import: the bundle has no base_domain\n" unless defined $b->{base_domain} && length $b->{base_domain};
    die "import: the bundle has no database block\n" unless ref $b->{database} eq 'HASH' && defined $b->{database}{host};
    my @changed;
    my $cfg = $cli->config->load;
    if (($cfg->{base_domain} // '') ne $b->{base_domain}) {
        $cli->config->update_dropin('suite', sub ($doc) { $doc->{base_domain} = $b->{base_domain} }, "# The suite this node belongs to (hearth import).\n");
        push @changed, "base_domain $b->{base_domain}";
    }
    my $want = { host => $b->{database}{host}, port => $b->{database}{port} // 5432, name => $b->{database}{name} // 'hearth', user => $b->{database}{user} // 'hearth',
                 password_file => secrets_dir() . '/db.password' };
    my $have = $cfg->{database};
    unless (ref $have eq 'HASH' && !grep { ($have->{$_} // '') ne $want->{$_} } keys %$want) {
        $cli->config->update_dropin('database', sub ($doc) { $doc->{database} = $want }, "# The suite's database connection (hearth import: the exporting node's cluster).\n");
        push @changed, "database $want->{host}:$want->{port}/$want->{name} as $want->{user}";
    }
    my $s = ref $b->{secrets} eq 'HASH' ? $b->{secrets} : {};
    for my $name (sort keys %$s) {
        next unless grep { $_ eq $name } @{ +SECRETS };
        my $p = secrets_dir() . "/$name";
        my $cur = -f $p ? read_secret($p) : undef;
        next if defined $cur && $cur eq $s->{$name};
        write_secret($p, $s->{$name});
        push @changed, (defined $cur ? 'replaced' : 'wrote') . " $p";
    }
    if (ref $b->{ca} eq 'HASH' && $b->{ca}{key} && $b->{ca}{cert}) {
        my $ca = $cli->module('certificates');
        push @changed, $ca->import_ca($b->{ca}{key}, $b->{ca}{cert});
    }
    if (ref $b->{fleet} eq 'HASH' && %{ $b->{fleet} } && !(ref $cfg->{fleet} eq 'HASH' && %{ $cfg->{fleet} })) {
        $cli->config->update_dropin('fleet', sub ($doc) { $doc->{fleet} = $b->{fleet} }, "# The fleet (hearth import): hearth fleet status|doctor, the monitor.\n");
        push @changed, 'fleet: ' . join(' ', @{ $b->{fleet}{nodes} // [] });
    }
    return @changed;
}

1;
