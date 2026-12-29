package Hearth::DNS;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use DBI;
use YAML::XS ();
use Hearth::Util qw(run_cmd table slurp spew_atomic read_secret write_secret valid_hostname valid_ipv4 errmsg bool);
use Hearth::DB::Client;
use Hearth::DNS::Challenges;
use Hearth::DNS::Probe;
use Hearth::DNS::Records ();
use Hearth::Exporters ();
use JSON::PP ();

# Feature module `dns`: PowerDNS, authoritative for base_domain (and any zones
# you list), with the generic PostgreSQL backend on the realm's database. The
# records are not edited by hand: they are derived from base_domain, the
# nameservers, this node's public address, what the features publish (the web
# feature's sites, the mail feature's MX/SPF/DKIM/DMARC) -- on this node and on
# every other node of the fleet, asked through their fleet listeners -- and the
# extra records in the config, and written on every `hearth apply`.
#
#   features:
#     dns:
#       enabled: true
#       public_ip: 203.0.113.5        # what the world reaches this node at (default: the first global IPv4);
#                                     # a list when several edges front the fleet: an A record each
#       health_aware: false           # true, with two or more public addresses: every public name is one LUA
#                                     # record answering with the addresses that answer on health_port (443),
#                                     # the nameserver names plain A as ever (docs/dns.md, "Health-aware records")
#       health_port: 443              # the port the nameserver probes on every public address
#       health_ttl: 120               # the LUA records' ttl
#       listen: [203.0.113.9]         # where pdns binds (default: every global IPv4 here; never the loopback,
#                                     # so systemd-resolved's stub on 127.0.0.53 is left alone)
#       nameservers: [ns1, ns2]       # NS names under base_domain (default [ns1]); point them at public_ip at
#                                     # the registrar: hearth registrar ns / glue
#       hostmaster: hostmaster        # SOA contact, hostmaster@base_domain
#       ttl: 300
#       zones: [other.example]        # more zones (SOA + NS; add records below)
#       caa: true                     # a CAA record at every zone's apex naming Let's Encrypt as the one authority that may
#                                     # issue for it, while features.certificates.manager is letsencrypt (default on; none
#                                     # when the Hearth CA signs: it is no public authority to name)
#       records:
#         - { name: mail, type: A, content: 203.0.113.6 }            # mail.<base_domain>
#         - { name: '@', type: MX, content: '10 mail.example.com.' }
#         - { zone: other.example, name: '@', type: A, content: 203.0.113.5 }
#
# The daemon runs as the distribution's pdns user with its own database role
# (pdns, password in /etc/hearth/secrets/dns.password, schema pdns in the
# realm's database). Hearth owns the zones it writes: records it did not
# derive are removed from those zones.
#
# Records from the whole fleet (docs/dns.md): the mail pool and the web pool run on other nodes, so
# their records cannot come from this node's modules. Every node answers `dns_records` in its
# `hearth --json status` (Hearth::DNS::Records::collect, the public address symbolic); this node asks
# every node in fleet.nodes through the fleet client -- at every apply, and every minute from
# hearth-dns-refresh.timer (`hearth dns refresh --quiet`) -- keeps the last answer per node in
# /var/lib/hearth/dns/fleet-records.json (a node that stops answering keeps its records until it
# leaves fleet.nodes), and merges them into the zones with its own (Hearth::DNS::Records::merge).
# It needs a master key the nodes allow, like the edge (hearth fleet key; docs/fleet.md).

my @TYPES = qw(A AAAA CNAME MX TXT SRV NS PTR CAA);

sub reconcile_after_others { 1 }     # re-derive the zones when another feature (web sites, mail) changed

sub pdns_dir     ($self) { return $self->{pdns_dir} // $ENV{HEARTH_PDNS_DIR} // '/etc/powerdns' }
sub schema_file  ($self) { return $self->{schema_file} // $ENV{HEARTH_PDNS_SCHEMA} // '/usr/share/pdns-backend-pgsql/schema/schema.pgsql.sql' }
sub secrets_dir  { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub password_file { return secrets_dir() . '/dns.password' }
sub runner       ($self) { return $self->{runner} // \&run_cmd }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner connect db pdns_dir schema_file node_ips probe fleet_client state_file challenge_store challenges_file migrate) }
sub firewall_ports ($self) { return ({ port => 53, proto => 'udp' }, { port => 53, proto => 'tcp' }) }   # the firewall feature: DNS is udp and tcp

sub verbs ($self) {
    return (
        { name => 'status', args => '[--json]', summary => 'what hearth status shows for dns, and the zones: records (how many from the fleet\'s nodes), the last refresh, the nameservers, public_ip -- read-only', code => 'cmd_status', read => 1 },
        { name => 'zones', summary => 'the zones hearth serves here, with their serial and record count', code => 'cmd_zones', root => 1, read => 1 },
        { name => 'records', args => '[<zone>]', summary => 'the records hearth derived (what is in the database), and which node or feature each came from', code => 'cmd_records', root => 1, read => 1 },
        { name => 'refresh', args => '[--quiet]', summary => 'ask every node in fleet.nodes for its records now and rewrite the zones if anything changed (--quiet: say so only then; what hearth-dns-refresh.timer runs)', code => 'cmd_refresh', root => 1 },
        { name => 'dedupe', args => '[<zone>...] [--dry-run]', summary => 'remove records held twice in a zone (the lowest id of each identical record stays), one transaction per zone under the zone lock -- --dry-run counts only', code => 'cmd_dedupe', root => 1 },
        { name => 'test', args => '[<name> [<type>]]', summary => 'ask this node\'s pdns a question (default: SOA of base_domain)', code => 'cmd_test', read => 1 },
        { name => 'challenge', args => 'set <name> <value> | clear <name>', summary => 'publish or remove a DNS-01 proof (_acme-challenge TXT) -- what the certbot hook calls; without the dns feature here, through the listener of the node fleet.dns names', code => 'cmd_challenge', root => 1 },
    );
}

# `hearth dns challenge` is what the certbot hook runs on every node with Let's Encrypt, dns feature or not.
# On a node without the feature the proof goes to the dns node `fleet.dns` names, through its fleet listener
# (docs/fleet.md, "DNS-01 through the listener"); every other verb needs the feature here, as usual.
sub run ($self, $verb = undef, @args) {
    return $self->SUPER::run($verb, @args) unless ($verb // '') eq 'challenge' && !$self->{cli}->config->is_enabled($self->name);
    $self->{cli}->need_root('dns challenge');
    return $self->challenge_remote(@args) // 0;
}

# ---- what the config asks for ------------------------------------------------------------

sub base_domain ($self) { return lc $self->config->load->{base_domain} }
sub ttl ($self) { return $self->fcfg->{ttl} // 300 }
sub hostmaster ($self) { return ($self->fcfg->{hostmaster} // 'hostmaster') . '.' . $self->base_domain }
# pdns's packet and query caches, seconds (0: none; docs/dns.md, "Caches and a pool of dns nodes"): several dns nodes serve
# the same zones from the realm database behind round-robin edges, and a DNS-01 proof written there reaches a node whose
# cache holds the older answer only when that expires -- or when the node that published it asks it (cmd_challenge). 20 s,
# pdns's own default for the first two, stays under the certbot hook's settle (20 s before Let's Encrypt is told to look).
sub cache_ttl ($self) { my $v = $self->fcfg->{cache_ttl}; return defined $v && $v =~ /^\d+$/ ? $v + 0 : 20 }

# this node's global IPv4 addresses (eth order), from `ip`
sub node_ips ($self) {
    return @{ $self->{node_ips} } if $self->{node_ips};
    my ($rc, $out) = $self->runner->('ip', '-4', '-o', 'addr', 'show', 'scope', 'global');
    return () if $rc != 0;
    return map { m{inet (\d+\.\d+\.\d+\.\d+)/} ? $1 : () } split /\n/, $out;
}

# public_ip: one address, or a list when several edges front the fleet (an A record each)
sub public_ips ($self) {
    my $p = $self->fcfg->{public_ip};
    return @$p if ref $p eq 'ARRAY';
    return ($p) if defined $p && length $p;
    my ($ip) = $self->node_ips;
    return defined $ip ? ($ip) : ();
}
sub public_ip ($self) { my ($ip) = $self->public_ips; return $ip }

# ---- health-aware records (docs/dns.md, "Health-aware records") ------------------------------------
#
# A plain A record per public address hands a dead edge out until its ttl runs out. With features.dns.health_aware
# and two or more public addresses, every name that means "at the public address(es)" -- the apex, the sites, the mail
# host's names, whatever a node publishes with content @public -- is one PowerDNS LUA record instead:
#   A "ifportup(443, {'203.0.113.11','203.0.113.12'}, {selector='all', backupSelector='all', minimumFailures=2, interval=20})"
# pdns probes every address on the port every 20 s from its own point of view, takes an address out after two
# failures, answers with all that are up -- and with all of them when none is (backupSelector='all'), so a name is
# never without an answer. The nameserver names stay plain A: their glue at the registrar is static. One public
# address, or health_aware off: plain A, as before. pdns needs enable-lua-records=yes (pdns_conf_text writes it).
sub health_aware ($self) { return bool($self->fcfg->{health_aware}) }
sub health_port  ($self) { return $self->fcfg->{health_port} // 443 }
sub health_ttl   ($self) { return $self->fcfg->{health_ttl} // 120 }
# LUA records are in use: health_aware, and more than one public address to choose between
sub lua_active ($self) { my @ips = $self->public_ips; return ($self->health_aware && @ips > 1) ? 1 : 0 }
# CAA (docs/dns.md, "The CAA record"): with Let's Encrypt signing for the realm (features.certificates.manager), every zone's
# apex says so -- `0 issue "letsencrypt.org"`, so no other authority issues for the domain -- unless features.dns.caa is off;
# nothing with the Hearth CA, which is no public authority to name. A config CAA record at the apex replaces it, as every
# config record replaces the derived one of its name and type.
use constant CAA_ISSUER => 'letsencrypt.org';
sub letsencrypt ($self) { return (($self->config->feature('certificates')->{manager} // 'internal') eq 'letsencrypt') ? 1 : 0 }
sub caa ($self) { my $v = $self->fcfg->{caa}; return (!(defined $v && !bool($v)) && $self->letsencrypt) ? 1 : 0 }
sub caa_content { return '0 issue "' . CAA_ISSUER . '"' }
sub lua_content ($self, @ips) {
    return sprintf q{A "ifportup(%d, {%s}, {selector='all', backupSelector='all', minimumFailures=2, interval=20})"}, $self->health_port, join(',', map { "'$_'" } @ips);
}
# the records a public name gets: one A per address, or (lua_active) the one LUA record
sub public_records ($self, $name, $ttl, $from, @ips) {
    return ({ name => $name, type => 'LUA', content => $self->lua_content(@ips), ttl => $self->health_ttl, from => $from }) if $self->health_aware && @ips > 1;
    return map { { name => $name, type => 'A', content => $_, ttl => $ttl, from => $from } } @ips;
}

sub listen_addrs ($self) {
    my $l = $self->fcfg->{listen};
    return map { lc } (ref $l eq 'ARRAY' ? @$l : defined $l ? ($l) : $self->node_ips);
}

sub nameservers ($self) {
    my $bd = $self->base_domain;
    my $ns = $self->fcfg->{nameservers} // ['ns1'];
    return map { my $n = lc $_; $n =~ /\./ ? $n : "$n.$bd" } (ref $ns eq 'ARRAY' ? @$ns : ($ns));
}

# base_domain and features.dns.zones (Hearth::DNS::Records::zones: the list the fleet listener reads the same way)
# ... plus the domains table's zones (Hearth::Domains::Source: a domain added through the domains API is served here
# without a config edit, and stays served while it is being removed, until the registrar no longer sends the world here)
# ... less the tombstones: a domain removed through the domains API (identity 023) is no zone here, the config's own too --
# the base domain never
sub zones ($self) {
    require Hearth::Domains::Source;
    my @z = Hearth::DNS::Records::zones($self->base_domain, [ $self->config_zones, $self->table_zones ]);
    return Hearth::Domains::Source::subtract(\@z, [ $self->tombstoned_zones ], $self->base_domain);
}
sub tombstoned_zones ($self) { return Hearth::Domains::Source::out_of_dns($self->table_rows) }
sub config_zones ($self) { my $z = $self->fcfg->{zones}; return ref $z eq 'ARRAY' ? @$z : defined $z ? ($z) : () }
sub table_rows ($self) { require Hearth::Domains::Source; return Hearth::Domains::Source::for_module($self) }
sub table_zones ($self) { return Hearth::Domains::Source::dns($self->table_rows) }
# the tombstoned domains (removing, removed): no record under one is published, the config's own neither (desired)
sub gone_domains ($self) { require Hearth::Domains::Source; return Hearth::Domains::Source::gone($self) }

# the facts the admin page and the domains checker read (docs/fleet.md "Admin requests and facts", docs/domains.md): the
# nameserver names, the public addresses and the zones this node serves -- a login or API node has no dns block, and the
# domains checker compares the delegation of every domain with these
sub admin_facts ($self) { return { nameservers => [ $self->nameservers ], public_ip => [ $self->public_ips ], zones => [ $self->zones ], config_zones => [ map { lc(ref $_ eq 'HASH' ? $_->{name} // '' : $_) } $self->config_zones ] } }

# the web feature's host names, when it is enabled (every host, whatever the zone; the zone gets the ones
# under it through the web feature's dns_records, like every module's)
sub site_hosts ($self) {
    my $cli = $self->cli or return ();
    return () unless $cli->config->is_enabled('web') && $cli->features->exists('web');
    my $web = eval { $cli->module('web') } or return ();
    my ($sites) = eval { $web->sites };
    return () unless $sites;
    return map { @{ $_->{hosts} } } @$sites;
}

# ---- the other nodes' records (docs/dns.md, "Records from the whole fleet") --------------------
#
# Asked of every node in fleet.nodes but this one, through the fleet client (their listeners; the
# master key here is what signs). The last answer per node is kept in the state file, so a node
# that is down keeps its records in the zone and the doctor says since when; a node taken out of
# fleet.nodes is forgotten with its records at the next ask.
sub state_file ($self) { return $self->{state_file} // $ENV{HEARTH_DNS_STATE} // '/var/lib/hearth/dns/fleet-records.json' }
sub fleet_client ($self) { return $self->{fleet_client} //= do { require Hearth::Fleet::Client; Hearth::Fleet::Client->for_cli($self->{cli}) } }

# the nodes to ask: fleet.nodes without this node's own addresses (its own modules are read directly)
sub fleet_nodes ($self) {
    my $f = $self->config->load->{fleet};
    my $n = ref $f eq 'HASH' ? $f->{nodes} : undef;
    my %own = map { $_ => 1 } $self->node_ips;
    my %seen;
    return grep { !$own{$_} && !$seen{$_}++ } map { s/^[^@]+@//r } grep { defined && !ref && length } (ref $n eq 'ARRAY' ? @$n : ($n));
}
sub state ($self) {
    return $self->{state} //= do {
        my $f = $self->state_file;
        my $j = -f $f ? eval { JSON::PP->new->decode(slurp($f)) } : undef;
        ref $j eq 'HASH' && ref $j->{nodes} eq 'HASH' ? $j : { nodes => {} };
    };
}
sub _write_state ($self) {
    return if $self->dry_run;
    my $f = $self->state_file;
    make_path($f =~ s{/[^/]+$}{}r);
    spew_atomic($f, JSON::PP->new->canonical->pretty->encode($self->state), 0644);
}

# ask every node for its records; a node that does not answer keeps its last answer. Returns the nodes
# whose records changed (or that answered for the first time).
sub ask_nodes ($self) {
    my @nodes = $self->fleet_nodes or return ();
    my $st = $self->state;
    my @changed;
    for my $node (@nodes) {
        my $ans = $self->fleet_client->ask($node, 'status');
        my $old = $st->{nodes}{$node};
        if ($ans->{error}) {
            $st->{nodes}{$node} = { %{ $old // {} }, error => $ans->{error}, failed_at => time };
            next;
        }
        my $bd = (defined $ans->{base_domain} && !ref $ans->{base_domain}) ? lc $ans->{base_domain} : undef;
        my @recs = map { Hearth::DNS::Records::normalize($_, zone => $bd) // () } @{ ref $ans->{dns_records} eq 'ARRAY' ? $ans->{dns_records} : [] };
        my $new = { hearth => $ans->{hearth}, hostname => $ans->{hostname}, base_domain => $bd, records => \@recs, asked_at => time,
                    (exists $ans->{dns_records} ? () : (older => 1)) };     # a hearthd from before the records travelled
        push @changed, $node if !$old || !defined $old->{asked_at} || _sig($new) ne _sig($old);
        $st->{nodes}{$node} = $new;
    }
    delete $st->{nodes}{$_} for grep { my $n = $_; !grep { $_ eq $n } @nodes } keys %{ $st->{nodes} };
    $st->{asked_at} = time;
    $self->_write_state;
    delete @$self{qw(conflicts unplaced)};
    return @changed;
}
sub _sig ($n) { return JSON::PP->new->canonical->encode({ records => $n->{records} // [], base_domain => $n->{base_domain} }) }

# the sources the zones are merged from, in order of precedence: this node's own modules, then every node that
# has answered, by address (the first wins a record of which only one content makes sense)
sub sources ($self) {
    my $st = $self->state;
    return ({ who => 'here', records => [ Hearth::DNS::Records::collect($self->cli) ] },
            map { { who => $_, hostname => $st->{nodes}{$_}{hostname}, records => $st->{nodes}{$_}{records} // [] } } grep { $st->{nodes}{$_}{asked_at} } sort keys %{ $st->{nodes} });
}
# the disagreements the last merge found (desired computes them); one line each, for the doctor
sub conflicts ($self) { eval { $self->desired } unless $self->{conflicts}; return @{ $self->{conflicts} // [] } }
# the records the features publish for names under no zone served here (desired leaves them out); one line per
# publisher, for the doctor: a mail domain or a site whose DNS is elsewhere, or a zone missing from features.dns.zones
sub unplaced ($self) { eval { $self->desired } unless $self->{unplaced}; return @{ $self->{unplaced} // [] } }

# ---- DNS-01 challenges (the certificates feature, through hearth-certbot-hook) ------------
#
# `hearth dns challenge set <name> <value>` publishes "<value>" as a TXT record at
# _acme-challenge.<name> (several values per name coexist); `clear <name>` removes
# them. They are pending state, never derived, and every sync re-reads them so the derived record set
# stays the one source of truth. Where they live: in the realm's database (schema dns, table challenges,
# Hearth::DNS::Challenges) when this node has a database block and the dns schema is migrated -- every dns
# node's zone refresh then includes a proof another node was asked for, instead of erasing it -- else in a
# small state file on this node, as before.
sub challenges_file ($self) { return $self->{challenges_file} // $ENV{HEARTH_DNS_CHALLENGES} // '/var/lib/hearth/dns-challenges.yml' }
# the database's store, or undef (no database block, or the table is not there yet: the file serves); one per run
sub challenge_store ($self) {
    return $self->{challenge_store_obj} if exists $self->{challenge_store_obj};
    my $st = exists $self->{challenge_store} ? $self->{challenge_store} : eval { Hearth::DNS::Challenges->for_config($self->config->load) };
    $st = undef if $st && !$st->table_ok;
    return $self->{challenge_store_obj} = $st;
}
sub challenges ($self) {
    if (my $st = $self->challenge_store) { my $c = eval { $st->all }; return $c if ref $c eq 'HASH' }
    my $f = $self->challenges_file;
    return {} unless -f $f;
    my $c = eval { YAML::XS::Load(slurp($f)) };
    return ref $c eq 'HASH' ? $c : {};
}
sub save_challenges ($self, $c) {
    my $f = $self->challenges_file;
    if (!%$c) { unlink $f; return }
    make_path((split m{/(?=[^/]+$)}, $f)[0]);
    spew_atomic($f, "# Hearth: pending DNS-01 challenges -- written by `hearth dns challenge`; not configuration.\n" . YAML::XS::Dump($c));
}

# { zone => [ { name, type, content, ttl, from } ... ] }  -- SOA serial is 0 here; the sync picks it. `from` names
# who publishes the record: [ { who => 'here' | <node address> | 'config', hostname?, feature? } ] (hearth dns records)
sub desired ($self) {
    my $bd  = $self->base_domain;
    my @ips = $self->public_ips or die "dns: no public_ip and no global IPv4 address on this node\n";
    my $ip  = $ips[0];
    my $ttl = $self->ttl;
    my @ns  = $self->nameservers;
    my $own = [ { who => 'here', feature => 'dns' } ];
    my $caa = $self->caa;
    # the tombstoned domains (removing, removed; docs/domains.md "Removing"): no record of a name under one is published --
    # not the web nodes' sites, not the config's own records, not a proof -- and nothing says it is "under no zone"
    my @gone = $self->gone_domains;
    my $gone = sub ($n) { return @gone ? defined Hearth::Domains::Source::under_any($n, @gone) : 0 };
    my %z;
    for my $zone ($self->zones) {
        my @r = ({ name => $zone, type => 'SOA', content => "$ns[0] " . $self->hostmaster . " 0 10800 3600 604800 3600", ttl => $ttl, from => $own });
        push @r, map { { name => $zone, type => 'NS', content => $_, ttl => $ttl, from => $own } } @ns;
        push @r, { name => $zone, type => 'CAA', content => caa_content(), ttl => $ttl, from => $own } if $caa;     # Let's Encrypt is the one authority for the zone (caa)
        if ($zone eq $bd) {
            push @r, $self->public_records($bd, $ttl, $own, @ips);     # the apex: an A per address, or the health-aware LUA record
            # a nameserver name gets one address (its glue at the registrar is one address too): the i-th edge
            my $i = 0;
            push @r, map { { name => $_, type => 'A', content => $ips[ $i++ % @ips ], ttl => $ttl, from => $own } } grep { $_ ne $bd && _under($_, $bd) } @ns;
        }
        $z{$zone} = \@r;
    }
    # what the features publish: this node's own modules (web: its sites' A records; mail: MX, SPF, DKIM, DMARC,
    # the mail host's names), then every other node of the fleet from its last answer (docs/dns.md, "Records
    # from the whole fleet"), merged -- the same record from several nodes once, a record of which only one
    # content makes sense kept from the first source, the disagreements noted for the doctor. The public
    # address is symbolic until here: one A record per public_ip, exactly as for this node's own sites -- or,
    # health_aware with several addresses, the one LUA record (public_records); a nameserver name stays plain.
    # Each record is filed by its NAME, under the longest zone served here that the name falls under -- the zone
    # the publishing node wrote is its guess (a web node does not know features.dns.zones; a mail domain under
    # base_domain may be no zone of its own); a name under none of the zones is left out and the doctor says so
    # a domain of the domains table that asks for it ('names'; one added through the domains API): mail.<domain> at the
    # public addresses, the name the old realm gave every domain (a config record of the same name and type still wins)
    for my $d (Hearth::Domains::Source::names($self->table_rows)) {
        next unless $z{$d} && !$gone->($d);
        push @{ $z{$d} }, $self->public_records("mail.$d", $ttl, [ { who => 'here', feature => 'domains' } ], @ips);
    }
    my ($recs, $conflicts) = Hearth::DNS::Records::merge($self->sources);
    $self->{conflicts} = $conflicts;
    my %unplaced;
    my %ns_host = map { $_ => 1 } @ns;
    for my $e (@$recs) {
        next if $gone->($e->{name});
        my $zone = Hearth::DNS::Records::zone_for($e->{name}, keys %z);
        unless ($zone) { push @{ $unplaced{ Hearth::DNS::Records::from_text(@{ $e->{from} // [] }) || '?' } }, "$e->{name} $e->{type}"; next }
        if ($e->{content} eq Hearth::DNS::Records::PUBLIC) {
            push @{ $z{$zone} }, ($e->{type} eq 'A' && !$ns_host{ $e->{name} }) ? $self->public_records($e->{name}, ($e->{ttl} // $ttl), $e->{from}, @ips)
                                                                              : map { { name => $e->{name}, type => $e->{type}, content => $_, ttl => ($e->{ttl} // $ttl), from => $e->{from} } } @ips;
            next;
        }
        push @{ $z{$zone} }, { name => $e->{name}, type => $e->{type}, content => $e->{content}, ttl => ($e->{ttl} // $ttl), from => $e->{from} };
    }
    $self->{unplaced} = [ map { my %seen; "$_ publishes records under no zone served here, left out: " . join(', ', grep { !$seen{$_}++ } @{ $unplaced{$_} }) . ' -- add the zone to features.dns.zones, or publish them at the nameserver that serves it' } sort keys %unplaced ];
    # pending DNS-01 proofs: TXT at _acme-challenge.<name>, short-lived
    my $ch = $self->challenges;
    for my $name (sort keys %$ch) {
        next if $gone->($name);
        my $zone = Hearth::DNS::Records::zone_for(lc $name, keys %z) or next;
        push @{ $z{$zone} }, map { { name => '_acme-challenge.' . lc $name, type => 'TXT', content => "\"$_\"", ttl => 60, from => [ { who => 'here', feature => 'challenge' } ] } } @{ $ch->{$name} };
    }
    # the config's records: a config record for a name+type replaces whatever
    # hearth derived for it (your www A beats the derived one -- and the derived health-aware LUA record,
    # which is the name's A by another type); several config records of one name+type (two MX) all stay.
    # A config CNAME displaces every derived record of its name, whatever the type: a name with a CNAME can
    # hold nothing else (CNAME beside other data is no valid DNS, and pdns answers such a name inconsistently).
    # The zone's own SOA and NS stay even so -- without them pdns serves nothing; a CNAME at the apex is a
    # problem check() names
    my $extra = $self->fcfg->{records} // [];
    my (%cfg_recs, %override, %cname_at);
    for my $e (ref $extra eq 'ARRAY' ? @$extra : ()) {
        next unless ref $e eq 'HASH';
        my $zone = lc($e->{zone} // $bd);
        next unless $z{$zone};
        my $name = lc($e->{name} // '@');
        $name = _qualify($name, $zone);
        next if $gone->($name);     # a config record under a removed domain: left out with its zone, quietly
        my $type = uc($e->{type} // '');
        push @{ $cfg_recs{$zone} }, { name => $name, type => $type, content => "$e->{content}", ttl => ($e->{ttl} // $ttl), from => [ { who => 'config' } ] };
        $override{$zone}{"$name|$type"} = 1;
        $cname_at{$zone}{$name} = 1 if $type eq 'CNAME';
    }
    for my $zone (keys %z) {
        my @all = ((grep { !$override{$zone}{"$_->{name}|$_->{type}"} && !($_->{type} eq 'LUA' && $override{$zone}{"$_->{name}|A"})
                           && !($cname_at{$zone}{ $_->{name} } && $_->{type} ne 'SOA' && $_->{type} ne 'NS') } @{ $z{$zone} }), @{ $cfg_recs{$zone} // [] });
        my (%seen, @kept);
        for my $r (@all) {         # one record once; every source that publishes it stays named
            if (my $have = $seen{"$r->{name}|$r->{type}|$r->{content}"}) {
                my %has = map { ($_->{who} // '') . '|' . ($_->{feature} // '') => 1 } @{ $have->{from} };
                $have->{from} = [ @{ $have->{from} }, grep { !$has{ ($_->{who} // '') . '|' . ($_->{feature} // '') } } @{ $r->{from} // [] } ];
                next;
            }
            push @kept, ($seen{"$r->{name}|$r->{type}|$r->{content}"} = { %$r, from => [ @{ $r->{from} // [] } ] });
        }
        $z{$zone} = \@kept;
    }
    return \%z;
}
sub _under ($host, $zone) { return Hearth::DNS::Records::under($host, $zone) }
# a record name from config or a module: '@' is the apex, a trailing dot means as written, a name already
# under the zone is left alone, anything else is relative -- dots and all, so 'hearth1._domainkey' lands in the zone
sub _qualify ($name, $zone) { return Hearth::DNS::Records::qualify($name, $zone) }

# how many records the zones hold, and how many of them (and from how many nodes) came from the fleet
sub record_counts ($self, $want = undef) {
    $want //= eval { $self->desired } or return undef;
    my (%nodes, $total, $fleet);
    for my $r (map { @$_ } values %$want) {
        $total++;
        my @n = grep { ($_->{who} // '') !~ /^(here|config)$/ } @{ $r->{from} // [] };
        next unless @n;
        $fleet++;
        $nodes{ $_->{who} } = 1 for @n;
    }
    return { total => $total // 0, fleet => $fleet // 0, nodes => scalar keys %nodes };
}

sub check ($self) {
    my (@problems, @notes);
    my $f = $self->fcfg;
    push @problems, "public_ip '$_' is not an IPv4 address" for grep { !valid_ipv4($_) } (ref $f->{public_ip} eq 'ARRAY' ? @{ $f->{public_ip} } : defined $f->{public_ip} ? ($f->{public_ip}) : ());
    push @problems, 'public_ip: a list needs at least one address' if ref $f->{public_ip} eq 'ARRAY' && !@{ $f->{public_ip} };
    push @problems, "listen address '$_' is not an IPv4 address" for grep { !valid_ipv4($_) } $self->listen_addrs;
    push @problems, "listen: pdns must not take the loopback ($_), systemd-resolved lives there" for grep { /^127\./ } $self->listen_addrs;
    push @problems, "nameserver '$_' is not a host name" for grep { !valid_hostname($_) } $self->nameservers;
    push @problems, "zone '$_' is not a domain name" for grep { !valid_hostname($_) } $self->zones;
    push @problems, 'ttl must be a whole number of seconds' if defined $f->{ttl} && $f->{ttl} !~ /^\d+$/;
    push @problems, 'health_port must be a port number (1-65535)' if defined $f->{health_port} && ($f->{health_port} !~ /^\d+$/ || $f->{health_port} < 1 || $f->{health_port} > 65535);
    push @problems, 'health_ttl must be a whole number of seconds' if defined $f->{health_ttl} && $f->{health_ttl} !~ /^\d+$/;
    push @problems, 'cache_ttl must be a whole number of seconds (0: no caches)' if defined $f->{cache_ttl} && $f->{cache_ttl} !~ /^\d+$/;
    push @problems, 'caa must be true or false' if defined $f->{caa} && !ref $f->{caa} && $f->{caa} !~ /^\s*(1|0|true|false|yes|no|on|off)\s*$/i;
    push @notes, 'caa is on but the certificates manager is not letsencrypt: no CAA record is derived (the Hearth CA is no public authority to name)' if defined $f->{caa} && bool($f->{caa}) && !$self->letsencrypt;
    my $extra = $f->{records} // [];
    if (ref $extra ne 'ARRAY') { push @problems, 'records must be a list of { name, type, content }' }
    else {
        my $i = 0;
        for my $e (@$extra) {
            $i++;
            if (ref $e ne 'HASH') { push @problems, "record $i must be a mapping { name, type, content }"; next }
            push @problems, "record $i: type '" . ($e->{type} // '') . "' is not one of @TYPES" unless grep { $_ eq uc($e->{type} // '') } @TYPES;
            push @problems, "record $i: content is missing" unless defined $e->{content} && length $e->{content};
            # a record under a removed domain (docs/domains.md "Removing") is quiet: desired leaves it out with its zone
            push @problems, "record $i: zone '$e->{zone}' is not served here (add it to zones)"
                if defined $e->{zone} && !(grep { $_ eq lc $e->{zone} } $self->zones) && !defined Hearth::Domains::Source::under_any($e->{zone}, $self->gone_domains);
        }
        # a CNAME must be the only record at its name: the config putting one beside another record (or a second CNAME) at
        # one name is a zone pdns cannot answer consistently -- and at a zone's apex it sits beside the SOA and NS, which stay
        my (%at, @names);
        for my $e (grep { ref $_ eq 'HASH' } @$extra) {
            my $zone = lc($e->{zone} // $self->base_domain);
            my $name = _qualify(lc($e->{name} // '@'), $zone);
            push @names, [ $zone, $name ] unless $at{"$zone|$name"};
            push @{ $at{"$zone|$name"} }, uc($e->{type} // '');
        }
        for my $n (@names) {
            my ($zone, $name) = @$n;
            my @types = @{ $at{"$zone|$name"} };
            next unless grep { $_ eq 'CNAME' } @types;
            push @problems, "records: $name has a CNAME and other records in the config (@{[ join ', ', @types ]}): a CNAME must be the only record at its name" if @types > 1;
            push @problems, "records: a CNAME at $name, the apex of $zone, is not valid DNS (the apex holds the SOA and NS, which stay)" if $name eq $zone;
        }
    }
    my $cfg = eval { $self->config->load };
    push @problems, 'dns needs a database: the db feature here, or a database: block pointing at the realm\'s cluster (hearth import carries it)' unless $cfg && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    if (my $dbm = eval { $self->db_module }) { push @problems, $dbm->role_doctor('pdns', file => password_file()) }   # a database elsewhere: does the role open it?
    push @notes, 'no public_ip set and no global IPv4 address found' unless $self->public_ips;
    # the other nodes' records: a node that has never answered (no key allowed there yet, no listener), one that
    # stopped answering (its last records stay in the zone), one too old to publish them, and the disagreements
    if (my @nodes = $self->fleet_nodes) {
        my $st = $self->state;
        for my $node (@nodes) {
            my $n = $st->{nodes}{$node};
            if (!$n) { push @notes, "$node has not been asked for its records yet (hearth apply, or hearth dns refresh)"; next }
            push @notes, "$node has never answered (" . (($n->{error} // '?') =~ s/\s+/ /gr) . '): nothing of it is added to the zone, and nothing is removed from the zone while it is unheard' if $n->{error} && !$n->{asked_at};
            push @notes, "$node did not answer (" . ($n->{error} =~ s/\s+/ /gr) . '); using the records it gave ' . _ago($n->{asked_at}) if $n->{error} && $n->{asked_at};
            push @notes, "$node runs hearthd " . ($n->{hearth} // '?') . ', which does not publish its records (upgrade it)' if $n->{older} && !$n->{error};
        }
        push @notes, "records conflict: $_" for $self->conflicts;
        # the last sync kept records this node cannot account for (sync_zones): the zone is not what this node would write,
        # and will not be until every node has answered -- a problem, since the fix is on this node or the unheard ones
        my $held = $self->held;
        for my $zone (sort keys %$held) {
            my $h = $held->{$zone};
            push @problems, sprintf('zone %s: %d record%s kept that this node cannot account for -- %d node%s of the fleet never answered (%s); the zone is never shrunk to this node\'s view alone (a master key here: hearth fleet key; allowed on them: hearth fleet allow)',
                                    $zone, $h->{kept}, $h->{kept} == 1 ? '' : 's', scalar @{ $h->{nodes} }, @{ $h->{nodes} } == 1 ? '' : 's', join(', ', @{ $h->{nodes} }));
        }
    }
    push @notes, $self->unplaced;     # a feature here or on another node publishing for a name under no zone served here
    # a record held twice in a zone (docs/dns.md, "Several dns nodes writing one zone"): pdns answers it once but
    # pdnsutil check-all-zones calls the zone broken; the database is the pool's, so every dns node says the same
    if ($cfg && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} }) {
        my $dups = eval { $self->duplicates };
        if ($dups && @$dups) {
            my $n = 0; $n += $_->{extra} for @$dups;
            push @problems, sprintf('%d duplicate record%s in %d zone%s (%s): the same record stored twice -- sudo hearth dns dedupe --dry-run, then sudo hearth dns dedupe',
                                    $n, $n == 1 ? '' : 's', scalar @$dups, @$dups == 1 ? '' : 's', join(', ', map { "$_->{zone} $_->{extra}" } @$dups));
        }
    }
    # pdns running but not answering for the zone is a problem a unit check misses
    my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', 'pdns.service');
    if ($arc == 0 && $cfg && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} }) {
        my ($server) = $self->listen_addrs;
        my $bd = $self->base_domain;
        my $r = $server ? eval { $self->probe($server, $bd, 'SOA') } : undef;
        my $perr = $@;
        push @problems, "pdns is running but does not answer for $bd" . ($server ? " on $server" : '') . ($perr ? ': ' . errmsg($perr) : '')
            unless $r && ($r->{rcode} // '') eq 'NOERROR' && @{ $r->{answers} // [] };
    }
    # health_aware (docs/dns.md, "Health-aware records"): with one public address there is nothing to choose between; with
    # several, the running pdns must have enable-lua-records on (pdns_control current-config: what the daemon runs with,
    # not what is on disk) and the apex must answer as A -- a LUA record pdns does not evaluate is no A record at all: NXDOMAIN for every site
    if ($self->health_aware) {
        my @ips = $self->public_ips;
        push @notes, 'health_aware does nothing with one public address: the records stay plain A (public_ip: a list, one address per edge)' if @ips == 1;
        if (@ips > 1 && $arc == 0) {
            my ($crc, $cout) = $self->runner->('pdns_control', 'current-config');
            push @problems, 'health_aware is set but the running pdns has enable-lua-records off: the public names (LUA records) cannot be answered -- hearth apply writes it and restarts pdns'
                if $crc == 0 && ($cout // '') !~ /^enable-lua-records=yes\s*$/m;
            my ($server) = $self->listen_addrs;
            my $bd = $self->base_domain;
            if ($server) {
                my $r = eval { $self->probe($server, $bd, 'A') };
                my $perr = $@;
                push @problems, "pdns does not answer $bd A on $server (" . ($r ? ($r->{rcode} // '?') : errmsg($perr)) . '): the health-aware LUA record is not evaluated (enable-lua-records off, or a pdns built without Lua)'
                    unless $r && ($r->{rcode} // '') eq 'NOERROR' && grep { ($_->{type} // '') eq 'A' } @{ $r->{answers} // [] };
            }
        }
    }
    return Hearth::Exporters::merge_check($self, { problems => \@problems, notes => \@notes }, address => { pdns => $self->webserver_address // '127.0.0.1' });
}

# ---- prepare: user, database role + schema, pdns config ------------------------------------------

sub db_module ($self) {
    return $self->{db} if $self->{db};
    my $cli = $self->cli or die "dns: needs the hearth CLI to reach the db feature\n";
    return $cli->module('db');
}

sub pdns_conf_text ($self, $pw) {
    my $s = Hearth::DB::Client::settings($self->config->load);
    my $listen = join ',', $self->listen_addrs;
    # health_aware: the LUA records (public_records) are answered only with enable-lua-records on; written whenever the
    # switch is on, so a second public address needs no further change here
    my $lua = $self->health_aware ? "# health_aware: the public names are LUA records (ifportup), docs/dns.md\nenable-lua-records=yes\n" : '';
    my $ttl = $self->cache_ttl;
    return <<"EOT" . $lua . $self->pdns_metrics_text;
# Managed by hearth (dns feature) -- do not edit; change features.dns and run `hearth apply`.
launch=gpgsql
gpgsql-host=$s->{host}
gpgsql-port=$s->{port}
gpgsql-dbname=$s->{name}
gpgsql-user=pdns
gpgsql-password=$pw
gpgsql-dnssec=no
local-address=$listen
local-port=53
disable-axfr=yes
security-poll-suffix=
# the packet and query caches: features.dns.cache_ttl seconds (docs/dns.md, "Caches and a pool of dns nodes")
cache-ttl=$ttl
query-cache-ttl=$ttl
negquery-cache-ttl=$ttl
EOT
}

# PowerDNS's built-in webserver answers /metrics (docs/metrics-exposed.md): on this node's fleet address
# among the listen addresses (one address; never 0.0.0.0, the login service may hold 8081 on the loopback),
# for the metrics node, the loopback (the doctor's probe) and the address itself. No API, no key: the
# metrics path needs none. Only while metrics are wanted here.
sub webserver_port { return 8081 }
sub webserver_address ($self) { return Hearth::Exporters::own_address($self, $self->listen_addrs) }
sub pdns_metrics_text ($self) {
    return '' unless Hearth::Exporters::on($self);
    my $addr = $self->webserver_address // return '';
    my $node = Hearth::Exporters::node($self);
    my %seen; my $allow = join ',', grep { !$seen{$_}++ } ('127.0.0.1', $addr, (defined $node ? ($node) : ()));
    return "# metrics: /metrics on the webserver, for the metrics node\nwebserver=yes\nwebserver-address=$addr\nwebserver-port=" . webserver_port() . "\nwebserver-allow-from=$allow\nwebserver-loglevel=none\napi=no\n";
}

sub prepare ($self) {
    my @changed;
    my $cfg = $self->config->load;
    die "dns: no database configured yet (hearth enable db provisions one)\n" unless ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    unless (getgrnam('pdns')) { $self->_run('groupadd', '--system', 'pdns') unless $self->dry_run; push @changed, 'created group pdns' }
    unless (getpwnam('pdns')) {
        $self->_run('useradd', '--system', '--gid', 'pdns', '--home-dir', '/var/lib/powerdns', '--no-create-home', '--shell', '/usr/sbin/nologin', '--comment', 'PowerDNS', 'pdns') unless $self->dry_run;
        push @changed, 'created user pdns';
    }
    my $pwf = password_file();
    my ($pw, $new_pw);
    if (-f $pwf) { $pw = read_secret($pwf) }
    else { $pw = _random(32); write_secret($pwf, $pw) unless $self->dry_run; push @changed, "wrote $pwf"; $new_pw = 1 }
    # the pdns role and schema, on the realm's database wherever it is (Hearth::DB, "for other modules";
    # docs/db.md "Roles of the features on a shared database"): the role with this node's password, or the
    # proof that the password opens it; the schema as the superuser, when this node reaches one
    my $db = $self->db_module;
    push @changed, $db->ensure_role('pdns', password => $pw, new => $new_pw, file => $pwf, sql => "ALTER ROLE pdns SET search_path = pdns;\n");
    my ($su, $why) = $db->superuser_access;
    if ($su) {
        my $s = Hearth::DB::Client::settings($cfg);
        my $has = $db->superuser_value("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'pdns' AND table_name = 'domains'", $s->{name});
        if (!$has) {
            my $file = $self->schema_file;
            die "dns: the PowerDNS schema file $file is missing (is pdns-backend-pgsql installed?)\n" unless -f $file;
            $db->superuser_sql("CREATE SCHEMA IF NOT EXISTS pdns AUTHORIZATION pdns;\nSET ROLE pdns;\nSET search_path TO pdns;\n" . slurp($file), $s->{name}) unless $self->dry_run;
            push @changed, 'created the pdns schema in the realm database' . ($su->{via} eq 'remote' ? " on $su->{host}" : '');
        }
    }
    else { push @changed, "remote database: the pdns schema must exist already (the node that made the pdns role made it); not checked from here: $why" }
    # pdns reads its config as pdns
    my $dir = $self->pdns_dir . '/pdns.d';
    make_path($dir) unless -d $dir || $self->dry_run;
    my $path = "$dir/hearth.conf";
    my $text = $self->pdns_conf_text($pw);
    if (!-f $path || slurp($path) ne $text) {
        unless ($self->dry_run) {
            spew_atomic($path, $text, 0640);
            my $gid = (getgrnam('pdns'))[2];
            chown 0, $gid, $path if defined $gid && $> == 0;
        }
        push @changed, (-f $path ? 'updated' : 'wrote') . " $path";
        $self->{config_changed} = 1;
    }
    for my $stale ("$dir/pdns.local.gpgsql.conf", "$dir/bind.conf") {
        next unless -e $stale;
        unlink $stale unless $self->dry_run;
        push @changed, "removed the distribution's $stale (hearth.conf replaces it)";
        $self->{config_changed} = 1;
    }
    return @changed;
}

# ---- reconcile: the zones and records in the database --------------------------------------------

sub connect ($self) {
    return $self->{dbh} //= do {
        if ($self->{connect}) { $self->{connect}->($self->config->load) }
        else {
            my $s = Hearth::DB::Client::settings($self->config->load);
            my $dbh = DBI->connect(Hearth::DB::Client::dsn($s), 'pdns', read_secret(password_file()), { RaiseError => 1, PrintError => 0, AutoCommit => 1, AutoInactiveDestroy => 1 })
                or die "dns: cannot connect to the database as pdns: " . ($DBI::errstr // '?') . "\n";
            $dbh->do('SET search_path TO pdns');
            $dbh->do('SET client_min_messages TO warning');
            $dbh;
        }
    };
}

# ---- forget: hearth's pdns file and the pending challenges go; the zones are in the database -------

sub forget ($self) {
    my @changed;
    for my $f ($self->pdns_dir . '/pdns.d/hearth.conf', $self->challenges_file, $self->state_file) {
        next unless -e $f;
        unlink $f unless $self->dry_run;
        push @changed, "removed $f";
    }
    return @changed;
}

sub data ($self) {
    return ((-f password_file() ? { what => "the pdns role's password", path => password_file() } : ()),
            { what => 'the zones and their records (schema pdns) and the pdns role', db => 1 });
}

# the dns schema (the pending DNS-01 proofs) migrated on the realm database, as the realm role; a database that cannot
# be reached now leaves the proofs in the state file here, which still works
sub migrate ($self) {
    return $self->{migrate}->($self) if $self->{migrate};
    require Hearth::DB::Schema;
    my $cfg = $self->config->load;
    my $schema = Hearth::DB::Schema->new(dbh => Hearth::DB::Client->connect($cfg), cfg => $cfg);
    if ($self->dry_run) { my @p = $schema->pending("dns"); return @p ? ("would migrate dns to " . sprintf("%03d", $p[-1]{version})) : () }
    $schema->ensure;
    my @d = $schema->apply("dns");
    delete $self->{challenge_store_obj} if @d;
    return @d ? ("migrated dns to " . sprintf("%03d", $d[-1]{version})) : ();
}

# at apply: the other nodes asked for their records first (a node that does not answer keeps its last
# answer), then the zones written from everything known
sub reconcile ($self) {
    my @changed = eval { $self->migrate };
    push @changed, map { "asked $_: new records" } $self->ask_nodes;
    return (@changed, $self->sync_zones);
}

# the nodes of the fleet this one has never heard from: not asked yet, or every ask refused or unanswered (no key here,
# the key not allowed there, no listener). Their records are not in this node's view -- so while any is unheard the
# view is not the whole truth, and a zone is never shrunk to it (sync_zones)
sub blind_nodes ($self) {
    my $st = $self->state;
    return grep { my $n = $st->{nodes}{$_}; !($n && $n->{asked_at}) } $self->fleet_nodes;
}
# what the last sync kept in each zone because this node could not account for it: { zone => { kept, nodes } }
sub held ($self) { my $h = $self->state->{held}; return ref $h eq 'HASH' ? $h : {} }

# the zones and records into the database from what is known now (no node asked): what `hearth apply`,
# `hearth dns refresh` and `hearth dns challenge` end with.
#
# A dns node that cannot hear a node of the fleet (no master key here, its key not allowed there) sees fewer records
# than a dns node that can; rewriting the shared zones from that view removed the unheard nodes' records, and two dns
# nodes then flapped the zones every minute (one wrote 417 records, the other 336). So while any fleet node has never
# answered, a zone is only ever ADDED to: what is in the database and not in this node's view stays (the SOA is always
# this node's), the zone is written only when the view brings something new -- a DNS-01 proof, a site of this node --
# and the doctor names what was kept and why. Once every node has answered the zone is rewritten whole, as before.
sub sync_zones ($self) {
    my @changed;
    my ($zones_changed, $zones_added) = (0, 0);
    my $dbh = $self->connect;
    my $want = $self->desired;
    my @blind = $self->blind_nodes;
    my %held;
    for my $zone (sort keys %$want) {
        my $r = $self->_sync_zone($dbh, $zone, $want->{$zone}, \@blind, \%held);
        push @changed, @{ $r->{changed} };
        $zones_added++ if $r->{added};
        $zones_changed++ if $r->{written};
    }
    # a zone the domains table brought and no longer does (its removal is through: the registrar sends the world elsewhere,
    # or the administrator forced it): its records and the zone go from the database. Only a zone this node served FROM THE
    # TABLE is ever dropped -- a config zone left out of the config stays as it always did (docs/dns.md).
    my %table_now = map { $_ => 1 } $self->table_zones;
    my %tomb = map { $_ => 1 } $self->tombstoned_zones;
    delete $table_now{$_} for keys %tomb;
    my @dropped;
    # ... and a zone the domains table says is removed (its tombstone, identity 023), a config zone among them: the
    # administrator removed the domain through the domains API, which is the config's word overruled on purpose
    my %cand = map { $_ => 1 } (@{ $self->state->{table_zones} // [] }, keys %tomb);
    delete $cand{ lc $self->base_domain };
    for my $zone (sort grep { !$want->{$_} && !$table_now{$_} } keys %cand) {
        my ($id) = $dbh->selectrow_array('SELECT id FROM domains WHERE name = ?', undef, $zone);
        unless (defined $id) { push @dropped, $zone; next }
        unless ($self->dry_run) {
            $dbh->begin_work;
            eval { $self->_zone_lock($dbh, $zone); $dbh->do('DELETE FROM records WHERE domain_id = ?', undef, $id); $dbh->do('DELETE FROM domains WHERE id = ?', undef, $id); $dbh->commit; 1 }
                or do { my $e = $@; eval { $dbh->rollback }; die($e =~ /^dns: waited/ ? $e : "dns: dropping zone $zone failed: " . errmsg($e) . "\n") };
        }
        push @changed, "dropped zone $zone (removed from the realm's domains)";
        $zones_added++;      # pdns lists its zones again (rediscover), as for a new one
        push @dropped, $zone;
        $zones_changed++;
    }
    unless ($self->dry_run) {       # what the doctor says about the kept records, until every node has answered and the zones are rewritten whole
        my $st = $self->state;
        if (%held) { $st->{held} = \%held } else { delete $st->{held} }
        my %gone = map { $_ => 1 } @dropped;
        my %keep = map { $_ => 1 } grep { !$gone{$_} && $want->{$_} } @{ $st->{table_zones} // [] };
        $keep{$_} = 1 for grep { $want->{$_} } keys %table_now;
        if (%keep) { $st->{table_zones} = [ sort keys %keep ] } else { delete $st->{table_zones} }
        $self->_write_state;
    }
    if ($zones_changed && !$self->dry_run) {
        # a zone that was not there a moment ago: pdns keeps the list of zones it serves (the zone cache,
        # rebuilt every zone-cache-refresh-interval, 300 s) and answers REFUSED for a name under a zone it
        # has not seen -- `pdns_control rediscover` has the backends list their zones again and the cache
        # rebuilt now. Then the packet and query caches: pdns keeps a negative answer for a minute, and a
        # record just written must be visible now (a DKIM record checked a moment before it was published,
        # a new site's name)
        $self->runner->('pdns_control', 'rediscover') if $zones_added;
        $self->runner->('pdns_control', 'purge');
    }
    $self->write_metrics;
    if ($self->{config_changed} && !$self->dry_run) {
        my ($rc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', 'pdns.service');
        if ($rc == 0) { $self->_run('systemctl', '--no-ask-password', 'restart', '--', 'pdns.service'); push @changed, 'restarted pdns (new configuration)' }
    }
    return @changed;
}

# The zone lock (docs/dns.md, "Several dns nodes writing one zone"): every dns node of a pool writes the same zones in the
# one shared pdns schema, from `hearth apply`, the refresh timer and the DNS-01 hook. A rewrite is DELETE + INSERT in one
# transaction -- but at PostgreSQL's READ COMMITTED two such transactions on one zone do not see each other: the second
# one's DELETE waits for the first's rows, finds them gone at the first's COMMIT, cannot see the rows the first INSERTed,
# and inserts its own beside them. On 2026-12-28 two production dns nodes rewrote the realm's own zone in the same second and
# every record of it was there twice (pdnsutil check-all-zones: "Duplicate record found in rrset"). So each zone is read,
# compared and written in one transaction that first takes pg_advisory_xact_lock(hashtext('hearth.dns.zone:<zone>')):
# the second node waits (features.db.lock_wait_seconds at most, then a plain error), then reads what the first wrote and
# rewrites only if its view still differs. COMMIT releases the lock; a killed hearth's connection drops it.
sub zone_lock_key ($zone) { return 'hearth.dns.zone:' . lc $zone }
sub lock_wait ($self) { require Hearth::DB::Schema; return $self->{lock_wait} if $self->{lock_wait}; return Hearth::DB::Schema::lock_wait_seconds($self->config->load) }
sub _zone_lock ($self, $dbh, $zone) {
    my $wait = $self->lock_wait;
    $dbh->do("SET LOCAL lock_timeout = '${wait}s'", undef);
    eval { $dbh->do('SELECT pg_advisory_xact_lock(hashtext(?))', undef, zone_lock_key($zone)); 1 }
        or do { my $e = $@; die "dns: waited $wait s for the lock on zone $zone, another dns node is writing it -- run it again, or raise features.db.lock_wait_seconds\n" if Hearth::DB::Schema::lock_timed_out($e); die $e };
    return 1;
}
# in one transaction under the zone lock (a dry run reads without either): returns { changed => [...], added, written }
sub _sync_zone ($self, $dbh, $zone, $want, $blind, $held) {
    my $dry = $self->dry_run;
    my $res;
    $dbh->begin_work unless $dry;
    eval {
        $self->_zone_lock($dbh, $zone) unless $dry;
        $res = $self->_sync_zone_locked($dbh, $zone, $want, $blind, $held);
        $dbh->commit unless $dry;
        1;
    } or do { my $e = $@; eval { $dbh->rollback } unless $dry; die($e =~ /^dns: / ? $e : "dns: writing zone $zone failed: " . errmsg($e) . "\n") };
    return $res;
}
# the key two records are the same by, in the stored form: MX/SRV priority apart, no trailing dots, the SOA without its serial
sub _rec_key ($r) { my ($prio, $content) = _store_form($r); return join '|', $r->{name}, $r->{type}, $prio, ($r->{type} eq 'SOA' ? _soa_noserial($content) : $content), $r->{ttl} }
sub _sync_zone_locked ($self, $dbh, $zone, $want, $blind, $held) {
    my %res = (changed => [], added => 0, written => 0);
    my ($id) = $dbh->selectrow_array('SELECT id FROM domains WHERE name = ?', undef, $zone);
    if (!defined $id) {
        ($id) = $dbh->selectrow_array("INSERT INTO domains (name, type) VALUES (?, 'NATIVE') RETURNING id", undef, $zone) unless $self->dry_run;
        push @{ $res{changed} }, "added zone $zone";
        $res{added} = 1;
    }
    my $cur = defined $id ? $dbh->selectall_arrayref('SELECT name, type, content, ttl, prio FROM records WHERE domain_id = ?', { Slice => {} }, $id) // [] : [];
    my ($old_serial) = map { (split ' ', $_->{content})[2] } grep { $_->{type} eq 'SOA' } @$cur;
    my %have; $have{ _rec_key({ %$_, content => _display_form($_) }) }++ for @$cur;
    my %need = map { _rec_key($_) => 1 } @$want;
    # a record held twice (two writers before the zone lock, or by hand): the zone is rewritten whole, once
    my $dups = 0; $dups += $_ - 1 for values %have;
    return \%res if !$dups && join("\n", sort keys %have) eq join("\n", sort keys %need);
    # unheard nodes: what the zone holds beyond this node's view is kept (another dns node, or this one when it could
    # hear, put it there); the zone is written only for what the view adds, or to drop a duplicate
    my %seen;
    my @extra = @$blind ? grep { my $k = _rec_key({ %$_, content => _display_form($_) }); $_->{type} ne 'SOA' && !$need{$k} && !$seen{$k}++ } @$cur : ();
    if (@extra) {
        $held->{$zone} = { kept => scalar @extra, nodes => [@$blind] };
        return \%res unless $dups || grep { !$have{$_} } keys %need;
    }
    my $serial = _next_serial($old_serial);
    unless ($self->dry_run) {
        $dbh->do('DELETE FROM records WHERE domain_id = ?', undef, $id);
        for my $r (@$want) {
            my ($prio, $content) = _store_form($r);
            $content = _soa_with_serial($content, $serial) if $r->{type} eq 'SOA';
            $dbh->do('INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled, auth) VALUES (?, ?, ?, ?, ?, ?, false, true)',
                undef, $id, $r->{name}, $r->{type}, $content, $r->{ttl}, $prio);
        }
        for my $r (@extra) {        # as they were stored
            $dbh->do('INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled, auth) VALUES (?, ?, ?, ?, ?, ?, false, true)',
                undef, $id, $r->{name}, $r->{type}, $r->{content}, $r->{ttl}, $r->{prio} // 0);
        }
    }
    push @{ $res{changed} }, sprintf('%s zone %s (%d records, serial %s)', (@$cur ? 'updated' : 'wrote'), $zone, scalar(@$want) + scalar(@extra), $serial)
                 . ($dups ? sprintf('; %d duplicate record%s dropped', $dups, $dups == 1 ? '' : 's') : '')
                 . (@extra ? sprintf('; kept %d record%s this node cannot account for: %d node%s of the fleet never answered', scalar @extra, @extra == 1 ? '' : 's', scalar @$blind, @$blind == 1 ? '' : 's') : '');
    $res{written} = 1;
    return \%res;
}

# ---- records held twice (hearth dns dedupe, the doctor, dns.prom) -----------------------------------------------------
#
# Two rows are the same record when the zone, name, type, priority and content agree (pdnsutil's "Duplicate record found
# in rrset" -- a ttl apart is the same record too); a zone's SOA rows are one record whatever their serials. The rows
# pdnsutil rectify-zone writes for empty non-terminals (type NULL) are never counted.
use constant DUP_PARTITION => "domain_id, lower(name), type, prio, CASE WHEN type = 'SOA' THEN '' ELSE content END";
use constant DUPLICATES_SQL => 'SELECT d.name AS zone, count(*)::int AS groups, sum(g.n - 1)::int AS extra FROM (SELECT domain_id, count(*) AS n FROM records WHERE type IS NOT NULL GROUP BY '
                             . DUP_PARTITION . ' HAVING count(*) > 1) g JOIN domains d ON d.id = g.domain_id GROUP BY d.name ORDER BY d.name';
# the rows of one zone that duplicate a row with a lower id: what dedupe removes
use constant DUP_ROWS_SQL => 'SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY ' . DUP_PARTITION . ' ORDER BY id) AS rn FROM records WHERE domain_id = ? AND type IS NOT NULL) x WHERE rn > 1 ORDER BY id';
# [ { zone, groups, extra } ] for every zone in the database with a record held more than once; dies without the database
sub duplicates ($self) { return $self->connect->selectall_arrayref(DUPLICATES_SQL, { Slice => {} }) // [] }

# remove the duplicate rows of the zones (all that have any, or the ones named): per zone one transaction under the zone
# lock, so a refresh on another dns node waits; the SOA is left as it is (pdns already answered the record once).
# Returns [ { zone, removed, groups } ]; a dry run counts.
sub dedupe ($self, @zones) {
    my $dbh = $self->connect;
    my %want = map { lc($_) => 1 } @zones;
    my @todo = grep { !%want || $want{ $_->{zone} } } @{ $self->duplicates };
    my @done;
    for my $z (@todo) {
        my $zone = $z->{zone};
        my $dry = $self->dry_run;
        $dbh->begin_work unless $dry;
        my $ids;
        eval {
            $self->_zone_lock($dbh, $zone) unless $dry;
            my ($id) = $dbh->selectrow_array('SELECT id FROM domains WHERE name = ?', undef, $zone);
            $ids = defined $id ? $dbh->selectcol_arrayref(DUP_ROWS_SQL, undef, $id) : [];
            $dbh->do('DELETE FROM records WHERE id = ANY(?)', undef, $ids) if @$ids && !$dry;
            $dbh->commit unless $dry;
            1;
        } or do { my $e = $@; eval { $dbh->rollback } unless $dry; die($e =~ /^dns: / ? $e : "dns: removing the duplicates of zone $zone failed: " . errmsg($e) . "\n") };
        push @done, { zone => $zone, removed => scalar @$ids, groups => $z->{groups} };
    }
    return \@done;
}

# dns.prom for the node exporter's textfile collector (docs/metrics-exposed.md): per zone in the database, the rows that
# duplicate another (0 for a clean zone, so the series is there); written after every zone sync and every dedupe
sub metrics_file ($self) { return Hearth::Exporters::textfile_dir() . '/dns.prom' }
sub metrics_text ($self, $zones, $dups) {
    my %extra = map { $_->{zone} => $_->{extra} } @$dups;
    my $q = sub ($v) { return ($v // '') =~ s/(["\\])/\\$1/gr };
    my @l = ('# HELP hearth_dns_duplicate_records Rows of the zone that duplicate another row (the same record stored twice): hearth dns dedupe removes them.',
             '# TYPE hearth_dns_duplicate_records gauge');
    push @l, map { sprintf 'hearth_dns_duplicate_records{zone="%s"} %d', $q->($_), $extra{$_} // 0 } sort keys %{ { map { $_ => 1 } @$zones, keys %extra } };
    return join("\n", @l) . "\n";
}
sub write_metrics ($self) {
    return 0 if $self->dry_run || !-d Hearth::Exporters::textfile_dir();
    my $ok = eval {
        my $zones = $self->connect->selectcol_arrayref('SELECT name FROM domains ORDER BY name') // [];
        spew_atomic($self->metrics_file, $self->metrics_text($zones, $self->duplicates), 0644);
        1;
    };
    return $ok ? 1 : 0;
}
# one line into the journal (ident hearth: journalctl -t hearth), as root
our $JOURNAL;     # tests: a code ref that takes the lines
sub journal ($self, @l) {
    return $JOURNAL->(@l) if ref $JOURNAL eq 'CODE';
    return unless $> == 0;
    require Sys::Syslog;
    Sys::Syslog::openlog('hearth', 'ndelay,pid', 'daemon') unless $self->{syslog}++;
    Sys::Syslog::syslog('info', '%s', "dns $_") for @l;
}

# The generic SQL backend wants an MX/SRV priority in its own column and no
# trailing dots on names: ("10 mail.example.com." -> prio 10, "mail.example.com").
sub _store_form ($r) {
    my ($type, $content) = ($r->{type}, $r->{content} // '');
    $content =~ s/^\s+|\s+$//g;
    my $prio = 0;
    if ($type =~ /^(MX|SRV)$/ && $content =~ /^(\d+)\s+(.+)$/) { ($prio, $content) = ($1 + 0, $2) }
    $content =~ s/\.$// if $type =~ /^(MX|SRV|NS|CNAME|PTR|SOA)$/;
    return ($prio, $content);
}
# ...and back: what a human (and the config) calls the record's content
sub _display_form ($row) { return $row->{type} =~ /^(MX|SRV)$/ ? ($row->{prio} // 0) . " $row->{content}" : $row->{content} }

sub _soa_noserial ($c) { my @f = split ' ', $c; $f[2] = '0' if @f > 2; return join ' ', @f }
sub _soa_with_serial ($c, $serial) { my @f = split ' ', $c; $f[2] = $serial; return join ' ', @f }
sub _next_serial ($old) { my $t = time; return (defined $old && $old =~ /^\d+$/ && $old >= $t) ? $old + 1 : $t }

sub status_text ($self) {
    my ($addr) = $self->listen_addrs;
    my $pub = join '/', $self->public_ips;
    my $where = (length $pub && $pub ne ($addr // '')) ? "$addr, public_ip $pub" : $addr;
    return 'no address to listen on' unless $addr;
    my $r = eval { $self->probe($addr, $self->base_domain, 'SOA') };
    return "not answering on $addr" unless $r;
    return "answering on $addr but not authoritative for " . $self->base_domain . ' yet' unless $r->{aa} && @{ $r->{answers} };
    my $text = sprintf('serving %d zone%s on %s', scalar($self->zones), scalar($self->zones) == 1 ? '' : 's', $where);
    # with other nodes to ask: how many records the zones hold, and how many of them came from the fleet -- or, before the
    # first ask (a fresh join: the timer runs within the minute), that it is pending, which "0 from 0 nodes" did not say
    if (my @nodes = $self->fleet_nodes) {
        if (!$self->state->{asked_at}) { $text .= ', first refresh pending (the ' . scalar(@nodes) . ' other node' . (@nodes == 1 ? '' : 's') . ' not asked yet: hearth dns refresh asks now)' }
        elsif (my $c = $self->record_counts) {
            $text .= ", $c->{total} records ($c->{fleet} from $c->{nodes} node" . ($c->{nodes} == 1 ? '' : 's') . ')';
            my $kept = 0; $kept += $_->{kept} for values %{ $self->held };
            $text .= ", $kept kept unaccounted for (unheard nodes)" if $kept;
        }
    }
    return $text;
}
sub _ago ($t) {
    return 'never' unless $t;
    my $s = time - $t;
    return $s < 90 ? "$s s ago" : $s < 5400 ? int($s / 60) . ' min ago' : $s < 172800 ? int($s / 3600) . ' h ago' : int($s / 86400) . ' days ago';
}

sub probe ($self, $server, $name, $type) {
    return $self->{probe} ? $self->{probe}->($server, $name, $type) : Hearth::DNS::Probe::query($server, $name, $type);
}
# what this node's pdns answers (for another feature checking its own record), or undef when it cannot be asked
sub answer_here ($self, $name, $type) {
    my ($addr) = $self->listen_addrs;
    return undef unless $addr;
    return eval { $self->probe($addr, $name, $type) };
}

# ---- verbs --------------------------------------------------------------------------------------

# Read-only: the line `hearth status` shows for dns (status_text: what pdns answers, the zones, the record counts),
# then the zones themselves -- how many records the derived set holds and how many of them the fleet's nodes brought
# (record_counts), when the nodes were last asked (the state hearth-dns-refresh.timer keeps) and what each said, the
# nameservers and public_ip -- and the doctor's problems and notes (check). Nothing is asked, nothing written, no
# database connection: the zone summary comes from the derived set, so it needs no root.
sub cmd_status ($self, @args) {
    my $o = $self->getopts(\@args, 'json');
    die "usage: hearth dns status [--json]\n" if @args;
    my $text = $self->status_text;
    my $c = $self->check;
    my @zones = $self->zones;
    my @ns = $self->nameservers;
    my @pub = $self->public_ips;
    my $counts = $self->record_counts;
    my $st = $self->state;
    my @nodes = $self->fleet_nodes;
    my %node = map { my $n = $st->{nodes}{$_}; ($_ => { hostname => $n->{hostname}, asked_at => $n->{asked_at}, error => $n->{error}, records => scalar @{ $n->{records} // [] } }) } grep { $st->{nodes}{$_} } @nodes;
    if ($o->{json} || $self->opt('json')) {
        $self->json({ status => $text, zones => \@zones, nameservers => \@ns, public_ip => \@pub, records => $counts, fleet_nodes => \@nodes, last_refresh => (@nodes ? $st->{asked_at} : undef),
                      first_refresh_pending => ((@nodes && !$st->{asked_at}) ? JSON::PP::true : JSON::PP::false), held => $self->held,
                      health_aware => ($self->health_aware ? JSON::PP::true : JSON::PP::false), lua_records => ($self->lua_active ? JSON::PP::true : JSON::PP::false),
                      ($self->health_aware ? (health_port => $self->health_port + 0, health_ttl => $self->health_ttl + 0) : ()),
                      nodes => \%node, problems => $c->{problems}, notes => $c->{notes} });
        return @{ $c->{problems} } ? 1 : 0;
    }
    $self->say("dns: $text",
               '  zones:        ' . join(', ', @zones),
               '  nameservers:  ' . join(', ', @ns),
               '  public_ip:    ' . (@pub ? join(', ', @pub) : 'none (set features.dns.public_ip)'),
               '  health_aware: ' . (!$self->health_aware ? 'off (an A record per public address)'
                                     : @pub > 1 ? 'on: every public name is one LUA record answering with the addresses up on port ' . $self->health_port . ' (ttl ' . $self->health_ttl . '); the nameserver names plain A'
                                                : 'on, but one public address: plain A records (nothing to choose between)'),
               '  records:      ' . ($counts ? "$counts->{total} in the zones" . (!@nodes ? ' (this node\'s own features; fleet.nodes names no other node)' : !$st->{asked_at} ? '; first refresh pending (the fleet\'s nodes have not been asked yet)' : ", $counts->{fleet} from $counts->{nodes} node" . ($counts->{nodes} == 1 ? '' : 's') . ' of the fleet') : 'cannot be derived'),
               '  last refresh: ' . (!@nodes ? 'nothing to ask: fleet.nodes names no other node' : !$st->{asked_at} ? 'never: first refresh pending (' . join(', ', @nodes) . ' to ask; hearth-dns-refresh.timer runs within the minute, hearth dns refresh asks now)' : _ago($st->{asked_at}) . ' (' . join(', ', @nodes) . ' asked; hearth dns refresh asks now)'));
    for my $zone (sort keys %{ $self->held }) { my $h = $self->held->{$zone}; $self->say("  kept in $zone: $h->{kept} record" . ($h->{kept} == 1 ? '' : 's') . ' this node cannot account for (' . join(', ', @{ $h->{nodes} }) . ' never answered); the zone is not shrunk to this node\'s view') }
    for my $n (grep { $node{$_} } @nodes) {
        my $x = $node{$n};
        $self->say(sprintf '  %s%s: %s', $n, ($x->{hostname} ? " ($x->{hostname})" : ''),
                   $x->{error} ? 'not answering (' . ($x->{error} =~ s/\s+/ /gr) . ')' . ($x->{asked_at} ? "; $x->{records} records kept from " . _ago($x->{asked_at}) : '; never answered')
                               : "$x->{records} records, answered " . _ago($x->{asked_at}));
    }
    $self->say("  problem: $_") for @{ $c->{problems} };
    $self->say("  note: $_") for @{ $c->{notes} };
    return @{ $c->{problems} } ? 1 : 0;
}

sub cmd_zones ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth dns zones [--json]\n" if @args;
    my $dbh = $self->connect;
    my $rows = $dbh->selectall_arrayref(<<'SQL', { Slice => {} });
SELECT d.name, d.type, count(r.id) AS records,
       (SELECT split_part(content, ' ', 3) FROM records s WHERE s.domain_id = d.id AND s.type = 'SOA' LIMIT 1) AS serial
  FROM domains d LEFT JOIN records r ON r.domain_id = d.id GROUP BY d.id ORDER BY d.name
SQL
    my %mine = map { $_ => 1 } $self->zones;
    if ($self->opt('json')) { $self->json([ map { { %$_, managed => ($mine{ $_->{name} } ? 1 : 0) } } @$rows ]); return 0 }
    $self->say(@$rows ? table([ 'ZONE', 'TYPE', 'RECORDS', 'SERIAL', 'MANAGED' ], map { [ $_->{name}, $_->{type}, $_->{records}, $_->{serial} // '-', $mine{ $_->{name} } ? 'hearth' : '' ] } @$rows)
                      : 'no zones yet (hearth apply writes them)');
    return 0;
}

sub cmd_records ($self, @args) {
    $self->getopts(\@args);
    my $zone = lc(shift @args // $self->base_domain);
    die "usage: hearth dns records [<zone>] [--json]\n" if @args;
    my $dbh = $self->connect;
    my $rows = $dbh->selectall_arrayref('SELECT r.name, r.type, r.ttl, r.content, r.prio FROM records r JOIN domains d ON d.id = r.domain_id WHERE d.name = ? ORDER BY r.name, r.type, r.prio, r.content', { Slice => {} }, $zone);
    $_->{content} = _display_form($_) for @$rows;
    delete $_->{prio} for @$rows;
    # where each came from: the derived set says (matched in the stored form; the SOA by name, its serial differs)
    my $want = eval { $self->desired };
    my %from;
    for my $r (@{ $want->{$zone} // [] }) { my ($p, $c) = _store_form($r); $from{ $r->{type} eq 'SOA' ? "$r->{name}|SOA" : "$r->{name}|$r->{type}|$p|$c" } //= $r->{from} }
    for my $r (@$rows) { my ($p, $c) = _store_form($r); $r->{from} = $from{ $r->{type} eq 'SOA' ? "$r->{name}|SOA" : "$r->{name}|$r->{type}|$p|$c" } // [] }
    if ($self->opt('json')) { $self->json($rows); return 0 }
    $self->say(@$rows ? table([ 'NAME', 'TYPE', 'TTL', 'CONTENT', 'FROM' ], map { [ $_->{name}, $_->{type}, $_->{ttl}, $_->{content}, Hearth::DNS::Records::from_text(@{ $_->{from} }) || 'not derived' ] } @$rows) : "no records for $zone");
    return 0;
}

# --quiet is the timer's form (hearth-dns-refresh.timer, every minute): a mail node that rotated its DKIM key,
# a web node that gained a site, a node that joined the fleet is in the zone within that long without anyone's
# hand, and the journal stays empty while nothing changes -- when a zone was rewritten, the lines that say so
# are printed even so (--quiet is the CLI's own switch, which silences say; the journal should keep a changed
# zone). Nothing is asked and nothing written when fleet.nodes names no other node: this node's own records
# are hearth apply's business.
sub cmd_refresh ($self, @args) {
    my $quiet = $self->opt('quiet') || grep { $_ eq '--quiet' } @args;
    die "usage: hearth dns refresh [--quiet]\n" if grep { $_ ne '--quiet' } @args;
    my @nodes = $self->fleet_nodes;
    unless (@nodes) {
        # nobody to ask -- but the domains table may have brought a zone or taken one away (docs/domains.md): the zones are
        # written from what this node knows, when that changed anything
        if ($self->dry_run) { $self->say('nothing to ask: fleet.nodes names no other node; would write the zones if the domains table changed them'); return 0 }
        my @w = $self->sync_zones;
        if ($quiet) { print { $self->{cli}{out} } map { "$_\n" } @w if @w; return 0 }
        $self->say('nothing to ask: fleet.nodes names no other node (this node\'s own records are written by hearth apply)', map { "  $_" } @w);
        return 0;
    }
    if ($self->dry_run) { $self->say('would ask ' . join(', ', @nodes) . ' for their records and rewrite the zones if anything changed'); return 0 }
    my @asked = $self->ask_nodes;
    my @w = $self->sync_zones;
    my @lines = ((@asked ? 'new records from ' . join(', ', @asked) : 'the nodes say what they said before'), map { "  $_" } @w);
    if ($quiet) { print { $self->{cli}{out} } map { "$_\n" } @lines if @w; return 0 }
    $self->say(@lines, 'dns: ' . $self->status_text);
    return 0;
}

sub cmd_dedupe ($self, @args) {
    my @bad = grep { /^-/ || !valid_hostname($_) } @args;
    die "usage: hearth dns dedupe [<zone>...] [--dry-run]\n" if @bad;
    my $dry = $self->dry_run;
    my $done = $self->dedupe(@args);
    unless (@$done) { $self->say('no record is held twice' . (@args ? ' in ' . join(', ', @args) : ' in any zone')); return 0 }
    my $total = 0; $total += $_->{removed} for @$done;
    my @lines = map { sprintf('%s: %s %d duplicate row%s (%d record%s held more than once)', $_->{zone}, $dry ? 'would remove' : 'removed', $_->{removed}, $_->{removed} == 1 ? '' : 's', $_->{groups}, $_->{groups} == 1 ? '' : 's') } @$done;
    unless ($dry) {
        $self->journal("dedupe: $_") for @lines;
        $self->runner->('pdns_control', 'purge') if $total;
        $self->write_metrics;
    }
    $self->say(@lines, sprintf('%s %d row%s in %d zone%s%s', $dry ? 'would remove' : 'removed', $total, $total == 1 ? '' : 's', scalar @$done, @$done == 1 ? '' : 's', $dry ? ' (a dry run: nothing changed)' : ''));
    return 0;
}

sub cmd_test ($self, @args) {
    $self->getopts(\@args);
    my ($name, $type) = @args;
    die "usage: hearth dns test [<name> [<type>]]\n" if @args > 2;
    $name = lc($name // $self->base_domain);
    $type = uc($type // ($name eq $self->base_domain ? 'SOA' : 'A'));
    my ($addr) = $self->listen_addrs;
    my $pub = join '/', $self->public_ips;
    my $where = (length $pub && $pub ne ($addr // '')) ? "$addr, public_ip $pub" : $addr;
    die "dns: no address to ask (features.dns.listen)\n" unless $addr;
    my $r = $self->probe($addr, $name, $type);
    if ($self->opt('json')) { $self->json({ server => $addr, name => $name, type => $type, %$r }); return $r->{rcode} eq 'NOERROR' ? 0 : 1 }
    $self->say(sprintf('%s %s @%s: %s%s', $name, $type, $addr, $r->{rcode}, $r->{aa} ? ' (authoritative)' : ''),
        map { sprintf('  %s %s %s %s', $_->{name}, $_->{ttl}, $_->{type}, $_->{data}) } @{ $r->{answers} });
    return $r->{rcode} eq 'NOERROR' && @{ $r->{answers} } ? 0 : 1;
}

# set <name> <value> | clear <name>, checked: ($verb, $name, $value)
sub _challenge_args ($self, @args) {
    my ($verb, $name, $value) = @args;
    die "usage: hearth dns challenge set <name> <value> | clear <name>\n"
        unless defined $verb && (($verb eq 'set' && @args == 3 && length $value) || ($verb eq 'clear' && @args == 2));
    $name = lc($name =~ s/\.$//r);
    die "challenge: '$name' is not a host name\n" unless valid_hostname($name);
    return ($verb, $name, $value);
}

# the dns nodes this one asks for its proofs, fleet.dns (a node without the dns feature), in order; none when unset
sub fleet_dns_nodes ($self) { return Hearth::Util::fleet_dns_nodes($self->config->load) }
sub fleet_dns ($self) { my @n = $self->fleet_dns_nodes; return @n ? $n[0] : undef }

# the proof published on (or removed from) a dns node fleet.dns names, through its listener: the nodes are tried in
# order and the first that takes it is it (every dns node serves the same zones from the realm database); one line
# that says what to do when none can, and a non-zero exit so certbot fails cleanly
sub challenge_remote ($self, @args) {
    my ($verb, $name, $value) = $self->_challenge_args(@args);
    my @nodes = $self->fleet_dns_nodes
        or die "dns challenge: the dns feature is not enabled here and fleet.dns names no node that runs it -- a DNS-01 proof needs one"
             . " (sudo hearth enable dns here, or fleet.dns: <the dns node's fleet address> in the config; docs/fleet.md)\n";
    if ($self->dry_run) { $self->say("would ask $nodes[0] to " . ($verb eq 'set' ? "publish _acme-challenge.$name TXT" : "remove the _acme-challenge.$name records") . (@nodes > 1 ? ' (then ' . join(', ', @nodes[1 .. $#nodes]) . ' if it does not answer)' : '')); return 0 }
    my @errors;
    for my $node (@nodes) {
        my $r = $self->fleet_client->dns_challenge($node, $verb, $name, $value);
        if ($r->{error}) { push @errors, $r->{error}; next }
        my $who = $r->{node_name} ? "$node ($r->{node_name})" : $node;
        $self->say($verb eq 'set' ? "published _acme-challenge.$name TXT through $who" : "removed the _acme-challenge.$name records through $who");
        return 0;
    }
    die 'dns challenge: ' . (@errors > 1 ? 'no dns node fleet.dns names took it: ' . join('; ', @errors) : $errors[0]) . "\n";
}

sub cmd_challenge ($self, @args) {
    my ($verb, $name, $value) = $self->_challenge_args(@args);
    die "challenge: '$name' is not under a zone hearth serves here (" . join(', ', $self->zones) . ")\n" unless Hearth::DNS::Records::zone_for($name, $self->zones);
    if (my $st = $self->challenge_store) {              # the realm's database: every dns node sees it, a refresh anywhere keeps it
        if ($verb eq 'set') { $st->set($name, $value, eval { $self->cli->node->hostname } // '') } else { $st->clear($name) }
    }
    else {
        my $c = $self->challenges;
        if ($verb eq 'set') { my %seen = map { $_ => 1 } @{ $c->{$name} // [] }; push @{ $c->{$name} }, $value unless $seen{$value} }
        else { delete $c->{$name} }
        $self->save_challenges($c);
    }
    my @changed = $self->sync_zones;                    # no node asked: certbot is waiting, and the proof is this node's
    $self->runner->('pdns_control', 'purge');          # the packet and query caches: the proof must be visible now
    $self->say(($verb eq 'set' ? "published _acme-challenge.$name TXT" : "removed the _acme-challenge.$name records"), @changed);
    $self->challenge_peers($verb, $name, $value) unless $ENV{HEARTH_FLEET_INSIDE} || $self->dry_run;
    return 0;
}

# the other dns nodes of the pool: fleet.dns without this node's own addresses (a dns node carries the same fleet.dns as the
# rest of the realm, itself included)
sub peer_dns_nodes ($self) {
    my %mine = map { $_ => 1 } $self->node_ips;
    return grep { !$mine{ s/^[^@]+@//r } } $self->fleet_dns_nodes;
}
# the proof is a row every dns node reads, but a peer's pdns answers from its caches for up to cache_ttl seconds: each peer
# is asked, through its listener, to publish the same proof -- its challenge verb finds the row in place and purges its own
# caches (and, asked from inside the fleet, asks nobody further). A peer that cannot be asked is a line in certbot's output,
# not a failure: its answer catches up when its cache expires. The peers must allow this node's key (hearth fleet allow).
sub challenge_peers ($self, $verb, $name, $value) {
    for my $node ($self->peer_dns_nodes) {
        my $r = $self->fleet_client->dns_challenge($node, $verb, $name, $value);
        $self->say($r->{error} ? "the dns node $node did not refresh its caches ($r->{error}) -- its answer may be up to " . $self->cache_ttl . " s behind"
                               : "caches refreshed on the dns node $node" . ($r->{node_name} ? " ($r->{node_name})" : ''));
    }
    return;
}

sub _run ($self, @cmd) {
    my ($rc, $out, $err) = $self->runner->(@cmd);
    die "$cmd[0] failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return 1;
}
sub _random ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

1;
