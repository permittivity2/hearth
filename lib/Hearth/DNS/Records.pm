package Hearth::DNS::Records;
use v5.36;

# The records the features publish in DNS, and how they travel across the fleet (docs/dns.md, "Records from
# the whole fleet").
#
# A module that wants records in the zone has dns_records(): { zone, name, type, content, ttl } entries,
# content undef meaning "at the public address(es)" (docs/modules.md). The mail feature brings its MX, SPF,
# DKIM, DMARC and the mail host's names; the web feature the sites it serves. Here they are collected from
# every enabled module of THIS node and normalized: the zone and the name lower-cased, the name qualified
# under the zone ('@' the apex, 'hearth1._domainkey' relative), the type upper-cased, the public address the
# word PUBLIC ('@public') -- symbolic, because only the dns node knows features.dns.public_ip, and it is a
# list when several edges front the fleet (one A record per address).
#
# Every node answers its collection under `dns_records` in `hearth --json status`, what its fleet listener
# serves to the nodes that ask it. The dns node asks every node in fleet.nodes (Hearth::DNS::ask_nodes, at
# apply and from hearth-dns-refresh.timer), keeps the last answer per node, and merge() puts the sources
# together with its own: the same record from several nodes is one record (two mail nodes, one MX; two web
# nodes both serving notes.<bd>, one A set), and a record of which only one content makes sense -- a DKIM key
# under its selector, a DMARC or SPF policy, a CNAME -- is kept from the first source (this node, then the
# nodes in address order) while the disagreement is noted for the doctor.

use constant PUBLIC => '@public';

# a record name (the zone, a host, a wildcard, an underscore label), lower-case, 253 bytes at most
sub name_ok ($n) { return defined $n && !ref $n && length $n <= 253 && $n =~ /^(?:\*\.)?(?:[a-z0-9_][a-z0-9_-]{0,62}\.)*[a-z0-9_][a-z0-9_-]{0,62}$/ ? 1 : 0 }

sub under ($host, $zone) { return $host eq $zone || $host =~ /\.\Q$zone\E$/ }

# the zones a dns node serves, from its config: base_domain first, then features.dns.zones (a list or one name),
# lower-cased, each once -- the one list the dns feature, its fleet listener (a DNS-01 proof for a name under any
# of them) and the doctor agree on
sub zones ($bd, $more = undef) {
    my %seen;
    return grep { length && !$seen{$_}++ } map { lc } (($bd // ''), (ref $more eq 'ARRAY' ? @$more : defined $more ? ($more) : ()));
}
# the zone a name is filed under: the longest of the zones it falls under (a name under a child zone served here
# belongs to the child, where the parent's copy would be hidden by the delegation), or undef under none of them
sub zone_for ($name, @zones) { my ($z) = sort { length $b <=> length $a } grep { under($name, $_) } @zones; return $z }
# the zone a module gives a host that may lie outside base_domain (a site with a dotted host, a mail host of its own
# name): base_domain when the host is under it; else the host's parent domain (one label off, as long as two labels
# are left), else the host itself. A guess that only has to be a zone the name is under -- the dns node files every
# record by its name (zone_for), so a host in any zone the suite serves lands in it, and a host in none is left out
# with a doctor note
sub home ($host, $bd) {
    $host = lc $host; $bd = lc $bd;
    return $bd if under($host, $bd);
    my $parent = $host =~ s/^[^.]+\.//r;
    return ($parent ne $host && $parent =~ /\./) ? $parent : $host;
}

# a record name from config or a module: '@' is the apex, a trailing dot means as written, a name already
# under the zone is left alone, anything else is relative -- dots and all, so 'hearth1._domainkey' lands in the zone
sub qualify ($name, $zone) { $name = lc $name; return $name eq '@' ? $zone : $name =~ /\.$/ ? $name =~ s/\.$//r : under($name, $zone) ? $name : "$name.$zone" }

# one entry as a module (or a node's answer) gives it, made regular: { zone, name, type, content, ttl?, feature? }
# with the name whole and PUBLIC for "at the public address"; undef when it is not a record (the dns node must
# not write what a malformed answer says)
sub normalize ($e, %o) {
    return undef unless ref $e eq 'HASH';
    my $zone = lc($e->{zone} // $o{zone} // '');
    return undef unless name_ok($zone) && $zone !~ /^\*/;
    my $raw = $e->{name} // '@';
    return undef if ref $raw || !length $raw;
    my $name = qualify($raw, $zone);
    return undef unless name_ok($name) && under($name, $zone);
    my $type = uc($e->{type} // '');
    return undef unless $type =~ /^[A-Z][A-Z0-9]{0,9}$/;
    my $content = $e->{content};
    $content = PUBLIC unless defined $content;
    return undef if ref $content;
    $content =~ s/^\s+|\s+$//g;
    return undef unless length $content && length $content <= 8192;
    my %r = (zone => $zone, name => $name, type => $type, content => $content);
    $r{ttl} = $e->{ttl} + 0 if defined $e->{ttl} && !ref $e->{ttl} && $e->{ttl} =~ /^\d+$/;
    $r{feature} = $o{feature} // $e->{feature} if defined($o{feature} // $e->{feature}) && !ref($o{feature} // $e->{feature});
    return \%r;
}

# the records every enabled module of this node publishes, normalized, in feature order
sub collect ($cli) {
    return () unless $cli;
    my $bd = lc(eval { $cli->config->load->{base_domain} } // '');
    my @r;
    for my $n (eval { $cli->features->names }) {
        my $m = eval { $cli->features->get($n) } or next;
        next unless $m->{module} && $cli->config->is_enabled($n);
        my $mod = eval { $cli->module($n) } or next;
        next unless $mod->can('dns_records');
        push @r, map { normalize($_, zone => $bd, feature => $n) // () } eval { $mod->dns_records };
    }
    return @r;
}

# the slot a record fills when only one content makes sense for its name and type: a DKIM key under its
# selector, the DMARC and SPF policies, a CNAME, the SOA; undef for everything else (several A, MX, NS, TXT
# records of one name are the union of what the sources say)
sub slot ($r) {
    return "$r->{zone}|$r->{name}|$r->{type}" if $r->{type} =~ /^(CNAME|SOA)$/;
    if ($r->{type} eq 'TXT') {
        return "$r->{zone}|$r->{name}|TXT|dkim" if $r->{name} =~ /(?:^|\.)_domainkey(?:\.|$)/;
        return "$r->{zone}|$r->{name}|TXT|dmarc" if $r->{name} =~ /^_dmarc\./;
        return "$r->{zone}|$r->{name}|TXT|spf" if $r->{content} =~ /^"?v=spf1\b/i;
    }
    return undef;
}
sub _short ($c) { return length $c > 48 ? substr($c, 0, 45) . '...' : $c }

# sources, in the order of precedence: { who, hostname?, records => [normalized] } each ('here' is this node's
# own collection). Returns (\@records, \@conflicts): every record once, with from => [ { who, hostname, feature } ]
# naming each source that publishes it; a conflict is one line for the doctor.
sub merge (@sources) {
    my (@out, %by, %owner, @conflicts);
    for my $s (@sources) {
        my $who = $s->{who} // 'here';
        my $label = defined $s->{hostname} && length $s->{hostname} && $s->{hostname} ne $who ? "$s->{hostname} ($who)" : $who;
        my %mine;      # the contents this source gives each slot (several entries of one slot from one source are its own business)
        for my $r (@{ $s->{records} // [] }) {
            if (my $slot = slot($r)) {
                my $o = $owner{$slot};
                if ($o && $o->{who} ne $who && !$o->{contents}{ $r->{content} }) {
                    push @conflicts, "$r->{name} $r->{type}: $label says " . _short($r->{content}) . ", $o->{label} says " . join(' / ', map { _short($_) } sort keys %{ $o->{contents} }) . " -- keeping $o->{label}'s (the first source)"
                        unless $mine{$slot}{conflict}++;
                    next;
                }
                $owner{$slot} //= { who => $who, label => $label, contents => {} };
                $owner{$slot}{contents}{ $r->{content} } = 1 if $owner{$slot}{who} eq $who;
            }
            my $k = join '|', @$r{qw(zone name type content)};
            my $from = { who => $who, (defined $s->{hostname} ? (hostname => $s->{hostname}) : ()), (defined $r->{feature} ? (feature => $r->{feature}) : ()) };
            if (my $have = $by{$k}) {
                $have->{ttl} //= $r->{ttl} if defined $r->{ttl};
                push @{ $have->{from} }, $from unless grep { $_->{who} eq $who && ($_->{feature} // '') eq ($r->{feature} // '') } @{ $have->{from} };
                next;
            }
            my %rec = (zone => $r->{zone}, name => $r->{name}, type => $r->{type}, content => $r->{content}, (defined $r->{ttl} ? (ttl => $r->{ttl}) : ()), from => [$from]);
            push @out, ($by{$k} = \%rec);
        }
    }
    return (\@out, \@conflicts);
}

# who published a record, for the eye: "here (mail)", "node-b (web)", "config"
sub from_text (@from) {
    my %seen;
    return join ', ', grep { !$seen{$_}++ } map { ($_->{hostname} // $_->{who} // '?') . (defined $_->{feature} ? " ($_->{feature})" : '') } @from;
}

1;
