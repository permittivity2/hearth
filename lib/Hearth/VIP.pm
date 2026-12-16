package Hearth::VIP;
use v5.36;
use Hearth::Util qw(valid_ipv4);

# A floating address for a pool (docs/redundancy.md). A feature whose clients need one
# address names it in its own config as `vip: <IPv4>` (features.mail.vip, features.db.cluster.vip
# is the one exception, read by Hearth::DB); keepalived (VRRP) floats it among the nodes of the
# fleet that run the feature. A single node is a pool of one: no vip, everything stays local,
# and every "do I hold it" question answers yes -- so a timer that must run on one node only
# asks held() and needs no other case.
#
# The interface the feature modules code against:
#   of($mod)            the feature's vip address, or undef when none is set
#   held($mod)          true when this node holds the feature's vip, or when there is no vip
#   holder_file($name)  the flag keepalived's notify script writes while this node is MASTER for
#                       the feature's vip and removes otherwise (/var/lib/hearth/vip/<feature>)
#   wanted($cfg)        every { feature, address } with a vip in a loaded config, sorted by feature:
#                       what keepalived.conf is rendered from
# Rendering keepalived.conf, installing keepalived, the notify and track scripts, the firewall's
# VRRP rule and the doctor's view live here too (the vip work fills them in).

sub dir { return $ENV{HEARTH_VIP_DIR} // '/var/lib/hearth/vip' }
sub holder_file ($name) { return dir() . "/$name" }

sub of ($mod) {
    my $f = $mod->fcfg;
    my $v = ref $f eq 'HASH' ? ($mod->name eq 'db' && ref $f->{cluster} eq 'HASH' ? $f->{cluster}{vip} : $f->{vip}) : undef;
    return (defined $v && valid_ipv4($v)) ? $v : undef;
}

sub held ($mod) {
    my $v = of($mod);
    return 1 unless defined $v;                 # the pool of one holds everything
    return -e holder_file($mod->name) ? 1 : 0;
}

sub wanted ($cfg) {
    my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' ? $cfg->{features} : {};
    my @w;
    for my $name (sort keys %$f) {
        my $c = $f->{$name};
        next unless ref $c eq 'HASH' && Hearth::Util::bool($c->{enabled});
        my $v = $name eq 'db' && ref $c->{cluster} eq 'HASH' ? $c->{cluster}{vip} : $c->{vip};
        push @w, { feature => $name, address => $v } if defined $v && valid_ipv4($v);
    }
    return @w;
}

1;
