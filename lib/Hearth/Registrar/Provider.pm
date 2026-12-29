package Hearth::Registrar::Provider;
use v5.36;
use POSIX ();

# A registrar account. One class per provider type; the registrar module talks
# to this interface only. Every method dies with a one-line message on failure.
#
#   domains()                         -> list of { name, provider, created, expires, expired,
#                                                  locked, auto_renew, whois_guard, our_dns, premium }
#   info($domain)                     -> { name, provider, status, created, expires, years, whois_guard,
#                                          can_modify, dns => { provider_type, our_dns, nameservers => [...] } }
#   nameservers($domain)              -> { domain, our_dns, nameservers => [...] }
#   set_nameservers($domain, @ns)     -> 1
#   set_default_nameservers($domain)  -> 1
#   glue($domain, $host)              -> { host, ip, statuses => [...] }   (dies if there is none)
#   glue_set($domain, $host, $ip)     -> { action => created|updated|unchanged, ip, old_ip? }
#   glue_delete($domain, $host)       -> 1
#   contacts($domain)                 -> { registrant => {...}, admin => {...}, tech => {...}, billing => {...} }
#   set_contacts($domain, \%contacts) -> 1
#   check_available(@names)           -> list of { domain, available, premium, price, error }
#   verify()                          -> { ok => 1, domains => N }   (a cheap call that proves the credentials)
#
# and, from this base class for every driver (built on info() and the domains() entry when the caller has it):
#
#   standing($domain, listed => $entry, now => $epoch)
#                                     -> { ok, problems => [...], status, expires, days_left, expired, locked, auto_renew,
#                                          whois_privacy, nameservers => [...], our_dns, can_modify }
#
# Adding a registrar (docs/registrar.md "Adding a registrar"): a class Hearth::Registrar::Provider::<Name> with
# type(), validate_cfg($class, $name, $cfg) and the methods above it can do (the rest die "not supported"), named
# in %TYPES below. Hearth never buys a domain and never pays for anything through a driver: there is no method for it.
# `fake` is the test driver (Hearth::Registrar::Provider::Fake: its domains in a JSON file, every write recorded).

my %TYPES = (namecheap => 'Hearth::Registrar::Provider::Namecheap', fake => 'Hearth::Registrar::Provider::Fake');

sub types { return sort keys %TYPES }

sub create ($class, $name, $cfg, %o) {
    die "registrar: provider '$name' must be a mapping\n" unless ref $cfg eq 'HASH';
    my $type = $cfg->{type} // '';
    my $impl = $TYPES{$type}
        or die "registrar: provider '$name': unknown type '$type' (one of: " . join(', ', $class->types) . ")\n";
    (my $file = "$impl.pm") =~ s{::}{/}g;
    require $file;
    return $impl->new(name => $name, cfg => $cfg, %o);
}

# Config problems for one provider entry, as strings (empty = fine).
sub validate ($class, $name, $cfg) {
    return ("provider '$name' must be a mapping") unless ref $cfg eq 'HASH';
    my $type = $cfg->{type} // '';
    my $impl = $TYPES{$type}
        or return ("provider '$name': unknown type '$type' (one of: " . join(', ', $class->types) . ")");
    (my $file = "$impl.pm") =~ s{::}{/}g;
    require $file;
    return $impl->validate_cfg($name, $cfg);
}

sub new ($class, %o) { return bless { name => $o{name}, cfg => $o{cfg} // {}, http => $o{http} }, $class }

sub name ($self) { $self->{name} }
sub cfg  ($self) { $self->{cfg} }
sub type ($self) { die ref($self) . " must define type()\n" }
sub validate_cfg ($class, $name, $cfg) { return () }

# A domain's standing at the registrar, in the words the domains checker stores (Hearth::Domains::Check): good when the
# registration is the account's, not expired and its status is an ordinary one ("Ok", "Active"; a transfer lock --
# "Locked" -- is a safety catch, reported, never a fault). `listed` is the domains() entry for the domain when the
# caller listed the account already (the lock and auto-renew flags live there at Namecheap).
my %FINE_STATUS = map { $_ => 1 } qw(ok active locked clienttransferprohibited registered);
sub standing ($self, $domain, %o) {
    my $i = $self->info($domain);
    my $l = ref $o{listed} eq 'HASH' ? $o{listed} : {};
    my $now = $o{now} // time;
    my $expires = $i->{expires} // $l->{expires};
    my $days;
    if (defined $expires && $expires =~ /^(\d{4})-(\d\d)-(\d\d)/) {
        require Time::Local;
        my $t = eval { Time::Local::timegm(0, 0, 0, $3, $2 - 1, $1) };
        $days = defined $t ? POSIX::floor(($t - $now) / 86400) : undef;      # the whole days left; -1 the day after it ran out
    }
    my $expired = ($l->{expired} || (defined $days && $days < 0)) ? 1 : 0;
    my $status = $i->{status};
    my @problems;
    push @problems, 'the registration has expired' . (defined $expires ? " ($expires)" : '') if $expired;
    push @problems, "the registrar says its status is '$status'" if defined $status && length $status && !$FINE_STATUS{ lc($status =~ s/\s+//gr) };
    push @problems, 'the registrar account does not own it' if defined $i->{is_owner} && !$i->{is_owner};
    my $ns = $i->{dns} && ref $i->{dns}{nameservers} eq 'ARRAY' ? $i->{dns}{nameservers} : [];
    return {
        ok => (@problems ? 0 : 1), problems => \@problems, status => $status, expires => $expires, days_left => $days, expired => $expired,
        locked => $l->{locked} // (defined $status && lc $status eq 'locked' ? 1 : undef), auto_renew => $l->{auto_renew},
        whois_privacy => $i->{whois_guard} // (defined $l->{whois_guard} ? (uc($l->{whois_guard}) eq 'ENABLED' ? 1 : 0) : undef),
        nameservers => [ map { lc s/\.$//r } @$ns ], our_dns => ($i->{dns} ? $i->{dns}{our_dns} : undef), can_modify => $i->{can_modify},
    };
}

for my $m (qw(domains info nameservers set_nameservers set_default_nameservers glue glue_set glue_delete
              contacts set_contacts check_available verify)) {
    no strict 'refs';
    *{$m} = sub ($self, @) { die "registrar: $m is not supported by " . $self->type . " accounts\n" };
}

1;
