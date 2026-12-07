package Hearth::Registrar::Provider;
use v5.36;
use Carp qw(croak);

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

my %TYPES = (namecheap => 'Hearth::Registrar::Provider::Namecheap');

sub types { return sort keys %TYPES }

sub create ($class, $name, $cfg, %o) {
    croak "registrar: provider '$name' must be a mapping\n" unless ref $cfg eq 'HASH';
    my $type = $cfg->{type} // '';
    my $impl = $TYPES{$type}
        or croak "registrar: provider '$name': unknown type '$type' (one of: " . join(', ', $class->types) . ")\n";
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
sub type ($self) { croak ref($self) . " must define type()" }
sub validate_cfg ($class, $name, $cfg) { return () }

for my $m (qw(domains info nameservers set_nameservers set_default_nameservers glue glue_set glue_delete
              contacts set_contacts check_available verify)) {
    no strict 'refs';
    *{$m} = sub ($self, @) { croak "registrar: $m is not supported by " . $self->type . " accounts\n" };
}

1;
