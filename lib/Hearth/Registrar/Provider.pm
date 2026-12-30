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
#   check_available(@names)           -> list of { domain, available, premium, price, error }  (+ price_cents where the driver
#                                        knows the price in cents: the one a purchase may be confirmed at)
#   verify()                          -> { ok => 1, domains => N }   (a cheap call that proves the credentials)
#   buy($domain, cost_cents => , years => 1, dry_run => 0|1, idem_key => )
#                                     -> { domain, dry_run, order_id, cost_cents, balance, request_id }   (optional: only a
#                                        driver whose registrar registers by API has it -- never called but through the
#                                        guard of Hearth::Domains::Buy: `hearth domains buy`, the admin ability domains-buy)
#
# and, from this base class for every driver (built on info() and the domains() entry when the caller has it):
#
#   standing($domain, listed => $entry, now => $epoch)
#                                     -> { ok, problems => [...], status, expires, days_left, expired, locked, auto_renew,
#                                          whois_privacy, nameservers => [...], our_dns, can_modify }
#
# Adding a registrar (docs/registrar.md "Adding a registrar"): a class Hearth::Registrar::Provider::<Name> with
# type(), validate_cfg($class, $name, $cfg), add_spec($class) (what `hearth registrar provider add --type <type>` takes)
# and the methods above it can do (the rest die "not supported"), named in %TYPES below. A purchase (buy) is money: only
# Hearth::Domains::Buy calls it, behind its guard (a ceiling in the config, the registrar's own price, a dry run first,
# the domain and the price typed again, one at a time on the vip holder, an Idempotency-Key in the database first).
# `fake` is the test driver (Hearth::Registrar::Provider::Fake: its domains in a JSON file, every write recorded).

my %TYPES = (namecheap => 'Hearth::Registrar::Provider::Namecheap', porkbun => 'Hearth::Registrar::Provider::Porkbun', fake => 'Hearth::Registrar::Provider::Fake');

sub types { return sort keys %TYPES }
sub class_of ($class, $type) {
    my $impl = $TYPES{ $type // '' } or return undef;
    (my $file = "$impl.pm") =~ s{::}{/}g;
    require $file;
    return $impl;
}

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

# what `hearth registrar provider add <name> --type <type>` takes, per type:
#   { secret_lines => 0|1|2 (read from stdin, never the command line; 0: no key file), secret_what => 'API key',
#     refuse => [ options this type does not take ], cfg => sub ($opts) -> (\%settings, $words) (dies with a usage line) }
# The options every type may be given are Hearth::Registrar's (type, key-file, user, client-ip, sandbox, username,
# state-file); a type refuses the ones it does not take.
sub add_spec ($class) { return { secret_lines => 1, secret_what => 'API key', refuse => [], cfg => sub ($o) { return ({}, '') } } }

# the problems of a key file: missing, not a file, readable by others (as root; a non-root caller that cannot look is told nothing)
sub key_file_problems ($name, $f) {
    my @p;
    my @st = stat $f;
    if (!@st) {                                   # EACCES = not root, cannot tell: nothing to report
        if ($!{ENOENT} || $!{ENOTDIR}) { push @p, "provider '$name': api_key_file $f does not exist" }
        elsif (!$!{EACCES})          { push @p, "provider '$name': api_key_file $f: $!" }
    }
    elsif (!-f _)          { push @p, "provider '$name': api_key_file $f is not a regular file" }
    elsif ($st[2] & 0027) { push @p, "provider '$name': api_key_file $f is readable by others or group-writable (chmod 0600, or 0640 for the hearth group)" }
    return @p;
}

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

# What a driver can do, from the methods it has (never guessed, never asked of the registrar): each capability is true
# when the type's class defines the methods behind it itself (the base class's stand-ins die "not supported").
#   Hearth::Registrar::Provider->capabilities($type) -> { list, info, nameservers, set_nameservers, glue, set_glue, contacts,
#       set_contacts, search, purchase, tld_rules, auto_renew, renew, transfer, verify }  (1|0 each; undef for an unknown type)
my @CAPS = (
    [ verify => [qw(verify)], 'prove the credentials with a cheap call' ],
    [ list => [qw(domains)], 'list the domains in the account' ],
    [ info => [qw(info)], 'a domain\'s registration: status, expiry, nameservers' ],
    [ nameservers => [qw(nameservers)], 'read a domain\'s nameservers' ],
    [ set_nameservers => [qw(set_nameservers set_default_nameservers)], 'point a domain\'s nameservers at the realm, or back at the registrar' ],
    [ glue => [qw(glue)], 'read a glue record (a nameserver host under the domain)' ],
    [ set_glue => [qw(glue_set glue_delete)], 'create, change and delete glue records' ],
    [ contacts => [qw(contacts)], 'read the registrant, admin, tech and billing contacts' ],
    [ set_contacts => [qw(set_contacts)], 'replace the contacts' ],
    [ search => [qw(check_available)], 'availability and price of a name' ],
    [ purchase => [qw(buy)], 'register a new domain through the API (behind the purchase guard)' ],
    [ tld_rules => [qw(registration_requirements)], 'what a TLD asks of a registration' ],
    [ auto_renew => [qw(set_auto_renew)], 'switch auto-renew on or off' ],
    [ renew => [qw(renew)], 'renew a registration' ],
    [ transfer => [qw(transfer)], 'transfer a domain in' ],
);
sub capability_words ($class) { return { map { ($_->[0] => $_->[2]) } @CAPS } }
sub capability_names ($class) { return map { $_->[0] } @CAPS }
sub capabilities ($class, $type) {
    my $impl = $class->class_of($type) or return undef;
    my %c;
    for my $cap (@CAPS) {
        my ($name, $methods) = @$cap;
        $c{$name} = (grep { my $m = $impl->can($_); !$m || ($class->can($_) && $m == $class->can($_)) } @$methods) ? 0 : 1;
    }
    return \%c;
}
# what `provider add` takes for a type, for a form or the API: { secret_lines, secret_what, fields => [ settings it takes ] }
# (the fields are the add options a type does not refuse, key-file aside: a key arrives as text, never a path)
my @ADD_FIELDS = ([ user => 'api_user', 'the login at the registrar' ], [ 'client-ip' => 'client_ip', 'the IPv4 address the registrar has whitelisted' ],
                  [ sandbox => 'sandbox', 'the registrar\'s sandbox API (true or false)' ], [ username => 'username', 'the account\'s user name where it differs from the login' ],
                  [ 'state-file' => 'state_file', 'the JSON file the test driver keeps its domains in' ]);
sub add_fields ($class, $type) {
    my $impl = $class->class_of($type) or return undef;
    my $spec = $impl->add_spec;
    my %refuse = map { $_ => 1 } @{ $spec->{refuse} // [] };
    return { secret_lines => $spec->{secret_lines} // 1, secret_what => $spec->{secret_what} // 'API key',
             fields => [ map { { option => $_->[0], name => ($_->[0] =~ tr/-/_/r), setting => $_->[1], about => $_->[2] } } grep { !$refuse{ $_->[0] } } @ADD_FIELDS ] };
}

for my $m (qw(domains info nameservers set_nameservers set_default_nameservers glue glue_set glue_delete
              contacts set_contacts check_available verify buy)) {
    no strict 'refs';
    *{$m} = sub ($self, @) { die "registrar: $m is not supported by " . $self->type . " accounts\n" };
}

1;
