package Hearth::Identity::Invites;
use v5.36;
use Hearth::Util ();

# The invite rules (docs/invites.md), as plain functions: nothing here opens a database or sends a mail.
# Hearth::Identity::Standing asks these before it writes an invite, the account page and the API say their words.
#
#   canonical($address)                    the similar-address key: lowercase, no +tag, gmail's dots gone, googlemail = gmail
#   settings($cfg)                         features.login.invites with its defaults: { enabled, quota, wait_days, window_days, days }: quota invites in any window_days days (5 in 30)
#   reserved_names()                       the local parts no account may take, on every realm (whathappened first)
#   is_reserved($local)                    is this local part (or address) one of them
#   whathappened($bd)                      whathappened@<base_domain>: mail to it reaches every administrator
#   routed_names()                         the reserved names at the base domain that reach every administrator
#   managed_domains($cfg, @more)           base_domain, features.mail.domains, features.dns.zones and @more (the zones the
#                                          realm's DNS serves, read from the database by the caller), lowercase, once each
#   under_managed($domain, \@managed)      is the domain one of them or under one
#   refusal(address => ..., managed => [...], own_keys => [...], taken => sub ($key) {...})
#                                          undef when the address may be invited, else the sentence that says why not
#   name_refusal($name, $bd)               undef when <name>@<bd> may be a new account's address, else why not
#   reserved_refusal($email, \@managed)    a new account at a reserved name on a domain of the realm: the sentence, else undef

our $ADDRESS = qr/^[^\s@<>"(),;:\\\[\]]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i;

# Providers that read an address loosely: every spelling of one mailbox is one key. gmail.com and googlemail.com are
# one domain and ignore dots in the local part; every provider here drops a +tag (the default for all, below). A
# provider added here is one line.
my %PROVIDER = (
    'gmail.com'      => { domain => 'gmail.com', dots => 1 },
    'googlemail.com' => { domain => 'gmail.com', dots => 1 },
);

sub canonical ($address) {
    my $a = lc($address // '') =~ s/^\s+|\s+$//gr;
    my ($local, $domain) = $a =~ /^(.+)@([^@]+)$/ or return $a;
    $domain =~ s/\.$//;
    $local =~ s/\+.*$//;                        # the +tag: jeff+news@ is jeff@
    my $p = $PROVIDER{$domain};
    if ($p) { $domain = $p->{domain}; $local =~ s/\.//g if $p->{dots} }
    return "$local\@$domain";
}

sub settings ($cfg) {
    my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' && ref $cfg->{features}{login} eq 'HASH' ? $cfg->{features}{login}{invites} : undef;
    $f = {} unless ref $f eq 'HASH';
    my $num = sub ($k, $d) { my $v = $f->{$k}; return (defined $v && $v =~ /^\d+$/) ? $v + 0 : $d };
    return { enabled => (exists $f->{enabled} ? (Hearth::Util::bool($f->{enabled}) ? 1 : 0) : 1), quota => $num->('quota', 5), wait_days => $num->('wait_days', 14), window_days => ($num->('window_days', 30) || 30), days => $num->('days', 14) || 14 };
}

my @RESERVED = qw(whathappened postmaster abuse admin administrator root hostmaster webmaster security noreply no-reply mailer-daemon);
sub reserved_names () { return @RESERVED }
# the reserved names whose mail reaches every administrator, at the base domain: whathappened, and the role addresses
# mail and DNS expect (RFC 2142) -- hostmaster is the monitor's and Let's Encrypt's default, postmaster DMARC's report
# address. Not noreply, no-reply or mailer-daemon: a bounce to the realm's own sender must not land on the administrators.
my @ROUTED = qw(whathappened postmaster abuse hostmaster webmaster security admin administrator root);
sub routed_names () { return @ROUTED }
sub is_reserved ($x) { my $l = lc($x // '') =~ s/@.*$//r; $l =~ s/\+.*$//; return (grep { $_ eq $l } @RESERVED) ? 1 : 0 }
sub whathappened ($bd) { return 'whathappened@' . lc($bd // '') }

sub managed_domains ($cfg, @more) {
    my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' ? $cfg->{features} : {};
    my @d = ($cfg->{base_domain} // ());
    for my $feat (qw(mail dns)) {
        my $h = ref $f->{$feat} eq 'HASH' ? $f->{$feat} : {};
        my $list = $feat eq 'mail' ? $h->{domains} : $h->{zones};
        push @d, map { ref $_ eq 'HASH' ? ($_->{name} // ()) : $_ } @$list if ref $list eq 'ARRAY';
    }
    push @d, @more;
    my %seen;
    return [ grep { length && !$seen{$_}++ } map { lc(($_ // '') =~ s/^\s+|\s+$|\.$//gr) } @d ];
}
sub under_managed ($domain, $managed) {
    my $d = lc($domain // '') =~ s/\.$//r;
    return (grep { $d eq $_ || $d =~ /\.\Q$_\E$/ } @{ $managed // [] }) ? 1 : 0;
}

# The address an account wants to invite, checked: the words for the page, the API and the CLI. own_keys are the
# canonical keys of the inviter's own addresses (the account's, its recovery address); taken($key) answers true when an
# invite for that key is out or was accepted.
sub refusal (%o) {
    my $a = lc($o{address} // '') =~ s/^\s+|\s+$//gr;
    return 'Type an email address to invite.' unless length $a;
    return "$a is not an email address." unless $a =~ $ADDRESS;
    my ($domain) = $a =~ /@(.+)$/;
    return "$a is an address of this realm: invites go to people outside it." if under_managed($domain, $o{managed});
    my $key = canonical($a);
    return 'That is your own address.' if grep { $_ eq $key } @{ $o{own_keys} // [] };
    return "Someone has invited $a (or an address like it) already." if $o{taken} && $o{taken}->($key);
    return undef;
}

# a new account's name, as the invite's page takes it: <name>@<base_domain>. Plain letters, digits and hyphens (a dot
# would make a second-level own domain), 2 to 32 of them, not a reserved name.
sub name_refusal ($name, $bd) {
    my $n = lc($name // '') =~ s/^\s+|\s+$//gr;
    return 'Choose a name for your address.' unless length $n;
    return 'A name is 2 to 32 letters, digits or hyphens, starting with a letter or a digit.' unless $n =~ /^[a-z0-9][a-z0-9-]{1,31}$/ && $n !~ /-$/;
    return "$n\@$bd is kept for the realm itself; choose another name." if is_reserved($n);
    return undef;
}

# a new account at a domain of the realm may not take a reserved name -- whoever makes it (the operator's verbs, the admin
# page and the API's invite as much as an invite's page); an address elsewhere is the realm's business only for invites
sub reserved_refusal ($email, $managed) {
    my ($l, $d) = lc($email // '') =~ /^(.+)@([^@]+)$/ or return undef;
    return undef unless is_reserved($l) && under_managed($d, $managed);
    return "$email is a name the realm keeps for itself (" . join(', ', @RESERVED[0 .. 6]) . ', ...): choose another.';
}

1;
