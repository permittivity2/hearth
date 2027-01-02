package Hearth::Realm;
use v5.36;
use Hearth::Duration ();
use Hearth::Util ();

# The realm's own name and the realm settings the phone apps and the Vault read (docs/vault.md; docs/glossary.md "realm name").
# Everything takes the loaded config (Hearth::Config->load) as a plain hash.
#
#   name($cfg)        what the realm calls itself to people: `realm_name`, else `theme.product`, else the base domain
#   entry_code($cfg)  { default_timeout_minutes, max_timeout_minutes }   features.login.app.entry_code (default 15m, max 28d)
#   vault($cfg)       { available_to_all => 0|1, grace_minutes }          vault.available_to_all (false), vault.grace (30d)
#   problems($cfg)    sentences for the doctor: settings that are wrong
#   notes($cfg)       sentences for the doctor: settings that work but may not be meant

use constant DEFAULT_TIMEOUT => 15;
use constant MAX_TIMEOUT     => 28 * 1440;
use constant DEFAULT_GRACE   => 30 * 1440;

sub _str ($v) { return defined $v && !ref $v && length($v =~ s/^\s+|\s+$//gr) ? $v =~ s/^\s+|\s+$//gr : undef }

sub name ($cfg) {
    $cfg = {} unless ref $cfg eq 'HASH';
    return _str($cfg->{realm_name})
        // _str(ref $cfg->{theme} eq 'HASH' ? $cfg->{theme}{product} : undef)
        // _str($cfg->{base_domain})
        // 'Hearth';
}

sub _login_app ($cfg) {
    my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' && ref $cfg->{features}{login} eq 'HASH' ? $cfg->{features}{login} : {};
    return ref $f->{app} eq 'HASH' ? $f->{app} : {};
}
sub _dur ($v, $default, %o) { my $m = eval { Hearth::Duration::parse_minutes($v, %o) }; return defined $m ? $m : $default }

# the entry code's timeouts; a wrong value falls back to the default (the doctor says so), the default never exceeds the max
sub entry_code ($cfg) {
    my $e = _login_app($cfg)->{entry_code};
    $e = {} unless ref $e eq 'HASH';
    my $max = defined $e->{max_timeout}    ? _dur($e->{max_timeout}, MAX_TIMEOUT) : MAX_TIMEOUT;
    my $def = defined $e->{default_timeout} ? _dur($e->{default_timeout}, DEFAULT_TIMEOUT) : DEFAULT_TIMEOUT;
    $def = $max if $def > $max;
    return { default_timeout_minutes => $def, max_timeout_minutes => $max };
}

sub vault ($cfg) {
    my $v = ref $cfg eq 'HASH' && ref $cfg->{vault} eq 'HASH' ? $cfg->{vault} : {};
    return { available_to_all => (defined $v->{available_to_all} && !ref $v->{available_to_all} && Hearth::Util::bool($v->{available_to_all}) ? 1 : 0),
             grace_minutes => (defined $v->{grace} ? _dur($v->{grace}, DEFAULT_GRACE, allow_zero => 1) : DEFAULT_GRACE) };
}

sub problems ($cfg) {
    my @p;
    if (ref $cfg eq 'HASH' && defined $cfg->{realm_name}) {
        push @p, 'realm_name must be a short text (up to 60 characters, no line breaks)' if ref $cfg->{realm_name} || length($cfg->{realm_name}) > 60 || $cfg->{realm_name} =~ /[\x00-\x1f\x7f<>]/;
    }
    my $a = _login_app($cfg);
    if (defined $a->{entry_code}) {
        if (ref $a->{entry_code} ne 'HASH') { push @p, 'features.login.app.entry_code must be a mapping: default_timeout, max_timeout' }
        else {
            my $e = $a->{entry_code};
            for my $k (qw(default_timeout max_timeout)) {
                next unless defined $e->{$k};
                eval { Hearth::Duration::parse_minutes($e->{$k}, name => "features.login.app.entry_code.$k", min => 1); 1 } or push @p, Hearth::Util::errmsg($@);
            }
            push @p, "features.login.app.entry_code: unknown key '$_'" for grep { !/^(?:default_timeout|max_timeout)$/ } sort keys %$e;
        }
    }
    my $v = ref $cfg eq 'HASH' ? $cfg->{vault} : undef;
    if (defined $v) {
        if (ref $v ne 'HASH') { push @p, 'vault must be a mapping: available_to_all, grace' }
        else {
            push @p, "vault.available_to_all must be true or false (got '" . (ref $v->{available_to_all} ? '?' : $v->{available_to_all}) . "')" if defined $v->{available_to_all} && (ref $v->{available_to_all} || $v->{available_to_all} !~ /^\s*(?:1|0|true|false|yes|no|on|off)\s*$/i);
            if (defined $v->{grace}) { eval { Hearth::Duration::parse_minutes($v->{grace}, name => 'vault.grace', allow_zero => 1); 1 } or push @p, Hearth::Util::errmsg($@) }
            push @p, "vault: unknown key '$_'" for grep { !/^(?:available_to_all|grace)$/ } sort keys %$v;
        }
    }
    return @p;
}

sub notes ($cfg) {
    my @n;
    my $a = _login_app($cfg);
    if (ref $a->{entry_code} eq 'HASH') {
        my ($d, $m) = map { defined $a->{entry_code}{$_} ? eval { Hearth::Duration::parse_minutes($a->{entry_code}{$_}, min => 1) } : undef } qw(default_timeout max_timeout);
        push @n, 'features.login.app.entry_code.default_timeout is longer than max_timeout (' . Hearth::Duration::minutes_words($d) . ' against ' . Hearth::Duration::minutes_words($m) . '): phones use the maximum' if defined $d && defined $m && $d > $m;
    }
    push @n, 'the Vault is available to every account of this realm (vault.available_to_all: true)' if vault($cfg)->{available_to_all};
    return @n;
}

1;
