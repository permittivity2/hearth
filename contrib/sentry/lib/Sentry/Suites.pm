package Sentry::Suites;
# The sentry's configuration: suites.yml loaded, filled with defaults and checked. Every ssh target and every
# public address the collector will ever name comes from here and is validated on the way in -- nothing a
# collection returned is ever put into a command (collect.pl's rule, kept by construction).
use v5.36;
use YAML::XS ();
use File::Basename qw(dirname);
use Cwd qw(abs_path);

my @DEFAULT_TCP      = (25, 53, 80, 143, 443, 587, 993);
my @DEFAULT_UDP      = (53);
my @DEFAULT_FILTERED = (22, 8470, 9100, 9113);
my @DEFAULT_EXTRA    = (465, 110, 995);
my @DEFAULT_DNSBL    = qw(zen.spamhaus.org bl.spamcop.net b.barracudacentral.org psbl.surriel.com);

# an ssh target as ssh takes it: [user@]host, where host is an alias, a name or an IPv4 address
my $SSH_TARGET = qr/^(?:[a-z_][a-z0-9_-]{0,31}@)?(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252}[A-Za-z0-9])?)$/;
my $IPV4       = qr/^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
my $DNS_NAME   = qr/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)*$/i;
my $LABEL      = qr/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/i;
my $PORT       = qr/^(?:[1-9]\d{0,3}|[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5])$/;

sub load ($path) {
    die "sentry: no configuration at $path\n" unless -f $path;
    my $cfg = YAML::XS::LoadFile($path);
    die "sentry: $path is not a mapping\n" unless ref $cfg eq 'HASH';
    $cfg->{_path}    = abs_path($path);
    $cfg->{sentry_dir} //= dirname($cfg->{_path});
    $cfg->{secrets_dir} //= dirname($cfg->{sentry_dir}) . '/sentry-secrets';
    $cfg->{tracker_security_dir} //= dirname($cfg->{sentry_dir}) . '/tracker/security';
    $cfg->{analyst} //= {};
    $cfg->{analyst}{enabled} = $cfg->{analyst}{enabled} ? 1 : 0;
    $cfg->{budgets}   = { nightly => 2, weekly => 12, wake => 4, baseline => 12, %{ $cfg->{budgets} // {} } };
    $cfg->{models}    = { nightly => 'sonnet', weekly => 'opus', wake => 'sonnet', baseline => 'opus', %{ $cfg->{models} // {} } };
    $cfg->{max_turns} = { nightly => 40, weekly => 80, wake => 40, baseline => 80, %{ $cfg->{max_turns} // {} } };
    $cfg->{wake_alerts} //= [qw(ApiTokenRefusals ApiSignInThrottles FleetNodeUnreachable HearthDoctorUnhealthy HostDown PublicVhostDown)];
    $cfg->{wake_cooldown_hours} //= 6;
    $cfg->{urgent_dedupe_hours} //= 6;
    $cfg->{dnsbl} //= [@DEFAULT_DNSBL];
    $cfg->{offsite} //= 'offsite';
    $cfg->{jumper}  //= 'jumper';
    my @bad;
    push @bad, "offsite '$cfg->{offsite}' is not an ssh target" unless $cfg->{offsite} =~ $SSH_TARGET;
    push @bad, "jumper '$cfg->{jumper}' is not an ssh target"   unless $cfg->{jumper} =~ $SSH_TARGET;
    push @bad, "mail_to '$cfg->{mail_to}' is not an address" if defined $cfg->{mail_to} && $cfg->{mail_to} !~ /^[^\s@]+@[^\s@]+$/;
    push @bad, "dnsbl '$_' is not a name" for grep { $_ !~ $DNS_NAME } @{ $cfg->{dnsbl} };
    push @bad, "wake_alerts: '$_' is not an alert name" for grep { !/^[A-Za-z][A-Za-z0-9_]*$/ } @{ $cfg->{wake_alerts} };
    for my $m (qw(nightly weekly wake baseline)) {
        push @bad, "budgets.$m must be a number" unless ($cfg->{budgets}{$m} // '') =~ /^\d+(?:\.\d+)?$/;
        push @bad, "models.$m must be a model name" unless ($cfg->{models}{$m} // '') =~ /^[a-z0-9][a-z0-9.-]*$/;
        push @bad, "max_turns.$m must be a count" unless ($cfg->{max_turns}{$m} // '') =~ /^\d+$/;
    }
    die "sentry: suites.yml has no suites\n" unless ref $cfg->{suites} eq 'HASH' && %{ $cfg->{suites} };
    for my $name (sort keys %{ $cfg->{suites} }) {
        push @bad, "suite name '$name' may hold only letters, digits, dots and dashes" unless $name =~ /^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$/;
        my $s = $cfg->{suites}{$name};
        next if !ref $s || ref $s ne 'HASH';
        $s->{name} = $name;
        $s->{enabled} = $s->{enabled} ? 1 : 0;
        $s->{transport} //= $s->{master} ? 'fleet' : 'ssh-each';
        $s->{edges}               //= [];
        $s->{nodes}               //= [];
        $s->{sites}               //= [];
        $s->{zones}               //= [ $s->{base_domain} // () ];
        $s->{dkim_selectors}      //= [];
        $s->{expected_public_tcp} //= [@DEFAULT_TCP];
        $s->{expected_public_udp} //= [@DEFAULT_UDP];
        $s->{filtered_expected}   //= [@DEFAULT_FILTERED];
        $s->{extra_probe_ports}   //= [@DEFAULT_EXTRA];
        $s->{probe_apex} //= 1;
        push @bad, "suite $name: base_domain missing or not a name" unless ($s->{base_domain} // '') =~ $DNS_NAME;
        push @bad, "suite $name: transport must be fleet or ssh-each" unless $s->{transport} =~ /^(?:fleet|ssh-each)$/;
        push @bad, "suite $name: transport fleet needs a master" if $s->{transport} eq 'fleet' && !$s->{master};
        push @bad, "suite $name: transport ssh-each needs nodes" if $s->{transport} eq 'ssh-each' && !@{ $s->{nodes} };
        for my $k (qw(master metrics_node identity_node dns_node badips_node)) {
            next unless defined $s->{$k};
            push @bad, "suite $name: $k '$s->{$k}' is not an ssh target" unless $s->{$k} =~ $SSH_TARGET;
        }
        push @bad, "suite $name: node '$_' is not an ssh target" for grep { $_ !~ $SSH_TARGET } @{ $s->{nodes} };
        push @bad, "suite $name: edge '$_' is not an IPv4 address" for grep { $_ !~ $IPV4 } @{ $s->{edges} };
        push @bad, "suite $name: site '$_' is not a label or a name" for grep { $_ !~ $LABEL && $_ !~ $DNS_NAME } @{ $s->{sites} };
        push @bad, "suite $name: zone '$_' is not a name" for grep { $_ !~ $DNS_NAME } @{ $s->{zones} };
        push @bad, "suite $name: dkim selector '$_' is not a label" for grep { $_ !~ $LABEL } @{ $s->{dkim_selectors} };
        for my $k (qw(expected_public_tcp expected_public_udp filtered_expected extra_probe_ports)) {
            push @bad, "suite $name: $k holds '$_', not a port" for grep { $_ !~ $PORT } @{ $s->{$k} };
        }
        push @bad, "suite $name: nodes_expected must be a count" if defined $s->{nodes_expected} && $s->{nodes_expected} !~ /^\d+$/;
    }
    die "sentry: suites.yml:\n" . join('', map { "  $_\n" } @bad) if @bad;
    return $cfg;
}

sub suite ($cfg, $name) {
    my $s = $cfg->{suites}{$name} or die "sentry: no suite '$name' in $cfg->{_path} (" . join(', ', sort keys %{ $cfg->{suites} }) . ")\n";
    return $s;
}
sub enabled_suites ($cfg) { return grep { $cfg->{suites}{$_}{enabled} } sort keys %{ $cfg->{suites} } }

# a site's full name: a bare label is under the base domain, a dotted name stands as it is
sub site_fqdn ($suite, $site) { return $site =~ /\./ ? $site : "$site.$suite->{base_domain}" }
sub site_fqdns ($suite) {
    my @s = map { site_fqdn($suite, $_) } @{ $suite->{sites} };
    unshift @s, $suite->{base_domain} if $suite->{probe_apex};
    my %seen; return grep { !$seen{$_}++ } @s;
}

# the ports an edge is scanned for: expected + must-be-filtered + the extra three, each once, sorted
sub scan_ports ($suite) {
    my %p = map { $_ => 1 } @{ $suite->{expected_public_tcp} }, @{ $suite->{filtered_expected} }, @{ $suite->{extra_probe_ports} };
    return sort { $a <=> $b } keys %p;
}

1;
