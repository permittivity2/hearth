package Hearth::Certificates::Metrics;
use v5.36;
use JSON::PP ();
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Exporters ();

# certificates.prom: the certificates feature's numbers for node_exporter's textfile collector, so the metrics
# server's "Certificates" dashboard (share/metrics/dashboards/certificates.json) and the three HearthCert* alerts
# (share/metrics/rules/hearth.yml) can say which domain is in which bundle and when each certificate ends. Written whole and
# renamed into place (a scrape never reads half) after every pull, order and issue, and by the monitor's run; removed by
# `forget`. Nothing secret: no key, no path to a key, no fingerprint -- names, dates, counts and states only.
#
# On every node (what is installed here, from the bundles' meta.json under scope suite, the node certificate under scope node):
#   hearth_cert_scope{scope}                       1
#   hearth_cert_bundle_not_after_seconds{bundle,kind}   unix time the installed certificate ends (scope node: bundle="node", kind="node")
#   hearth_cert_bundle_current{bundle}             1 = installed is the realm's newest (scope node: always 1), 0 = behind; absent when this node
#                                                  has not learned what the newest is (a pull keeps the last listing in bundles/.newest.json)
#   hearth_cert_names{bundle}                      how many names the installed certificate covers
# Where the realm's database answers (the dns issuers, any node with a database block and the schema):
#   hearth_cert_domain_info{domain,bundle,state}   1; state in (the certificate covers it) | pending (assigned, not in the certificate yet)
#                                                  | set_aside | dropped (leaves at the next renewal); base_domain is listed in bundle suite
#   hearth_cert_domain_set_aside_info{domain,bundle,reason}   1 per set-aside domain, the reason cut to 120 characters
#   hearth_cert_bundle_info{bundle,kind,issued_by} 1
#   hearth_cert_bundle_domains{bundle}             domains assigned (dropped ones not counted)
#   hearth_cert_set_aside_domains                  all set-aside domains
#   hearth_cert_pending_additions{bundle}          domains waiting for the next order
#   hearth_cert_bundle_issued_at_seconds{bundle}   when the realm's newest certificate of the bundle was issued

use constant REASON_MAX => 120;

sub file ($certs) { return Hearth::Exporters::textfile_dir() . '/certificates.prom' }

# a label value: backslash, double quote and newline escaped
sub esc ($v) { $v = '' unless defined $v; $v =~ s/\\/\\\\/g; $v =~ s/"/\\"/g; $v =~ s/\n/\\n/g; return $v }
sub _l (%l) { return '{' . join(',', map { "$_=\"" . esc($l{$_}) . '"' } sort keys %l) . '}' }

# where a node without the database keeps what the last pull learned of the realm's newest fingerprints (public data)
sub newest_file ($certs) { return $certs->suite->bundles_dir . '/.newest.json' }
sub remember_newest ($certs, $list) {
    my %n = map { $_->{name} => $_->{fingerprint} } grep { defined $_->{name} && defined $_->{fingerprint} } @{ $list // [] };
    return unless -d $certs->suite->bundles_dir;
    spew_atomic(newest_file($certs), JSON::PP->new->canonical->encode(\%n), 0644);
    return;
}
sub _newest ($certs) {
    my $f = newest_file($certs);
    my $h = -f $f ? eval { JSON::PP->new->decode(slurp($f)) } : undef;
    return ref $h eq 'HASH' ? $h : {};
}

sub text ($certs) {
    my $scope = $certs->suite_scope ? 'suite' : 'node';
    my (%series, %help);
    my $add = sub ($name, $help, $labels, $v) { push @{ $series{$name} }, $name . $labels . " $v"; $help{$name} = $help };
    $add->('hearth_cert_scope', 'The certificates scope of this node (node: a certificate of its own, suite: the realm\'s bundles).', _l(scope => $scope), 1);

    my %inst;                  # bundle => { kind, not_after, names, fingerprint, current }
    if ($scope eq 'suite') {
        $inst{ $_->{name} } = { kind => ($_->{name} eq 'suite' ? 'suite' : 'domains'), not_after => $_->{not_after}, names => scalar @{ $_->{names} // [] }, fingerprint => $_->{fingerprint} } for $certs->suite->installed;
    }
    elsif ($certs->have_cert) {
        my $i = $certs->cert_info($certs->cert_file);
        $inst{node} = { kind => 'node', not_after => $i->{not_after}, names => scalar @{ $i->{names} // [] }, current => 1 } if $i;
    }
    my $st = $scope eq 'suite' ? eval { $certs->suite->store } : undef;
    my %sb = $st ? eval { map { $_->{name} => $_ } $st->bundles } : ();
    my $newest = $scope eq 'suite' ? _newest($certs) : {};
    for my $b (sort keys %inst) {
        my $m = $inst{$b};
        $add->('hearth_cert_bundle_not_after_seconds', 'When the certificate installed on this node ends (unix time).', _l(bundle => $b, kind => $m->{kind}), $m->{not_after}) if defined $m->{not_after};
        $add->('hearth_cert_names', 'How many names the installed certificate covers.', _l(bundle => $b), $m->{names});
        my $cur = $m->{current};
        if (!defined $cur && $scope eq 'suite') {
            my $want = $sb{$b} ? $sb{$b}{fingerprint} : $newest->{$b};
            $cur = (defined $want && defined $m->{fingerprint}) ? ($want eq $m->{fingerprint} ? 1 : 0) : undef;
        }
        $add->('hearth_cert_bundle_current', 'Whether the installed certificate is the realm\'s newest of the bundle (1 yes, 0 behind).', _l(bundle => $b), $cur) if defined $cur;
    }

    if ($st) {
        my @dom = eval { $st->domains };
        unshift @dom, { domain => $certs->base_domain, bundle => 'suite' } if $sb{suite};     # the base domain is the realm bundle's own (suite): no row in bundle_domains
        my (%members, %pending, $aside);
        push @{ $members{ $_->{bundle} } }, $_ for @dom;
        for my $d (@dom) {
            my $names = $sb{ $d->{bundle} } ? $sb{ $d->{bundle} }{names} // [] : [];
            my $covered = grep { $_ eq $d->{domain} } @$names;
            my $state = $d->{dropped_at} ? 'dropped' : defined $d->{set_aside_reason} ? 'set_aside' : $covered ? 'in' : 'pending';
            $add->('hearth_cert_domain_info', 'Each domain of the realm, the bundle it belongs to and its state (in, pending, set_aside, dropped).', _l(domain => $d->{domain}, bundle => $d->{bundle}, state => $state), 1);
            if ($state eq 'set_aside') {
                $aside++;
                my $why = $d->{set_aside_reason}; $why =~ s/\s+/ /g;
                $why = substr($why, 0, REASON_MAX - 3) . '...' if length $why > REASON_MAX;
                $add->('hearth_cert_domain_set_aside_info', 'A domain set aside from its bundle and why (cut to ' . REASON_MAX . ' characters).', _l(domain => $d->{domain}, bundle => $d->{bundle}, reason => $why), 1);
            }
            $pending{ $d->{bundle} }++ if $state eq 'pending';
        }
        for my $b (sort keys %sb) {
            my $r = $sb{$b};
            $add->('hearth_cert_bundle_info', 'Each bundle of the realm, its kind and the node that ordered its newest certificate.', _l(bundle => $b, kind => $r->{kind}, issued_by => $r->{issued_by} // ''), 1);
            $add->('hearth_cert_bundle_domains', 'Domains assigned to the bundle (those leaving at the next renewal not counted).', _l(bundle => $b), scalar grep { !$_->{dropped_at} } @{ $members{$b} // [] });
            $add->('hearth_cert_pending_additions', 'Domains of the bundle that wait for the next order to be covered.', _l(bundle => $b), $pending{$b} // 0);
            $add->('hearth_cert_bundle_issued_at_seconds', 'When the newest certificate of the bundle was issued (unix time).', _l(bundle => $b), $r->{issued_at}) if defined $r->{issued_at};
        }
        $add->('hearth_cert_set_aside_domains', 'Domains set aside from their bundle (the order would fail with them).', '', $aside // 0);
    }
    my @l;
    for my $n (sort keys %series) { push @l, "# HELP $n $help{$n}", "# TYPE $n gauge", @{ $series{$n} } }
    return join("\n", @l) . "\n";
}

# into the textfile directory when it is there; 1 when written. Never dies: the numbers are a courtesy, not the work.
sub write ($certs) {
    my $dir = Hearth::Exporters::textfile_dir();
    return 0 unless -d $dir;
    my $ok = eval { spew_atomic(file($certs), text($certs), 0644); 1 };
    return $ok ? 1 : 0;
}
sub remove ($certs) { my $f = file($certs); return 0 unless -f $f; unlink $f; return 1 }

1;
