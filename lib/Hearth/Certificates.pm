package Hearth::Certificates;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use File::Temp ();
use Time::Piece ();
use POSIX ();
use Hearth::Util qw(run_cmd table slurp spew_atomic valid_hostname errmsg bool);
use Hearth::DNS::Records ();
use Hearth::Certificates::Suite ();
use Hearth::Certificates::Metrics ();
use MIME::Base64 ();

# Feature module `certificates` (on the command line: hearth cert): one certificate
# for every name this node serves -- base_domain, the web feature's sites, the mail
# host -- written to /etc/hearth/tls/node.key, node.crt and node-fullchain.crt,
# where the web feature (nginx on :443) and the mail feature (Postfix, Dovecot)
# pick it up. Two ways to get it, chosen by features.certificates.manager:
#
#   internal (default)  a CA made on this node (/etc/hearth/ca) signs it. Nothing
#                       leaves the machine and nothing has to be reachable from the
#                       internet; install the CA certificate on your devices
#                       (hearth cert ca) and every site is green. Reissued when a
#                       name is added or 30 days before it expires.
#   letsencrypt         certbot asks Let's Encrypt, proving the names with DNS-01
#                       challenges the dns feature answers (hearth dns challenge),
#                       so no port has to be open for the proof -- but the zone must
#                       be base_domain's public one, delegated to this dns feature.
#                       A node without the dns feature (the edge) names a dns node of
#                       the realm in fleet.dns: `hearth dns challenge` then publishes
#                       the proof there through its fleet listener (docs/fleet.md).
#                       Renewal: the same timer runs certbot renew and copies the
#                       result into place (hearth cert deploy).
#
# scope: suite (letsencrypt only; docs/certificates.md "Bundles for the whole realm", Hearth::Certificates::Suite) turns
# all of the above around: no node orders for itself. The dns nodes order a few bundles of wildcard pairs for
# the whole realm (`suite` = base_domain and *.base_domain, `domains-N` = the other domains, apex and wildcard each,
# 40 to a bundle), every other node pulls them over the fleet listener, and node.crt, node-fullchain.crt and node.key
# become symlinks to the `suite` bundle -- so every consumer works unchanged, and only web (a certificate per site)
# and mail (SNI for the other domains) look a host up in the bundles (files_for). The timer then runs every 30
# minutes. scope: node (the default) is everything described before this paragraph, untouched.
#
# hearth-certificates.timer runs `hearth cert renew` daily. After a new
# certificate, every enabled feature with a tls_changed() method is told
# (web reloads nginx, mail reloads Postfix and Dovecot).
#
#   features:
#     certificates:
#       enabled: true
#       manager: internal              # or letsencrypt
#       names: [extra.example.net]     # names besides the derived ones
#       email: hostmaster@example.com  # the Let's Encrypt account (default hostmaster@<base_domain>)
#       staging: false                 # Let's Encrypt's staging environment (test certificates)
#       days: 365                      # internal: how long a certificate lasts
#       renew_days: 30                 # reissue this many days before it expires
#       scope: node                    # node (a certificate of its own) | suite (bundles from the dns nodes, letsencrypt only)
#       bundle_domains: 40             # suite: domains per customer bundle (two names each: 80 of Let's Encrypt's 100)
#       batch_minutes: 60              # suite: new domains wait this long for company before a bundle is reissued
#   fleet:
#     dns: 203.0.113.9                 # letsencrypt without the dns feature here: the dns node that publishes the proofs

sub tls_dir   ($self) { return $self->{tls_dir} // $ENV{HEARTH_TLS_DIR} // '/etc/hearth/tls' }
sub ca_dir    ($self) { return $self->{ca_dir} // $ENV{HEARTH_CA_DIR} // '/etc/hearth/ca' }
sub le_dir    ($self) { return $self->{le_dir} // $ENV{HEARTH_LETSENCRYPT_DIR} // '/etc/letsencrypt' }
sub hook_path ($self) { return $self->{hook_path} // $ENV{HEARTH_CERTBOT_HOOK} // '/usr/libexec/hearth/hearth-certbot-hook' }
sub runner    ($self) { return $self->{runner} // \&run_cmd }
sub now       ($self) { return $self->{now} ? $self->{now}->() : time }

sub systemd_etc ($self) { return $self->{systemd_etc} // $ENV{HEARTH_SYSTEMD_ETC} // '/etc/systemd/system' }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner tls_dir ca_dir le_dir hook_path now fleet_probe fleet_ask store resolver fleet_client node_ips migrate systemd_etc) }

sub verbs ($self) {
    return (
        { name => 'metrics', summary => 'write certificates.prom (the numbers the metrics page shows) now -- what every pull, order and the monitor do', code => 'cmd_metrics', root => 1 },
        { name => 'status', args => '[--json]', summary => 'the names, the certificate, who signed it, when it expires (scope suite: the bundles, the domains set aside)', code => 'cmd_status', read => 1 },
        { name => 'issue',  summary => 'a new certificate now (hearth apply and the timer issue one when due)', code => 'cmd_issue', root => 1 },
        { name => 'renew',  args => '[--bundle <name>] [--force]', summary => 'reissue if due -- what hearth-certificates.timer runs daily (scope suite: every 30 minutes, ordering the bundles that are due on a dns node, pulling the rest)', code => 'cmd_renew', root => 1 },
        { name => 'bundles', args => '[--json]', summary => "scope suite: the bundles -- the domains in each, what each covers, when it expires, who ordered it, whether it is installed here", code => 'cmd_bundles', read => 1 },
        { name => 'pull',   summary => "scope suite: fetch the realm's bundles from the dns nodes (fleet.dns) and install them", code => 'cmd_pull', root => 1 },
        { name => 'account', args => '[export|import]', summary => "scope suite: the Let's Encrypt account (one per realm) as a text blob on stdout, or read from stdin -- hearth export | import carries it with the rest", code => 'cmd_account', root => 1 },
        { name => 'ca',     args => '[export|import]', summary => 'print the Hearth CA certificate (install it on your devices); export/import the CA to share one across the fleet', code => 'cmd_ca', read => 1 },
        { name => 'deploy', summary => "letsencrypt: copy certbot's current certificate into place and reload the services", code => 'cmd_deploy', root => 1 },
    );
}

# ---- config -----------------------------------------------------------------------------

sub manager     ($self) { return $self->fcfg->{manager} // 'internal' }
sub base_domain ($self) { return lc $self->config->load->{base_domain} }
sub email       ($self) { return $self->fcfg->{email} // ('hostmaster@' . $self->base_domain) }
sub staging     ($self) { return bool($self->fcfg->{staging} // 0) }
# Let's Encrypt's staging CA signs test certificates nobody trusts: not a browser, and not the fleet either -- the
# other nodes' masters verify this node's listener against the public CAs, so a node on a staging certificate is
# UNREACHABLE to every master until a production one is in place (seen live: the dns node, five minutes). Said
# wherever staging shows: the apply line that issues, hearth cert status, the doctor while such a certificate is here.
use constant STAGING_WORDS => "staging: trusted by neither browsers nor the fleet -- the fleet's masters cannot ask this node until production";
# is the certificate in place a staging one? Let's Encrypt's staging issuers all carry "(STAGING)" in their names
sub staging_in_place ($self) {
    return 0 unless $self->have_cert;
    my $info = $self->cert_info($self->cert_file) or return 0;
    return ($info->{issuer} // '') =~ /\(STAGING\)/ ? 1 : 0;
}
sub days        ($self) { return $self->fcfg->{days} // 365 }
sub renew_days  ($self) { return $self->fcfg->{renew_days} // 30 }
# node (a certificate of its own, as ever) | suite (bundles, Hearth::Certificates::Suite); suite means letsencrypt: with the
# Hearth CA it is a problem check() names, and the node goes on as scope node
sub scope       ($self) { return lc($self->fcfg->{scope} // 'node') }
sub suite_scope ($self) { return ($self->scope eq 'suite' && $self->manager eq 'letsencrypt') ? 1 : 0 }
sub suite       ($self) { return $self->{suite} //= Hearth::Certificates::Suite->new(certs => $self) }
# the bundle that holds a host (scope suite), { bundle, crt, key, postfix, ... }, or undef -- what web and mail ask
sub files_for   ($self, $host) { return $self->suite_scope ? $self->suite->files_for($host) : undef }
sub extra_names ($self) { my $n = $self->fcfg->{names} // []; return map { lc } (ref $n eq 'ARRAY' ? @$n : ($n)) }

# the enabled feature modules other than this one (they say which names they serve
# -- tls_names() -- and hear about a new certificate -- tls_changed())
sub consumers ($self) {
    my $cli = $self->cli or return ();
    my @m;
    for my $n (grep { $_ ne $self->name } $cli->features->names) {
        my $m = eval { $cli->features->get($n) } or next;
        next unless $m->{module} && $cli->config->is_enabled($n);
        my $mod = eval { $cli->module($n) } or next;
        push @m, $mod;
    }
    return @m;
}

# every name this node serves: base_domain first (the subject), then what the enabled
# features say, then the config's extra names
sub names ($self) {
    my @n = ($self->base_domain);
    for my $mod ($self->consumers) { push @n, map { lc } $mod->tls_names if $mod->can('tls_names') }
    push @n, $self->extra_names;
    my %seen;
    # a name under a removed domain (docs/domains.md "Removing"; the config's names: [mail.<d>] too) is asked for nobody
    require Hearth::Domains::Source;
    return Hearth::Domains::Source::keep_names($self, grep { !$seen{$_}++ } @n);
}

# ---- who answers the DNS-01 challenges -----------------------------------------------------
#
# The dns feature on this node, or -- a node without it, the edge first of all -- a dns node
# `fleet.dns` names (one, or a list tried in order), asked through its fleet listener by `hearth dns
# challenge` when the certbot hook runs it here (docs/fleet.md, "DNS-01 through the listener"). The
# probes are cached for the run: a check, an apply and a status each ask once.

sub dns_here  ($self) { my $cli = $self->cli or return 0; return ($cli->config->is_enabled('dns') && $cli->features->exists('dns')) ? 1 : 0 }
sub fleet_dns_nodes ($self) { return Hearth::Util::fleet_dns_nodes($self->config->load) }
# the dns node this node's proofs go through: the first in fleet.dns whose listener answers (and, once asked, publishes
# for this node); the first named when none answers, so that a message can name one; undef without fleet.dns
sub fleet_dns ($self) {
    my @n = $self->fleet_dns_nodes or return undef;
    my $asked = ref $self->{fleet_dns_ask} eq 'HASH' ? $self->{fleet_dns_ask}{node_addr} : undef;
    return $asked // $self->fleet_dns_probe->{node_addr} // $n[0];
}
# one dns node's listener, probed once for the run (unsigned /healthz, no chain check: is it there?) -- { answers, node, error }
sub _fleet_probe ($self, $node) {
    return $self->{fleet_probes}{$node} //= $self->{fleet_probe} ? $self->{fleet_probe}->($node)
                                          : do { require Hearth::Fleet::Client; Hearth::Fleet::Client->probe($node, timeout => 3) };
}
# the dns nodes in order until one answers: that one's probe with node_addr; else { answers => 0, error } -- the one
# node's own words, or with several "<node>: <error>; <node>: <error>" for every node tried
sub fleet_dns_probe ($self) {
    return $self->{fleet_dns_probe} //= do {
        my @nodes = $self->fleet_dns_nodes;
        my ($r, @tried) = ({ answers => 0, error => 'fleet.dns is not set' });
        for my $node (@nodes) {
            my $p = $self->_fleet_probe($node);
            if ($p->{answers}) { $r = { %$p, node_addr => $node }; last }
            push @tried, "$node: $p->{error}";
            $r = { answers => 0, error => (@nodes > 1 ? join('; ', @tried) : $p->{error}) };
        }
        $r;
    };
}
# ... and will one publish a proof for this node? (signed GET /dns/challenge: a refused key and a node without the
# dns feature are told apart) -- the first answering node that says yes, { ok, base_domain, name, node_addr }; else the
# first answering node's { error, refused?, no_dns?, node_addr }; needs this node's master key
sub fleet_dns_ask ($self) {
    return $self->{fleet_dns_ask} //= do {
        my @all = $self->fleet_dns_nodes;
        my @nodes = grep { $self->_fleet_probe($_)->{answers} } @all;
        my $r = @all ? { error => $self->fleet_dns_probe->{error} } : { error => 'fleet.dns is not set' };
        for my $node (@nodes) {
            my $a = $self->{fleet_ask} ? $self->{fleet_ask}->($node)
                  : do { require Hearth::Fleet::Client; my $c = eval { Hearth::Fleet::Client->for_cli($self->cli) }; $c ? $c->dns_answers($node) : { error => errmsg($@) } };
            $r = { %$a, node_addr => $node } if !$a->{error} || $node eq $nodes[0];
            last unless $a->{error};
        }
        $r;
    };
}
# the DNS-01 proof can be published from here: the dns feature on this node, or fleet.dns naming a node whose listener answers
sub dns_available ($self) { return 1 if $self->dns_here; return 0 unless $self->fleet_dns_nodes; return $self->fleet_dns_probe->{answers} ? 1 : 0 }
use constant NEEDS_DNS => 'letsencrypt needs the dns feature on this node, or fleet.dns naming a node that runs it (docs/fleet.md)';

# ---- files ------------------------------------------------------------------------------

sub key_file   ($self) { return $self->tls_dir . '/node.key' }
sub cert_file  ($self) { return $self->tls_dir . '/node.crt' }
sub chain_file ($self) { return $self->tls_dir . '/node-fullchain.crt' }
sub ca_cert    ($self) { return $self->ca_dir . '/ca.crt' }
sub ca_key     ($self) { return $self->ca_dir . '/ca.key' }
sub have_cert  ($self) { return (-f $self->key_file && -f $self->cert_file && -f $self->chain_file) ? 1 : 0 }
sub le_live    ($self) { return $self->le_dir . '/live/hearth' }

# what a certificate file says: subject, issuer, names, expiry
sub cert_info ($self, $file) {
    return undef unless -f $file;
    my ($rc, $out) = $self->runner->('openssl', 'x509', '-in', $file, '-noout', '-subject', '-issuer', '-enddate', '-ext', 'subjectAltName');
    return undef if $rc != 0;
    my %i = (file => $file);
    ($i{subject}) = $out =~ /^subject=\s*(.*)$/m;
    ($i{issuer})  = $out =~ /^issuer=\s*(.*)$/m;
    ($i{not_after_text}) = $out =~ /^notAfter=(.*)$/m;
    $i{names} = [ map { lc } $out =~ /DNS:([^\s,]+)/g ];
    if ($i{not_after_text}) {
        my $t = $i{not_after_text} =~ s/\s+/ /gr =~ s/ GMT$//r;
        my $tp = eval { Time::Piece->strptime($t, '%b %d %H:%M:%S %Y') };
        $i{not_after} = $tp ? $tp->epoch : undef;
    }
    return \%i;
}
sub days_left ($self, $info) { return undef unless $info && defined $info->{not_after}; return ($info->{not_after} - $self->now) / 86400 }

sub verify_against_ca ($self) {
    return 0 unless -f $self->ca_cert && -f $self->cert_file;
    my ($rc) = $self->runner->('openssl', 'verify', '-CAfile', $self->ca_cert, $self->cert_file);
    return $rc == 0 ? 1 : 0;
}

# why a new certificate is needed now, or undef
sub reason_to_issue ($self) {
    return 'no certificate yet' unless $self->have_cert;
    my $info = $self->cert_info($self->cert_file) or return 'the certificate cannot be read';
    my %have = map { $_ => 1 } @{ $info->{names} };
    my @missing = grep { !$have{$_} } $self->names;
    return 'new name' . (@missing == 1 ? '' : 's') . ': ' . join(', ', @missing) if @missing;
    my $left = $self->days_left($info);
    if (defined $left) {
        return 'it has expired' if $left < 0;
        return sprintf('it expires in %d day%s', $left, int($left) == 1 ? '' : 's') if $left < $self->renew_days;
    }
    return 'the CA changed' if $self->manager eq 'internal' && !$self->verify_against_ca;
    return undef;
}

# ---- the internal CA -------------------------------------------------------------------

sub _openssl ($self, @args) {
    my ($rc, $out, $err) = $self->runner->('openssl', @args);
    die "openssl $args[0] failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return $out;
}

sub ensure_ca ($self) {
    return () if -f $self->ca_key && -f $self->ca_cert;
    unless ($self->dry_run) {
        my $dir = $self->ca_dir;
        make_path($dir) unless -d $dir;
        chmod 0755, $dir;                      # the certificate is public; the key is 0600
        $self->_openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-sha256', '-days', '3650',
                        '-subj', '/O=Hearth/CN=Hearth CA ' . $self->base_domain,
                        '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
                        '-keyout', $self->ca_key, '-out', $self->ca_cert);
        chmod 0600, $self->ca_key; chmod 0644, $self->ca_cert;
    }
    return ('made the Hearth CA for ' . $self->base_domain . ' (' . $self->ca_cert . ') -- install it on your devices: hearth cert ca');
}

# a key and a certificate for every name, signed by the CA; returns the number of names
sub issue_internal ($self) {
    my @names = $self->names;
    my $tls = $self->tls_dir;
    make_path($tls) unless -d $tls;
    my $tmp = File::Temp->newdir(DIR => $tls);
    my ($key, $csr, $crt, $ext) = map { "$tmp/$_" } qw(node.key node.csr node.crt ext.cnf);
    spew_atomic($ext, "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\n"
                    . "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nsubjectAltName=" . join(',', map { "DNS:$_" } @names) . "\n");
    $self->_openssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', $key);
    $self->_openssl('req', '-new', '-key', $key, '-subj', "/CN=$names[0]", '-out', $csr);
    $self->_openssl('x509', '-req', '-in', $csr, '-CA', $self->ca_cert, '-CAkey', $self->ca_key, '-CAcreateserial', '-days', $self->days, '-sha256', '-extfile', $ext, '-out', $crt);
    spew_atomic($self->key_file, slurp($key), 0600);
    spew_atomic($self->cert_file, slurp($crt), 0644);
    spew_atomic($self->chain_file, slurp($crt) . slurp($self->ca_cert), 0644);
    spew_atomic("$tls/ca.crt", slurp($self->ca_cert), 0644);
    return scalar @names;
}

# ---- Let's Encrypt through certbot ---------------------------------------------------

sub issue_letsencrypt ($self, %o) {
    my @nodes = $self->fleet_dns_nodes;
    die 'certificates: ' . NEEDS_DNS . "\n" unless $self->dns_here || @nodes;
    unless ($self->dns_here) {
        # the dns node first, with the reason on one line: certbot's hook would fail with the same words, buried in its output
        my $p = $self->fleet_dns_probe;
        die 'certificates: ' . (@nodes > 1 ? "none of the dns nodes fleet.dns names answers ($p->{error})" : "the dns node fleet.dns names, $nodes[0], does not answer: $p->{error}")
          . " -- the DNS-01 proof cannot be published from here\n" unless $p->{answers};
        my $a = $self->fleet_dns_ask;
        die "certificates: the dns node fleet.dns names, " . ($a->{node_addr} // $nodes[0]) . ", will not publish this node's proofs: $a->{error}\n" if $a->{error};
    }
    my @names = $self->names;
    my $hook = $self->hook_path;
    my ($rc, $out, $err) = $self->runner->('certbot', 'certonly', '--non-interactive', '--agree-tos', '--email', $self->email, '--cert-name', 'hearth',
        '--manual', '--preferred-challenges', 'dns', '--manual-auth-hook', "$hook auth", '--manual-cleanup-hook', "$hook cleanup",
        '--key-type', 'ecdsa', '--renew-with-new-domains', ($self->staging ? ('--staging') : ()), ($o{force} ? ('--force-renewal') : ()),
        (map { ('-d', $_) } @names));
    die "certbot failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return scalar @names;
}

# certbot's current certificate into place; 1 when something changed
sub deploy_letsencrypt ($self) {
    my $live = $self->le_live;
    die "certbot has no certificate named hearth yet ($live)\n" unless -f "$live/fullchain.pem" && -f "$live/privkey.pem";
    my $same = -f $self->chain_file && -f $self->key_file && slurp($self->chain_file) eq slurp("$live/fullchain.pem") && slurp($self->key_file) eq slurp("$live/privkey.pem");
    return 0 if $same;
    make_path($self->tls_dir) unless -d $self->tls_dir;
    spew_atomic($self->key_file, slurp("$live/privkey.pem"), 0600);
    spew_atomic($self->cert_file, slurp(-f "$live/cert.pem" ? "$live/cert.pem" : "$live/fullchain.pem"), 0644);
    spew_atomic($self->chain_file, slurp("$live/fullchain.pem"), 0644);
    return 1;
}

# ---- issue when due, tell the consumers -------------------------------------------------

sub notify ($self) {
    my @changed;
    for my $mod ($self->consumers) {
        next unless $mod->can('tls_changed');
        my @c = eval { $mod->tls_changed };
        push @changed, $@ ? ($mod->name . ': ' . errmsg($@)) : (map { $mod->name . ": $_" } @c);
    }
    return @changed;
}

sub issue_if_needed ($self, %o) {
    my $why = $o{force} ? 'asked to' : $self->reason_to_issue;
    unless ($why) { $self->write_metrics; return () }
    my $n = scalar $self->names;
    return ("would issue a certificate for $n name" . ($n == 1 ? '' : 's') . " ($why)") if $self->dry_run;
    my @changed;
    if ($self->manager eq 'internal') {
        $self->issue_internal;
        push @changed, "issued a certificate for $n name" . ($n == 1 ? '' : 's') . " ($why; valid " . $self->days . ' days; ' . $self->cert_file . ')';
    }
    else {
        $self->issue_letsencrypt(force => $o{force});
        $self->deploy_letsencrypt;
        push @changed, "Let's Encrypt issued a certificate for $n name" . ($n == 1 ? '' : 's') . " ($why)" . ($self->staging ? ' (' . STAGING_WORDS . ')' : '');
    }
    push @changed, $self->notify;
    $self->write_metrics;
    return @changed;
}

sub prepare ($self) {
    my $m = $self->manager;
    die "certificates: manager must be internal or letsencrypt (got '$m')\n" unless $m =~ /^(internal|letsencrypt)$/;
    my @changed;
    push @changed, $self->ensure_ca if $m eq 'internal';
    push @changed, $self->timer_dropin;
    push @changed, $self->suite_scope ? $self->suite_round : $self->issue_if_needed;
    $self->{prepared} = 1;
    return @changed;
}

# scope suite: what an apply does -- the realm's bundles ordered where this node issues, pulled where it does not (Suite::sync).
# A failed order of an issuer fails the apply as a failed certbot does under scope node; a node that merely cannot pull yet
# (the dns node not reachable, its key not allowed) says so and goes on -- the doctor names it
sub suite_round ($self, @o) {
    my @c = $self->suite->sync(@o);
    my @e = @{ $self->suite->{errors} // [] };
    die "certificates: " . join("; ", @e) . "\n" if @e && $self->suite->issuer && !$self->dry_run;
    return @c;
}

# the timer: daily as shipped; every 30 minutes under scope suite (a pull is cheap, and the issuer's push is only the fast path) --
# a drop-in on the shipped unit, as the backup schedule does. $self->{reload} asks reconcile for a daemon-reload.
sub timer_dropin_path ($self) { return $self->systemd_etc . '/hearth-certificates.timer.d/hearth-schedule.conf' }
sub timer_dropin_text ($self) { return "# Managed by hearth (certificates feature): features.certificates.scope: suite\n[Timer]\nOnCalendar=\nOnCalendar=*:0/30\nRandomizedDelaySec=5min\n" }
sub timer_dropin ($self) {
    my $f = $self->timer_dropin_path;
    if ($self->suite_scope) {
        my $text = $self->timer_dropin_text;
        return () if -f $f && slurp($f) eq $text;
        unless ($self->dry_run) { make_path($f =~ s{/[^/]+$}{}r); spew_atomic($f, $text); $self->{reload} = 1 }
        return ($self->dry_run ? 'would set' : 'set') . " hearth-certificates.timer to every 30 minutes (scope suite; $f)";
    }
    return () unless -f $f;
    unless ($self->dry_run) { unlink $f; rmdir $f =~ s{/[^/]+$}{}r; $self->{reload} = 1 }
    return ('hearth-certificates.timer back to daily (scope node)');
}

# A feature enabled or disabled in the same apply may add or drop a TLS name (contacts.<bd> when
# contacts comes on), and `hearth enable <feature>` reconciles only that feature plus the modules
# that ask to go after the others -- so the names are checked again here, once the others are done.
# After a full apply prepare() has just looked; nothing to do twice.
sub reconcile_after_others { 1 }
sub reconcile ($self) {
    my @c;
    if ($self->{reload} && !$self->dry_run) {
        $self->runner->('systemctl', '--no-ask-password', 'daemon-reload');
        my ($rc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', 'hearth-certificates.timer');
        $self->runner->('systemctl', '--no-ask-password', 'restart', '--', 'hearth-certificates.timer') if $rc == 0;
        delete $self->{reload};
        push @c, 'timer reloaded';
    }
    return @c if $self->{prepared};
    return (@c, $self->suite_scope ? $self->suite_round : $self->issue_if_needed);
}

# ---- forget: the timer is hearth's own, only the 30-minute schedule of scope suite is a file of ours to remove; the CA, the
# certificates, the bundles and certbot's data stay

sub forget ($self) {
    my @c;
    my $p = Hearth::Certificates::Metrics::file($self);
    if (-f $p) { Hearth::Certificates::Metrics::remove($self) unless $self->dry_run; push @c, "removed $p" }
    my $f = $self->timer_dropin_path;
    if (-f $f) {
        unless ($self->dry_run) { unlink $f; rmdir $f =~ s{/[^/]+$}{}r; $self->runner->('systemctl', '--no-ask-password', 'daemon-reload') }
        push @c, "removed $f";
    }
    return @c;
}

# certificates.prom (Hearth::Certificates::Metrics): after every pull, order and issue, and from the monitor
sub write_metrics ($self) { return $self->dry_run ? 0 : Hearth::Certificates::Metrics::write($self) }
sub cmd_metrics ($self, @args) {
    die "usage: hearth cert metrics\n" if @args;
    my $ok = $self->write_metrics;
    $self->say($ok ? 'wrote ' . Hearth::Certificates::Metrics::file($self) : "nothing written: no textfile directory here (the metrics feature's node exporter makes it)");
    return 0;
}

sub data ($self) {
    my @d;
    push @d, { what => 'the Hearth CA -- the fleet trusts it (hearth cert ca export keeps a copy)', path => $self->ca_dir } if -d $self->ca_dir;
    push @d, { what => 'the certificates', path => $self->tls_dir } if -d $self->tls_dir;
    push @d, { what => "certbot's account and certificates", path => $self->le_dir } if -d $self->le_dir;
    return @d;
}

# ---- status -----------------------------------------------------------------------------

sub check ($self) {
    my (@problems, @notes);
    my $m = $self->manager;
    push @problems, "manager must be internal or letsencrypt (got '$m')" unless $m =~ /^(internal|letsencrypt)$/;
    push @problems, "names: '$_' is not a host name" for grep { !valid_hostname($_) } $self->extra_names;
    push @problems, 'days and renew_days must be whole numbers' unless $self->days =~ /^\d+$/ && $self->renew_days =~ /^\d+$/;
    push @problems, "scope must be node or suite (got '" . $self->scope . "')" unless $self->scope =~ /^(node|suite)$/;
    push @problems, 'scope: suite needs manager: letsencrypt (bundles are Let\'s Encrypt wildcard certificates; this node goes on as scope node)' if $self->scope eq 'suite' && $m ne 'letsencrypt';
    for my $k (qw(bundle_domains batch_minutes)) { my $v = $self->fcfg->{$k}; push @problems, "$k must be a whole number" if defined $v && (ref $v || $v !~ /^\d+$/ || ($k eq 'bundle_domains' && $v < 1)) }
    push @problems, 'bundle_domains over 50 would put more than 100 names on a certificate (Let\'s Encrypt\'s limit)' if ($self->fcfg->{bundle_domains} // 0) =~ /^\d+$/ && ($self->fcfg->{bundle_domains} // 0) > 50;
    return $self->suite_check(\@problems, \@notes) if $self->suite_scope;
    my $due = $self->have_cert ? $self->reason_to_issue : 'no certificate yet';
    if ($m eq 'letsencrypt') {
        my @nodes = $self->fleet_dns_nodes;
        my ($zones_of, @zones);      # who publishes the proofs, and the zones it serves: every name must be under one of them
        if (!$self->dns_here && !@nodes) { push @problems, NEEDS_DNS }
        elsif (!$self->dns_here) {
            # the dns node the proofs go through: none answering, or the one that does refusing this node, matters when a certificate is due
            my $p = $self->fleet_dns_probe;
            my $wrong = !$p->{answers} ? (@nodes > 1 ? "fleet.dns: none of its dns nodes answers ($p->{error})" : "fleet.dns $nodes[0]: its listener does not answer ($p->{error})") . ' -- the DNS-01 proof cannot be published from here' : undef;
            # the signed question (will it take this node's key?) needs root; inside this node's own listener -- a master's
            # status, the fleet screen's every minute -- it is asked only when a certificate is due, so the dns node's journal
            # is not one audit line a minute; hearth doctor and the monitor ask it every time
            if (!$wrong && ($> == 0 || $ENV{HEARTH_NO_ROOT_CHECK}) && (!$ENV{HEARTH_FLEET_INSIDE} || $due)) {
                my $a = $self->fleet_dns_ask;
                my $node = $a->{node_addr} // $self->fleet_dns;
                $wrong = defined $a->{refused} ? "fleet.dns $node: its listener refuses this node's key ($a->{refused}) -- on $node: hearth fleet allow \"<this node's line>\" --from <this node's address>"
                       : $a->{no_dns}          ? "fleet.dns $node runs no dns feature: it must name a node that does"
                                               : "fleet.dns $node: cannot ask it to publish a proof: $a->{error}" if $a->{error};
                ($zones_of, @zones) = ("the dns node $node serves", @{ $a->{zones} // [] }) unless $a->{error};
            }
            push @{ $due ? \@problems : \@notes }, $wrong if $wrong;
        }
        else { ($zones_of, @zones) = ('the dns feature here serves', eval { $self->cli->module('dns')->zones }) }
        # a name under none of the zones: the proof is a TXT record in its zone, and the dns node refuses to plant one elsewhere
        if (@zones) {
            my @outside = grep { my $n = $_; !grep { Hearth::DNS::Records::under($n, $_) } @zones } $self->names;
            push @{ $due ? \@problems : \@notes }, "$zones_of " . join(', ', @zones) . '; no DNS-01 proof can be published for ' . join(', ', @outside)
                . ' -- add its zone to features.dns.zones on the dns node, or take the name off the certificate (the site, features.certificates.names)' if @outside;
        }
        push @problems, "email '" . $self->email . "' is not an address" unless $self->email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        push @notes, 'Let\'s Encrypt staging is on (features.certificates.staging): the next certificate is ' . STAGING_WORDS if $self->staging && !$self->staging_in_place;
    }
    push @notes, 'a Let\'s Encrypt staging certificate is in place (' . STAGING_WORDS . ')' . ($self->staging ? '' : ' -- staging is off now: hearth cert renew --force issues a production one') if $self->staging_in_place;
    if (!$self->have_cert) { push @notes, 'no certificate yet (hearth apply issues one)' }
    else {
        my $info = $self->cert_info($self->cert_file);
        my $left = $self->days_left($info);
        if (defined $left && $left < 0) { push @problems, 'the certificate has expired (hearth cert renew)' }
        elsif ($due) { push @notes, "a new certificate is due: $due (hearth cert renew)" }
    }
    return { problems => \@problems, notes => \@notes };
}

sub status_text ($self) {
    return 'no certificate yet' unless $self->have_cert;
    my $info = $self->cert_info($self->cert_file) or return 'certificate unreadable';
    my $left = $self->days_left($info);
    my $n = scalar @{ $info->{names} };
    return sprintf('%s, %d name%s%s', $self->manager eq 'internal' ? 'Hearth CA' : $self->suite_scope ? "Let's Encrypt, realm bundle" : "Let's Encrypt", $n, $n == 1 ? '' : 's',
                   defined $left ? ($left < 0 ? ', EXPIRED' : sprintf(', %d days left', $left)) : '');
}

# ---- verbs ------------------------------------------------------------------------------

sub cmd_status ($self, @args) {
    die "usage: hearth cert status [--json]\n" if grep { $_ ne '--json' } @args;
    return $self->suite_status(@args) if $self->suite_scope;
    my $info = $self->have_cert ? $self->cert_info($self->cert_file) : undef;
    my $left = $self->days_left($info);
    my $data = { manager => $self->manager, names => [ $self->names ], due => $self->reason_to_issue, staging => (($self->staging || $self->staging_in_place) ? JSON::PP::true : JSON::PP::false),
                 ca => ($self->manager eq 'internal' && -f $self->ca_cert ? $self->ca_cert : undef), ca_fingerprint => ($self->manager eq 'internal' ? $self->ca_fingerprint : undef),
                 dns => ($self->manager eq 'letsencrypt' ? ($self->dns_here ? 'here' : defined $self->fleet_dns ? 'through ' . $self->fleet_dns : undef) : undef),
                 certificate => ($info ? { file => $self->cert_file, chain => $self->chain_file, key => $self->key_file, names => $info->{names}, subject => $info->{subject},
                                           issuer => $info->{issuer}, not_after => $info->{not_after_text}, days_left => (defined $left ? int($left) : undef) } : undef) };
    if ($self->opt('json') || grep { $_ eq '--json' } @args) { $self->json($data); return 0 }
    $self->say('certificates: ' . $self->manager . (($self->manager eq 'letsencrypt' && $self->staging) || $self->staging_in_place ? ' (' . STAGING_WORDS . ')' : ''),
               '  names:        ' . join(' ', @{ $data->{names} }));
    $self->say('  dns-01:       ' . ($data->{dns} eq 'here' ? 'answered by the dns feature on this node' : 'published through the listener of ' . $self->fleet_dns . ' (fleet.dns)')) if $data->{dns};
    if ($info) {
        $self->say('  certificate:  ' . $self->cert_file . ' (chain ' . $self->chain_file . ')', "  issuer:       $info->{issuer}",
                   '  expires:      ' . ($info->{not_after_text} // '?') . (defined $left ? sprintf(' (%d days)', $left) : ''),
                   '  covers:       ' . join(' ', @{ $info->{names} }));
    }
    else { $self->say('  certificate:  none yet (hearth apply)') }
    $self->say('  ca:           ' . $data->{ca} . ' (hearth cert ca prints it)' . ($data->{ca_fingerprint} ? "\n  ca sha256:    $data->{ca_fingerprint}" : '')) if $data->{ca};
    $self->say('  due:          ' . $data->{due}) if $data->{due};
    return $data->{due} && $info ? 1 : 0;
}

# the doctor under scope suite: where the bundles come from, whether this node has them and whether they are current,
# what is due or stuck in the realm's database, the domains set aside. ({ problems, notes })
sub suite_check ($self, $problems, $notes) {
    my ($suite, $now) = ($self->suite, $self->now);
    push @$problems, "email '" . $self->email . "' is not an address" unless $self->email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    push @$notes, 'Let\'s Encrypt staging is on (features.certificates.staging): the next bundles are ' . STAGING_WORDS if $self->staging && !$self->staging_in_place;
    push @$notes, 'a Let\'s Encrypt staging certificate is in place (' . STAGING_WORDS . ')' . ($self->staging ? '' : ' -- staging is off now: hearth cert renew --force issues production bundles') if $self->staging_in_place;
    my $issuer = $suite->issuer;
    my @pull = $suite->pull_nodes;
    my %installed = map { $_->{name} => $_ } $suite->installed;
    if (!$issuer && !@pull) { push @$problems, 'scope suite: this node has no dns feature and fleet.dns names no other dns node, so there is nowhere to get the realm\'s certificates (fleet.dns: <the dns node\'s fleet address>)' }
    my $wants = $suite->wants_domain_bundles;
    # the realm's database: what is due, stuck, set aside, and whether this node holds what the realm has
    my $st = eval { $suite->store };
    if ($issuer && !$st) { push @$problems, 'scope suite: a dns node orders the bundles and needs the realm\'s database: ' . ($suite->store_why // 'no database') }
    if ($st) {
        my @members = $st->domains;
        for my $b ($st->bundles) {
            my $n = $b->{name};
            my $left = defined $b->{not_after} ? ($b->{not_after} - $now) / 86400 : undef;
            if (!defined $left) { push @{ $b->{last_error} ? $problems : $notes }, "bundle $n has no certificate yet" . ($b->{last_error} ? ": the last order failed: $b->{last_error}" : ' (a dns node orders it: hearth apply there)'); }
            elsif ($left < 0) { push @$problems, "bundle $n has expired" . ($b->{last_error} ? " and the last order failed: $b->{last_error}" : ' (hearth cert renew --bundle ' . "$n on a dns node)") }
            elsif ($left < $self->renew_days) { push @{ $b->{last_error} ? $problems : $notes }, sprintf('bundle %s is due (%d days left) and %s', $n, $left, $b->{last_error} ? "the last order failed: $b->{last_error}" : 'not renewed yet (the next round of the timer on a dns node orders it)') }
            elsif ($b->{last_error}) { push @$notes, "bundle $n: the last order failed: $b->{last_error}" }
            push @$problems, sprintf('bundle %s: %s has been ordering it for %d minutes -- a stuck order? (it is taken over after %d; hearth cert renew --bundle %s)', $n, $b->{renewing_by} // 'a node', ($now - $b->{renewing_since}) / 60, Hearth::Certificates::Suite::CLAIM_STALE() / 60, $n)
                if defined $b->{renewing_since} && $now - $b->{renewing_since} > Hearth::Certificates::Suite::CLAIM_STALE();
            my $have = $installed{$n};
            my $wanted_here = $n eq 'suite' || $wants;
            if (defined $b->{fingerprint} && $wanted_here && ($b->{issued_at} // 0) < $now - Hearth::Certificates::Suite::OLD_AFTER()) {
                if (!$have) { push @$problems, "bundle $n is not installed here although the realm issued it " . _ago_h($now - $b->{issued_at}) . ' ago (hearth cert pull)' }
                elsif (($have->{fingerprint} // '') ne $b->{fingerprint}) { push @$problems, "bundle $n here is not the realm's newest (issued " . _ago_h($now - $b->{issued_at}) . ' ago; this one ' . _ago_h($now - ($have->{issued_at} // 0)) . ' ago): hearth cert pull' }
            }
        }
        my @aside = grep { defined $_->{set_aside_reason} && !$_->{dropped_at} } @members;
        push @$notes, 'set aside, not in any order until they pass the pre-flight: ' . join('; ', map { "$_->{domain} ($_->{set_aside_reason})" } @aside) if @aside;
        # the last pre-flight could look nothing up (Suite::run_preflight): the resolver here, not the domains -- a problem until a round gets answers
        if ($issuer && (my $b = $suite->preflight_blocked)) {
            push @$problems, sprintf('the pre-flight could not look up the delegation of any of %d domains (%s ago): %s -- the resolver on this node (resolv.conf, a search domain appended to the TLD?); nothing is set aside and no customer bundle is ordered until it works (hearth cert renew tries now)',
                                     $b->{domains} // 0, _ago_h($now - ($b->{at} // $now)), $b->{why} // '?');
        }
    }
    elsif (!$issuer && $> == 0 && @pull && !$ENV{HEARTH_FLEET_INSIDE}) {
        # no database here (the edge): the dns nodes' own list says what the realm has
        my ($from, $list) = eval { $suite->list_remote(@pull) };
        if (!$from) { push @{ $installed{suite} ? $notes : $problems }, 'scope suite: no dns node answers for the bundles (' . ($list // errmsg($@)) . ')' }
        else {
            for my $b (@$list) {
                next unless $b->{name} eq 'suite' || $wants;
                my $have = $installed{ $b->{name} };
                if (!$have) { push @$problems, "bundle $b->{name} is not installed here although the realm has it (hearth cert pull)" if ($b->{issued_at} // 0) < $now - Hearth::Certificates::Suite::OLD_AFTER() }
                elsif (($have->{fingerprint} // '') ne ($b->{fingerprint} // '') && ($b->{issued_at} // 0) > ($have->{issued_at} // 0) && ($b->{issued_at} // 0) < $now - Hearth::Certificates::Suite::OLD_AFTER()) {
                    push @$problems, "bundle $b->{name} here is not the realm's newest (issued " . _ago_h($now - $b->{issued_at}) . ' ago): hearth cert pull';
                }
            }
        }
    }
    # this node's own certificate: the realm bundle (suite), linked as the node certificate
    if (!$installed{suite}) { push @$problems, 'no realm bundle (suite) installed here yet (' . ($issuer ? 'hearth apply orders it' : 'hearth cert pull') . ')' unless $st && !grep { $_->{name} eq 'suite' && defined $_->{not_after} } $st->bundles }
    else {
        my $left = defined $installed{suite}{not_after} ? ($installed{suite}{not_after} - $now) / 86400 : undef;
        push @$problems, 'the realm bundle (suite) here has expired (hearth cert pull)' if defined $left && $left < 0;
        push @$problems, "the node certificate is not the realm bundle (node.crt, node-fullchain.crt, node.key should link to " . $self->tls_dir . '/bundles/suite): hearth cert pull'
            unless -l $self->cert_file && -l $self->chain_file && -l $self->key_file;
    }
    # every name this node serves must be under an installed bundle
    my @uncovered = grep { my $h = $_; !grep { Hearth::Certificates::Suite::covers($_->{names} // [], $h) } values %installed } $self->names;
    push @$notes, 'no installed bundle covers ' . join(', ', @uncovered) . ($issuer ? ' (a name under no zone this dns node serves, or one the wildcard does not reach: features.dns.zones)' : ' (the realm does not know the name yet, or this node has not pulled it)') if @uncovered && $installed{suite};
    push @$notes, eval { @{ $suite->wanted->{notes} } } if $issuer;
    return { problems => $problems, notes => $notes };
}
sub _ago_h ($s) { return $s >= 7200 ? sprintf('%d h', $s / 3600) : sprintf('%d min', $s / 60) }

# hearth cert status under scope suite: the role, the node certificate (the realm bundle, suite), every bundle, the domains set aside
sub suite_status ($self, @args) {
    my $suite = $self->suite;
    my @rows = $self->bundle_rows;
    my $info = $self->have_cert ? $self->cert_info($self->cert_file) : undef;
    my $left = $self->days_left($info);
    my $now = $self->now;
    my @aside = map { my $b = $_; map { { bundle => $b->{name}, %$_ } } @{ $b->{set_aside} } } @rows;
    my $data = { manager => $self->manager, scope => 'suite', role => $suite->issuer ? 'issuer' : 'puller', pull_from => [ $suite->pull_nodes ],
                 staging => (($self->staging || $self->staging_in_place) ? JSON::PP::true : JSON::PP::false),
                 certificate => ($info ? { file => $self->cert_file, chain => $self->chain_file, key => $self->key_file, names => $info->{names}, subject => $info->{subject}, issuer => $info->{issuer},
                                           not_after => $info->{not_after_text}, days_left => (defined $left ? int($left) : undef) } : undef),
                 bundles => \@rows, set_aside => \@aside };
    if ($self->opt('json') || grep { $_ eq '--json' } @args) { $self->json($data); return 0 }
    $self->say('certificates: letsencrypt, scope suite' . (($self->staging || $self->staging_in_place) ? ' (' . STAGING_WORDS . ')' : ''),
               '  role:         ' . ($suite->issuer ? 'issuer: the dns feature is here, the bundles are ordered here and published to the realm' : 'pulls the bundles from ' . (join(', ', $suite->pull_nodes) || 'no dns node (fleet.dns is not set)')));
    if ($info) {
        $self->say('  certificate:  ' . $self->cert_file . (-l $self->cert_file ? ' (the realm bundle, suite; chain ' : ' (not linked to the realm bundle, suite, yet; chain ') . $self->chain_file . ')', "  issuer:       $info->{issuer}",
                   '  expires:      ' . ($info->{not_after_text} // '?') . (defined $left ? sprintf(' (%d days)', $left) : ''), '  covers:       ' . join(' ', @{ $info->{names} }));
    }
    else { $self->say('  certificate:  none yet (hearth cert pull, or hearth apply)') }
    for my $b (@rows) {
        my $exp = defined $b->{not_after} ? sprintf('expires %s (%d days)', POSIX::strftime('%Y-%m-%d', gmtime $b->{not_after}), ($b->{not_after} - $now) / 86400) : 'not issued yet';
        $self->say(sprintf('  bundle %s: %d name%s, %s, ordered by %s, installed here: %s%s', $b->{name}, scalar @{ $b->{names} }, @{ $b->{names} } == 1 ? '' : 's', $exp, $b->{issued_by} // '-', $b->{installed} // 'no',
                           (@{ $b->{domains} } ? '; ' . scalar(@{ $b->{domains} }) . ' domain' . (@{ $b->{domains} } == 1 ? '' : 's') : '')));
    }
    $self->say("  set aside:    $_->{domain} (bundle $_->{bundle}): $_->{reason}") for @aside;
    $self->say('  no bundle yet: a dns node orders them (hearth apply there); this node then pulls them (hearth cert pull)') unless @rows;
    return 0;
}

sub cmd_issue ($self, @args) {
    die "usage: hearth cert issue\n" if @args;
    die "certificates: scope suite orders bundles, not one certificate: hearth cert renew [--bundle <name>] --force orders now; hearth cert bundles lists them\n" if $self->suite_scope;
    my @c = ($self->manager eq 'internal' ? $self->ensure_ca : (), $self->issue_if_needed(force => 1));
    $self->say(@c);
    return 0;
}

sub cmd_renew ($self, @args) {
    my %o;
    while (@args) {
        my $a = shift @args;
        if ($a eq '--force') { $o{force} = 1 }
        elsif ($a eq '--bundle' && @args) { $o{bundle} = shift @args }
        elsif ($a =~ /^--bundle=(.+)$/) { $o{bundle} = $1 }
        else { die "usage: hearth cert renew [--bundle <name>] [--force]\n" }
    }
    my $force = $self->opt('force') || $o{force};   # the global parser owns --force/-f, so it arrives as an option
    if ($self->suite_scope) {
        die "usage: hearth cert renew [--bundle <name>] [--force]  (--bundle: suite, domains-1, ...)\n" if defined $o{bundle} && !$self->suite->bundle_names_ok($o{bundle});
        my @c = $self->suite->sync(force => $force, bundle => $o{bundle});
        my @e = @{ $self->suite->{errors} // [] };
        $self->say(@c ? @c : 'the realm\'s bundles are current (' . $self->status_text . ')');
        return @e ? 1 : 0;
    }
    die "usage: hearth cert renew [--force]  (--bundle is for scope suite)\n" if defined $o{bundle};
    my @c;
    if ($self->manager eq 'letsencrypt' && $self->have_cert && !$force) {
        # certbot decides when (30 days before expiry); hearth copies the result into place
        my ($rc, $out, $err) = $self->runner->('certbot', 'renew', '--non-interactive', '--cert-name', 'hearth');
        die "certbot renew failed: " . errmsg($err || $out) . "\n" if $rc != 0;
        push @c, "Let's Encrypt renewed the certificate", $self->notify if $self->deploy_letsencrypt;
    }
    push @c, $self->ensure_ca if $self->manager eq 'internal';
    push @c, $self->issue_if_needed(force => $force);
    $self->say(@c ? @c : 'the certificate is current (' . $self->status_text . ')');
    return 0;
}

# scope suite: fetch what the dns nodes hold and install it (the consumers told, the node files linked)
sub cmd_pull ($self, @args) {
    die "usage: hearth cert pull\n" if @args;
    die "certificates: pull is for scope suite (features.certificates.scope: suite)\n" unless $self->suite_scope;
    my @c = $self->suite->sync(pull_only => 1);
    my @e = @{ $self->suite->{errors} // [] };
    $self->say(@c ? @c : 'the bundles here are current (' . $self->status_text . ')');
    return @e ? 1 : 0;
}

# the bundles, one row each: from the realm's database where this node has it, else what is installed here
sub bundle_rows ($self) {
    my $suite = $self->suite;
    my %inst = map { $_->{name} => $_ } $suite->installed;
    my $st = eval { $suite->store };
    my (@rows, %seen);
    if ($st) {
        my %members;
        push @{ $members{ $_->{bundle} } }, $_ for $st->domains;
        for my $b ($st->bundles) {
            $seen{ $b->{name} } = 1;
            my @m = @{ $members{ $b->{name} } // [] };
            push @rows, { name => $b->{name}, kind => $b->{kind}, domains => [ map { $_->{domain} } grep { !$_->{dropped_at} } @m ], dropped => [ map { $_->{domain} } grep { $_->{dropped_at} } @m ],
                          set_aside => [ map { { domain => $_->{domain}, reason => $_->{set_aside_reason} } } grep { defined $_->{set_aside_reason} && !$_->{dropped_at} } @m ],
                          names => $b->{names}, not_after => $b->{not_after}, issued_by => $b->{issued_by}, issued_at => $b->{issued_at}, fingerprint => $b->{fingerprint},
                          claimed_by => $b->{renewing_by}, claimed_since => $b->{renewing_since}, last_error => $b->{last_error}, last_attempt => $b->{last_attempt},
                          installed => $inst{ $b->{name} } ? (($inst{ $b->{name} }{fingerprint} // '') eq ($b->{fingerprint} // '') ? 'current' : 'older') : 'no' };
        }
    }
    for my $n (grep { !$seen{$_} } sort keys %inst) {
        my $m = $inst{$n};
        push @rows, { name => $n, kind => $n eq 'suite' ? 'suite' : 'domains', domains => [], dropped => [], set_aside => [], names => $m->{names}, not_after => $m->{not_after}, issued_by => $m->{issued_by},
                      issued_at => $m->{issued_at}, fingerprint => $m->{fingerprint}, installed => 'current' };
    }
    return @rows;
}

sub cmd_bundles ($self, @args) {
    die "usage: hearth cert bundles [--json]\n" if grep { $_ ne '--json' } @args;
    die "certificates: bundles are for scope suite (features.certificates.scope: suite)\n" unless $self->suite_scope;
    my @rows = $self->bundle_rows;
    if ($self->opt('json') || grep { $_ eq '--json' } @args) { $self->json({ scope => 'suite', bundles => \@rows }); return 0 }
    unless (@rows) { $self->say('no bundle yet (a dns node orders them: hearth apply there, or hearth cert renew)'); return 0 }
    my $now = $self->now;
    $self->say(table([ 'BUNDLE', 'DOMAINS', 'NAMES', 'EXPIRES', 'BY', 'HERE' ],
        map { [ $_->{name}, (@{ $_->{domains} } || $_->{name} ne 'suite') ? scalar @{ $_->{domains} } : '-', scalar @{ $_->{names} },
                  defined $_->{not_after} ? sprintf('%s (%dd)', POSIX::strftime('%Y-%m-%d', gmtime $_->{not_after}), ($_->{not_after} - $now) / 86400) : 'not issued',
                  $_->{issued_by} // '-', $_->{installed} // 'no' ] } @rows));
    for my $r (@rows) {
        $self->say("  $r->{name}: " . join(' ', @{ $r->{domains} })) if @{ $r->{domains} };
        $self->say("  $r->{name}: set aside -- $_->{domain}: $_->{reason}") for @{ $r->{set_aside} };
        $self->say("  $r->{name}: leaving at the next renewal: " . join(' ', @{ $r->{dropped} })) if @{ $r->{dropped} };
        $self->say("  $r->{name}: the last order failed: $r->{last_error}") if $r->{last_error};
        $self->say("  $r->{name}: being ordered by $r->{claimed_by} since " . POSIX::strftime('%H:%M', gmtime $r->{claimed_since}) . ' UTC') if $r->{claimed_by};
    }
    return 0;
}

# ---- the admin page: facts, and the certificates.renew request (docs/fleet.md "Admin requests and facts") -----------

# does this node order the realm's bundles (scope suite, the dns feature here): the only place a renew request can run
sub orders_bundles ($self) { return ($self->suite_scope && $self->suite->issuer) ? 1 : 0 }

# what the page shows for this node: the certificates installed here (the bundles under scope suite, each with the bundle's
# name; the node's own one otherwise), and -- where this node orders -- the realm's bundles with their domains, who ordered
# each and when, whether it is installed here. Files on disk and the realm's database only; nothing is asked of any node.
sub admin_facts ($self) {
    my $now = $self->now;
    my $days = sub ($t) { return defined $t ? int(($t - $now) / 86400) : undef };
    my @certs;
    if ($self->suite_scope) {
        push @certs, { names => ($_->{names} // []), issuer => $_->{issuer}, not_after => $_->{not_after}, days_left => $days->($_->{not_after}), bundle => $_->{name} } for $self->suite->installed;
    }
    if (!@certs && $self->have_cert) {
        my $i = $self->cert_info($self->cert_file);
        push @certs, { names => $i->{names}, issuer => $i->{issuer}, not_after => $i->{not_after}, days_left => $days->($i->{not_after}), bundle => undef } if $i;
    }
    my %f = (manager => $self->manager, scope => ($self->suite_scope ? 'suite' : 'node'), certificates => \@certs,
             orders => ($self->orders_bundles ? JSON::PP::true : JSON::PP::false), staging => (($self->staging || $self->staging_in_place) ? JSON::PP::true : JSON::PP::false));
    if ($self->orders_bundles) {
        $f{bundles} = [ map { {
            name => $_->{name}, domains => $_->{domains}, not_after => $_->{not_after}, days_left => $days->($_->{not_after}), ordered_by => $_->{issued_by}, ordered_at => $_->{issued_at},
            installed_here => (($_->{installed} // 'no') ne 'no' ? JSON::PP::true : JSON::PP::false), current => (($_->{installed} // '') eq 'current' ? JSON::PP::true : JSON::PP::false),
            set_aside => $_->{set_aside}, last_error => $_->{last_error}, ordering_by => $_->{claimed_by},
        } } $self->bundle_rows ];
    }
    return \%f;
}
sub admin_requests ($self) { return ('certificates.renew' => { summary => "reissue one of the realm's certificate bundles now, due or not (what hearth cert renew --bundle <name> --force does on a dns node); without a bundle, every one that is due", code => 'request_renew' }) }
sub serves_requests ($self) { return $self->orders_bundles }
# the request's args: { bundle => 'suite' | 'domains-N' | undef (all), force => 1|0 }; the lines of the round, or a die with them
sub request_renew ($self, $args) {
    $args = {} unless ref $args eq 'HASH';
    die "certificates.renew: this node does not order the realm's bundles (" . ($self->suite_scope ? 'the dns feature is not enabled here' : 'scope is node: hearth cert renew --force on the node itself reissues its certificate') . ")\n" unless $self->orders_bundles;
    my $bundle = defined $args->{bundle} && length $args->{bundle} ? $args->{bundle} : undef;
    die "certificates.renew: no bundle '$bundle' (suite, domains-1, ...)\n" if defined $bundle && !$self->suite->bundle_names_ok($bundle);
    my @c = $self->suite->sync(force => bool($args->{force}), bundle => $bundle);
    my @e = @{ $self->suite->{errors} // [] };
    die join("\n", (map { "error: $_" } @e), @c) . "\n" if @e;
    return @c ? @c : ('the realm\'s bundles are current (' . $self->status_text . ')');
}

# the Let's Encrypt account, one per realm: /etc/letsencrypt/accounts as a tar, base64, on stdout -- or read from stdin
sub accounts_dir ($self) { return $self->le_dir . '/accounts' }
sub account_blob ($self) {
    return undef unless -d $self->accounts_dir;
    my ($rc, $out, $err) = $self->runner->('tar', '-C', $self->le_dir, '-cz', 'accounts');
    die "tar failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return MIME::Base64::encode_base64($out, '');
}
# the account ids in a directory tree (accounts/<server>/directory/<id>)
sub _account_ids ($dir) {
    my @id;
    for my $server (glob("$dir/*")) { push @id, map { s{^\Q$dir\E/}{}r } grep { -d } glob("$server/directory/*") }
    return join "\n", sort @id;
}
# a blob put in place: checked (only accounts/ paths, none outside); the account directory already here moved aside when it is
# another account; the lines of what changed
sub import_account ($self, $blob) {
    $blob =~ s/\s+//g;
    my $tar = MIME::Base64::decode_base64($blob);
    die "the account is not a tar archive (is it what hearth cert account export prints?)\n" unless length $tar;
    my ($rc, $list, $err) = $self->runner->('tar', '-tz', { stdin => $tar });
    die "the account is not a tar archive: " . errmsg($err || $list) . "\n" if $rc != 0;
    my @bad = grep { m{^/} || m{(?:^|/)\.\.(?:/|$)} || !m{^accounts(?:/|$)} } split /\n/, $list;
    die "the account archive holds paths outside accounts/ ($bad[0]): refused\n" if @bad;
    my $dir = $self->accounts_dir;
    make_path($self->le_dir) unless -d $self->le_dir;
    chmod 0755, $self->le_dir;
    my $tmp = File::Temp->newdir(DIR => $self->le_dir);
    ($rc, my $o2, $err) = $self->runner->('tar', '-xz', '-C', "$tmp", { stdin => $tar });
    die "tar failed: " . errmsg($err || $o2) . "\n" if $rc != 0;
    my $new = _account_ids("$tmp/accounts");
    die "the archive holds no account\n" unless length $new;
    return () if -d $dir && _account_ids($dir) eq $new;
    my @c;
    if (-d $dir) {
        my $stamp = POSIX::strftime('%Y%m%dT%H%M%S', localtime $self->now);
        rename $dir, "$dir.$stamp" or die "cannot move $dir aside: $!\n";
        push @c, "kept the previous Let's Encrypt account as $dir.$stamp";
    }
    rename "$tmp/accounts", $dir or die "cannot put the account in place: $!\n";
    push @c, "imported the Let's Encrypt account into $dir";
    return @c;
}
sub cmd_account ($self, @args) {
    my $what = shift @args // 'export';
    die "usage: hearth cert account [export|import]\n" if @args || $what !~ /^(export|import)$/;
    if ($what eq 'export') {
        my $b = $self->account_blob or die "no Let's Encrypt account on this node yet (" . $self->accounts_dir . "): a dns node makes one with its first order\n";
        $self->say($b);
        return 0;
    }
    my $in = do { local $/; my $h = $self->{cli}{in} // \*STDIN; <$h> } // '';
    my @c = $self->import_account($in);
    $self->say(@c ? @c : 'this node already has that account (nothing changed)');
    return 0;
}

sub ca_fingerprint ($self) {
    return undef unless -f $self->ca_cert;
    my ($rc, $out) = $self->runner->('openssl', 'x509', '-in', $self->ca_cert, '-noout', '-fingerprint', '-sha256');
    return $rc == 0 && $out =~ /Fingerprint=(\S+)/i ? $1 : undef;
}

# hearth cert ca            print the CA certificate (install it on your devices)
# hearth cert ca export     the CA's key and certificate as one PEM bundle on stdout -- for a pipe to
#                           another node's `hearth cert ca import`, so the whole fleet shares one CA
# hearth cert ca import     read such a bundle on stdin, install it as this node's CA (the old one is kept
#                           aside), reissue the node certificate with it, reload the services
sub cmd_ca ($self, @args) {
    my $what = shift @args // 'show';
    die "usage: hearth cert ca [export|import]\n" if @args || $what !~ /^(show|export|import)$/;
    die "the CA is only for manager internal (this node uses " . $self->manager . ")\n" unless $self->manager eq 'internal';
    if ($what eq 'show') {
        die 'no CA yet (hearth apply makes it): ' . $self->ca_cert . "\n" unless -f $self->ca_cert;
        print { $self->{cli}{out} } slurp($self->ca_cert);
        return 0;
    }
    $self->cli->need_root("cert ca $what");
    if ($what eq 'export') {
        die 'no CA yet (hearth apply makes it): ' . $self->ca_cert . "\n" unless -f $self->ca_cert && -f $self->ca_key;
        print { $self->{cli}{out} } slurp($self->ca_key) . slurp($self->ca_cert);
        return 0;
    }
    my $bundle = do { local $/; my $in = $self->{cli}{in} // \*STDIN; <$in> } // '';
    my ($key) = $bundle =~ /(-----BEGIN (?:EC |RSA )?PRIVATE KEY-----.*?-----END (?:EC |RSA )?PRIVATE KEY-----)/s
        or die "no private key in the input (expected what `hearth cert ca export` prints)\n";
    my ($crt) = $bundle =~ /(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)/s or die "no certificate in the input\n";
    my @c = $self->import_ca($key, $crt);
    $self->say(@c ? @c : 'this node already uses that CA (nothing changed)');
    return 0;
}

# install a CA (key + certificate PEM) as this node's: checked, the previous one kept aside,
# the node certificate reissued with it when the feature is enabled; returns what changed
sub import_ca ($self, $key, $crt) {
    s/\s+$// for $key, $crt;
    my $tmp = File::Temp->newdir;
    spew_atomic("$tmp/ca.key", "$key\n", 0600);
    spew_atomic("$tmp/ca.crt", "$crt\n", 0644);
    my $pub_key = $self->_openssl('pkey', '-in', "$tmp/ca.key", '-pubout');
    my $pub_crt = $self->_openssl('x509', '-in', "$tmp/ca.crt", '-pubkey', '-noout');
    die "the key does not belong to the certificate\n" unless $pub_key eq $pub_crt;
    die "the certificate is not a CA (no CA:TRUE)\n" unless $self->_openssl('x509', '-in', "$tmp/ca.crt", '-noout', '-ext', 'basicConstraints') =~ /CA:TRUE/;
    my ($subject) = $self->_openssl('x509', '-in', "$tmp/ca.crt", '-noout', '-subject') =~ /^subject=\s*(.*)$/m;
    my @c;
    my $dir = $self->ca_dir;
    make_path($dir) unless -d $dir;
    chmod 0755, $dir;
    return () if -f $self->ca_cert && -f $self->ca_key && slurp($self->ca_cert) eq "$crt\n" && slurp($self->ca_key) eq "$key\n";   # the same CA already
    if (-f $self->ca_cert && slurp($self->ca_cert) ne "$crt\n") {
        my $stamp = POSIX::strftime('%Y%m%dT%H%M%S', localtime $self->now);
        rename $self->ca_cert, "$dir/ca-$stamp.crt"; rename $self->ca_key, "$dir/ca-$stamp.key" if -f $self->ca_key;
        push @c, "kept the previous CA as $dir/ca-$stamp.crt and .key";
    }
    spew_atomic($self->ca_key, "$key\n", 0600);
    spew_atomic($self->ca_cert, "$crt\n", 0644);
    push @c, "imported the CA $subject (sha256 " . ($self->ca_fingerprint // '?') . ')';
    push @c, $self->issue_if_needed if !$self->cli || $self->cli->config->is_enabled($self->name);
    return @c;
}

sub cmd_deploy ($self, @args) {
    die "usage: hearth cert deploy\n" if @args;
    die "deploy is for manager letsencrypt (this node uses " . $self->manager . ")\n" unless $self->manager eq 'letsencrypt';
    my @c = $self->deploy_letsencrypt ? ('copied the Let\'s Encrypt certificate into ' . $self->tls_dir, $self->notify) : ('the certificate in place is already the current one');
    $self->say(@c);
    return 0;
}

1;
