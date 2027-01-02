package Hearth::Join;
use v5.36;
use POSIX qw(strftime);
use YAML::XS ();
use JSON::PP ();
use Hearth;
use File::Path qw(make_path);
use Hearth::Fleet::Sign ();
use Hearth::Theme ();
use MIME::Base64 qw(encode_base64 decode_base64);
use File::Basename qw(dirname);
use Hearth::Util qw(read_secret write_secret slurp spew_atomic errmsg run_cmd);

# Joining a node to the realm:
#
#   ssh node-a 'sudo hearth export' | ssh node-b 'sudo hearth import'
#
# `hearth export` on a node that has the realm's identity prints a YAML bundle:
# base_domain, how to reach the database (the exporter's own listen address, never
# 127.0.0.1), the realm's role passwords, the Hearth CA, the DKIM keys (every mail
# node of a domain must sign with the same ones) and which selector signs, the fleet
# block (nodes, edges, metrics, the masters the exporting node answers to), the
# exporting node's own master key line with its address (fleet.master), and the
# realm's look: every file under /etc/hearth/theme (the skin, docs/theme.md, and the
# landing page's files under landing/, docs/web.md) and the theme: block, and the registrar accounts
# (features.registrar.providers with each account's API key, and the domain pins: every member of a domains pool must
# be able to make the registrar's reads and writes once it holds the vip, docs/domains.md). `hearth import` on another node reads it on stdin and writes the
# config drop-ins, secrets, keys and skin files, imports the CA (reissuing its
# certificate when the certificates feature is on), and allows the masters -- the
# exporter first of all, so a node trusts its master from the moment it joins
# (docs/fleet.md) -- after which `hearth enable identity login mail fleet ...` there
# joins the same accounts, mail, CA, fleet and look. Idempotent: a second import
# changes nothing; import adds and replaces, it never removes a file or a setting.
#
# The bundle carries secrets: pipe it, never keep it.

use constant SECRETS => [qw(db.password db.superuser.password db.replication.password mail.password dns.password webmail.password webmail.des_key webmail.oauth_secret badips.password login.secret ai.anthropic.key ai.token drive.key stripe.key stripe-webhook.secret)];   # webmail.oauth_secret: one Roundcube client for the realm -- a second webmail node with a secret of its own re-registers the client and breaks the first

sub new ($class, %o) { return bless { cli => $o{cli}, runner => $o{runner}, move => $o{move} }, $class }
sub cli ($self) { $self->{cli} }
sub runner ($self) { return $self->{runner} // \&run_cmd }
sub secrets_dir { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub dkim_dir    { return $ENV{HEARTH_DKIM_DIR} // '/etc/hearth/dkim' }
use constant DKIM_KEYS => [qw(dkim_selector dkim_next dkim_retiring)];   # the mail feature's rotation state travels with the keys

# every key pair on disk: { zone => { selector => { private, public } } }
sub dkim_keys {
    my $dir = dkim_dir();
    my %k;
    opendir my $dh, $dir or return \%k;
    for my $zone (sort grep { !/^\./ && -d "$dir/$_" } readdir $dh) {
        opendir my $zh, "$dir/$zone" or next;
        for my $f (sort grep { /^[a-z0-9][a-z0-9-]*\.private$/ } readdir $zh) {
            my $sel = $f =~ s/\.private$//r;
            next unless -f "$dir/$zone/$sel.public";
            $k{$zone}{$sel} = { private => slurp("$dir/$zone/$f"), public => slurp("$dir/$zone/$sel.public") };
        }
        closedir $zh;
    }
    closedir $dh;
    return \%k;
}

# the look: every file under /etc/hearth/theme, as a joining node needs it -- the skin (one that joined without
# it shows the stock NEED LOGO placeholder) and the landing page's files under landing/ (Hearth::Web serves the
# same page on every web node); { 'default/logo.svg' => bytes, 'landing/index.html' => bytes, ... }. Names
# starting with a dot and anything that is not a regular file are left out -- Hearth::Theme does not read them either.
sub theme_dir { return Hearth::Theme::etc_dir() }
use constant THEME_MAX => 8 * 1024 * 1024;   # a skin bigger than this is a package, a landing that size a static site of its own, not a bundle
sub theme_files {
    my $dir = theme_dir();
    my %f;
    return \%f unless -d $dir;
    my @todo = ('');
    while (defined(my $rel = shift @todo)) {
        my $p = length $rel ? "$dir/$rel" : $dir;
        opendir(my $dh, $p) or next;
        for my $e (sort grep { !/^\./ } readdir $dh) {
            my $r = length $rel ? "$rel/$e" : $e;
            if (-d "$p/$e") { push @todo, $r } elsif (-f _) { $f{$r} = slurp("$p/$e") }
        }
        closedir $dh;
    }
    return \%f;
}
# text travels as text in the bundle (UTF-8, no control characters but tab and newlines: svg, css, js,
# templates), anything else -- a png, say -- as base64
sub _is_text ($bytes) { return 0 if $bytes =~ /[^\t\n\r\x20-\x7e\x80-\xff]/; my $c = $bytes; return utf8::decode($c) ? 1 : 0 }
# a path in the bundle this node will write under its theme directory: relative, plain names, no dot segments
sub _theme_path_ok ($rel) { return defined $rel && $rel =~ m{^[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9][A-Za-z0-9_.-]*)*$} ? 1 : 0 }

sub bundle ($self) {
    my $cli = $self->cli;
    my $cfg = $cli->config->load;
    my $db = $cfg->{database};
    die "export: no database: block here -- this node neither runs the realm's database (hearth enable db) nor points at one\n" unless ref $db eq 'HASH' && %$db;
    my %out = (hearth_export => 1, base_domain => $cfg->{base_domain});
    my $host = $db->{host} // '127.0.0.1';
    if ($host =~ /^(127\.|localhost$|::1$)/) {
        my $f = $cfg->{features}{db};
        my $l = ref $f eq 'HASH' ? $f->{listen} : undef;
        my ($addr) = ref $l eq 'ARRAY' ? @$l : defined $l ? ($l) : ();
        die "export: the database listens on localhost only. Set features.db.listen (an address the other nodes reach) and features.db.allow, run sudo hearth apply, then export again.\n" unless defined $addr;
        $host = $addr;
    }
    $out{database} = { host => $host, port => $db->{port} // 5432, name => $db->{name} // 'hearth', user => $db->{user} // 'hearth' };
    my %s;
    for my $name (@{ +SECRETS }) { my $p = secrets_dir() . "/$name"; $s{$name} = read_secret($p) if -f $p }
    $out{secrets} = \%s;
    my $ca = eval { $cli->module('certificates') };
    $out{ca} = { key => slurp($ca->ca_key), cert => slurp($ca->ca_cert) } if $ca && $ca->manager eq 'internal' && -f $ca->ca_key && -f $ca->ca_cert;
    # scope suite: the Let's Encrypt account is the realm's, one for every dns node that orders (docs/certificates.md); an issuer carries it, as a tar in base64
    if ($ca && $ca->can('suite_scope') && $ca->suite_scope && $ca->suite->issuer) { my $acme = eval { $ca->account_blob }; $out{acme_account} = $acme if defined $acme }
    my %fleet = ref $cfg->{fleet} eq 'HASH' ? %{ $cfg->{fleet} } : ();
    delete @fleet{qw(user ssh master)};                   # fleet.user/fleet.ssh: the ssh days, nothing reads them
    require Hearth::Fleet;
    my $fl = Hearth::Fleet->new(cli => $cli);
    if (-f $fl->master_key_file) {                       # this node asks the others: the joining node allows it at once
        my $from = $fl->own_address;
        my $line = eval { Hearth::Fleet::Sign::public_line($fl->master_key_file, $fl->label) };
        $fleet{master} = { key => $line, from => [$from] } if defined $line && defined $from;
    }
    $out{fleet} = \%fleet if %fleet;
    my $dkim = dkim_keys();
    if (%$dkim) {
        $out{dkim} = $dkim;
        my $m = ref $cfg->{features}{mail} eq 'HASH' ? $cfg->{features}{mail} : {};
        my %mail = map { $_ => $m->{$_} } grep { defined $m->{$_} } @{ +DKIM_KEYS };
        $out{mail} = \%mail if %mail;
    }
    my $theme = theme_files();                           # the look is the realm's: the skin, the landing page and the theme: block travel
    if (%$theme) {
        my $total = 0; $total += length $theme->{$_} for keys %$theme;
        die sprintf("export: the files under %s (the skin and the landing page) are %.1f MB; the bundle carries up to %d MB -- a skin that size is shipped as a package (/usr/share/hearth/theme/<name>, docs/theme.md), a landing page that size is a static site of its own (features.web.sites, docs/web.md)\n", theme_dir(), $total / 1048576, THEME_MAX / 1048576) if $total > THEME_MAX;
        $out{theme_files} = { map { my $b = $theme->{$_}; $_ => (_is_text($b) ? do { utf8::decode($b); +{ text => $b } } : { base64 => encode_base64($b, '') }) } sort keys %$theme };
    }
    $out{theme} = $cfg->{theme} if ref $cfg->{theme} eq 'HASH' && %{ $cfg->{theme} };
    $out{realm_name} = $cfg->{realm_name} if defined $cfg->{realm_name} && !ref $cfg->{realm_name} && length $cfg->{realm_name};     # what the realm calls itself: the realm's, like the look (docs/vault.md)
    my $reg = registrar_bundle($cfg);
    $out{registrar} = $reg if $reg;
    my $host_name = eval { $cli->node->hostname } // 'this node';
    local $YAML::XS::Boolean = 'JSON::PP';
    return "# hearth export -- the realm's identity for another node; `sudo hearth import` reads it on stdin.\n"
         . "# CONTAINS SECRETS: pipe it, do not keep it. hearthd $Hearth::VERSION, " . strftime('%Y-%m-%d %H:%M', localtime) . " on $host_name.\n"
         . YAML::XS::Dump(\%out);
}

# the registrar accounts of this node, for the bundle: { providers => { name => its settings with no key file },
# keys => { name => the API key }, domains => { domain => name }, enabled } -- undef when there is none. A key file that
# cannot be read here leaves the account out (a member without its key could not use it anyway).
sub registrar_bundle ($cfg) {
    my $f = ref $cfg->{features} eq 'HASH' && ref $cfg->{features}{registrar} eq 'HASH' ? $cfg->{features}{registrar} : {};
    my $p = ref $f->{providers} eq 'HASH' ? $f->{providers} : {};
    my (%prov, %keys);
    for my $name (sort grep { /^[a-z][a-z0-9-]*$/ && ref $p->{$_} eq 'HASH' } keys %$p) {
        my %c = %{ $p->{$name} };
        my $kf = delete $c{api_key_file};
        if (defined $kf && length $kf) {
            next unless -f $kf;
            my $k = eval { read_secret($kf) };
            next unless defined $k && length $k;
            $keys{$name} = $k;
        }
        $prov{$name} = \%c;
    }
    return undef unless %prov;
    my %d = ref $f->{domains} eq 'HASH' ? %{ $f->{domains} } : ();
    delete $d{$_} for grep { !$prov{ $d{$_} // '' } } keys %d;
    return { providers => \%prov, keys => \%keys, (%d ? (domains => \%d) : ()), enabled => (Hearth::Util::bool($f->{enabled}) ? 1 : 0) };
}

# the login daemon reads login.secret as hearth-login (group hearth) at its start: readable by the group where the
# group exists (a daemon feature set it up), and a daemon that is running restarts so it signs with the shared one now
sub _login_secret_in_use ($self, $replaced) {
    my @c;
    my $p = secrets_dir() . '/login.secret';
    if (defined(my $gid = (getgrnam('hearth'))[2])) { chown 0, $gid, $p; chmod 0640, $p }
    return @c unless $replaced;
    my ($rc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', 'hearth-login.service');
    if ($rc == 0) { $self->runner->('systemctl', '--no-ask-password', 'restart', '--', 'hearth-login.service'); push @c, 'restarted hearth-login (it signs with the shared secret now)' }
    return @c;
}

sub import_bundle ($self, $text) {
    my $cli = $self->cli;
    my $b = eval { YAML::XS::Load($text // '') };
    die "import: not a hearth export bundle" . (ref $b eq 'HASH' ? " (no hearth_export marker)\n" : $@ ? ' (' . errmsg($@) . ")\n" : "\n") unless ref $b eq 'HASH' && ($b->{hearth_export} // 0) == 1;
    die "import: the bundle has no base_domain\n" unless defined $b->{base_domain} && length $b->{base_domain};
    die "import: the bundle has no database block\n" unless ref $b->{database} eq 'HASH' && defined $b->{database}{host};
    my @changed;
    my $cfg = $cli->config->load;
    if (($cfg->{base_domain} // '') ne $b->{base_domain}) {
        # a node with features running under another base_domain is in service in another realm: moving it is a
        # deliberate act (--move), not a side effect of a bundle meant for a fresh node (the edge of one realm
        # once took the bundle of the other and asked for a certificate under the wrong names)
        my @on = eval { $cli->config->enabled_features };
        die "import: this node serves $cfg->{base_domain} (" . scalar(@on) . ' feature' . (@on == 1 ? '' : 's') . " enabled) and the bundle is $b->{base_domain}'s -- `hearth import --move` takes the node into that realm\n"
            if @on && !$self->{move} && length($cfg->{base_domain} // '');
        $cli->config->update_dropin('suite', sub ($doc) { delete $doc->{realm}; $doc->{base_domain} = $b->{base_domain} }, "# The realm this node belongs to (hearth import).\n");
        push @changed, "base_domain $b->{base_domain}";
    }
    my $want = { host => $b->{database}{host}, port => $b->{database}{port} // 5432, name => $b->{database}{name} // 'hearth', user => $b->{database}{user} // 'hearth',
                 password_file => secrets_dir() . '/db.password' };
    my $have = $cfg->{database};
    unless (ref $have eq 'HASH' && !grep { ($have->{$_} // '') ne $want->{$_} } keys %$want) {
        $cli->config->update_dropin('database', sub ($doc) { $doc->{database} = $want }, "# The realm's database connection (hearth import: the exporting node's cluster).\n");
        push @changed, "database $want->{host}:$want->{port}/$want->{name} as $want->{user}";
    }
    my $s = ref $b->{secrets} eq 'HASH' ? $b->{secrets} : {};
    for my $name (sort keys %$s) {
        next unless grep { $_ eq $name } @{ +SECRETS };
        my $p = secrets_dir() . "/$name";
        my $cur = -f $p ? read_secret($p) : undef;
        next if defined $cur && $cur eq $s->{$name};
        write_secret($p, $s->{$name});
        push @changed, (defined $cur ? 'replaced' : 'wrote') . " $p";
        push @changed, $self->_login_secret_in_use(defined $cur) if $name eq 'login.secret';
        if ($name eq 'ai.token' || $name eq 'stripe.key' || $name eq 'stripe-webhook.secret') {       # read as the daemons' own users, in group hearth (the AI's callers; the API daemon for billing)
            my $gid = (getgrnam('hearth'))[2];
            if (defined $gid) { chown 0, $gid, $p; chmod 0640, $p }
        }
        if ($name eq 'drive.key') {      # the drive and webdav daemons read it as hearth-drive (the drive feature's apply sets the same)
            my $gid = (getgrnam('hearth-drive'))[2];
            if (defined $gid) { chown 0, $gid, $p; chmod 0640, $p }
        }
    }
    if (ref $b->{ca} eq 'HASH' && $b->{ca}{key} && $b->{ca}{cert}) {
        my $ca = $cli->module('certificates');
        push @changed, $ca->import_ca($b->{ca}{key}, $b->{ca}{cert});
    }
    if (defined $b->{acme_account} && !ref $b->{acme_account} && length $b->{acme_account}) {      # the realm's one Let's Encrypt account, for a dns node that will order
        push @changed, $cli->module('certificates')->import_account($b->{acme_account});
    }
    if (ref $b->{dkim} eq 'HASH') {                      # the mail nodes of a domain sign with the same keys
        my $dir = dkim_dir();
        my $gid = (getgrnam('opendkim'))[2];
        for my $zone (sort keys %{ $b->{dkim} }) {
            next unless $zone =~ /^[a-z0-9.-]+$/ && ref $b->{dkim}{$zone} eq 'HASH';
            for my $sel (sort keys %{ $b->{dkim}{$zone} }) {
                my $k = $b->{dkim}{$zone}{$sel};
                next unless $sel =~ /^[a-z0-9][a-z0-9-]*$/ && ref $k eq 'HASH' && $k->{private} && $k->{public};
                my $priv = "$dir/$zone/$sel.private";
                next if -f $priv && slurp($priv) eq $k->{private} && -f "$dir/$zone/$sel.public" && slurp("$dir/$zone/$sel.public") eq $k->{public};
                my $had = -f $priv;
                make_path("$dir/$zone");
                spew_atomic($priv, $k->{private}, 0640);
                spew_atomic("$dir/$zone/$sel.public", $k->{public}, 0644);
                chown 0, $gid, $priv if defined $gid && $> == 0;
                push @changed, ($had ? 'replaced' : 'wrote') . " DKIM key $sel for $zone";
            }
        }
        if (ref $b->{mail} eq 'HASH') {                   # and the same one signs
            my $m = ref $cfg->{features}{mail} eq 'HASH' ? $cfg->{features}{mail} : {};
            my @diff = grep { defined $b->{mail}{$_} ? !defined $m->{$_} || YAML::XS::Dump($m->{$_}) ne YAML::XS::Dump($b->{mail}{$_}) : defined $m->{$_} } @{ +DKIM_KEYS };
            if (@diff) {
                $cli->config->update_feature('mail', sub ($f) { for (@{ +DKIM_KEYS }) { if (defined $b->{mail}{$_}) { $f->{$_} = $b->{mail}{$_} } else { delete $f->{$_} } } });
                push @changed, 'mail signs with DKIM selector ' . ($b->{mail}{dkim_selector} // 'hearth1') . (defined $b->{mail}{dkim_next} ? " (next: $b->{mail}{dkim_next})" : '')
                             . ($m->{enabled} ? '' : ' once enabled here (features.mail is written, mail stays off)');
            }
        }
    }
    if (ref $b->{fleet} eq 'HASH') {
        my %f = %{ $b->{fleet} };
        my ($masters, $master) = (delete $f{masters}, delete $f{master});
        delete @f{qw(user ssh)};
        # the shared part (nodes, edges, dns, metrics, ai: the fleet plane): written when this node has none of it yet -- into
        # its own drop-in, fleet-plane.yml, never fleet.yml: that file is the fleet FEATURE's (features.fleet.enabled, what
        # `hearth fleet allow` writes), and a plane written there outranked the operator's fleet-plane.yml by sort order
        my $have = ref $cfg->{fleet} eq 'HASH' ? $cfg->{fleet} : {};
        if (%f && !grep { $_ ne 'masters' } keys %$have) {
            $cli->config->update_dropin('fleet-plane', sub ($doc) { $doc->{fleet} = \%f }, "# The fleet plane (hearth import): the nodes a master asks, the edges, the dns and metrics nodes.\n# hearth fleet status|doctor, the monitor, the edge, the metrics server read it. NOT fleet.yml (the feature's drop-in).\n");
            push @changed, 'fleet: ' . join(' ', @{ $f{nodes} // [] });
        }
        # the trust: the exporting node itself (the master this node joins under), then every master it answers to
        require Hearth::Fleet;
        my $fl = Hearth::Fleet->new(cli => $cli);
        for my $m ((ref $master eq 'HASH' ? $master : ()), (ref $masters eq 'ARRAY' ? grep { ref $_ eq 'HASH' } @$masters : ())) {
            my $p = Hearth::Fleet::Sign::parse_line($m->{key}) or next;
            my @from = ref $m->{from} eq 'ARRAY' ? @{ $m->{from} } : defined $m->{from} && length $m->{from} ? ($m->{from}) : ();
            next unless @from && !grep { !/^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/ } @from;
            next if $fl->allows($m->{key}, \@from);
            push @changed, $fl->allow_master($m->{key} =~ s/^\s+|\s+$//gr, \@from);
        }
    }
    push @changed, $self->_import_registrar($b->{registrar}) if ref $b->{registrar} eq 'HASH';
    if (ref $b->{theme_files} eq 'HASH') {              # the skin: the same files on every node that serves pages (docs/theme.md)
        my $dir = theme_dir();
        for my $rel (sort keys %{ $b->{theme_files} }) {
            next unless _theme_path_ok($rel);
            my $f = $b->{theme_files}{$rel};
            next unless ref $f eq 'HASH';
            my $bytes;
            if    (defined $f->{text})   { $bytes = $f->{text}; utf8::encode($bytes) if utf8::is_utf8($bytes) }
            elsif (defined $f->{base64}) { $bytes = decode_base64($f->{base64}) }
            else { next }
            my $p = "$dir/$rel";
            my $had = -f $p;
            next if $had && slurp($p) eq $bytes;
            chmod 0755, make_path(dirname($p));                # the directories it makes, 0755 whatever the umask
            spew_atomic($p, $bytes, 0644);
            push @changed, ($had ? 'replaced' : 'wrote') . " $p";
        }
    }
    # the theme: block (skin, product, footer, sites) is the realm's; written where this node has none of its own
    if (ref $b->{theme} eq 'HASH' && %{ $b->{theme} } && !(ref $cfg->{theme} eq 'HASH' && %{ $cfg->{theme} })) {
        my $path = $cli->config->update_dropin('theme', sub ($doc) { $doc->{theme} = $b->{theme} }, "# The realm's look (hearth import): theme.skin, product, footer, sites -- docs/theme.md.\n");
        push @changed, 'theme: ' . join(', ', sort keys %{ $b->{theme} }) . " written to $path";
    }
    # realm_name: the realm's too; written where this node has none of its own
    if (defined $b->{realm_name} && !ref $b->{realm_name} && length $b->{realm_name} && !(defined $cfg->{realm_name} && length $cfg->{realm_name})) {
        my $name = $b->{realm_name};
        my $path = $cli->config->update_dropin('realm-name', sub ($doc) { $doc->{realm_name} = $name }, "# What the realm calls itself to people (hearth import): realm_name -- docs/vault.md.\n");
        push @changed, "realm_name: $name written to $path";
    }
    return @changed;
}

# the registrar accounts: each key into its own root-only file (secrets/registrar-<name>.key), the settings into
# features.registrar.providers pointing at it, the pins merged; an account this node has already keeps its own key file
# path. Adds and replaces, never removes; turns the registrar feature on only when the exporting node had it on.
sub _import_registrar ($self, $r) {
    my $cli = $self->cli;
    my $prov = ref $r->{providers} eq 'HASH' ? $r->{providers} : {};
    my $keys = ref $r->{keys} eq 'HASH' ? $r->{keys} : {};
    my $cur = do { my $f = $cli->config->load->{features}; ref $f eq 'HASH' && ref $f->{registrar} eq 'HASH' ? $f->{registrar} : {} };
    my $have = ref $cur->{providers} eq 'HASH' ? $cur->{providers} : {};
    my (@changed, %want);
    for my $name (sort grep { /^[a-z][a-z0-9-]*$/ && ref $prov->{$_} eq 'HASH' } keys %$prov) {
        my %c = %{ $prov->{$name} };
        delete $c{api_key_file};
        if (defined $keys->{$name} && !ref $keys->{$name} && length $keys->{$name}) {
            my $kf = (ref $have->{$name} eq 'HASH' && defined $have->{$name}{api_key_file}) ? $have->{$name}{api_key_file} : secrets_dir() . "/registrar-$name.key";
            my $old = -f $kf ? eval { read_secret($kf) } : undef;
            unless (defined $old && $old eq $keys->{$name}) { write_secret($kf, $keys->{$name}); push @changed, (defined $old ? 'replaced' : 'wrote') . " $kf" }
            $c{api_key_file} = $kf;
        }
        my %was = ref $have->{$name} eq 'HASH' ? %{ $have->{$name} } : ();
        my $flat = sub ($h) { return join "\n", map { my $v = $h->{$_}; "$_=" . ((JSON::PP::is_bool($v) || ref($v) =~ /Boolean/) ? ($v ? 1 : 0) : ref $v ? JSON::PP->new->canonical->encode($v) : $v // '') } sort keys %$h };      # true and 1 alike
        $want{$name} = \%c unless $flat->(\%was) eq $flat->(\%c);
    }
    my $pins = ref $r->{domains} eq 'HASH' ? $r->{domains} : {};
    my $hpins = ref $cur->{domains} eq 'HASH' ? $cur->{domains} : {};
    my %pin = map { $_ => $pins->{$_} } grep { !ref $pins->{$_} && ($hpins->{$_} // '') ne $pins->{$_} } keys %$pins;
    my $on = $r->{enabled} && !Hearth::Util::bool($cur->{enabled});
    return @changed unless %want || %pin || $on;
    $cli->config->update_feature('registrar', sub ($f) {
        $f->{providers} = {} unless ref $f->{providers} eq 'HASH';
        $f->{providers}{$_} = $want{$_} for keys %want;
        if (%pin) { $f->{domains} = {} unless ref $f->{domains} eq 'HASH'; $f->{domains}{$_} = $pin{$_} for keys %pin }
        $f->{enabled} = JSON::PP::true if $on;
    });
    push @changed, 'registrar account' . (keys %want == 1 ? ' ' : 's ') . join(', ', sort keys %want) if %want;
    push @changed, 'registrar pins: ' . join(', ', map { "$_ -> $pin{$_}" } sort keys %pin) if %pin;
    push @changed, 'registrar turned on (as on the exporting node)' if $on;
    return @changed;
}

1;
