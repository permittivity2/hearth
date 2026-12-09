package Hearth::Webmail;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use Hearth::Util qw(run_cmd slurp spew_atomic read_secret write_secret errmsg bool);
use Hearth::DB::Client;

# Feature module `webmail`: Roundcube behind nginx at webmail.<base_domain>,
# talking to this machine's Dovecot and Postfix (the mail feature). Users sign
# in with their account (the address, or just the user part). Roundcube keeps
# its own database (role and database `roundcube`, schema from the
# distribution's dbconfig data) -- hearth provisions it instead of debconf.
# PHP runs in php-fpm; its unit name carries the PHP version, so this module
# tells hearth which unit to gate (units()).
#
#   features:
#     webmail:
#       enabled: true
#       host: webmail              # under base_domain
#       title: Mail                # shown in the browser

sub secrets_dir ($self) { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub password_file ($self) { return $self->secrets_dir . '/webmail.password' }
sub des_key_file ($self) { return $self->secrets_dir . '/webmail.des_key' }
sub roundcube_dir ($self) { return $self->{roundcube_dir} // $ENV{HEARTH_ROUNDCUBE_DIR} // '/etc/roundcube' }
sub public_html { return '/var/lib/roundcube/public_html' }
sub bootstrap_php ($self) { return $self->{bootstrap_php} // $ENV{HEARTH_ROUNDCUBE_BOOTSTRAP} // '/usr/share/roundcube/program/lib/Roundcube/bootstrap.php' }

# Roundcube 1.6 declares array_first(), which PHP 8.5 has built in: every page
# dies with "Cannot redeclare function array_first()". Guard the declaration
# (idempotent; a package upgrade may undo it, the next apply redoes it).
sub php85_workaround ($self) {
    my $v = $self->php_version // return ();
    return () unless $v >= 8.5;
    my $f = $self->bootstrap_php;
    return () unless -f $f;
    my $src = slurp($f);
    return () if $src !~ /^function array_first\(/m || $src =~ /function_exists\('array_first'\)/;
    my $n = ($src =~ s/^(function array_first\(\$array\)\n\{\n(?:(?!\}\n).*\n)*\}\n)/if (!function_exists('array_first')) {   \/\/ hearth: PHP $v has array_first built in\n$1}\n/m);
    return () unless $n;
    spew_atomic($f, $src, 0644) unless $self->dry_run;
    return ("worked around Roundcube's array_first() clashing with PHP $v ($f)");
}
sub var_dir ($self) { return $self->{var_dir} // $ENV{HEARTH_ROUNDCUBE_VAR} // '/var' }   # tests point this elsewhere
sub log_dir ($self) { return $self->var_dir . '/log/roundcube' }
sub temp_dir ($self) { return $self->var_dir . '/lib/roundcube/temp' }
sub schema_sql ($self) { return $self->{schema_sql} // $ENV{HEARTH_ROUNDCUBE_SCHEMA} // '/usr/share/dbconfig-common/data/roundcube/install/pgsql' }
sub runner ($self) { return $self->{runner} // \&run_cmd }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner db roundcube_dir schema_sql php_version) }

sub verbs ($self) {
    return (
        { name => 'status', summary => 'is the webmail answering behind nginx, which PHP, which Roundcube', code => 'cmd_status', root => 1 },
        { name => 'url', summary => 'where to open it', code => 'cmd_url' },
    );
}

sub base_domain ($self) { return lc $self->config->load->{base_domain} }
sub host ($self) { my $h = lc($self->fcfg->{host} // 'webmail'); return $h =~ /\./ ? $h : "$h." . $self->base_domain }
sub title ($self) { return $self->fcfg->{title} // 'Mail' }

# the PHP version the distribution's php-fpm metapackage means (known before it is installed)
sub php_version ($self) {
    return $self->{php_version} //= do {
        my ($rc, $out) = $self->runner->('apt-cache', 'depends', 'php-fpm');
        my ($v) = $rc == 0 && $out =~ /Depends:\s+php(\d+\.\d+)-fpm/ ? $1 : ();
        if (!$v) { my @u = glob('/usr/lib/systemd/system/php*-fpm.service'); ($v) = $u[0] =~ /php(\d+\.\d+)-fpm/ if @u }
        $v;
    };
}
sub units ($self) { my $v = $self->php_version; return $v ? ("php$v-fpm.service") : () }
sub php_socket ($self) { my $v = $self->php_version // '?'; return "/run/php/php$v-fpm.sock" }

sub http_sites ($self) {
    return ({ name => 'webmail', host => $self->host, root => public_html(), php => $self->php_socket, auth => 0 });
}

sub check ($self) {
    my (@problems, @notes);
    push @problems, "host '" . $self->host . "' is not a host name" unless $self->host =~ /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;
    push @notes, 'no php-fpm found yet (installed on enable)' unless $self->php_version;
    my $cfg = eval { $self->config->load };
    push @notes, 'webmail needs the database (hearth enable db)' unless $cfg && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    # php-fpm running but Roundcube not answering is a problem a unit check misses
    if (my ($u) = $self->units) {
        my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', $u);
        if ($arc == 0) { my $h = $self->health; push @problems, "$u is running but webmail does not answer: $h->{error}" unless $h->{up} }
    }
    return { problems => \@problems, notes => \@notes };
}

# Roundcube's packages ask debconf about a database and web servers: answer
# before they are installed, so nothing is configured behind hearth's back.
sub pre_install ($self, @packages) {
    return () unless grep { /^roundcube/ } @packages;
    my $seed = join '', map { "$_\n" } (
        'roundcube-core roundcube/dbconfig-install boolean false',
        'roundcube-core roundcube/reconfigure-webserver multiselect',
        'roundcube-core roundcube/restart-webserver boolean false',
    );
    my ($rc, $out, $err) = $self->runner->('debconf-set-selections', { stdin => $seed });
    die "debconf-set-selections failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return ("told debconf: no dbconfig, no web server for roundcube (hearth configures it)");
}

sub roundcube_conf ($self, $pw, $des) {
    my $s = Hearth::DB::Client::settings($self->config->load);
    my $bd = $self->base_domain;
    my $title = $self->title =~ s/'/\\'/gr;
    return <<"EOT";
<?php
// Managed by hearth (webmail feature) -- do not edit; change features.webmail and run `hearth apply`.
\$config = [];
\$config['db_dsnw'] = 'pgsql://roundcube:$pw\@$s->{host}:$s->{port}/roundcube';
\$config['imap_host'] = 'tls://localhost:143';
\$config['imap_conn_options'] = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true]];
\$config['smtp_host'] = 'tls://localhost:587';
\$config['smtp_user'] = '%u';
\$config['smtp_pass'] = '%p';
\$config['smtp_conn_options'] = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true]];
\$config['username_domain'] = '$bd';
\$config['mail_domain'] = '$bd';
\$config['product_name'] = '$title';
\$config['des_key'] = '$des';
\$config['plugins'] = ['archive', 'zipdownload'];
\$config['skin'] = 'elastic';
\$config['log_dir'] = '@{[ $self->log_dir ]}/';
\$config['temp_dir'] = '@{[ $self->temp_dir ]}/';
\$config['enable_installer'] = false;
\$config['support_url'] = '';
\$config['session_lifetime'] = 60;
\$config['language'] = 'en_US';
EOT
}

# ---- forget: hearth's config.inc.php goes; the roundcube database and the secrets stay -----------

sub forget ($self) {
    my @changed;
    my $conf = $self->roundcube_dir . '/config.inc.php';
    if (-f $conf && slurp($conf) =~ m{^// Managed by hearth \(webmail feature\)}m) {
        unlink $conf unless $self->dry_run;
        push @changed, "removed $conf";
    }
    return @changed;
}

sub data ($self) {
    my @d;
    push @d, { what => "the roundcube role's password", path => $self->password_file } if -f $self->password_file;
    push @d, { what => "Roundcube's session key", path => $self->des_key_file } if -f $self->des_key_file;
    push @d, { what => 'the roundcube database (address books, settings) and the roundcube role', db => 1 };
    return @d;
}

sub prepare ($self) {
    my @changed;
    my $cfg = $self->config->load;
    die "webmail: no database configured yet (hearth enable db)\n" unless ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    my ($pwf, $desf) = ($self->password_file, $self->des_key_file);
    my ($pw, $new_pw);
    if (-f $pwf) { $pw = read_secret($pwf) } else { $pw = _random(32); write_secret($pwf, $pw) unless $self->dry_run; push @changed, "wrote $pwf"; $new_pw = 1 }
    my $des;
    if (-f $desf) { $des = read_secret($desf) } else { $des = _random(24); write_secret($desf, $des) unless $self->dry_run; push @changed, "wrote $desf (session key)" }
    my $db = $self->{db} // $self->cli->module('db');
    if (defined $db->local_port) {
        if (!$db->role_exists('roundcube')) { $db->superuser_sql("CREATE ROLE roundcube LOGIN PASSWORD '$pw';\n") unless $self->dry_run; push @changed, 'created database role roundcube' }
        elsif ($new_pw) { $db->superuser_sql("ALTER ROLE roundcube WITH LOGIN PASSWORD '$pw';\n") unless $self->dry_run; push @changed, 'set the roundcube role password' }
        my $has_db = ($db->superuser_value("SELECT count(*) FROM pg_database WHERE datname = 'roundcube'") // 0) + 0;
        unless ($has_db) {
            $db->superuser_sql("CREATE DATABASE roundcube OWNER roundcube TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8';\n") unless $self->dry_run;
            push @changed, 'created database roundcube';
        }
        my $has_schema = ($db->superuser_value("SELECT count(*) FROM information_schema.tables WHERE table_name = 'users' AND table_schema = 'public'", 'roundcube') // 0) + 0;
        unless ($has_schema) {
            my $file = $self->schema_sql;
            die "webmail: the Roundcube schema file $file is missing (is roundcube-core installed?)\n" unless -f $file;
            $db->superuser_sql("SET ROLE roundcube;\n" . slurp($file), 'roundcube') unless $self->dry_run;
            push @changed, "loaded the Roundcube schema into database roundcube";
        }
    }
    else { push @changed, 'remote database: the roundcube role, database and schema must exist already' }
    my $conf = $self->roundcube_dir . '/config.inc.php';
    my $text = $self->roundcube_conf($pw, $des);
    if (!-f $conf || slurp($conf) ne $text) {
        unless ($self->dry_run) {
            make_path($self->roundcube_dir);
            spew_atomic($conf, $text, 0640);
            my $gid = (getgrnam('www-data'))[2];
            chown 0, $gid, $conf if defined $gid && $> == 0;
        }
        push @changed, "wrote $conf";
    }
    push @changed, $self->php85_workaround;
    for my $d ($self->log_dir, $self->temp_dir) {
        next if -d $d || $self->dry_run;
        make_path($d);
        my ($u, $g) = ((getpwnam('www-data'))[2], (getgrnam('www-data'))[2]);
        chown $u, $g, $d if defined $u && $> == 0;
        push @changed, "created $d";
    }
    return @changed;
}

# probe the site the way the web feature serves it: over TLS once the node has a certificate
sub tls ($self) { my $w = eval { $self->cli->module('web') }; return ($w && $w->can('tls') && $w->tls) ? 1 : 0 }
sub url ($self) { return ($self->tls ? 'https' : 'http') . '://' . $self->host . '/' }

sub health ($self) {
    my $host = $self->host;
    # ask nginx on this machine for the webmail host
    my $res = $self->{http} ? $self->{http}->($host) : Hearth::Util::http_get(host => $host, path => '/', peer => '127.0.0.1', ($self->tls ? (port => 443, ssl => 1) : ()));
    return { up => 0, error => "HTTP $res->{status} $res->{reason}" } unless $res->{success};
    return { up => 0, error => 'answers, but not Roundcube' } unless ($res->{content} // '') =~ /roundcube/i;
    my ($ver) = ($res->{content} // '') =~ /rcversion["']?\s*[:=]\s*["']?(\d[\d.]*)/;
    return { up => 1, version => $ver };
}

sub status_text ($self) {
    my $h = $self->health;
    return $h->{up} ? 'answering at ' . $self->url . (defined $self->php_version ? ' (php ' . $self->php_version . ')' : '') : "not answering ($h->{error})";
}

sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth webmail status [--json]\n" if @args;
    my $h = $self->health;
    my $data = { host => $self->host, php => $self->php_version, php_socket => $self->php_socket, up => ($h->{up} ? 1 : 0), error => $h->{error} };
    if ($self->opt('json')) { $self->json($data); return $h->{up} ? 0 : 1 }
    $self->say("webmail: " . ($h->{up} ? 'answering' : "not answering ($h->{error})") . " at " . $self->url, '  php-fpm: ' . ($self->php_version // '?') . ' (' . $self->php_socket . ')');
    return $h->{up} ? 0 : 1;
}

sub cmd_url ($self, @args) { $self->getopts(\@args); die "usage: hearth webmail url\n" if @args; $self->say('http://' . $self->host . '/'); return 0 }

sub _random ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

1;
