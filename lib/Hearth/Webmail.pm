package Hearth::Webmail;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use Hearth::Util qw(run_cmd slurp spew_atomic read_secret write_secret errmsg bool valid_ipv4 valid_hostname);
use Hearth::DB::Client;
use Hearth::Identity::Store;
use Hearth::Theme;
use Digest::SHA qw(sha256_hex);
use JSON::PP ();

# Feature module `webmail`: Roundcube behind nginx at webmail.<base_domain>,
# talking to this machine's Dovecot and Postfix (the mail feature) -- or, on a node
# without the mail feature, to the mail server features.webmail.mail_host names: a mail
# pool's vip, so that Roundcube lives on the web pool (docs/redundancy.md). Users sign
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
#       dark: true                 # Roundcube dark by default (false: the browser's preference decides)
#       mail_host: 203.0.113.41    # where IMAP (993) and submission (587) are when the mail feature is not here:
#                                  # the mail pool's vip (default: features.mail.vip when the mail feature here has
#                                  # one, else this node's Dovecot and Postfix)
#       mail_name: mail.example.com      # the name the mail server's certificate carries (default: imap.<base_domain>
#                                        # for IMAP, smtp.<base_domain> for submission, when mail_host is an address)
#       carddav: http://127.0.0.1:5232   # Radicale, for the suite's address book in Roundcube (default: the
#                                        # calendar feature's listen when calendar runs here; false: off)
#
# Roundcube wears the suite's look: the theme's logo and tab icon (skin_logo, a supported Roundcube
# option), the logo opens the suite's account menu, dark by default -- the last two through hearth's
# own plugin hearth_sso (sso_plugin_files), which also sends Roundcube's sign-out on to the suite's,
# and shows the suite's address book (the contacts app's cards in Radicale) as a Roundcube source
# (carddav_url, hearth_contacts.php).

sub secrets_dir ($self) { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub password_file ($self) { return $self->secrets_dir . '/webmail.password' }
sub des_key_file ($self) { return $self->secrets_dir . '/webmail.des_key' }
# Signing in: Roundcube is an OAuth client of the login service (one sign-in for the whole suite, and
# XOAUTH2 to Dovecot, which asks the login about the token). The client secret lives here; the login
# keeps its hash (identity.oauth_clients). features.webmail.oauth: false keeps Roundcube's own form.
sub oauth_secret_file ($self) { return $self->secrets_dir . '/webmail.oauth_secret' }
sub oauth_client_id    ($self) { return 'roundcube' }
sub oauth_wanted       ($self) { return !exists $self->fcfg->{oauth} || bool($self->fcfg->{oauth}) }
sub identity ($self) {
    delete $self->{identity} if $self->{identity} && $self->{identity}->can('alive') && !$self->{identity}->alive;   # a handle another step killed: connect again
    return $self->{identity} //= Hearth::Identity::Store->new(dbh => Hearth::DB::Client->connect($self->config->load));
}
# the OAuth decision for the plugin and the config: 1 (the login's tables are there), 0 (not there: Roundcube's form),
# undef (the database could not be asked right now: keep what is in place rather than flip it)
sub oauth_tables ($self) { my $id = eval { $self->identity }; return undef unless $id; return eval { $id->oauth_table_ok } }
# the login's address for the browser (https when the certificates feature is on) and for Roundcube itself
# (the local daemon when the login runs here, else the same public address)
sub web_tls ($self) { my $w = eval { $self->cli->module('web') }; return $w && $w->tls ? 1 : 0 }
sub login_url ($self) { return ($self->web_tls ? 'https' : 'http') . '://login.' . $self->base_domain }
# the account page: the login's second site (docs/login.md), where the launcher's Account tile goes too
sub account_url ($self) { return ($self->web_tls ? 'https' : 'http') . '://account.' . $self->base_domain . '/' }
sub login_internal ($self) {
    return $self->login_url unless $self->config->is_enabled('login');
    my $f = $self->config->load->{features}{login};
    return ((ref $f eq 'HASH' ? $f->{listen} : undef) // 'http://127.0.0.1:8081') =~ s{/+$}{}r;
}
sub oauth_redirect_uri ($self) { return ($self->web_tls ? 'https' : 'http') . '://' . $self->host . '/index.php/login/oauth' }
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

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner db roundcube_dir schema_sql php_version plugins_dir roundcube_dbh probe) }

sub verbs ($self) {
    return (
        { name => 'status', summary => 'is the webmail answering behind nginx, which PHP, which Roundcube, where the mail is', code => 'cmd_status', root => 1, read => 1 },
        { name => 'url', summary => 'where to open it', code => 'cmd_url', read => 1 },
        { name => 'sync-identities', args => '[<email>]', summary => "fill in Roundcube's identities from the addresses an account may write from (one account, or every one Roundcube knows)", code => 'cmd_sync_identities', root => 1 },
    );
}

sub base_domain ($self) { return lc $self->config->load->{base_domain} }
# Settings > Password in Roundcube changes the account's password in identity (on unless features.webmail.password is false)
sub password_plugin    ($self) { return !exists $self->fcfg->{password} || bool($self->fcfg->{password}) }
sub password_conf_path ($self) { return $self->roundcube_dir . '/plugins/password/config.inc.php' }
sub plugins_dir        ($self) { return $self->{plugins_dir} // $ENV{HEARTH_ROUNDCUBE_PLUGINS} // '/usr/share/roundcube/plugins' }
# where Roundcube itself looks for plugins (Debian: a directory of links into plugins_dir)
sub plugins_link_dir   ($self) { return $ENV{HEARTH_ROUNDCUBE_PLUGIN_LINKS} // '/var/lib/roundcube/plugins' }
# hearth's own plugin, hearth_sso: signing out of Roundcube signs the person out of the suite (Roundcube
# 1.6 ends only its own session; its logout_after hook is where the browser is sent on to the login's
# /logout), the suite's account menu behind the logo, dark by default. Four files (sso_plugin_files).
sub sso_plugin_dir     ($self) { return $self->plugins_dir . '/hearth_sso' }
sub sso_plugin_path    ($self) { return $self->sso_plugin_dir . '/hearth_sso.php' }
sub sso_plugin_ready   ($self) { return -f $self->sso_plugin_path ? 1 : 0 }
# dark by default (features.webmail.dark, on unless false): the plugin gives a browser without a colour
# choice the skin's "dark" cookie; the skin's own Light/Dark mode button changes it afterwards
sub dark_default       ($self) { return !exists $self->fcfg->{dark} || bool($self->fcfg->{dark}) }
# the plugin's files come with roundcube-plugins; an upgrade applies without installing packages, so the
# config names the plugin only once it is there (Roundcube refuses to start with a plugin it cannot find)
sub password_plugin_ready ($self) { return $self->password_plugin && -d $self->plugins_dir . '/password' ? 1 : 0 }
sub host ($self) { my $h = lc($self->fcfg->{host} // 'webmail'); return $h =~ /\./ ? $h : "$h." . $self->base_domain }
sub title ($self) { return $self->fcfg->{title} // 'Mail' }

# The suite's address book in Roundcube (hearth_contacts.php, in the hearth_sso plugin) reads the account's
# address books from Radicale as the account -- the X-Remote-User header Radicale trusts from this machine,
# the contacts app's way -- so Roundcube lists, searches and completes addresses from the same cards the
# contacts page and a phone show. Radicale's address is the calendar feature's `listen` when calendar runs
# here; features.webmail.carddav: <url> names another for a split fleet, false turns it off. The header is
# the credential: that URL must be the loopback or a network only the fleet reaches, never a public one.
sub carddav_url ($self) {
    my $f = $self->fcfg;
    if (exists $f->{carddav}) {
        my $u = $f->{carddav};
        return undef if !defined $u || ref $u || $u =~ /^\s*(?:0|false|no|off)?\s*$/i;
        return $u =~ s{/+$}{}r;
    }
    return undef unless $self->config->is_enabled('calendar');
    my $cal = $self->config->load->{features}{calendar};
    return ((ref $cal eq 'HASH' ? $cal->{listen} : undef) // 'http://127.0.0.1:5232') =~ s{/+$}{}r;
}
sub contacts_name ($self) { return 'Contacts' }   # the source's name in Roundcube's list: the contacts app's, as the launcher calls it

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

# The mail feature's host name (mail.<base_domain>) typed into a browser means webmail: when the mail
# feature runs here under another name than webmail's, that name redirects to webmail. The site yields
# to one of yours on the same name (features.web.sites).
sub mail_site_host ($self) {
    return undef unless $self->mail_here || defined $self->mail_host;   # the mail server's browser name belongs to webmail wherever Roundcube runs
    my $f = $self->config->load->{features}{mail};
    my $h = lc((ref $f eq 'HASH' ? $f->{hostname} : undef) // 'mail');
    return $h =~ /\./ ? $h : "$h." . $self->base_domain;
}
sub http_sites ($self) {
    my @s = ({ name => 'webmail', host => $self->host, root => public_html(), php => $self->php_socket, auth => 0 });
    my $mh = $self->mail_site_host;
    push @s, { name => 'mail-to-webmail', host => $mh, redirect => $self->url, yield => 1 } if $mh && $mh ne $self->host;
    return @s;
}

# ---- where the mail is (docs/webmail.md, "Webmail on the web pool") -------------------------------------
# IMAP and submission are on this node when the mail feature runs here -- Roundcube talks to Dovecot and
# Postfix on the loopback, STARTTLS on 143 and 587, the mail feature's certificate taken as it is -- or on
# the server features.webmail.mail_host names: the mail pool's vip as a rule (docs/redundancy.md), so that
# Roundcube lives on the web pool. There it is IMAP over TLS on 993 and submission with STARTTLS on 587,
# the certificate verified -- against the Hearth CA when this node has one with the system store beside
# it, or the system bundle alone -- under features.webmail.mail_name as the peer name: by default the
# names the mail feature puts on its certificate (imap.<base_domain> for IMAP, smtp.<base_domain> for
# submission) when mail_host is an address, the host name itself otherwise. On a mail pool -- the mail
# feature here with features.mail.vip -- the vip is the default: only the holder serves IMAP, delivery and
# SASL (docs/mail.md, "The vip"), a node's own Dovecot must not be asked; an explicit mail_host still wins,
# and a mail node without a vip keeps the loopback. Neither here nor named: prepare refuses with NEEDS_MAIL
# and check says the same. XOAUTH2 needs nothing of this module: Roundcube hands the login's token to
# Dovecot wherever it is, and Dovecot asks the login (docs/mail.md).
use constant NEEDS_MAIL => "webmail needs the mail feature here, or features.webmail.mail_host naming the mail server (the mail pool's vip)";
sub mail_here   ($self) { return $self->config->is_enabled('mail') ? 1 : 0 }
# the mail pool's vip, when the mail feature here has one (as Hearth::VIP reads it: an IPv4 address, or nothing)
sub mail_vip    ($self) { return undef unless $self->mail_here; my $f = $self->config->load->{features}{mail}; my $v = ref $f eq 'HASH' ? $f->{vip} : undef; return (defined $v && !ref $v && valid_ipv4($v)) ? $v : undef }
sub mail_host   ($self) { my $h = $self->fcfg->{mail_host}; return $self->mail_vip unless defined $h && !ref $h && $h =~ /\S/; return lc($h =~ s/^\s+|\s+$//gr) }
sub mail_name   ($self) { my $n = $self->fcfg->{mail_name}; return undef unless defined $n && !ref $n && $n =~ /\S/; return lc($n =~ s/^\s+|\s+$//gr) }
sub mail_remote ($self) { return defined $self->mail_host ? 1 : 0 }
# the name the mail server's certificate must carry, for 'imap' and for 'smtp'
sub mail_peer_name ($self, $service) {
    my $name = $self->mail_name;
    return $name if defined $name;
    my $h = $self->mail_host;
    return valid_ipv4($h) ? "$service." . $self->base_domain : $h;
}
# what verifies the mail server's certificate: the Hearth CA when this node has one (the certificates
# feature's copy, or what `hearth cert ca import` brought) with the system store beside it as a directory --
# PHP takes one cafile, and naming either leaves OpenSSL's default paths out -- or the system bundle alone
sub hearth_ca_file ($self) { my ($ca) = grep { -f } (($ENV{HEARTH_TLS_DIR} // '/etc/hearth/tls') . '/ca.crt', ($ENV{HEARTH_CA_DIR} // '/etc/hearth/ca') . '/ca.crt'); return $ca }
sub system_ca_bundle { return '/etc/ssl/certs/ca-certificates.crt' }
sub system_ca_dir    { return '/etc/ssl/certs' }
sub mail_conn_options ($self, $service) {
    my $ca = $self->hearth_ca_file;
    my $trust = defined $ca ? "'cafile' => " . _php_q($ca) . ", 'capath' => " . _php_q(system_ca_dir()) : "'cafile' => " . _php_q(system_ca_bundle());
    return "['ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => " . _php_q($self->mail_peer_name($service)) . ", $trust]]";
}
# the lines of config.inc.php that say where the mail is: imap_host, its options, smtp_host, its options
# (Roundcube 1.6 takes the scheme and the port in the host: ssl:// implicit TLS, tls:// STARTTLS)
sub mail_settings ($self) {
    if (defined(my $h = $self->mail_host)) {
        return ("ssl://$h:993", $self->mail_conn_options('imap'), "tls://$h:587", $self->mail_conn_options('smtp'));
    }
    die NEEDS_MAIL . "\n" unless $self->mail_here;
    my $lax = "['ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true]]";
    return ('tls://localhost:143', $lax, 'tls://localhost:587', $lax);
}
# does the mail server take a connection on the port? a TCP connect, no credentials (the doctor's note)
sub mail_port_open ($self, $host, $port) {
    return $self->{probe}->($host, $port) ? 1 : 0 if $self->{probe};
    require IO::Socket::INET;
    my $sock = IO::Socket::INET->new(PeerAddr => $host, PeerPort => $port, Proto => 'tcp', Timeout => 3) or return 0;
    close $sock;
    return 1;
}

sub check ($self) {
    my (@problems, @notes);
    push @problems, "host '" . $self->host . "' is not a host name" unless $self->host =~ /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;
    push @notes, 'no php-fpm found yet (installed on enable)' unless $self->php_version;
    if ($self->oauth_wanted) {
        # only when the database answers (an unprivileged `hearth status` cannot read the password): no tables = the form
        my $ok = $self->oauth_tables;
        push @notes, 'Roundcube signs in with its own form: the identity schema has no OAuth tables yet (hearth apply where identity runs, then here)' if defined $ok && !$ok;
    }
    my $cfg = eval { $self->config->load };
    push @notes, 'webmail needs the database (hearth enable db)' unless $cfg && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    # where the mail is: the mail feature here, or features.webmail.mail_host -- which must take a connection
    if (defined(my $mh = $self->mail_host)) {
        my $mn = $self->mail_name;
        push @problems, "mail_name '$mn' is not a host name" if defined $mn && !valid_hostname($mn);
        if (!valid_ipv4($mh) && !valid_hostname($mh)) { push @problems, "mail_host '$mh' is not an IPv4 address or a host name" }
        elsif (!$self->mail_port_open($mh, 993)) { push @notes, "the mail server $mh does not answer on 993 (IMAP over TLS): no mailbox opens in Roundcube until it does -- is the mail pool up and its vip held, does its firewall let this node in?" }
    }
    elsif (!$self->mail_here) { push @problems, NEEDS_MAIL }
    if (my $dbm = eval { $self->{db} // $self->cli->module('db') }) { push @problems, $dbm->role_doctor('roundcube', file => $self->password_file) }   # a database elsewhere: does the role open it?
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

sub roundcube_conf ($self, $pw, $des, $oauth = undef) {
    my $s = Hearth::DB::Client::settings($self->config->load);
    my $bd = $self->base_domain;
    my $title = $self->title =~ s/'/\\'/gr;
    my ($imap_host, $imap_opts, $smtp_host, $smtp_opts) = $self->mail_settings;   # this node's Dovecot and Postfix, or mail_host
    # the suite's address book, with the plugin: where Radicale is (hearth_contacts.php reads the account's cards
    # there), its name in the list, and Roundcube's autocomplete asked to draw on it next to its own address book
    my $dav = $self->carddav_url;
    my @dav_conf = defined $dav && $self->sso_plugin_ready
        ? ([ hearth_carddav_url => _php_q($dav) ], [ hearth_contacts_name => _php_q($self->contacts_name) ], [ autocomplete_addressbooks => "['sql', 'hearth_contacts']" ]) : ();
    # the sign-in through the login service: the browser is sent to /oauth/authorize (at once, no form of
    # Roundcube's own), Roundcube trades the code at the login's own address and reads the email back
    my $oauth_conf = !defined $oauth ? '' : join('', map { "\$config['$_->[0]'] = $_->[1];\n" }
        [ oauth_provider => "'generic'" ], [ oauth_provider_name => "'$title'" ], [ oauth_client_id => "'" . $self->oauth_client_id . "'" ],
        [ oauth_client_secret => "'" . ($oauth =~ s/'/\\'/gr) . "'" ], [ oauth_auth_uri => "'" . $self->login_url . "/oauth/authorize'" ],
        [ oauth_token_uri => "'" . $self->login_internal . "/oauth/token'" ], [ oauth_identity_uri => "'" . $self->login_internal . "/oauth/userinfo'" ],
        [ oauth_scope => "'email'" ], [ oauth_identity_fields => "['email']" ], [ oauth_login_redirect => 'true' ], [ oauth_verify_peer => ($self->login_internal =~ /^https:/ ? 'true' : 'false') ],
        # for hearth_sso: where Roundcube's sign-out goes on to, the account menu's entries, the colour default
        [ hearth_logout_uri => "'" . $self->login_url . "/logout'" ],
        [ hearth_account_url => _php_q($self->account_url) ],
        [ hearth_sites => '[' . join(', ', map { "['href' => " . _php_q($_->{href}) . ", 'label' => " . _php_q($_->{label}) . ']' } @{ $self->menu_sites }) . ']' ],
        [ hearth_dark_default => ($self->dark_default ? 'true' : 'false') ],
        # the suite's database as the roundcube role, for the identities (identity.from_addresses / may_send_from: EXECUTE on
        # those two and identity.set_password is all the role may do there)
        [ hearth_identity_dsn => _php_q("pgsql://roundcube:$pw\@$s->{host}:$s->{port}/$s->{name}") ], @dav_conf);
    # the suite's logo and tab icon, the files every app shows (nginx serves the merged theme at /_theme/
    # on this site too). Full URLs on purpose: Roundcube rewrites a bare absolute path into its skin
    # directory (rcmail_output_html::fix_paths); a URL with a scheme it leaves alone.
    my $theme = $self->url . '_theme/';
    return <<"EOT";
<?php
// Managed by hearth (webmail feature) -- do not edit; change features.webmail and run `hearth apply`.
\$config = [];
\$config['db_dsnw'] = 'pgsql://roundcube:$pw\@$s->{host}:$s->{port}/roundcube';
\$config['imap_host'] = '$imap_host';
\$config['imap_conn_options'] = $imap_opts;
\$config['smtp_host'] = '$smtp_host';
\$config['smtp_user'] = '%u';
\$config['smtp_pass'] = '%p';
\$config['smtp_conn_options'] = $smtp_opts;
\$config['username_domain'] = '$bd';
\$config['mail_domain'] = '$bd';
\$config['product_name'] = '$title';
\$config['des_key'] = '$des';
\$config['plugins'] = [@{[ join ', ', map { "'$_'" } 'archive', 'zipdownload', ($self->password_plugin_ready ? 'password' : ()), (defined $oauth && $self->sso_plugin_ready ? 'hearth_sso' : ()) ]}];
\$config['skin'] = 'elastic';
\$config['skin_logo'] = ['*' => '${theme}logo.svg', '[favicon]' => '${theme}favicon.svg'];
\$config['log_dir'] = '@{[ $self->log_dir ]}/';
\$config['temp_dir'] = '@{[ $self->temp_dir ]}/';
\$config['enable_installer'] = false;
\$config['support_url'] = '';
\$config['session_lifetime'] = 60;
\$config['language'] = 'en_US';
$oauth_conf
EOT
}

# Roundcube's password plugin, pointed at identity: the hash is made the way hearth makes it (SHA-512
# crypt, 100000 rounds) and written through identity.set_password(), which also writes the audit row.
sub password_plugin_conf ($self, $pw) {
    my $s = Hearth::DB::Client::settings($self->config->load);
    return <<"EOT";
<?php
// Managed by hearth (webmail feature) -- do not edit; change features.webmail and run `hearth apply`.
// Settings > Password changes the account's password in the suite's identity schema through
// identity.set_password(); the hash is made here the way hearth makes it (SHA-512 crypt, 100000 rounds).
\$config['password_driver'] = 'sql';
\$config['password_confirm_current'] = true;
\$config['password_minimum_length'] = 10;
\$config['password_algorithm'] = 'sha512-crypt';
\$config['password_crypt_rounds'] = 100000;
\$config['password_algorithm_prefix'] = '';
\$config['password_db_dsn'] = 'pgsql://roundcube:$pw\@$s->{host}:$s->{port}/$s->{name}';
\$config['password_query'] = 'SELECT identity.set_password(%u, %P)';
EOT
}

# ---- forget: hearth's config.inc.php goes; the roundcube database and the secrets stay -----------

sub forget ($self) {
    my @changed;
    if (my $id = eval { $self->identity }) {
        if (eval { $id->oauth_table_ok } && $id->oauth_client($self->oauth_client_id)) { $id->remove_oauth_client($self->oauth_client_id) unless $self->dry_run; push @changed, 'removed the Roundcube OAuth client from the login service' }
    }
    for my $conf ($self->roundcube_dir . '/config.inc.php', $self->password_conf_path) {
        next unless -f $conf && slurp($conf) =~ m{^// Managed by hearth \(webmail feature\)}m;
        unlink $conf unless $self->dry_run;
        push @changed, "removed $conf";
    }
    push @changed, $self->sso_plugin_apply(0);
    return @changed;
}

# a PHP single-quoted string
sub _php_q ($s) { $s //= ''; $s =~ s/\\/\\\\/g; $s =~ s/'/\\'/g; return "'$s'" }
# the account menu's links to the suite's other apps: the theme's launcher list (docs/theme.md) less this
# webmail and the account page, which the menu names itself
sub menu_sites ($self) {
    my $me = lc $self->host;
    my $account = $self->account_url =~ s{^https?:}{}r;
    my @s;
    for my $t (@{ Hearth::Theme->new(config => $self->config->load)->sites }) {
        my $href = $t->{href} // next;
        my ($host) = $href =~ m{^(?:https?:)?//([^/:]+)};
        next if defined $host && lc $host eq $me;
        next if ($href =~ s{^https?:}{}r) =~ m{^\Q$account\E/?$};
        # with a scheme (the launcher's are scheme-relative): Roundcube's path fixer would put a bare //host/ into
        # its skin directory, like any href that starts with a slash (rcmail_output_html::fix_paths)
        $href = ($self->tls ? 'https:' : 'http:') . $href if $href =~ m{^//};
        push @s, { href => $href, label => $t->{label} // $host // $href };
    }
    return \@s;
}

# the plugin's files, written (or removed) in place; Roundcube finds the directory through plugins_link_dir
sub sso_plugin_files { return { 'hearth_sso.php' => sso_plugin_php(), 'hearth_contacts.php' => sso_plugin_contacts_php(), 'hearth_sso.js' => sso_plugin_js(), 'hearth_sso.css' => sso_plugin_css(), 'localization/en_US.inc' => sso_plugin_labels() } }
sub sso_plugin_php { return <<'EOT' }
<?php
// Managed by hearth (webmail feature) -- do not edit.
// Roundcube as a member of the suite, with no edit to a skin or a template (an upgrade of Roundcube
// cannot undo any of it):
//  - signing out of Roundcube signs the person out of the suite: once Roundcube has ended its own
//    session (the logout_after hook) the browser goes on to the login service's /logout
//    (hearth_logout_uri in config.inc.php);
//  - the logo (the suite's, skin_logo in config.inc.php) opens the suite's account menu: the signed-in
//    address, the account page (hearth_account_url), the suite's other apps (hearth_sites), and sign out
//    through Roundcube's own logout command, which the first point sends on. The menu's markup goes into
//    the page footer here; hearth_sso.js wraps the skin's #logo in a button that opens it;
//  - dark by default (hearth_dark_default): the elastic skin reads its colorMode cookie (dark|light)
//    before the browser's preference, so a browser without the cookie is given one saying dark. The
//    skin's own Light/Dark mode button in the rail changes it from then on (and keeps that for a year);
//  - the suite's address book (hearth_contacts.php) as an address-book source, when hearth_carddav_url
//    says where Radicale is: listed next to Roundcube's own, searched, and drawn on by the compose
//    window's autocomplete (autocomplete_addressbooks in config.inc.php); its contact form makes, changes
//    and deletes cards in it, and its groups on it are the contacts app's labels, the contacts app's way
//    (hearth_contacts.php says how).
class hearth_sso extends rcube_plugin
{
    public $task = '';   // app-wide: on every task, not only mail

    private $rc;
    private $contacts;   // the suite's address book, made once per request
    private $suite;      // the suite's database (identity.from_addresses, may_send_from): null not asked yet, false not at hand

    public function init()
    {
        $this->rc = rcmail::get_instance();
        $this->add_hook('logout_after', [$this, 'logout_after']);
        // Settings > Identities: an identity's address is one the account may write from -- its own, any address at
        // its own domain (shop@ann.example.com for ann@example.com: the masked addresses she may write from), an
        // alias of hers, any address at a domain whose catch-all is hers -- nothing else. The rule Postfix's
        // submission applies (Hearth::Mail's sender map), asked of the suite's database (identity.may_send_from);
        // checked here so the person learns it when saving, not from a bounce.
        $this->add_hook('identity_create', [$this, 'identity_check']);
        $this->add_hook('identity_update', [$this, 'identity_check']);
        // at each sign-in Roundcube's identities are filled in: one for each address the account may write from
        // (identity.from_addresses in the suite's database, hearth_sync_identities in Roundcube's -- the work is in
        // those two functions, the same `hearth webmail sync-identities` runs; docs/webmail.md "Identities")
        $this->add_hook('login_after', [$this, 'login_after']);

        // the suite's address book, for every kind of request: the compose autocomplete and the contacts
        // list are JSON answers, not pages
        if ($this->rc->config->get('hearth_carddav_url')) {
            require_once __DIR__ . '/hearth_contacts.php';
            $this->add_hook('addressbooks_list', [$this, 'addressbooks_list']);
            $this->add_hook('addressbook_get', [$this, 'addressbook_get']);
        }

        // the rest is for a page in a browser, not for the JSON answers to the page's requests
        if (!$this->rc->output || $this->rc->output->type != 'html') {
            return;
        }
        $this->add_texts('localization', true);
        $this->include_stylesheet('hearth_sso.css');
        $this->include_script('hearth_sso.js');
        $this->rc->output->set_env('hearth_email', $this->signed_in_as());
        $this->rc->output->set_env('hearth_account_url', $this->account_url());
        $this->add_hook('render_page', [$this, 'render_page']);
    }

    public function logout_after($args)
    {
        $url = $this->rc->config->get('hearth_logout_uri');
        if ($url) {
            header('Location: ' . $url, true, 302);
            exit;
        }
        return $args;
    }

    // the identity being made or changed: its address must be one the account may write from, as the suite's database
    // says (identity.may_send_from); refused, the message names what is allowed. Without the database at hand, the rule
    // without it: the account's address, or one at its own domain (the address with the @ made a dot:
    // Hearth::Util::own_domain). The identity Roundcube makes at the first sign-in (login => true) carries the account's
    // own address and is never questioned.
    public function identity_check($args)
    {
        if (!empty($args['login'])) {
            return $args;
        }
        $email = strtolower(trim((string) ($args['record']['email'] ?? '')));
        $me = strtolower($this->signed_in_as());
        $own = '@' . str_replace('@', '.', $me);
        if ($email === '' || $me === '' || $email === $me) {
            return $args;   // no address: Roundcube's own check says so; the account's own: fine
        }
        if (($db = $this->suite_db()) !== null) {
            $res = $db->query('SELECT identity.may_send_from(?, ?) AS ok', $me, $email);
            if ($res && !$db->is_error($res) && ($row = $db->fetch_assoc($res))) {
                if (self::truthy($row['ok'])) {
                    return $args;
                }
                $args['abort'] = true;
                $args['message'] = $this->refusal();
                return $args;
            }
        }
        $local = substr($email, 0, -strlen($own));
        if (strlen($email) > strlen($own) && substr($email, -strlen($own)) === $own && strpos($local, '@') === false) {
            return $args;
        }
        $args['abort'] = true;
        $args['message'] = $this->gettext(['name' => 'identitydomain', 'vars' => ['domain' => substr($own, 1)]]);
        return $args;
    }

    public function login_after($args)
    {
        try {
            $this->sync_identities();
        } catch (\Throwable $e) {
            rcube::raise_error(['code' => 500, 'message' => 'hearth_sso: the identities were not filled in: ' . $e->getMessage()], true, false);
        }
        return $args;
    }

    // one identity for each address the account may write from: the rows identity.from_addresses gives an identity
    // address for, handed to hearth_sync_identities in Roundcube's database, which adds the missing ones and drops the
    // ones it made whose address is gone -- never a row the person made, never a name or signature written over
    private function sync_identities()
    {
        $me = strtolower($this->signed_in_as());
        $rows = $this->from_addresses();
        if ($me === '' || !$rows) {
            return;   // the suite's database not at hand, or no such account: nothing added, nothing dropped
        }
        $want = [];
        foreach ($rows as $r) {
            if (isset($r['identity']) && $r['identity'] !== '') {
                $want[] = ['address' => (string) $r['identity'], 'name' => (string) ($r['name'] ?? ''), 'default' => self::truthy($r['is_default'] ?? false)];
            }
        }
        $db = $this->rc->get_dbh();
        $db->query('SELECT hearth_sync_identities(?, CAST(? AS jsonb))', $me, json_encode($want));
    }

    // the addresses the account may write from (identity.from_addresses: address, kind, name, is_default, identity), or
    // null when the suite's database cannot be asked
    private function from_addresses()
    {
        if (($db = $this->suite_db()) === null) {
            return null;
        }
        $res = $db->query('SELECT address, kind, name, is_default, identity FROM identity.from_addresses(?)', strtolower($this->signed_in_as()));
        if (!$res || $db->is_error($res)) {
            return null;
        }
        $rows = [];
        while ($row = $db->fetch_assoc($res)) {
            $rows[] = $row;
        }
        return $rows;
    }

    // the refusal in words: "An identity here can only use an address that is yours: ann@example.com, any address at
    // ann.example.com, sales@example.net or any address at example.org."
    private function refusal()
    {
        $this->add_texts('localization');
        $words = [];
        foreach ($this->from_addresses() ?: [] as $r) {
            $a = (string) $r['address'];
            $words[] = substr($a, 0, 2) === '*@' ? $this->gettext(['name' => 'identityanyat', 'vars' => ['domain' => substr($a, 2)]]) : $a;
        }
        if (!$words) {
            $words[] = strtolower($this->signed_in_as());
        }
        $last = array_pop($words);
        $list = $words ? implode(', ', $words) . ' ' . $this->gettext('identityor') . ' ' . $last : $last;
        return $this->gettext(['name' => 'identityallowed', 'vars' => ['allowed' => $list]]);
    }

    // the suite's database as the roundcube role (hearth_identity_dsn in config.inc.php), once per request; null without it
    private function suite_db()
    {
        if ($this->suite === null) {
            $this->suite = false;
            $dsn = (string) $this->rc->config->get('hearth_identity_dsn', '');
            if ($dsn !== '') {
                $db = rcube_db::factory($dsn, '', false);
                $db->db_connect('w');
                if (!$db->is_error()) {
                    $this->suite = $db;
                }
            }
        }
        return $this->suite ?: null;
    }

    // a boolean as PostgreSQL hands it to PHP
    private static function truthy($v)
    {
        return $v === true || $v === 1 || $v === 't' || $v === '1' || $v === 'true';
    }

    public function render_page($args)
    {
        // dark by default: no colour choice in this browser yet -> the skin's cookie, saying dark (a
        // session cookie, as the skin's own; readable by its script, so not HttpOnly)
        if ($this->rc->config->get('hearth_dark_default', true) && empty($_COOKIE['colorMode'])) {
            rcube_utils::setcookie('colorMode', 'dark', 0, false);
        }

        // the menu's markup once per page, in the top window only (the framed message preview would
        // bring a second one)
        if (!empty($this->rc->output->framed) || !empty($_REQUEST['_framed'])) {
            return $args;
        }
        $items = html::tag('li', ['role' => 'presentation', 'class' => 'hearth-menu-card'],
            html::span('hearth-menu-who', rcube::Q($this->gettext('signedinas')))
            . html::span('hearth-menu-email', rcube::Q($this->signed_in_as())));
        if (($url = $this->account_url()) !== '') {
            $items .= $this->menu_link($url, $this->gettext('manageaccount'), 'hearth-menu-account');
        }
        foreach ((array) $this->rc->config->get('hearth_sites', []) as $site) {
            if (is_array($site) && !empty($site['href']) && !empty($site['label'])) {
                $items .= $this->menu_link($site['href'], $site['label'], 'hearth-menu-site');
            }
        }
        // Roundcube's own logout command, what the rail's Logout button runs; logout_after takes it on
        $items .= html::tag('li', ['role' => 'menuitem'],
            html::a(['href' => '#', 'class' => 'hearth-menu-signout active', 'onclick' => "return rcmail.command('logout')"],
                rcube::Q($this->gettext('signout'))));
        $this->rc->output->add_footer(html::div(['id' => 'hearth-account-menu', 'class' => 'popupmenu', 'aria-hidden' => 'true'],
            html::tag('h3', ['id' => 'aria-label-hearth-account-menu', 'class' => 'voice'], rcube::Q($this->gettext('title')))
            . html::tag('ul', ['class' => 'menu listing', 'role' => 'menu', 'aria-labelledby' => 'aria-label-hearth-account-menu'], $items)));
        return $args;
    }

    private function menu_link($href, $label, $class)
    {
        return html::tag('li', ['role' => 'menuitem'], html::a(['href' => $href, 'class' => $class . ' active'], rcube::Q($label)));
    }

    // the suite's address book in Roundcube's list of sources, after its own
    public function addressbooks_list($args)
    {
        $args['sources'][hearth_contacts::ID] = [
            'id'       => hearth_contacts::ID,
            'name'     => $this->contacts_name(),
            'readonly' => false,
            'groups'   => true,    // the contacts app's labels
        ];
        return $args;
    }

    public function addressbook_get($args)
    {
        if (($args['id'] ?? null) === hearth_contacts::ID) {
            $args['instance'] = $this->contacts_book();
        }
        return $args;
    }

    private function contacts_name()
    {
        return (string) $this->rc->config->get('hearth_contacts_name', 'Contacts');
    }

    // the cards as the signed-in account (the address is the credential Radicale trusts from this machine);
    // Roundcube's per-user cache keeps them between requests (hearth_contacts.php says how)
    private function contacts_book()
    {
        if (!$this->contacts) {
            $this->contacts = new hearth_contacts(
                (string) $this->rc->config->get('hearth_carddav_url'),
                $this->signed_in_as(),
                $this->contacts_name(),
                $this->rc->get_cache('hearth_contacts', 'db', '1d'));
        }
        return $this->contacts;
    }

    // the account signed in: with the suite's login that is the address (the OAuth identity)
    private function signed_in_as()
    {
        if (!empty($_SESSION['username'])) {
            return (string) $_SESSION['username'];
        }
        return (string) $this->rc->get_user_name();
    }

    private function account_url()
    {
        return (string) $this->rc->config->get('hearth_account_url', '');
    }
}
EOT
sub sso_plugin_js { return <<'EOT' }
// Managed by hearth (webmail feature) -- do not edit.
// The suite's account menu behind the logo. The logo is in the elastic skin's own template, out of the
// plugin API's reach from PHP, so it is wrapped here, at start-up, in a button that opens the menu
// hearth_sso.php put in the page footer -- through UI.popup_init(), the skin's public way of making an
// element open a popup menu: the same popover, outside-click close, Esc and aria wiring as its own.
rcmail.addEventListener('init', function () {
    var logo = $('#logo'), menu = $('#hearth-account-menu');
    if (!logo.length || !menu.length) {
        return;
    }
    // A <button>, not an <a>: the skin hides anchors in the rail's header on anything wider than a phone
    // (layout.less: ".popover-header a { display: none !important }"); as an anchor the logo would vanish.
    var btn = $('<button type="button" class="hearth-logo-btn">').attr({
        'data-popup': 'hearth-account-menu',
        'aria-label': rcmail.gettext('hearth_sso.account'),
        title: rcmail.env.hearth_email || ''
    });
    logo.wrap(btn);
    btn = logo.parent();
    var wired = false;
    if (window.UI && typeof UI.popup_init === 'function') {
        try {
            UI.popup_init(btn.get(0));
            wired = true;
        } catch (e) {
            wired = false;
        }
    }
    // without the skin's popup machinery (another skin): the logo goes to the account page -- not a
    // menu of our own, a half-placed one being worse than none
    if (!wired && rcmail.env.hearth_account_url) {
        btn.on('click', function () {
            window.location.href = rcmail.env.hearth_account_url;
        });
    }
});
EOT
sub sso_plugin_css { return <<'EOT' }
/* Managed by hearth (webmail feature) -- do not edit. The suite's account menu, and the logo button that opens it. */
#hearth-account-menu { min-width: 15rem; }
#hearth-account-menu .hearth-menu-card { display: block; padding: .7rem 1rem; border-bottom: 1px solid rgba(128, 128, 128, .25); cursor: default; white-space: normal; }
#hearth-account-menu .hearth-menu-who { display: block; font-size: .72rem; opacity: .7; margin-bottom: .1rem; }
#hearth-account-menu .hearth-menu-email { display: block; font-weight: 600; word-break: break-all; line-height: 1.3; }
#hearth-account-menu ul.menu.listing li a.hearth-menu-signout { border-top: 1px solid rgba(128, 128, 128, .25); }

/* The logo is wrapped in a real button (hearth_sso.js says why not an anchor): no button chrome, the logo
   itself is the control, filling the rail's header so the whole top-left corner is the target. Flex, not
   block: the header centres with line-height, which a block button would not pass on. */
#layout-menu .popover-header .hearth-logo-btn { display: flex; align-items: center; justify-content: center; width: 100%; height: 100%; padding: 0; margin: 0; border: 0; background: none; cursor: pointer; color: inherit; }
#layout-menu .popover-header .hearth-logo-btn:focus-visible { outline: 2px solid currentColor; outline-offset: -3px; }
/* the skin sizes the logo through ".popover-header img", which still reaches it inside the button */
#layout-menu .popover-header .hearth-logo-btn img { display: block; }
/* on a phone the header is a flex row of the logo and the close button: the logo takes its own width, as the bare image did */
html.layout-phone #layout-menu .popover-header .hearth-logo-btn { width: auto; height: auto; flex: 0 1 auto; }
EOT
sub sso_plugin_labels { return <<'EOT' }
<?php
// Managed by hearth (webmail feature) -- do not edit.
$labels = [];
$labels['title'] = 'Account';
$labels['account'] = 'Account';   // the logo button's accessible name
$labels['signedinas'] = 'Signed in as';
$labels['manageaccount'] = 'Manage your account';
$labels['signout'] = 'Sign out';
$labels['identitydomain'] = 'An identity here can only use your own address or an address at your own domain, @$domain (anything@$domain reaches your mailbox).';
$labels['identityallowed'] = 'An identity here can only use an address that is yours: $allowed.';
$labels['identityanyat'] = 'any address at $domain';
$labels['identityor'] = 'or';
EOT
sub sso_plugin_contacts_php { return <<'EOT' }
<?php
// Managed by hearth (webmail feature) -- do not edit.
// The suite's address book as a Roundcube address-book source: the cards the contacts app keeps in
// Radicale (CardDAV, the calendar feature), read and written as the signed-in account. Roundcube lists
// it next to its own "Personal Addresses", searches it, the compose window's autocomplete draws on it
// (autocomplete_addressbooks in config.inc.php), and its contact form makes, changes and deletes cards
// in it -- the same cards the contacts page and a phone show.
//
// How it reads: Radicale runs on the loopback with `auth type = http_x_remote_user`, so a request
// carrying X-Remote-User: <account> is that account, with its rights and nobody else's -- what the
// contacts app does too. A PROPFIND (Depth 1) on /<account>/ finds the address books and their ctag
// (a value Radicale changes whenever a card in the book changes); an addressbook-query REPORT per
// book brings every card; the "Trash" book (the contacts app's: a deleted card waits there) is left
// out. Plain PHP streams, no library: one trusted server. Cards are parsed with Roundcube's own
// rcube_vcard, so a card shows here exactly as one of Roundcube's own would.
//
// How it writes, the contacts app's way (docs/contacts.md, "How it writes"):
//  - a new contact is a vCard 3.0 with a fresh UUID as its UID and file name, in the account's first
//    address book (made, as "Contacts", when there is none), PUT with If-None-Match: * so nothing is
//    ever replaced by accident;
//  - an edit fetches the stored card and rewrites only the properties Roundcube's form owns (FN, N,
//    NICKNAME, ORG, TITLE, EMAIL, TEL, ADR, BDAY, URL, NOTE, the X- fields of its form, PHOTO when
//    changed, REV), each where the old one stood; every other line -- CATEGORIES (the contacts app's
//    labels and favorite), X-HEARTH-*, a phone's X-ANDROID-CUSTOM, Apple's item1.X-ABLabel groups, KEY,
//    GEO, a photo the form did not touch, the card's own version -- goes back out as it came in. The
//    PUT carries If-Match with the ETag of the version Roundcube last showed; changed on a phone or on
//    the contacts page meanwhile, nothing is overwritten and the form says so;
//  - delete moves the card into the account's "Trash" address book (made the first time), stamped
//    X-HEARTH-TRASHED with when, then takes it out of its own book with If-Match -- so it leaves the
//    phone, and the contacts page's Trash can bring it back. No undo here (the trash is the undo).
//
// Groups are the contacts app's labels (docs/contacts.md): a label is the CATEGORIES of the cards that
// carry it, with no table of labels anywhere, so a group here exists while a card carries its name.
// "Starred" is the app's favorites, not a label: never a group here, kept by every rewrite. A group's ID
// is its name, URL-safe base64 like a record's. Adding to, removing from, renaming and deleting a group
// rewrite the CATEGORIES line of each card concerned (and nothing else on it; REV bumped) with If-Match
// on the version just fetched: changed on a phone in that moment, the card is skipped and the error
// says so. Deleting a group takes the label off its cards; the cards stay. A group with no members
// cannot be stored (there is no card to write it on), so a group made in Roundcube -- "create group",
// then drag contacts into it -- waits in the per-user cache as pending until the first card gets it,
// when it is a label like any other; a pending group is forgotten with the cache (a day without the
// address book being used) or when deleted here.
//
// Caching: the cards, without photos and vCard text, are kept in Roundcube's per-user cache (the
// roundcube database's cache table) together with the books' ctags. For a minute after a fetch nothing
// is asked of Radicale; after that one PROPFIND tells whether anything changed, and only a changed
// book is fetched again. Opening a contact fetches that one card whole, photo included. A write puts
// the card as now stored (or takes it out) into the cache at once, and forgets that book's ctag so
// the next check fetches the book again. A thousand contacts stay a few hundred kilobytes, read only
// when the address book is used -- not on every request, as they would be in the session.
//
// When Radicale does not answer, the source shows what the cache has (or nothing), says so once in
// Roundcube's errors log, and the page goes on working with Roundcube's own address book.
class hearth_contacts extends rcube_addressbook
{
    const ID = 'hearth_contacts';     // the source's id in Roundcube (autocomplete_addressbooks, _source=)
    const FRESH_SECONDS = 60;         // how long a fetch is trusted before Radicale is asked for the ctags again
    const TIMEOUT = 5;                // seconds per request to Radicale; the loopback answers in milliseconds
    const BOOK_NAME = 'Contacts';     // the first address book, when the account has none yet (the contacts app's name for it)
    const TRASH_NAME = 'Trash';       // the contacts app's trash: an address book of its own (Hearth::Contacts::Book::trash_name)
    const STARRED = 'Starred';        // the contacts app's favorites label (Hearth::Contacts::VCard::starred): not a group
    const LABEL_MAX = 100;            // characters in a label name, the contacts app's limit
    const CACHE_VERSION = 2;          // the cached records' shape; a cache written by an older hearth_contacts.php is fetched again

    const PROPFIND_BOOKS = '<D:propfind xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav" xmlns:CS="http://calendarserver.org/ns/"><D:prop><D:resourcetype/><D:displayname/><CS:getctag/><D:sync-token/></D:prop></D:propfind>';
    // every card: a filter that matches everything (test="allof" with no prop-filter is vacuously true), as the contacts app asks
    const REPORT_CARDS = '<CR:addressbook-query xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav"><D:prop><D:getetag/><CR:address-data/></D:prop><CR:filter test="allof"/></CR:addressbook-query>';
    // a new address book: an extended MKCOL naming the resource type, as DAVx5, iOS and the contacts app send it
    const MKCOL_BOOK = '<D:mkcol xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav"><D:set><D:prop><D:resourcetype><D:collection/><CR:addressbook/></D:resourcetype><D:displayname>%s</D:displayname></D:prop></D:set></D:mkcol>';

    // the vCard properties Roundcube's contact form owns -- its fields as rcube_vcard writes them (its field map
    // and IM map), FN and N for the names, ORG and TITLE for the job. A save replaces these, and these alone,
    // on the stored card; PHOTO joins them only when the form changed the photo, REV is bumped in place.
    const OWNED = ['FN', 'N', 'NICKNAME', 'ORG', 'TITLE', 'EMAIL', 'TEL', 'ADR', 'BDAY', 'URL', 'NOTE',
        'X-DEPARTMENT', 'X-GENDER', 'X-MAIDENNAME', 'X-ANNIVERSARY', 'X-ASSISTANT', 'X-MANAGER', 'X-SPOUSE',
        'X-JABBER', 'X-ICQ', 'X-MSN', 'X-AIM', 'X-YAHOO', 'X-SKYPE', 'X-SKYPE-USERNAME'];

    public $primary_key = 'ID';
    public $readonly    = false;
    public $groups      = true;       // the contacts app's labels (below, "groups")
    public $undelete    = false;
    public $ready       = false;
    public $coltypes    = ['name', 'firstname', 'surname', 'middlename', 'prefix', 'suffix', 'nickname',
        'jobtitle', 'organization', 'department', 'assistant', 'manager', 'gender', 'maidenname', 'spouse',
        'email', 'phone', 'address', 'birthday', 'anniversary', 'website', 'im', 'notes', 'photo'];
    public $date_cols   = ['birthday', 'anniversary'];

    // what a search over "all fields" looks at: rcube_contacts' fulltext columns
    private $fulltext_cols = ['name', 'firstname', 'surname', 'middlename', 'nickname', 'jobtitle', 'organization',
        'department', 'maidenname', 'email', 'phone', 'address', 'website', 'im', 'notes'];

    private $url;               // Radicale, e.g. http://127.0.0.1:5232
    private $email;             // the account, lowercased
    private $name;              // the source's name in the list
    private $cache;             // rcube_cache, or null for none
    private $records;           // every live card of the account, compact; null until loaded
    private $by_id;             // ID => index into $records
    private $checked = false;   // Radicale was asked for the ctags during this request
    private $all_books;         // every address book of the account as last asked of Radicale, the trash included
    private $pending;           // groups made here that no card carries yet (the cache's); null until read
    private $filter;            // the search set (search())
    private $matched;           // the records the filter lets through, in order; null until wanted
    private $result;
    private $failed = false;    // logged once per request

    public function __construct($url, $email, $name, $cache = null)
    {
        $this->url   = rtrim((string) $url, '/');
        $this->email = mb_strtolower(trim(str_replace(["\r", "\n"], '', (string) $email)));
        $this->name  = (string) $name;
        $this->cache = $cache;
        $this->ready = $this->url !== '' && $this->email !== '';
    }

    public function get_name()
    {
        return $this->name;
    }

    public function set_search_set($filter)
    {
        $this->filter  = $filter;
        $this->matched = null;
    }

    public function get_search_set()
    {
        return $this->filter;
    }

    public function reset()
    {
        $this->result  = null;
        $this->filter  = null;
        $this->matched = null;
    }

    // one page of the records the search set lets through ($cols is not needed: a record is always whole)
    public function list_records($cols = null, $subset = 0, $nocount = false)
    {
        $all    = $this->matched();
        $first  = ($this->list_page - 1) * $this->page_size;
        $start  = $subset < 0 ? $first + $this->page_size + $subset : $first;
        $length = $subset != 0 ? abs($subset) : $this->page_size;

        $this->result = new rcube_result_set(count($all), $first);
        foreach (array_slice($all, max(0, $start), $length) as $rec) {
            $this->result->add($rec);
        }
        if ($nocount) {
            $this->result->count = count($this->result->records);
        }

        return $this->result;
    }

    // the search set is the question itself, not the answer, so a listing after a change in Radicale is
    // right; the three shapes rcube_addressbook describes (IDs, the advanced form, one string)
    public function search($fields, $value, $mode = 0, $select = true, $nocount = false, $required = [])
    {
        $required = array_values(array_filter((array) $required, 'is_string'));

        if ($fields === 'ID' || $fields === $this->primary_key) {
            $ids = is_array($value) ? $value : explode(',', (string) $value);
            $this->set_search_set(['ids' => array_values(array_map('trim', $ids))]);
        }
        else {
            $this->set_search_set(['fields' => $fields, 'value' => $value, 'mode' => (int) $mode, 'required' => $required]);
        }

        if ($select) {
            return $this->list_records(null, 0, $nocount);
        }

        return $this->result = $this->count();
    }

    public function count()
    {
        return new rcube_result_set(count($this->matched()), ($this->list_page - 1) * $this->page_size);
    }

    public function get_result()
    {
        return $this->result;
    }

    // one contact, whole: the card is fetched now for the photo and the vCard text the cache leaves out.
    // The ETag the fetch brings is what the next save of this contact is checked against, so the cache
    // learns it (and the card's fields) when it differs from what the listing had.
    public function get_record($id, $assoc = false)
    {
        $rec = $this->find($id);
        if (!$rec && !$this->checked) {   // a card newer than the cache: ask Radicale once
            $this->load(true);
            $rec = $this->find($id);
        }

        $this->result = null;
        if (!$rec) {
            return $assoc ? null : new rcube_result_set(0);
        }

        list($status, $body, $headers) = $this->request('GET', $rec['href']);
        if ($status == 200) {
            $etag = $headers['etag'] ?? $rec['etag'];
            if ($full = $this->record($rec['book'], $rec['href'], $etag, $body, true)) {
                if ($etag !== $rec['etag']) {
                    $this->remember($this->record($rec['book'], $rec['href'], $etag, $body));
                }
                $rec = $full;
            }
        }

        $this->result = new rcube_result_set(1);
        $this->result->add($rec);

        return $assoc ? $rec : $this->result;
    }

    // ---- groups: the contacts app's labels ------------------------------------------------------------

    // Roundcube narrows the listing, the search and the count to one group (0/null: none)
    public function set_group($group_id)
    {
        $this->group_id = $group_id ? (string) $group_id : null;
        $this->matched  = null;
    }

    // every label in use and every pending group, sorted; $search narrows by name the way rcube_contacts
    // does (SEARCH_STRICT the whole name, SEARCH_PREFIX its start, else anywhere in it)
    public function list_groups($search = null, $mode = 0)
    {
        $out = [];
        foreach ($this->group_names() as $name) {
            if ($search !== null && $search !== '' && !self::name_matches($name, (string) $search, (int) $mode)) {
                continue;
            }
            $out[] = ['ID' => self::id_of($name), 'name' => $name];
        }

        return $out;
    }

    // the group as listed (its spelling on the cards), or null for one no card carries and nobody made
    public function get_group($group_id)
    {
        $name = self::name_of($group_id);
        if ($name === null) {
            return null;
        }
        foreach ($this->group_names() as $known) {
            if (mb_strtolower($known) === mb_strtolower($name)) {
                return ['ID' => (string) $group_id, 'name' => $known];
            }
        }

        return null;
    }

    // the "Groups" tab of a contact: its labels, by group ID
    public function get_record_groups($id)
    {
        $out = [];
        if ($rec = $this->find_or_fetch($id)) {
            foreach (self::labels_of($rec) as $label) {
                $out[self::id_of($label)] = $label;
            }
        }

        return $out;
    }

    // a new group: a label of that name already in use is the group asked for; otherwise it waits as pending
    // until a card gets it (there is no card to write an empty label on). False with the error set when the
    // name is not a label name.
    public function create_group($name)
    {
        $name = $this->clean_label($name);
        if ($name === null) {
            return false;
        }
        if (($have = $this->group_named($name)) !== null) {
            return ['id' => self::id_of($have), 'name' => $have];
        }
        $this->set_pending(array_merge($this->pending(), [$name]));

        return ['id' => self::id_of($name), 'name' => $name];
    }

    // the label renamed on every card carrying it (merged into the new name's cards when that is a label
    // too), as the contacts app's labels page does; a pending group is just renamed. The new name, with the
    // new ID in $newid; false when a card could not be rewritten (the rest were).
    public function rename_group($group_id, $newname, &$newid)
    {
        $old = self::name_of($group_id);
        $new = $this->clean_label($newname);
        if ($old === null || $new === null) {
            return false;
        }
        if ($old === $new) {
            return $new;
        }

        $failed = 0;
        foreach ($this->carrying($old) as $rec) {
            $done = $this->relabel($rec, function ($labels) use ($old, $new) {
                $out = [];
                foreach ($labels as $l) {
                    $out[] = mb_strtolower($l) === mb_strtolower($old) ? $new : $l;
                }
                return $out;
            });
            if ($done === false) {
                $failed++;
            }
        }
        $this->set_pending(array_map(function ($l) use ($old, $new) {
            return mb_strtolower($l) === mb_strtolower($old) ? $new : $l;
        }, $this->pending()));

        if ($failed) {
            return false;
        }
        $newid = self::id_of($new);

        return $new;
    }

    // the label taken off every card carrying it -- the cards stay -- and off the pending groups; false when
    // a card could not be rewritten
    public function delete_group($group_id)
    {
        $name = self::name_of($group_id);
        if ($name === null) {
            return false;
        }

        $failed = 0;
        foreach ($this->carrying($name) as $rec) {
            if ($this->relabel($rec, function ($labels) use ($name) { return self::without($labels, $name); }) === false) {
                $failed++;
            }
        }
        $this->set_pending(self::without($this->pending(), $name));

        return $failed === 0;
    }

    // the label written onto each card that does not carry it yet (how many were); a card gone or changed
    // in that moment is skipped with the error set, as Roundcube expects
    public function add_to_group($group_id, $ids)
    {
        $name = self::name_of($group_id);
        if ($name === null) {
            $this->set_error(self::ERROR_SAVING, 'No such group.');
            return 0;
        }

        $added = 0;
        foreach (self::ids($ids) as $id) {
            $rec = $this->find_or_fetch($id);
            if (!$rec) {
                $this->set_error(self::ERROR_SAVING, 'This contact is no longer in the address book.');
                continue;
            }
            if (self::carries($rec, $name)) {
                continue;
            }
            if ($this->relabel($rec, function ($labels) use ($name) { return array_merge($labels, [$name]); })) {
                $added++;
            }
        }

        return $added;
    }

    // the label taken off each card carrying it (how many were)
    public function remove_from_group($group_id, $ids)
    {
        $name = self::name_of($group_id);
        if ($name === null) {
            $this->set_error(self::ERROR_SAVING, 'No such group.');
            return 0;
        }

        $removed = 0;
        foreach (self::ids($ids) as $id) {
            $rec = $this->find_or_fetch($id);
            if (!$rec || !self::carries($rec, $name)) {
                continue;
            }
            if ($this->relabel($rec, function ($labels) use ($name) { return self::without($labels, $name); })) {
                $removed++;
            }
        }

        return $removed;
    }

    // one card's labels changed and nothing else on it: the card as stored now is fetched, its CATEGORIES
    // line replaced by what $change makes of the categories (Starred is among them and comes back out), REV
    // bumped in place, PUT with If-Match on the ETag just fetched; the cache follows. True when written, null
    // when there was nothing to change, false with the error set when the card is gone or changed in that moment.
    private function relabel($rec, $change)
    {
        list($status, $body, $headers) = $this->request('GET', $rec['href']);
        if ($status == 404) {
            $this->remember($rec, true);
            $this->set_error(self::ERROR_SAVING, 'This contact was deleted somewhere else; its labels were not changed.');
            return false;
        }
        if ($status != 200 || empty($headers['etag'])) {
            $this->fail("GET of $rec[href] answered $status", 'The address book server did not hand the contact over (answered ' . $status . ').');
            return false;
        }
        $etag = $headers['etag'];

        list($version, $lines) = self::card_lines($body);
        $before = self::categories_of($lines);
        $after  = self::distinct($change($before));
        if ($after === $before) {
            $this->learn($rec, $etag, $body);
            return null;
        }

        if ($after) {
            self::put_line($lines, 'CATEGORIES', self::categories_line($after));
        }
        else {
            $lines = array_values(array_filter($lines, function ($l) { return self::prop_name($l) !== 'CATEGORIES'; }));
        }
        self::put_line($lines, 'REV', 'REV:' . (strpos($version, '4') === 0 ? gmdate('Ymd\THis\Z') : gmdate('Y-m-d\TH:i:s\Z')));
        $vcf = self::card_text($version, $lines);

        list($status, , $headers) = $this->request('PUT', $rec['href'], $vcf, null, ['If-Match: ' . $etag], 'text/vcard; charset=utf-8');
        if ($status == 412) {
            $this->forget_book($rec['book']);
            $this->set_error(self::ERROR_SAVING, 'This contact was changed somewhere else in that moment; its labels were left as they are. Try again.');
            return false;
        }
        if (!in_array($status, [200, 201, 204])) {
            $this->fail("PUT of $rec[href] answered $status", 'The address book server refused the change (answered ' . $status . ').');
            return false;
        }
        $this->learn($rec, $this->etag_after($rec['href'], $headers), $vcf);

        return true;
    }

    // every label in use -- the distinct CATEGORIES across the live cards, Starred left out, one spelling per
    // name (the first met) -- and the pending groups, in the contacts app's order
    private function group_names()
    {
        $names = [];
        foreach ($this->load() as $rec) {
            foreach (self::labels_of($rec) as $label) {
                $names[mb_strtolower($label)] = $names[mb_strtolower($label)] ?? $label;
            }
        }
        foreach ($this->pending() as $label) {
            $names[mb_strtolower($label)] = $names[mb_strtolower($label)] ?? $label;
        }
        uasort($names, function ($a, $b) { return strcmp(mb_strtolower($a), mb_strtolower($b)); });

        return array_values($names);
    }

    // the spelling on the cards of a label named so (any case), or null
    private function group_named($name)
    {
        foreach ($this->group_names() as $known) {
            if (mb_strtolower($known) === mb_strtolower($name)) {
                return $known;
            }
        }

        return null;
    }

    // the cards carrying a label, asked of Radicale now (a bulk rewrite should not miss a card labelled on a
    // phone a moment ago)
    private function carrying($name)
    {
        $out = [];
        foreach ($this->load(true) as $rec) {
            if (self::carries($rec, $name)) {
                $out[] = $rec;
            }
        }

        return $out;
    }

    private function find_or_fetch($id)
    {
        $rec = $this->find($id);
        if (!$rec && !$this->checked) {   // a card newer than the cache: ask Radicale once
            $this->load(true);
            $rec = $this->find($id);
        }

        return $rec;
    }

    // the groups made here that no card carries yet: the cache's list (none without a cache)
    private function pending()
    {
        if ($this->pending === null) {
            $cached = $this->cache_get();
            $this->pending = $cached ? self::distinct(array_filter((array) ($cached['pending'] ?? []), 'is_string')) : [];
        }

        return $this->pending;
    }

    // the pending groups set: one a card carries by now is a label and leaves the list; the cache keeps the rest
    private function set_pending($names)
    {
        $this->pending = self::still_pending($names, $this->load());
        if ($cached = $this->cache_get()) {
            $cached['pending'] = $this->pending;
            $this->cache_set($cached);
        }
    }

    private static function still_pending($names, $records)
    {
        $carried = [];
        foreach ($records as $rec) {
            foreach ((array) ($rec['categories'] ?? []) as $l) {
                $carried[mb_strtolower($l)] = true;
            }
        }
        $out = [];
        foreach (self::distinct(array_filter((array) $names, 'is_string')) as $name) {
            if (!isset($carried[mb_strtolower($name)])) {
                $out[] = $name;
            }
        }

        return $out;
    }

    // a label name as the contacts app takes one: whitespace run together, commas (the CATEGORIES separator)
    // made spaces, 1 to 100 characters, never Starred; null with the error set when it is not one
    private function clean_label($name)
    {
        $name = self::label($name);
        if ($name === null) {
            $this->set_error(self::ERROR_VALIDATE, 'A label name of 1 to ' . self::LABEL_MAX . ' characters is needed.');
        }
        else if (mb_strtolower($name) === mb_strtolower(self::STARRED)) {
            $this->set_error(self::ERROR_VALIDATE, 'The label Starred is the favorites of the contacts page.');
            $name = null;
        }

        return $name;
    }

    private static function label($name)
    {
        $name = (string) $name;
        if (!preg_match('//u', $name)) {
            return null;
        }
        $name = trim((string) preg_replace('/\s+/u', ' ', str_replace(',', ' ', $name)));

        return $name === '' || mb_strlen($name) > self::LABEL_MAX ? null : $name;
    }

    // a group's name from its ID -- id_of() undone; null for an ID that is not a label's (Starred's among them)
    private static function name_of($group_id)
    {
        $s = strtr((string) $group_id, '-_', '+/');
        if ($s === '' || !preg_match('#^[A-Za-z0-9+/]+$#', $s)) {
            return null;
        }
        $name = base64_decode($s . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
        if ($name === false || self::label($name) !== $name || mb_strtolower($name) === mb_strtolower(self::STARRED)) {
            return null;
        }

        return $name;
    }

    private static function name_matches($name, $search, $mode)
    {
        $name   = mb_strtolower($name);
        $search = mb_strtolower($search);
        if ($mode & self::SEARCH_STRICT) {
            return $name === $search;
        }
        if ($mode & self::SEARCH_PREFIX) {
            return strpos($name, $search) === 0;
        }

        return strpos($name, $search) !== false;
    }

    // a record's labels: its categories but Starred
    private static function labels_of($rec)
    {
        return self::without((array) ($rec['categories'] ?? []), self::STARRED);
    }

    private static function carries($rec, $name)
    {
        foreach ((array) ($rec['categories'] ?? []) as $l) {
            if (mb_strtolower($l) === mb_strtolower($name)) {
                return true;
            }
        }

        return false;
    }

    private static function without($labels, $name)
    {
        return array_values(array_filter($labels, function ($l) use ($name) { return mb_strtolower($l) !== mb_strtolower($name); }));
    }

    // one spelling per name (the first), empties out
    private static function distinct($labels)
    {
        $seen = [];
        $out  = [];
        foreach ($labels as $l) {
            if (!is_string($l) || $l === '' || isset($seen[mb_strtolower($l)])) {
                continue;
            }
            $seen[mb_strtolower($l)] = true;
            $out[] = $l;
        }

        return $out;
    }

    private static function ids($ids)
    {
        if (!is_array($ids)) {
            $ids = explode(',', (string) $ids);
        }

        return array_values(array_filter(array_map('trim', array_map('strval', $ids)), 'strlen'));
    }

    // the CATEGORIES of a card's lines as the contacts app reads them: every value of every CATEGORIES line,
    // split on unescaped commas, unescaped, whitespace run together, one spelling per name
    private static function categories_of($lines)
    {
        $out = [];
        foreach ($lines as $line) {
            if (self::prop_name($line) !== 'CATEGORIES') {
                continue;
            }
            foreach (self::split_unescaped(self::prop_value($line)) as $v) {
                $v = trim((string) preg_replace('/\s+/u', ' ', self::vcard_unescape($v)));
                if ($v !== '') {
                    $out[] = $v;
                }
            }
        }

        return self::distinct($out);
    }

    private static function categories_line($labels)
    {
        return 'CATEGORIES:' . implode(',', array_map([self::class, 'vcard_escape'], $labels));
    }

    private static function split_unescaped($value)
    {
        $out = [];
        $cur = '';
        for ($i = 0, $n = strlen($value); $i < $n; $i++) {
            $c = $value[$i];
            if ($c === '\\' && $i + 1 < $n) {
                $cur .= $c . $value[++$i];
            }
            else if ($c === ',') {
                $out[] = $cur;
                $cur   = '';
            }
            else {
                $cur .= $c;
            }
        }
        $out[] = $cur;

        return $out;
    }

    private static function vcard_unescape($s)
    {
        return preg_replace_callback('/\\\\(.)/su', function ($m) { return $m[1] === 'n' || $m[1] === 'N' ? "\n" : $m[1]; }, (string) $s);
    }

    private static function vcard_escape($s)
    {
        return strtr((string) $s, ['\\' => '\\\\', ',' => '\\,', ';' => '\;', "\n" => '\\n']);
    }

    // ---- writing ----------------------------------------------------------------------------------

    // what rcube_contacts asks too: addresses well-formed (the base class), and something to call the
    // contact by -- a name, a company, an email address or a phone number, as the contacts page requires
    public function validate(&$save_data, $autofix = false)
    {
        $valid = parent::validate($save_data, $autofix);

        if ($valid) {
            $named = '';
            foreach (['name', 'firstname', 'surname', 'organization'] as $col) {
                $named .= is_string($save_data[$col] ?? null) ? trim($save_data[$col]) : '';
            }
            if ($named === '' && !array_filter($this->get_col_values('email', $save_data, true))
                && !array_filter($this->get_col_values('phone', $save_data, true))) {
                $this->set_error(self::ERROR_VALIDATE, 'A name, a company, an email address or a phone number is needed to save a contact.');
                $valid = false;
            }
        }

        return $valid;
    }

    // a new card in the account's first address book: a fresh UUID for UID and file name, If-None-Match: *
    // (the record's ID when written; false with the error set). With $check, a contact already carrying one
    // of the addresses is not made again (what "add to address book" from a message asks). A record that
    // brings its own vCard text (Roundcube's import, a copy from its own book) keeps that card's other lines.
    public function insert($save_data, $check = false)
    {
        if (!is_array($save_data)) {
            return false;
        }

        if ($check) {
            $filter = $this->filter;
            foreach ($this->get_col_values('email', $save_data, true) as $email) {
                if ($email !== '' && $this->search('email', $email, self::SEARCH_STRICT, false)->count) {
                    $this->set_search_set($filter);
                    return false;
                }
            }
            $this->set_search_set($filter);
        }

        $book = $this->book_for_writes();
        if ($book === null) {
            return false;
        }

        $uid  = self::uuid();
        $href = $book . $uid . '.vcf';
        $vcf  = $this->compose(!empty($save_data['vcard']) && is_string($save_data['vcard']) ? $save_data['vcard'] : '', $save_data, $uid);

        list($status, , $headers) = $this->request('PUT', $href, $vcf, null, ['If-None-Match: *'], 'text/vcard; charset=utf-8');
        if ($status == 412) {   // a card of that name is there already: one chance in 2^122
            $this->set_error(self::ERROR_SAVING, 'The address book server has a card of that name already; try again.');
            return false;
        }
        if (!in_array($status, [200, 201, 204])) {
            $this->fail("PUT of a new card answered $status", 'The address book server refused the new contact (answered ' . $status . ').');
            return false;
        }

        $rec = $this->record($book, $href, $this->etag_after($href, $headers), $vcf);
        if (!$rec) {   // written, yet not a card rcube_vcard would list (no name, no address): not expected past validate()
            $this->forget_book($book);
            return self::id_of($href);
        }
        $this->remember($rec);

        return $rec['ID'];
    }

    // Roundcube's fields written onto the stored card, If-Match with the ETag of the version Roundcube last
    // showed; a change made elsewhere meanwhile is kept and the save refused (true when saved)
    public function update($id, $save_cols)
    {
        $rec = $this->find($id);
        if (!$rec && !$this->checked) {
            $this->load(true);
            $rec = $this->find($id);
        }
        if (!$rec) {
            $this->set_error(self::ERROR_SAVING, 'This contact is no longer in the address book.');
            return false;
        }

        list($status, $body, $headers) = $this->request('GET', $rec['href']);
        if ($status == 404) {
            $this->remember($rec, true);
            $this->set_error(self::ERROR_SAVING, 'This contact was deleted somewhere else; nothing was saved.');
            return false;
        }
        if ($status != 200) {
            $this->fail("GET of $rec[href] answered $status", 'The address book server did not hand the contact over (answered ' . $status . ').');
            return false;
        }

        $etag = $headers['etag'] ?? '';
        if ($etag === '' || $rec['etag'] === '') {   // Radicale always tells; without it nothing is overwritten blind
            $this->set_error(self::ERROR_SAVING, 'The address book server did not say which version this is; nothing was saved.');
            return false;
        }
        if ($etag !== $rec['etag']) {
            return $this->conflict($rec, $etag, $body);
        }

        $vcf = $this->compose($body, $save_cols, null);
        list($status, , $headers) = $this->request('PUT', $rec['href'], $vcf, null, ['If-Match: ' . $etag], 'text/vcard; charset=utf-8');
        if ($status == 412) {   // changed in the moment between the GET and the PUT
            return $this->conflict($rec);
        }
        if (!in_array($status, [200, 201, 204])) {
            $this->fail("PUT of $rec[href] answered $status", 'The address book server refused the change (answered ' . $status . ').');
            return false;
        }

        $this->learn($rec, $this->etag_after($rec['href'], $headers), $vcf);

        return true;
    }

    // changed on a phone or on the contacts page since Roundcube last looked: nothing overwritten, and the
    // cache learns the version saved there (fetched now unless given) so that the next look -- and the next
    // save -- are of it
    private function conflict($rec, $etag = null, $body = null)
    {
        if ($etag === null) {
            list($status, $body, $headers) = $this->request('GET', $rec['href']);
            if ($status == 404) {
                $this->remember($rec, true);
                $this->set_error(self::ERROR_SAVING, 'This contact was deleted somewhere else; nothing was saved.');
                return false;
            }
            $etag = $status == 200 ? ($headers['etag'] ?? '') : '';
        }
        $this->learn($rec, $etag, $body);
        $this->set_error(self::ERROR_SAVING, 'This contact was changed somewhere else after webmail last looked at it; nothing was overwritten. Open it again to see the saved version, then make your change on that.');
        return false;
    }

    // the card as Radicale has it now ($body, with $etag) takes the cached record's place; what is not a card
    // rcube_vcard would list (or was not had) leaves the book to be fetched again at the next look
    private function learn($rec, $etag, $body)
    {
        if ($etag !== '' && ($cur = $this->record($rec['book'], $rec['href'], $etag, (string) $body))) {
            $this->remember($cur);
        }
        else {
            $this->forget_book($rec['book']);
        }
    }

    // to the suite's trash, as the contacts app does: the card, stamped X-HEARTH-TRASHED, goes into the "Trash"
    // address book (made the first time), then leaves its own with If-Match. How many went; false with the
    // error set when none did. $force is Roundcube's "no undo wanted": there is none here either way.
    public function delete($ids, $force = true)
    {
        if (!is_array($ids)) {
            $ids = explode(',', (string) $ids);
        }

        $done = 0;
        foreach ($ids as $id) {
            if ($this->trash(trim((string) $id))) {
                $done++;
            }
        }

        return $done ?: false;
    }

    private function trash($id)
    {
        $rec = $this->find($id);
        if (!$rec && !$this->checked) {
            $this->load(true);
            $rec = $this->find($id);
        }
        if (!$rec) {
            $this->set_error(self::ERROR_SAVING, 'This contact is no longer in the address book.');
            return false;
        }

        list($status, $body, $headers) = $this->request('GET', $rec['href']);
        if ($status == 404) {   // gone already (deleted somewhere else): what was asked is so
            $this->remember($rec, true);
            return true;
        }
        if ($status != 200) {
            $this->fail("GET of $rec[href] answered $status", 'The address book server did not hand the contact over (answered ' . $status . ').');
            return false;
        }
        $etag = $headers['etag'] ?? '';
        if ($etag === '' || $rec['etag'] === '' || $etag !== $rec['etag']) {
            $this->learn($rec, $etag, $body);
            $this->set_error(self::ERROR_SAVING, 'This contact was changed somewhere else after webmail last looked at it; it was not deleted. Look at it again first.');
            return false;
        }

        $trash = $this->trash_book();
        if ($trash === null) {
            return false;
        }

        list($version, $lines) = self::card_lines($body);
        self::put_line($lines, 'X-HEARTH-TRASHED', 'X-HEARTH-TRASHED:' . gmdate('Y-m-d\TH:i:s\Z'));
        $vcf  = self::card_text($version, $lines);
        $file = basename($rec['href']);
        list($status) = $this->request('PUT', $trash . $file, $vcf, null, ['If-None-Match: *'], 'text/vcard; charset=utf-8');
        if ($status == 412) {   // a card of that name waits in the trash already (deleted, restored, deleted again): another name
            $file = preg_replace('/\.vcf$/', '', $file) . '-' . bin2hex(random_bytes(4)) . '.vcf';
            list($status) = $this->request('PUT', $trash . $file, $vcf, null, ['If-None-Match: *'], 'text/vcard; charset=utf-8');
        }
        if (!in_array($status, [200, 201, 204])) {
            $this->fail("PUT into the trash answered $status", 'The trash would not take the contact (the address book server answered ' . $status . ').');
            return false;
        }

        list($status) = $this->request('DELETE', $rec['href'], null, null, ['If-Match: ' . $etag]);
        if ($status == 412) {
            $this->forget_book($rec['book']);
            $this->set_error(self::ERROR_SAVING, 'This contact was changed somewhere else meanwhile; it is in the trash and still in its address book. Look at it again.');
            return false;
        }
        if (!in_array($status, [200, 202, 204, 404])) {
            $this->fail("DELETE of $rec[href] answered $status", 'The address book server would not take the contact out of its book (answered ' . $status . '); it is in the trash too.');
            return false;
        }

        $this->remember($rec, true);

        return true;
    }

    // ---- composing a card -------------------------------------------------------------------------

    // the stored card ($old; '' for a new one) with Roundcube's fields written onto it: the properties the
    // form owns (OWNED, and PHOTO when the form changed it) are replaced where the first of them stood, by the
    // lines rcube_vcard renders for the fields -- so a card written here reads back exactly as one of
    // Roundcube's own -- and every other line goes back out as it came in. ORG keeps the units a phone wrote
    // after the company. REV is bumped in place; UID is set for a new card. 3.0 for a new card, the old
    // card's own version otherwise (a 4.0 card stays 4.0, with its photo as a data: URI).
    private function compose($old, $save_data, $uid)
    {
        list($version, $lines) = self::card_lines($old);
        $v4 = strpos($version, '4') === 0;

        // Roundcube's rendering of the fields (name and email first, as rcube_vcard orders them)
        $card = new rcube_vcard();
        foreach ($save_data as $key => $values) {
            list($field, $section) = rcube_utils::explode(':', $key);
            if ($field === 'photo' || !in_array($field, $this->coltypes)) {
                continue;
            }
            if (is_object($values) && is_a($values, 'DateTime')) {
                $values = [$values];
            }
            foreach ((array) $values as $value) {
                if (isset($value)) {
                    $card->set($field, $value, $section);
                }
            }
        }
        if (!strlen(trim((string) ($save_data['name'] ?? '')))) {   // every card has an FN: the parts, else the address, the company or the number
            $fn = rcube_addressbook::compose_display_name($save_data, true);
            if (!strlen($fn)) {
                $phones = $this->get_col_values('phone', $save_data, true);
                $fn = trim((string) ($save_data['organization'] ?? '')) ?: (string) ($phones[0] ?? '');
            }
            $card->set('name', $fn);
        }

        $owned = self::OWNED;
        if (isset($save_data['photo'])) {
            $owned[] = 'PHOTO';
        }
        if ($uid !== null) {
            $owned[] = 'UID';
        }

        $keep     = [];
        $at       = null;
        $org_tail = null;
        foreach ($lines as $line) {
            $name = self::prop_name($line);
            if ($name === 'ORG' && $org_tail === null) {
                $org_tail = self::structured_tail(self::prop_value($line));
            }
            if (in_array($name, $owned, true) || $name === 'REV') {
                if ($at === null && $name !== 'REV') {
                    $at = count($keep);
                }
                continue;
            }
            $keep[] = $line;
        }

        $fresh = [];
        foreach (self::card_lines($card->export(false))[1] as $line) {
            $name = self::prop_name($line);
            if ($name === 'ORG' && $org_tail !== null) {
                $line .= ';' . $org_tail;
                $org_tail = null;
            }
            $fresh[] = $line;
        }
        if ($org_tail !== null && trim($org_tail, ';') !== '') {   // the company emptied, the units kept
            $fresh[] = 'ORG:;' . $org_tail;
        }
        if (isset($save_data['photo']) && is_string($save_data['photo']) && $save_data['photo'] !== '') {
            $fresh[] = self::photo_line($save_data['photo'], $v4);
        }

        array_splice($keep, $at ?? count($keep), 0, $fresh);

        if ($uid !== null) {
            if ($old === '') {
                array_unshift($keep, 'UID:' . $uid, 'PRODID:-//Hearth//webmail//EN');
            }
            else {
                self::put_line($keep, 'UID', 'UID:' . $uid);
            }
        }
        $keep[] = 'REV:' . ($v4 ? gmdate('Ymd\THis\Z') : gmdate('Y-m-d\TH:i:s\Z'));

        return self::card_text($uid !== null && $old === '' ? '3.0' : $version, $keep);
    }

    // the photo Roundcube's form uploaded (raw bytes, scaled by Roundcube) as the contacts app stores one:
    // ENCODING=b with its TYPE in a 3.0 card, a data: URI in a 4.0 one; a link stays a link
    private static function photo_line($photo, $v4)
    {
        if (preg_match('#^https?://\S+$#i', $photo)) {
            return $v4 ? 'PHOTO:' . $photo : 'PHOTO;VALUE=uri:' . $photo;
        }
        $mime = rcube_mime::image_content_type($photo);
        if ($v4) {
            return 'PHOTO:data:' . $mime . ';base64,' . base64_encode($photo);
        }

        return 'PHOTO;ENCODING=b;TYPE=' . strtoupper(substr($mime, strlen('image/'))) . ':' . base64_encode($photo);
    }

    // a card's text -> [version, property lines] (unfolded; BEGIN, VERSION and END taken out; '' -> 3.0, nothing)
    private static function card_lines($text)
    {
        $version = '3.0';
        $lines   = [];
        $text    = preg_replace("/\r?\n[ \t]/", '', str_replace("\r\n", "\n", (string) $text));
        foreach (explode("\n", $text) as $line) {
            $line = rtrim($line, "\r");
            if ($line === '' || preg_match('/^(?:BEGIN|END):VCARD\s*$/i', $line)) {
                continue;
            }
            if (preg_match('/^VERSION:\s*(\S+)/i', $line, $m)) {
                $version = $m[1];
                continue;
            }
            $lines[] = $line;
        }

        return [$version, $lines];
    }

    // the lines as a card: CRLF, folded at 75 octets without splitting a character (RFC 6350 and 2426)
    private static function card_text($version, $lines)
    {
        $out = "BEGIN:VCARD\r\nVERSION:" . $version . "\r\n";
        foreach ($lines as $line) {
            $out .= self::fold($line) . "\r\n";
        }

        return $out . "END:VCARD\r\n";
    }

    private static function fold($line)
    {
        $out = '';
        $n   = 0;
        for ($i = 0, $len = strlen($line); $i < $len; $i++) {
            $c = $line[$i];
            if ($n >= 75 && (ord($c) & 0xC0) !== 0x80) {   // never inside a multibyte character
                $out .= "\r\n ";
                $n = 1;
            }
            $out .= $c;
            $n++;
        }

        return $out;
    }

    // the property a line carries, upper-cased, without Apple's item1. group ('' for a line that is not one)
    private static function prop_name($line)
    {
        return preg_match('/^(?:[A-Za-z0-9-]+\.)?([A-Za-z0-9-]+)[;:]/', $line, $m) ? strtoupper($m[1]) : '';
    }

    // a line's value: what follows the first colon outside a quoted parameter (X-FOO;LABEL="a:b":value)
    private static function prop_value($line)
    {
        if (preg_match('/^[^:;]*(?:;(?:"[^"]*"|[^";:])*)*:/', $line, $m)) {
            return substr($line, strlen($m[0]));
        }

        return ($pos = strpos($line, ':')) !== false ? substr($line, $pos + 1) : '';
    }

    // replace the first line of that property (and drop any other) with the one given, or add it at the end
    private static function put_line(&$lines, $name, $line)
    {
        $out = [];
        $put = false;
        foreach ($lines as $l) {
            if (self::prop_name($l) === $name) {
                if (!$put) {
                    $out[] = $line;
                    $put = true;
                }
                continue;
            }
            $out[] = $l;
        }
        if (!$put) {
            $out[] = $line;
        }
        $lines = $out;
    }

    // of a structured value (ORG: company;unit;unit) what follows the first unescaped ';', or null when nothing does
    private static function structured_tail($value)
    {
        for ($i = 0, $len = strlen($value); $i < $len; $i++) {
            if ($value[$i] === '\\') {
                $i++;
            }
            else if ($value[$i] === ';') {
                return substr($value, $i + 1);
            }
        }

        return null;
    }

    private static function uuid()
    {
        $b    = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);

        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
    }

    // the ETag of what was just written: Radicale sends it with the PUT's answer; asked for when it did not
    private function etag_after($href, $headers)
    {
        if (!empty($headers['etag'])) {
            return $headers['etag'];
        }
        list($status, , $h) = $this->request('GET', $href);

        return $status == 200 ? ($h['etag'] ?? '') : '';
    }

    // ---- the records -------------------------------------------------------------------------------

    private function find($id)
    {
        $this->load();
        return isset($this->by_id[$id]) ? $this->records[$this->by_id[$id]] : null;
    }

    // every live card of the account, compact: the cache while it is fresh, else the books' ctags
    // checked against it and only a changed book fetched again
    private function load($force = false)
    {
        if ($this->records !== null && !$force) {
            return $this->records;
        }

        $cached = $this->cache_get();
        if ($cached && !$force && time() - $cached['at'] < self::FRESH_SECONDS) {
            return $this->set_records($cached['records']);
        }

        $this->checked = true;
        $books = $this->books();
        if ($books === null) {   // Radicale did not answer: what the cache has, or nothing
            return $this->set_records($cached ? $cached['records'] : []);
        }

        $records = [];
        $ctags   = [];
        foreach ($books as $href => $book) {
            $ctags[$href] = $book['ctag'];
            if ($cached && $book['ctag'] !== '' && ($cached['books'][$href] ?? null) === $book['ctag']) {
                foreach ($cached['records'] as $rec) {
                    if ($rec['book'] === $href) {
                        $records[] = $rec;
                    }
                }
                continue;
            }
            $cards = $this->cards($href);
            if ($cards === null) {
                return $this->set_records($cached ? $cached['records'] : []);
            }
            foreach ($cards as $card) {
                if ($rec = $this->record($href, $card['href'], $card['etag'], $card['vcf'])) {
                    $records[] = $rec;
                }
            }
        }

        $this->pending = self::still_pending($this->pending(), $records);
        $this->cache_set(['email' => $this->email, 'at' => time(), 'books' => $ctags, 'records' => $records, 'pending' => $this->pending]);

        return $this->set_records($records);
    }

    private function set_records($records)
    {
        $this->records = array_values($records);
        $this->by_id   = [];
        foreach ($this->records as $i => $rec) {
            $this->by_id[$rec['ID']] = $i;
        }
        $this->matched = null;

        return $this->records;
    }

    // a card as now stored (or gone, with $gone): the records in memory and in the cache follow at once, and
    // the book's ctag is forgotten so that the next check after the fresh minute fetches the book again
    private function remember($rec, $gone = false)
    {
        $this->load();
        unset($rec['photo'], $rec['vcard']);

        $records = [];
        foreach ($this->records as $r) {
            if ($r['ID'] !== $rec['ID']) {
                $records[] = $r;
            }
        }
        if (!$gone) {
            $records[] = $rec;
        }
        $this->set_records($records);

        $cached = $this->cache_get() ?: ['email' => $this->email, 'at' => time(), 'books' => []];
        $cached['records'] = $this->records;
        $cached['books'][$rec['book']] = '';
        $cached['pending'] = $this->pending = self::still_pending($this->pending(), $this->records);
        $this->cache_set($cached);
    }

    // a book changed under Roundcube's feet (a conflict, a write of unknown outcome): fetched again at the next look
    private function forget_book($href)
    {
        if ($cached = $this->cache_get()) {
            $cached['books'][$href] = '';
            $cached['at'] = 0;
            $this->cache_set($cached);
        }
        $this->records = null;
    }

    // a Roundcube record from a card: rcube_vcard's fields, the ID, and where the card lives
    private function record($book, $href, $etag, $vcf, $full = false)
    {
        $cards = rcube_vcard::import($vcf);
        if (empty($cards)) {   // not a card, or one without a name or an address
            return null;
        }

        $rec         = $cards[0]->get_assoc();
        $rec['ID']   = self::id_of($href);
        $rec['href'] = $href;
        $rec['etag'] = $etag;
        $rec['book'] = $book;
        // the labels and the favorite as the contacts app reads them (rcube_vcard's own 'groups' reading of
        // CATEGORIES is one string, not unescaped; the groups below work from this)
        $rec['categories'] = self::categories_of(self::card_lines($vcf)[1]);
        unset($rec['groups']);
        if ($full) {
            $rec['vcard'] = $vcf;
        }
        else {
            unset($rec['photo']);
        }

        return $rec;
    }

    // the record's ID: the card's path as URL-safe base64 -- stable, opaque, one path segment
    private static function id_of($href)
    {
        return rtrim(strtr(base64_encode($href), '+/', '-_'), '=');
    }

    private function cache_get()
    {
        if (!$this->cache) {
            return null;
        }
        $c = $this->cache->get('cards');
        if (is_array($c) && ($c['email'] ?? null) === $this->email && isset($c['at']) && ($c['v'] ?? 0) === self::CACHE_VERSION
            && is_array($c['records'] ?? null) && is_array($c['books'] ?? null)) {
            return $c;
        }

        return null;
    }

    private function cache_set($data)
    {
        if ($this->cache) {
            $data['v'] = self::CACHE_VERSION;
            $this->cache->set('cards', $data);
        }
    }

    // ---- matching and order --------------------------------------------------------------------------

    private function matched()
    {
        if ($this->matched !== null) {
            return $this->matched;
        }

        // the selected group (set_group): only the cards carrying that label; an ID that is not a label's, none
        $group = null;
        if ($this->group_id !== null && ($group = self::name_of($this->group_id)) === null) {
            return $this->matched = [];
        }

        $out = [];
        foreach ($this->load() as $rec) {
            if ($group !== null && !self::carries($rec, $group)) {
                continue;
            }
            if ($this->filter === null || $this->matches($rec, $this->filter)) {
                $out[] = $rec;
            }
        }
        $this->sort($out);

        return $this->matched = $out;
    }

    private function matches($rec, $f)
    {
        if (isset($f['ids'])) {
            return in_array($rec['ID'], $f['ids'], true);
        }

        $mode   = (int) ($f['mode'] ?? 0);
        $fields = $f['fields'] ?? '*';
        $value  = $f['value'] ?? '';

        foreach ((array) ($f['required'] ?? []) as $req) {
            if (!$this->values($rec, $req)) {
                return false;
            }
        }

        // the advanced search form: every field must match its value
        if (is_array($value)) {
            foreach ((array) $fields as $i => $col) {
                $val = isset($value[$i]) ? (string) $value[$i] : '';
                if (!strlen($val)) {
                    continue;
                }
                if (!$this->field_matches($rec, $col, mb_strtolower($val), $mode)) {
                    return false;
                }
            }
            return true;
        }

        // one string: every word of it in one of the fields ('*' = any field a text search looks at)
        $cols  = $fields === '*' ? $this->fulltext_cols : (array) $fields;
        $words = ($mode & self::SEARCH_STRICT) ? [(string) $value] : rcube_utils::tokenize_string((string) $value, 1);
        if (empty($words)) {
            $words = [(string) $value];
        }
        foreach ($words as $word) {
            $word = mb_strtolower($word);
            $hit  = false;
            foreach ($cols as $col) {
                if ($this->field_matches($rec, $col, $word, $mode)) {
                    $hit = true;
                    break;
                }
            }
            if (!$hit) {
                return false;
            }
        }

        return true;
    }

    // the mode bits (SEARCH_STRICT, SEARCH_PREFIX, else a substring) as rcube_addressbook compares them
    private function field_matches($rec, $col, $search, $mode)
    {
        foreach ($this->values($rec, $col) as $val) {
            if ($this->compare_search_value($col, $val, $search, $mode)) {
                return true;
            }
        }

        return false;
    }

    // a record's values for a column, whatever the subtype (email, email:home, email:work ...)
    private function values($rec, $col)
    {
        $out = [];
        foreach ($rec as $k => $v) {
            if ($k !== $col && strpos($k, $col . ':') !== 0) {
                continue;
            }
            foreach ((array) $v as $x) {
                if (is_array($x)) {   // an address: its parts
                    $x = array_filter($x, function ($s) { return is_string($s) && $s !== ''; });
                    if ($x) {
                        $out[] = $x;
                    }
                }
                else if (is_string($x) && $x !== '') {
                    $out[] = $x;
                }
            }
        }

        return $out;
    }

    // the configured order (addressbook_sort_col), keyed the way rcube_contacts orders its table: the
    // sort column, the other name, the display name, then the addresses -- run together, so a card
    // without a surname sorts by its name, not first
    private function sort(&$recs)
    {
        $col  = $this->sort_col ?: 'name';
        $cols = [$col];
        if ($col == 'firstname') {
            $cols[] = 'surname';
        }
        else if ($col == 'surname') {
            $cols[] = 'firstname';
        }
        if ($col != 'name') {
            $cols[] = 'name';
        }

        $keys = [];
        foreach ($recs as $i => $rec) {
            $k = '';
            foreach ($cols as $c) {
                $k .= isset($rec[$c]) && is_string($rec[$c]) ? $rec[$c] : '';
            }
            $k .= implode(',', rcube_addressbook::get_col_values('email', $rec, true));
            $keys[$i] = mb_strtolower($k);
        }

        if ($keys) {
            array_multisort($keys, $this->sort_order == 'DESC' ? SORT_DESC : SORT_ASC, SORT_STRING, $recs);
        }
    }

    // ---- Radicale ------------------------------------------------------------------------------------

    // the account's live address books, href => ['name', 'slug', 'ctag'], the trash left out; null when
    // Radicale did not answer as it should
    private function books()
    {
        $all = $this->all_books();
        if ($all === null) {
            return null;
        }

        return array_filter($all, function ($b) { return !$b['trash']; });
    }

    // every address book of the account, as Radicale lists them now; null when it did not answer as it should
    private function all_books($fresh = false)
    {
        if ($this->all_books !== null && !$fresh) {
            return $this->all_books;
        }

        list($status, $body) = $this->request('PROPFIND', $this->user_path(), self::PROPFIND_BOOKS, 1);
        if ($status == 404) {   // no address book yet
            return $this->all_books = [];
        }
        $xp = $status == 207 ? $this->xpath($body) : null;
        if (!$xp) {
            $this->fail("PROPFIND of the address books answered $status");
            return null;
        }

        $books = [];
        foreach ($xp->query('//D:response') as $resp) {
            if (!$xp->evaluate('count(.//D:resourcetype/CR:addressbook)', $resp)) {
                continue;
            }
            $href = $xp->evaluate('string(D:href)', $resp);
            if ($href === '') {
                continue;
            }
            $href = rtrim($href, '/') . '/';
            $slug = rawurldecode(basename($href));
            $name = $xp->evaluate('string(.//D:displayname)', $resp);
            if ($name === '') {
                $name = $slug;
            }
            $ctag = $xp->evaluate('string(.//CS:getctag)', $resp);
            if ($ctag === '') {
                $ctag = $xp->evaluate('string(.//D:sync-token)', $resp);
            }
            // the contacts app's trash is an address book named Trash (Hearth::Contacts::Book::is_trash)
            $books[$href] = ['name' => $name, 'slug' => $slug, 'ctag' => $ctag,
                'trash' => mb_strtolower($name) === 'trash' || mb_strtolower($slug) === 'trash'];
        }

        return $this->all_books = $books;
    }

    // where a new card goes: the account's first address book as the contacts app counts them (by name,
    // then slug), made as "Contacts" when there is none; null with the error set when Radicale would not
    private function book_for_writes()
    {
        $books = $this->all_books(true);
        if ($books === null) {
            return null;
        }
        $live = array_filter($books, function ($b) { return !$b['trash']; });
        if ($live) {
            uasort($live, function ($a, $b) {
                return strcmp(mb_strtolower($a['name']), mb_strtolower($b['name'])) ?: strcmp($a['slug'], $b['slug']);
            });
            return array_key_first($live);
        }

        return $this->make_book(self::BOOK_NAME, 'contacts');
    }

    // the trash, made the first time a contact is deleted here
    private function trash_book()
    {
        $books = $this->all_books(true);
        if ($books === null) {
            return null;
        }
        foreach ($books as $href => $b) {
            if ($b['trash']) {
                return $href;
            }
        }

        return $this->make_book(self::TRASH_NAME, 'trash');
    }

    private function make_book($name, $slug)
    {
        $href = $this->user_path() . rawurlencode($slug) . '/';
        list($status) = $this->request('MKCOL', $href, sprintf(self::MKCOL_BOOK, htmlspecialchars($name, ENT_XML1 | ENT_QUOTES, 'UTF-8')));
        if ($status != 201) {
            $this->fail("MKCOL of $href answered $status", 'The address book server would not make the "' . $name . '" address book (answered ' . $status . ').');
            return null;
        }
        $this->all_books = null;

        return $href;
    }

    // every card of an address book with its ETag; null when Radicale did not answer as it should
    private function cards($href)
    {
        list($status, $body) = $this->request('REPORT', $href, self::REPORT_CARDS, 1);
        $xp = $status == 207 ? $this->xpath($body) : null;
        if (!$xp) {
            $this->fail("REPORT of $href answered $status");
            return null;
        }

        $cards = [];
        foreach ($xp->query('//D:response') as $resp) {
            $vcf = $xp->evaluate('string(.//CR:address-data)', $resp);
            if ($vcf === '') {
                continue;
            }
            $cards[] = [
                'href' => $xp->evaluate('string(D:href)', $resp),
                'etag' => $xp->evaluate('string(.//D:getetag)', $resp),
                'vcf'  => $vcf,
            ];
        }

        return $cards;
    }

    private function user_path()
    {
        return '/' . rawurlencode($this->email) . '/';
    }

    // one request to Radicale as the account: [status, body, headers (names lower-cased)]; status 0 when it
    // did not answer at all. $extra: more header lines (If-Match ...); $type: the body's, XML by default.
    private function request($method, $path, $body = null, $depth = null, $extra = [], $type = 'application/xml; charset=utf-8')
    {
        $headers = ['X-Remote-User: ' . $this->email];
        if ($depth !== null) {
            $headers[] = 'Depth: ' . (int) $depth;
        }
        if ($body !== null) {
            $headers[] = 'Content-Type: ' . $type;
        }
        foreach ($extra as $h) {
            $headers[] = $h;
        }
        $context = stream_context_create(['http' => [
            'method'          => $method,
            'header'          => implode("\r\n", $headers),
            'content'         => (string) $body,
            'timeout'         => self::TIMEOUT,
            'ignore_errors'   => true,    // a 4xx/5xx answer is an answer, with its body
            'follow_location' => 0,
            'user_agent'      => 'hearth_contacts',
        ]]);

        $http_response_header = [];
        $data   = @file_get_contents($this->url . $path, false, $context);
        $status = 0;
        $got    = [];
        if (!empty($http_response_header[0]) && preg_match('#^HTTP/\S+\s+(\d{3})#', $http_response_header[0], $m)) {
            $status = (int) $m[1];
        }
        foreach ($http_response_header as $line) {
            if (($pos = strpos($line, ':')) !== false) {
                $got[strtolower(trim(substr($line, 0, $pos)))] = trim(substr($line, $pos + 1));
            }
        }

        return [$status, $data === false ? '' : $data, $got];
    }

    // a DAV answer as XPath, with the namespaces the answers use; nothing fetched from the network
    private function xpath($xml)
    {
        if ($xml === '') {
            return null;
        }
        $doc  = new DOMDocument();
        $prev = libxml_use_internal_errors(true);
        $ok   = $doc->loadXML($xml, LIBXML_NONET | LIBXML_NOWARNING | LIBXML_NOERROR);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
        if (!$ok) {
            return null;
        }

        $xp = new DOMXPath($doc);
        $xp->registerNamespace('D', 'DAV:');
        $xp->registerNamespace('CR', 'urn:ietf:params:xml:ns:carddav');
        $xp->registerNamespace('CS', 'http://calendarserver.org/ns/');

        return $xp;
    }

    // Radicale did not answer as it should: the source says so ($why for the person, when the plain "did not
    // answer" would mislead), Roundcube's errors log hears it once
    private function fail($why, $message = 'The address book server did not answer')
    {
        $this->set_error(self::ERROR_NO_CONNECTION, $message);
        if ($this->failed) {
            return;
        }
        $this->failed = true;
        rcube::raise_error([
            'code'    => 600,
            'file'    => __FILE__,
            'line'    => __LINE__,
            'message' => 'hearth_contacts: ' . $why . ' (' . $this->url . ')',
        ], true, false);
    }
}
EOT
sub sso_plugin_apply ($self, $on) {
    my ($dir, $link, $files, @changed) = ($self->sso_plugin_dir, $self->plugins_link_dir . '/hearth_sso', sso_plugin_files());
    if ($on) {
        return () unless -d $self->plugins_dir;   # Roundcube not installed yet: the next apply
        my @wrote;
        for my $name (sort keys %$files) {
            my $path = "$dir/$name";
            next if -f $path && slurp($path) eq $files->{$name};
            unless ($self->dry_run) { make_path($path =~ s{/[^/]+$}{}r, { mode => 0755 }); spew_atomic($path, $files->{$name}, 0644) }
            push @wrote, $name;
        }
        push @changed, "wrote the hearth_sso plugin in $dir (" . join(', ', @wrote) . "): sign-out through the suite, the account menu behind the logo, dark by default, the suite's address book" if @wrote;
        if (-d $self->plugins_link_dir && $self->plugins_link_dir ne $self->plugins_dir && !-e $link) {
            symlink $dir, $link unless $self->dry_run;
            push @changed, "linked $link";
        }
    }
    elsif (grep { -f "$dir/$_" } keys %$files) {
        unless ($self->dry_run) {
            unlink "$dir/$_" for keys %$files;
            rmdir "$dir/localization"; rmdir $dir;   # only when nothing else is in them
            unlink $link if -l $link;
        }
        push @changed, "removed $dir (the hearth_sso plugin)";
    }
    return @changed;
}

# hearth account deprovision: Roundcube's rows for the account in the roundcube database -- its user row, and
# by cascade its preferences, identities, Roundcube's own address book and the caches (the suite's address-book
# cache among them). Through the roundcube role over the network, as Roundcube itself connects, so it works
# where the database is on another node. Nothing to say before webmail was first prepared (no password yet).
sub roundcube_dbh ($self) {
    return $self->{roundcube_dbh} if $self->{roundcube_dbh};
    my $pwf = $self->password_file;
    return undef unless -f $pwf;
    my $s = Hearth::DB::Client::settings($self->config->load);
    require DBI;
    my $dbh = eval { DBI->connect("dbi:Pg:dbname=roundcube;host=$s->{host};port=$s->{port};connect_timeout=5", 'roundcube', read_secret($pwf), { RaiseError => 1, PrintError => 0, AutoCommit => 1 }) }
        or die "cannot connect to the roundcube database on $s->{host}:$s->{port}: " . errmsg($@ || $DBI::errstr // 'unknown error') . "\n";
    return $self->{roundcube_dbh} = $dbh;
}
sub account_objects ($self, $email, %o) {     # %o: account_id, as hearth account deprovision hands every hook (not needed: the user row is named by the address)
    my $dbh = eval { $self->roundcube_dbh } or return ();
    my ($id, $n) = $dbh->selectrow_array('SELECT u.user_id, (SELECT count(*) FROM identities i WHERE i.user_id = u.user_id) FROM users u WHERE lower(u.username) = ?', undef, lc $email);
    return () unless defined $id;
    return ({ what => 'Roundcube rows', path => "roundcube user #$id", detail => "user #$id of the roundcube database: preferences, $n identit" . ($n == 1 ? 'y' : 'ies') . ", its own address book, caches" });
}
sub account_purge ($self, $email, %o) {
    my $dbh = $self->roundcube_dbh or return ();
    my $n = $dbh->do('DELETE FROM users WHERE lower(username) = ?', undef, lc $email);
    return () unless $n && $n > 0;
    return ("removed Roundcube's rows for $email from the roundcube database (the user, preferences, identities, its own address book, caches)");
}
# the admin page's Delete and `hearth account deprovision --purge` on a node without the webmail (docs/fleet.md "Admin
# requests"; the worker is hearth fleet requests): webmail.purge-account { email, account_id } -- the account's Roundcube
# user row and, by cascade, its identities, preferences, address book and caches. Any webmail node takes it: the rows are
# in the suite's one roundcube database.
sub admin_requests ($self) {
    return ('webmail.purge-account' => { summary => "remove a deleted account's Roundcube rows (its user, identities, preferences, address book, caches) from the roundcube database", code => 'request_purge_account' });
}
sub request_purge_account ($self, $args = {}) {
    my $email = $args->{email} // die "webmail.purge-account: no email given\n";
    die "webmail.purge-account: '$email' is not an email address\n" unless $email =~ /^[^\s@\/]+@[^\s@\/]+$/;
    die "webmail.purge-account: the roundcube database cannot be reached from this node (no webmail password here yet: sudo hearth apply)\n" unless -f $self->password_file;
    my @gone = $self->account_purge($email, account_id => $args->{account_id});
    return @gone ? @gone : ("no Roundcube rows for $email in the roundcube database");
}

# ---- identities: Roundcube's identities filled in by Hearth (docs/webmail.md "Identities") ---------------------------
# One identity for every address the account may write from (identity.from_addresses, schema identity 017: its own address
# as the default, its aliases, <local>@<domain> for each catch-all of its; the masked addresses at its own domain are no row
# each -- the plugin allows any of them typed by hand). The work is one function in the roundcube database, so the plugin's
# sign-in hook and `hearth webmail sync-identities` do the same thing: hearth_sync_identities(username, rows) adds what is
# missing (never a second row for an address the person has, live, made by anyone; never again one the person deleted),
# tags what it made in hearth_identities, and drops (Roundcube's own soft delete) a tagged row whose address is no longer the
# account's -- never the default, never a row the person made. Names, signatures and reply-tos are never written over,
# but for an empty name on a row nobody changed since its user was made (Roundcube's own first identity): the display name,
# once (the row is tagged then).
use constant IDENTITIES_VERSION => 3;
sub roundcube_identities_sql { return <<'EOT' =~ s/\@VERSION\@/IDENTITIES_VERSION/ger }
-- Managed by hearth (webmail feature): the identities Hearth makes in Roundcube, and the sync that makes them.
CREATE TABLE IF NOT EXISTS hearth_identities (
    identity_id integer     PRIMARY KEY REFERENCES identities (identity_id) ON DELETE CASCADE ON UPDATE CASCADE,
    user_id     integer     NOT NULL REFERENCES users (user_id) ON DELETE CASCADE ON UPDATE CASCADE,
    address     text        NOT NULL,
    made_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS hearth_identities_user_idx ON hearth_identities (user_id);
CREATE OR REPLACE FUNCTION hearth_sync_identities(p_username text, p_rows jsonb) RETURNS integer
LANGUAGE plpgsql AS $fn$
-- hearth-identities v@VERSION@
DECLARE
    v_uid  integer;
    v_id   integer;
    v_n    integer := 0;
    r      record;
    v_want text[];
BEGIN
    SELECT array_agg(DISTINCT lower(x->>'address')) INTO v_want FROM jsonb_array_elements(coalesce(p_rows, '[]'::jsonb)) x
     WHERE coalesce(x->>'address', '') <> '';
    IF v_want IS NULL THEN
        RETURN 0;          -- nothing known of the account: nothing added, nothing dropped
    END IF;
    FOR v_uid IN SELECT u.user_id FROM users u WHERE lower(u.username) = lower(p_username) ORDER BY u.user_id FOR UPDATE LOOP
        FOR r IN SELECT DISTINCT ON (lower(x->>'address')) lower(x->>'address') AS address, left(coalesce(x->>'name', ''), 128) AS name,
                        coalesce((x->>'default')::boolean, false) AS dflt
                   FROM jsonb_array_elements(p_rows) x WHERE coalesce(x->>'address', '') <> '' AND length(x->>'address') <= 128
                  ORDER BY lower(x->>'address') LOOP
            -- a row with no name that nobody changed since its user was made (the one Roundcube makes at the first sign-in,
            -- name ''): the account's display name, once -- the row is tagged then, so a name the person clears later stays
            -- cleared; a name anyone typed, or a row edited since, is never written over
            FOR v_id IN UPDATE identities i SET name = r.name, changed = now() FROM users u
                         WHERE u.user_id = v_uid AND i.user_id = v_uid AND i.del = 0 AND lower(i.email) = r.address AND coalesce(i.name, '') = ''
                           AND r.name <> '' AND coalesce(i.changed, u.created) <= u.created + interval '1 minute'
                           AND NOT EXISTS (SELECT 1 FROM hearth_identities h WHERE h.identity_id = i.identity_id)
                     RETURNING i.identity_id LOOP
                INSERT INTO hearth_identities (identity_id, user_id, address) VALUES (v_id, v_uid, r.address) ON CONFLICT (identity_id) DO NOTHING;
                v_n := v_n + 1;
            END LOOP;
            CONTINUE WHEN EXISTS (SELECT 1 FROM identities i WHERE i.user_id = v_uid AND i.del = 0 AND lower(i.email) = r.address);
            CONTINUE WHEN EXISTS (SELECT 1 FROM hearth_identities h WHERE h.user_id = v_uid AND h.address = r.address);   -- made once, deleted by the person
            INSERT INTO identities (user_id, changed, del, standard, name, email)
                 VALUES (v_uid, now(), 0, CASE WHEN r.dflt AND NOT EXISTS (SELECT 1 FROM identities s WHERE s.user_id = v_uid AND s.del = 0 AND s.standard = 1) THEN 1 ELSE 0 END,
                         r.name, r.address)
              RETURNING identity_id INTO v_id;
            INSERT INTO hearth_identities (identity_id, user_id, address) VALUES (v_id, v_uid, r.address);
            v_n := v_n + 1;
        END LOOP;
        FOR v_id IN SELECT h.identity_id FROM hearth_identities h JOIN identities i ON i.identity_id = h.identity_id
                     WHERE h.user_id = v_uid AND lower(i.email) = h.address AND NOT (h.address = ANY (v_want)) LOOP
            UPDATE identities SET del = 1, changed = now() WHERE identity_id = v_id AND del = 0 AND standard = 0;
            IF FOUND THEN v_n := v_n + 1; END IF;
            DELETE FROM hearth_identities WHERE identity_id = v_id
               AND EXISTS (SELECT 1 FROM identities i WHERE i.identity_id = v_id AND i.del = 1);
        END LOOP;
    END LOOP;
    RETURN v_n;
END
$fn$;
EOT
# the query that says whether the roundcube database has this version of the function
sub roundcube_identities_probe { return "SELECT count(*) FROM pg_proc WHERE proname = 'hearth_sync_identities' AND prosrc LIKE '%hearth-identities v" . IDENTITIES_VERSION . "\n%'" }

# the rows hearth_sync_identities takes for one account: [ { address, name, default } ] from identity.from_addresses (the
# suite's database), only the ones with an identity address; [] for an address that is no active account. No list of
# mail domains is passed: the account's own domain counts as served, as in the plugin (a webmail node rarely carries the list)
sub identity_rows ($self, $email) {
    require Hearth::Webmail::Identities;
    return Hearth::Webmail::Identities::sync_rows($self->identity->dbh, $email);
}
# prepare's part: hearth_sync_identities() of this version in the roundcube database (as the roundcube role, which owns it),
# and EXECUTE on identity.from_addresses() and identity.may_send_from() for the roundcube role -- as the superuser, like the
# Roundcube schema; without one here, said and not checked
sub identities_prepare ($self, $db, $su, $cfg) {
    return ('remote database: hearth_sync_identities() in database roundcube and EXECUTE on identity.from_addresses() and identity.may_send_from() for the roundcube role are made by a webmail node that reaches the superuser; not checked from here') unless $su;
    my @c;
    my $s = Hearth::DB::Client::settings($cfg);
    unless (($db->superuser_value(roundcube_identities_probe(), 'roundcube') || 0) + 0) {
        $db->superuser_sql("SET ROLE roundcube;\n" . roundcube_identities_sql(), 'roundcube') unless $self->dry_run;
        push @c, "made hearth_sync_identities() in database roundcube (Roundcube's identities filled in from the account's addresses at each sign-in)";
    }
    my $fns = ($db->superuser_value("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'identity' AND p.proname IN ('from_addresses', 'may_send_from')", $s->{name}) || 0) + 0;
    if ($fns < 2) { push @c, 'identity.from_addresses() is not in the database yet (the identity feature migrates it on apply): Roundcube\'s identities are not filled in until then' }
    elsif (!(($db->superuser_value("SELECT has_function_privilege('roundcube', 'identity.from_addresses(text, text[])', 'EXECUTE') AND has_function_privilege('roundcube', 'identity.may_send_from(text, text, text[])', 'EXECUTE')", $s->{name}) // '') =~ /^(t|1|true)$/)) {
        $db->superuser_sql("GRANT USAGE ON SCHEMA identity TO roundcube;\nGRANT EXECUTE ON FUNCTION identity.from_addresses(text, text[]) TO roundcube;\nGRANT EXECUTE ON FUNCTION identity.may_send_from(text, text, text[]) TO roundcube;\n", $s->{name}) unless $self->dry_run;
        push @c, 'let the roundcube role call identity.from_addresses() and identity.may_send_from()';
    }
    # the suite's own role (the one every daemon connects as) on Roundcube's users and identities, for the API's mail-identity-*
    # abilities and the account page's "Your identities" (Hearth::Webmail::Identities): read, add, change -- never delete a row
    push @c, $self->identities_grant($db, $s);
    return @c;
}
# the grants of the suite's role in database roundcube (docs/webmail.md "Your identities, over the API and on the account page");
# each privilege asked on its own (has_table_privilege with a list answers true when ANY is held)
sub identities_grant_sql ($role) {
    return "GRANT CONNECT ON DATABASE roundcube TO $role;\nGRANT SELECT, INSERT, UPDATE ON users, identities TO $role;\n"
         . "GRANT SELECT, INSERT, DELETE ON hearth_identities TO $role;\nGRANT USAGE, SELECT ON SEQUENCE users_seq, identities_seq TO $role;\n";
}
sub identities_grant_probe ($role) {
    # a table not made yet (a dry run before the first apply) reads as not granted, never as an error
    return "SELECT CASE WHEN to_regclass('public.hearth_identities') IS NULL OR to_regclass('public.identities') IS NULL THEN false ELSE " . join(' AND ', "has_database_privilege('$role', 'roundcube', 'CONNECT')",
        (map { my ($t, $p) = @$_; "has_table_privilege('$role', '$t', '$p')" } [users => 'SELECT'], [users => 'INSERT'], [users => 'UPDATE'], [identities => 'SELECT'], [identities => 'INSERT'], [identities => 'UPDATE'],
                                                                         [hearth_identities => 'SELECT'], [hearth_identities => 'INSERT'], [hearth_identities => 'DELETE']),
        "has_sequence_privilege('$role', 'users_seq', 'USAGE')", "has_sequence_privilege('$role', 'identities_seq', 'USAGE')") . ' END';
}
sub identities_grant ($self, $db, $s) {
    my $role = $s->{user} // 'hearth';
    return () unless $role =~ /^[a-z_][a-z0-9_]*$/ && $role ne 'roundcube';
    return () if (($db->superuser_value(identities_grant_probe($role), 'roundcube') // '') =~ /^(t|1|true)$/);
    $db->superuser_sql(identities_grant_sql($role), 'roundcube') unless $self->dry_run;
    return ("let the suite's role $role read and change Roundcube's identities (the API's mail-identity-* abilities, the account page's Your identities)");
}
# one account's identities in sync: how many rows were added or dropped
sub sync_identities ($self, $email) {
    my $rows = $self->identity_rows($email);
    return 0 unless @$rows;
    my ($n) = $self->roundcube_dbh->selectrow_array('SELECT hearth_sync_identities(?, ?::jsonb)', undef, $email, JSON::PP->new->canonical->encode($rows));
    return $n // 0;
}
sub cmd_sync_identities ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth webmail sync-identities [<email>]\n" if @args > 1;
    my $dbh = $self->roundcube_dbh or die "webmail is not set up here yet (no password for the roundcube role): sudo hearth apply\n";
    die "the roundcube database has no hearth_sync_identities() of this version yet: sudo hearth apply on a webmail node that reaches the database's superuser\n"
        unless ($dbh->selectrow_array(roundcube_identities_probe()))[0];
    my @who = @args ? (lc $args[0]) : map { lc } @{ $dbh->selectcol_arrayref('SELECT DISTINCT lower(username) FROM users ORDER BY 1') };
    my ($all, $bad) = (0, 0);
    for my $email (@who) {
        my $n = eval { $self->sync_identities($email) };
        if (!defined $n) { $bad++; $self->say("$email: " . errmsg($@)); next }
        $all += $n;
        $self->say("$email: " . ($n ? "$n identit" . ($n == 1 ? 'y' : 'ies') . ' added or dropped' : 'in sync'));
    }
    $self->say(scalar(@who) . ' account' . (@who == 1 ? '' : 's') . ", $all change" . ($all == 1 ? '' : 's')) if @who != 1;
    return $bad ? 1 : 0;
}

sub data ($self) {
    my @d;
    push @d, { what => "the roundcube role's password", path => $self->password_file } if -f $self->password_file;
    push @d, { what => "Roundcube's session key", path => $self->des_key_file } if -f $self->des_key_file;
    push @d, { what => "Roundcube's OAuth client secret", path => $self->oauth_secret_file } if -f $self->oauth_secret_file;
    push @d, { what => 'the roundcube database (address books, settings) and the roundcube role', db => 1 };
    return @d;
}

sub prepare ($self) {
    my @changed;
    my $cfg = $self->config->load;
    die "webmail: no database configured yet (hearth enable db)\n" unless ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    die NEEDS_MAIL . "\n" unless $self->mail_remote || $self->mail_here;   # before anything is made: where the mail is
    my ($pwf, $desf) = ($self->password_file, $self->des_key_file);
    my ($pw, $new_pw);
    if (-f $pwf) { $pw = read_secret($pwf) } else { $pw = _random(32); write_secret($pwf, $pw) unless $self->dry_run; push @changed, "wrote $pwf"; $new_pw = 1 }
    my $des;
    if (-f $desf) { $des = read_secret($desf) } else { $des = _random(24); write_secret($desf, $des) unless $self->dry_run; push @changed, "wrote $desf (session key)" }
    # the OAuth client: a secret of its own, registered with the login service when the identity schema has the tables
    my $oauth;
    if ($self->oauth_wanted) {
        my $sf = $self->oauth_secret_file;
        my $secret;
        if (-f $sf) { $secret = read_secret($sf) } else { $secret = _random(48); write_secret($sf, $secret) unless $self->dry_run; push @changed, "wrote $sf (the OAuth client secret)" }
        my $tables = $self->oauth_tables;
        if ($tables) {
            my $id = $self->identity;
            my $have = $id->oauth_client($self->oauth_client_id);
            my $want = { name => $self->title, secret_hash => sha256_hex($secret), redirect_uri => $self->oauth_redirect_uri };
            if (!$have || grep { ($have->{$_} // '') ne $want->{$_} } keys %$want) {
                $id->set_oauth_client(client_id => $self->oauth_client_id, name => $want->{name}, secret => $secret, redirect_uri => $want->{redirect_uri}) unless $self->dry_run;
                push @changed, ($have ? 'updated' : 'registered') . ' Roundcube as an OAuth client of the login service (sign in once for the suite)';
            }
            $oauth = $secret;
        }
        elsif (!defined $tables && $self->sso_plugin_ready) {
            $oauth = $secret;   # the database could not be asked: the plugin stays as it is (check() reports the database)
            push @changed, 'the database could not be asked about the login\'s OAuth tables: Roundcube keeps signing in through the suite as before';
        }
        # else: no OAuth tables yet (an older identity schema) -- check() says so, Roundcube keeps its own form
    }
    # the roundcube role, database and schema, on the suite's cluster wherever it is (Hearth::DB, "for other
    # modules"; docs/db.md "Roles of the features on a shared database"): the role with this node's password
    # (the same on every webmail node: export | import), the rest as the superuser when this node reaches one
    my $db = $self->{db} // $self->cli->module('db');
    push @changed, $db->ensure_role('roundcube', password => $pw, new => $new_pw, file => $pwf);
    my ($su, $why) = $db->superuser_access;
    if ($su) {
        my $has_db = ($db->superuser_value("SELECT count(*) FROM pg_database WHERE datname = 'roundcube'") // 0) + 0;
        unless ($has_db) {
            $db->superuser_sql("CREATE DATABASE roundcube OWNER roundcube TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8';\n") unless $self->dry_run;
            push @changed, 'created database roundcube' . ($su->{via} eq 'remote' ? " on $su->{host}" : '');
        }
        my $has_schema = ($db->superuser_value("SELECT count(*) FROM information_schema.tables WHERE table_name = 'users' AND table_schema = 'public'", 'roundcube') // 0) + 0;
        unless ($has_schema) {
            my $file = $self->schema_sql;
            die "webmail: the Roundcube schema file $file is missing (is roundcube-core installed?)\n" unless -f $file;
            $db->superuser_sql("SET ROLE roundcube;\n" . slurp($file), 'roundcube') unless $self->dry_run;
            push @changed, "loaded the Roundcube schema into database roundcube";
        }
    }
    else { push @changed, "remote database: the roundcube database and schema must exist already (the node that made the roundcube role made them); not checked from here: $why" }
    push @changed, $self->sso_plugin_apply(defined $oauth), $self->write_conf($pw, $des, $oauth);
    # Settings > Password: through identity.set_password(), which the identity feature's migration brings;
    # the roundcube role may call it and nothing else
    my $pconf = $self->password_conf_path;
    if ($self->password_plugin && !$self->password_plugin_ready) {
        push @changed, 'roundcube-plugins is not installed yet (sudo hearth apply installs it): until then passwords change on the account page, not in Roundcube';
    }
    elsif ($self->password_plugin) {
        if ($su) {
            my $s = Hearth::DB::Client::settings($cfg);
            my $has = ($db->superuser_value("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'identity' AND p.proname = 'set_password'", $s->{name}) // 0) + 0;
            if (!$has) { push @changed, 'identity.set_password() is not in the database yet (the identity feature migrates it on apply): Roundcube cannot change passwords until then' }
            elsif (!(($db->superuser_value("SELECT has_function_privilege('roundcube', 'identity.set_password(text, text)', 'EXECUTE')", $s->{name}) // '') =~ /^(t|1|true)$/)) {
                $db->superuser_sql("GRANT USAGE ON SCHEMA identity TO roundcube;\nGRANT EXECUTE ON FUNCTION identity.set_password(text, text) TO roundcube;\n", $s->{name}) unless $self->dry_run;
                push @changed, 'let the roundcube role call identity.set_password()';
            }
        }
        else { push @changed, 'remote database: the roundcube role must be allowed to EXECUTE identity.set_password(text, text) there (the node that made the role granted it); not checked from here' }
        my $ptext = $self->password_plugin_conf($pw);
        if (!-f $pconf || slurp($pconf) ne $ptext) {
            unless ($self->dry_run) {
                make_path($self->roundcube_dir . '/plugins/password');
                spew_atomic($pconf, $ptext, 0640);
                my $gid = (getgrnam('www-data'))[2];
                chown 0, $gid, $pconf if defined $gid && $> == 0;
            }
            push @changed, "wrote $pconf (Settings > Password changes the account password in identity)";
        }
    }
    elsif (-f $pconf && slurp($pconf) =~ m{^// Managed by hearth \(webmail feature\)}m) {
        unlink $pconf unless $self->dry_run;
        push @changed, "removed $pconf (features.webmail.password is off)";
    }
    # the identities (docs/webmail.md "Identities"): the sync in the roundcube database, and the two identity functions the
    # plugin asks -- with the suite's sign-in only (the plugin is there only then)
    push @changed, $self->identities_prepare($db, $su, $cfg) if defined $oauth;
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

# config.inc.php, when it differs from what the config says now (readable by php-fpm's group, nobody else)
sub write_conf ($self, $pw, $des, $oauth) {
    my $conf = $self->roundcube_dir . '/config.inc.php';
    my $text = $self->roundcube_conf($pw, $des, $oauth);
    return () if -f $conf && slurp($conf) eq $text;
    unless ($self->dry_run) {
        make_path($self->roundcube_dir);
        spew_atomic($conf, $text, 0640);
        my $gid = (getgrnam('www-data'))[2];
        chown 0, $gid, $conf if defined $gid && $> == 0;
    }
    return ("wrote $conf");
}

# config.inc.php names what other features bring -- the account menu's apps, Radicale's address for the
# suite's address book -- so after a partial apply (hearth enable calendar) it is rendered again from what
# prepare left on disk, and webmail follows without a hand on it. Nothing of the database here: prepare's.
sub reconcile_after_others { 1 }
sub reconcile ($self) {
    my ($pwf, $desf, $sf) = ($self->password_file, $self->des_key_file, $self->oauth_secret_file);
    return () unless -f $pwf && -f $desf;   # never prepared here: prepare's turn
    my $oauth;
    if ($self->oauth_wanted && -f $sf) {
        my $tables = $self->oauth_tables;
        $oauth = read_secret($sf) if $tables || (!defined $tables && $self->sso_plugin_ready);   # unknown right now: no flip
    }
    return ($self->sso_plugin_apply(defined $oauth), $self->write_conf(read_secret($pwf), read_secret($desf), $oauth));
}

# probe the site the way the web feature serves it: over TLS once the node has a certificate
sub tls ($self) { my $w = eval { $self->cli->module('web') }; return ($w && $w->can('tls') && $w->tls) ? 1 : 0 }
sub url ($self) { return ($self->tls ? 'https' : 'http') . '://' . $self->host . '/' }

sub health ($self) {
    my $host = $self->host;
    # ask nginx on this machine for the webmail host
    my $res = $self->{http} ? $self->{http}->($host) : Hearth::Util::http_get(host => $host, path => '/', peer => '127.0.0.1', ($self->tls ? (port => 443, ssl => 1) : ()));
    # signing in through the login service: Roundcube answers a stranger with a redirect to /oauth/authorize
    return { up => 1, via_login => 1 } if ($res->{status} // 0) =~ /^30[1278]$/ && (($res->{headers} // {})->{location} // '') =~ m{/oauth/authorize};
    return { up => 0, error => "HTTP $res->{status} $res->{reason}" } unless $res->{success};
    return { up => 0, error => 'answers, but not Roundcube' } unless ($res->{content} // '') =~ /roundcube/i;
    my ($ver) = ($res->{content} // '') =~ /rcversion["']?\s*[:=]\s*["']?(\d[\d.]*)/;
    return { up => 1, version => $ver };
}

sub status_text ($self) {
    my $h = $self->health;
    my $mh = $self->mail_host;   # the mail elsewhere is named; the mail feature here goes without saying
    return ($h->{up} ? 'answering at ' . $self->url . ($h->{via_login} ? ', signs in through the login service' : '') . (defined $self->php_version ? ' (php ' . $self->php_version . ')' : '') : "not answering ($h->{error})")
         . (defined $mh ? ", mail at $mh" : '');
}

sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth webmail status [--json]\n" if @args;
    my $h = $self->health;
    my $mh = $self->mail_host;
    my $imaps = defined $mh ? ($self->mail_port_open($mh, 993) ? 1 : 0) : undef;
    my $data = { host => $self->host, php => $self->php_version, php_socket => $self->php_socket, up => ($h->{up} ? 1 : 0), error => $h->{error},
                 mail_host => ($mh // ($self->mail_here ? 'localhost' : undef)), mail_here => ($self->mail_here ? 1 : 0), mail_imaps => $imaps,
                 (defined $mh ? (mail_peer_names => { imap => $self->mail_peer_name('imap'), smtp => $self->mail_peer_name('smtp') }) : ()) };
    if ($self->opt('json')) { $self->json($data); return $h->{up} ? 0 : 1 }
    $self->say("webmail: " . ($h->{up} ? 'answering' : "not answering ($h->{error})") . " at " . $self->url, '  php-fpm: ' . ($self->php_version // '?') . ' (' . $self->php_socket . ')',
        '  mail:    ' . (defined $mh ? "$mh (imaps 993 " . ($imaps ? 'answering' : 'NOT answering') . ', submission 587; its certificate must say ' . $self->mail_peer_name('imap') . ' / ' . $self->mail_peer_name('smtp') . ')'
                        : $self->mail_here ? 'the mail feature on this node (imap 143, submission 587)' : 'NOT configured -- ' . NEEDS_MAIL));
    return $h->{up} ? 0 : 1;
}

sub cmd_url ($self, @args) { $self->getopts(\@args); die "usage: hearth webmail url\n" if @args; $self->say($self->url); return 0 }

sub _random ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

1;
