package Hearth::Webmail;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use Hearth::Util qw(run_cmd slurp spew_atomic read_secret write_secret errmsg bool);
use Hearth::DB::Client;
use Hearth::Identity::Store;
use Hearth::Theme;
use Digest::SHA qw(sha256_hex);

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
#       dark: true                 # Roundcube dark by default (false: the browser's preference decides)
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
sub identity ($self) { return $self->{identity} //= Hearth::Identity::Store->new(dbh => Hearth::DB::Client->connect($self->config->load)) }
# the login's address for the browser (https when the certificates feature is on) and for Roundcube itself
# (the local daemon when the login runs here, else the same public address)
sub web_tls ($self) { my $w = eval { $self->cli->module('web') }; return $w && $w->tls ? 1 : 0 }
sub login_url ($self) { return ($self->web_tls ? 'https' : 'http') . '://login.' . $self->base_domain }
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

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner db roundcube_dir schema_sql php_version plugins_dir) }

sub verbs ($self) {
    return (
        { name => 'status', summary => 'is the webmail answering behind nginx, which PHP, which Roundcube', code => 'cmd_status', root => 1, read => 1 },
        { name => 'url', summary => 'where to open it', code => 'cmd_url', read => 1 },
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
sub mail_host ($self) {
    return undef unless $self->config->is_enabled('mail');
    my $f = $self->config->load->{features}{mail};
    my $h = lc((ref $f eq 'HASH' ? $f->{hostname} : undef) // 'mail');
    return $h =~ /\./ ? $h : "$h." . $self->base_domain;
}
sub http_sites ($self) {
    my @s = ({ name => 'webmail', host => $self->host, root => public_html(), php => $self->php_socket, auth => 0 });
    my $mh = $self->mail_host;
    push @s, { name => 'mail-to-webmail', host => $mh, redirect => $self->url, yield => 1 } if $mh && $mh ne $self->host;
    return @s;
}

sub check ($self) {
    my (@problems, @notes);
    push @problems, "host '" . $self->host . "' is not a host name" unless $self->host =~ /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;
    push @notes, 'no php-fpm found yet (installed on enable)' unless $self->php_version;
    if ($self->oauth_wanted) {
        # only when the database answers (an unprivileged `hearth status` cannot read the password): no tables = the form
        my $id = eval { $self->identity };
        my $ok = $id ? eval { $id->oauth_table_ok } : undef;
        push @notes, 'Roundcube signs in with its own form: the identity schema has no OAuth tables yet (hearth apply where identity runs, then here)' if defined $ok && !$ok;
    }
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

sub roundcube_conf ($self, $pw, $des, $oauth = undef) {
    my $s = Hearth::DB::Client::settings($self->config->load);
    my $bd = $self->base_domain;
    my $title = $self->title =~ s/'/\\'/gr;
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
        [ hearth_account_url => _php_q($self->login_url . '/account') ],
        [ hearth_sites => '[' . join(', ', map { "['href' => " . _php_q($_->{href}) . ", 'label' => " . _php_q($_->{label}) . ']' } @{ $self->menu_sites }) . ']' ],
        [ hearth_dark_default => ($self->dark_default ? 'true' : 'false') ], @dav_conf);
    # the suite's logo and tab icon, the files every app shows (nginx serves the merged theme at /_theme/
    # on this site too). Full URLs on purpose: Roundcube rewrites a bare absolute path into its skin
    # directory (rcmail_output_html::fix_paths); a URL with a scheme it leaves alone.
    my $theme = $self->url . '_theme/';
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
    my $account = ($self->login_url . '/account') =~ s{^https?:}{}r;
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
//    window's autocomplete (autocomplete_addressbooks in config.inc.php). Read-only.
class hearth_sso extends rcube_plugin
{
    public $task = '';   // app-wide: on every task, not only mail

    private $rc;
    private $contacts;   // the suite's address book, made once per request

    public function init()
    {
        $this->rc = rcmail::get_instance();
        $this->add_hook('logout_after', [$this, 'logout_after']);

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
            'readonly' => true,
            'groups'   => false,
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
EOT
sub sso_plugin_contacts_php { return <<'EOT' }
<?php
// Managed by hearth (webmail feature) -- do not edit.
// The suite's address book as a Roundcube address-book source: the cards the contacts app keeps in
// Radicale (CardDAV, the calendar feature), read as the signed-in account. Roundcube lists it next to
// its own "Personal Addresses", searches it, and the compose window's autocomplete draws on it
// (autocomplete_addressbooks in config.inc.php). Read-only here: a contact is made and changed on the
// contacts page or a phone, and is here at once.
//
// How it reads: Radicale runs on the loopback with `auth type = http_x_remote_user`, so a request
// carrying X-Remote-User: <account> is that account, with its rights and nobody else's -- what the
// contacts app does too. A PROPFIND (Depth 1) on /<account>/ finds the address books and their ctag
// (a value Radicale changes whenever a card in the book changes); an addressbook-query REPORT per
// book brings every card; the "Trash" book (the contacts app's: a deleted card waits there) is left
// out. Plain PHP streams, no library: two methods, one trusted server. Cards are parsed with
// Roundcube's own rcube_vcard, so a card shows here exactly as one of Roundcube's own would.
//
// Caching: the cards, without photos and vCard text, are kept in Roundcube's per-user cache (the
// roundcube database's cache table) together with the books' ctags. For a minute after a fetch nothing
// is asked of Radicale; after that one PROPFIND tells whether anything changed, and only a changed
// book is fetched again. Opening a contact fetches that one card whole, photo included. A thousand
// contacts stay a few hundred kilobytes, read only when the address book is used -- not on every
// request, as they would be in the session.
//
// When Radicale does not answer, the source shows what the cache has (or nothing), says so once in
// Roundcube's errors log, and the page goes on working with Roundcube's own address book.
class hearth_contacts extends rcube_addressbook
{
    const ID = 'hearth_contacts';     // the source's id in Roundcube (autocomplete_addressbooks, _source=)
    const FRESH_SECONDS = 60;         // how long a fetch is trusted before Radicale is asked for the ctags again
    const TIMEOUT = 5;                // seconds per request to Radicale; the loopback answers in milliseconds

    const PROPFIND_BOOKS = '<D:propfind xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav" xmlns:CS="http://calendarserver.org/ns/"><D:prop><D:resourcetype/><D:displayname/><CS:getctag/><D:sync-token/></D:prop></D:propfind>';
    // every card: a filter that matches everything (test="allof" with no prop-filter is vacuously true), as the contacts app asks
    const REPORT_CARDS = '<CR:addressbook-query xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav"><D:prop><D:getetag/><CR:address-data/></D:prop><CR:filter test="allof"/></CR:addressbook-query>';

    public $primary_key = 'ID';
    public $readonly    = true;
    public $groups      = false;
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

    // one contact, whole: the card is fetched now for the photo and the vCard text the cache leaves out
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

        list($status, $body) = $this->request('GET', $rec['href']);
        if ($status == 200 && ($full = $this->record($rec['book'], $rec['href'], $rec['etag'], $body, true))) {
            $rec = $full;
        }

        $this->result = new rcube_result_set(1);
        $this->result->add($rec);

        return $assoc ? $rec : $this->result;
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

        $this->cache_set(['email' => $this->email, 'at' => time(), 'books' => $ctags, 'records' => $records]);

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
        if (is_array($c) && ($c['email'] ?? null) === $this->email && isset($c['at'])
            && is_array($c['records'] ?? null) && is_array($c['books'] ?? null)) {
            return $c;
        }

        return null;
    }

    private function cache_set($data)
    {
        if ($this->cache) {
            $this->cache->set('cards', $data);
        }
    }

    // ---- matching and order --------------------------------------------------------------------------

    private function matched()
    {
        if ($this->matched !== null) {
            return $this->matched;
        }

        $out = [];
        foreach ($this->load() as $rec) {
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

    // the account's address books, href => ['name', 'ctag'], the trash left out; null when Radicale
    // did not answer as it should
    private function books()
    {
        list($status, $body) = $this->request('PROPFIND', $this->user_path(), self::PROPFIND_BOOKS, 1);
        if ($status == 404) {   // no address book yet
            return [];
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
            // the contacts app's trash is an address book named Trash (Hearth::Contacts::Book::is_trash)
            if (mb_strtolower($name) === 'trash' || mb_strtolower($slug) === 'trash') {
                continue;
            }
            $ctag = $xp->evaluate('string(.//CS:getctag)', $resp);
            if ($ctag === '') {
                $ctag = $xp->evaluate('string(.//D:sync-token)', $resp);
            }
            $books[$href] = ['name' => $name, 'ctag' => $ctag];
        }

        return $books;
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

    // one request to Radicale as the account: [status, body]; status 0 when it did not answer at all
    private function request($method, $path, $body = null, $depth = null)
    {
        $headers = ['X-Remote-User: ' . $this->email];
        if ($depth !== null) {
            $headers[] = 'Depth: ' . (int) $depth;
        }
        if ($body !== null) {
            $headers[] = 'Content-Type: application/xml; charset=utf-8';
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
        if (!empty($http_response_header[0]) && preg_match('#^HTTP/\S+\s+(\d{3})#', $http_response_header[0], $m)) {
            $status = (int) $m[1];
        }

        return [$status, $data === false ? '' : $data];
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

    // Radicale did not answer as it should: the source says so, Roundcube's errors log hears it once
    private function fail($why)
    {
        $this->set_error(self::ERROR_NO_CONNECTION, 'The address book server did not answer');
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
        my $id = eval { $self->identity };
        if ($id && eval { $id->oauth_table_ok }) {
            my $have = $id->oauth_client($self->oauth_client_id);
            my $want = { name => $self->title, secret_hash => sha256_hex($secret), redirect_uri => $self->oauth_redirect_uri };
            if (!$have || grep { ($have->{$_} // '') ne $want->{$_} } keys %$want) {
                $id->set_oauth_client(client_id => $self->oauth_client_id, name => $want->{name}, secret => $secret, redirect_uri => $want->{redirect_uri}) unless $self->dry_run;
                push @changed, ($have ? 'updated' : 'registered') . ' Roundcube as an OAuth client of the login service (sign in once for the suite)';
            }
            $oauth = $secret;
        }
        # else: no OAuth tables yet (an older identity schema) -- check() says so, Roundcube keeps its own form
    }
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
    push @changed, $self->sso_plugin_apply(defined $oauth), $self->write_conf($pw, $des, $oauth);
    # Settings > Password: through identity.set_password(), which the identity feature's migration brings;
    # the roundcube role may call it and nothing else
    my $pconf = $self->password_conf_path;
    if ($self->password_plugin && !$self->password_plugin_ready) {
        push @changed, 'roundcube-plugins is not installed yet (sudo hearth apply installs it): until then passwords change on the account page, not in Roundcube';
    }
    elsif ($self->password_plugin) {
        if (defined $db->local_port) {
            my $s = Hearth::DB::Client::settings($cfg);
            my $has = ($db->superuser_value("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'identity' AND p.proname = 'set_password'", $s->{name}) // 0) + 0;
            if (!$has) { push @changed, 'identity.set_password() is not in the database yet (the identity feature migrates it on apply): Roundcube cannot change passwords until then' }
            elsif (!(($db->superuser_value("SELECT has_function_privilege('roundcube', 'identity.set_password(text, text)', 'EXECUTE')", $s->{name}) // '') =~ /^(t|1|true)$/)) {
                $db->superuser_sql("GRANT USAGE ON SCHEMA identity TO roundcube;\nGRANT EXECUTE ON FUNCTION identity.set_password(text, text) TO roundcube;\n", $s->{name}) unless $self->dry_run;
                push @changed, 'let the roundcube role call identity.set_password()';
            }
        }
        else { push @changed, 'remote database: the roundcube role must be allowed to EXECUTE identity.set_password(text, text) there (hearth grants it on the node that runs the database)' }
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
        my $id = eval { $self->identity };
        $oauth = read_secret($sf) if $id && eval { $id->oauth_table_ok };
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
    return $h->{up} ? 'answering at ' . $self->url . ($h->{via_login} ? ', signs in through the login service' : '') . (defined $self->php_version ? ' (php ' . $self->php_version . ')' : '') : "not answering ($h->{error})";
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

sub cmd_url ($self, @args) { $self->getopts(\@args); die "usage: hearth webmail url\n" if @args; $self->say($self->url); return 0 }

sub _random ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

1;
