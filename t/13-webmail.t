# The webmail feature: the PHP version and unit known before install, debconf
# seeded before the packages, Roundcube provisioned on the realm's cluster, the
# generated config, the PHP site through the web feature, status.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Webmail;
use Hearth::DB;
use Hearth::Web;
use Hearth::Features;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state secrets rc plugins plugins/password);
chmod 0700, "$d/secrets";
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(webmail mail web db);
spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
spew_atomic("$d/schema.pgsql", "CREATE TABLE users (user_id serial);\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets"; $ENV{HEARTH_ROUNDCUBE_DIR} = "$d/rc"; $ENV{HEARTH_ROUNDCUBE_SCHEMA} = "$d/schema.pgsql"; $ENV{HEARTH_ROUNDCUBE_VAR} = "$d/var"; $ENV{HEARTH_ROUNDCUBE_PLUGINS} = "$d/plugins";
mkdir "$d/plugin-links"; $ENV{HEARTH_ROUNDCUBE_PLUGIN_LINKS} = "$d/plugin-links";

my @cmds;
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, { argv => [@cmd], stdin => $opt->{stdin} };
    return (0, "php-fpm\n  Depends: php8.5-fpm\n", '') if "@cmd" eq 'apt-cache depends php-fpm';
    return (0, '', '');
};
{
    package FakeDBModule;
    our @ISA = ('Hearth::DB');     # the real ensure_role / superuser_access / role_doctor run over these fakes of the cluster
    sub new { bless { roles => {}, dbs => {}, sql => [], port => 5432, fcfg => {}, config => Hearth::Config->new(conf_path => "$d/hearth.conf") }, shift }
    sub local_port ($self) { $self->{port} }
    sub role_exists ($self, $r) { $self->{roles}{$r} ? 1 : 0 }
    sub role_connect_error ($self, $role, $pw, $db = undef) { push @{ $self->{tried} }, [ $role, $pw ]; return $self->{connect_error} }
    sub superuser_sql ($self, $sql, $db = 'postgres') { push @{ $self->{sql} }, [ $db, $sql ]; $self->{roles}{roundcube} = 1 if $sql =~ /CREATE ROLE roundcube/; $self->{dbs}{roundcube} = 1 if $sql =~ /CREATE DATABASE roundcube/; $self->{schema} = 1 if $sql =~ /CREATE TABLE users/; $self->{granted} = 1 if $sql =~ /GRANT EXECUTE ON FUNCTION identity\.set_password/; $self->{granted_ids} = 1 if $sql =~ /GRANT EXECUTE ON FUNCTION identity\.from_addresses/; $self->{rc_ids} = 1 if $sql =~ /FUNCTION hearth_sync_identities/; $self->{rc_grant} = 1 if $sql =~ /GRANT SELECT, INSERT, UPDATE ON users, identities TO /; '' }
    sub superuser_value ($self, $q, $db = 'postgres') { return $q =~ /hearth-identities v/ ? ($self->{rc_ids} ? 1 : 0) : $q =~ /has_sequence_privilege/ ? ($self->{rc_grant} ? 't' : 'f') : $q =~ /proname IN \('from_addresses'/ ? ($self->{no_fn} ? 0 : 2) : $q =~ /has_function_privilege\('roundcube', 'identity\.from_addresses/ ? ($self->{granted_ids} ? 't' : 'f') : $q =~ /pg_database WHERE datname = 'roundcube'/ ? ($self->{dbs}{roundcube} ? 1 : 0) : $q =~ /table_name = 'users'/ ? ($self->{schema} ? 1 : 0) : $q =~ /pg_proc/ ? ($self->{no_fn} ? 0 : 1) : $q =~ /has_function_privilege/ ? ($self->{granted} ? 't' : 'f') : '' }
}
my $fakedb = FakeDBModule->new;
my %http;
require Hearth::CLI;
sub cli ($cfg) { return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI' }
my %open;   # "host:port" => 1 when the fake mail server answers there (the doctor's 993 probe with mail_host)
sub wm (%fcfg) { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); my $m = Hearth::Webmail->new(cli => cli($cfg), name => 'webmail', config => $cfg, fcfg => { enabled => 1, %fcfg }, runner => $runner, db => $fakedb); $m->{http} = sub ($host) { $http{res} // { success => 0, status => 502, reason => 'Bad Gateway' } }; $m->init(probe => sub ($host, $port) { $open{"$host:$port"} ? 1 : 0 }); $m }

my $m = wm();
is $m->host, 'webmail.home.test', 'host under base_domain'; is wm(host => 'mail.other.example')->host, 'mail.other.example', 'dotted host as is';
is $m->php_version, '8.5', 'PHP version from apt-cache before the package exists'; is_deeply [ $m->units ], ['php8.5-fpm.service'], 'the versioned php-fpm unit'; is $m->php_socket, '/run/php/php8.5-fpm.sock', 'socket path';
is_deeply [ $m->http_sites ], [ { name => 'webmail', host => 'webmail.home.test', root => '/var/lib/roundcube/public_html', php => '/run/php/php8.5-fpm.sock', auth => 0 } ], 'brings a PHP site';
# with the mail feature here, its host name in a browser goes to webmail
spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n");
is_deeply [ wm()->http_sites ]->[1], { name => 'mail-to-webmail', host => 'mail.home.test', redirect => 'http://webmail.home.test/', yield => 1 }, 'mail.<base_domain> redirects to webmail';
spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n    hostname: mx.other.example\n");
is [ wm()->http_sites ]->[1]{host}, 'mx.other.example', 'whatever name the mail feature uses';
is scalar(my @one = wm(host => 'mx.other.example')->http_sites), 1, 'none when webmail lives on that name itself';
unlink "$d/config.d/mail.yml";
is scalar(my @again = wm()->http_sites), 1, 'none without the mail feature here';
# the mail feature is here for the rest of the file: Roundcube talks to this node's Dovecot and Postfix on the
# loopback, as it always did (webmail on a node without the mail feature: the last block)
spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n");
like join("\n", @{ $m->check->{problems} }), qr/php8\.5-fpm\.service is running but webmail does not answer: HTTP 502/, 'php-fpm up but Roundcube not answering is a problem';
$http{res} = { success => 1, status => 200, reason => 'OK', content => 'Roundcube Webmail rcversion:10611' };
is_deeply $m->check->{problems}, [], 'good config';

# debconf seeded before the roundcube packages
@cmds = ();
my @c = $m->pre_install('roundcube', 'roundcube-core', 'php-fpm');
like "@c", qr/told debconf: no dbconfig, no web server/, 'pre_install reports';
my ($seed) = grep { $_->{argv}[0] eq 'debconf-set-selections' } @cmds;
like $seed->{stdin}, qr/^roundcube-core roundcube\/dbconfig-install boolean false$/m, 'no dbconfig'; like $seed->{stdin}, qr/^roundcube-core roundcube\/reconfigure-webserver multiselect$/m, 'no web server reconfiguration';
is_deeply [ $m->pre_install('php-fpm') ], [], 'nothing to seed for other packages';

# prepare: role, database, schema, config
@cmds = ();
my @ch = $m->prepare;
like "@ch", qr/wrote .*webmail\.password.*wrote .*webmail\.des_key.*created database role roundcube.*created database roundcube.*loaded the Roundcube schema.*wrote \Q$d\E\/rc\/config\.inc\.php/s, 'prepare steps' or diag explain \@ch;
my $pw = slurp("$d/secrets/webmail.password") =~ s/\s+$//r; my $des = slurp("$d/secrets/webmail.des_key") =~ s/\s+$//r;
like $des, qr/^[A-Za-z0-9]{24}$/, 'a 24-char des_key';
like $fakedb->{sql}[0][1], qr/CREATE ROLE roundcube LOGIN PASSWORD '\Q$pw\E'/, 'role SQL via stdin';
like $fakedb->{sql}[1][1], qr/CREATE DATABASE roundcube OWNER roundcube TEMPLATE template0 ENCODING 'UTF8'/, 'its own database, UTF-8';
is $fakedb->{sql}[2][0], 'roundcube', 'schema loaded in database roundcube'; like $fakedb->{sql}[2][1], qr/^SET ROLE roundcube;\nCREATE TABLE users/, 'as roundcube, from the distribution file';
my $conf = slurp("$d/rc/config.inc.php");
like $conf, qr/^\$config\['db_dsnw'\] = 'pgsql:\/\/roundcube:\Q$pw\E\@127\.0\.0\.1:5432\/roundcube';$/m, 'dsn'; like $conf, qr/imap_host'\] = 'tls:\/\/localhost:143'/, 'imap to the local dovecot over STARTTLS';
like $conf, qr/smtp_host'\] = 'tls:\/\/localhost:587'/, 'smtp through submission'; like $conf, qr/username_domain'\] = 'home\.test'/, 'bare user names get the domain'; like $conf, qr/des_key'\] = '\Q$des\E'/, 'des_key from the secret';
like $conf, qr/allow_self_signed' => true/, 'accepts our self-signed certificate (until the real one)'; like $conf, qr/enable_installer'\] = false/, 'installer off';
is((stat "$d/rc/config.inc.php")[2] & 0777, 0640, 'config 0640');
is_deeply [ wm()->prepare ], [], 'second prepare: nothing' or diag explain [ wm()->prepare ];

# Settings > Password through identity: the plugin on, its config, the one grant
like $conf, qr/^\$config\['plugins'\] = \['archive', 'zipdownload', 'password'\];$/m, 'the password plugin is on';
like "@ch", qr/let the roundcube role call identity\.set_password\(\).*wrote \Q$d\E\/rc\/plugins\/password\/config\.inc\.php \(Settings > Password changes the account password in identity\)/s, 'grant, then the plugin config' or diag explain \@ch;
my ($grant) = grep { $_->[1] =~ /set_password/ } @{ $fakedb->{sql} };
is $grant->[0], 'hearth', 'granted in the realm database'; is $grant->[1], "GRANT USAGE ON SCHEMA identity TO roundcube;\nGRANT EXECUTE ON FUNCTION identity.set_password(text, text) TO roundcube;\n", 'EXECUTE on the function and nothing else';
my $pconf = slurp("$d/rc/plugins/password/config.inc.php");
like $pconf, qr/^\$config\['password_driver'\] = 'sql';$/m, 'sql driver'; like $pconf, qr/^\$config\['password_query'\] = 'SELECT identity\.set_password\(%u, %P\)';$/m, 'through the function';
like $pconf, qr/^\$config\['password_db_dsn'\] = 'pgsql:\/\/roundcube:\Q$pw\E\@127\.0\.0\.1:5432\/hearth';$/m, 'the realm database, as roundcube';
like $pconf, qr/password_algorithm'\] = 'sha512-crypt'.*password_crypt_rounds'\] = 100000.*password_algorithm_prefix'\] = ''/s, 'hashed like hearth hashes, no scheme prefix';
like $pconf, qr/password_minimum_length'\] = 10/, 'ten characters, like the account page'; like $pconf, qr/password_confirm_current'\] = true/, 'the current password is asked';
is((stat "$d/rc/plugins/password/config.inc.php")[2] & 0777, 0640, 'plugin config 0640');
my $fn = slurp("$root/schema/identity/005_set_password.sql");
like $fn, qr/CREATE OR REPLACE FUNCTION identity\.set_password\(p_email text, p_hash text\) RETURNS boolean\nLANGUAGE plpgsql SECURITY DEFINER/, 'the function runs as the owner';
like $fn, qr/RAISE EXCEPTION 'set_password: not a password hash'.*RAISE EXCEPTION 'set_password: % is not an active account'.*INSERT INTO identity\.audit/s, 'refuses bad input, writes the audit row';
like $fn, qr/REVOKE ALL ON FUNCTION identity\.set_password\(text, text\) FROM PUBLIC;/, 'nobody else may call it';
{ local $fakedb->{no_fn} = 1; my @nf = wm()->prepare; like "@nf", qr/identity\.set_password\(\) is not in the database yet/, 'before identity migrates: said, not fatal'; }
is_deeply [ wm()->prepare ], [], 'second prepare: still nothing' or diag explain [ wm()->prepare ];
my @off = wm(password => 0)->prepare;
like "@off", qr/wrote \Q$d\E\/rc\/config\.inc\.php.*removed \Q$d\E\/rc\/plugins\/password\/config\.inc\.php \(features\.webmail\.password is off\)/s, 'password: false removes the plugin config' or diag explain \@off;
unlike slurp("$d/rc/config.inc.php"), qr/'password'/, 'plugin off in the config'; ok !-e "$d/rc/plugins/password/config.inc.php", 'file gone';
@ch = wm()->prepare; like "@ch", qr/wrote \Q$d\E\/rc\/plugins\/password/, 'back on'; $conf = slurp("$d/rc/config.inc.php");
{   # the plugin package not there yet (an upgrade applies without installing): the config must not name it
    my $np = wm(); $np->{plugins_dir} = "$d/noplugins";
    my @nf = $np->prepare;
    like "@nf", qr/roundcube-plugins is not installed yet \(sudo hearth apply installs it\)/, 'said'; unlike slurp("$d/rc/config.inc.php"), qr/'password'/, 'plugin left out of the config until then';
    wm()->prepare; like slurp("$d/rc/config.inc.php"), qr/'password'/, 'and back once it is there';
}

# the PHP site through the web feature
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $web = Hearth::Web->new(cli => cli($cfg), name => 'web', config => $cfg, fcfg => { enabled => 1 }, runner => $runner);
my $t = $web->render({ name => 'webmail', hosts => ['webmail.home.test'], kind => 'root', root => '/var/lib/roundcube/public_html', php => '/run/php/php8.5-fpm.sock', default => 0 });
like $t, qr/index index\.php index\.html;\n\s+location \/ \{\n\s+try_files \$uri \$uri\/ \/index\.php\?\$query_string;/, 'php site routes to index.php';
like $t, qr/location ~ \\\.php\(\/\|\$\) \{\n\s+include snippets\/fastcgi-php\.conf;\n\s+fastcgi_pass unix:\/run\/php\/php8\.5-fpm\.sock;/, 'php through php-fpm'; like $t, qr/location ~ \^\/\(config\|temp\|logs\|SQL\|bin\|installer\)/, 'roundcube internals denied';

# the PHP 8.5 workaround: guard Roundcube's array_first(), once
spew_atomic("$d/bootstrap.php", "<?php\n/**\n * First element\n */\nfunction array_first(\$array)\n{\n    if (is_array(\$array)) {\n        reset(\$array);\n        foreach (\$array as \$element) {\n            return \$element;\n        }\n    }\n}\n\nfunction something_else()\n{\n    return 1;\n}\n");
{
    local $ENV{HEARTH_ROUNDCUBE_BOOTSTRAP} = "$d/bootstrap.php";
    my @w = wm()->php85_workaround;
    like "@w", qr/worked around Roundcube's array_first\(\) clashing with PHP 8\.5/, 'workaround applied for PHP 8.5';
    my $src = slurp("$d/bootstrap.php");
    like $src, qr/^if \(!function_exists\('array_first'\)\) \{   \/\/ hearth: PHP 8\.5 has array_first built in\nfunction array_first\(\$array\)\n\{\n(?:.*\n)*?\}\n\}\n\nfunction something_else\(\)/m, 'declaration guarded, the rest untouched';
    is_deeply [ wm()->php85_workaround ], [], 'idempotent';
    my $w84 = wm(); $w84->{php_version} = '8.4';
    spew_atomic("$d/bootstrap.php", "<?php\nfunction array_first(\$array)\n{\n    return 1;\n}\n");
    is_deeply [ $w84->php85_workaround ], [], 'nothing to do on PHP 8.4';
}

# status
delete $http{res};
is wm()->status_text, 'not answering (HTTP 502 Bad Gateway)', 'down';
$http{res} = { success => 1, status => 200, reason => 'OK', content => '<html><title>Mail :: Welcome</title><script>rcmail.set_env({"rcversion":10611})</script>Roundcube Webmail</html>' };
is wm()->status_text, 'answering at http://webmail.home.test/ (php 8.5)', 'up';
{ no warnings 'redefine'; local *Hearth::Webmail::tls = sub { 1 }; is wm()->status_text, 'answering at https://webmail.home.test/ (php 8.5)', 'https once the web feature serves TLS'; }

# ---- forget: hearth's config.inc.php goes; the secrets are data, the database is the database's
{
    wm()->prepare unless -f "$d/rc/config.inc.php";
    my @c = wm()->forget;
    is_deeply \@c, ["removed $d/rc/config.inc.php", "removed $d/rc/plugins/password/config.inc.php"], 'both configs went' or diag explain \@c;
    ok !-e "$d/rc/config.inc.php" && !-e "$d/rc/plugins/password/config.inc.php", 'gone';
    spew_atomic("$d/rc/config.inc.php", "<?php\n// the admin's\n");
    is_deeply [ wm()->forget ], [], "a config.inc.php that is not hearth's is left alone"; unlink "$d/rc/config.inc.php";
    my @data = wm()->data;
    is_deeply [ map { $_->{path} // 'db' } @data ], [ "$d/secrets/webmail.password", "$d/secrets/webmail.des_key", "$d/secrets/webmail.oauth_secret", 'db' ], 'password, session key, the OAuth secret, the database';
    like "@{[ wm()->forget_data ]}", qr/removed the roundcube role's password.*removed Roundcube's session key/, '--data removes the secrets';
    ok !-e "$d/secrets/webmail.password" && !-e "$d/secrets/webmail.des_key" && !-e "$d/secrets/webmail.oauth_secret", 'gone';
}

# ---- the sign-in through the login service: Roundcube registered as an OAuth client, its config says so
{
    package FakeIdentity;
    sub new { bless { clients => {}, table => 1 }, shift }
    sub oauth_table_ok ($self) { $self->{table} }
    sub oauth_client ($self, $id) { $self->{clients}{$id} }
    sub set_oauth_client ($self, %c) { require Digest::SHA; $self->{clients}{ $c{client_id} } = { client_id => $c{client_id}, name => $c{name}, secret_hash => Digest::SHA::sha256_hex($c{secret}), redirect_uri => $c{redirect_uri} }; $self->{sets}++; 1 }
    sub remove_oauth_client ($self, $id) { delete $self->{clients}{$id} ? 1 : 0 }
}
{
    my $id = FakeIdentity->new;
    my $m = wm(); $m->{identity} = $id;
    my @ch = $m->prepare;
    like "@ch", qr/wrote .*webmail\.oauth_secret \(the OAuth client secret\)/, 'a client secret of its own';
    like "@ch", qr/registered Roundcube as an OAuth client of the login service/, 'registered';
    my $c = $id->{clients}{roundcube};
    is $c->{redirect_uri}, 'http://webmail.home.test/index.php/login/oauth', 'the redirect URI Roundcube builds (http: no certificates here)';
    is $c->{name}, 'Mail', 'named after the title';
    my $secret = slurp("$d/secrets/webmail.oauth_secret") =~ s/\s+$//r; like $secret, qr/^[A-Za-z0-9]{48}$/, 'secret kept';
    my $conf = slurp("$d/rc/config.inc.php");
    like $conf, qr/^\$config\['oauth_provider'\] = 'generic';$/m, 'oauth on';
    like $conf, qr/^\$config\['oauth_client_secret'\] = '\Q$secret\E';$/m, 'the secret in the config';
    like $conf, qr/^\$config\['oauth_auth_uri'\] = 'http:\/\/login\.home\.test\/oauth\/authorize';$/m, 'the browser goes to the public login';
    like $conf, qr/^\$config\['oauth_token_uri'\] = 'http:\/\/login\.home\.test\/oauth\/token';$/m, 'login not here: Roundcube talks to the public address';
    like $conf, qr/^\$config\['oauth_login_redirect'\] = true;$/m, 'no form of its own: straight to the login';
    like $conf, qr/^\$config\['oauth_identity_fields'\] = \['email'\];$/m, 'the email is the identity';
    # the identities (docs/webmail.md "Identities"): the sync in the roundcube database, the two functions granted, the realm's database for the plugin
    like "@ch", qr/made hearth_sync_identities\(\) in database roundcube.*let the roundcube role call identity\.from_addresses\(\) and identity\.may_send_from\(\)/s, 'the sync made, the functions granted' or diag explain \@ch;
    my ($ddl) = grep { $_->[1] =~ /hearth_sync_identities/ } @{ $fakedb->{sql} };
    is $ddl->[0], 'roundcube', 'the sync in the roundcube database'; like $ddl->[1], qr/^SET ROLE roundcube;\n-- Managed by hearth.*CREATE TABLE IF NOT EXISTS hearth_identities.*-- hearth-identities v3\n/s, 'as the roundcube role, versioned';
    my ($gr) = grep { $_->[1] =~ /identity\.from_addresses/ } @{ $fakedb->{sql} };
    is $gr->[1], "GRANT USAGE ON SCHEMA identity TO roundcube;\nGRANT EXECUTE ON FUNCTION identity.from_addresses(text, text[]) TO roundcube;\nGRANT EXECUTE ON FUNCTION identity.may_send_from(text, text, text[]) TO roundcube;\n", 'EXECUTE on the two functions and nothing else';
    my $rpw = slurp("$d/secrets/webmail.password") =~ s/\s+$//r;
    like $conf, qr/^\$config\['hearth_identity_dsn'\] = 'pgsql:\/\/roundcube:\Q$rpw\E\@127\.0\.0\.1:5432\/hearth';$/m, 'the realm\'s database as the roundcube role, for the plugin';
    # hearth's own plugin (sign-out through the realm, the account menu behind the logo, dark by default), linked where Roundcube looks
    like "@ch", qr/wrote the hearth_sso plugin in \Q$d\E\/plugins\/hearth_sso \(hearth_contacts\.php, hearth_sso\.css, hearth_sso\.js, hearth_sso\.php, localization\/en_US\.inc\): sign-out through the realm, the account menu behind the logo, dark by default, the realm's address book.*linked \Q$d\E\/plugin-links\/hearth_sso/s, 'the plugin written and linked' or diag explain \@ch;
    my $php = slurp("$d/plugins/hearth_sso/hearth_sso.php");
    like $php, qr/^<\?php\n\/\/ Managed by hearth \(webmail feature\)/, 'php, marked ours';
    like $php, qr/class hearth_sso extends rcube_plugin.*add_hook\('logout_after'.*config->get\('hearth_logout_uri'\)/s, 'the plugin: logout_after -> the login';
    like $php, qr/output->type != 'html'\) \{\n\s+return;.*add_texts\('localization', true\).*include_stylesheet\('hearth_sso\.css'\).*include_script\('hearth_sso\.js'\).*set_env\('hearth_email'.*set_env\('hearth_account_url'.*add_hook\('render_page'/s, 'a page in a browser: labels, stylesheet, script, env, the footer hook';
    like $php, qr/get\('hearth_dark_default', true\) && empty\(\$_COOKIE\['colorMode'\]\)\) \{\n\s+rcube_utils::setcookie\('colorMode', 'dark', 0, false\);/, 'dark by default: the skin\'s colorMode cookie when the browser has none, readable by its script';
    like $php, qr/output->framed\) \|\| !empty\(\$_REQUEST\['_framed'\]\)\) \{\n\s+return \$args;/, 'no menu markup in the framed preview';
    like $php, qr/'hearth-menu-card'.*gettext\('signedinas'\).*signed_in_as\(\).*account_url\(\)\) !== ''\) \{\n.*gettext\('manageaccount'\).*config->get\('hearth_sites', \[\]\).*\$site\['href'\].*\$site\['label'\].*onclick' => "return rcmail\.command\('logout'\)".*gettext\('signout'\).*add_footer\(html::div\(\['id' => 'hearth-account-menu', 'class' => 'popupmenu'/s, 'the menu: who, the account page, the apps, sign out through Roundcube\'s own command';
    like $php, qr/\$_SESSION\['username'\]/, 'the address from Roundcube\'s session';
    my $js = slurp("$d/plugins/hearth_sso/hearth_sso.js");
    like $js, qr/^\/\/ Managed by hearth \(webmail feature\)/, 'js, marked ours';
    like $js, qr/rcmail\.addEventListener\('init'.*\$\('#logo'\).*\$\('#hearth-account-menu'\).*<button type="button" class="hearth-logo-btn">.*'data-popup': 'hearth-account-menu'.*rcmail\.gettext\('hearth_sso\.account'\).*rcmail\.env\.hearth_email.*logo\.wrap\(btn\).*UI\.popup_init\(btn\.get\(0\)\)/s, 'the logo wrapped in a button that opens the menu through the skin\'s popup_init';
    like $js, qr/if \(!wired && rcmail\.env\.hearth_account_url\) \{.*window\.location\.href = rcmail\.env\.hearth_account_url;/s, 'fallback without the skin\'s popups: the logo goes to the account page';
    # the database cannot be asked right now (a handle another step killed, the server away): nothing flips --
    # the plugin and the sign-in through the realm stay, prepare says so; a dead store is replaced on the next ask
    $id->{table} = undef;
    is_deeply [ $m->reconcile ], [], 'reconcile with the database away: nothing changes';
    ok -f "$d/plugins/hearth_sso/hearth_sso.php", 'the plugin stays';
    like slurp("$d/rc/config.inc.php"), qr/^\$config\['oauth_provider'\] = 'generic';$/m, 'and the config keeps the sign-in through the realm';
    my $m_away = wm(); $m_away->{identity} = $id;
    my @away = $m_away->prepare;
    like "@away", qr/the database could not be asked about the login's OAuth tables: Roundcube keeps signing in through the realm as before/, 'prepare says the database could not be asked' or diag explain \@away;
    ok -f "$d/plugins/hearth_sso/hearth_sso.php", 'and keeps the plugin';
    unlike "@away", qr/removed .*hearth_sso/, 'nothing removed';
    $id->{table} = 1;
    {
        package DeadIdentity; sub new { bless { table => 1 }, shift } sub alive { 0 } sub oauth_table_ok { 1 }
    }
    my $m_dead = wm(); $m_dead->{identity} = DeadIdentity->new;
    my $fresh = FakeIdentity->new;
    no warnings 'redefine';
    local *Hearth::DB::Client::connect = sub { 'a new handle' };
    local *Hearth::Identity::Store::new = sub { $fresh };
    is $m_dead->identity, $fresh, 'a store whose handle is dead is replaced by a fresh connection';
    is $m_dead->oauth_tables, 1, 'and the question is answered through it';
    # the mail.<bd> -> webmail redirect site follows Roundcube to a node without the mail feature
    {
        unlink "$d/config.d/mail.yml";
        my $rm = wm(mail_host => '203.0.113.41');
        my ($site) = grep { $_->{name} eq 'mail-to-webmail' } $rm->http_sites;
        ok $site, 'mail elsewhere: the mail-to-webmail site is written here too' or diag explain [ $rm->http_sites ];
        is $site->{host}, 'mail.home.test', 'for mail.<base_domain>';
        is $site->{redirect}, $rm->url, 'redirecting to webmail';
        spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n");   # mail back here for what follows
    }
    unlike $js, qr/\$\('<a\b|'<a\s|<a href/, 'never an anchor (the skin hides them in the rail header)';
    my $css = slurp("$d/plugins/hearth_sso/hearth_sso.css");
    like $css, qr/^\/\* Managed by hearth \(webmail feature\)/, 'css, marked ours';
    like $css, qr/^#hearth-account-menu \{ min-width/m, 'the menu styled';
    like $css, qr/^#layout-menu \.popover-header \.hearth-logo-btn \{ display: flex;.*width: 100%; height: 100%;.*border: 0; background: none; cursor: pointer;/m, 'the button is the logo, no chrome';
    like $css, qr/^html\.layout-phone #layout-menu \.popover-header \.hearth-logo-btn \{ width: auto; height: auto; flex: 0 1 auto; \}/m, 'phone layout: the logo keeps its own width next to the close button';
    my $labels = slurp("$d/plugins/hearth_sso/localization/en_US.inc");
    like $labels, qr/^<\?php\n\/\/ Managed by hearth/, 'labels, marked ours';
    like $labels, qr/\$labels\['account'\] = 'Account';.*\$labels\['signedinas'\] = 'Signed in as';.*\$labels\['manageaccount'\] = 'Manage your account';.*\$labels\['signout'\] = 'Sign out';/s, 'the texts the plugin uses';
    is readlink("$d/plugin-links/hearth_sso"), "$d/plugins/hearth_sso", 'the link';
    like $conf, qr/^\$config\['plugins'\] = \['archive', 'zipdownload', 'password', 'hearth_sso'\];$/m, 'plugin on';
    like $conf, qr/^\$config\['hearth_logout_uri'\] = 'http:\/\/login\.home\.test\/logout';$/m, 'where the browser goes after Roundcube\'s own logout';
    like $conf, qr/^\$config\['hearth_account_url'\] = 'http:\/\/account\.home\.test\/';$/m, 'the account page (the account site) for the menu';
    like $conf, qr/^\$config\['hearth_sites'\] = \[\];$/m, 'no other apps in this config: an empty list';
    like $conf, qr/^\$config\['hearth_dark_default'\] = true;$/m, 'dark by default';
    # the realm's look is not tied to the sign-in: the logo and tab icon are the theme's, by full URL on this site
    like $conf, qr/^\$config\['skin_logo'\] = \['\*' => 'http:\/\/webmail\.home\.test\/_theme\/logo\.svg', '\[favicon\]' => 'http:\/\/webmail\.home\.test\/_theme\/favicon\.svg'\];$/m, 'skin_logo: the theme\'s logo for every template, the theme\'s favicon for the tab';
    my $m2 = wm(); $m2->{identity} = $id;
    is_deeply [ $m2->prepare ], [], 'second prepare: nothing' or diag explain [ $m2->prepare ];
    is $id->{sets}, 1, 'registered once';

    # ---- the realm's address book as a Roundcube source: hearth_contacts.php, wired by hearth_sso.php when
    # config.inc.php says where Radicale is -- which it does when the calendar feature runs here (or
    # features.webmail.carddav says so), and not otherwise
    my $cphp = slurp("$d/plugins/hearth_sso/hearth_contacts.php");
    like $cphp, qr/^<\?php\n\/\/ Managed by hearth \(webmail feature\)/, 'hearth_contacts.php, marked ours';
    like $cphp, qr/class hearth_contacts extends rcube_addressbook\n\{.*const ID = 'hearth_contacts';.*public \$readonly\s+= false;.*public \$groups\s+= true;.*public \$undelete\s+= false;/s, 'a writable source with groups and without Roundcube\'s undo (the trash is the undo)';
    like $cphp, qr/public function $_\(/, "implements $_" for qw(get_name set_search_set get_search_set reset list_records search count get_result get_record validate insert update delete
        set_group list_groups get_group get_record_groups create_group rename_group delete_group add_to_group remove_from_group);
    # groups are the contacts app's labels (docs/contacts.md): CATEGORIES minus Starred, the ID the name URL-safe, every change a CATEGORIES rewrite with If-Match
    like $cphp, qr/const STARRED = 'Starred';.*const LABEL_MAX = 100;/s, 'Starred is the favorites and not a group; the contacts app\'s length limit';
    like $cphp, qr/\$rec\['categories'\] = self::categories_of\(self::card_lines\(\$vcf\)\[1\]\);\n\s+unset\(\$rec\['groups'\]\);/, 'a cached record carries its categories, parsed the contacts app\'s way';
    like $cphp, qr/private static function labels_of\(\$rec\)\n\s+\{\n\s+return self::without\(\(array\) \(\$rec\['categories'\] \?\? \[\]\), self::STARRED\);/, 'a record\'s labels are its categories but Starred';
    like $cphp, qr/\$out\[\] = \['ID' => self::id_of\(\$name\), 'name' => \$name\];/, 'a group ID is its name through the record IDs\' base64url helper';
    like $cphp, qr/private static function name_of\(\$group_id\).*base64_decode\(\$s \. str_repeat\('=', \(4 - strlen\(\$s\) % 4\) % 4\), true\);.*mb_strtolower\(\$name\) === mb_strtolower\(self::STARRED\)\) \{\n\s+return null;/s, 'and decodes back, Starred\'s refused';
    like $cphp, qr/if \(\$this->group_id !== null && \(\$group = self::name_of\(\$this->group_id\)\) === null\) \{\n\s+return \$this->matched = \[\];.*if \(\$group !== null && !self::carries\(\$rec, \$group\)\) \{\n\s+continue;/s, 'set_group narrows list_records, search and count to the cards carrying the label';
    like $cphp, qr/private function relabel\(\$rec, \$change\).*self::put_line\(\$lines, 'CATEGORIES', self::categories_line\(\$after\)\);.*self::put_line\(\$lines, 'REV', .*\['If-Match: ' \. \$etag\], 'text\/vcard; charset=utf-8'\);\n\s+if \(\$status == 412\) \{\n\s+\$this->forget_book\(\$rec\['book'\]\);\n\s+\$this->set_error\(self::ERROR_SAVING, 'This contact was changed somewhere else in that moment; its labels were left as they are\. Try again\.'\);\n\s+return false;/s, 'a membership change rewrites the CATEGORIES line alone, REV bumped, If-Match on the version just fetched; 412 skips the card with the error set';
    like $cphp, qr/public function delete_group\(\$group_id\).*foreach \(\$this->carrying\(\$name\) as \$rec\) \{\n\s+if \(\$this->relabel\(\$rec, function \(\$labels\) use \(\$name\) \{ return self::without\(\$labels, \$name\); \}\) === false\)/s, 'deleting a group takes the label off its cards, never the cards';
    like $cphp, qr/public function rename_group\(\$group_id, \$newname, &\$newid\).*foreach \(\$this->carrying\(\$old\) as \$rec\) \{.*\$newid = self::id_of\(\$new\);\n\n\s+return \$new;/s, 'a rename rewrites every card carrying the label and hands back the new ID';
    like $cphp, qr/public function create_group\(\$name\).*\$this->set_pending\(array_merge\(\$this->pending\(\), \[\$name\]\)\);\n\n\s+return \['id' => self::id_of\(\$name\), 'name' => \$name\];/s, 'a new group with no card waits in the cache as pending';
    like $cphp, qr/private static function still_pending\(\$names, \$records\)/, 'and leaves the pending list once a card carries it';
    like $cphp, qr/'pending' => \$this->pending\]\);/, 'the pending groups survive a cache refresh';
    like $cphp, qr/const CACHE_VERSION = 2;.*\(\$c\['v'\] \?\? 0\) === self::CACHE_VERSION/s, 'a cache written before the records carried categories is fetched again';
    like $cphp, qr/'The label Starred is the favorites of the contacts page\.'/, 'Starred cannot be made a group';
    like $cphp, qr/str_replace\(',', ' ', \$name\)/, 'a comma in a label name becomes a space (the CATEGORIES separator), as on the contacts page';
    # the writes, the contacts app's way (docs/contacts.md, "How it writes")
    like $cphp, qr/\$uid  = self::uuid\(\);\n\s+\$href = \$book \. \$uid \. '\.vcf';.*\$this->request\('PUT', \$href, \$vcf, null, \['If-None-Match: \*'\], 'text\/vcard; charset=utf-8'\)/s, 'a new card: a fresh UUID as UID and file name, PUT with If-None-Match: * into the first book';
    like $cphp, qr/return \$this->make_book\(self::BOOK_NAME, 'contacts'\);/, 'no book yet: "Contacts" is made'; like $cphp, qr/const MKCOL_BOOK = '<D:mkcol xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav"><D:set><D:prop><D:resourcetype><D:collection\/><CR:addressbook\/><\/D:resourcetype><D:displayname>%s<\/D:displayname>/, 'by the extended MKCOL the contacts app sends';
    like $cphp, qr/return self::card_text\(\$uid !== null && \$old === '' \? '3\.0' : \$version, \$keep\);/, 'a new card is 3.0, an edited one keeps its version';
    like $cphp, qr/if \(\$etag !== \$rec\['etag'\]\) \{\n\s+return \$this->conflict\(\$rec, \$etag, \$body\);/, 'an edit of a card that changed since Roundcube last showed it: a conflict, nothing overwritten';
    like $cphp, qr/\$vcf = \$this->compose\(\$body, \$save_cols, null\);\n\s+list\(\$status, , \$headers\) = \$this->request\('PUT', \$rec\['href'\], \$vcf, null, \['If-Match: ' \. \$etag\], 'text\/vcard; charset=utf-8'\);\n\s+if \(\$status == 412\) \{.*return \$this->conflict\(\$rec\);/s, 'the edit rewrites the stored card with If-Match; a 412 is a conflict too';
    like $cphp, qr/set_error\(self::ERROR_SAVING, 'This contact was changed somewhere else after webmail last looked at it; nothing was overwritten\. Open it again to see the saved version, then make your change on that\.'\)/, 'and the form says so';
    like $cphp, qr/const OWNED = \['FN', 'N', 'NICKNAME', 'ORG', 'TITLE', 'EMAIL', 'TEL', 'ADR', 'BDAY', 'URL', 'NOTE',\n\s+'X-DEPARTMENT', 'X-GENDER', 'X-MAIDENNAME', 'X-ANNIVERSARY', 'X-ASSISTANT', 'X-MANAGER', 'X-SPOUSE',\n\s+'X-JABBER', 'X-ICQ', 'X-MSN', 'X-AIM', 'X-YAHOO', 'X-SKYPE', 'X-SKYPE-USERNAME'\];/, 'the properties Roundcube\'s form owns: its fields as rcube_vcard writes them, FN, N, ORG, TITLE';
    unlike $cphp, qr/const OWNED = \[[^\]]*(?:CATEGORIES|X-HEARTH|UID|PRODID|KEY|GEO)/s, 'labels, the realm\'s own lines, the UID and what a phone wrote are never Roundcube\'s to rewrite';
    like $cphp, qr/if \(in_array\(\$name, \$owned, true\) \|\| \$name === 'REV'\) \{.*\$keep\[\] = \$line;/s, 'every other line goes back out as it came in';
    like $cphp, qr/\$card = new rcube_vcard\(\);.*\$card->set\(\$field, \$value, \$section\);.*self::card_lines\(\$card->export\(false\)\)/s, 'Roundcube\'s own rcube_vcard renders its fields';
    like $cphp, qr/\$org_tail = self::structured_tail\(self::prop_value\(\$line\)\);.*\$line \.= ';' \. \$org_tail;/s, 'the units a phone wrote after the company stay on ORG';
    like $cphp, qr/\$keep\[\] = 'REV:' \. \(\$v4 \? gmdate\('Ymd\\THis\\Z'\) : gmdate\('Y-m-d\\TH:i:s\\Z'\)\);/, 'REV bumped, in the card\'s version\'s form';
    like $cphp, qr/if \(\$n >= 75 && \(ord\(\$c\) & 0xC0\) !== 0x80\) \{/, 'folded at 75 octets, never inside a character';
    like $cphp, qr/return 'PHOTO;ENCODING=b;TYPE=' \. strtoupper\(substr\(\$mime, strlen\('image\/'\)\)\) \. ':' \. base64_encode\(\$photo\);/, 'a photo as the contacts app stores one in a 3.0 card'; like $cphp, qr/return \$v4 \? 'PHOTO:' \. \$photo : 'PHOTO;VALUE=uri:' \. \$photo;/, 'a link stays a link';
    like $cphp, qr/if \(isset\(\$save_data\['photo'\]\)\) \{\n\s+\$owned\[\] = 'PHOTO';/, 'PHOTO is Roundcube\'s only when the form changed it';
    like $cphp, qr/\$trash = \$this->trash_book\(\);.*self::put_line\(\$lines, 'X-HEARTH-TRASHED', 'X-HEARTH-TRASHED:' \. gmdate\('Y-m-d\\TH:i:s\\Z'\)\);.*\$this->request\('PUT', \$trash \. \$file, \$vcf, null, \['If-None-Match: \*'\].*\$this->request\('DELETE', \$rec\['href'\], null, null, \['If-Match: ' \. \$etag\]\)/s, 'delete: stamped into the Trash book (made the first time), then out of its own with If-Match';
    like $cphp, qr/return \$this->make_book\(self::TRASH_NAME, 'trash'\);/, 'the trash is made when missing, as the contacts app names it';
    like $cphp, qr/'A name, a company, an email address or a phone number is needed to save a contact\.'/, 'validate: the contacts page\'s rule for what is enough, after the base class\'s email check';
    like $cphp, qr/private function remember\(\$rec, \$gone = false\).*\$cached\['books'\]\[\$rec\['book'\]\] = '';/s, 'a write goes into the cache at once; the book\'s ctag is forgotten so the next check fetches it again';
    like $cphp, qr/if \(\$etag !== \$rec\['etag'\]\) \{\n\s+\$this->remember\(\$this->record\(\$rec\['book'\], \$rec\['href'\], \$etag, \$body\)\);/, 'opening a card teaches the cache the ETag the next save is checked against';
    like $cphp, qr/'X-Remote-User: ' \. \$this->email/, 'speaks to Radicale as the account, the way the contacts app does';
    like $cphp, qr/stream_context_create\(\['http' => \[\n\s+'method'\s+=> \$method,.*'timeout'\s+=> self::TIMEOUT,.*'ignore_errors'\s+=> true,/s, 'plain PHP streams, a short timeout'; unlike $cphp, qr/curl_|GuzzleHttp/, 'no curl, no Guzzle';
    like $cphp, qr/'PROPFIND', \$this->user_path\(\), self::PROPFIND_BOOKS, 1\)/, 'the books by a PROPFIND, depth 1'; like $cphp, qr/<D:resourcetype\/><D:displayname\/><CS:getctag\/><D:sync-token\/>/, 'asking for the ctag';
    like $cphp, qr/'REPORT', \$href, self::REPORT_CARDS, 1\)/, 'the cards by a REPORT'; like $cphp, qr/<CR:filter test="allof"\/><\/CR:addressbook-query>/, 'the addressbook-query the contacts app sends (everything)';
    like $cphp, qr/'trash' => mb_strtolower\(\$name\) === 'trash' \|\| mb_strtolower\(\$slug\) === 'trash'\];/, 'the contacts app\'s Trash book is known by its name'; like $cphp, qr/private function books\(\)\n\s+\{.*return array_filter\(\$all, function \(\$b\) \{ return !\$b\['trash'\]; \}\);/s, 'and not shown';
    like $cphp, qr/rcube_vcard::import\(\$vcf\)/, 'cards parsed by Roundcube\'s own rcube_vcard'; like $cphp, qr/unset\(\$rec\['photo'\]\)/, 'the cached record carries no photo';
    like $cphp, qr/const FRESH_SECONDS = 60;.*time\(\) - \$cached\['at'\] < self::FRESH_SECONDS.*\(\$cached\['books'\]\[\$href\] \?\? null\) === \$book\['ctag'\]\) \{/s, 'cached a minute without asking, then by the books\' ctags';
    like $cphp, qr/base64_encode\(\$href\), '\+\/', '-_'\), '='\)/, 'a record ID that is the card\'s path, URL-safe';
    like $cphp, qr/compare_search_value\(\$col, \$val, \$search, \$mode\)/, 'the mode bits compared as rcube_addressbook does'; like $cphp, qr/\$fields === 'ID' \|\| \$fields === \$this->primary_key/, 'the direct ID search';
    like $cphp, qr/set_error\(self::ERROR_NO_CONNECTION.*rcube::raise_error\(\[/s, 'Radicale down: an error on the source and one line in the errors log';
    like $php, qr/config->get\('hearth_carddav_url'\)\) \{\n\s+require_once __DIR__ \. '\/hearth_contacts\.php';\n\s+\$this->add_hook\('addressbooks_list'.*add_hook\('addressbook_get'.*output->type != 'html'\) \{\n\s+return;/s, 'the hooks registered on every request, before the page-only part, only with a URL';
    like $php, qr/public function addressbooks_list\(\$args\).*\$args\['sources'\]\[hearth_contacts::ID\] = \[.*'readonly' => false,\n\s+'groups'\s+=> true,/s, 'listed writable, with groups (Roundcube shows the group list and commands only when the source says so)';
    like $php, qr/new hearth_contacts\(\n\s+\(string\) \$this->rc->config->get\('hearth_carddav_url'\),\n\s+\$this->signed_in_as\(\),\n\s+\$this->contacts_name\(\),\n\s+\$this->rc->get_cache\('hearth_contacts', 'db', '1d'\)\)/, 'the instance: Radicale, the signed-in address, Roundcube\'s per-user cache';
    unlike $conf, qr/hearth_carddav_url|hearth_contacts_name|autocomplete_addressbooks/, 'no calendar here: no address book keys, Roundcube completes from its own book alone';
    spew_atomic("$d/config.d/calendar.yml", "features:\n  calendar:\n    enabled: true\n");
    my $mc = wm(); $mc->{identity} = $id; my @cc = $mc->prepare;
    like "@cc", qr/wrote \Q$d\E\/rc\/config\.inc\.php/, 'calendar here: the config changes';
    my $c2 = slurp("$d/rc/config.inc.php");
    like $c2, qr/^\$config\['hearth_carddav_url'\] = 'http:\/\/127\.0\.0\.1:5232';$/m, 'Radicale where the calendar feature listens by default';
    like $c2, qr/^\$config\['hearth_contacts_name'\] = 'Contacts';$/m, 'named after the contacts app';
    like $c2, qr/^\$config\['autocomplete_addressbooks'\] = \['sql', 'hearth_contacts'\];$/m, 'autocomplete from Roundcube\'s own book and the realm\'s';
    spew_atomic("$d/config.d/calendar.yml", "features:\n  calendar:\n    enabled: true\n    listen: http://127.0.0.1:5999/\n");
    my $ml = wm(); $ml->{identity} = $id; $ml->prepare;
    like slurp("$d/rc/config.inc.php"), qr/^\$config\['hearth_carddav_url'\] = 'http:\/\/127\.0\.0\.1:5999';$/m, 'the calendar\'s listen, without the trailing slash';
    my $mo = wm(carddav => 'http://192.0.2.9:5232/'); $mo->{identity} = $id; $mo->prepare;
    like slurp("$d/rc/config.inc.php"), qr/^\$config\['hearth_carddav_url'\] = 'http:\/\/192\.0\.2\.9:5232';$/m, 'features.webmail.carddav names another Radicale (a split fleet)';
    my $mx = wm(carddav => 'false'); $mx->{identity} = $id; $mx->prepare;
    unlike slurp("$d/rc/config.inc.php"), qr/hearth_carddav_url|autocomplete_addressbooks/, 'carddav: false turns it off though calendar is here';
    # a partial apply that enabled calendar: webmail's reconcile renders the config again from what prepare left
    unlink "$d/config.d/calendar.yml";
    my $mp = wm(); $mp->{identity} = $id; $mp->prepare;
    unlike slurp("$d/rc/config.inc.php"), qr/hearth_carddav_url/, 'back to no calendar';
    spew_atomic("$d/config.d/calendar.yml", "features:\n  calendar:\n    enabled: true\n");
    ok Hearth::Webmail->can('reconcile_after_others'), 'webmail reconciles after the others (what other features bring is in its config)';
    my $mr1 = wm(); $mr1->{identity} = $id;
    is_deeply [ $mr1->reconcile ], ["wrote $d/rc/config.inc.php"], 'reconcile: the config follows the calendar feature' or diag explain [ $mr1->reconcile ];
    like slurp("$d/rc/config.inc.php"), qr/^\$config\['hearth_carddav_url'\] = 'http:\/\/127\.0\.0\.1:5232';$/m, 'with Radicale\'s address';
    my $mr2 = wm(); $mr2->{identity} = $id; is_deeply [ $mr2->reconcile ], [], 'and then nothing';
    { local $ENV{HEARTH_SECRETS_DIR} = "$d/nosecrets"; is_deeply [ wm()->reconcile ], [], 'never prepared here: reconcile leaves it to prepare' }
    unlink "$d/config.d/calendar.yml";
    my $mq = wm(); $mq->{identity} = $id; $mq->prepare;
    # hearth account deprovision: Roundcube's rows for the account, through the roundcube role (a fake handle here)
    { package FakeRcDbh; sub new { bless { rows => { 'tester@home.test' => [ 7, 1 ] }, done => [] }, shift }
      sub selectrow_array ($self, $sql, $attr, @bind) { my $r = $self->{rows}{ $bind[0] }; return $r ? @$r : () }
      sub do ($self, $sql, $attr, @bind) { push @{ $self->{done} }, [ $sql, @bind ]; return delete $self->{rows}{ $bind[0] } ? 1 : '0E0' } }
    my $rcdb = FakeRcDbh->new;
    my $mdeprov = wm(); $mdeprov->init(roundcube_dbh => $rcdb);
    ok Hearth::Webmail->can('account_objects') && Hearth::Webmail->can('account_purge'), 'webmail is an object module of hearth account deprovision';
    is_deeply [ $mdeprov->account_objects('Tester@home.test') ], [ { what => 'Roundcube rows', path => 'roundcube user #7', detail => 'user #7 of the roundcube database: preferences, 1 identity, its own address book, caches' } ], 'the account\'s Roundcube rows, the username matched case-blind';
    is_deeply [ $mdeprov->account_objects('nobody@home.test') ], [], 'nothing for an account Roundcube never saw';
    is_deeply [ $mdeprov->account_purge('Tester@home.test') ], ["removed Roundcube's rows for Tester\@home.test from the roundcube database (the user, preferences, identities, its own address book, caches)"], 'purge deletes the user row; the rest goes by cascade';
    is_deeply $rcdb->{done}, [ [ 'DELETE FROM users WHERE lower(username) = ?', 'tester@home.test' ] ], 'one DELETE, the address bound';
    is_deeply [ $mdeprov->account_purge('tester@home.test') ], [], 'and then nothing';
    { local $ENV{HEARTH_SECRETS_DIR} = "$d/nosecrets"; is_deeply [ wm()->account_objects('tester@home.test') ], [], 'never prepared here: nothing to say, no connection tried' }
    is_deeply [ $mdeprov->account_objects('x@home.test', account_id => 7) ], [], 'the hooks take account_id as hearth account deprovision hands it (a signature without it died there)';
    # the request the admin page's Delete and deprovision --purge elsewhere queue: webmail.purge-account { email, account_id }
    my %rk = $mdeprov->admin_requests;
    is_deeply [ keys %rk ], ['webmail.purge-account'], 'one kind'; is $rk{'webmail.purge-account'}{code}, 'request_purge_account', 'its method';
    $rcdb->{rows}{'gone@home.test'} = [ 9, 2 ];
    is_deeply [ $mdeprov->request_purge_account({ email => 'Gone@home.test', account_id => 9 }) ], ["removed Roundcube's rows for Gone\@home.test from the roundcube database (the user, preferences, identities, its own address book, caches)"], 'the user row goes, its identities by cascade';
    is_deeply [ $mdeprov->request_purge_account({ email => 'gone@home.test' }) ], ['no Roundcube rows for gone@home.test in the roundcube database'], 'again: nothing, said';
    like((eval { $mdeprov->request_purge_account({}); 1 } ? '' : $@), qr/^webmail\.purge-account: no email given$/, 'no email: dies');
    like((eval { $mdeprov->request_purge_account({ email => 'a b' }); 1 } ? '' : $@), qr/^webmail\.purge-account: 'a b' is not an email address$/, 'a bad address: dies');
    { local $ENV{HEARTH_SECRETS_DIR} = "$d/nosecrets"; like((eval { wm()->request_purge_account({ email => 'gone@home.test' }); 1 } ? '' : $@), qr/^webmail\.purge-account: the roundcube database cannot be reached from this node/, 'a node never prepared: dies, so the request fails in words') }
    # the generated PHP parses (php -l), when php is here; the CI box has it
    if (grep { -x "$_/php" } split /:/, $ENV{PATH}) {
        for my $f (sort grep { /\.(?:php|inc)$/ } keys %{ Hearth::Webmail::sso_plugin_files() }) {
            my $out = qx{php -l "$d/plugins/hearth_sso/$f" 2>&1};
            like $out, qr/No syntax errors/, "php -l $f";
        }
    }
    else { note 'php is not on PATH: the generated PHP is not syntax-checked here (CI does it)' }
    # the menu's app links: the theme's launcher list without this webmail and without the account page (the menu has it)
    spew_atomic("$d/config.d/apps.yml", "features:\n  webmail:\n    enabled: true\n  drive:\n    enabled: true\n  notes:\n    enabled: true\n  login:\n    enabled: true\n");
    my $ma = wm(); $ma->{identity} = $id; $ma->prepare;
    like slurp("$d/rc/config.inc.php"), qr{^\$config\['hearth_sites'\] = \[\['href' => 'http://drive\.home\.test/', 'label' => 'Drive'\], \['href' => 'http://notes\.home\.test/', 'label' => 'Notes'\]\];$}m, 'drive and notes with a scheme (Roundcube would put a bare //host/ into its skin directory); not Email (this app), not Account (the menu\'s own entry)';
    is_deeply $ma->menu_sites, [ { href => 'http://drive.home.test/', label => 'Drive' }, { href => 'http://notes.home.test/', label => 'Notes' } ], 'menu_sites';
    unlink "$d/config.d/apps.yml";
    # dark: false leaves the colour to the browser
    my $md = wm(dark => 0); $md->{identity} = $id; $md->prepare;
    like slurp("$d/rc/config.inc.php"), qr/^\$config\['hearth_dark_default'\] = false;$/m, 'dark: false';
    my $mb = wm(); $mb->{identity} = $id; $mb->prepare;
    # a PHP string with a quote in it is still a PHP string
    is Hearth::Webmail::_php_q("it's"), q{'it\'s'}, 'quoting'; is Hearth::Webmail::_php_q('a\\b'), q{'a\\\\b'}, 'backslashes too';
    # a file of the plugin changed by hand (or a package): put back, the others untouched
    spew_atomic("$d/plugins/hearth_sso/hearth_sso.js", "// edited\n");
    my $mr = wm(); $mr->{identity} = $id; my @re = $mr->prepare;
    like "@re", qr/wrote the hearth_sso plugin in \Q$d\E\/plugins\/hearth_sso \(hearth_sso\.js\):/, 'only the changed file is rewritten'; is slurp("$d/plugins/hearth_sso/hearth_sso.js"), $js, 'and is ours again';
    # the login runs here: Roundcube talks to it on the loopback
    spew_atomic("$d/config.d/login.yml", "features:\n  login:\n    enabled: true\n");
    my $m3 = wm(); $m3->{identity} = $id; $m3->prepare;
    like slurp("$d/rc/config.inc.php"), qr/oauth_token_uri'\] = 'http:\/\/127\.0\.0\.1:8081\/oauth\/token'.*oauth_identity_uri'\] = 'http:\/\/127\.0\.0\.1:8081\/oauth\/userinfo'/s, 'login here: the loopback';
    unlink "$d/config.d/login.yml";
    # the check notes the older schema; oauth: false keeps the form
    $id->{table} = 0;
    my $xn = wm(); $xn->{identity} = $id;
    like join("\n", @{ $xn->check->{notes} }), qr/Roundcube signs in with its own form: the identity schema has no OAuth tables yet/, 'noted without the tables';
    $id->{table} = 1;
    my $m4 = wm(oauth => 0); $m4->{identity} = $id; my @off = $m4->prepare;
    unlike slurp("$d/rc/config.inc.php"), qr/oauth_provider|hearth_sso|hearth_logout_uri|hearth_account_url|hearth_sites|hearth_dark_default/, 'oauth: false -> no oauth keys, no plugin, none of its keys';
    like slurp("$d/rc/config.inc.php"), qr/^\$config\['skin_logo'\] = \['\*' => 'http:\/\/webmail\.home\.test\/_theme\/logo\.svg'/m, 'the logo stays the theme\'s';
    like "@off", qr/removed \Q$d\E\/plugins\/hearth_sso \(the hearth_sso plugin\)/, 'plugin removed'; ok !-e "$d/plugins/hearth_sso" && !-l "$d/plugin-links/hearth_sso", 'its directory (all four files, localization/) and link gone';
    is_deeply [ grep { /hearth_sso/ } wm(oauth => 0)->prepare ], [], 'nothing more to remove';
    my $xo = wm(oauth => 0); $xo->{identity} = $id;
    is_deeply [ grep { /OAuth/ } @{ $xo->check->{notes} } ], [], 'and no note';
    # forget drops the client
    my $m5 = wm(); $m5->{identity} = $id; $m5->prepare;
    my @f = $m5->forget;
    like "@f", qr/removed the Roundcube OAuth client from the login service/, 'forget: client gone'; ok !$id->{clients}{roundcube}, 'really';
    like "@f", qr/removed \Q$d\E\/plugins\/hearth_sso \(the hearth_sso plugin\)/, 'forget: the plugin gone'; ok !-e "$d/plugins/hearth_sso" && !-l "$d/plugin-links/hearth_sso", 'really';
}

# the identity rule in the plugin: an identity may use an address the account may write from (identity.may_send_from in the
# realm's database; without it, the account's address or any address at its own domain), nothing else; the identities filled in at
# sign-in (docs/webmail.md "Identities"; the SQL itself is t/80-identities.t's)
{
    my $php = Hearth::Webmail::sso_plugin_php();
    like $php, qr/if \(\(\$db = \$this->suite_db\(\)\) !== null\) \{\n\s+\$res = \$db->query\('SELECT identity\.may_send_from\(\?, \?\) AS ok', \$me, \$email\);.*if \(self::truthy\(\$row\['ok'\]\)\) \{\n\s+return \$args;\n\s+\}\n\s+\$args\['abort'\] = true;\n\s+\$args\['message'\] = \$this->refusal\(\);/s, 'the realm\'s database decides, and a refusal names what is allowed';
    like $php, qr/add_hook\('login_after', \[\$this, 'login_after'\]\);/, 'the sign-in fills in the identities';
    like $php, qr/function login_after\(\$args\)\n\s+\{\n\s+try \{\n\s+\$this->sync_identities\(\);\n\s+\} catch \(\\Throwable \$e\) \{\n\s+rcube::raise_error\(.*\n\s+\}\n\s+return \$args;/, 'a failure is logged, never in the way of the sign-in';
    like $php, qr/\$db = \$this->rc->get_dbh\(\);\n\s+\$db->query\('SELECT hearth_sync_identities\(\?, CAST\(\? AS jsonb\)\)', \$me, json_encode\(\$want\)\);.*FROM identity\.from_addresses\(\?\)'/s, 'the list from the realm, the sync in Roundcube\'s own database';
    like $php, qr/config->get\('hearth_identity_dsn', ''\).*rcube_db::factory\(\$dsn, '', false\)/s, 'the realm\'s database through hearth_identity_dsn';
    like $php, qr/gettext\(\['name' => 'identityanyat', 'vars' => \['domain' => substr\(\$a, 2\)\]\]\).*gettext\('identityor'\).*gettext\(\['name' => 'identityallowed', 'vars' => \['allowed' => \$list\]\]\)/s, 'the refusal: the addresses, "any address at" for a pattern, "or" before the last';
    my $labels = Hearth::Webmail::sso_plugin_labels();
    like $labels, qr/^\$labels\['identityallowed'\] = 'An identity here can only use an address that is yours: \$allowed\.';$/m, 'the refusal\'s label';
    like $labels, qr/^\$labels\['identityanyat'\] = 'any address at \$domain';$/m, 'a pattern in words';
    like $php, qr/add_hook\('identity_create', \[\$this, 'identity_check'\]\);\n\s+\$this->add_hook\('identity_update', \[\$this, 'identity_check'\]\);/, 'identity_create and identity_update go through identity_check';
    like $php, qr/public function identity_check\(\$args\)\n\s+\{\n\s+if \(!empty\(\$args\['login'\]\)\) \{\n\s+return \$args;/, 'the first identity (login) is never questioned';
    like $php, qr/\$own = '\@' \. str_replace\('\@', '\.', \$me\);/, 'the own domain is the address with the @ made a dot (Hearth::Util::own_domain)';
    like $php, qr/\$args\['abort'\] = true;\n\s+\$args\['message'\] = \$this->gettext\(\['name' => 'identitydomain'/, 'anything else aborts the save with the label';
    like Hearth::Webmail::sso_plugin_labels(), qr/^\$labels\['identitydomain'\] = 'An identity here can only use your own address or an address at your own domain, @\$domain \(anything@\$domain reaches your mailbox\)\.';$/m, 'the label, with the domain filled in';
}

# ---- the database on another node (docs/db.md, "Roles of the features on a shared database"): the roundcube role, its
# database and schema made there through the cluster's superuser password when this node has it; never re-passworded from here
{
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 203.0.113.30\n  port: 5432\n  name: hearth\n  user: hearth\n");
    my $pw = slurp("$d/secrets/webmail.password") =~ s/\s+$//r;
    $fakedb->{port} = undef; $fakedb->{roles} = {}; $fakedb->{dbs} = {}; $fakedb->{schema} = 0; $fakedb->{granted} = 0; $fakedb->{sql} = []; $fakedb->{tried} = [];
    my @c = wm()->prepare;
    like "@c", qr/remote database: the roundcube database and schema must exist already \(the node that made the roundcube role made them\); not checked from here: no password for the superuser of the database on 203\.0\.113\.30 here: hearth import/, 'no superuser at hand: the role is tried (it opens), the rest is not checked' or diag explain \@c;
    like "@c", qr/remote database: the roundcube role must be allowed to EXECUTE identity\.set_password\(text, text\) there \(the node that made the role granted it\); not checked from here/, 'the set_password grant neither';
    is_deeply $fakedb->{tried}[-1], [ 'roundcube', $pw ], 'tried with this node\'s password'; is scalar @{ $fakedb->{sql} }, 0, 'no SQL';
    spew_atomic("$d/secrets/db.superuser.password", "su-secret\n", 0600);
    @c = wm()->prepare;
    like "@c", qr/created database role roundcube on 203\.0\.113\.30.*created database roundcube on 203\.0\.113\.30.*loaded the Roundcube schema into database roundcube.*let the roundcube role call identity\.set_password\(\)/s, 'with it: role, database, schema and the grant are made there' or diag explain \@c;
    like $fakedb->{sql}[0][1], qr/^CREATE ROLE roundcube LOGIN PASSWORD '\Q$pw\E';\n$/, 'with this node\'s password'; is $fakedb->{sql}[2][0], 'roundcube', 'the schema into its database there';
    $fakedb->{connect_error} = 'FATAL: password authentication failed for user "roundcube"';
    unlink "$d/secrets/webmail.password";
    eval { wm()->prepare }; like $@, qr/^the roundcube role exists on 203\.0\.113\.30 with another password than \Q$d\E\/secrets\/webmail\.password has: hearth import from a node that has it/, 'another password there: refused with the fix, never ALTERed';
    ok !(grep { $_->[1] =~ /ALTER ROLE roundcube/ } @{ $fakedb->{sql} }), 'no ALTER ROLE on a database this node does not host';
    like join("\n", @{ wm()->check->{problems} }), qr/^the roundcube role cannot connect to the database on 203\.0\.113\.30:5432 \(FATAL: password authentication failed for user "roundcube"\): sudo hearth apply makes the role, or says that it exists with another password$/m, 'doctor: the role cannot connect';
    delete $fakedb->{connect_error};
    is_deeply [ grep { /roundcube role/ } @{ wm()->check->{problems} } ], [], 'doctor: quiet when it connects';
    spew_atomic("$d/secrets/webmail.password", "$pw\n", 0600); unlink "$d/secrets/db.superuser.password"; $fakedb->{port} = 5432;
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
}

# ---- webmail on a node without the mail feature (docs/webmail.md, "Webmail on the web pool"): features.webmail.mail_host
# names the mail server -- the mail pool's vip -- and the config points Roundcube there with the certificate verified
{
    is_deeply Hearth::Features->new(dir => "$d/features")->get('webmail')->{requires}, ['web'], 'the manifest requires web alone: where the mail is, the module checks';
    my $needs = "webmail needs the mail feature here, or features.webmail.mail_host naming the mail server (the mail pool's vip)";
    unlink "$d/config.d/mail.yml";
    my $before = scalar @{ $fakedb->{sql} };
    like join("\n", @{ wm()->check->{problems} }), qr/^\Q$needs\E$/m, 'no mail here and no mail_host: a problem';
    eval { wm()->prepare }; is $@, "$needs\n", 'prepare refuses with the same words (hearth enable webmail and hearth apply show them)';
    is scalar @{ $fakedb->{sql} }, $before, 'and did nothing first';
    eval { wm()->reconcile }; is $@, "$needs\n", 'reconcile too (the mail feature disabled under a prepared webmail)';
    # the vip named: IMAP over TLS on 993, submission with STARTTLS on 587, the certificate verified against the system
    # bundle under the names the mail feature puts on its certificate
    %open = ('203.0.113.41:993' => 1);
    my $mv = wm(mail_host => '203.0.113.41');
    is_deeply [ grep { !/roundcube role/ } @{ $mv->check->{problems} } ], [], 'mail_host set: no problem';
    is_deeply [ grep { /993/ } @{ $mv->check->{notes} } ], [], 'and the mail server answers on 993: no note';
    like "@{[ $mv->prepare ]}", qr/wrote \Q$d\E\/rc\/config\.inc\.php/, 'the config changes';
    my $cv = slurp("$d/rc/config.inc.php");
    like $cv, qr/^\$config\['imap_host'\] = 'ssl:\/\/203\.0\.113\.41:993';$/m, 'imap_host: the vip, implicit TLS on 993 (Roundcube 1.6: the scheme and the port in the host)';
    like $cv, qr/^\$config\['smtp_host'\] = 'tls:\/\/203\.0\.113\.41:587';$/m, 'smtp_host: the vip, STARTTLS on 587';
    like $cv, qr/^\$config\['imap_conn_options'\] = \['ssl' => \['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => 'imap\.home\.test', 'cafile' => '\/etc\/ssl\/certs\/ca-certificates\.crt'\]\];$/m, 'IMAP: the certificate verified as imap.<base_domain> against the system bundle';
    like $cv, qr/^\$config\['smtp_conn_options'\] = \['ssl' => \['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => 'smtp\.home\.test', 'cafile' => '\/etc\/ssl\/certs\/ca-certificates\.crt'\]\];$/m, 'submission: as smtp.<base_domain>';
    unlike $cv, qr/allow_self_signed|localhost/, 'nothing of the loopback, nothing self-signed';
    like $cv, qr/^\$config\['smtp_user'\] = '%u';\n\$config\['smtp_pass'\] = '%p';$/m, 'the rest as before';
    is $mv->status_text, 'answering at http://webmail.home.test/ (php 8.5), mail at 203.0.113.41', 'hearth status names the mail host';
    { open my $fh, '>', \my $out; $mv->{cli}{out} = $fh; $mv->cmd_status; close $fh;
      like $out, qr/^  mail:    203\.0\.113\.41 \(imaps 993 answering, submission 587; its certificate must say imap\.home\.test \/ smtp\.home\.test\)$/m, 'hearth webmail status: the mail server, 993 probed, the names the certificate must carry'; }
    # mail_name: the one name on the certificate, for both
    wm(mail_host => '203.0.113.41', mail_name => 'Mail.Other.Example')->prepare;
    like slurp("$d/rc/config.inc.php"), qr/imap_conn_options'\] = \[.*'peer_name' => 'mail\.other\.example'.*smtp_conn_options'\] = \[.*'peer_name' => 'mail\.other\.example'/s, 'mail_name is the peer name for IMAP and submission, lower-cased';
    # a host name as mail_host is its own peer name
    %open = ('mx.other.example:993' => 1);
    wm(mail_host => 'mx.other.example')->prepare;
    like slurp("$d/rc/config.inc.php"), qr/imap_host'\] = 'ssl:\/\/mx\.other\.example:993'.*'peer_name' => 'mx\.other\.example'.*smtp_host'\] = 'tls:\/\/mx\.other\.example:587'.*'peer_name' => 'mx\.other\.example'/s, 'a host name: the connection name is the peer name';
    # the Hearth CA on this node: trusted next to the system store (PHP takes one cafile, and naming one leaves OpenSSL's
    # default paths out, so the store comes along as capath)
    { mkdir "$d/tls"; spew_atomic("$d/tls/ca.crt", "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"); local $ENV{HEARTH_TLS_DIR} = "$d/tls";
      wm(mail_host => 'mx.other.example')->prepare;
      like slurp("$d/rc/config.inc.php"), qr/^\$config\['imap_conn_options'\] = \['ssl' => \['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => 'mx\.other\.example', 'cafile' => '\Q$d\E\/tls\/ca\.crt', 'capath' => '\/etc\/ssl\/certs'\]\];$/m, 'the Hearth CA as cafile, the system store as capath';
      unlink "$d/tls/ca.crt"; }
    # the doctor: the mail server must take a connection on 993 -- a note when it does not; a bad value is a problem
    %open = ();
    like join("\n", @{ wm(mail_host => '203.0.113.41')->check->{notes} }), qr/^the mail server 203\.0\.113\.41 does not answer on 993 \(IMAP over TLS\): no mailbox opens in Roundcube until it does -- is the mail pool up and its vip held, does its firewall let this node in\?$/m, 'noted when 993 does not answer';
    like join("\n", @{ wm(mail_host => 'not a host')->check->{problems} }), qr/^mail_host 'not a host' is not an IPv4 address or a host name$/m, 'a bad mail_host is a problem';
    like join("\n", @{ wm(mail_host => '203.0.113.41', mail_name => 'no spaces here')->check->{problems} }), qr/^mail_name 'no spaces here' is not a host name$/m, 'a bad mail_name too';
    is_deeply [ grep { /993/ } @{ wm(mail_host => 'not a host')->check->{notes} } ], [], 'a bad mail_host is not probed';
    { open my $fh, '>', \my $out; my $md = wm(mail_host => '203.0.113.41'); $md->{cli}{out} = $fh; $md->cmd_status; close $fh;
      like $out, qr/^  mail:    203\.0\.113\.41 \(imaps 993 NOT answering, submission 587;/m, 'hearth webmail status says when 993 does not answer'; }
    # the mail feature here as well: the setting wins (a mail pool that runs webmail points it at the vip; only the holder serves the mailboxes)
    spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n");
    wm(mail_host => '203.0.113.41')->prepare;
    like slurp("$d/rc/config.inc.php"), qr/imap_host'\] = 'ssl:\/\/203\.0\.113\.41:993'/, 'mail here and mail_host set: the setting wins';
    is_deeply [ map { $_->{name} } wm(mail_host => '203.0.113.41')->http_sites ], [ 'webmail', 'mail-to-webmail' ], 'the mail.<base_domain> redirect is the mail feature\'s, served where it runs';
    # a mail pool (the mail feature here with features.mail.vip): the vip is the default -- only the holder serves IMAP, this
    # node's own Dovecot must not be asked -- verified under the same imap./smtp. names; an explicit mail_host still wins
    spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n    vip: 203.0.113.140\n");
    %open = ('203.0.113.140:993' => 1);
    my $mp = wm();
    is $mp->mail_host, '203.0.113.140', 'mail here with a vip: mail_host defaults to the vip';
    like "@{[ $mp->prepare ]}", qr/wrote \Q$d\E\/rc\/config\.inc\.php/, 'and the config changes';
    my $cp = slurp("$d/rc/config.inc.php");
    like $cp, qr/^\$config\['imap_host'\] = 'ssl:\/\/203\.0\.113\.140:993';$/m, 'imap_host: the vip, implicit TLS on 993';
    like $cp, qr/^\$config\['smtp_host'\] = 'tls:\/\/203\.0\.113\.140:587';$/m, 'smtp_host: the vip, STARTTLS on 587';
    like $cp, qr/^\$config\['imap_conn_options'\] = \['ssl' => \['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => 'imap\.home\.test', 'cafile' => '\/etc\/ssl\/certs\/ca-certificates\.crt'\]\];$/m, 'verified as imap.<base_domain>';
    like $cp, qr/^\$config\['smtp_conn_options'\] = \['ssl' => \['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => 'smtp\.home\.test', 'cafile' => '\/etc\/ssl\/certs\/ca-certificates\.crt'\]\];$/m, 'and as smtp.<base_domain>';
    unlike $cp, qr/localhost|allow_self_signed/, 'nothing of the loopback';
    is $mp->status_text, 'answering at http://webmail.home.test/ (php 8.5), mail at 203.0.113.140', 'hearth status names the vip';
    is_deeply [ grep { /993|mail/ } @{ $mp->check->{notes} }, @{ $mp->check->{problems} } ], [], 'the vip answers on 993: nothing to say';
    is wm(mail_host => 'mx.other.example')->mail_host, 'mx.other.example', 'an explicit mail_host wins over the vip';
    spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n    vip: not-an-address\n");
    is wm()->mail_host, undef, 'a vip that is not an address (the mail feature\'s check says so) leaves webmail on the loopback';
    spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n");
    is wm()->mail_host, undef, 'no vip: no mail_host';
    # and without the setting, the mail feature here: today's config, to the letter
    wm()->prepare;
    like slurp("$d/rc/config.inc.php"), qr/^\$config\['imap_host'\] = 'tls:\/\/localhost:143';\n\$config\['imap_conn_options'\] = \['ssl' => \['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true\]\];\n\$config\['smtp_host'\] = 'tls:\/\/localhost:587';\n\$config\['smtp_user'\] = '%u';\n\$config\['smtp_pass'\] = '%p';\n\$config\['smtp_conn_options'\] = \['ssl' => \['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true\]\];$/m, 'the mail feature here: the loopback, STARTTLS, the local certificate as it is';
    is wm()->status_text, 'answering at http://webmail.home.test/ (php 8.5)', 'and hearth status says nothing of the mail host';
    is_deeply [ grep { /mail/ } @{ wm()->check->{problems} } ], [], 'no problem either';
}

done_testing;
