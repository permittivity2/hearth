# The webmail feature: the PHP version and unit known before install, debconf
# seeded before the packages, Roundcube provisioned on the suite's cluster, the
# generated config, the PHP site through the web feature, status.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Webmail;
use Hearth::Web;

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
    sub new { bless { roles => {}, dbs => {}, sql => [], port => 5432 }, shift }
    sub local_port ($self) { $self->{port} }
    sub role_exists ($self, $r) { $self->{roles}{$r} ? 1 : 0 }
    sub superuser_sql ($self, $sql, $db = 'postgres') { push @{ $self->{sql} }, [ $db, $sql ]; $self->{roles}{roundcube} = 1 if $sql =~ /CREATE ROLE roundcube/; $self->{dbs}{roundcube} = 1 if $sql =~ /CREATE DATABASE roundcube/; $self->{schema} = 1 if $sql =~ /CREATE TABLE users/; $self->{granted} = 1 if $sql =~ /GRANT EXECUTE ON FUNCTION identity\.set_password/; '' }
    sub superuser_value ($self, $q, $db = 'postgres') { return $q =~ /pg_database WHERE datname = 'roundcube'/ ? ($self->{dbs}{roundcube} ? 1 : 0) : $q =~ /table_name = 'users'/ ? ($self->{schema} ? 1 : 0) : $q =~ /pg_proc/ ? ($self->{no_fn} ? 0 : 1) : $q =~ /has_function_privilege/ ? ($self->{granted} ? 't' : 'f') : '' }
}
my $fakedb = FakeDBModule->new;
my %http;
require Hearth::CLI;
sub cli ($cfg) { return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI' }
sub wm (%fcfg) { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); my $m = Hearth::Webmail->new(cli => cli($cfg), name => 'webmail', config => $cfg, fcfg => { enabled => 1, %fcfg }, runner => $runner, db => $fakedb); $m->{http} = sub ($host) { $http{res} // { success => 0, status => 502, reason => 'Bad Gateway' } }; $m }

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
is $grant->[0], 'hearth', 'granted in the suite database'; is $grant->[1], "GRANT USAGE ON SCHEMA identity TO roundcube;\nGRANT EXECUTE ON FUNCTION identity.set_password(text, text) TO roundcube;\n", 'EXECUTE on the function and nothing else';
my $pconf = slurp("$d/rc/plugins/password/config.inc.php");
like $pconf, qr/^\$config\['password_driver'\] = 'sql';$/m, 'sql driver'; like $pconf, qr/^\$config\['password_query'\] = 'SELECT identity\.set_password\(%u, %P\)';$/m, 'through the function';
like $pconf, qr/^\$config\['password_db_dsn'\] = 'pgsql:\/\/roundcube:\Q$pw\E\@127\.0\.0\.1:5432\/hearth';$/m, 'the suite database, as roundcube';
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
    # signing out of Roundcube signs out of the suite: hearth's plugin, linked where Roundcube looks
    like "@ch", qr/wrote \Q$d\E\/plugins\/hearth_sso\/hearth_sso\.php \(signing out of Roundcube signs out of the suite\).*linked \Q$d\E\/plugin-links\/hearth_sso/s, 'the plugin written and linked' or diag explain \@ch;
    like slurp("$d/plugins/hearth_sso/hearth_sso.php"), qr/class hearth_sso extends rcube_plugin.*add_hook\('logout_after'.*config->get\('hearth_logout_uri'\)/s, 'the plugin: logout_after -> the login';
    is readlink("$d/plugin-links/hearth_sso"), "$d/plugins/hearth_sso", 'the link';
    like $conf, qr/^\$config\['plugins'\] = \['archive', 'zipdownload', 'password', 'hearth_sso'\];$/m, 'plugin on';
    like $conf, qr/^\$config\['hearth_logout_uri'\] = 'http:\/\/login\.home\.test\/logout';$/m, 'where the browser goes after Roundcube\'s own logout';
    my $m2 = wm(); $m2->{identity} = $id;
    is_deeply [ $m2->prepare ], [], 'second prepare: nothing' or diag explain [ $m2->prepare ];
    is $id->{sets}, 1, 'registered once';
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
    unlike slurp("$d/rc/config.inc.php"), qr/oauth_provider|hearth_sso|hearth_logout_uri/, 'oauth: false -> no oauth keys, no plugin';
    like "@off", qr/removed \Q$d\E\/plugins\/hearth_sso\/hearth_sso\.php/, 'plugin removed'; ok !-e "$d/plugins/hearth_sso" && !-l "$d/plugin-links/hearth_sso", 'its directory and link gone';
    my $xo = wm(oauth => 0); $xo->{identity} = $id;
    is_deeply [ grep { /OAuth/ } @{ $xo->check->{notes} } ], [], 'and no note';
    # forget drops the client
    my $m5 = wm(); $m5->{identity} = $id; $m5->prepare;
    my @f = $m5->forget;
    like "@f", qr/removed the Roundcube OAuth client from the login service/, 'forget: client gone'; ok !$id->{clients}{roundcube}, 'really';
}

done_testing;
