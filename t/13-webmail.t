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
mkdir "$d/$_" for qw(config.d features etc state secrets rc);
chmod 0700, "$d/secrets";
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(webmail mail web db);
spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
spew_atomic("$d/schema.pgsql", "CREATE TABLE users (user_id serial);\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets"; $ENV{HEARTH_ROUNDCUBE_DIR} = "$d/rc"; $ENV{HEARTH_ROUNDCUBE_SCHEMA} = "$d/schema.pgsql"; $ENV{HEARTH_ROUNDCUBE_VAR} = "$d/var";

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
    sub superuser_sql ($self, $sql, $db = 'postgres') { push @{ $self->{sql} }, [ $db, $sql ]; $self->{roles}{roundcube} = 1 if $sql =~ /CREATE ROLE roundcube/; $self->{dbs}{roundcube} = 1 if $sql =~ /CREATE DATABASE roundcube/; $self->{schema} = 1 if $sql =~ /CREATE TABLE users/; '' }
    sub superuser_value ($self, $q, $db = 'postgres') { return $q =~ /pg_database WHERE datname = 'roundcube'/ ? ($self->{dbs}{roundcube} ? 1 : 0) : $q =~ /table_name = 'users'/ ? ($self->{schema} ? 1 : 0) : '' }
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

# the PHP site through the web feature
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $web = Hearth::Web->new(cli => cli($cfg), name => 'web', config => $cfg, fcfg => { enabled => 1 }, runner => $runner);
my $t = $web->render({ name => 'webmail', hosts => ['webmail.home.test'], kind => 'root', root => '/var/lib/roundcube/public_html', php => '/run/php/php8.5-fpm.sock', default => 0 });
like $t, qr/index index\.php index\.html;\n\s+location \/ \{\n\s+try_files \$uri \$uri\/ \/index\.php\?\$query_string;/, 'php site routes to index.php';
like $t, qr/location ~ \\\.php\$ \{\n\s+include snippets\/fastcgi-php\.conf;\n\s+fastcgi_pass unix:\/run\/php\/php8\.5-fpm\.sock;/, 'php through php-fpm'; like $t, qr/location ~ \^\/\(config\|temp\|logs\|SQL\|bin\|installer\)/, 'roundcube internals denied';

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
    is_deeply \@c, ["removed $d/rc/config.inc.php"], 'the config went' or diag explain \@c;
    ok !-e "$d/rc/config.inc.php", 'gone';
    spew_atomic("$d/rc/config.inc.php", "<?php\n// the admin's\n");
    is_deeply [ wm()->forget ], [], "a config.inc.php that is not hearth's is left alone"; unlink "$d/rc/config.inc.php";
    my @data = wm()->data;
    is_deeply [ map { $_->{path} // 'db' } @data ], [ "$d/secrets/webmail.password", "$d/secrets/webmail.des_key", 'db' ], 'password, session key, the database';
    like "@{[ wm()->forget_data ]}", qr/removed the roundcube role's password.*removed Roundcube's session key/, '--data removes the secrets';
    ok !-e "$d/secrets/webmail.password" && !-e "$d/secrets/webmail.des_key", 'gone';
}

done_testing;
