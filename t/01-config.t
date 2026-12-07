use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);

my $d = tempdir(CLEANUP => 1);
mkdir "$d/config.d";

# no file at all -> defaults
my $c = Hearth::Config->new(conf_path => "$d/none.conf");
is_deeply $c->load, { base_domain => 'example.com', features => {} }, 'defaults when no config exists';
is $c->conf_d, '/etc/hearth/config.d', 'default drop-in dir when there is no include';

spew_atomic("$d/hearth.conf", <<"EOT");
base_domain: home.test
features:
  web: true
  dns: { enabled: false, port: 53 }
include: $d/config.d/
EOT
$c = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cfg = $c->load;
is $cfg->{base_domain}, 'home.test', 'base_domain read';
is_deeply $cfg->{features}{web}, { enabled => 1 }, 'bare true normalised to {enabled=>1}';
is_deeply $cfg->{features}{dns}, { enabled => 0, port => 53 }, 'mapping kept, enabled normalised';
ok !exists $cfg->{include}, 'include is not part of the effective config';
is $c->conf_d, "$d/config.d", 'drop-in dir comes from include:';
is_deeply [ $c->enabled_features ], ['web'], 'enabled_features';

# drop-ins override, in name order, key by key
spew_atomic("$d/config.d/10-a.yml", "features:\n  web: false\n  dns: { port: 5353 }\n");
spew_atomic("$d/config.d/20-b.yml", "features:\n  dns:\n    enabled: yes\n");
spew_atomic("$d/config.d/ignored.txt", "features: { web: true }\n");
$cfg = Hearth::Config->new(conf_path => "$d/hearth.conf")->load;
is_deeply $cfg->{features}{web}, { enabled => 0 }, 'drop-in turns web off';
is_deeply $cfg->{features}{dns}, { enabled => 1, port => 5353 }, 'two drop-ins merge key by key, later wins';
is_deeply [ Hearth::Config->new(conf_path => "$d/hearth.conf")->sources ],
    [ "$d/hearth.conf", "$d/config.d/10-a.yml", "$d/config.d/20-b.yml" ], 'sources in order; non-yml ignored';

# set_feature writes one drop-in per feature and preserves the user's other keys
$c = Hearth::Config->new(conf_path => "$d/hearth.conf");
spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: false\n    relay: smtp.home.test\n");
my $p = $c->set_feature('mail', enabled => 1);
is $p, "$d/config.d/mail.yml", 'drop-in path';
like slurp($p), qr/^# .*written by `hearth enable\|disable mail`/, 'header comment';
like slurp($p), qr/enabled: true/, 'boolean written as true';
like slurp($p), qr/relay: smtp\.home\.test/, 'other keys kept';
ok Hearth::Config->new(conf_path => "$d/hearth.conf")->is_enabled('mail'), 'mail now enabled';
$c->set_feature('mail', enabled => 0);
like slurp($p), qr/enabled: false/, 'disable writes false';
ok !Hearth::Config->new(conf_path => "$d/hearth.conf")->is_enabled('mail'), 'mail now off';

# errors are loud
spew_atomic("$d/bad.conf", "base_domain: 'not a domain'\n");
eval { Hearth::Config->new(conf_path => "$d/bad.conf")->load };
like $@, qr/config error: base_domain/, 'bad base_domain rejected';
spew_atomic("$d/bad2.conf", "features: [web]\n");
eval { Hearth::Config->new(conf_path => "$d/bad2.conf")->load };
like $@, qr/features must be a mapping/, 'features list rejected';
spew_atomic("$d/bad3.conf", "features:\n  'Web Server': true\n");
eval { Hearth::Config->new(conf_path => "$d/bad3.conf")->load };
like $@, qr/bad feature name/, 'bad feature name rejected';

done_testing;
