# The calendar feature: Radicale behind nginx with the login's auth basic --
# config rendering, prepare (config + directories), reconcile (restart on a
# config change), health/check, the per-account listing, deprovision hooks.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Config;
use Hearth::CLI;
use Hearth::Calendar;

$ENV{HEARTH_NO_ROOT_CHECK} = 1;
my $d = tempdir(CLEANUP => 1);
$ENV{HEARTH_RADICALE_CONF}  = "$d/radicale.conf";
$ENV{HEARTH_RADICALE_DIR}   = "$d/collections";
$ENV{HEARTH_RADICALE_CACHE} = "$d/cache";
spew_atomic("$d/hearth.conf", "base_domain: home.test\nfeatures: { calendar: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
my (@cmds, $active, $health);
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @cmds, join ' ', @cmd; return ($cmd[-1] eq 'radicale.service' && $cmd[-2] eq '--' && "@cmd" =~ /is-active/) ? ($active ? 0 : 3, '', '') : (0, '', '') };
my $http = sub ($url) { return $health // { success => 0, status => 599, reason => 'Internal Exception', content => 'Connection refused' } };
sub cal (%o) { my $m = Hearth::Calendar->new(cli => $cli, name => 'calendar', config => $cfg, fcfg => { enabled => 1, %{ $o{fcfg} // {} } }, runner => $runner, http => $http); $m->{wait_tries} = 1; return $m }
sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }

my $m = cal();
is $m->listen, 'http://127.0.0.1:5232', 'default listen'; is $m->host_port, '127.0.0.1:5232';
is $m->url, 'http://calendar.home.test', 'url';
my ($site) = $m->http_sites;
is $site->{name}, 'calendar'; is $site->{host}, 'calendar'; is $site->{proxy}, 'http://127.0.0.1:5232'; is $site->{auth}, 'basic', 'behind the login, email + password the HTTP way';
like $site->{extra}, qr/location = \/\.well-known\/caldav \{ return 301 \/; \}\n.*carddav.*\n\s+client_max_body_size 50m;/, 'the well-known redirects and a body size for big address books';
is_deeply [ $m->firewall_ports ], [], 'nothing on the firewall';
is_deeply [ $m->backup_paths ], ["$d/collections"], 'the collections are backed up';
is_deeply [ $m->data ], [ { what => 'the calendars and address books', path => "$d/collections" } ], 'forget keeps them unless --data';
like $m->render_config, qr/^\[server\]\nhosts = 127\.0\.0\.1:5232\n/m, 'config: listen';
like $m->render_config, qr/\[auth\]\n.*\ntype = http_x_remote_user\n\n/, 'config: the account comes from nginx (no lc_username: Radicale 3.1 does not know it)';
like $m->render_config, qr/\[rights\]\ntype = owner_only/, 'config: owner only'; like $m->render_config, qr/filesystem_folder = \Q$d\E\/collections/, 'config: storage';
like cal(fcfg => { listen => 'http://127.0.0.1:6000' })->render_config, qr/hosts = 127\.0\.0\.1:6000/, 'listen from config';

# prepare: writes the config; a running Radicale is restarted by reconcile
$active = 0;
my @ch = $m->prepare;
like "@ch", qr/wrote \Q$d\E\/radicale\.conf/, 'config written'; ok -f "$d/radicale.conf", 'on disk'; is slurp("$d/radicale.conf"), $m->render_config, 'as rendered';
ok !$m->{restart}, 'not running: no restart needed';
is_deeply [ $m->prepare ], [], 'second prepare: nothing to do (no radicale user here, so no chown)' unless getpwnam('radicale');
eval { $m->reconcile }; like $@, qr/^radicale is not answering on 127\.0\.0\.1:5232 \(HTTP 599 .*journalctl -u radicale\)/, 'a Radicale that never answers fails the apply';
$health = { success => 1, status => 200, reason => 'OK', content => '<html>' };
is_deeply [ $m->reconcile ], [], 'nothing to restart';
$active = 1; $health = { success => 1, status => 200, reason => 'OK', content => '<html>' };
my $m2 = cal(fcfg => { listen => 'http://127.0.0.1:6000' });
like join(' ', $m2->prepare), qr/updated \Q$d\E\/radicale\.conf/, 'a changed listen rewrites the config';
ok $m2->{restart}, 'running on the old config: restart flagged';
@cmds = ();
like join(' ', $m2->reconcile), qr/^restarted radicale \(its config changed\)/, 'reconcile restarts it';
like "@cmds", qr/systemctl --no-ask-password restart -- radicale\.service/, 'the restart command';
is_deeply [ $m2->reconcile ], [], 'and only once';
# dry run: nothing written
{
    local $cli->{opt}{'dry-run'} = 1;
    my $m3 = cal(fcfg => { listen => 'http://127.0.0.1:7000' });
    like join(' ', $m3->prepare), qr/updated/, 'dry run reports'; like slurp("$d/radicale.conf"), qr/hosts = 127\.0\.0\.1:6000/, 'but does not write';
    @cmds = (); like join(' ', $m3->reconcile), qr/restarted radicale/, 'dry run reports the restart'; unlike "@cmds", qr/restart/, 'and does not run it';
    $health = undef;
}

# health and check
$health = undef;
is $m->status_text, 'not answering', 'down';
$active = 1;
like join("\n", @{ $m->check->{problems} }), qr/radicale\.service is running but Radicale does not answer: HTTP 599/, 'running but silent is a problem';
$active = 0; is_deeply $m->check->{problems}, [], 'not running: the unit check reports that, not us';
$health = { success => 1, status => 200, reason => 'OK', content => '<html>' };
is $m->status_text, 'answering on 127.0.0.1:5232', 'up'; $active = 1; is_deeply $m->check->{problems}, [], 'healthy';
$health = { success => 0, status => 302, reason => 'Found', content => '' }; ok $m->health->{up}, 'a redirect from the web page counts as answering';
$health = { success => 1, status => 200, reason => 'OK', content => '' };
like join("\n", @{ cal(fcfg => { listen => 'localhost' })->check->{problems} }), qr/listen must be http:\/\/host:port/, 'listen checked';

# what is stored: collection-root/<user>/<collection>/.Radicale.props + one file per item
my $root = "$d/collections/collection-root";
make_path("$root/ann\@home.test/cal1", "$root/ann\@home.test/book", "$root/ann\@home.test/junk", "$root/bob\@home.test/cal");
spew_atomic("$root/ann\@home.test/cal1/.Radicale.props", '{"tag":"VCALENDAR","D:displayname":"Home"}');
spew_atomic("$root/ann\@home.test/book/.Radicale.props", '{"tag":"VADDRESSBOOK"}');
spew_atomic("$root/bob\@home.test/cal/.Radicale.props", '{"tag":"VCALENDAR"}');
spew_atomic("$root/ann\@home.test/cal1/$_.ics", "BEGIN:VCALENDAR\nEND:VCALENDAR\n") for 1 .. 3;
spew_atomic("$root/ann\@home.test/book/x.vcf", "BEGIN:VCARD\nEND:VCARD\n");
spew_atomic("$root/ann\@home.test/cal1/.Radicale.cache", 'x');
is_deeply [ map { { %$_, bytes => 0 } } $m->users ], [ { email => 'ann@home.test', calendars => 1, address_books => 1, items => 4, bytes => 0 }, { email => 'bob@home.test', calendars => 1, address_books => 0, items => 0, bytes => 0 } ], 'users: counts per account, dot files and untagged directories skipped';
ok((grep { $_->{email} eq 'ann@home.test' } $m->users)[0]{bytes} > 0, 'bytes counted');
my ($rc, $out, $x) = run_verb($m, 'accounts'); is $rc, 0, 'accounts ok' or diag $x;
like $out, qr/^ACCOUNT\s+CALENDARS\s+ADDRESS BOOKS\s+ITEMS\s+SIZE\nann\@home\.test\s+1\s+1\s+4\s+0\.0 MB\nbob\@home\.test\s+1\s+0\s+0\s+0\.0 MB\n$/, 'accounts table'; unlike $out, qr/Home|VCALENDAR/, 'no names, no content';
$cli->{opt}{json} = 1; ($rc, $out) = run_verb($m, 'accounts'); like $out, qr/"items" : 4/, 'json'; delete $cli->{opt}{json};
($rc, $out, $x) = run_verb($m, 'status'); is $rc, 0; like $out, qr/^calendar: Radicale answering on 127\.0\.0\.1:5232\n  2 accounts with calendars or address books\n  phones and calendar programs: http:\/\/calendar\.home\.test\/ with the account email and password\n/, 'status';
($rc, $out) = run_verb($m, 'url'); is $out, "http://calendar.home.test/\n", 'url verb';
# deprovision hooks
is_deeply [ $m->account_objects('Ann@home.test') ], [ { what => 'calendars and address books', path => "$root/ann\@home.test", detail => '1 calendar, 1 address book, 4 items' } ], 'account_objects (case folded)';
is_deeply [ $m->account_objects('nobody@home.test') ], [], 'nothing for an account without any';
is_deeply [ $m->account_purge('ann@home.test') ], [ "removed the calendars and address books $root/ann\@home.test" ], 'account_purge';
ok !-d "$root/ann\@home.test", 'gone'; ok -d "$root/bob\@home.test", "bob's untouched";
is_deeply [ $m->account_purge('ann@home.test') ], [], 'purge again: nothing';
# forget removes hearth's config, not someone else's
is_deeply [ $m->forget ], [ "removed $d/radicale.conf (hearth's rendering; a reinstall of radicale brings the package's back)" ], 'forget removes the config';
ok !-f "$d/radicale.conf", 'gone';
spew_atomic("$d/radicale.conf", "[server]\nhosts = somewhere\n");
is_deeply [ $m->forget ], [], 'a config hearth did not write stays';

done_testing;
