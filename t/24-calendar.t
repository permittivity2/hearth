# The calendar feature: Radicale behind nginx with the login's auth basic --
# config rendering, prepare (config + directories), reconcile (restart on a
# config change), health/check, the per-account listing, deprovision hooks.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path remove_tree);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Config;
use Hearth::CLI;
use Hearth::Calendar;
use Hearth::Storage;
use Hearth::DB::Schema;

$ENV{HEARTH_NO_ROOT_CHECK} = 1;
my $d = tempdir(CLEANUP => 1);
$ENV{HEARTH_RADICALE_CONF}  = "$d/radicale.conf";
$ENV{HEARTH_RADICALE_DIR}   = "$d/collections";
$ENV{HEARTH_RADICALE_CACHE} = "$d/cache"; $ENV{HEARTH_SYSTEMD_ETC} = "$d/etc";
spew_atomic("$d/hearth.conf", "base_domain: home.test\nfeatures: { calendar: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
my (@cmds, $active, $health);
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @cmds, join ' ', @cmd; return ($cmd[-1] eq 'radicale.service' && $cmd[-2] eq '--' && "@cmd" =~ /is-active/) ? ($active ? 0 : 3, '', '') : (0, '', '') };
my $http = sub ($url) { return $health // { success => 0, status => 599, reason => 'Internal Exception', content => 'Connection refused' } };
sub cal (%o) { my $m = Hearth::Calendar->new(cli => $cli, name => 'calendar', config => $cfg, fcfg => { enabled => 1, %{ $o{fcfg} // {} } }, runner => $runner, http => $http, migrate => ($o{migrate} // sub { () })); $m->{wait_tries} = 1; return $m }
sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }

my $m = cal();
# vip_hosts: the sites the edge sends to the calendar vip (vips[].hosts in `hearth --json status`, docs/edge.md) -- this
# site, and the contacts page when that feature is on: it reads and writes this node's Radicale too
is_deeply [ $m->vip_hosts ], ['calendar.home.test'], 'vip_hosts: the calendar site';
{
    local $ENV{HEARTH_FEATURES_DIR} = "$FindBin::Bin/../features";
    spew_atomic("$d/hearth-contacts.conf", "base_domain: home.test\nfeatures: { calendar: { enabled: true }, contacts: { enabled: true }, login: { enabled: true }, web: { enabled: true } }\n");
    my $cfg2 = Hearth::Config->new(conf_path => "$d/hearth-contacts.conf");
    my $cli2 = Hearth::CLI->new(opt => {}); $cli2->{config} = $cfg2;
    my $m2 = Hearth::Calendar->new(cli => $cli2, name => 'calendar', config => $cfg2, fcfg => { enabled => 1 }, runner => $runner, http => $http);
    is_deeply [ $m2->vip_hosts ], ['calendar.home.test', 'contacts.home.test'], 'vip_hosts: with contacts on, its page rides on the calendar vip';
}
is $m->listen, 'http://127.0.0.1:5232', 'default listen'; is $m->host_port, '127.0.0.1:5232';
is $m->url, 'http://calendar.home.test', 'url';
my ($site) = $m->http_sites;
is $site->{name}, 'calendar'; is $site->{host}, 'calendar'; is $site->{proxy}, 'http://127.0.0.1:5232'; is $site->{auth}, 'basic', 'behind the login, email + password the HTTP way';
like $site->{extra}, qr/location = \/\.well-known\/caldav \{ return 301 \/; \}\n.*carddav.*\n\s+client_max_body_size 50m;/, 'the well-known redirects and a body size for big address books';
is_deeply [ $m->firewall_ports ], [], 'nothing on the firewall';
is_deeply [ $m->backup_paths ], ["$d/collections"], 'the collections are backed up';
is_deeply [ $m->data ], [ { what => 'the calendars and address books', path => "$d/collections" }, { what => 'the calendar\'s AI consent and import queue (schema calendar)', db => 1 } ], 'forget keeps them unless --data';
like $m->render_config, qr/^\[server\]\nhosts = 127\.0\.0\.1:5232\n/m, 'config: listen';
like $m->render_config, qr/\[auth\]\n.*\ntype = http_x_remote_user\n\n/, 'config: the account comes from nginx (no lc_username: Radicale 3.1 does not know it)';
like $m->render_config, qr/\[rights\]\ntype = owner_only/, 'config: owner only'; like $m->render_config, qr/filesystem_folder = \Q$d\E\/collections/, 'config: storage';
like cal(fcfg => { listen => 'http://127.0.0.1:6000' })->render_config, qr/hosts = 127\.0\.0\.1:6000/, 'listen from config';

# prepare: writes the config; a running Radicale is restarted by reconcile
$active = 0;
my @ch = $m->prepare;
like "@ch", qr/wrote \Q$d\E\/radicale\.conf/, 'config written'; ok -f "$d/radicale.conf", 'on disk'; is slurp("$d/radicale.conf"), $m->render_config, 'as rendered';
ok !$m->{restart}, 'not running: no restart needed';
is_deeply [ grep { !/group hearth|user hearth-calendar|hearth group/ } $m->prepare ], [], 'second prepare: nothing to do (no radicale user here, so no chown; the web daemon\'s user is made by the fake runner every time)' unless getpwnam('radicale');
like join(' ', $m->prepare), qr/created user hearth-calendar/, 'prepare makes the web view\'s service user' unless getpwnam('hearth-calendar');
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
is $m->status_text, 'not answering; web view not answering', 'down';
$active = 1;
like join("\n", @{ $m->check->{problems} }), qr/radicale\.service is running but Radicale does not answer: HTTP 599/, 'running but silent is a problem';
$active = 0; is_deeply $m->check->{problems}, [], 'not running: the unit check reports that, not us';
$health = { success => 1, status => 200, reason => 'OK', content => '<html>' };
is $m->status_text, 'answering on 127.0.0.1:5232; web view answering on 127.0.0.1:8085', 'up'; $active = 1; is_deeply $m->check->{problems}, [], 'healthy';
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
# the admin page's request, and the account id the page passes (not needed: the directory is named by the address)
{
    make_path("$root/ann\@home.test/cal"); spew_atomic("$root/ann\@home.test/cal/.Radicale.props", '{"tag":"VCALENDAR"}');
    is_deeply [ $m->account_objects('ann@home.test', account_id => 1) ], [ { what => 'calendars and address books', path => "$root/ann\@home.test", detail => '1 calendar, 0 address books, 0 items' } ], 'account_objects takes the id and does not need it';
    my %rq = $m->admin_requests;
    is_deeply [ sort keys %rq ], ['calendar.import', 'calendar.purge-account'], 'two kinds: the purge and the page\'s import'; is $rq{'calendar.purge-account'}{code}, 'request_purge_account', 'its method'; is $rq{'calendar.import'}{code}, 'request_import', 'the import\'s (t/72 runs it)';
    is_deeply [ $m->request_purge_account({ email => 'Ann@home.test', account_id => 1 }) ], [ "removed the calendars and address books $root/ann\@home.test" ], 'the request purges'; ok !-d "$root/ann\@home.test", 'gone';
    is_deeply [ $m->request_purge_account({ email => 'ann@home.test', account_id => 1 }) ], [ "no calendars or address books for ann\@home.test under $d/collections/collection-root on this node" ], 'again: nothing there, said without failing';
    like((eval { $m->request_purge_account({}); 1 } ? '' : $@), qr/^calendar\.purge-account: no email given$/, 'no email: dies');
    like((eval { $m->request_purge_account({ email => '../x@home.test' }); 1 } ? '' : $@), qr/is not an email address/, 'a path in the address: dies');
    is_deeply [ $m->account_objects('.hidden@home.test') ], [], 'a leading dot names nothing'; is_deeply [ $m->account_purge('..') ], [], 'nor ..';
    # on a share root cannot read: the look and the removal as radicale through runuser (the fake runner records; the test's as_root/owner say what we are)
    make_path("$root/bob\@home.test/cal"); @cmds = ();
    { no warnings 'redefine'; local *Hearth::Storage::dir_exists = sub ($mod, $user, $dir, %o) { return $o{as_root} ? do { my ($rc) = $mod->runner->('runuser', '-u', $user, '--', 'test', '-d', $dir); $rc == 0 ? 1 : 0 } : (-d $dir ? 1 : 0) };   # as if -d failed for us
      my @o = $m->account_objects('bob@home.test', as_root => 1, owner => 1);
      is scalar @o, 1, 'seen through radicale'; is $cmds[-1], "runuser -u radicale -- test -d $root/bob\@home.test", 'asked as radicale';
      @cmds = (); my @gone = eval { $m->account_purge('bob@home.test', as_root => 1, owner => 1) }; my $x = $@;
      is_deeply [ grep { /rm -rf|test -e/ } @cmds ], [ "runuser -u radicale -- rm -rf -- $root/bob\@home.test", "runuser -u radicale -- test -e $root/bob\@home.test" ], 'removed as radicale, then checked gone' or diag explain \@cmds;
      like $x, qr/still there as radicale sees it/, 'the fake runner removed nothing, so the check says still there and the purge dies' }
    remove_tree("$root/bob\@home.test");
}

# ---- import: an .ics becomes a calendar collection, a .vcf an address book, laid out as Radicale keeps them
{ package FakeIdentity; sub new { bless {}, shift }
  sub find ($self, $email) { return { 'ann@home.test' => { account_id => 1, email => 'ann@home.test', status => 'active' }, 'bob@home.test' => { account_id => 2, email => 'bob@home.test', status => 'disabled' }, 'old@home.test' => { account_id => 3, email => 'old@home.test', status => 'deleted' } }->{ lc $email } } }
$m->{identity} = FakeIdentity->new;
my $long = 'Dentist with a long description that goes on and on past the seventy-five character fold';
my @tz_paris = ('BEGIN:VTIMEZONE', 'TZID:Europe/Paris', 'BEGIN:STANDARD', 'DTSTART:19701025T030000', 'TZOFFSETFROM:+0200', 'TZOFFSETTO:+0100', 'END:STANDARD', 'END:VTIMEZONE');
my @tz_chicago = ('BEGIN:VTIMEZONE', 'TZID:America/Chicago', 'BEGIN:STANDARD', 'DTSTART:19701101T020000', 'TZOFFSETFROM:-0500', 'TZOFFSETTO:-0600', 'END:STANDARD', 'END:VTIMEZONE');
my @ev1 = ('BEGIN:VEVENT', 'UID:ev-1@old', 'DTSTAMP:20250101T000000Z', 'DTSTART;TZID=Europe/Paris:20250102T100000', "SUMMARY:$long", ' ing point so the line is folded', 'BEGIN:VALARM', 'TRIGGER:-PT10M', 'ACTION:DISPLAY', 'END:VALARM', 'END:VEVENT');
my @ev2 = ('BEGIN:VEVENT', 'DTSTAMP:20250101T000000Z', 'DTSTART:20250103T100000Z', 'SUMMARY:No uid here', 'END:VEVENT');
my @todo = ('BEGIN:VTODO', 'UID:todo-1', 'SUMMARY:Buy milk', 'END:VTODO');
my $ics = join "\r\n", 'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Old System//EN', 'X-WR-CALNAME:Family', @tz_paris, @tz_chicago, @ev1, @ev2, @todo, 'END:VCALENDAR', '';
spew_atomic("$d/family.ics", $ics);
my $p = Hearth::Calendar::parse_vobject($ics);
is_deeply [ $p->{props}{PRODID}, $p->{props}{'X-WR-CALNAME'}, scalar @{ $p->{timezones} }, [ map { $_->{tzid} } @{ $p->{timezones} } ], [ map { [ $_->{tag}, $_->{uid} ] } @{ $p->{items} } ], $p->{other}, $p->{bad} ],
    [ '-//Old System//EN', 'Family', 2, [ 'Europe/Paris', 'America/Chicago' ], [ [ 'VEVENT', 'ev-1@old' ], [ 'VEVENT', undef ], [ 'VTODO', 'todo-1' ] ], 0, 0 ], 'parsed: the calendar\'s properties, the time zones, the items with their UIDs';
is_deeply $p->{items}[0]{lines}, [ 'BEGIN:VEVENT', 'UID:ev-1@old', 'DTSTAMP:20250101T000000Z', 'DTSTART;TZID=Europe/Paris:20250102T100000', "SUMMARY:${long}ing point so the line is folded", 'BEGIN:VALARM', 'TRIGGER:-PT10M', 'ACTION:DISPLAY', 'END:VALARM', 'END:VEVENT' ], 'unfolded; the alarm stays with its event';
is_deeply [ Hearth::Calendar::parse_vobject("BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:a\nEND:VEVENT\nEND:VTODO\nBEGIN:VEVENT\nUID:b\nEND:VEVENT\nBEGIN:VFREEBUSY\nUID:c\nEND:VFREEBUSY\nBEGIN:VEVENT\nUID:d\n")->@{qw(other bad)} ], [ 1, 2 ], 'LF only; an END out of step and a BEGIN left open are counted, a VFREEBUSY is other';
my $ann = "$root/ann\@home.test";
$cli->{opt}{'dry-run'} = 1; ($rc, $out, $x) = run_verb($m, 'import', 'ann@home.test', "$d/family.ics"); delete $cli->{opt}{'dry-run'};
is $rc, 0, 'dry run ok' or diag $x;
is $out, "ann\@home.test: calendar \"Family\" at collection-root/ann\@home.test/family (would be created)\n  would add 3 items (2 events, 1 to-do), 0 already there; 1 had no UID and got one\n", 'dry run says' or diag $out;
ok !-d $ann, 'and writes nothing';
($rc, $out, $x) = run_verb($m, 'import', 'ann@home.test', "$d/family.ics"); is $rc, 0, 'imported' or diag $x;
is $out, "ann\@home.test: calendar \"Family\" at collection-root/ann\@home.test/family (new)\n  added 3 items (2 events, 1 to-do), 0 already there; 1 had no UID and got one\n", 'the report' or diag $out;
is_deeply JSON::PP->new->decode(slurp("$ann/family/.Radicale.props")), { tag => 'VCALENDAR', 'D:displayname' => 'Family', 'C:supported-calendar-component-set' => 'VEVENT,VTODO,VJOURNAL' }, 'the props Radicale reads';
opendir my $fh, "$ann/family"; my @files = sort grep { !/^\./ } readdir $fh; closedir $fh;
is scalar @files, 3, 'one file per item'; like "@files", qr/^ev-1\@old\.ics hearth-[0-9a-f]{32}\.ics todo-1\.ics$/, 'named by UID (a made one for the event without)';
# the modes Radicale's own umask (0027) gives: group-readable; on a shared collections directory the backup reads them as radicale (docs/backup.md)
my $mode = sub ($p) { sprintf '%04o', (stat $p)[2] & 07777 };
is $mode->("$ann/family"), '0750', 'collection dir 0750'; is $mode->($ann), '0750', "the account's dir too";
is $mode->("$ann/family/todo-1.ics"), '0640', 'item files 0640'; is $mode->("$ann/family/.Radicale.props"), '0640', 'the props too';
my $ev = slurp("$ann/family/ev-1\@old.ics");
like $ev, qr/^BEGIN:VCALENDAR\r\nVERSION:2\.0\r\nPRODID:-\/\/Old System\/\/EN\r\nBEGIN:VTIMEZONE\r\nTZID:Europe\/Paris\r\n/, 'each item a VCALENDAR of its own, the source PRODID, the time zone it uses';
unlike $ev, qr/Chicago/, 'not the one it does not'; like $ev, qr/BEGIN:VALARM\r\nTRIGGER:-PT10M\r\nACTION:DISPLAY\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n$/, 'the alarm inside, CRLF throughout';
like $ev, qr/\r\n /, 'long lines folded'; (my $unf = $ev) =~ s/\r\n //g; like $unf, qr/\r\nSUMMARY:\Q$long\Eing point so the line is folded\r\n/, 'and whole once unfolded';
unlike slurp("$ann/family/todo-1.ics"), qr/VTIMEZONE/, 'an item without TZID carries no time zone';
my ($made) = grep { /^hearth-/ } @files; my $made_uid = $made =~ s/\.ics$//r; like slurp("$ann/family/$made"), qr/^BEGIN:VEVENT\r\nUID:\Q$made_uid\E\r\nDTSTAMP/m, 'the made UID is in the file as well as its name';
# again: everything is there (by UID, whatever the files are called); Radicale's lock is taken when it exists
rename "$ann/family/todo-1.ics", "$ann/family/renamed-by-a-client.ics"; spew_atomic("$d/collections/.Radicale.lock", '');
($rc, $out, $x) = run_verb($m, 'import', 'ann@home.test', "$d/family.ics"); is $rc, 0;
is $out, "ann\@home.test: calendar \"Family\" at collection-root/ann\@home.test/family (exists)\n  added 0 items, 3 already there\n", 'a second run adds nothing' or diag $out;
# the same file under another name is another calendar; a messy file still gets its items in, and exit 1
($rc, $out, $x) = run_verb($m, 'import', 'ann@home.test', "$d/family.ics", '--name', 'Work'); like $out, qr/^ann\@home\.test: calendar "Work" at collection-root\/ann\@home\.test\/work \(new\)\n  added 3 items/, '--name';
spew_atomic("$d/messy.ics", join("\r\n", 'BEGIN:VCALENDAR', 'BEGIN:VEVENT', 'UID:lost', 'SUMMARY:x', 'END:VTODO', 'BEGIN:VFREEBUSY', 'UID:fb', 'END:VFREEBUSY', @todo, 'BEGIN:VEVENT', 'UID:open', 'END:VCALENDAR', ''));
($rc, $out, $x) = run_verb($m, 'import', 'ann@home.test', "$d/messy.ics"); is $rc, 1, 'exit 1: something was not taken' or diag $x;
is $out, "ann\@home.test: calendar \"messy\" at collection-root/ann\@home.test/messy (new)\n  added 1 item (1 to-do), 0 already there; 1 other component skipped (VFREEBUSY and such); 2 BEGIN/END out of step: what was in between is lost\n", 'the file\'s name when it has none, the faults counted' or diag $out;
ok -f "$ann/messy/todo-1.ics" && !-e "$ann/messy/lost.ics" && !-e "$ann/messy/open.ics", 'the event closed by the wrong END and the one left open are lost, the to-do between them taken';
# an address book: one .vcf per card, as they are; non-ASCII kept
my $vcf = join "\r\n", 'BEGIN:VCARD', 'VERSION:3.0', 'UID:card-1', 'FN:Ann Example', 'N:Example;Ann;;;', 'EMAIL:ann@home.test', 'END:VCARD', 'BEGIN:VCARD', 'VERSION:3.0', "FN:Zo\x{eb} \x{c9}xample", 'N:Example;Zoe;;;', 'END:VCARD', '';
utf8::encode($vcf); spew_atomic("$d/contacts.vcf", $vcf);
($rc, $out, $x) = run_verb($m, 'import', 'ann@home.test', "$d/contacts.vcf"); is $rc, 0, 'vcf imported' or diag $x;
is $out, "ann\@home.test: address book \"contacts\" at collection-root/ann\@home.test/contacts (new)\n  added 2 items (2 cards), 0 already there; 1 had no UID and got one\n", 'the report' or diag $out;
is_deeply JSON::PP->new->decode(slurp("$ann/contacts/.Radicale.props")), { tag => 'VADDRESSBOOK', 'D:displayname' => 'contacts' }, 'address book props';
is slurp("$ann/contacts/card-1.vcf"), "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:card-1\r\nFN:Ann Example\r\nN:Example;Ann;;;\r\nEMAIL:ann\@home.test\r\nEND:VCARD\r\n", 'a card as it was, no wrapper';
opendir $fh, "$ann/contacts"; my ($zoe) = grep { /^hearth-/ } readdir $fh; closedir $fh; ok $zoe, 'the card without a UID got one';
my $zc = slurp("$ann/contacts/$zoe"); like $zc, qr/^BEGIN:VCARD\r\nUID:hearth-[0-9a-f]{32}\r\nVERSION:3\.0\r\nFN:Zo\xc3\xab \xc3\x89xample\r\n/, 'UTF-8 as it came, the UID added after BEGIN';
is_deeply [ map { { %$_, bytes => 0 } } grep { $_->{email} eq 'ann@home.test' } $m->users ], [ { email => 'ann@home.test', calendars => 3, address_books => 1, items => 9, bytes => 0 } ], 'accounts sees them';
# an existing collection is found by its display name, whatever its directory is called; a disabled account takes an import too
make_path("$root/bob\@home.test/abc"); spew_atomic("$root/bob\@home.test/abc/.Radicale.props", '{"tag":"VCALENDAR","D:displayname":"family"}'); spew_atomic("$root/bob\@home.test/abc/x.ics", "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:ev-1\@old\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n");
($rc, $out, $x) = run_verb($m, 'import', 'bob@home.test', "$d/family.ics"); is $rc, 0 or diag $x;
is $out, "bob\@home.test: calendar \"Family\" at collection-root/bob\@home.test/abc (exists)\n  added 2 items (1 event, 1 to-do), 1 already there; 1 had no UID and got one\n", 'into the collection of that name (case apart), the item there by UID left alone' or diag $out;
ok -f "$root/bob\@home.test/abc/todo-1.ics" && !-e "$root/bob\@home.test/abc/ev-1\@old.ics", 'as on disk';
# faults
($rc, $out, $x) = run_verb($m, 'import', 'nobody@home.test', "$d/family.ics"); like $x, qr/no account nobody/, 'unknown account';
($rc, $out, $x) = run_verb($m, 'import', 'old@home.test', "$d/family.ics"); like $x, qr/old\@home\.test is deleted/, 'a deleted account takes nothing';
($rc, $out, $x) = run_verb($m, 'import', 'ann@home.test', "$d/nope.ics"); like $x, qr/is not a file/, 'a file that is not there';
spew_atomic("$d/empty.ics", "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n"); ($rc, $out, $x) = run_verb($m, 'import', 'ann@home.test', "$d/empty.ics"); like $x, qr/nothing to import in .*: no VEVENT, VTODO or VJOURNAL component/, 'nothing in it';
($rc, $out, $x) = run_verb($m, 'import', 'ann@home.test', "$d/contacts.vcf", '--name', ' '); like $x, qr/^usage: hearth calendar import: --name must be/, 'a blank name';
($rc, $out, $x) = run_verb($m, 'import', 'ann@home.test'); like $x, qr/^usage: hearth calendar import <email> <file/, 'usage';
remove_tree($ann, "$root/bob\@home.test/abc"); unlink "$d/collections/.Radicale.lock";
# forget removes hearth's config, not someone else's
is_deeply [ $m->forget ], [ "removed $d/radicale.conf (hearth's rendering; a reinstall of radicale brings the package's back)" ], 'forget removes the config';
ok !-f "$d/radicale.conf", 'gone';
spew_atomic("$d/radicale.conf", "[server]\nhosts = somewhere\n");
is_deeply [ $m->forget ], [], 'a config hearth did not write stays';

# ---- storage and the vip (Hearth::Storage, Hearth::VIP): the pool of one is untouched; shared collections get a
# RequiresMountsFor= on Radicale's unit; a vip needs shared storage; the import runs on the holder only
{
    my %mnt;      # what findmnt says about the collections: empty = the root filesystem (today's case)
    local $Hearth::Storage::RUNNER = sub (@cmd) { push @cmds, join ' ', @cmd; return (0, '', '') unless $cmd[0] eq 'findmnt'; return (0, ($cmd[-1] eq 'FSTYPE' ? ($mnt{type} // 'ext4') : ($mnt{target} // '/')) . "\n", '') };
    my $sd = "$d/etc/radicale.service.d/hearth-storage.conf";
    my $ours = sub (@l) { grep { !/group hearth|user hearth-calendar|radicale\.conf/ } @l };     # the web daemon's account is made by the fake runner on every prepare; the config was someone else's above
    $active = 1; $health = { success => 1, status => 200, reason => 'OK', content => '<html>' };
    my $m0 = cal(); my @sch = $ours->($m0->prepare); is_deeply \@sch, [], 'pool of one: prepare says nothing about storage' or diag explain \@sch; ok !-e $sd, 'no storage drop-in';
    my $c0 = $m0->check; is_deeply [ grep { /storage|vip/ } @{ $c0->{problems} }, @{ $c0->{notes} } ], [], 'nothing for the doctor' or diag explain $c0;
    is_deeply [ $ours->(cal(fcfg => { storage => 'local' })->prepare) ], [], 'storage: local renders the same'; ok !-e $sd, 'still none';
    ok !defined Hearth::VIP::of($m0), 'no vip'; ok Hearth::VIP::held($m0), 'the pool of one holds everything';
    # forced shared with nothing mounted: the apply refuses (Radicale must not start into an empty mountpoint), the doctor says why, no drop-in
    my $forced = cal(fcfg => { storage => 'shared' });
    eval { $forced->prepare }; is $@, "storage: $d/collections is to be shared but sits on the root filesystem (nothing is mounted there)\n", 'prepare refuses';
    ok !-e $sd, 'no drop-in'; like join("\n", @{ $forced->check->{problems} }), qr/^storage: \Q$d\E\/collections is to be shared but sits on the root filesystem \(nothing is mounted there\)$/m, 'the doctor too';
    # a vip without shared storage is refused
    like join("\n", @{ cal(fcfg => { vip => '203.0.113.50' })->check->{problems} }), qr/^a vip needs shared storage \(203\.0\.113\.50 floats to another node, which must see the same \Q$d\E\/collections; features\.calendar\.storage, docs\/calendar\.md\)$/m, 'a vip with local storage';
    like join("\n", @{ cal(fcfg => { vip => '203.0.113.50', storage => 'local' })->check->{problems} }), qr/^a vip needs shared storage/m, 'said so or not';
    # the collections on nfs: shared by detection, the drop-in, the vip content
    %mnt = (type => 'nfs4', target => "$d/collections"); @cmds = ();
    my $auto = cal(fcfg => { vip => '203.0.113.50' }); $auto->{identity} = FakeIdentity->new; my @ach = $auto->prepare;
    like "@ach", qr/wrote \Q$sd\E \(RequiresMountsFor=\Q$d\E\/collections: radicale\.service waits for the mount and does not start without it\)/, 'the drop-in on Radicale\'s unit';
    is slurp($sd), Hearth::Storage::dropin_text('radicale.service', "$d/collections"), 'its text'; like "@cmds", qr/systemctl --no-ask-password daemon-reload/, 'systemd told';
    my $ac = $auto->check; is_deeply $ac->{problems}, [], 'a vip on shared storage: fine' or diag explain $ac; is_deeply [ grep { /storage/ } @{ $ac->{notes} } ], [ "storage: $d/collections is on nfs4, treated as shared" ], 'the note';
    is_deeply [ $ours->($auto->prepare) ], [], 'again: nothing';
    # the import writes Radicale's files itself: only where Radicale is live
    local $ENV{HEARTH_VIP_DIR} = "$d/vip";
    ($rc, $out, $x) = run_verb($auto, 'import', 'ann@home.test', "$d/family.ics"); is $x, "this node does not hold the calendar vip 203.0.113.50: import on the node that does (hearth fleet status)\n", 'not the holder: refused';
    make_path("$d/vip"); spew_atomic("$d/vip/calendar", '');
    ($rc, $out, $x) = run_verb($auto, 'import', 'ann@home.test', "$d/family.ics"); is $rc, 0, 'the holder imports' or diag $x; remove_tree($ann);
    # forget removes the drop-in (and the config, which this prepare made hearth's again)
    like join("\n", $auto->forget), qr/^removed \Q$sd\E \(the storage is local\)\nremoved \Q$d\E\/radicale\.conf/, 'forget removes the drop-in'; ok !-e $sd, 'gone';
    # pre_install: the radicale user with its pinned uid, ahead of the package (whose postinst skips an existing user)
    @cmds = (); is_deeply [ cal()->pre_install('libmojolicious-perl') ], [], 'nothing unless radicale is about to be installed'; is_deeply [ grep { /useradd|groupadd/ } @cmds ], [], 'nothing run';
    SKIP: {
        skip 'the radicale user exists on this machine', 2 if defined scalar getpwnam('radicale');
        my @pch = cal()->pre_install('radicale', 'libmojolicious-perl');
        like "@pch", qr/created group radicale.*created user radicale/, 'made the group and the user';
        like "@cmds", qr/groupadd --system (?:--gid 5002 )?radicale.*useradd --system (?:--uid 5002 )?--gid radicale --home-dir \/var\/lib\/radicale --no-create-home --shell \/usr\/sbin\/nologin --comment Radicale CalDAV server radicale/s, 'as the package would, with the pinned ids when they are free';
    }
}


# the schema (calendar.ai_consent) and the AI's config: migrated on prepare and reconcile; a database that is not there is not an apply's failure
{
    my @mig;
    my $m = cal(migrate => sub { push @mig, 'x'; return ('migrated calendar to 001') });
    like join(' ', $m->prepare), qr/migrated calendar to 001/, 'prepare applies the schema'; is scalar @mig, 1;
    my @r = $m->reconcile; is scalar @mig, 1, 'reconcile does not migrate twice after a good prepare'; unlike "@r", qr/migrated/;
    $m->reconcile; is scalar @mig, 2, 'but the next apply asks again (a newer hearthd brings migrations)';
    my $down = cal(migrate => sub { die "no database configured\n" });
    my @c = eval { $down->prepare }; is $@, '', 'no database: prepare does not die'; unlike "@c", qr/migrated/;
    is_deeply $down->check->{problems}, [], 'AI off: the missing schema is nobody\'s problem';
    ok !cal()->ai_enabled, 'the AI is off by default';
    my $ai = cal(fcfg => { ai => { enabled => 1 } }, migrate => sub { die "no database configured\n" });
    ok $ai->ai_enabled, 'features.calendar.ai.enabled'; ok !cal(fcfg => { ai => { enabled => 'false' } })->ai_enabled, 'false is off';
    $ai->prepare;
    like join(' ', @{ $ai->check->{problems} }), qr/AI is on but its schema is not migrated \(no database configured/, 'AI on, schema missing: a problem';
    like join(' ', @{ $ai->check->{notes} }), qr/no AI service is set up for this node \(fleet\.ai/, 'AI on, no fleet.ai: a note, the page says so';
    like join(' ', @{ cal(fcfg => { ai => { enabled => 1, model => 'bad model!' } })->check->{problems} }), qr/ai\.model must be a model name/, 'a model name is checked';
    is_deeply [ grep { /model/ } @{ cal(fcfg => { ai => { enabled => 1, model => 'claude-sonnet-5-5', research_model => 'claude-opus-5-5' } })->check->{problems} } ], [], 'real names pass';
    my $sch = Hearth::DB::Schema->new(dbh => undef, dir => "$FindBin::Bin/../schema");
    is_deeply [ map { $_->{name} } $sch->available('calendar') ], ['ai_consent', 'mail_links', 'imports', 'invites'], 'the calendar schema ships its migrations';
    like slurp("$FindBin::Bin/../schema/calendar/003_imports.sql"), qr/account_id\s+bigint\s+NOT NULL REFERENCES identity\.accounts \(account_id\) ON DELETE CASCADE/, 'the imports are owned by the account too';
    like slurp("$FindBin::Bin/../schema/calendar/001_ai_consent.sql"), qr/account_id\s+bigint\s+NOT NULL REFERENCES identity\.accounts \(account_id\) ON DELETE CASCADE/, 'owned by the account: cascade';
}

done_testing;
