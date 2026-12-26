# Sentry::Diff: the keyed sets of a run, added/removed/changed between two fixture runs, the allowlist's `known`,
# the baseline, the rendering
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use File::Copy qw(copy);
use JSON::PP ();
use Sentry::Diff ();

my $fx = "$FindBin::Bin/fixtures";
my $dir = tempdir(CLEANUP => 1);
# two runs laid out as the collector writes them: nodes/<host>.json plus the suite-level files
for my $r (qw(a b)) {
    make_path("$dir/$r/nodes");
    copy($_, "$dir/$r/nodes/") for glob("$fx/facts-$r/*.json");
}
my $J = JSON::PP->new->canonical;
sub put ($run, $name, $data) { open my $fh, '>', "$dir/$run/$name"; print {$fh} $J->encode($data); close $fh }
put('a', 'alerts.json', { alerts => [], alertmanager_up => 1 });
put('b', 'alerts.json', { alerts => [ { labels => { alertname => 'ApiTokenRefusals', host => 'sb-2', severity => 'warning' } } ], alertmanager_up => 1 });
put('a', 'accounts.json', [ { email => 'admin@example.com', roles => 'admin', status => 'active', second_factor_kinds => 'totp' }, { email => 'tester@example.com', roles => '', status => 'active' } ]);
put('b', 'accounts.json', [ { email => 'admin@example.com', roles => 'admin', status => 'active', second_factor_kinds => 'totp' }, { email => 'tester@example.com', roles => 'admin', status => 'active' } ]);
put('a', 'prom.json', { targets_down => { diff => 1, rows => [] }, badips_blocked => { diff => 0, rows => [ { labels => { instance => 'e1' }, value => '10' } ] } });
put('b', 'prom.json', { targets_down => { diff => 1, rows => [ { labels => { instance => '192.0.2.53:9100', job => 'node' }, value => '0' } ] }, badips_blocked => { diff => 0, rows => [ { labels => { instance => 'e1' }, value => '12' } ] } });
put('b', 'errors.json', [ { step => 'zones.json', why => 'timed out' }, { step => 'fleet-security.json', why => 'a node did not answer', severity => 'note' } ]);

# the sets of one run
my $S = Sentry::Diff::sets_of_run("$dir/b");
is $S->{'sb-2|users'}{mallory}, 'uid=1001 shell=/bin/bash', 'a passwd row keyed by name';
is $S->{'sb-2|keys'}{'mallory SHA256:MALLORYKEY000000000000000000000000000000000'}, 'ED25519 mallory@evil (/home/mallory/.ssh/authorized_keys mode=0600)', 'a key keyed by user + fingerprint';
is $S->{'sb-2|listeners'}{'tcp:0.0.0.0:4444:nc'}, 'UNEXPECTED (netcat-openbsd)', 'an unexpected listener';
is $S->{'sb-2|setuid'}{'/usr/local/bin/sh'}, 'mode=4755 owner=root UNOWNED', 'an unowned setuid binary';
is $S->{'sb-1|sudo_members'}{'sudo:me'}, 'member', 'sudo members from a group => [users] map';
is $S->{"sb-1|packages"}{set_sha256}, "bbbb51", "the package set as one hash";
is $S->{'-|alerts'}{'ApiTokenRefusals sb-2'}, 'warning', 'an alert keyed by name + host';
is $S->{'-|accounts'}{'tester@example.com'}, 'roles=admin status=active 2fa=none', 'an account row';
is $S->{'-|admins'}{'tester@example.com'}, '2fa=none', 'an admin without a second factor';
is $S->{'-|prom'}{'targets_down {instance=192.0.2.53:9100}'}, '0', 'a prom row keyed by query + labels (job and __name__ dropped)';
ok !exists $S->{'-|prom'}{'badips_blocked {instance=e1}'}, 'a count-only query is not a keyed row';

# the diff a -> b
my $d = Sentry::Diff::diff("$dir/a", "$dir/b", suite => 'sandbox');
ok !$d->{baseline}, 'not a baseline';
ok !$d->{empty}, 'not empty';
my %added = map { ("$_->{node}|$_->{section}|$_->{key}" => $_) } @{ $d->{added} };
my %changed = map { ("$_->{node}|$_->{section}|$_->{key}" => $_) } @{ $d->{changed} };
ok $added{'sb-2|users|mallory'}, 'mallory added';
ok $added{'sb-2|keys|mallory SHA256:MALLORYKEY000000000000000000000000000000000'}, 'her key added';
ok $added{'sb-2|timers|totally-fine.timer'}, 'the timer added';
ok $added{'sb-2|listeners|tcp:0.0.0.0:4444:nc'}, 'the listener added';
ok $added{'sb-2|setuid|/usr/local/bin/sh'}, 'the setuid copy added';
ok $added{'sb-2|world_writable|/etc/motd'}, 'the world-writable file added';
ok $added{'sb-2|outbound|1.1.1.1:443'}, 'the outbound connection added';
ok $added{'-|alerts|ApiTokenRefusals sb-2'}, 'the alert added';
ok $added{'-|prom|targets_down {instance=192.0.2.53:9100}'}, 'the prom row added';
is $changed{'sb-2|nft|ruleset'}{before}, 'nft52', 'the nft hash changed (before)';
is $changed{'-|accounts|tester@example.com'}{after}, 'roles=admin status=active 2fa=none', 'the account row changed';
ok $added{'-|admins|tester@example.com'}, 'a new admin is an addition under admins';
is scalar(grep { $_->{section} eq "packages" } @{ $d->{changed} }), 3, "the package set hash changed on three nodes";
is $added{'sb-2|users|mallory'}{class}, 'compromise', 'users are a sign of compromise';
is $changed{"sb-1|packages|set_sha256"}{class}, "hygiene", "packages are hygiene";
is $d->{counts}{errors}, 1, 'one error counted';
is $d->{counts}{notes}, 1, 'one note counted';
is $d->{counts}{blind_spots}, 1, 'the missing section of sb-3 is a blind spot';

# the reverse diff: removals, and an ended outbound connection is not reported
my $rev = Sentry::Diff::diff("$dir/b", "$dir/a", suite => 'sandbox');
ok((grep { $_->{section} eq 'users' && $_->{key} eq 'mallory' } @{ $rev->{removed} }), 'mallory removed in the reverse diff');
ok !(grep { $_->{section} eq 'outbound' } @{ $rev->{removed} }), 'an outbound connection that ended is not news';

# the allowlist marks known
my $allow = [ { match => { suite => 'sandbox', node_glob => 'sb-*', section => 'packages', key => '*' }, why => 'release day', added => '2026-12-26', by => 'me' },
              { match => { section => 'alerts', key => 'ApiTokenRefusals *' }, why => 'a script looping on a stale token, known' , added => '2026-12-26' } ];
my $k = Sentry::Diff::diff("$dir/a", "$dir/b", suite => 'sandbox', allowlist => $allow);
is scalar(grep { $_->{section} eq 'packages' } @{ $k->{changed} }), 0, 'allowlisted package changes leave the changed list';
is scalar(grep { $_->{section} eq 'packages' } @{ $k->{known} }), 3, '... and are listed as known';
is scalar(grep { $_->{section} eq 'alerts' } @{ $k->{known} }), 1, 'a key glob matches the alert';
is((grep { $_->{section} eq 'packages' } @{ $k->{known} })[0]{why}, 'release day', 'the why travels');
my $other = Sentry::Diff::diff("$dir/a", "$dir/b", suite => 'other', allowlist => $allow);
is scalar(grep { $_->{section} eq 'packages' } @{ $other->{changed} }), 3, 'an entry for one suite does not match another';
ok !$k->{empty}, 'known items alone do not empty a diff that has other changes';
my $only_known = Sentry::Diff::diff("$dir/a", "$dir/b", suite => 'sandbox', allowlist => [ { match => { section => '*' }, why => 'everything' } ]);
is scalar(@{ $only_known->{added} }) + scalar(@{ $only_known->{changed} }), 0, 'section * allowlists everything';
ok !$only_known->{empty}, 'but an error still makes the diff non-empty';

# the baseline: no earlier run
my $base = Sentry::Diff::diff("$dir/none", "$dir/a", suite => 'sandbox');
ok $base->{baseline}, 'no earlier run = baseline';
ok scalar(@{ $base->{added} }) > 20, 'everything is added';
is scalar(@{ $base->{removed} }) + scalar(@{ $base->{changed} }), 0, 'nothing removed or changed';

# the rendering
my $md = Sentry::Diff::render_md($d, date => '2026-12-26');
like $md, qr/^# Sentry diff -- sandbox -- 2026-12-26/, 'the title';
like $md, qr/## Signs of compromise \(\d+\)/, 'the compromise group';
like $md, qr/### node sb-2/, 'grouped by node';
like $md, qr/\*\*keys\*\* -- authorized ssh keys/, 'the section with its words';
like $md, qr/\[added\] `mallory`: `uid=1001 shell=\/bin\/bash`/, 'an added line';
like $md, qr/\[changed\] `ruleset`: `nft52` -> `changed`/, 'a changed line';
like $md, qr/## Blind spots/, 'blind spots';
like $md, qr/collection error `zones.json`: timed out/, 'the error listed';
like $md, qr/sb-3: section `access` not read: journalctl timed out/, 'the missing section listed';
like $md, qr/## Hygiene/, 'the hygiene group';
my $kmd = Sentry::Diff::render_md($k, date => 'x');
like $kmd, qr/## Known \(allowlisted; shown, never hidden\)/, 'the known group';
like $kmd, qr/-- known: release day \(me\)/, 'the why and the by on the line';
my $bmd = Sentry::Diff::render_md($base, date => 'x');
like $bmd, qr/First collection/, 'the baseline says so';
my $emd = Sentry::Diff::render_md(Sentry::Diff::diff("$dir/a", "$dir/a", suite => 'sandbox'), date => 'x');
like $emd, qr/\*\*No change\.\*\*/, 'an empty diff says so';

# load_allowlist checks the shape
my $al = "$dir/allow.yml";
open my $fh, '>', $al; print {$fh} "---\n[]\n"; close $fh;
is_deeply Sentry::Diff::load_allowlist($al), [], 'an empty list loads';
open $fh, '>', $al; print {$fh} "- match: { section: keys }\n"; close $fh;
eval { Sentry::Diff::load_allowlist($al) };
like $@, qr/needs a why/, 'an entry without a why is refused';
is_deeply Sentry::Diff::load_allowlist("$dir/nope.yml"), [], 'no file = no entries';
# the DNSBL sets: listed or not -- a list that answers a public resolver with its error code one night (unknown) and
# NXDOMAIN the next (clean) must not flap the diff; a listing does
put('a', 'outside.json', { edges => { '198.51.100.4' => { dnsbl => { 'zen.spamhaus.org' => { verdict => 'clean' }, 'bl.spamcop.net' => { verdict => 'clean' } } } }, sites => {} });
put('b', 'outside.json', { edges => { '198.51.100.4' => { dnsbl => { 'zen.spamhaus.org' => { verdict => 'unknown', why => 'public resolver' }, 'bl.spamcop.net' => { verdict => 'listed' } } } }, sites => {} });
my $dn = Sentry::Diff::diff("$dir/a", "$dir/b", suite => 'sandbox');
my @dnsbl = grep { $_->{section} eq 'dnsbl' } @{ $dn->{changed} };
is scalar @dnsbl, 1, 'one DNSBL change';
is $dnsbl[0]{key}, '198.51.100.4 bl.spamcop.net', '... the listing, not the clean/unknown flap';
is $dnsbl[0]{after}, 'LISTED', '... LISTED';
done_testing;
