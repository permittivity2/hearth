# contrib/homelab-export.pl: the exporter for the homelab-* fleet, against a fake database handle --
# the accounts, notes, calendar, drive and dkim shapes Hearth's importers take.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use JSON::PP;
use Hearth::Util qw(spew_atomic slurp);
use lib "$FindBin::Bin/../lib";

require "$FindBin::Bin/../contrib/homelab-export.pl";

# a database handle that answers each query from canned rows, chosen by a word in the SQL
package FakeDBH {
    sub new ($c, %rows) { bless { rows => \%rows, asked => [] }, $c }
    sub selectall_arrayref ($self, $sql, $attr = undef, @bind) {
        push @{ $self->{asked} }, [ $sql, @bind ];
        for my $k (sort keys %{ $self->{rows} }) { return $self->{rows}{$k} if $sql =~ /\b\Q$k\E\b/ }
        die "unexpected query: $sql";
    }
    sub selectrow_array ($self, $sql, $attr = undef, @bind) { return (1700000000) }
}

my $users = [
    { id => 1, email => 'ann@home.test', password_hash => '$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA', active => 1, created_at => '2024-01-02 03:04:05+00', roles => 'site_admin,user' },
    { id => 2, email => 'bob@home.test', password_hash => '$6$rounds=5000$x$y', active => 0, created_at => '2024-02-02 03:04:05+00', roles => 'user,system_agent' },
    { id => 3, email => 'cat@home.test', password_hash => '$2y$10$abc', active => 1, created_at => '2024-03-02 03:04:05+00', roles => '' },
];
my $aliases = [
    { source => 'shop@home.test', destination => 'ann@home.test', active => 1 },
    { source => 'paused@home.test', destination => 'ann@home.test', active => 0 },
    { source => '@home.test', destination => 'bob@home.test', active => 1 },
    { source => 'out@home.test', destination => 'ann@elsewhere.example', active => 1 },
    { source => '@ann.home.test', destination => 'ann@home.test', active => 1 },        # her per-user masking domain: Hearth's rule already, nothing to import
    { source => '@bobby.home.test', destination => 'bob@home.test', active => 1 },      # a label that is not the local part (de-duplicated there): kept as a catch-all
];
my $blocks = [
    { recipient => 'junk@home.test', user_email => 'ann@home.test', action => 'REJECT' },
    { recipient => 'paused@home.test', user_email => 'ann@home.test', action => 'REJECT' },     # already a paused alias
    { recipient => 'nobody@home.test', user_email => undef, action => 'REJECT' },
    { recipient => 'ok@home.test', user_email => 'ann@home.test', action => 'OK' },
    { recipient => 'leak@ann.home.test', user_email => 'ann@home.test', action => 'REJECT' },   # a blocked address at her masking domain
];
my $dbh = FakeDBH->new('api.users' => $users, 'domainadmin.mail_aliases' => $aliases, 'domainadmin.recipient_access' => $blocks);
my ($lines, $notes) = main::export_accounts($dbh, domain => 'home.test');
is scalar(@$lines), 3, 'three accounts';
my @a = map { JSON::PP->new->decode($_) } @$lines;
is $a[0]{email}, 'ann@home.test', 'email'; is_deeply $a[0]{roles}, ['admin', 'user'], 'site_admin -> admin'; is $a[0]{status}, 'active', 'active';
is $a[0]{password_hash}, '$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA', 'hash as it is';
is_deeply $a[0]{aliases}, [ { address => 'shop@home.test' }, { address => 'paused@home.test', enabled => JSON::PP::false }, { address => 'junk@home.test', enabled => JSON::PP::false }, { address => 'leak@ann.home.test', enabled => JSON::PP::false } ],
    'aliases: plain, paused, a block as a paused alias (no duplicate for the paused one), a block at her masking domain -- and no row for @ann.home.test itself (Hearth\'s rule)';
is $a[1]{status}, 'disabled', 'inactive -> disabled'; is_deeply $a[1]{roles}, ['user'], 'system_agent dropped';
is_deeply $a[1]{aliases}, [ { address => '@home.test' }, { address => '@bobby.home.test' } ], 'the catch-alls: the domain\'s, and his masking domain whose label is not his local part';
like $dbh->{asked}[1][0], qr/LIKE '%' \|\| \?/, 'aliases under the domain are asked for too'; is $dbh->{asked}[1][2], '.home.test', 'by suffix';
is_deeply $a[2]{roles}, ['user'], 'no roles -> user'; ok !exists $a[2]{aliases}, 'no aliases key when none';
is scalar(@$notes), 2, 'two notes';
like $notes->[0], qr/alias out\@home\.test -> ann\@elsewhere\.example: the destination is no account of home\.test and no --forward-owner/, 'a forward without an owner is noted';
like $notes->[1], qr/blocked recipient nobody\@home\.test: no owning account/, 'an ownerless block is noted';
($lines, $notes) = main::export_accounts($dbh, domain => 'home.test', forward_owner => 'ann@home.test');
@a = map { JSON::PP->new->decode($_) } @$lines;
ok((grep { $_->{address} eq 'out@home.test' && $_->{forward_to} eq 'ann@elsewhere.example' } @{ $a[0]{aliases} }), 'with --forward-owner the forward is hers');
is scalar(@$notes), 1, 'one note left';
like $dbh->{asked}[0][0], qr/FROM api\.users/, 'users queried'; is $dbh->{asked}[0][1], 'home.test', 'by domain';

# notes
my $ndbh = FakeDBH->new('notes.notes' => [ { title => 'Plan', body => "# Plan\nmore", format => 'markdown', pinned => 1, created_at => '2024-05-01 10:00:00+00', updated_at => '2024-05-02 10:00:00+00', notebook => 'Work' } ]);
($lines) = main::export_notes($ndbh, email => 'ann@home.test');
is_deeply JSON::PP->new->decode($lines->[0]), { title => 'Plan', body => "# Plan\nmore", notebook => 'Work', pinned => JSON::PP::true, created_at => '2024-05-01 10:00:00+00', updated_at => '2024-05-02 10:00:00+00', format => 'markdown' }, 'a note line';

# calendar
my $cdbh = FakeDBH->new('calendar.calendars' => [ { id => 7, name => 'Home & Family', description => 'ours', timezone => 'America/Chicago', color => '#fff' } ],
                        'calendar.events' => [
    { uid => 'e1@old', title => 'Dentist, 2pm; bring card', description => "line one\nline two", location => 'Main St', all_day => 0, rrule => undef, dtstart_local => '20250110T140000', dtend_local => '20250110T150000', start_date => undef, end_date => undef, timezone => 'America/Chicago', created => '20250101T000000Z', modified => '20250102T000000Z' },
    { uid => 'e2@old', title => 'Holiday', description => undef, location => undef, all_day => 1, rrule => 'FREQ=YEARLY', dtstart_local => '20250704T000000', dtend_local => '20250705T000000', start_date => '20250704', end_date => '20250705', timezone => 'America/Chicago', created => '20250101T000000Z', modified => '20250101T000000Z' },
]);
my ($files) = main::export_calendar($cdbh, email => 'ann@home.test');
is_deeply [ keys %$files ], ['Home_Family.ics'], 'one file, a safe name';
my $ics = $files->{'Home_Family.ics'};
like $ics, qr/^BEGIN:VCALENDAR\r\nVERSION:2\.0\r\nPRODID:.*\r\nCALSCALE:GREGORIAN\r\nX-WR-CALNAME:Home & Family\r\nX-WR-TIMEZONE:America\/Chicago\r\nX-WR-CALDESC:ours\r\n/, 'calendar header';
my $want_event = join "\r\n", 'BEGIN:VEVENT', 'UID:e1@old', 'DTSTAMP:20250102T000000Z', 'CREATED:20250101T000000Z', 'LAST-MODIFIED:20250102T000000Z',
    'DTSTART;TZID=America/Chicago:20250110T140000', 'DTEND;TZID=America/Chicago:20250110T150000', 'SUMMARY:Dentist\, 2pm\; bring card', 'DESCRIPTION:line one\nline two', 'LOCATION:Main St', 'END:VEVENT';
ok index($ics, $want_event) >= 0, 'a timed event, escaped' or diag $ics;
like $ics, qr/UID:e2\@old\r\n.*DTSTART;VALUE=DATE:20250704\r\nDTEND;VALUE=DATE:20250705\r\nRRULE:FREQ=YEARLY\r\nSUMMARY:Holiday\r\nEND:VEVENT/s, 'an all-day yearly event';
ok !(grep { length > 75 } split /\r\n/, $ics), 'lines folded under 75 octets';

# drive: the tree from the flat store
my $d = tempdir(CLEANUP => 1);
mkdir "$d/store"; spew_atomic("$d/store/u1", "one"); spew_atomic("$d/store/u2", "two"); spew_atomic("$d/store/u3", "three");
my $ddbh = FakeDBH->new('drive.folders' => [ { id => 1, name => 'Docs', parent_folder_id => undef }, { id => 2, name => 'Tax/2024', parent_folder_id => 1 } ],
                        'drive.files' => [ { filename => 'a.txt', uuid => 'u1', size_bytes => 3, folder_id => undef, mtime => 1700000000 },
                                           { filename => 'a.txt', uuid => 'u2', size_bytes => 3, folder_id => 2, mtime => 1700000000 },
                                           { filename => 'a.txt', uuid => 'u3', size_bytes => 5, folder_id => 2, mtime => 1700000000 },
                                           { filename => 'gone.txt', uuid => 'nope', size_bytes => 1, folder_id => undef, mtime => 1700000000 } ]);
my ($r, $dn) = main::export_drive($ddbh, email => 'ann@home.test', out => "$d/out", storage => "$d/store", copy => 1);
is $r->{files}, 3, 'three files placed'; is $r->{bytes}, 11, 'bytes summed';
is slurp("$d/out/a.txt"), 'one', 'top-level file'; is slurp("$d/out/Docs/Tax_2024/a.txt"), 'two', 'nested folder, slash in a name made safe';
is slurp("$d/out/Docs/Tax_2024/a (2).txt"), 'three', 'a same-named file gets (2)';
is((stat "$d/out/a.txt")[9], 1700000000, 'a copy gets the record time');
my $store_mtime = (stat "$d/store/u1")[9];
main::export_drive($ddbh, email => 'ann@home.test', out => "$d/out2", storage => "$d/store");
is((stat "$d/out2/a.txt")[1], (stat "$d/store/u1")[1], 'without --copy: a hard link to the store');
is((stat "$d/store/u1")[9], $store_mtime, 'and the store mtime is left alone (nothing in the old storage changes)');
like $dn->[0], qr/gone\.txt \(nope\): not in .*store; skipped/, 'a missing blob is noted';

# dkim: the old vault format decrypts (when CryptX is here)
SKIP: {
    skip 'Crypt::AuthEnc::GCM (libcryptx-perl) not installed', 3 unless eval { require Crypt::AuthEnc::GCM; require MIME::Base64; 1 };
    my $kek = 'k' x 32;
    my $iv = 'i' x 12;
    my ($ct, $tag) = Crypt::AuthEnc::GCM::gcm_encrypt_authenticate('AES', $kek, $iv, 'home.test/sel1', "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n");
    my $blob = 'v1:' . MIME::Base64::encode_base64($iv . $tag . $ct, '');
    is main::decrypt_dkim($kek, 'home.test', 'sel1', $blob), "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n", 'decrypts';
    like(eval { main::decrypt_dkim('x' x 32, 'home.test', 'sel1', $blob); 1 } ? '' : $@, qr/decryption failed/, 'a wrong key fails plainly');
    spew_atomic("$d/da.yml", "dkim:\n  key_encryption_key: " . MIME::Base64::encode_base64($kek, '') . "\n");
    my $kdbh = FakeDBH->new('domainadmin.dkim_selectors' => [ { selector => 'old', state => 'retired', private_key_encrypted => $blob, public_key => 'p' }, { selector => 'sel1', state => 'active', private_key_encrypted => $blob, public_key => 'p' } ]);
    my ($res) = main::export_dkim($kdbh, domain => 'home.test', kek_config => "$d/da.yml");
    is $res->{selector}, 'sel1', 'the active selector is chosen';
}

# domains
my $domdbh = FakeDBH->new('domainadmin.domains' => [ { domain => 'home.test', kind => 'standard', owner => undef, mail_enabled => 1, dns_managed => 1, active => 1 } ]);
($lines) = main::export_domains($domdbh);
is_deeply JSON::PP->new->decode($lines->[0]), { domain => 'home.test', kind => 'standard', owner => undef, mail_enabled => JSON::PP::true, dns_managed => JSON::PP::true, active => JSON::PP::true }, 'a domain line';

done_testing;
