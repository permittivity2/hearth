# contrib/homelab-export.pl: the exporter for the homelab-* fleet, against a fake database handle --
# the accounts, notes, calendar, drive, dkim, zone (PowerDNS) and Roundcube-contacts shapes Hearth's importers take.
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
    { id => 4, email => 'dan@other.test', password_hash => '$6$rounds=5000$d$d', active => 1, created_at => '2024-04-02 03:04:05+00', roles => 'user' },   # an account of another domain
];
my $aliases = [
    { source => 'shop@home.test', destination => 'ann@home.test', active => 1 },
    { source => 'paused@home.test', destination => 'ann@home.test', active => 0 },
    { source => '@home.test', destination => 'bob@home.test', active => 1 },
    { source => 'out@home.test', destination => 'ann@elsewhere.example', active => 1 },
    { source => '@ann.home.test', destination => 'ann@home.test', active => 1 },        # her per-user masking domain: Hearth's rule already, nothing to import
    { source => '@bobby.home.test', destination => 'bob@home.test', active => 1 },      # a label that is not the local part (de-duplicated there): kept as a catch-all
    { source => 'shared@home.test', destination => 'dan@other.test', active => 1 },    # an alias at this domain owned by an account of another
    { source => 'ann@home.test', destination => 'ann@home.test', active => 1 },        # an identity row (the old fleet's way past a base-domain catch-all): nothing to import
];
my $blocks = [
    { recipient => 'junk@home.test', user_email => 'ann@home.test', action => 'REJECT' },
    { recipient => 'paused@home.test', user_email => 'ann@home.test', action => 'REJECT' },     # already a paused alias
    { recipient => 'nobody@home.test', user_email => undef, action => 'REJECT' },
    { recipient => 'ok@home.test', user_email => 'ann@home.test', action => 'OK' },
    { recipient => 'leak@ann.home.test', user_email => 'ann@home.test', action => 'REJECT' },   # a blocked address at her masking domain
    { recipient => 'dansjunk@home.test', user_email => 'dan@other.test', action => 'REJECT' },  # a block at this domain owned by the account of another
];
my $dbh = FakeDBH->new('api.users' => $users, 'domainadmin.mail_aliases' => $aliases, 'domainadmin.recipient_access' => $blocks);
my ($lines, $notes, $info) = main::export_accounts($dbh, domain => 'home.test');
is scalar(@$lines), 4, 'three accounts of the domain, and one alias-only line';
my @a = map { JSON::PP->new->decode($_) } @$lines;
is $a[0]{email}, 'ann@home.test', 'email'; is_deeply $a[0]{roles}, ['admin', 'user'], 'site_admin -> admin'; is $a[0]{status}, 'active', 'active';
is $a[0]{password_hash}, '$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA', 'hash as it is';
is_deeply $a[0]{aliases}, [ { address => 'shop@home.test' }, { address => 'paused@home.test', enabled => JSON::PP::false }, { address => 'junk@home.test', enabled => JSON::PP::false }, { address => 'leak@ann.home.test', enabled => JSON::PP::false } ],
    'aliases: plain, paused, a block as a paused alias (no duplicate for the paused one), a block at her masking domain -- and no row for @ann.home.test itself (Hearth\'s rule)';
is $a[1]{status}, 'disabled', 'inactive -> disabled'; is_deeply $a[1]{roles}, ['user'], 'system_agent dropped';
is_deeply $a[1]{aliases}, [ { address => '@home.test' }, { address => '@bobby.home.test' } ], 'the catch-alls: the domain\'s, and his masking domain whose label is not his local part';
like $dbh->{asked}[1][0], qr/LIKE '%' \|\| \?/, 'aliases under the domain are asked for too'; is $dbh->{asked}[1][2], '.home.test', 'by suffix';
is_deeply $a[2]{roles}, ['user'], 'no roles -> user'; ok !exists $a[2]{aliases}, 'no aliases key when none';
is_deeply $a[3], { email => 'dan@other.test', aliases => [ { address => 'shared@home.test' }, { address => 'dansjunk@home.test', enabled => JSON::PP::false } ] },
    'the alias-only line: the owner of another domain, his alias and his block at this one, no password_hash/roles/status -- after the accounts';
ok !(grep { $_->{email} eq 'dan@other.test' && exists $_->{password_hash} } @a), 'the other domain\'s account is not exported as an account here';
is scalar(@$notes), 2, 'two notes';
like $notes->[0], qr/^alias out\@home\.test -> ann\@elsewhere\.example: the destination is no account and no --forward-owner was given; skipped$/, 'a forward without an owner is noted';
like $notes->[1], qr/^blocked recipient nobody\@home\.test: no owning account recorded/, 'an ownerless block is noted';
is_deeply $info, [ 'dan@other.test (an account of other.test): 2 aliases under home.test -- an alias-only line; import that account\'s own domain first' ], 'the alias-only line is said on stderr';
($lines, $notes) = main::export_accounts($dbh, domain => 'home.test', forward_owner => 'ann@home.test');
@a = map { JSON::PP->new->decode($_) } @$lines;
ok((grep { $_->{address} eq 'out@home.test' && $_->{forward_to} eq 'ann@elsewhere.example' } @{ $a[0]{aliases} }), 'with --forward-owner the forward is hers');
is scalar(@$notes), 1, 'one note left';
like $dbh->{asked}[0][0], qr/FROM api\.users/, 'users queried'; is scalar(@{ $dbh->{asked}[0] }), 1, 'every account of the old fleet, not only the domain\'s (no bind)';
unlike $dbh->{asked}[0][0], qr/split_part\(u\.email/, 'not narrowed to the domain';
like(eval { main::export_accounts($dbh, domain => 'home.test', forward_owner => 'Nobody@nowhere.test'); 1 } ? '' : $@, qr/^accounts: --forward-owner nobody\@nowhere\.test is no account of the old fleet$/, 'a --forward-owner that is no account fails plainly (not silently ignored)');

# a domain with no accounts of its own: a catch-all into an account of the first domain, blocked recipients it owns, an
# ownerless one, a block whose recorded owner is no account, a forward to an outside address
my $other_aliases = [
    { source => '@other.example', destination => 'ann@home.test', active => 1 },
    { source => 'out@other.example', destination => 'pat@elsewhere.example', active => 1 },
];
my $other_blocks = [
    { recipient => 'blink1@other.example', user_email => 'ann@home.test', action => 'REJECT' },
    { recipient => 'blink2@other.example', user_email => 'ann@home.test', action => 'REJECT' },
    { recipient => 'orphan@other.example', user_email => undef, action => 'REJECT' },
    { recipient => 'ghost@other.example', user_email => 'gone@home.test', action => 'REJECT' },
];
my $odbh = FakeDBH->new('api.users' => $users, 'domainadmin.mail_aliases' => $other_aliases, 'domainadmin.recipient_access' => $other_blocks);
($lines, $notes, $info) = main::export_accounts($odbh, domain => 'other.example');
is scalar(@$lines), 1, 'one line: the alias-only line of the owner';
is_deeply JSON::PP->new->decode($lines->[0]), { email => 'ann@home.test', aliases => [ { address => '@other.example' }, { address => 'blink1@other.example', enabled => JSON::PP::false }, { address => 'blink2@other.example', enabled => JSON::PP::false } ] },
    'the catch-all into her account and her blocks there, as her aliases; no account fields';
is_deeply $notes, [ 'alias out@other.example -> pat@elsewhere.example: the destination is no account and no --forward-owner was given; skipped',
                    'blocked recipient orphan@other.example: no owning account recorded; skipped (block it by hand: hearth account alias add + disable)',
                    'blocked recipient ghost@other.example: its owner gone@home.test is no account; skipped (block it by hand: hearth account alias add + disable)' ],
    'the forward without an owner, the ownerless block and the block whose owner is no account are noted';
is_deeply $info, [ 'ann@home.test (an account of home.test): 3 aliases under other.example -- an alias-only line; import that account\'s own domain first',
                   'no account has other.example as its own domain' ], 'said: whose the aliases are, and that the domain has no accounts';
($lines, $notes) = main::export_accounts($odbh, domain => 'other.example', forward_owner => 'ann@home.test');
is_deeply JSON::PP->new->decode($lines->[0])->{aliases}[1], { address => 'out@other.example', forward_to => 'pat@elsewhere.example' }, 'with --forward-owner (an account of another domain) the forward is hers too, in the alias-only line';
is scalar(@$notes), 2, 'the forward note gone';
($lines, $notes, $info) = main::export_accounts(FakeDBH->new('api.users' => $users, 'domainadmin.mail_aliases' => [], 'domainadmin.recipient_access' => []), domain => 'empty.example');
is_deeply $lines, [], 'nothing under a domain nobody uses';
is_deeply $info, [ 'no account has empty.example as its own domain and nothing under it belongs to one: nothing to import' ], 'and it says so';

# notes
my $ndbh = FakeDBH->new('notes.notes' => [ { title => 'Plan', body => "# Plan\nmore", format => 'markdown', pinned => 1, created_at => '2024-05-01 10:00:00+00', updated_at => '2024-05-02 10:00:00+00', notebook => 'Work', folder => 'Taxes/2025' }, { title => 'Loose', body => 'x', format => 'text', pinned => 0, created_at => '2024-05-01 10:00:00+00', updated_at => '2024-05-01 10:00:00+00', notebook => 'Work', folder => undef } ]);
($lines) = main::export_notes($ndbh, email => 'ann@home.test');
is_deeply JSON::PP->new->decode($lines->[0]), { title => 'Plan', body => "# Plan\nmore", notebook => 'Work', folder => 'Taxes/2025', pinned => JSON::PP::true, created_at => '2024-05-01 10:00:00+00', updated_at => '2024-05-02 10:00:00+00', format => 'markdown' }, 'a note line, with the folder path';
is JSON::PP->new->decode($lines->[1])->{folder}, undef, 'a note at the notebook root: folder null';
like $ndbh->{asked}[-1][0], qr/WITH RECURSIVE f AS .*notes\.folders.*LEFT JOIN f ON f\.id = n\.folder_id/s, 'the folder path comes from the folders table';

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

# zone: the records as the old fleet's PowerDNS holds them (its own database: domains + records in public), in
# features.dns.records form -- relative names, '@' the apex, TXT quoted as stored, sorted; the SOA and disabled rows out;
# NS rows stay (a delegation inside the zone, an apex naming other nameservers than the suite's, their glue) except
# the apex NS rows naming the suite's nameservers when --base-domain says which suite (Hearth derives those)
my $pdns = [
    { name => 'home.test', type => 'SOA', content => 'ns1.home.test hostmaster.home.test 2024 10800 3600 604800 300', ttl => 300, prio => 0, disabled => 0 },
    { name => 'home.test', type => 'NS', content => 'ns1.home.test', ttl => 300, prio => 0, disabled => 0 },
    { name => 'home.test', type => 'NS', content => 'ns2.home.test', ttl => 300, prio => 0, disabled => 0 },
    { name => 'ns1.home.test', type => 'A', content => '203.0.113.5', ttl => 300, prio => 0, disabled => 0 },           # the apex nameservers' glue
    { name => 'ns2.home.test', type => 'A', content => '203.0.113.6', ttl => 300, prio => 0, disabled => 0 },
    { name => 'sub.home.test', type => 'NS', content => 'ns1.sub.home.test', ttl => 300, prio => 0, disabled => 0 },    # a delegation inside the zone ...
    { name => 'ns1.sub.home.test', type => 'A', content => '203.0.113.20', ttl => 300, prio => 0, disabled => 0 },      # ... and its glue
    { name => 'mail.home.test', type => 'A', content => '203.0.113.6', ttl => 300, prio => 0, disabled => 0 },
    { name => 'home.test', type => 'TXT', content => '"v=spf1 mx -all"', ttl => 300, prio => 0, disabled => 0 },
    { name => 'home.test', type => 'A', content => '203.0.113.5', ttl => 300, prio => 0, disabled => 0 },
    { name => 'home.test', type => 'MX', content => '10 mail.home.test', ttl => 300, prio => 0, disabled => 0 },
    { name => 'home.test', type => 'CAA', content => '0 issue "letsencrypt.org"', ttl => 3600, prio => 0, disabled => 0 },
    { name => '_dmarc.home.test', type => 'TXT', content => '"v=DMARC1; p=quarantine; rua=mailto:dmarc@home.test"', ttl => 300, prio => 0, disabled => 0 },
    { name => 'sel1._domainkey.home.test', type => 'TXT', content => '"v=DKIM1; k=rsa; p=abc" "def"', ttl => 300, prio => 0, disabled => 0 },
    { name => '*.home.test', type => 'MX', content => '10 mail.home.test', ttl => 300, prio => 0, disabled => 0 },
    { name => 'www.home.test', type => 'CNAME', content => 'home.test', ttl => 300, prio => 0, disabled => 0 },
    { name => 'old.home.test', type => 'A', content => '203.0.113.9', ttl => 300, prio => 0, disabled => 1 },
    { name => '_sip._tcp.home.test', type => 'SRV', content => '10 5 5060 sip.home.test', ttl => 300, prio => 0, disabled => 0 },
    { name => 'legacy.home.test', type => 'MX', content => 'mail.home.test', ttl => 300, prio => 20, disabled => 0 },
    { name => 'health.home.test', type => 'LUA', content => q{A "ifportup(443, {'203.0.113.5'})"}, ttl => 120, prio => 0, disabled => 0 },
    { name => 'mail.home.test', type => 'AAAA', content => '2001:db8::6', ttl => undef, prio => 0, disabled => 0 },
    { name => "quoted.home.test", type => 'TXT', content => '"a \'quoted\' word"', ttl => 300, prio => 0, disabled => 0 },
];
my $zdbh = FakeDBH->new(records => $pdns);
my ($zl, $zn) = main::export_zone($zdbh, domain => 'Home.test.', base_domain => 'Home.test.');
like $zdbh->{asked}[0][0], qr/FROM records r JOIN domains d/, 'PowerDNS\'s own tables, unqualified (its own database, public schema)'; is $zdbh->{asked}[0][1], 'home.test', 'the zone, lower-cased, no trailing dot';
like $zl->[0], qr/^# home\.test: 18 records as the old fleet's PowerDNS holds them \(1 as comments: types Hearth does not take\); SOA left out \(Hearth derives it\); the apex NS rows naming the suite's nameservers left out \(ns1\.home\.test, ns2\.home\.test; Hearth derives them\)\. Paste under features\.dns\.records\.$/,
    'the comment line says what is in and what is out: the SOA, and the apex NS rows naming the suite\'s nameservers (--base-domain is the zone itself)';
my @apex = (
    q{- { zone: home.test, name: '@', type: A, content: '203.0.113.5', ttl: 300 }},
    q{- { zone: home.test, name: '@', type: CAA, content: '0 issue "letsencrypt.org"', ttl: 3600 }},
    q{- { zone: home.test, name: '@', type: MX, content: '10 mail.home.test', ttl: 300 }},
);
my @rest = (
    q{- { zone: home.test, name: '@', type: TXT, content: '"v=spf1 mx -all"', ttl: 300 }},
    q{- { zone: home.test, name: '*', type: MX, content: '10 mail.home.test', ttl: 300 }},
    q{- { zone: home.test, name: '_dmarc', type: TXT, content: '"v=DMARC1; p=quarantine; rua=mailto:dmarc@home.test"', ttl: 300 }},
    q{- { zone: home.test, name: '_sip._tcp', type: SRV, content: '10 5 5060 sip.home.test', ttl: 300 }},
    q{# - { zone: home.test, name: 'health', type: LUA, content: 'A "ifportup(443, {''203.0.113.5''})"', ttl: 120 }   # LUA: not a type Hearth's dns feature takes; decide by hand},
    q{- { zone: home.test, name: 'legacy', type: MX, content: '20 mail.home.test', ttl: 300 }},
    q{- { zone: home.test, name: 'mail', type: A, content: '203.0.113.6', ttl: 300 }},
    q{- { zone: home.test, name: 'mail', type: AAAA, content: '2001:db8::6' }},
    q{- { zone: home.test, name: 'ns1', type: A, content: '203.0.113.5', ttl: 300 }},
    q{- { zone: home.test, name: 'ns1.sub', type: A, content: '203.0.113.20', ttl: 300 }},
    q{- { zone: home.test, name: 'ns2', type: A, content: '203.0.113.6', ttl: 300 }},
    q{- { zone: home.test, name: 'quoted', type: TXT, content: '"a ''quoted'' word"', ttl: 300 }},
    q{- { zone: home.test, name: 'sel1._domainkey', type: TXT, content: '"v=DKIM1; k=rsa; p=abc" "def"', ttl: 300 }},
    q{- { zone: home.test, name: 'sub', type: NS, content: 'ns1.sub.home.test', ttl: 300 }},
    q{- { zone: home.test, name: 'www', type: CNAME, content: 'home.test', ttl: 300 }},
);
is_deeply [ @$zl[1 .. $#$zl] ], [ @apex, @rest ],
    'the apex first, then by name, type, content; relative names; TXT quoted as stored; a quote doubled; a LUA record a comment; no ttl when none; the old prio column put in front; the glue A rows and the delegation NS kept, the apex NS rows (the suite\'s) not';
is_deeply $zn, [ 'legacy.home.test MX: the priority 20 came from the prio column (PowerDNS before 4.0); put in front of the content',
                 'disabled record left out: old.home.test A 203.0.113.9',
                 "LUA record health.home.test: not a type Hearth's dns feature takes (A AAAA CNAME MX TXT SRV NS PTR CAA); a comment in the output, decide by hand" ], 'the notes in record order: prio, disabled, then a type for a hand decision';
# what Hearth makes of the YAML: every pasted record is a record of the zone, named as PowerDNS had it
require YAML::XS; require Hearth::DNS::Records;
my $pasted = YAML::XS::Load(join "\n", grep { !/^#/ } @$zl);
is scalar(@$pasted), 17, 'seventeen records pasted (the LUA comment left out)';
is_deeply [ map { Hearth::DNS::Records::normalize($_, zone => 'home.test')->{name} } @$pasted ],
    [ 'home.test', 'home.test', 'home.test', 'home.test', '*.home.test', '_dmarc.home.test', '_sip._tcp.home.test', 'legacy.home.test', 'mail.home.test', 'mail.home.test', 'ns1.home.test', 'ns1.sub.home.test', 'ns2.home.test', 'quoted.home.test', 'sel1._domainkey.home.test', 'sub.home.test', 'www.home.test' ], 'Hearth qualifies every name back to what PowerDNS held'
    or diag explain $pasted;
is $pasted->[3]{content}, '"v=spf1 mx -all"', 'the TXT content survives the YAML quoting';
is $pasted->[15]{type}, 'NS', 'the delegation is an NS record Hearth\'s dns feature takes';
# the zone mirrored into a suite with another base domain: its apex NS rows name other nameservers than the suite's and stay
# (pasted, they displace the apex NS Hearth derives); the delegation and the glue as before
my @apex_ns = ( q{- { zone: home.test, name: '@', type: NS, content: 'ns1.home.test', ttl: 300 }}, q{- { zone: home.test, name: '@', type: NS, content: 'ns2.home.test', ttl: 300 }} );
($zl, $zn) = main::export_zone($zdbh, domain => 'home.test', base_domain => 'suite.example');
like $zl->[0], qr/^# home\.test: 20 records as the old fleet's PowerDNS holds them \(1 as comments: types Hearth does not take\); SOA left out \(Hearth derives it\); every NS row kept \(no apex NS row names a nameserver of suite\.example\)\. Paste under features\.dns\.records\.$/,
    'another suite\'s base domain: the header says every NS row stays, and why';
is_deeply [ @$zl[1 .. $#$zl] ], [ @apex, @apex_ns, @rest ], 'the apex NS rows are in, after the MX (by type), with the rest as before';
is scalar(@$zn), 3, 'no note about them';
# without --base-domain the verb cannot tell the suite's nameservers apart: every NS row stays and the header says so
($zl, $zn) = main::export_zone($zdbh, domain => 'home.test');
like $zl->[0], qr/^# home\.test: 20 records as the old fleet's PowerDNS holds them \(1 as comments: types Hearth does not take\); SOA left out \(Hearth derives it\); every NS row kept \(no --base-domain: with it the apex NS rows naming the suite's nameservers, ns1\.<base> ns2\.<base>, are left out -- Hearth derives them\)\. Paste under features\.dns\.records\.$/,
    'no --base-domain: every NS row kept, the header says so and how to leave the suite\'s out';
is_deeply [ @$zl[1 .. $#$zl] ], [ @apex, @apex_ns, @rest ], 'the same records';
is scalar(@$zn), 3, 'no note in the YAML output (the header said it)';
($zl, $zn) = main::export_zone($zdbh, domain => 'home.test', json => 1);
is scalar(@$zl), 20, '--json: one line per record, the LUA one and the NS rows too';
is_deeply JSON::PP->new->decode($zl->[0]), { zone => 'home.test', name => '@', type => 'A', content => '203.0.113.5', ttl => 300 }, 'a JSON record';
is_deeply JSON::PP->new->decode($zl->[9]), { zone => 'home.test', name => 'health', type => 'LUA', content => q{A "ifportup(443, {'203.0.113.5'})"}, ttl => 120 }, 'the LUA record is a line';
like $zn->[2], qr/in the output all the same/, 'and the note says so';
is $zn->[3], "2 apex NS rows in the output: no --base-domain, so the ones naming the suite's nameservers (Hearth derives them) could not be told apart", '--json has no header: a note says the apex NS rows are in and why';
is scalar(@{ (main::export_zone($zdbh, domain => 'home.test', json => 1, base_domain => 'home.test'))[0] }), 18, '--json --base-domain: the suite\'s apex NS rows left out';
like(eval { main::export_zone(FakeDBH->new(records => []), domain => 'nothere.test'); 1 } ? '' : $@, qr/no records for nothere\.test in this PowerDNS/, 'an unknown zone fails plainly');

# roundcube-contacts: the stored vCards, groups as CATEGORIES, a UID for a card without one, a card from the columns
my $rc_users = [ { user_id => 5, username => 'Ann@home.test', mail_host => 'localhost' }, { user_id => 9, username => 'ann@home.test', mail_host => 'imap.home.test' } ];
my $rc_contacts = [
    { contact_id => 11, name => 'Bob Builder', email => 'bob@example.org', firstname => 'Bob', surname => 'Builder',
      vcard => "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob Builder\r\nN:Builder;Bob;;;\r\nEMAIL;TYPE=INTERNET:bob\@example.org\r\nUID:rc-11\r\nEND:VCARD\r\n" },
    { contact_id => 12, name => 'Dee', email => 'dee@example.org', firstname => 'Dee', surname => '',
      vcard => "BEGIN:VCARD\nVERSION:3.0\nFN:Dee\nN:;Dee;;;\nCATEGORIES:Old,Friends\nNOTE:" . ('x' x 60) . "\n " . ('x' x 60) . "\nEMAIL:dee\@example.org\nEND:VCARD" },     # LF, a folded line, labels already
    { contact_id => 13, name => 'Cat', email => 'cat@example.org, cat2@example.org', firstname => 'Cat', surname => '', vcard => undef },
    { contact_id => 14, name => 'Uma Ünal', email => 'uma@example.org', firstname => 'Uma', surname => 'Ünal',
      vcard => "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Uma \x{dc}nal\r\nN:\x{dc}nal;Uma;;;\r\nUID:rc-14\r\nEND:VCARD\r\n" },
];
my $rc_members = [ { contact_id => 11, name => 'Friends' }, { contact_id => 11, name => 'Work, inc' }, { contact_id => 12, name => 'friends' }, { contact_id => 14, name => 'Starred' } ];
my $rdbh = FakeDBH->new('roundcube.users' => $rc_users, 'roundcube.contacts' => $rc_contacts, 'roundcube.contactgroupmembers' => $rc_members);
my ($cards, $rn, $rcount) = main::export_roundcube_contacts($rdbh, email => 'ANN@home.test');
is $rdbh->{asked}[0][1], 'ann@home.test', 'the user by lower-cased username'; like $rdbh->{asked}[0][0], qr/lower\(username\) = \?/, 'case aside';
is_deeply $rdbh->{asked}[1][1], [5, 9], 'both user rows\' contacts'; like $rdbh->{asked}[1][0], qr/del = 0/, 'deleted contacts left out';
like $rdbh->{asked}[2][0], qr/roundcube\.contactgroupmembers m JOIN roundcube\.contactgroups g/, 'the groups through their members'; like $rdbh->{asked}[2][0], qr/g\.del = 0/, 'deleted groups left out';
is_deeply $rcount, { contacts => 4, labels => 4 }, 'four cards, four labels (Friends once, case aside)';
is_deeply $rn, [ 'ann@home.test has 2 Roundcube user rows (mail_host localhost, imap.home.test); their address books are put together',
                 'contact 13 (Cat) has no vCard stored; one was made from its name and addresses' ], 'the notes';
ok !(grep { /(?<!\r)\n/ } @$cards), 'CRLF throughout'; ok !(grep { length > 75 } map { split /\r\n/ } @$cards), 'folded under 75';
like $cards->[0], qr/^BEGIN:VCARD\r\nVERSION:3\.0\r\nFN:Bob Builder\r\nN:Builder;Bob;;;\r\nEMAIL;TYPE=INTERNET:bob\@example\.org\r\nUID:rc-11\r\nCATEGORIES:Friends,Work\\, inc\r\nEND:VCARD\r\n$/, 'the stored card as it is, the groups as CATEGORIES (a comma escaped)';
require Hearth::Contacts::VCard;
my @parsed = Hearth::Contacts::VCard::parse_vcards(join '', @$cards);
is scalar(@parsed), 4, 'Hearth\'s parser reads four cards';
is_deeply [ $parsed[0]->categories ], [ 'Friends', 'Work, inc' ], 'the labels as Hearth reads them';
is_deeply [ $parsed[1]->categories ], [ 'Old', 'Friends' ], 'labels already on the card kept, the group added once (case aside)';
is $parsed[1]->uid, 'roundcube-12', 'a card without a UID gets one from the row';
is $parsed[1]->value('NOTE'), 'x' x 120, 'the long line unfolded and folded again'; is $parsed[1]->value('EMAIL'), 'dee@example.org', 'a line that was folded in the store';
is $parsed[2]->value('FN'), 'Cat', 'the card made from the columns'; is_deeply [ map { $_->{value} } $parsed[2]->all('EMAIL') ], [ 'cat@example.org', 'cat2@example.org' ], 'its addresses'; is $parsed[2]->uid, 'roundcube-13', 'and its UID';
is $parsed[3]->value('FN'), "Uma \x{dc}nal", 'characters as characters (main encodes stdout)'; ok $parsed[3]->starred, 'Roundcube\'s Starred group is Hearth\'s star';
like(eval { main::export_roundcube_contacts(FakeDBH->new('roundcube.users' => []), email => 'x@home.test'); 1 } ? '' : $@, qr/no Roundcube user x\@home\.test/, 'no user fails plainly');


done_testing;
