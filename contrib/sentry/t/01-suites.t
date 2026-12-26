# Sentry::Suites: the example configuration loads with its defaults; bad hosts, addresses and ports are refused
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use File::Temp qw(tempdir);
use Sentry::Suites ();

my $cfg = Sentry::Suites::load("$FindBin::Bin/../suites.example.yml");
ok $cfg, 'suites.example.yml loads';
is_deeply [ Sentry::Suites::enabled_suites($cfg) ], ['example.com'], 'one enabled suite (the sandbox is off)';
my $s = Sentry::Suites::suite($cfg, 'example.com');
is $s->{transport}, 'fleet', 'transport fleet';
is_deeply $s->{expected_public_tcp}, [25, 53, 80, 143, 443, 587, 993], 'the expected public ports';
is_deeply [ Sentry::Suites::scan_ports($s) ], [22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 8470, 9100, 9113], 'the scan list: expected + filtered + extra, sorted, once each';
my @sites = Sentry::Suites::site_fqdns($s);
is $sites[0], 'example.com', 'the apex first (probe_apex)';
ok((grep { $_ eq 'login.example.com' } @sites), 'a label becomes a name under the base domain');
is $cfg->{budgets}{nightly}, 2, 'budget default';
is $cfg->{models}{weekly}, 'opus', 'model from the file';
is $cfg->{analyst}{enabled}, 0, 'the analyst is off by default';
ok $cfg->{sentry_dir}, 'sentry_dir set';
is $cfg->{dnsbl}[0], 'zen.spamhaus.org', 'the DNSBL list has its default';
my $sb = Sentry::Suites::suite($cfg, 'sandbox');
is $sb->{transport}, 'ssh-each', 'the sandbox transport';
is_deeply $sb->{edges}, [], 'no edges on the sandbox';
eval { Sentry::Suites::suite($cfg, 'nope') };
like $@, qr/no suite 'nope'/, 'an unknown suite is named';

# bad values are refused with the field named
my $dir = tempdir(CLEANUP => 1);
sub bad ($yaml, $re, $name) {
    open my $fh, '>', "$dir/s.yml"; print {$fh} $yaml; close $fh;
    eval { Sentry::Suites::load("$dir/s.yml") };
    like $@, $re, $name;
}
bad("suites:\n  a:\n    base_domain: example.com\n    master: 'me\@host; rm -rf /'\n", qr/master .* is not an ssh target/, 'a master with shell characters is refused');
bad("suites:\n  a:\n    base_domain: example.com\n    master: me\@h\n    edges: [\"198.51.100.4 -oN x\"]\n", qr/edge .* is not an IPv4 address/, 'an edge that is not an address is refused');
bad("suites:\n  a:\n    base_domain: example.com\n    master: me\@h\n    expected_public_tcp: [25, abc]\n", qr/expected_public_tcp holds 'abc'/, 'a port that is not one is refused');
bad("suites:\n  a:\n    base_domain: example.com\n    master: me\@h\n    sites: ['login;x']\n", qr/site .* is not a label/, 'a site with punctuation is refused');
bad("suites:\n  a:\n    base_domain: example.com\n    transport: ssh-each\n", qr/ssh-each needs nodes/, 'ssh-each without nodes');
bad("suites:\n  a:\n    base_domain: not a domain\n    master: me\@h\n", qr/base_domain/, 'a base domain with spaces');
bad("suites: {}\n", qr/no suites/, 'no suites at all');
done_testing;
