#!/usr/bin/perl
# The chat site passes the client's Upgrade and Connection on to the daemon: the live connection
# (wss://chat.<bd>/api/live) is a WebSocket, and without them nginx handed the daemon a plain GET (404).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::CLI;
use Hearth::Chat;

my $d = tempdir(CLEANUP => 1);
open my $f, '>', "$d/hearth.conf" or die; print $f "base_domain: example.com\n"; close $f;
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
my $m = Hearth::Chat->new(cli => $cli, name => 'chat', config => $cfg, fcfg => { enabled => 1 });
my ($site) = $m->http_sites;
is $site->{host}, 'chat', 'the site is chat.<bd>';
ok $site->{auth}, 'behind the login, as before';
is_deeply $site->{proxy_headers}, { Upgrade => '$http_upgrade', Connection => '$http_connection' }, 'Upgrade and Connection passed on';
done_testing;
