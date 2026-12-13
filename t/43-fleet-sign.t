# Hearth::Fleet::Sign: the master key, the public line, signing a request and verifying it
# -- every refusal reason, the clock window, the nonce memory.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";

plan skip_all => 'CryptX is not installed (apt install libcryptx-perl)' unless eval { require Crypt::PK::Ed25519; 1 };
require Hearth::Fleet::Sign;
my $S = 'Hearth::Fleet::Sign';

my $d = tempdir(CLEANUP => 1);

# ---- the key and its public line
my $line = $S->can('keygen')->("$d/fleet/master.key", 'node one');
like $line, qr/^hearth-key ed25519 [A-Za-z0-9+\/]{43}= node_one$/, 'the public line: type, 32 bytes base64, the label (spaces made underscores)' or diag $line;
is((stat "$d/fleet")[2] & 0777, 0700, 'the key directory is owner-only'); is((stat "$d/fleet/master.key")[2] & 0777, 0600, 'the key file is 0600');
like Hearth::Util::slurp("$d/fleet/master.key"), qr/^ed25519 [A-Za-z0-9+\/]{43}=\n$/, 'the private key: one line, type and base64';
is $S->can('public_line')->("$d/fleet/master.key", 'node-one'), $line =~ s/node_one/node-one/r, 'the same public key read back from the file';
my $p = $S->can('parse_line')->($line);
is $p->{label}, 'node_one', 'parse_line: the label'; is length($p->{key}), 44, 'parse_line: the key';
ok !defined $S->can('parse_line')->('ssh-ed25519 AAAA bob'), 'an ssh key is not a fleet key';
ok !defined $S->can('parse_line')->('hearth-key ed25519 c2hvcnQ= x'), 'a short key is refused';
ok !defined $S->can('parse_line')->(undef), 'undef is not a line';
is $S->can('parse_line')->("hearth-key ed25519 $p->{key}")->{label}, 'unnamed', 'a line without a label';
my $pk = $S->can('load_private')->("$d/fleet/master.key");
is $S->can('public_b64')->($pk), $p->{key}, 'load_private gives the key pair behind the line';
Hearth::Util::spew_atomic("$d/bad.key", "rsa AAAA\n");
like(eval { $S->can('load_private')->("$d/bad.key"); 1 } ? '' : $@, qr/unknown key type 'rsa'/, 'another key type is refused');

# a second master, not trusted below
my $other_line = $S->can('keygen')->("$d/other/master.key", 'other');
my $other = $S->can('load_private')->("$d/other/master.key");

# ---- signing and verifying
my @trusted = ({ key => $p->{key}, label => 'node_one', from => ['203.0.113.9', '198.51.100.0/24'] });
my $now = 1_800_000_000;
my $nonces = Hearth::Fleet::Sign::Nonces->new;
my %h = $S->can('sign')->($pk, 'get', '/status', '', $now, 'bm9uY2Utbm9uY2Utbm9uY2U=');
is_deeply [ sort keys %h ], [ 'X-Hearth-Key', 'X-Hearth-Nonce', 'X-Hearth-Signature', 'X-Hearth-Time' ], 'the four headers';
is $h{'X-Hearth-Key'}, $p->{key}, 'the key header is the public key itself'; is $h{'X-Hearth-Time'}, "$now", 'the time header';
is $S->can('signing_string')->('get', '/status', '', $now, 'n'), "$now\nn\nGET\n/status\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 'the signed string: time, nonce, METHOD, path, sha256 of the body';
my ($ok, $why) = $S->can('verify')->(\@trusted, \%h, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
ok $ok, 'a good request verifies' or diag $why; is $why->{label}, 'node_one', 'and names the master';
($ok, $why) = $S->can('verify')->(\@trusted, \%h, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
ok !$ok, 'the same request again is refused'; is $why, 'replayed nonce', '... as a replay';
# headers may arrive in any case
my %lc = map { lc($_) => $h{$_} } keys %h;
%h = $S->can('sign')->($pk, 'GET', '/status', '', $now + 5);
%lc = map { lc($_) => $h{$_} } keys %h;
($ok) = $S->can('verify')->(\@trusted, \%lc, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
ok $ok, 'header names are matched case-insensitively; a fresh nonce is made when none is given';
# the body is covered
%h = $S->can('sign')->($pk, 'POST', '/jobs/apply', '{"a":1}', $now);
($ok) = $S->can('verify')->(\@trusted, \%h, 'POST', '/jobs/apply', '{"a":1}', '198.51.100.7', $now, $nonces);
ok $ok, 'a POST with a body, from an address inside an allowed network';
%h = $S->can('sign')->($pk, 'POST', '/jobs/apply', '{"a":1}', $now);
($ok, $why) = $S->can('verify')->(\@trusted, \%h, 'POST', '/jobs/apply', '{"a":2}', '198.51.100.7', $now, $nonces);
is $why, 'bad signature', 'a changed body: bad signature';
%h = $S->can('sign')->($pk, 'GET', '/status', '', $now);
($ok, $why) = $S->can('verify')->(\@trusted, \%h, 'GET', '/doctor', '', '203.0.113.9', $now, $nonces);
is $why, 'bad signature', 'a changed path: bad signature';
($ok, $why) = $S->can('verify')->(\@trusted, \%h, 'POST', '/status', '', '203.0.113.9', $now, $nonces);
is $why, 'bad signature', 'a changed method: bad signature';
my %tampered = (%h, 'X-Hearth-Time' => $now + 1);
($ok, $why) = $S->can('verify')->(\@trusted, \%tampered, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
is $why, 'bad signature', 'a changed time: bad signature';
# the refusals
%h = $S->can('sign')->($other, 'GET', '/status', '', $now);
($ok, $why) = $S->can('verify')->(\@trusted, \%h, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
is $why, 'unknown key', 'a key that is not trusted';
%h = $S->can('sign')->($pk, 'GET', '/status', '', $now - 61);
($ok, $why) = $S->can('verify')->(\@trusted, \%h, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
is $why, "stale time: the request is 61 s behind this node's clock (allowed 60 s either way)", 'a stale time says by how much, and which way';
%h = $S->can('sign')->($pk, 'GET', '/status', '', $now + 90);
($ok, $why) = $S->can('verify')->(\@trusted, \%h, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
like $why, qr/^stale time: the request is 90 s ahead of this node's clock/, 'a clock ahead of ours';
%h = $S->can('sign')->($pk, 'GET', '/status', '', $now - 60);
($ok) = $S->can('verify')->(\@trusted, \%h, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
ok $ok, '60 s is still inside the window';
%h = $S->can('sign')->($pk, 'GET', '/status', '', $now);
($ok, $why) = $S->can('verify')->(\@trusted, \%h, 'GET', '/status', '', '192.0.2.5', $now, $nonces);
is $why, 'address 192.0.2.5 not allowed for the key of node_one', 'an address the key may not ask from';
($ok, $why) = $S->can('verify')->(\@trusted, \%h, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
ok $ok, 'the refusal did not burn the nonce: the same request from the right address passes';
($ok, $why) = $S->can('verify')->(\@trusted, {}, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
is $why, 'unsigned request', 'no headers at all';
($ok, $why) = $S->can('verify')->(\@trusted, { 'X-Hearth-Key' => $p->{key} }, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
like $why, qr/^incomplete signature/, 'some headers';
%h = $S->can('sign')->($pk, 'GET', '/status', '', $now); $h{'X-Hearth-Time'} = 'yesterday';
($ok, $why) = $S->can('verify')->(\@trusted, \%h, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
is $why, 'bad time header', 'a time that is not a number';
%h = $S->can('sign')->($pk, 'GET', '/status', '', $now); $h{'X-Hearth-Signature'} = 'AAAA';
($ok, $why) = $S->can('verify')->(\@trusted, \%h, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
is $why, 'bad signature', 'a signature of the wrong length';
my @broken = ({ key => 'c2hvcnQ=', label => 'x', from => ['203.0.113.9'] });
($ok, $why) = $S->can('verify')->(\@broken, { 'X-Hearth-Key' => 'c2hvcnQ=', 'X-Hearth-Time' => $now, 'X-Hearth-Nonce' => 'n' x 24, 'X-Hearth-Signature' => 'x' }, 'GET', '/', '', '203.0.113.9', $now, $nonces);
is $why, 'the trusted key is damaged (fleet.masters)', 'a damaged key in the config';
%h = $S->can('sign')->($pk, 'GET', '/status', '', $now);
($ok, $why) = $S->can('verify')->([ { key => $p->{key}, label => 'node_one', from => [] } ], \%h, 'GET', '/status', '', '203.0.113.9', $now, $nonces);
like $why, qr/^address 203\.0\.113\.9 not allowed/, 'a key with no addresses may ask from nowhere';

# ---- addresses
ok $S->can('address_allowed')->('198.51.100.200', ['198.51.100.0/24']), 'inside a /24';
ok !$S->can('address_allowed')->('198.51.101.1', ['198.51.100.0/24']), 'outside it';
ok $S->can('address_allowed')->('10.1.2.3', ['0.0.0.0/0']), 'a /0 is everyone';
ok !$S->can('address_allowed')->('203.0.113.9', ['203.0.113.9/33', 'nonsense', undef]), 'bad entries never match';
ok !$S->can('address_allowed')->('2001:db8::1', ['203.0.113.9']), 'an IPv6 peer never matches an IPv4 list';

# ---- the nonce memory
my $m = Hearth::Fleet::Sign::Nonces->new(ttl => 300);
ok !$m->seen('a', 1000), 'first use'; ok $m->seen('a', 1200), 'seen within ttl'; ok $m->seen('a', 1299), 'still';
ok !$m->seen('a', 1300), 'forgotten after ttl (the time window keeps the original request from being valid by then)';
$m->seen("n$_", 2000) for 1 .. 50;
is $m->count, 50, 'remembered (a, expired at 1600, went with the prune a minute brings)';
$m->seen('late', 2030);   # within the minute: no prune
is $m->count, 51, 'no prune within a minute of the last';
$m->seen('later', 2400);  # a minute later: n* (expiry 2300) and late (2330) are gone
is $m->count, 1, 'expired nonces are pruned a minute at a time';

done_testing;
