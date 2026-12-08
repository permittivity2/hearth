# hearth-wait-online: --any inside a container, the stock command anywhere else,
# own arguments passed through. The virtualisation probe and the binary are
# stand-ins found through PATH / the environment.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();

my $dir = tempdir(CLEANUP => 1);
sub fake ($name, $body) { open my $fh, '>', "$dir/$name" or die $!; print $fh $body; close $fh; chmod 0755, "$dir/$name" }
fake('systemd-detect-virt', "#!/bin/sh\nexit \${FAKE_VIRT_RC:-1}\n");
fake('wait-online', "#!/bin/sh\necho \"args:\$*\"\n");
local $ENV{PATH} = "$dir:$ENV{PATH}";
local $ENV{HEARTH_WAIT_ONLINE_BIN} = "$dir/wait-online";
my $script = "$FindBin::Bin/../bin/hearth-wait-online";

{ local $ENV{FAKE_VIRT_RC} = 0; my $out = `$^X $script`;              like $out, qr/^args:--any$/m,              'in a container: --any' }
{ local $ENV{FAKE_VIRT_RC} = 1; my $out = `$^X $script`;              like $out, qr/^args:$/m,                   'not a container: the stock command, no arguments' }
{ local $ENV{FAKE_VIRT_RC} = 0; my $out = `$^X $script --timeout=30`; like $out, qr/^args:--timeout=30 --any$/m, 'own arguments pass through, --any appended once' }
{ local $ENV{FAKE_VIRT_RC} = 0; my $out = `$^X $script --any`;        like $out, qr/^args:--any$/m,              '--any already given: not doubled' }

# the drop-ins the package ships point at the script and skip netplan in containers
my $root = "$FindBin::Bin/..";
like do { local (@ARGV, $/) = ("$root/systemd/systemd-networkd-wait-online.service.d/hearth-container.conf"); <> }, qr/^ExecStart=\nExecStart=\/usr\/libexec\/hearth\/hearth-wait-online$/m, 'wait-online drop-in';
like do { local (@ARGV, $/) = ("$root/systemd/netplan-configure.service.d/hearth-container.conf"); <> }, qr/^ConditionVirtualization=!container$/m, 'netplan drop-in';
like do { local (@ARGV, $/) = ("$root/debian/hearthd.install"); <> }, qr/^bin\/hearth-wait-online usr\/libexec\/hearth$/m, 'script installed to usr/libexec/hearth';
done_testing;
