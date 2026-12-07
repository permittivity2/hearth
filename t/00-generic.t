# Hearth is product code: nothing shipped may name a brand, a domain, or a
# machine of the fleet it was first written for. Enforced from commit one.
use v5.36;
use Test::More;
use FindBin ();
use File::Find ();

my $root = "$FindBin::Bin/..";
my @dirs = grep { -e } map { "$root/$_" } qw(lib bin features etc systemd completions debian/hearthd.hearth.target debian/hearthd.hearth-apply.service debian/postinst debian/postrm);
my $banned = qr/mailmasker|silverlinings|thedude|forge\.name|homelab|prod-homelab|10\.(?:20|45|50)\.\d+\.\d+|23\.116\.91\./i;

my @hits;
File::Find::find({ no_chdir => 1, wanted => sub {
    return unless -f $_;
    open my $fh, '<', $_ or die "$_: $!";
    while (my $l = <$fh>) { push @hits, "$_:$.: $l" if $l =~ $banned }
    close $fh;
} }, @dirs);

ok(!@hits, 'no brand, domain or fleet literal in shipped code') or diag(@hits);
done_testing;
