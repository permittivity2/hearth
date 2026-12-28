# Hearth is product code: nothing shipped may name a brand, a domain, or a
# machine of the fleet it was first written for. Enforced from commit one.
use v5.36;
use Test::More;
use FindBin ();
use File::Find ();

my $root = "$FindBin::Bin/..";
# cli/ is hearth-cli, the Python client: product code too, under the same rule
my @dirs = grep { -e } map { "$root/$_" } qw(lib bin features etc systemd completions debian/hearthd.hearth.target debian/hearthd.hearth-apply.service debian/postinst debian/postrm cli);
my $banned = qr/mailmasker|silverlinings|thedude|forge\.name|homelab|prod-homelab|10\.(?:20|45|50)\.\d+\.\d+|23\.116\.91\./i;

my @hits;
File::Find::find({ no_chdir => 1, wanted => sub {
    if (-d $_ && m{/(?:__pycache__|\.pytest_cache|build|[^/]+\.egg-info)$}) { $File::Find::prune = 1; return }   # what a Python run or build leaves behind
    return unless -f $_;
    open my $fh, '<', $_ or die "$_: $!";
    while (my $l = <$fh>) { push @hits, "$_:$.: $l" if $l =~ $banned }
    close $fh;
} }, @dirs);

ok(!@hits, 'no brand, domain or fleet literal in shipped code') or diag(@hits);
# ---- the MCP tool names of every module's verbs are unique: hearth mcp builds its tool list from the verbs and dies on a
# duplicate ("two tools would be named mail_index", 0.85.0: an args string with ` | ` INSIDE brackets, `[--account <email> |
# --all]`, is split into two variants with no literal word, so one verb made two tools of one name). The entries are read from
# the source and named by the same code hearth mcp uses.
{
    require Hearth::MCP::Tools;
    my $namer = bless { allow => {}, writes => 0 }, 'Hearth::MCP::Tools';
    my $root = "$FindBin::Bin/..";
    # the feature's command word (features/<f>.yml `command:`, else the feature's name): the override table keys on it
    my %command;
    for my $yml (glob("$root/features/*.yml")) {
        my $y = do { local (@ARGV, $/) = ($yml); <> };
        my ($f) = $yml =~ m{/([^/]+)\.yml$};
        my ($mod) = $y =~ /^module:\s*(\S+)/m or next;
        my ($cmd) = $y =~ /^command:\s*(\S+)/m;
        $command{$mod} = $cmd // $f;
    }
    for my $pm (sort glob("$root/lib/Hearth/*.pm")) {
        my $src = do { local (@ARGV, $/) = ($pm); <> };
        next unless $src =~ /\nsub verbs\s*\(\$self\)\s*\{(.*?)\n\}/s;
        my $body = $1;
        my ($mod) = $src =~ /^package\s+(\S+);/m;
        my $cmd = $command{ $mod // '' } // 'x';
        my (%seen, @dup);
        while ($body =~ /\{\s*name\s*=>\s*'([a-z][a-z0-9-]*)'(?:\s*,\s*args\s*=>\s*'((?:[^'\\]|\\.)*)')?(?:\s*,\s*mcp_words\s*=>\s*'([^']*)')?/g) {
            my ($name, $args, $words) = ($1, $2, $3);
            for my $t ($namer->_tools_for($cmd, { name => $name, args => $args, mcp_words => $words, summary => '' })) { push @dup, $t->{name} if $seen{ $t->{name} }++ }
        }
        is_deeply \@dup, [], "$pm: every verb variant has its own MCP tool name" or diag "duplicates: @dup";
    }
}
done_testing;
