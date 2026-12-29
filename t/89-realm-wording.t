# The words (docs/glossary.md): a REALM is one Hearth installation, named by its base domain; a DOMAIN is always a DNS
# domain name. Before 0.123 'the suite' meant the installation and 'domain' meant both. Here: realm: is base_domain: by
# its newer name in the config (both read; two different names in one file are an error), the answers that carry
# base_domain carry realm beside it, and a cheap guard that 'the suite' in its installation sense does not creep back
# into what a person reads.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic);

my $root = "$FindBin::Bin/..";

# ---- the config: realm: is base_domain:
{
    my $d = tempdir(CLEANUP => 1);
    mkdir "$d/config.d";
    my $load = sub ($conf, %drop) {
        spew_atomic("$d/hearth.conf", $conf . "include: $d/config.d/\n");
        unlink glob("$d/config.d/*.yml");
        spew_atomic("$d/config.d/$_", $drop{$_}) for keys %drop;
        return Hearth::Config->new(conf_path => "$d/hearth.conf")->load;
    };
    my $c = $load->("realm: home.test\n");
    is $c->{base_domain}, 'home.test', 'realm: alone sets base_domain';
    is $c->{realm}, 'home.test', '... and the effective config says realm too';
    $c = $load->("base_domain: home.test\n");
    is_deeply [ @$c{qw(base_domain realm)} ], [ 'home.test', 'home.test' ], 'base_domain: alone: realm follows it';
    $c = $load->("base_domain: home.test\nrealm: Home.Test\n");
    is $c->{base_domain}, 'Home.Test', 'both, the same name (case aside): fine, the realm: spelling read';
    my $e = eval { $load->("base_domain: home.test\nrealm: other.test\n"); 1 } ? '' : $@;
    like $e, qr/^config error in \S+hearth\.conf: realm and base_domain name two different realms \('other\.test' and 'home\.test'\): set one of them/, 'both, two names: a config error naming the file and both';
    $c = $load->("base_domain: home.test\n", '50-realm.yml' => "realm: moved.test\n");
    is_deeply [ @$c{qw(base_domain realm)} ], [ 'moved.test', 'moved.test' ], 'a drop-in\'s realm: overrides hearth.conf\'s base_domain: as any later source does';
    $e = eval { $load->("realm: 'not a name'\n"); 1 } ? '' : $@;
    like $e, qr/base_domain \(or realm\) must be a DNS name/, 'a realm: that is no DNS name: the same refusal as base_domain';
}

# ---- the answers that carry base_domain carry realm beside it
{
    require Hearth::Fleet::Overview;
    my $row = Hearth::Fleet::Overview::_node_row({ node => 'gardner@node-a.home.test', status => { hostname => 'node-a', base_domain => 'home.test', features => [] }, doctor => {} }, time);
    is_deeply [ @$row{qw(base_domain realm)} ], [ 'home.test', 'home.test' ], 'a fleet overview row: base_domain and realm';
    $row = Hearth::Fleet::Overview::_node_row({ node => 'node-b', status => { hostname => 'node-b', base_domain => 'home.test', realm => 'home.test', features => [] }, doctor => {} }, time);
    is $row->{realm}, 'home.test', '... from a node that says realm itself';
    my $src = do { local (@ARGV, $/) = ("$root/lib/Hearth/CLI.pm"); <> };
    like $src, qr/base_domain => \$cfg->\{base_domain\}, realm => \$cfg->\{base_domain\}/, 'hearth status --json (the fleet listener\'s /status): realm beside base_domain';
}

# ---- the guard: 'the suite' (an installation) stays out of what a person reads -- pages, messages, verb help, the API
# reference, hearth-cli, the docs. Only the patterns the sweep replaced are looked for, so the config value `scope: suite`,
# the bundle named suite, an OAuth client of kind suite, `to: suite` and Perl identifiers never match; a test suite is
# 'a test suite', not 'a suite'. A line that must keep the word goes in %allow with the reason.
{
    my %allow = (
        # 'file' => [ qr/the line's words/, ... ]
    );
    my $re = qr/\b(?:the|this|that|a|another|each|every|one|whole|same|your|per|its|their|our)\s+suite\b(?!\s+(?:bundle|scope|client)\b)|\bsuite(?:'s|-wide)\b|\b(?:both|two|other|several|all|these|those)\s+suites\b/i;
    my @files = grep { -f } map { chomp; "$root/$_" } `cd '$root' && git ls-files lib bin share/theme cli/hearth_cli cli/mkman.py cli/README.md docs README.md features completions 2>/dev/null`;
    unless (@files) { pass('not a git checkout: the guard has nothing to read'); done_testing; exit }
    my @hits;
    for my $f (@files) {
        next if $f =~ m{/docs/glossary\.md$};      # the glossary names the old word on purpose
        open my $fh, '<', $f or die "$f: $!";
        while (my $l = <$fh>) {
            next unless $l =~ $re;
            (my $rel = $f) =~ s{^\Q$root\E/}{};
            next if grep { $l =~ $_ } @{ $allow{$rel} // [] };
            push @hits, "$rel:$.: $l";
        }
        close $fh;
    }
    ok @files > 100, 'the guard read the tree (' . scalar(@files) . ' files)';
    is scalar(@hits), 0, "no 'the suite' for an installation in user-visible text: say 'the realm' (docs/glossary.md)" or diag @hits;
}
done_testing;
