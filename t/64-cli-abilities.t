# cli/abilities.json -- the copy of the API's index (GET /api/v1) that hearth-cli ships: its man page and its
# offline command tree are built from it -- matches the abilities the server registers today, record for record,
# as Hearth::API::App::index_record spells them. When they differ the file is stale: run
#     UPDATE_CLI_ABILITIES=1 prove -l t/64-cli-abilities.t
# which rewrites it (canonical, pretty, one record after another), and commit the file with the change.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(slurp spew_atomic);
use JSON::PP ();

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
require Hearth::API::App;

my $file = "$FindBin::Bin/../cli/abilities.json";
my $app = Hearth::API::App->new;
$app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } });
my @records = map { Hearth::API::App::index_record($_) } @{ $app->abilities };
ok @records >= 40, 'the server registers the abilities (' . scalar(@records) . ')';
my $json = JSON::PP->new->canonical->pretty->indent_length(2);
my $want = $json->encode({ version => 'v1', abilities => \@records });

if ($ENV{UPDATE_CLI_ABILITIES}) {
    spew_atomic($file, $want, 0644);
    pass "wrote $file (" . scalar(@records) . ' abilities)';
    done_testing;
    exit;
}

ok -f $file, 'cli/abilities.json is in the repo' or do { diag "make it with: UPDATE_CLI_ABILITIES=1 prove -l t/64-cli-abilities.t"; done_testing; exit };
my $have = eval { $json->decode(slurp($file)) };
ok ref $have eq 'HASH' && ref $have->{abilities} eq 'ARRAY', 'the file is the index: {version, abilities}' or diag $@;
is $have->{version}, 'v1', 'version v1';
# compared after a round trip through JSON, so a boolean is a boolean on both sides (the records carry \1 and \0)
my %mine = map { $_->{id} => $_ } @{ $json->decode($want)->{abilities} };
my %theirs = map { $_->{id} => $_ } @{ $have->{abilities} // [] };
is_deeply [ map { $_->{id} } @{ $have->{abilities} // [] } ], [ map { $_->{id} } @records ], 'the same abilities in the same order'
    or diag 'missing from the file: ' . join(', ', grep { !$theirs{$_} } map { $_->{id} } @records) . '; gone from the server: ' . join(', ', grep { !$mine{$_} } keys %theirs);
for my $id (map { $_->{id} } @records) {
    next unless $theirs{$id};
    is_deeply $theirs{$id}, $mine{$id}, "$id: the record matches (method, path, who, scope, title, summary, params)";
}
is slurp($file), $want, 'the file is byte for byte what the writer makes (canonical, pretty)' or diag 'refresh it: UPDATE_CLI_ABILITIES=1 prove -l t/64-cli-abilities.t';
done_testing;
