use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Features;
use Hearth::Util qw(spew_atomic);

# the shipped manifests are valid
my $shipped = Hearth::Features->new(dir => "$FindBin::Bin/../features");
my @names = $shipped->names;
ok @names >= 1, 'at least one shipped manifest';
for my $n (@names) {
    my $m = eval { $shipped->get($n) };
    ok $m, "manifest $n valid" or diag $@;
    ok length $m->{summary}, "$n has a summary";
    ok @{ $m->{units} } || $m->{managers} || $m->{module}, "$n names units, a manager set or a module";
}
is_deeply $shipped->footprint('web'), { ram_mb => 64, disk_mb => 60 }, 'web footprint';
is_deeply [ $shipped->in_dependency_order(qw(login web identity)) ], [qw(identity web login)], 'several names: requirements first';
is_deeply [ $shipped->in_dependency_order(qw(notes drive)) ], [qw(notes drive)], 'unrelated names keep their order';
is_deeply [ $shipped->in_dependency_order(qw(notes login web db identity)) ], [qw(identity web login notes db)], 'the requirements of a requirement come first too';

# managers
my $d = tempdir(CLEANUP => 1);
spew_atomic("$d/db.yml", <<'EOT');
name: db
summary: a database
packages: [postgresql]
footprint: { ram_mb: 256, disk_mb: 300 }
managers:
  systemd: { units: [postgresql.service] }
  patroni: { units: [], mask: [postgresql.service] }
default_manager: systemd
EOT
spew_atomic("$d/web.yml", "name: web\nsummary: w\nunits: [nginx.service]\n");
my $f = Hearth::Features->new(dir => $d);
is_deeply [ $f->names ], [ 'db', 'web' ], 'names sorted';
is_deeply [ $f->units_for('db') ], [ ['postgresql.service'], [], 'systemd' ], 'default manager';
is_deeply [ $f->units_for('db', { manager => 'patroni' }) ], [ [], ['postgresql.service'], 'patroni' ], 'patroni manager masks the stock unit';
eval { $f->units_for('db', { manager => 'nope' }) };
like $@, qr/unknown manager 'nope'/, 'unknown manager rejected';
is_deeply [ $f->units_for('web') ], [ ['nginx.service'], [], undef ], 'no managers -> units as is';
is_deeply $f->footprint('db', 'web'), { ram_mb => 256, disk_mb => 300 }, 'footprint sums, missing = 0';
eval { $f->get('nope') };
like $@, qr/unknown feature 'nope'/, 'unknown feature';

# invalid manifests are rejected
my %bad = (
    'name: other'                                 => qr/does not match file name/,
    "name: x\nunits: [nginx]"                     => qr/not a systemd unit name/,
    "name: x\npackages: 'nginx'"                  => qr/packages must be a list/,
    "name: x\nfootprint: { ram_mb: lots }"        => qr/footprint\.ram_mb/,
    "name: x\nports: [99999]"                     => qr/bad port/,
    "name: x\nmanagers: { a: { units: [] } }"     => qr/default_manager/,
);
for my $src (sort keys %bad) {
    spew_atomic("$d/x.yml", "$src\n");
    eval { Hearth::Features->new(dir => $d)->get('x') };
    like $@, $bad{$src}, "rejected: " . ($src =~ s/\n/ /gr);
}

done_testing;
