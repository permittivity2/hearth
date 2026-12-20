package Hearth::State;
use v5.36;
use YAML::XS ();
use Carp qw(croak);
use Hearth::Util qw(slurp spew_atomic);

use constant DEFAULT_PATH => '/var/lib/hearth/state.yml';

# What hearth has done on this machine, so "off" is asserted only for features
# it has ever managed (or the config names), never for a daemon the admin runs
# for their own reasons. `masked` is mirrored to a plain-text file beside it so
# the package's postrm can unmask everything on purge without Perl. A mask's value
# is the feature it was put on for (1 when unknown): `hearth forget <feature>` lifts
# every mask recorded for the feature, not only the units its module lists at that
# moment -- a module lists some units only under a condition (the fleet's refresh
# timer while a key exists), and a mask put on while it held must not outlive it.

sub new ($class, %opt) {
    my $path = $opt{path} // $ENV{HEARTH_STATE} // DEFAULT_PATH;
    return bless { path => $path, dry_run => $opt{dry_run} // 0 }, $class;
}

sub load ($self) {
    return $self->{data} if $self->{data};
    my $d = -f $self->{path} ? eval { YAML::XS::Load(slurp($self->{path})) } : {};
    croak "state file $self->{path}: $@" if $@;
    $d = {} unless ref $d eq 'HASH';
    $d->{managed} = {} unless ref $d->{managed} eq 'HASH';
    $d->{masked}  = {} unless ref $d->{masked}  eq 'HASH';
    return $self->{data} = $d;
}

sub managed ($self, $name)      { return exists $self->load->{managed}{$name} }
sub managed_names ($self)       { return sort keys %{ $self->load->{managed} } }
sub manage ($self, $name)       { $self->load->{managed}{$name} //= { since => _now() }; $self->{dirty} = 1; 1 }
sub forget ($self, $name)       { delete $self->load->{managed}{$name}; $self->{dirty} = 1; 1 }
sub note_masked ($self, @u)     { $self->load->{masked}{$_} //= 1 for @u; $self->{dirty} = 1; 1 }
sub note_masked_for ($self, $name, @u) { $self->load->{masked}{$_} = $name for @u; $self->{dirty} = 1; 1 }
sub note_unmasked ($self, @u)   { delete $self->load->{masked}{$_} for @u; $self->{dirty} = 1; 1 }
sub masked_units ($self)        { return sort keys %{ $self->load->{masked} } }
sub masked_units_for ($self, $name) { my $m = $self->load->{masked}; return sort grep { ($m->{$_} // '') eq $name } keys %$m }

sub save ($self) {
    return 1 unless $self->{dirty};
    return 1 if $self->{dry_run};
    my $d = $self->load;
    spew_atomic($self->{path}, "# Hearth state -- written by hearth; not configuration. Do not edit.\n" . YAML::XS::Dump($d));
    spew_atomic($self->{path} =~ s{[^/]+$}{masked-units}r, join('', map { "$_\n" } sort keys %{ $d->{masked} }));
    $self->{dirty} = 0;
    return 1;
}

sub _now { my @t = gmtime; return sprintf '%04d-%02d-%02dT%02d:%02d:%02dZ', $t[5] + 1900, $t[4] + 1, @t[3, 2, 1, 0] }

1;
