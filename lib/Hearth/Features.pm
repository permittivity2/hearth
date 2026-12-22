package Hearth::Features;
use v5.36;
use YAML::XS ();
use Carp qw(croak);
use Hearth::Util qw(slurp);
use Hearth::Exporters ();

use constant DEFAULT_DIR => '/usr/share/hearth/features';

# A feature is described by a manifest, /usr/share/hearth/features/<name>.yml:
#
#   name: web
#   summary: one line
#   packages: [nginx]                 # stock packages installed on `hearth enable`
#   units: [nginx.service]            # the systemd units hearth gates
#   ports: [80, 443]                  # ports the feature listens on (for status)
#   footprint: { ram_mb: 64, disk_mb: 50 }
#   certified: { nginx: ['1.24', '1.26'] }   # version prefixes we have tested
#   managers:                         # optional: alternative unit sets, chosen by
#     systemd: { units: [...], packages: [...] }   #   features.<name>.manager in the config
#     patroni: { units: [], mask: [postgresql.service], packages: [patroni], note: '...' }
#   default_manager: systemd
#   module: Hearth::Registrar       # optional: Perl class behind `hearth <name> <verb>`
#   command: account                # optional: the word on the command line, if not the name
#   requires: [identity, web]       # optional: features that must be enabled too
#   metrics:                        # optional: what the feature exposes to the fleet's metrics node
#     - job: postfix                #   (docs/metrics-exposed.md). job: the Prometheus job name;
#       port: 9154                  #   port: an exporter on the node's addresses (path /metrics unless said)
#       packages: [prometheus-postfix-exporter]       # the exporter's package(s) and unit(s): installed and
#       units: [prometheus-postfix-exporter.service]  # gated with the feature only while metrics are wanted
#     - job: hearth                 #   a Hearth daemon reached through nginx: via: web, site: the name of the
#       via: web                    #   site the daemon is behind. The web feature renders /_hearth/metrics/<site>/
#       site: notes                 #   on the node's default server for the metrics node alone; path is derived

# `metrics` says whether the exporters are wanted here (a code ref asked each time, so a config change
# within one run is seen; the CLI passes Hearth::Config::metrics_on). Off, the manifests' metrics packages
# and units are not the feature's.
sub new ($class, %opt) {
    return bless { dir => $opt{dir} // $ENV{HEARTH_FEATURES_DIR} // DEFAULT_DIR, cache => {}, metrics => $opt{metrics} }, $class;
}

sub dir ($self) { $self->{dir} }
sub metrics_on ($self) { my $m = $self->{metrics}; return (ref $m eq 'CODE' ? $m->() : $m) ? 1 : 0 }

# the manifest's metrics entries (every one validated: job, and port or via web + site; path always set)
sub metrics_jobs ($self, $name) { return @{ $self->get($name)->{metrics} } }
# the exporter packages and units the metrics entries bring (whatever the switch says)
sub metrics_packages ($self, $name) { my %s; return grep { !$s{$_}++ } map { @{ $_->{packages} // [] } } $self->metrics_jobs($name) }
sub metrics_units    ($self, $name) { my %s; return grep { !$s{$_}++ } map { @{ $_->{units} // [] } } $self->metrics_jobs($name) }

# Several names at once (hearth enable a b c): a feature after the ones it requires among
# them, otherwise in the order given. Reverse it to take them down.
sub in_dependency_order ($self, @names) {
    my %want = map { $_ => 1 } @names;
    my (@out, %seen);
    my $visit; $visit = sub ($n) {
        return if $seen{$n}++;
        $visit->($_) for grep { $want{$_} } @{ $self->get($n)->{requires} };
        push @out, $n;
    };
    $visit->($_) for @names;
    my %times; $times{$_}++ for @names;
    return map { ($_) x $times{$_} } @out;      # a name given twice is taken twice, as before
}

sub names ($self) {
    opendir my $dh, $self->{dir} or croak "cannot read feature manifests in $self->{dir}: $!\n";
    my @n = sort map { s/\.yml$//r } grep { /^[a-z][a-z0-9-]*\.yml$/ } readdir $dh;
    closedir $dh;
    return @n;
}

sub exists ($self, $name) { return $name =~ /^[a-z][a-z0-9-]*$/ && -f "$self->{dir}/$name.yml" }

sub get ($self, $name) {
    croak "unknown feature '$name' (hearth features lists the available ones)\n" unless $self->exists($name);
    return $self->{cache}{$name} //= _validate(_load("$self->{dir}/$name.yml"), $name);
}

sub all ($self) { return map { $self->get($_) } $self->names }

# The feature whose module answers to this command-line word (its name, or its
# manifest's `command:`), or undef.
sub by_command ($self, $word) {
    return $word if $self->exists($word);
    for my $n ($self->names) {
        my $m = eval { $self->get($n) } or next;
        return $n if defined $m->{command} && $m->{command} eq $word;
    }
    return undef;
}

# Units hearth manages for this feature under the given feature config:
# returns (\@units_to_run, \@units_to_keep_masked, $manager_or_undef). A module
# may add units whose names are only known on the machine (php8.5-fpm.service):
# pass it as $mod and its units() are appended.
sub units_for ($self, $name, $fcfg = {}, $mod = undef) {
    my $m = $self->get($name);
    my @extra = ($mod && $mod->can('units')) ? $mod->units : ();
    _check_units(\@extra, $name) if @extra;
    push @extra, $self->metrics_units($name) if $self->metrics_on;      # the exporters run (and stop) with the feature
    return ([ @{ $m->{units} }, @extra ], [], undef) unless $m->{managers};
    my $mgr = $fcfg->{manager} // $m->{default_manager};
    croak "feature $name: unknown manager '$mgr' (choose one of: " . join(', ', sort keys %{ $m->{managers} }) . ")\n"
        unless $m->{managers}{$mgr};
    my $set = $m->{managers}{$mgr};
    return ([ @{ $set->{units} // [] }, @extra ], [ @{ $set->{mask} // [] } ], $mgr);
}

# Packages to install for this feature under the given feature config: the
# manifest's plus the chosen manager's.
sub packages_for ($self, $name, $fcfg = {}) {
    my $m = $self->get($name);
    my @p = @{ $m->{packages} };
    if ($m->{managers}) {
        my (undef, undef, $mgr) = $self->units_for($name, $fcfg);
        push @p, @{ $m->{managers}{$mgr}{packages} // [] };
    }
    # packages a config switch asks for: `optional_packages: { <key>: { default: true|false, packages: [...] } }`
    # -- the package comes with features.<name>.<key> true (false: it is not wanted, and goes with the feature's purge)
    for my $k (sort keys %{ $m->{optional_packages} // {} }) {
        my $o = $m->{optional_packages}{$k};
        my $on = exists $fcfg->{$k} ? Hearth::Util::bool($fcfg->{$k}) : Hearth::Util::bool($o->{default});
        push @p, @{ $o->{packages} // [] } if $on;
    }
    push @p, $self->metrics_packages($name) if $self->metrics_on;       # the exporters come and go with the switch
    my %seen;
    return grep { !$seen{$_}++ } @p;
}

sub footprint ($self, @names) {
    my %sum = (ram_mb => 0, disk_mb => 0);
    for my $n (@names) {
        my $fp = $self->get($n)->{footprint};
        $sum{$_} += $fp->{$_} for keys %sum;
    }
    return \%sum;
}

sub _load ($path) {
    my $doc = eval { YAML::XS::Load(slurp($path)) };
    croak "feature manifest $path: $@" if $@;
    croak "feature manifest $path: must be a mapping\n" unless ref $doc eq 'HASH';
    return $doc;
}

sub _validate ($m, $name) {
    croak "feature manifest for $name: name field '$m->{name}' does not match file name\n"
        unless ($m->{name} // '') eq $name;
    $m->{summary}  //= '';
    $m->{packages} //= [];
    $m->{units}    //= [];
    $m->{ports}    //= [];
    $m->{footprint} = { ram_mb => 0, disk_mb => 0, %{ $m->{footprint} // {} } };
    $m->{certified} //= {};
    croak "feature manifest for $name: module must be a Hearth:: class name\n"
        if defined $m->{module} && $m->{module} !~ /^Hearth::[A-Z][A-Za-z0-9]*(?:::[A-Z][A-Za-z0-9]*)*$/;
    croak "feature manifest for $name: command needs a module\n" if defined $m->{command} && !defined $m->{module};
    croak "feature manifest for $name: command must be a lower-case word\n"
        if defined $m->{command} && $m->{command} !~ /^[a-z][a-z0-9-]*$/;
    $m->{command} //= $name if $m->{module};
    $m->{requires} //= [];
    croak "feature manifest for $name: requires must be a list of feature names\n"
        unless ref $m->{requires} eq 'ARRAY' && !grep { !/^[a-z][a-z0-9-]*$/ || $_ eq $name } @{ $m->{requires} };
    for my $k (qw(packages units ports)) {
        croak "feature manifest for $name: $k must be a list\n" unless ref $m->{$k} eq 'ARRAY';
    }
    _check_units($m->{units}, $name);
    for my $p (@{ $m->{packages} }) {
        croak "feature manifest for $name: bad package name '$p'\n" unless $p =~ /^[a-z0-9][a-z0-9+.-]+$/;
    }
    for my $p (@{ $m->{ports} }) {
        croak "feature manifest for $name: bad port '$p'\n" unless $p =~ /^\d+$/ && $p > 0 && $p < 65536;
    }
    for my $k (qw(ram_mb disk_mb)) {
        croak "feature manifest for $name: footprint.$k must be a whole number of MB\n"
            unless $m->{footprint}{$k} =~ /^\d+$/;
    }
    croak "feature manifest for $name: certified must map package -> list of version prefixes\n"
        unless ref $m->{certified} eq 'HASH' && !grep { ref $_ ne 'ARRAY' } values %{ $m->{certified} };
    $m->{metrics} //= [];
    croak "feature manifest for $name: metrics must be a list of { job, port | via: web + site }\n" unless ref $m->{metrics} eq 'ARRAY';
    for my $e (@{ $m->{metrics} }) {
        croak "feature manifest for $name: every metrics entry is a mapping\n" unless ref $e eq 'HASH';
        croak "feature manifest for $name: metrics job '" . ($e->{job} // '') . "' must be a lower-case word\n" unless ($e->{job} // '') =~ /^[a-z][a-z0-9_-]*$/;
        if (defined $e->{via}) {
            croak "feature manifest for $name: metrics job $e->{job}: via must be web\n" unless $e->{via} eq 'web';
            croak "feature manifest for $name: metrics job $e->{job}: via web needs site (the name of the site the daemon is behind)\n" unless ($e->{site} // '') =~ /^[a-z][a-z0-9-]*$/;
            croak "feature manifest for $name: metrics job $e->{job}: via web takes no port\n" if defined $e->{port};
            # the path is the site's, not the manifest's to choose: the web feature renders the very same one
            croak "feature manifest for $name: metrics job $e->{job}: via web takes no path (it is /_hearth/metrics/<site>/)\n" if defined $e->{path};
            $e->{path} = Hearth::Exporters::web_path($e->{site});
        }
        else {
            croak "feature manifest for $name: metrics job $e->{job}: bad port '" . ($e->{port} // '') . "'\n" unless ($e->{port} // '') =~ /^\d+$/ && $e->{port} > 0 && $e->{port} < 65536;
            $e->{path} //= '/metrics';
            croak "feature manifest for $name: metrics job $e->{job}: path must start with /\n" unless $e->{path} =~ m{^/\S*$};
        }
        for my $k (qw(packages units)) { croak "feature manifest for $name: metrics job $e->{job}: $k must be a list\n" if defined $e->{$k} && ref $e->{$k} ne 'ARRAY' }
        for my $p (@{ $e->{packages} // [] }) { croak "feature manifest for $name: bad package name '$p'\n" unless $p =~ /^[a-z0-9][a-z0-9+.-]+$/ }
        _check_units($e->{units} // [], $name);
    }
    if (my $mg = $m->{managers}) {
        croak "feature manifest for $name: managers must be a mapping\n" unless ref $mg eq 'HASH' && %$mg;
        for my $k (sort keys %$mg) {
            croak "feature manifest for $name: manager '$k' must be a mapping\n" unless ref $mg->{$k} eq 'HASH';
            _check_units($mg->{$k}{units} // [], $name);
            _check_units($mg->{$k}{mask}  // [], $name);
            my $pk = $mg->{$k}{packages} // [];
            croak "feature manifest for $name: manager '$k': packages must be a list\n" unless ref $pk eq 'ARRAY';
            for my $p (@$pk) { croak "feature manifest for $name: bad package name '$p'\n" unless $p =~ /^[a-z0-9][a-z0-9+.-]+$/ }
        }
        croak "feature manifest for $name: default_manager must name one of the managers\n"
            unless defined $m->{default_manager} && $mg->{ $m->{default_manager} };
    }
    return $m;
}

sub _check_units ($units, $name) {
    croak "feature manifest for $name: units must be a list\n" unless ref $units eq 'ARRAY';
    for my $u (@$units) {
        croak "feature manifest for $name: '$u' is not a systemd unit name\n"
            unless $u =~ /^[A-Za-z0-9:_.@\\-]+\.(service|socket|timer|target|path|mount)$/;
    }
}

1;
