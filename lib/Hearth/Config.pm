package Hearth::Config;
use v5.36;
use YAML::XS ();
use JSON::PP ();
use Carp qw(croak);
use File::Path qw(make_path);
use Hearth::Util qw(bool slurp spew_atomic);

use constant DEFAULT_CONF   => '/etc/hearth/hearth.conf';
use constant DEFAULT_CONF_D => '/etc/hearth/config.d';

# The effective config is: built-in defaults, then hearth.conf, then every
# drop-in named by its `include:` (a directory -> its *.yml/*.yaml in name
# order, or a single file), later sources overriding earlier ones key by key.
# `features.<name>` may be written as a bare true/false; it is normalised to
# { enabled => 1|0 } before merging so a drop-in can override just `enabled`.
# `realm:` is the newer name of `base_domain:` (docs/glossary.md): a source may set either; one that sets both to
# two different names is a config error. The effective config carries both keys, always equal.

sub new ($class, %opt) {
    return bless {
        conf_path => $opt{conf_path} // $ENV{HEARTH_CONF} // DEFAULT_CONF,
        conf_d    => $opt{conf_d}    // $ENV{HEARTH_CONF_D},   # undef: from include:
    }, $class;
}

sub defaults { return { base_domain => 'example.com', features => {} } }

sub conf_path ($self) { $self->{conf_path} }

# Where `hearth enable` writes: explicit option/env, else the conf's include:
# (first directory), else the default.
sub conf_d ($self) {
    return $self->{conf_d} if defined $self->{conf_d};
    my $doc = -f $self->{conf_path} ? _load_yaml($self->{conf_path}) : {};
    for my $inc (_includes($doc)) { return $inc =~ s{/+$}{}r if $inc =~ m{/$} || -d $inc || !-e $inc }
    return DEFAULT_CONF_D;
}

sub sources ($self) { $self->load; return @{ $self->{sources} } }

sub load ($self) {
    my $cfg = defaults();
    my @sources;
    if (-f $self->{conf_path}) {
        my $doc = _load_yaml($self->{conf_path});
        push @sources, $self->{conf_path};
        $cfg = _merge($cfg, _normalise($doc, $self->{conf_path}));
        for my $inc (_includes($doc)) {
            for my $file (_expand_include($inc)) {
                my $d = _load_yaml($file);
                push @sources, $file;
                $cfg = _merge($cfg, _normalise($d, $file));
            }
        }
    }
    if (defined $self->{conf_d} && -d $self->{conf_d}) {   # explicit override dir
        for my $file (_expand_include($self->{conf_d})) {
            next if grep { $_ eq $file } @sources;
            push @sources, $file;
            $cfg = _merge($cfg, _normalise(_load_yaml($file), $file));
        }
    }
    delete $cfg->{include};
    _validate($cfg);
    $cfg->{realm} = $cfg->{base_domain};       # the realm's name, for code and answers that say realm
    $self->{sources} = \@sources;
    return $cfg;
}

sub feature ($self, $name) { return $self->load->{features}{$name} // { enabled => 0 } }

sub is_enabled ($self, $name) { return bool($self->feature($name)->{enabled}) }

# fleet.edges: the edge nodes in front of the fleet (their fleet addresses); web and mail listen for them
sub edges ($self) {
    my $f = $self->load->{fleet};
    my $e = ref $f eq 'HASH' ? $f->{edges} : undef;
    return ref $e eq 'ARRAY' ? @$e : defined $e && length $e ? ($e) : ();
}

# fleet.metrics: the node that scrapes the fleet (docs/metrics-exposed.md); undef when none is named
sub metrics_node ($self) { return Hearth::Util::metrics_node($self->load) }
# Are the exporters wanted on this node? When the metrics feature is enabled here -- or, until that
# feature runs everywhere, when fleet.metrics names a metrics node: a node that knows who scrapes it
# exposes. The one switch every feature's exporter, the firewall and the doctor read.
sub metrics_on ($self) { return $self->is_enabled('metrics') ? 1 : 0 }   # the exporters come and go with the metrics feature

sub enabled_features ($self) {
    my $f = $self->load->{features};
    return sort grep { bool($f->{$_}{enabled}) } keys %$f;
}

# `hearth enable|disable` writes exactly one drop-in per feature,
# <conf_d>/<feature>.yml. Hearth owns features.<name>.enabled there (and the keys
# a feature module manages through update_feature); other keys the user put
# under features.<name> in that file are kept.
sub set_feature ($self, $name, %set) {
    return $self->update_feature($name, sub ($f) {
        for my $k (keys %set) {
            my $v = $set{$k};
            $v = $v ? JSON::PP::true : JSON::PP::false if $k eq 'enabled';
            $f->{$k} = $v;
        }
    });
}

# Read-modify-write the feature's drop-in: $edit->($f) gets the hash under
# features.<name> in <conf_d>/<name>.yml and changes it in place.
sub update_feature ($self, $name, $edit) {
    croak "bad feature name '$name'\n" unless $name =~ /^[a-z][a-z0-9-]*$/;
    return $self->update_dropin($name, sub ($doc) {
        $doc->{features} = {} unless ref $doc->{features} eq 'HASH';
        my $f = $doc->{features}{$name};
        $f = { enabled => (bool($f) ? JSON::PP::true : JSON::PP::false) } unless ref $f eq 'HASH';   # a real boolean: the file says true/false, not 1/0
        $edit->($f);
        $doc->{features}{$name} = $f;
    }, "# Hearth manages features.$name.enabled here (and what `hearth $name ...` verbs\n"
     . "# write); add your own settings for this feature under features.$name.\n");
}

# Read-modify-write one drop-in, <conf_d>/<basename>.yml: $edit->($doc) gets the
# whole document (a hash) and changes it in place. Top-level blocks a module
# owns (database: ...) go through here.
sub update_dropin ($self, $basename, $edit, $note = '') {
    croak "bad drop-in name '$basename'\n" unless $basename =~ /^[a-z][a-z0-9-]*$/;
    my $path = $self->conf_d . "/$basename.yml";
    my $doc  = -f $path ? (_load_yaml($path) // {}) : {};
    $doc = {} unless ref $doc eq 'HASH';
    $edit->($doc);
    my $header = "# $path -- written by hearth on " . _today() . ".\n" . $note
               . "# Comments in this file are not preserved.\n";
    spew_atomic($path, $header . _dump_yaml($doc));
    return $path;
}

# `hearth forget`: features.<name> leaves the feature's own drop-in, and the file goes
# when nothing else is in it. Returns what went (the path, or "features.<name> from
# <path>"), or undef when there was nothing. Other files that set features.<name> --
# hearth.conf, a drop-in of the admin's -- are theirs: where_set names them, nothing
# touches them.
sub forget_feature ($self, $name) {
    croak "bad feature name '$name'\n" unless $name =~ /^[a-z][a-z0-9-]*$/;
    my $path = $self->conf_d . "/$name.yml";
    return undef unless -f $path;
    my $doc = _load_yaml($path);
    return undef unless ref $doc->{features} eq 'HASH' && exists $doc->{features}{$name};
    delete $doc->{features}{$name};
    delete $doc->{features} unless %{ $doc->{features} };
    if (%$doc) {
        spew_atomic($path, "# $path -- written by hearth on " . _today() . ".\n# Comments in this file are not preserved.\n" . _dump_yaml($doc));
        return "features.$name from $path";
    }
    unlink $path or croak "cannot remove $path: $!\n";
    return $path;
}

# one drop-in's document as the file has it, <conf_d>/<basename>.yml (a hash), or undef when there is no such file
sub dropin ($self, $basename) {
    croak "bad drop-in name '$basename'\n" unless $basename =~ /^[a-z][a-z0-9-]*$/;
    my $path = $self->conf_d . "/$basename.yml";
    return undef unless -f $path;
    return _load_yaml($path);
}

# the config files that set features.<name>, in load order
sub where_set ($self, $name) {
    my @files;
    for my $file ($self->sources) {
        my $doc = eval { _load_yaml($file) } or next;
        push @files, $file if ref $doc->{features} eq 'HASH' && exists $doc->{features}{$name};
    }
    return @files;
}

# ---- internals -------------------------------------------------------------

sub _today { my @t = localtime; return sprintf '%04d-%02d-%02d', $t[5] + 1900, $t[4] + 1, $t[3] }

sub _load_yaml ($path) {
    local $YAML::XS::Boolean = 'JSON::PP';
    my $doc = eval { YAML::XS::Load(slurp($path)) };
    croak "config error in $path: $@" if $@;
    return {} unless defined $doc;
    croak "config error in $path: top level must be a mapping (key: value)\n" unless ref $doc eq 'HASH';
    return $doc;
}

sub _dump_yaml ($doc) {
    local $YAML::XS::Boolean = 'JSON::PP';
    return YAML::XS::Dump($doc);
}

sub _includes ($doc) {
    my $inc = $doc->{include};
    return () unless defined $inc;
    return ref $inc eq 'ARRAY' ? @$inc : ($inc);
}

sub _expand_include ($inc) {
    $inc =~ s{/+$}{};
    return () unless -e $inc;
    return ($inc) if -f $inc;
    opendir my $dh, $inc or croak "config: cannot read include directory $inc: $!\n";
    my @files = sort map { "$inc/$_" } grep { /^[^.].*\.ya?ml$/ && -f "$inc/$_" } readdir $dh;
    closedir $dh;
    return @files;
}

sub _normalise ($doc, $file) {
    my %d = %$doc;
    if (exists $d{realm}) {     # realm: is base_domain: by its newer name; read as base_domain from here on
        my ($r, $bd) = ($d{realm}, $d{base_domain});
        croak "config error in $file: realm and base_domain name two different realms ('" . ($r // '') . "' and '" . ($bd // '') . "'): set one of them (realm is the newer name of base_domain)\n"
            if defined $bd && (ref $r || ref $bd || lc($r // '') ne lc $bd);
        $d{base_domain} = delete $d{realm};
    }
    if (exists $d{features}) {
        my $f = $d{features} // {};
        croak "config error in $file: features must be a mapping of feature -> settings\n"
            unless ref $f eq 'HASH';
        my %nf;
        for my $name (keys %$f) {
            croak "config error in $file: bad feature name '$name'\n" unless $name =~ /^[a-z][a-z0-9-]*$/;
            my $v = $f->{$name};
            if (ref $v eq 'HASH') { $nf{$name} = { %$v, (exists $v->{enabled} ? (enabled => bool($v->{enabled})) : ()) } }
            else                  { $nf{$name} = { enabled => bool($v) } }
        }
        $d{features} = \%nf;
    }
    return \%d;
}

sub _merge ($base, $over) {
    return $over unless ref $base eq 'HASH' && ref $over eq 'HASH';
    my %out = %$base;
    for my $k (keys %$over) {
        $out{$k} = exists $out{$k} ? _merge($out{$k}, $over->{$k}) : $over->{$k};
    }
    return \%out;
}

sub _validate ($cfg) {
    my $bd = $cfg->{base_domain};
    croak "config error: base_domain (or realm) must be a DNS name (got '" . ($bd // '') . "')\n"
        unless defined $bd && !ref $bd
            && $bd =~ /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/i;
    for my $name (sort keys %{ $cfg->{features} }) {
        $cfg->{features}{$name}{enabled} = bool($cfg->{features}{$name}{enabled});
    }
    if (exists $cfg->{database}) {
        require Hearth::DB::Client;
        croak "config error: database must be a mapping (host, port, name, user, password_file)\n" unless ref $cfg->{database} eq 'HASH';
        for my $k (qw(host name user)) {
            croak "config error: database.$k must be a plain value\n" if ref $cfg->{database}{$k};
        }
    }
    return 1;
}

1;
