package Hearth::Drive::Trash;
use v5.36;
use Cwd ();
use JSON::PP ();
use File::Path qw(remove_tree);
use Hearth::Drive::Store ();
use Encode qw(encode decode FB_CROAK LEAVE_SRC);
use Hearth::Util qw(slurp spew_atomic);

# The page's trash: <home>/.Trash/, a folder like any other (WebDAV shows it; a
# WebDAV DELETE is for good, this trash is the page's). What the page deletes is
# moved here under its own name ("report (2).pdf" on a collision); where it came
# from and when is in <home>/.Trash/.meta.json, { "<name here>": { name, from, at } },
# so Restore puts it back where it was (if that folder still exists, else the top
# level) under its original name. An item without a record (a client moved it
# here itself) is restored to the top level and dated by its ctime. The record is
# the owner's to edit over WebDAV, so every value in it is checked before use.
# Whoever removes something here returns (files, bytes) for the usage total.
# Names and paths given and returned are characters (what the page shows and the
# request carries); the disk and <home> are bytes (UTF-8), encoded at every call.

sub new ($class, %o) { return bless { home => $o{home} }, $class }
sub dir       ($self) { return "$self->{home}/.Trash" }
sub meta_path ($self) { return $self->dir . '/.meta.json' }
sub _b ($s) { return encode('UTF-8', $s) }                                                   # a name for the disk
sub _c ($b) { return eval { decode('UTF-8', $b, FB_CROAK | LEAVE_SRC) } // $b }              # a name from the disk
sub meta ($self) {
    my $m = -f $self->meta_path ? eval { JSON::PP->new->utf8->decode(slurp($self->meta_path)) } : undef;
    return ref $m eq 'HASH' ? $m : {};
}
sub save_meta ($self, $meta) {
    my $p = $self->meta_path;
    if (!%$meta) { unlink $p; return 1 }                      # an empty trash leaves nothing behind (the record would count as a file)
    spew_atomic($p, JSON::PP->new->canonical->utf8->encode($meta), 0660);
    # the daemon owns what it writes; hearth drive purge runs as root and must leave the file the daemon's
    if ($> == 0) { my @st = stat $self->{home}; chown $st[4], $st[5], $p if @st }
    return 1;
}
# a usable name, a usable relative path (no empty, '.', '..' or control-character parts, not under .Trash)
sub ok_name ($n) { return defined $n && length $n && $n !~ m{[/\\\x00-\x1f\x7f]} && $n ne '.' && $n ne '..' && $n !~ /^\./ && length($n) <= 255 ? 1 : 0 }
sub ok_rel ($rel) {
    my @p = split m{/+}, $rel // '';
    for (@p) { return 0 if !length || $_ eq '.' || $_ eq '..' || /[\x00-\x1f\x7f]/ }
    return 0 if @p && $p[0] eq '.Trash';
    return 1;
}
sub _unique ($dir, $name) {    # $dir bytes, $name characters; a free name (characters)
    my $taken = sub ($n) { my $p = "$dir/" . _b($n); return -e $p || -l $p };
    return $name unless $taken->($name);
    my ($base, $ext) = $name =~ /^(.+?)(\.[^.]*)?$/;
    $ext //= '';
    for my $i (2 .. 9999) { my $n = "$base ($i)$ext"; return $n unless $taken->($n) }
    return "$base " . time . $ext;
}

# what is here, newest first: { name (here), orig, from, at, kind => file|folder|link, size }
sub list ($self) {
    my $dir = $self->dir;
    opendir my $dh, $dir or return [];
    my $meta = $self->meta;
    my @out;
    for my $b (grep { !/^\./ } readdir $dh) {
        my @st = lstat "$dir/$b" or next;
        my $n = _c($b);
        my $e = ref $meta->{$n} eq 'HASH' ? $meta->{$n} : {};
        my $kind = -l _ ? 'link' : -d _ ? 'folder' : 'file';
        push @out, { name => $n, orig => (ok_name($e->{name}) ? $e->{name} : $n), from => (defined $e->{from} && ok_rel($e->{from}) ? $e->{from} : ''),
                     at => (($e->{at} // '') =~ /^\d+$/ ? $e->{at} + 0 : $st[10]), kind => $kind, size => ($kind eq 'file' ? $st[7] : undef) };
    }
    closedir $dh;
    return [ sort { $b->{at} <=> $a->{at} || lc $a->{name} cmp lc $b->{name} } @out ];
}
sub count ($self) { return scalar @{ $self->list } }
sub entry ($self, $name) { my ($e) = grep { $_->{name} eq $name } @{ $self->list }; return $e }

# <home>/<rel> goes in; returns its name here
sub add ($self, $rel) {
    die "That path will not do.\n" unless length($rel // '') && ok_rel($rel);
    my $name = $rel =~ s{.*/}{}r;
    die "That path will not do.\n" unless ok_name($name);
    my $path = "$self->{home}/" . _b($rel);
    die "No such file or folder.\n" unless -e $path || -l $path;
    my $dir = $self->dir;
    unless (-d $dir) { mkdir $dir, 0770 or die "Cannot create the trash: $!\n" }    # setgid inherited from the folder
    my $here = _unique($dir, $name);
    rename $path, "$dir/" . _b($here) or die "Cannot move it to the trash: $!\n";
    my $meta = $self->meta;
    $meta->{$here} = { name => $name, from => ($rel =~ m{(.*)/} ? $1 : ''), at => time };
    $self->save_meta($meta);
    return $here;
}

# back where it came from, if that folder is still there (and really under the home), else
# the top level; a name already taken gets " (2)". Returns the path it went to.
sub restore ($self, $name) {
    my $e = $self->entry($name) or die "That is not in the trash.\n";
    my $home = $self->{home};
    my $to = '';
    if (length $e->{from} && -d "$home/" . _b($e->{from})) {
        my ($real, $rhome) = (Cwd::realpath("$home/" . _b($e->{from})), Cwd::realpath($home));
        $to = $e->{from} if defined $real && defined $rhome && index($real, "$rhome/") == 0;
    }
    my $dest = length $to ? "$home/" . _b($to) : $home;
    my $as = _unique($dest, $e->{orig});
    rename $self->dir . '/' . _b($name), "$dest/" . _b($as) or die "Cannot restore it: $!\n";
    my $meta = $self->meta;
    delete $meta->{$name};
    $self->save_meta($meta);
    return length $to ? "$to/$as" : $as;
}

# gone for good; returns (files, bytes) that went
sub destroy ($self, $name) {
    my $e = $self->entry($name) or die "That is not in the trash.\n";
    my ($files, $bytes) = $self->_remove($name);
    my $meta = $self->meta;
    delete $meta->{$name};
    $self->save_meta($meta);
    return ($files, $bytes);
}
sub _remove ($self, $name) {
    my $p = $self->dir . '/' . _b($name);
    my ($files, $bytes) = Hearth::Drive::Store::count_folder($p);
    if (-d $p && !-l $p) { remove_tree($p); die "Could not remove $name.\n" if -d $p }
    else { unlink $p or die "Cannot delete $name: $!\n" }
    return ($files, $bytes);
}
# everything, or (purge) what has been here longer than $days; dry_run => 1 only counts.
# Returns (items, files, bytes). Records of items that are no longer here go too.
sub empty ($self, %o) { return $self->_sweep(sub { 1 }, %o) }
sub purge ($self, $days, %o) { my $cut = time - $days * 86400; return $self->_sweep(sub ($e) { $e->{at} <= $cut }, %o) }
sub _sweep ($self, $pick, %o) {
    my ($items, $files, $bytes) = (0, 0, 0);
    my $list = $self->list;
    my %here = map { $_->{name} => 1 } @$list;
    my $meta = $self->meta;
    my $changed = grep { !$here{$_} && delete $meta->{$_} } keys %$meta;
    for my $e (grep { $pick->($_) } @$list) {
        my ($f, $b) = $o{dry_run} ? Hearth::Drive::Store::count_folder($self->dir . '/' . _b($e->{name})) : $self->_remove($e->{name});
        ($items, $files, $bytes) = ($items + 1, $files + $f, $bytes + $b);
        next if $o{dry_run};
        delete $meta->{ $e->{name} };
        $changed++;
    }
    $self->save_meta($meta) if $changed && !$o{dry_run} && -d $self->dir;
    return ($items, $files, $bytes);
}

1;
