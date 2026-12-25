package Hearth::Drive::Zip;
use v5.36;
use IO::Compress::Zip qw(:constants);
use Fcntl qw(O_RDONLY);

# A zip of files and folders out of an account's folder, made in pieces so the daemon
# streams it to the browser as it goes: no archive on disk, no file slurped, memory flat
# whatever the selection adds up to. IO::Compress::Zip (part of Perl itself: nothing to
# install) writes into a buffer that is handed out and emptied after every step; Stream => 1
# puts each entry's sizes and CRC after its data, so nothing already sent ever needs changing.
#
#   my $z = Hearth::Drive::Zip->new(items => [ { path => '<bytes on disk>', name => '<entry name>' }, ... ],
#                                   stored => sub ($name) { ... });    # true: keep this file as it is (compressed already)
#   my ($files, $bytes) = $z->plan;          # what will go in: folders walked, the total (the size guard reads it)
#   while (defined(my $piece = $z->next_chunk)) { send $piece }
#
# Names are bytes as the disk has them (UTF-8 as the uploads wrote them); an entry whose name
# is valid UTF-8 is flagged so (EFS), so "Café/menü.txt" unpacks as written. A folder's entries
# are its name and everything under it, in the listing's order; dot entries (the page's trash
# among them) and symlinks are left out, as the page leaves them out.
#
# A converted account (docs/drive.md, "The layout on disk") has no folders on the disk to walk: the caller plans the
# entries itself from the rows and hands them over as
#   Hearth::Drive::Zip->new(entries => [ { path => '<blob>', name => 'a.txt', size => 3, mtime => ... }, { name => 'Sub/', dir => 1, mtime => ... } ])
# -- in order, a folder before what is under it, names in UTF-8 bytes; plan() then only sums them.

sub new ($class, %o) { return bless { items => $o{items} // [], given => $o{entries}, stored => $o{stored} // sub { 0 }, chunk => $o{chunk} // 262144, buf => '' }, $class }

# the entries in order -- a folder, then what is under it -- and the totals: (files, bytes)
sub plan ($self) {
    return @{ $self->{totals} } if $self->{totals};
    my @entries;
    my ($files, $bytes) = (0, 0);
    if (my $given = $self->{given}) {
        for my $e (@$given) { push @entries, { %$e }; next if $e->{dir}; $files++; $bytes += $e->{size} // (-s $e->{path} // 0) }
        $self->{entries} = \@entries;
        $self->{totals} = [ $files, $bytes ];
        $self->{zip64} = ($bytes > 0xFFFF_FFFF || @entries > 0xFFFF) ? 1 : 0;
        return ($files, $bytes);
    }
    my $walk;
    $walk = sub ($path, $name) {
        my @st = lstat $path or return;
        return if -l _;
        if (-f _) { push @entries, { path => $path, name => $name, mtime => $st[9] }; $files++; $bytes += $st[7]; return }
        return unless -d _;
        push @entries, { path => $path, name => "$name/", dir => 1, mtime => $st[9] };    # the folder itself, so an empty one survives
        opendir my $dh, $path or return;
        my @under = sort { lc $a cmp lc $b || $a cmp $b } grep { !/^\./ } readdir $dh;
        closedir $dh;
        $walk->("$path/$_", "$name/$_") for @under;
    };
    $walk->($_->{path}, $_->{name}) for @{ $self->{items} };
    $self->{entries} = \@entries;
    $self->{totals} = [ $files, $bytes ];
    # the classic format stops at 4 GB and 65535 entries; beyond that every entry is written the Zip64 way
    $self->{zip64} = ($bytes > 0xFFFF_FFFF || @entries > 0xFFFF) ? 1 : 0;
    return ($files, $bytes);
}

# the next piece of the archive (never empty), or undef once it is all out
sub next_chunk ($self) {
    $self->plan unless $self->{totals};
    my $buf = \$self->{buf};
    until (length $$buf) {
        return undef if $self->{done};
        if (my $fh = $self->{fh}) {                                          # the file under way: one read of it
            my $n = sysread $fh, my $data, $self->{chunk};
            if ($n) { $self->{zip}->print($data) }
            else { close $fh; delete $self->{fh} }                           # at its end (a read error cuts the entry short; the sizes written after it say so)
            next;
        }
        my $e = shift @{ $self->{entries} };
        if (!$e) {                                                           # the central directory and the end record
            $self->{zip}->close if $self->{zip};
            $self->{done} = 1;
            next;
        }
        my %entry = (Name => $e->{name}, Time => $e->{mtime}, Stream => 1, Zip64 => $self->{zip64}, Efs => (utf8::decode(my $copy = $e->{name}) ? 1 : 0),
                     Method => ($e->{dir} || $self->{stored}->($e->{name}) ? ZIP_CM_STORE : ZIP_CM_DEFLATE));
        if ($self->{zip}) { $self->{zip}->newStream(%entry) or die "zip: $IO::Compress::Zip::ZipError\n" }
        else { $self->{zip} = IO::Compress::Zip->new($buf, %entry) or die "zip: $IO::Compress::Zip::ZipError\n" }
        next if $e->{dir};
        sysopen(my $fh, $e->{path}, O_RDONLY) or next;                       # gone since the plan: an empty entry stands for it
        $self->{fh} = $fh;
    }
    my $out = $$buf;
    $$buf = '';
    return $out;
}

1;
