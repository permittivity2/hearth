package Hearth::Drive::Zip;
use v5.36;
use IO::Compress::Zip qw(:constants);
use Fcntl qw(O_RDONLY);

# A zip of files and folders out of an account's drive, made in pieces so the daemon
# streams it to the browser as it goes: no archive on disk, no file slurped, memory flat
# whatever the selection adds up to. IO::Compress::Zip (part of Perl itself: nothing to
# install) writes into a buffer that is handed out and emptied after every step; Stream => 1
# puts each entry's sizes and CRC after its data, so nothing already sent ever needs changing.
#
# The caller plans the entries from the rows (Hearth::Drive::Store: the names are in the database, the bytes are
# blobs) and hands them over in order, a folder before what is under it, names in UTF-8 bytes:
#   my $z = Hearth::Drive::Zip->new(entries => [ { path => '<blob>', name => 'a.txt', size => 3, mtime => ..., open => sub { <reader> } }, { name => 'Sub/', dir => 1, mtime => ... } ],
#                                   stored => sub ($name) { ... });    # true: keep this file as it is (compressed already)
#   my ($files, $bytes) = $z->plan;          # what will go in and the total (the size guard reads it)
#   while (defined(my $piece = $z->next_chunk)) { send $piece }
# An entry whose name is valid UTF-8 is flagged so (EFS), so "Café/menü.txt" unpacks as written. An entry with `open` is read
# through what it returns (Hearth::Drive::Store::open_blob: a plain or a decrypting reader, read($len) and close); a reader that
# fails part way dies out of next_chunk (the caller cuts the download off: a quietly short file in a zip is worse).

sub new ($class, %o) { return bless { given => $o{entries} // [], stored => $o{stored} // sub { 0 }, chunk => $o{chunk} // 262144, buf => '' }, $class }

# the entries in order and the totals: (files, bytes)
sub plan ($self) {
    return @{ $self->{totals} } if $self->{totals};
    my @entries;
    my ($files, $bytes) = (0, 0);
    for my $e (@{ $self->{given} }) { push @entries, { %$e }; next if $e->{dir}; $files++; $bytes += $e->{size} // (-s $e->{path} // 0) }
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
        if (my $rd = $self->{reader}) {                                      # the file under way, through its reader
            my $data = $rd->read($self->{chunk});
            if (length $data) { $self->{zip}->print($data) }
            else { $rd->close; delete $self->{reader} }
            next;
        }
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
        if ($e->{open}) { $self->{reader} = $e->{open}->() if defined $e->{path} && -f $e->{path}; next }   # (a blob that will not open dies here)
        sysopen(my $fh, $e->{path}, O_RDONLY) or next;                       # gone since the plan: an empty entry stands for it
        $self->{fh} = $fh;
    }
    my $out = $$buf;
    $$buf = '';
    return $out;
}

1;
