package Hearth::Drive::Crypt;
use v5.36;
use Fcntl qw(O_RDONLY O_WRONLY O_CREAT O_TRUNC SEEK_SET);
use IO::Handle ();
use Crypt::AuthEnc::GCM qw(gcm_encrypt_authenticate gcm_decrypt_verify);
use Crypt::KeyDerivation qw(hkdf);
use Crypt::PRNG qw(random_bytes);

# The drive's blobs encrypted at rest (docs/drive.md, "Encryption at rest"; the tracker item
# 2026-12-26_feature_drive-blob-encryption-at-rest, plan.md). Three keys, one stored on the disk of the node:
#   the realm key    /etc/hearth/secrets/drive.key: 32 random bytes written as 64 hex characters (a secret file is
#                    text: hearth export | import reads and writes it as such), 0640 root:hearth-drive
#   an account key   32 random bytes per account, kept in drive.keys (schema drive 008) wrapped by the realm key with
#                    AES-256-GCM, the account id as the associated data: a row moved to another account does not open
#   a blob key       HKDF-SHA256(account key, info = the blob's uuid), never stored
# A blob on the disk is a header and chunks:
#   HEADER  'HEARTHBLOB1' (11) . key_id (4, big-endian: drive.keys.key_id) . chunk size (4, 65536) . nonce prefix (4 random)
#   CHUNK   n x (up to 65536 bytes of plaintext -> as many bytes of ciphertext . a 16-byte tag)
# The nonce of chunk i is the prefix . i (8 bytes, big-endian); its associated data is the header . i, so a chunk cannot be
# moved, swapped or taken from another blob unnoticed. The plaintext's size is the row's (drive.items.size); the blob is
# HEADER_LEN + size + TAG x ceil(size / 65536) bytes, which is how a blob is told from a plain one: the magic AND that size
# (a plain file that happens to begin with the magic is the row's size exactly, never the other). A short or dropped last
# chunk changes the size, so the arithmetic catches a truncation the tags alone would not.
# Everything here is pure: keys and paths in, bytes out; Hearth::Drive::Store decides which key and where.

use constant { MAGIC => 'HEARTHBLOB1', HEADER_LEN => 23, CHUNK => 65536, TAG => 16, KEY_LEN => 32, NONCE_LEN => 12 };

sub random_key () { return random_bytes(KEY_LEN) }
# the realm key as its file holds it (64 hex characters) and back
sub key_to_text ($key) { return unpack 'H*', $key }
sub key_from_text ($text) {
    my $t = ($text // '') =~ s/\s+//gr;
    die "the drive key is not 64 hexadecimal characters\n" unless $t =~ /^[0-9a-fA-F]{64}$/;
    return pack 'H*', $t;
}

# ---- the account keys, wrapped by the realm key -----------------------------------------------------------------------
sub wrap ($suite_key, $account_id, $account_key) {
    my $nonce = random_bytes(NONCE_LEN);
    my ($ct, $tag) = gcm_encrypt_authenticate('AES', $suite_key, $nonce, "hearth-drive-account:$account_id", $account_key);
    return $nonce . $ct . $tag;
}
# the account key, or a death that says the realm key is not the one it was wrapped with (or the row was altered)
sub unwrap ($suite_key, $account_id, $wrapped) {
    die "the key of account $account_id is damaged\n" unless defined $wrapped && length($wrapped) == NONCE_LEN + KEY_LEN + TAG;
    my ($nonce, $ct, $tag) = (substr($wrapped, 0, NONCE_LEN), substr($wrapped, NONCE_LEN, KEY_LEN), substr($wrapped, NONCE_LEN + KEY_LEN));
    my $k = gcm_decrypt_verify('AES', $suite_key, $nonce, "hearth-drive-account:$account_id", $ct, $tag);
    die "the key of account $account_id does not open with this realm's drive key (the wrong drive.key, or the row was altered)\n" unless defined $k;
    return $k;
}
sub blob_key ($account_key, $uuid) { return hkdf($account_key, '', 'SHA256', KEY_LEN, $uuid) }

# ---- the header and the arithmetic ------------------------------------------------------------------------------------------
sub header ($key_id, $prefix = random_bytes(4)) { return MAGIC . pack('N N', $key_id, CHUNK) . $prefix }
# { key_id, chunk, prefix, raw } from the first HEADER_LEN bytes, or undef when they are not a header
sub parse_header ($bytes) {
    return undef unless defined $bytes && length($bytes) >= HEADER_LEN && substr($bytes, 0, length MAGIC) eq MAGIC;
    my ($key_id, $chunk) = unpack 'N N', substr($bytes, length(MAGIC), 8);
    return undef unless $chunk == CHUNK;
    return { key_id => $key_id, chunk => $chunk, prefix => substr($bytes, 19, 4), raw => substr($bytes, 0, HEADER_LEN) };
}
sub chunks_of ($plain) { return int(($plain + CHUNK - 1) / CHUNK) }
sub stored_size ($plain) { return HEADER_LEN + $plain + TAG * chunks_of($plain) }
# the plaintext size an encrypted blob of $stored bytes holds, or undef when no plaintext gives that size
sub plain_size ($stored) {
    return undef if $stored < HEADER_LEN;
    my $body = $stored - HEADER_LEN;
    my $n = int(($body + CHUNK + TAG - 1) / (CHUNK + TAG));
    my $plain = $body - TAG * $n;
    return ($plain >= 0 && stored_size($plain) == $stored) ? $plain : undef;
}
sub _nonce ($h, $i) { return $h->{prefix} . pack('Q>', $i) }
sub _ad ($h, $i) { return $h->{raw} . pack('Q>', $i) }

# the first bytes of a file: the header when it is one, else undef (a plain file, a short one, no file)
sub read_header ($path) {
    sysopen(my $fh, $path, O_RDONLY) or return undef;
    my $n = sysread $fh, my $buf, HEADER_LEN;
    close $fh;
    return $n && $n == HEADER_LEN ? parse_header($buf) : undef;
}
# is the file at $path an encrypted blob? with $plain (the row's size) the size must add up too (see the top)
sub is_encrypted ($path, $plain = undef) {
    my $h = read_header($path) or return 0;
    return 1 unless defined $plain;
    my $s = -s $path // return 0;
    return $s == stored_size($plain) ? 1 : 0;
}

# ---- reading ------------------------------------------------------------------------------------------------------------------
# Hearth::Drive::Crypt::Reader->new(path => ..., key => <blob key>, name => <the blob's uuid, for errors>, size => <the row's>)
# Hearth::Drive::Crypt::PlainReader->new(path => ..., name => ...)
# Both: size, encrypted, read($len) (up to $len bytes from where it stands; '' at the end), seek_to($offset), close.
package Hearth::Drive::Crypt::Reader {
    use v5.36;
    use Fcntl qw(O_RDONLY SEEK_SET);
    sub new ($class, %o) {
        my $name = $o{name} // 'a file';
        sysopen(my $fh, $o{path}, O_RDONLY) or die "the file $name cannot be read: $!\n";
        my $n = sysread $fh, my $hb, Hearth::Drive::Crypt::HEADER_LEN;
        my $h = ($n // 0) == Hearth::Drive::Crypt::HEADER_LEN ? Hearth::Drive::Crypt::parse_header($hb) : undef;
        die "the file $name is not an encrypted blob\n" unless $h;
        my $stored = -s $fh;
        my $plain = Hearth::Drive::Crypt::plain_size($stored);
        die "the file $name is cut short or damaged: $stored bytes on the disk add up to no plaintext\n" unless defined $plain;
        die "the file $name is cut short or damaged: it holds $plain bytes, the drive says $o{size}\n" if defined $o{size} && $o{size} != $plain;
        return bless { fh => $fh, h => $h, key => $o{key}, name => $name, size => $plain, pos => 0, ci => -1, cbuf => '' }, $class;
    }
    sub size ($self) { $self->{size} }
    sub encrypted ($self) { 1 }
    sub key_id ($self) { $self->{h}{key_id} }
    sub tell ($self) { $self->{pos} }
    sub seek_to ($self, $off) { $off = 0 if $off < 0; $off = $self->{size} if $off > $self->{size}; $self->{pos} = $off; return 1 }
    # chunk $i decrypted (the one asked last is kept: a range that starts and ends inside one chunk decrypts it once)
    sub _chunk ($self, $i) {
        return $self->{cbuf} if $self->{ci} == $i;
        my $C = Hearth::Drive::Crypt::CHUNK;
        my $len = $i < Hearth::Drive::Crypt::chunks_of($self->{size}) - 1 ? $C : $self->{size} - $i * $C;
        my $at = Hearth::Drive::Crypt::HEADER_LEN + $i * ($C + Hearth::Drive::Crypt::TAG);
        sysseek($self->{fh}, $at, SEEK_SET) or die "the file $self->{name} cannot be read: $!\n";
        my $want = $len + Hearth::Drive::Crypt::TAG;
        my $buf = '';
        while (length $buf < $want) {
            my $n = sysread $self->{fh}, $buf, $want - length $buf, length $buf;
            die "the file $self->{name} cannot be read: $!\n" unless defined $n;
            die "the file $self->{name} is cut short at chunk $i\n" unless $n;
        }
        my ($ct, $tag) = (substr($buf, 0, $len), substr($buf, $len));     # plain scalars: the XS reads a substr() argument wrongly
        my $pt = Crypt::AuthEnc::GCM::gcm_decrypt_verify('AES', $self->{key}, Hearth::Drive::Crypt::_nonce($self->{h}, $i), Hearth::Drive::Crypt::_ad($self->{h}, $i), $ct, $tag);
        die "the file $self->{name} cannot be read: chunk $i fails its check (damaged, or not this realm's key)\n" unless defined $pt;
        @$self{qw(ci cbuf)} = ($i, $pt);
        return $pt;
    }
    sub read ($self, $len) {
        my $out = '';
        my $C = Hearth::Drive::Crypt::CHUNK;
        while ($len > 0 && $self->{pos} < $self->{size}) {
            my $i = int($self->{pos} / $C);
            my $pt = $self->_chunk($i);
            my $from = $self->{pos} - $i * $C;
            my $take = length($pt) - $from;
            $take = $len if $take > $len;
            $out .= substr($pt, $from, $take);
            $self->{pos} += $take; $len -= $take;
        }
        return $out;
    }
    sub close ($self) { CORE::close $self->{fh} if $self->{fh}; delete $self->{fh}; return 1 }
}
package Hearth::Drive::Crypt::PlainReader {
    use v5.36;
    use Fcntl qw(O_RDONLY SEEK_SET);
    sub new ($class, %o) {
        my $name = $o{name} // 'a file';
        sysopen(my $fh, $o{path}, O_RDONLY) or die "the file $name cannot be read: $!\n";
        return bless { fh => $fh, name => $name, size => (-s $fh) // 0, pos => 0, path => $o{path} }, $class;
    }
    sub size ($self) { $self->{size} }
    sub encrypted ($self) { 0 }
    sub path ($self) { $self->{path} }
    sub tell ($self) { $self->{pos} }
    sub seek_to ($self, $off) { $off = 0 if $off < 0; $off = $self->{size} if $off > $self->{size}; $self->{pos} = $off; sysseek($self->{fh}, $off, SEEK_SET); return 1 }
    sub read ($self, $len) {
        my $out = '';
        while ($len > 0) {
            my $n = sysread $self->{fh}, $out, $len, length $out;
            die "the file $self->{name} cannot be read: $!\n" unless defined $n;
            last unless $n;
            $len -= $n; $self->{pos} += $n;
        }
        return $out;
    }
    sub close ($self) { CORE::close $self->{fh} if $self->{fh}; delete $self->{fh}; return 1 }
}

# ---- writing ------------------------------------------------------------------------------------------------------------------
# Hearth::Drive::Crypt::Writer->new(path => <tmp>, key => <blob key>, key_id => n): the header at once, a chunk out as soon as
# 65536 bytes are in. PlainWriter the same without the cipher. Both: write($bytes), size (the plaintext so far), close (the
# last chunk, an fsync with sync => 1; returns the plaintext size), path. The file is made 0600: the caller sets the mode at
# the commit.
package Hearth::Drive::Crypt::Writer {
    use v5.36;
    use Fcntl qw(O_WRONLY O_CREAT O_TRUNC);
    sub new ($class, %o) {
        sysopen(my $fh, $o{path}, O_WRONLY | O_CREAT | O_TRUNC, 0600) or die "cannot write $o{path}: $!\n";
        binmode $fh;
        my $hb = Hearth::Drive::Crypt::header($o{key_id});
        my $self = bless { fh => $fh, path => $o{path}, key => $o{key}, h => Hearth::Drive::Crypt::parse_header($hb), i => 0, buf => '', size => 0, sync => $o{sync} ? 1 : 0 }, $class;
        $self->_out($hb);
        return $self;
    }
    sub encrypted ($self) { 1 }
    sub path ($self) { $self->{path} }
    sub size ($self) { $self->{size} }
    sub _out ($self, $bytes) {
        my $off = 0;
        while ($off < length $bytes) {
            my $n = syswrite $self->{fh}, $bytes, length($bytes) - $off, $off;
            die "cannot write $self->{path}: $!\n" unless defined $n;
            $off += $n;
        }
        return 1;
    }
    sub _seal ($self, $pt) {
        my ($ct, $tag) = Crypt::AuthEnc::GCM::gcm_encrypt_authenticate('AES', $self->{key}, Hearth::Drive::Crypt::_nonce($self->{h}, $self->{i}), Hearth::Drive::Crypt::_ad($self->{h}, $self->{i}), $pt);
        $self->{i}++;
        return $self->_out($ct . $tag);
    }
    sub write ($self, $bytes) {
        die "the write to $self->{path} is closed\n" if $self->{closed};
        $self->{size} += length $bytes;
        $self->{buf} .= $bytes;
        my $C = Hearth::Drive::Crypt::CHUNK;
        if (length $self->{buf} >= $C) {
            my $whole = length($self->{buf}) - length($self->{buf}) % $C;
            $self->_seal(substr($self->{buf}, $_, $C)) for map { $_ * $C } 0 .. $whole / $C - 1;
            substr($self->{buf}, 0, $whole, '');
        }
        return 1;
    }
    sub close ($self) {
        return $self->{size} if $self->{closed};
        $self->_seal($self->{buf}) if length $self->{buf};
        $self->{buf} = '';
        IO::Handle::sync($self->{fh}) if $self->{sync};
        CORE::close $self->{fh} or die "cannot write $self->{path}: $!\n";
        $self->{closed} = 1;
        return $self->{size};
    }
    sub abort ($self) { CORE::close $self->{fh} unless $self->{closed}; $self->{closed} = 1; unlink $self->{path}; return 1 }
}
package Hearth::Drive::Crypt::PlainWriter {
    use v5.36;
    use Fcntl qw(O_WRONLY O_CREAT O_TRUNC);
    sub new ($class, %o) {
        sysopen(my $fh, $o{path}, O_WRONLY | O_CREAT | O_TRUNC, 0600) or die "cannot write $o{path}: $!\n";
        binmode $fh;
        return bless { fh => $fh, path => $o{path}, size => 0, sync => $o{sync} ? 1 : 0 }, $class;
    }
    sub encrypted ($self) { 0 }
    sub path ($self) { $self->{path} }
    sub size ($self) { $self->{size} }
    sub write ($self, $bytes) {
        die "the write to $self->{path} is closed\n" if $self->{closed};
        my $off = 0;
        while ($off < length $bytes) { my $n = syswrite $self->{fh}, $bytes, length($bytes) - $off, $off; die "cannot write $self->{path}: $!\n" unless defined $n; $off += $n }
        $self->{size} += length $bytes;
        return 1;
    }
    sub close ($self) {
        return $self->{size} if $self->{closed};
        IO::Handle::sync($self->{fh}) if $self->{sync};
        CORE::close $self->{fh} or die "cannot write $self->{path}: $!\n";
        $self->{closed} = 1;
        return $self->{size};
    }
    sub abort ($self) { CORE::close $self->{fh} unless $self->{closed}; $self->{closed} = 1; unlink $self->{path}; return 1 }
}

# everything a reader has from where it stands, into a writer, in pieces of $piece bytes (the migration, a copy, the index's temp file)
sub pump ($reader, $writer, $piece = 4 * CHUNK) {
    while (1) { my $b = $reader->read($piece); last unless length $b; $writer->write($b) }
    return $writer->size;
}

1;
