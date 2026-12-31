package Hearth::Contacts::Files;
use v5.36;
use Fcntl qw(:flock O_WRONLY O_CREAT O_EXCL O_APPEND);
use JSON::PP ();
use POSIX ();
use Hearth::Util qw(errmsg);

# The import's fast way in (docs/contacts.md "Importing"): cards written straight into an address book's directory of
# Radicale's store, as `hearth calendar import` writes a calendar's -- one file per card, named as the page names one
# (Hearth::Contacts::Book::card_file), never over a file that is there, under Radicale's own storage lock
# (<collections>/.Radicale.lock, the flock Radicale takes for every write), so Radicale and a phone see the cards as if
# they had been PUT; Radicale's caches notice new files by themselves. A PUT costs Radicale a read of every card of the
# collection (it looks for a clash of UIDs), so thousands of PUTs into a big book take minutes; files take seconds.
#
# The work is done as Radicale's user: the store may be a share bind-mounted into the container whose server squashes
# root (docs/redundancy.md), and the files must be radicale's anyway. Root (the requests worker) forks a child that
# drops to radicale for the work and answers over a pipe; a process that is not root (a test) does it itself.
#
#   my $f = Hearth::Contacts::Files->new(dir => $collections, user => 'radicale');
#   $f->usable($email)                         1 when the account's directory is there (the address book is made over CardDAV first)
#   my $u = $f->uids($email);                  { uids => [ ... ], hashes => [ ... ], books => [ { slug, name } ] }: every card's UID of every
#                                              address book, the trash's too -- every file Radicale would list, whatever its name (a client may
#                                              PUT a card at an href without .vcf) -- and, for the cards Hearth's import named (hearth-...), the
#                                              derived UID their content gets today (Hearth::Contacts::Import::content_uid)
#   my $r = $f->write($email, $slug, [ [ $file, $bytes ], ... ]);    [ 'ok' | 'exists' | 'error: why' ] in the same order
#   my $h = $f->hide($email, $slug, [ $file, ... ]);               each renamed to .hearth-broken-<file> (Radicale ignores it); { file => its bytes }
#   my $l = $f->listing($email, $slug);                            { files => [ every file Radicale would list ], broken => [ the hidden .hearth-broken-* ] }
#   $f->sweep($email, max_age => 3600)                             temporary files an import left behind (.hearth-import-<pid>-<n>) older than that, and
#                                                                  manifests older than a day, removed from every book; how many
#   $f->sweep_all(max_age => 3600)                                 the same over every account (the minute's housekeeping), in one pass
#   $f->manifest_add($email, $slug, $id, \@files); ->manifest_read(...) -> [ files ]; ->manifest_remove(...)
#                                                                  the files an import wrote across its batches, in .hearth-import-<id>.list of the book

use constant TEMP_AGE     => 3600;      # a .hearth-import-<pid>-<n> older than this is a leftover (a write takes milliseconds)
use constant MANIFEST_AGE => 86400;     # a manifest older than this: its import is long over or given up on

sub new ($class, %o) {
    return bless { dir => $o{dir} // do { require Hearth::Calendar; Hearth::Calendar::collections_dir() }, user => $o{user} // 'radicale',
                   as_root => $o{as_root} // ($> == 0 ? 1 : 0) }, $class;
}
sub dir ($self) { return $self->{dir} }
sub user_dir ($self, $email) { my $e = lc $email; die "not an address: $email\n" unless $e =~ m{^[^/.][^/]*\@[^/.][^/]*$}; return "$self->{dir}/collection-root/$e" }
sub _slug_ok ($slug) { return defined $slug && length $slug && $slug !~ m{/} && $slug !~ /^\./ ? 1 : 0 }
sub _id_ok ($id) { return defined $id && $id =~ /^\d{1,18}$/ ? 1 : 0 }

# run $code as the store's owner: a child that drops to it when this process is root, else here; the answer travels as JSON
sub as_owner ($self, $code) {
    return $code->() unless $self->{as_root};
    my @pw = getpwnam($self->{user}) or die "no user $self->{user} here (is the calendar feature enabled?)\n";
    pipe(my $r, my $w) or die "pipe: $!\n";
    my $pid = fork // die "fork: $!\n";
    if (!$pid) {
        close $r;
        my $out = eval {
            POSIX::setgid($pw[3]) or die "setgid $pw[3]: $!\n";
            $) = "$pw[3] $pw[3]";
            POSIX::setuid($pw[2]) or die "setuid $pw[2]: $!\n";
            die "could not become $self->{user}\n" unless $> == $pw[2] && $< == $pw[2];
            umask 027;                                  # as Radicale's unit makes its files
            { ok => $code->() };
        } // { error => errmsg($@) };
        print {$w} JSON::PP->new->utf8->encode($out);
        close $w;
        POSIX::_exit(0);
    }
    close $w;
    my $json = do { local $/; <$r> };
    close $r;
    waitpid $pid, 0;
    my $ans = eval { JSON::PP->new->utf8->decode($json // '') } or die "the writer as $self->{user} gave no answer\n";
    die "$ans->{error}\n" if defined $ans->{error};
    return $ans->{ok};
}

sub usable ($self, $email) {
    my $udir = $self->user_dir($email);
    return eval { $self->as_owner(sub { (-d $udir && -w $udir) ? 1 : 0 }) } ? 1 : 0;
}

# the address books of an account's directory: [ [ slug, name ], ... ] by their .Radicale.props (the trash among them)
sub _books ($udir) {
    opendir my $dh, $udir or return ();
    my @b;
    for my $c (sort grep { !/^\./ && -d "$udir/$_" } readdir $dh) {
        my $props = do { open my $pf, '<', "$udir/$c/.Radicale.props" or next; local $/; my $t = <$pf>; eval { JSON::PP->new->decode($t) } } // next;
        next unless ($props->{tag} // '') eq 'VADDRESSBOOK';
        push @b, [ $c, $props->{'D:displayname'} // $c ];
    }
    return @b;
}
# the files of a book Radicale would list: every regular file whose name does not start with a dot (Radicale's _list skips
# those and nothing else; a client may PUT a card under any safe name, .vcf or not)
sub _card_files ($cdir) { opendir my $ih, $cdir or return (); return sort grep { !/^\./ && -f "$cdir/$_" } readdir $ih }

# every address book of the account and every UID in it: the UID line of each file, read line by line (a card with a photo
# is not read past its UID when the UID comes first); a card Hearth's import named is read whole for the UID its content
# gets today (a 0.138 import's cards are found by that when their export comes again with a new REV)
sub uids ($self, $email) {
    my $udir = $self->user_dir($email);
    return $self->as_owner(sub {
        my (%u, %h, @books);
        for my $b (_books($udir)) {
            my ($c, $name) = @$b;
            push @books, { slug => $c, name => $name };
            for my $f (_card_files("$udir/$c")) {
                open my $fh, '<:raw', "$udir/$c/$f" or next;
                my ($prev, $uid);
                while (my $l = <$fh>) {
                    $l =~ s/\r?\n\z//;
                    if (defined $prev && $l =~ /^[ \t](.*)$/) { $prev .= $1; next }
                    if (defined $prev) { $uid = $prev; undef $prev; last unless $uid =~ /^\s*hearth-/ }
                    if ($l =~ /^(?:[A-Za-z0-9-]+\.)?UID(?:;[^:]*)?:(.*)$/i) { $prev = $1; next }
                    last if $l =~ /^END:VCARD/i;
                }
                $uid //= $prev;
                next unless defined $uid;
                $uid =~ s/\s+$//; $uid =~ s/^\s+//; utf8::decode($uid);
                next unless length $uid;
                $u{$uid} = 1;
                if ($uid =~ /^hearth-/) {
                    seek $fh, 0, 0;
                    my $raw = do { local $/; <$fh> };
                    require Hearth::Contacts::Import;
                    my $card = eval { Hearth::Contacts::VCard->parse(Hearth::Contacts::Import::decode_text($raw)) };
                    $h{ Hearth::Contacts::Import::content_uid($card) } = 1 if $card;
                }
            }
        }
        return { uids => [ sort keys %u ], hashes => [ sort keys %h ], books => \@books };
    });
}

# the files into the book's directory: each written beside under a hidden name and renamed into place, never over a
# file that is there ('exists'); the storage lock held for the batch, as Radicale holds it for one PUT
sub write ($self, $email, $slug, $items) {
    die "not an address book: $slug\n" unless _slug_ok($slug);
    my $cdir = $self->user_dir($email) . "/$slug";
    my $lockf = "$self->{dir}/.Radicale.lock";
    my @files = map { $_->[0] } @$items;
    for (@files) { die "not a card's file name: $_\n" unless _slug_ok($_) && /\.vcf$/ }
    return $self->as_owner(sub {
        die "the address book's directory is not there: $cdir\n" unless -d $cdir;
        open my $lock, '>>', $lockf or die "cannot open $lockf: $!\n";
        flock($lock, LOCK_EX) or die "cannot lock $lockf: $!\n";
        my @r;
        for my $it (@$items) {
            my ($file, $bytes) = @$it;
            my $path = "$cdir/$file";
            if (-e $path) { push @r, 'exists'; next }
            my $tmp = "$cdir/.hearth-import-$$-" . int(rand 1e9);
            my $ok = eval {
                sysopen(my $fh, $tmp, O_WRONLY | O_CREAT | O_EXCL, 0640) or die "cannot write $file: $!\n";
                print {$fh} $bytes or die "cannot write $file: $!\n";
                close $fh or die "cannot write $file: $!\n";
                # link: never over a file that appeared meanwhile; a filesystem without hard links: rename (the lock is held, -e said no)
                if (link($tmp, $path)) { unlink $tmp }
                elsif (-e $path) { die "exists\n" }
                else { rename($tmp, $path) or die "cannot place $file: $!\n" }
                1;
            };
            my $e = $@;
            unlink $tmp if -e $tmp;
            push @r, $ok ? 'ok' : $e eq "exists\n" ? 'exists' : 'error: ' . errmsg($e);
        }
        close $lock;
        return \@r;
    });
}

# cards Radicale will not read, out of its sight: each file renamed to .hearth-broken-<file> under the lock (a name that
# starts with a dot is nothing to Radicale, so the card is gone from every listing it never had it in, and its UID is free
# for a corrected card); the bytes of each, for the download of the failed cards. A file that is not there is passed over.
sub hide ($self, $email, $slug, $files) {
    die "not an address book: $slug\n" unless _slug_ok($slug);
    my $cdir = $self->user_dir($email) . "/$slug";
    for (@$files) { die "not a card's file name: $_\n" unless _slug_ok($_) }
    my $lockf = "$self->{dir}/.Radicale.lock";
    return $self->as_owner(sub {
        open my $lock, '>>', $lockf or die "cannot open $lockf: $!\n";
        flock($lock, LOCK_EX) or die "cannot lock $lockf: $!\n";
        my %out;
        for my $f (@$files) {
            my $path = "$cdir/$f";
            next unless -f $path;
            my $raw = do { open my $fh, '<:raw', $path or next; local $/; <$fh> } // '';
            my $to = "$cdir/.hearth-broken-$f";
            unlink $to if -e $to;
            rename($path, $to) or die "cannot hide $f: $!\n";
            $out{$f} = $raw;
        }
        close $lock;
        return \%out;
    });
}
# what is in a book's directory: the files Radicale would list, and the hidden broken ones (hearth contacts verify)
sub listing ($self, $email, $slug) {
    die "not an address book: $slug\n" unless _slug_ok($slug);
    my $cdir = $self->user_dir($email) . "/$slug";
    return $self->as_owner(sub {
        opendir my $dh, $cdir or return { files => [], broken => [] };
        my @all = readdir $dh;
        return { files => [ sort grep { !/^\./ && -f "$cdir/$_" } @all ], broken => [ sort grep { /^\.hearth-broken-(.+)$/ && -f "$cdir/$_" } @all ] };
    });
}

# the leftovers of imports that stopped between a write and its link (.hearth-import-<pid>-<n>: a kill at the wrong
# moment) older than max_age seconds, and manifests older than a day, out of every book of the account; how many went
sub sweep ($self, $email, %o) {
    my $udir = $self->user_dir($email);
    return $self->as_owner(sub { return _sweep_dir($udir, %o) });
}
# the same over every account of the store, in one pass as the store's owner (the minute's housekeeping: root may not read an
# NFS store that squashes it, so the store is never listed as root)
sub sweep_all ($self, %o) {
    my $root = "$self->{dir}/collection-root";
    return $self->as_owner(sub {
        opendir my $dh, $root or return 0;
        my $n = 0;
        $n += _sweep_dir("$root/$_", %o) for grep { !/^\./ && -d "$root/$_" } readdir $dh;
        return $n;
    });
}
sub _sweep_dir ($udir, %o) {
    my ($temp_age, $man_age) = ($o{max_age} // TEMP_AGE, $o{manifest_age} // MANIFEST_AGE);
    my $n = 0;
    my $now = time;
    for my $b (_books($udir)) {
        my $cdir = "$udir/$b->[0]";
        opendir my $dh, $cdir or next;
        for my $f (grep { /^\.hearth-import-/ } readdir $dh) {
            my @st = lstat "$cdir/$f" or next;
            next unless -f _;
            my $age = $now - $st[9];
            next unless $f =~ /\.list$/ ? $age > $man_age : $age > $temp_age;
            $n++ if unlink "$cdir/$f";
        }
    }
    return $n;
}

# the manifest of an import: the files it wrote, one per line, appended batch by batch (hidden to Radicale by its name)
sub _manifest ($self, $email, $slug, $id) {
    die "not an address book: $slug\n" unless _slug_ok($slug);
    die "not an import id: " . ($id // 'none') . "\n" unless _id_ok($id);
    return $self->user_dir($email) . "/$slug/.hearth-import-$id.list";
}
sub manifest_add ($self, $email, $slug, $id, $files) {
    my $path = $self->_manifest($email, $slug, $id);
    for (@$files) { die "not a card's file name: $_\n" unless _slug_ok($_) }
    return 1 unless @$files;
    return $self->as_owner(sub {
        sysopen(my $fh, $path, O_WRONLY | O_CREAT | O_APPEND, 0640) or die "cannot write the import's list: $!\n";
        print {$fh} map { "$_\n" } @$files;
        close $fh or die "cannot write the import's list: $!\n";
        return 1;
    });
}
sub manifest_read ($self, $email, $slug, $id) {
    my $path = $self->_manifest($email, $slug, $id);
    return $self->as_owner(sub {
        open my $fh, '<:raw', $path or return [];
        my %seen;
        my @f = grep { length && _slug_ok($_) && !$seen{$_}++ } map { s/\r?\n\z//r } <$fh>;
        return \@f;
    });
}
sub manifest_remove ($self, $email, $slug, $id) {
    my $path = $self->_manifest($email, $slug, $id);
    return $self->as_owner(sub { unlink $path; 1 });
}

1;
