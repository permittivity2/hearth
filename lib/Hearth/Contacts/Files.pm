package Hearth::Contacts::Files;
use v5.36;
use Fcntl qw(:flock O_WRONLY O_CREAT O_EXCL);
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
#   my $u = $f->uids($email);                  { uids => [ ... ], books => [ { slug, name } ] }: every card's UID of every address book, the trash's too
#   my $r = $f->write($email, $slug, [ [ $file, $bytes ], ... ]);    [ 'ok' | 'exists' | 'error: why' ] in the same order

sub new ($class, %o) {
    return bless { dir => $o{dir} // do { require Hearth::Calendar; Hearth::Calendar::collections_dir() }, user => $o{user} // 'radicale',
                   as_root => $o{as_root} // ($> == 0 ? 1 : 0) }, $class;
}
sub dir ($self) { return $self->{dir} }
sub user_dir ($self, $email) { my $e = lc $email; die "not an address: $email\n" unless $e =~ m{^[^/.][^/]*\@[^/.][^/]*$}; return "$self->{dir}/collection-root/$e" }
sub _slug_ok ($slug) { return defined $slug && length $slug && $slug !~ m{/} && $slug !~ /^\./ ? 1 : 0 }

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

# every address book of the account (by its .Radicale.props) and every UID in it: the UID line of each .vcf, read
# line by line (a card with a photo is not read past its UID when the UID comes first)
sub uids ($self, $email) {
    my $udir = $self->user_dir($email);
    return $self->as_owner(sub {
        my (%u, @books);
        opendir my $dh, $udir or return { uids => [], books => [] };
        for my $c (sort grep { !/^\./ && -d "$udir/$_" } readdir $dh) {
            my $props = do { open my $pf, '<', "$udir/$c/.Radicale.props" or next; local $/; my $t = <$pf>; eval { JSON::PP->new->decode($t) } } // next;
            next unless ($props->{tag} // '') eq 'VADDRESSBOOK';
            push @books, { slug => $c, name => $props->{'D:displayname'} // $c };
            opendir my $ih, "$udir/$c" or next;
            for my $f (grep { !/^\./ && /\.vcf$/i } readdir $ih) {
                open my $fh, '<:raw', "$udir/$c/$f" or next;
                my $prev;
                while (my $l = <$fh>) {
                    $l =~ s/\r?\n\z//;
                    if (defined $prev && $l =~ /^[ \t](.*)$/) { $prev .= $1; next }
                    if (defined $prev) { last }
                    if ($l =~ /^(?:[A-Za-z0-9-]+\.)?UID(?:;[^:]*)?:(.*)$/i) { $prev = $1; next }
                    last if $l =~ /^END:VCARD/i;
                }
                if (defined $prev) { $prev =~ s/\s+$//; utf8::decode($prev); $u{$prev} = 1 if length $prev }
            }
        }
        return { uids => [ sort keys %u ], books => \@books };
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

1;
