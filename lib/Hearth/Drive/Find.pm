package Hearth::Drive::Find;
use v5.36;
use Encode ();
use Hearth::Drive::Extract ();

# The name search over one account's drive folder -- the one walk, owned by the drive:
# the drive daemon answers it at GET /api/find (Hearth::Drive::App) as the signed-in
# person, because only the daemon's own user (the owner of the folder) can always read
# it -- on a shared (NFS, manage-gids) root a storage server ignores a client's
# supplementary groups. The search page asks the daemon; the walk is also its fallback
# where no daemon address is configured (tests, a lab).
#
# find($home, $q, limit => 20, since => epoch, until => epoch, kind => 'image') ->
#   { total, more, truncated, indexed => 0, hits => [ { name, rel, is_dir, size, mtime } ] }
# from_index($index, $account_id, $home, $q, %o) answers the same shape from the drive's index
# (Hearth::Drive::Index: instant on 30,000 files, and words also match what the files say about
# themselves -- keywords, description, tags, people, camera, a document's title) with `indexed => 1`
# and, per hit, kind, taken, facts; it is used once the account has been swept. Before that (or
# where a node has no database) the walk answers, `indexed => 0`: the filters that need the facts
# (camera, person, tag) cannot be answered by names, so they answer nothing and say needs_index.
# Every word of the query must appear in the lower-cased relative path; dot entries (the
# trash among them) are skipped, symlinks are not followed, folders are hits too, newest
# first, and a tree with more than $WALK_CAP entries is only searched that far.
our $WALK_CAP = 50000;               # (a package variable so a test can lower it)

sub words ($q) { return grep { length } split /\s+/, lc($q // '') }

sub find ($home, $q, %o) {
    my @words = words($q);
    my $limit = $o{limit} // 20;
    my @hits;
    my %r = (total => 0, more => 0, truncated => 0, indexed => 0, hits => \@hits);
    return \%r unless @words && -d $home;
    # a folder in the blobs-v1 layout has no names on the disk (bytes under ids): nothing to walk -- the rows answer (from_index)
    if (-f "$home/.hearth-layout") { $r{layout} = 'blobs-v1'; $r{needs_index} = 1; return \%r }
    if (grep { defined $o{$_} && length $o{$_} } qw(camera person tag)) { $r{needs_index} = 1; return \%r }
    my ($t0, $t1) = @o{qw(since until)};
    ($t0, $t1) = (defined $o{taken_from} ? $o{taken_from} : $t0, defined $o{taken_to} ? $o{taken_to} : $t1) if defined $o{taken_from} || defined $o{taken_to};
    my $kind = $o{kind};
    my @stack = ('');                 # relative paths, as bytes (what the disk has)
    my $seen = 0;
    WALK: while (defined(my $rel = shift @stack)) {
        opendir my $dh, (length $rel ? "$home/$rel" : $home) or next;
        for my $n (sort grep { !/^\./ } readdir $dh) {
            my $r = length $rel ? "$rel/$n" : $n;
            my @st = lstat "$home/$r" or next;
            next if -l _;
            if (++$seen > $WALK_CAP) { $r{truncated} = 1; last WALK }
            my $is_dir = -d _ ? 1 : 0;
            push @stack, $r if $is_dir;
            my $chars = _chars($r);
            my $lc = lc $chars;
            next if grep { index($lc, $_) < 0 } @words;
            next if (defined $t0 && $st[9] < $t0) || (defined $t1 && $st[9] > $t1);
            my $k = $is_dir ? undef : Hearth::Drive::Extract::kind_of($n);
            next if defined $kind && length $kind && ($k // '') ne $kind;
            push @hits, { name => _chars($n), rel => $chars, is_dir => $is_dir, size => ($is_dir ? undef : $st[7]), mtime => $st[9], kind => $k };
        }
        closedir $dh;
    }
    @hits = sort { $b->{mtime} <=> $a->{mtime} || $a->{rel} cmp $b->{rel} } @hits;
    $r{total} = @hits;
    if (@hits > $limit) { splice @hits, $limit; $r{more} = 1 }
    $r{hits} = \@hits;
    return \%r;
}
# the index's answer, minus what is no longer on disk (a file trashed or moved since the sweep must not be offered):
# each hit is stat'ed -- at most `limit` of them -- and a missing one is marked gone for the next ask
# (an account in the blobs-v1 layout -- <home>/.hearth-layout says so -- has no names on the disk to check against: its
# rows are the truth, every hit is kept)
sub from_index ($index, $id, $home, $q, %o) {
    my $limit = $o{limit} // 20;
    my $r = $index->find($id, $q, %o, limit => $limit);
    my (@keep, @dead);
    my $rows_are_truth = -f "$home/.hearth-layout" ? 1 : 0;
    for my $h (@{ $r->{hits} }) {
        if ($rows_are_truth || -e "$home/" . Encode::encode('UTF-8', $h->{rel}) || -e "$home/$h->{rel}") { push @keep, $h } else { push @dead, $h->{rel} }
    }
    $index->forget($id, $_) for @dead;
    $r->{hits} = \@keep;
    $r->{total} -= @dead; $r->{total} = 0 if $r->{total} < 0;
    $r->{indexed} = 1;
    my $s = $index->swept($id);
    $r->{indexed_at} = $s ? $s->{finished} : undef;
    return $r;
}

# disk bytes -> characters (a name that is not UTF-8 is read as Latin-1, never lost)
sub _chars ($b) { return eval { Encode::decode('UTF-8', $b, Encode::FB_CROAK | Encode::LEAVE_SRC) } // $b }

1;
