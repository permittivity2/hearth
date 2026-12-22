package Hearth::Drive::Find;
use v5.36;
use Encode ();

# The name search over one account's drive folder -- the one walk, owned by the drive:
# the drive daemon answers it at GET /api/find (Hearth::Drive::App) as the signed-in
# person, because only the daemon's own user (the owner of the folder) can always read
# it -- on a shared (NFS, manage-gids) root a storage server ignores a client's
# supplementary groups. The search page asks the daemon; the walk is also its fallback
# where no daemon address is configured (tests, a lab).
#
# find($home, $q, limit => 20, since => epoch, until => epoch) ->
#   { total, more, truncated, hits => [ { name, rel, is_dir, size, mtime } ] }
# Every word of the query must appear in the lower-cased relative path; dot entries (the
# trash among them) are skipped, symlinks are not followed, folders are hits too, newest
# first, and a tree with more than $WALK_CAP entries is only searched that far.
our $WALK_CAP = 50000;               # (a package variable so a test can lower it)

sub words ($q) { return grep { length } split /\s+/, lc($q // '') }

sub find ($home, $q, %o) {
    my @words = words($q);
    my $limit = $o{limit} // 20;
    my @hits;
    my %r = (total => 0, more => 0, truncated => 0, hits => \@hits);
    return \%r unless @words && -d $home;
    my ($t0, $t1) = @o{qw(since until)};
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
            push @hits, { name => _chars($n), rel => $chars, is_dir => $is_dir, size => ($is_dir ? undef : $st[7]), mtime => $st[9] };
        }
        closedir $dh;
    }
    @hits = sort { $b->{mtime} <=> $a->{mtime} || $a->{rel} cmp $b->{rel} } @hits;
    $r{total} = @hits;
    if (@hits > $limit) { splice @hits, $limit; $r{more} = 1 }
    $r{hits} = \@hits;
    return \%r;
}
# disk bytes -> characters (a name that is not UTF-8 is read as Latin-1, never lost)
sub _chars ($b) { return eval { Encode::decode('UTF-8', $b, Encode::FB_CROAK | Encode::LEAVE_SRC) } // $b }

1;
