package Hearth::Contacts::Cache;
use v5.36;
use Scalar::Util ();
use Hearth::Calendar::DAV ();
use Hearth::Contacts::VCard ();
use Hearth::Contacts::Rows ();
use Hearth::Contacts::Duplicates ();

# What the contacts daemon keeps of the address books it showed: per account and book, every card parsed into the row the
# page lists (Hearth::Contacts::Rows) with its etag, the book's sync token, the list in order and the Merge & fix pairs
# (Hearth::Contacts::Duplicates) worked out once. Radicale stays the one truth -- every view asks it what changed since the
# token (a sync-collection REPORT, Hearth::Contacts::DAV::sync), and only the cards that changed are parsed again; the order
# and the pairs are made again only when something changed. A book of 5,000 cards: the first view reads them all (Radicale
# ~2 s), every later one asks for the changes (~0.5 s, waited for without blocking the daemon) and lists from memory.
#
# Nothing here is written to: the rows and pairs it hands out are shared by every request of the process, and a request
# that changes a card works on its own copy (Hearth::Contacts::Rows::own). A phone's change, a merge on another node of the
# pool, this daemon's own write: all come back through the next sync, so nothing is ever patched in by hand.
#
#   my $cache = Hearth::Contacts::Cache->new(max_cards => 30000, max_bytes => 256 * 1024 * 1024, idle => 1800);
#   my $st = $cache->refresh($dav, $email, $book);              # blocking: the book brought up to date
#   $cache->refresh_p($dav, $email, $book)->then(sub ($st) {...});   # the same on the event loop, the cards parsed in slices
#   my $rows  = $cache->rows($email, \@books);                   # every card of those books, sorted as the list is
#   my $pairs = $cache->pairs($email, \@books);                  # the sure and likely pairs, worked out once per change
#   my $st    = $cache->stats($email, \@books);                  # { crowded => { rule => buckets } } of that working out
#   $cache->forget($email);
#
# Bounded two ways: at most max_cards cards over every account, and at most max_bytes of card text (the size of each
# card as Radicale sent it: a card with a photo weighs what its photo weighs, so 30,000 cards with photos cannot grow the
# daemon by the gigabyte); the accounts used longest ago leave first; an account not looked at for `idle` seconds leaves
# (a DAV without sync -- a test's fake -- is read whole on every refresh, its cards still parsed only when their etag
# changed).

use constant SLICE => 250;       # cards parsed between two turns of the event loop
use constant MAX_BYTES => 256 * 1024 * 1024;

sub new ($class, %o) {
    return bless { acct => {}, max_cards => $o{max_cards} // 30000, max_bytes => $o{max_bytes} // MAX_BYTES, idle => $o{idle} // 1800, slice => $o{slice} // SLICE, clock => $o{clock} // sub { time } }, $class;
}
# features.contacts.cache_bytes as written: a number of bytes, or with K, M or G after it (256M); undef when it is neither
sub bytes_of ($v) {
    return undef unless defined $v && $v =~ /^\s*(\d+)\s*([KMG])?i?B?\s*$/i;
    return $1 * { '' => 1, K => 1024, M => 1024**2, G => 1024**3 }->{ uc($2 // '') };
}
sub now ($self) { return $self->{clock}->() }
sub forget ($self, $email) { delete $self->{acct}{ lc $email }; return 1 }
sub accounts ($self) { return scalar keys %{ $self->{acct} } }
sub cards ($self) { my $n = 0; for my $ac (values %{ $self->{acct} }) { $n += scalar keys %{ $_->{items} } for values %{ $ac->{books} } } return $n }
# the bytes of card text held, over every account (what each card's vcf weighed when Radicale sent it)
sub bytes ($self) { my $n = 0; for my $ac (values %{ $self->{acct} }) { $n += $_->{bytes} // 0 for values %{ $ac->{books} } } return $n }
sub _acct_bytes ($self, $e) { my $n = 0; $n += $_->{bytes} // 0 for values %{ $self->{acct}{$e}{books} }; return $n }

sub _acct ($self, $email) { my $ac = $self->{acct}{ lc $email } //= { books => {} }; $ac->{used} = $self->now; return $ac }
sub _book ($self, $email, $book) {
    my $st = $self->_acct($email)->{books}{ $book->{href} } //= { book => { %$book }, items => {}, gen => 0, token => undef, email => lc $email };
    %{ $st->{book} } = %$book;     # a renamed book: the rows hold this same hash
    return $st;
}

# ---- bringing a book up to date ------------------------------------------------------------------------------------------
# blocking (the CLI, a verb, a request that needs one book now)
sub refresh ($self, $dav, $email, $book) {
    my $st = $self->_book($email, $book);
    my $s = $dav->can('sync') ? $dav->sync($email, $book->{href}, $st->{token}) : { full => 1, changed => $dav->cards($email, $book->{href}), removed => [] };
    $self->_apply($st, $s, 0, scalar @{ $s->{changed} });
    $self->_done($st, $s);
    return $st;
}
# on the event loop: the request without blocking, the cards parsed SLICE at a time with a turn of the loop between, one
# refresh of a book at a time (a second waits for the first, then asks for what changed after it)
sub refresh_p ($self, $dav, $email, $book) {
    require Mojo::Promise; require Mojo::IOLoop;
    my $st = $self->_book($email, $book);
    my $before = $st->{busy} // Mojo::Promise->resolve(1);
    my $p = $before->then(sub (@) {
        my $got = $dav->can('sync_p') ? $dav->sync_p($email, $book->{href}, $st->{token})
                : Mojo::Promise->resolve($dav->can('sync') ? $dav->sync($email, $book->{href}, $st->{token}) : { full => 1, changed => $dav->cards($email, $book->{href}), removed => [] });
        return $got->then(sub ($s) { return $self->_apply_p($st, $s) });
    });
    my $mine; $mine = $st->{busy} = $p->finally(sub (@) { delete $st->{busy} if ($st->{busy} // 0) == ($mine // 0) });
    return $p;
}
sub _apply_p ($self, $st, $s) {
    my $p = Mojo::Promise->new;
    my $n = scalar @{ $s->{changed} };
    my $i = 0;
    my $step; $step = sub {
        my $ok = eval {
            my $end = $i + $self->{slice}; $end = $n if $end > $n;
            $self->_apply($st, $s, $i, $end);
            $i = $end;
            1;
        };
        if (!$ok) { my $e = $@; undef $step; return $p->reject($e) }
        if ($i < $n) { return Mojo::IOLoop->timer(0 => $step) }     # a timer, not next_tick: next_tick runs its chain in one go, IO waits
        $self->_done($st, $s);
        undef $step;
        return $p->resolve($st);
    };
    Mojo::IOLoop->timer(0 => $step);
    return $p;
}
# cards [$from, $to) of the answer: a card whose etag is the one held is kept as it is, any other is parsed into its row
sub _apply ($self, $st, $s, $from, $to) {
    my $seen = $st->{seen} //= {};
    my $items = $st->{items};
    for my $it (@{ $s->{changed} }[ $from .. $to - 1 ]) {
        $seen->{ $it->{href} } = 1;
        my $have = $items->{ $it->{href} };
        next if $have && defined $have->{etag} && defined $it->{etag} && length $it->{etag} && $have->{etag} eq $it->{etag};
        my $card = Hearth::Contacts::VCard->parse($it->{vcf});
        $st->{bytes} -= $have->{bytes} // 0 if $have;
        if (!$card) { $st->{gen}++ if delete $items->{ $it->{href} }; next }
        my ($file) = $it->{href} =~ m{([^/]+)/?$};
        my $row = Hearth::Contacts::Rows::row({ href => $it->{href}, file => Hearth::Calendar::DAV::unesc($file // ''), etag => $it->{etag}, book => $st->{book}, card => $card, uid => ($card->uid // '') });
        $row->{bytes} = length($it->{vcf} // '');
        $items->{ $it->{href} } = $row;
        $st->{bytes} += $row->{bytes};
        $st->{gen}++;
    }
    return 1;
}
sub _done ($self, $st, $s) {
    my $seen = delete $st->{seen} // {};
    my $drop = sub ($h) { my $it = delete $st->{items}{$h} or return 0; $st->{bytes} -= $it->{bytes} // 0; $st->{gen}++; return 1 };
    if ($s->{full}) { for my $h (keys %{ $st->{items} }) { $drop->($h) unless $seen->{$h} } }
    else { $drop->($_) for @{ $s->{removed} // [] } }
    $st->{bytes} = 0 if ($st->{bytes} // 0) < 0;
    $st->{token} = $s->{token} if defined $s->{token} && length $s->{token};
    $st->{synced_at} = $self->now;
    $st->{loaded} = 1;
    $self->_trim($st->{email});
    return $st;
}
# the bounds: idle accounts go, then the ones used longest ago until the cards and their bytes fit (the one just refreshed
# stays whatever its size)
sub _trim ($self, $keep = '') {
    my $now = $self->now;
    for my $e (keys %{ $self->{acct} }) { delete $self->{acct}{$e} if $e ne $keep && ($self->{acct}{$e}{used} // 0) < $now - $self->{idle} }
    my @by_age = sort { ($self->{acct}{$a}{used} // 0) <=> ($self->{acct}{$b}{used} // 0) || $a cmp $b } grep { $_ ne $keep } keys %{ $self->{acct} };
    my ($total, $bytes) = ($self->cards, $self->bytes);
    while (($total > $self->{max_cards} || $bytes > $self->{max_bytes}) && @by_age) {
        my $e = shift @by_age;
        $total -= scalar keys %{ $_->{items} } for values %{ $self->{acct}{$e}{books} };
        $bytes -= $self->_acct_bytes($e);
        delete $self->{acct}{$e};
    }
    return 1;
}

# ---- what the page reads ------------------------------------------------------------------------------------------------
sub loaded ($self, $email, $book) { my $ac = $self->{acct}{ lc $email } or return 0; my $st = $ac->{books}{ $book->{href} } or return 0; return $st->{loaded} ? 1 : 0 }
sub _key ($self, $email, $books) {
    my $ac = $self->_acct($email);
    return join "\0", map { my $st = $ac->{books}{ $_->{href} }; $_->{href} . ':' . ($st ? $st->{gen} : 'x') } @$books;
}
sub rows ($self, $email, $books) {
    my $ac = $self->_acct($email);
    my $key = $self->_key($email, $books);
    return $ac->{rows} if defined $ac->{rows_key} && $ac->{rows_key} eq $key;
    my @rows = map { my $st = $ac->{books}{ $_->{href} }; $st ? values %{ $st->{items} } : () } @$books;
    $ac->{rows_key} = $key;
    delete $ac->{pairs_key};
    return $ac->{rows} = [ sort { $a->{sort} cmp $b->{sort} || $a->{uid} cmp $b->{uid} } @rows ];
}
# every card of one book, unsorted (the trash sorts its own way)
sub book_rows ($self, $email, $book) { my $st = $self->_acct($email)->{books}{ $book->{href} } or return []; return [ values %{ $st->{items} } ] }
sub pairs ($self, $email, $books) {
    my $rows = $self->rows($email, $books);
    my $ac = $self->_acct($email);
    return $ac->{pairs} if defined $ac->{pairs_key} && $ac->{pairs_key} eq $ac->{rows_key};
    my %stats;
    $ac->{pairs} = [ Hearth::Contacts::Duplicates::pairs($rows, stats => \%stats) ];
    $ac->{pairs_stats} = \%stats;
    $ac->{pairs_key} = $ac->{rows_key};
    return $ac->{pairs};
}
sub stats ($self, $email, $books) { $self->pairs($email, $books); return $self->_acct($email)->{pairs_stats} // {} }

1;
