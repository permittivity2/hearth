package Hearth::Contacts::Merge;
use v5.36;
use Time::HiRes ();
use Hearth::Calendar::DAV ();
use Hearth::Contacts::Book ();
use Hearth::Contacts::Rows ();
use Hearth::Contacts::VCard ();
use Hearth::Contacts::Duplicates ();
use Hearth::Util qw(random_token);

# Merging two cards, and every pair of a tier one after the other (docs/contacts.md "Merge & fix") -- the one engine behind
# the page's Merge and Merge all, the API's contacts-merge and contacts-merge-all, and the background worker (the kind
# contacts.merge, Hearth::Contacts::request_merge) that does a tier too big for a request.
#
# One merge is three writes over CardDAV as the account, in an order that never loses a contact:
#   1. the kept card, with the other's emails, phones, addresses, websites, labels and notes added (If-Match: a card changed
#      meanwhile is left alone and the pair skipped, said why);
#   2. a copy of the other card into the Trash address book (stamped with when);
#   3. only then the other card is deleted from its book (If-Match).
# A stop between any two of them (a crash, a restart, a kill) leaves every contact somewhere: after 1 the other card is still
# in its book; after 2 it is in its book and in the trash. Run again, the same pair is merged again harmlessly -- the kept
# card absorbs what it has already (nothing is added twice), a copy already in the trash with the same UID is the copy
# (not a second one), and a card already gone from its book while its copy sits in the trash is a merge done.
#
#   my $m = Hearth::Contacts::Merge->new(dav => $dav, email => $email, books => $books);     # books: { live, trash } (read when left out)
#   my $plan = Hearth::Contacts::Merge::plan($rows, 'sure');      # [ { keep, drop, keep_name, drop_name, why } ] in the order the tier lists them
#   my $st = $m->run(plan => $plan, rows => $rows, position => 0, results => [], budget => 45, save => sub ($st) { 1 });
#       -> { position, merged, skipped, reasons => [...], results => [ { keep, drop, result, why } ], finished => 0|1, stopped => 0|1 }
#   my $kept = $m->merge_one($keep_row, $drop_row);              # the kept card's new row; dies with a sentence
#
# The rows given are never changed (the page's cache hands out shared ones): the engine works on copies.

use constant MAX_REASONS => 50;

sub new ($class, %o) { return bless { dav => $o{dav}, email => lc $o{email}, books => $o{books}, trash_uids => $o{trash_uids}, clock => $o{clock} // \&Time::HiRes::time }, $class }
sub dav ($self) { return $self->{dav} }
sub books ($self) { return $self->{books} //= Hearth::Contacts::Book::books($self->{dav}, $self->{email}) }
sub trash_book ($self) {
    my $b = $self->books;
    return $b->{trash} //= Hearth::Contacts::Book::make_book($self->{dav}, $self->{email}, Hearth::Contacts::Book::trash_name(), $b);
}
sub _clean ($e) { $e = "$e"; $e =~ s/\s+/ /g; $e =~ s/\s*at \S+ line \d+\.?\s*$//; $e =~ s/^\s+|\s+$//g; return $e }
sub now_stamp () { my @t = gmtime; return sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ', $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]) }

# the pairs of one tier, in the order the page lists them, as plain values (a plan keeps in a database row)
sub plan ($rows, $tier, %o) {
    my @pairs = $o{pairs} ? (grep { $_->{tier} eq $tier } @{ $o{pairs} }) : Hearth::Contacts::Duplicates::pairs($rows, tiers => [$tier]);
    return [ map { { keep => $_->{a}{uid}, drop => $_->{b}{uid}, keep_name => $_->{a}{name}, drop_name => $_->{b}{name}, why => join('; ', @{ $_->{why} }) } } @pairs ];
}

# ---- one merge -----------------------------------------------------------------------------------------------------------
sub merge_one ($self, $keep, $drop) {
    my $dav = $self->{dav};
    my $k = Hearth::Contacts::Rows::own($keep);
    $k->{card}->absorb($drop->{card});
    $k->{card}->touch;
    my $res = eval { $dav->put($self->{email}, $k->{href}, $k->{card}->to_string, etag => $k->{etag}) };
    die 'The contacts server refused the change: ' . _clean($@) . "\n" unless $res;
    die "$keep->{name} was changed somewhere else meanwhile; look at it again first.\n" if $res->{stale};
    $k->{etag} = $res->{etag};
    $self->to_trash($drop);
    return Hearth::Contacts::Rows::row({ map { $_ => $k->{$_} } qw(href file etag book card uid) });
}
# a card into the Trash address book (a copy stamped with when), then out of its own; a copy of the same card already there
# (an earlier run stopped between the two) is that copy
sub to_trash ($self, $r) {
    my $dav = $self->{dav};
    my $trash = $self->trash_book;
    my $d = Hearth::Contacts::Rows::own($r);
    $d->{card}->set_trashed(now_stamp());
    my $file = $r->{file};
    my $res = $dav->put($self->{email}, $trash->{href} . Hearth::Calendar::DAV::esc($file), $d->{card}->to_string, create => 1);
    if ($res->{stale}) {
        my $there = eval { $dav->get($self->{email}, $trash->{href} . Hearth::Calendar::DAV::esc($file)) };
        my $card = $there ? Hearth::Contacts::VCard->parse($there->{ics}) : undef;
        unless ($card && length $r->{uid} && ($card->uid // '') eq $r->{uid}) {
            $file = ($file =~ s/\.vcf$//r) . '-' . random_token(8, 'hex') . '.vcf';
            $res = $dav->put($self->{email}, $trash->{href} . Hearth::Calendar::DAV::esc($file), $d->{card}->to_string, create => 1);
            die "the trash would not take the card\n" if $res->{stale};
        }
    }
    my $del = $dav->delete($self->{email}, $r->{href}, etag => $r->{etag});
    die "$r->{name} was changed somewhere else meanwhile; it is in the trash and still in its address book -- look at it again\n" if $del->{stale};
    return 1;
}

# ---- a tier, pair by pair ------------------------------------------------------------------------------------------------
# A card that is in two pairs is merged into whichever card survives (a card folded away points at the one it went into, from
# the results so far, so a run taken up again knows it too); a pair whose two cards are one card already is skipped, so is one
# a card of which is gone or was changed meanwhile. run() goes until the plan is done, `budget` seconds are spent (finished 0:
# it goes on from `position` later) or save($st) -- called after every pair, the worker keeps its place with it -- answers 0
# (stopped: cancelled). start() and step() are the same run a pair at a time, for a caller that hands the event loop back
# between pairs (the page's small runs).
sub start ($self, %o) {
    my $st = { plan => $o{plan}, position => $o{position} // 0, merged => $o{merged} // 0, skipped => $o{skipped} // 0, reasons => [ @{ $o{reasons} // [] } ],
               results => [ @{ $o{results} // [] } ], finished => 0, stopped => 0 };
    $st->{live} = { map { $_->{uid} => $_ } grep { length $_->{uid} } @{ $o{rows} } };
    $st->{into} = { map { $_->{drop} => $_->{keep} } grep { $_->{result} eq 'merged' } @{ $st->{results} } };
    $st->{tier} = $o{tier} if defined $o{tier};
    $st->{finished} = 1 if $st->{position} >= @{ $st->{plan} };
    return $st;
}
# one pair: 1 when there is more to do
sub step ($self, $st) {
    my $plan = $st->{plan};
    if ($st->{position} >= @$plan) { $st->{finished} = 1; return 0 }
    my ($live, $into) = @$st{qw(live into)};
    my $survivor = sub ($uid) { my %seen; $uid = $into->{$uid} while $into->{$uid} && !$seen{$uid}++; return $uid };
    my $skip = sub ($keep, $drop, $names, $why, $sentence) {
        $st->{skipped}++;
        push @{ $st->{reasons} }, "$names: $sentence" if @{ $st->{reasons} } < MAX_REASONS;
        push @{ $st->{results} }, { keep => $keep, drop => $drop, result => 'skipped', why => $why };
    };
    my $p = $plan->[ $st->{position} ];
    my ($ua, $ub) = map { $survivor->($_) } @$p{qw(keep drop)};
    my $names = "$p->{drop_name} into $p->{keep_name}";
    if ($ua eq $ub) { $skip->($ua, $ub, $names, 'one card already', 'one card already (merged earlier in this run)') }
    elsif (!$live->{$ua} || !$live->{$ub}) {
        # a card gone from its book with its copy in the trash, the kept card still here: a merge an earlier run finished
        if ($live->{$ua} && !$live->{$ub} && $self->{trash_uids} && $self->{trash_uids}{$ub}) {
            $st->{merged}++; $into->{$ub} = $ua; push @{ $st->{results} }, { keep => $ua, drop => $ub, result => 'merged', why => $p->{why} };
        }
        else { $skip->($ua, $ub, $names, 'a card is gone', 'a card is gone') }
    }
    else {
        my ($keep, $drop) = @$live{ $ua, $ub };
        # the sure tier: the pair checked again by today's rule (a plan queued by an older rule, a card changed since)
        if (($st->{tier} // '') eq 'sure' && !Hearth::Contacts::Duplicates::sure_pair($keep, $drop)) {
            $skip->($ua, $ub, $names, 'no longer a sure pair', 'not merged: the two cards no longer share an email address under names that agree');
        }
        else {
            my $kept = eval { $self->merge_one($keep, $drop) };
            if ($kept) { $st->{merged}++; $live->{$ua} = $kept; delete $live->{$ub}; $into->{$ub} = $ua; push @{ $st->{results} }, { keep => $ua, drop => $ub, result => 'merged', why => $p->{why} } }
            else { my $why = _clean($@); $skip->($ua, $ub, "$drop->{name} into $keep->{name}", $why, $why) }
        }
    }
    $st->{position}++;
    $st->{finished} = 1 if $st->{position} >= @$plan;
    return $st->{finished} ? 0 : 1;
}
sub run ($self, %o) {
    my $st = $self->start(%o);
    my $t0 = $self->{clock}->();
    while (!$st->{finished}) {
        last if defined $o{budget} && $self->{clock}->() - $t0 >= $o{budget};
        $self->step($st);
        if ($o{save} && !$o{save}->($st)) { $st->{stopped} = 1; last }
    }
    return $st;
}
# what a run says: { tier, merged, skipped, reasons, pairs } -- the answer contacts-merge-all has always given
sub answer ($st, $tier) { return { tier => $tier, merged => $st->{merged} + 0, skipped => $st->{skipped} + 0, reasons => $st->{reasons}, pairs => $st->{results} } }

1;
