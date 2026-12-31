package Hearth::Contacts::Book;
use v5.36;
use Digest::SHA ();
use Hearth::Calendar::DAV ();
use Hearth::Contacts::VCard;

# What the contacts page and the `hearth contacts` verbs share about an account's address books,
# over a Hearth::Contacts::DAV client speaking as the account:
#
#   books($dav, $email)             { live => [ { href, slug, name } ], trash => { ... } | undef }
#   make_book($dav, $email, $name, $books)   MKCOL a new one, named after $name, a slug not taken
#   entries($dav, $email, \@books)  [ { href, file, etag, book, card, uid } ] every card of those books, parsed
#
# The trash is an address book of its own, named "Trash" (slug "trash"), made when the first card is
# deleted. The other way -- a marker property on the card, the card left where it was -- would keep a
# deleted contact on every phone for the thirty days it waits in the trash, which is not what "delete"
# means to anyone; a second collection comes off the phone at once (a phone that syncs every address
# book of the account shows a "Trash" list it can leave unticked, and is told so in the docs).

sub trash_name { return "Trash" }
# the cards in an uploaded or given file: vCards, or Google's CSV (told by the name, else by the content);
# and the kind, for the report
sub parse_import ($text, $name = '') {
    my $csv = $name =~ /\.csv$/i || ($name !~ /\.vcf$/i && $text !~ /BEGIN:VCARD/i && Hearth::Contacts::VCard::is_google_csv($text));
    my @cards = $csv ? Hearth::Contacts::VCard::from_google_csv($text) : Hearth::Contacts::VCard::parse_vcards($text);
    return (\@cards, $csv ? 'Google CSV into address book' : 'address book');
}
# a UID as a file name: one path segment, nothing hidden, nothing that is not a plain character (a UID
# with a colon or a slash -- urn:uuid:... -- is hashed, so two that differ only there stay apart)
sub card_file ($uid) {
    my $n = $uid =~ s/[^A-Za-z0-9._@+-]/_/gr =~ s/^\.+//r =~ s/~+$//r;
    $n = substr($n, 0, 200);
    $n .= "-" . substr(Digest::SHA::sha1_hex(do { my $u = $uid; utf8::encode($u) if utf8::is_utf8($u); $u }), 0, 8) if $n ne $uid;
    return (length $n ? $n : "card-" . substr(Digest::SHA::sha1_hex(do { my $u = $uid; utf8::encode($u) if utf8::is_utf8($u); $u }), 0, 16)) . ".vcf";
}
sub is_trash ($b) { return lc($b->{name} // '') eq 'trash' || lc($b->{slug} // '') eq 'trash' ? 1 : 0 }

sub books ($dav, $email) { return split_books($dav->addressbooks($email)) }
# the account's books as addressbooks() lists them -> { live => [...], trash => the Trash book or undef }
sub split_books ($all) {
    my ($trash) = grep { is_trash($_) } @$all;
    return { live => [ grep { !is_trash($_) } @$all ], trash => $trash };
}

# a new address book, its slug from the name (contacts, trash, imported-2026) and not one that is there
sub make_book ($dav, $email, $name, $books = undef) {
    my $slug = lc($name) =~ s/[^a-z0-9]+/-/gr =~ s/^-+|-+$//gr;
    $slug = substr($slug, 0, 60) || 'contacts';
    my %taken = map { $_->{slug} => 1 } (@{ $books->{live} // [] }, ($books->{trash} // ()));
    my $try = $slug; my $i = 1;
    $try = $slug . '-' . ++$i while $taken{$try};
    my $href = Hearth::Calendar::DAV::user_path($email) . Hearth::Calendar::DAV::esc($try) . '/';
    my $r = $dav->mkaddressbook($email, $href, $name);
    die "an address book is there already at $href\n" if $r->{exists};
    return { href => $href, slug => $try, name => $name };
}

# every card of the books given, parsed; a file that is not a card (or an empty one) is left out
sub entries ($dav, $email, $books) {
    my @out;
    for my $b (@$books) {
        for my $it (@{ $dav->cards($email, $b->{href}) }) {
            my $card = Hearth::Contacts::VCard->parse($it->{vcf}) or next;
            my ($file) = $it->{href} =~ m{([^/]+)/?$};
            push @out, { href => $it->{href}, file => Hearth::Calendar::DAV::unesc($file // ''), etag => $it->{etag}, book => $b, card => $card, uid => ($card->uid // '') };
        }
    }
    return \@out;
}

1;
