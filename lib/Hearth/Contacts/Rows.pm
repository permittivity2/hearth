package Hearth::Contacts::Rows;
use v5.36;

# A card as the contacts page lists it: the display fields next to the entry Hearth::Contacts::Book::entries made (href,
# file, etag, book, card, uid). One definition for the page (Hearth::Contacts::App), its cache (Hearth::Contacts::Cache)
# and the merge worker (Hearth::Contacts::Merge), so a row means the same thing everywhere.
#
#   my $r = Hearth::Contacts::Rows::row({ href, file, etag, book, card, uid });
#       -> { %entry, name, named, sort, initial, color, photo, photo_uri, emails, tels, email, tel, org, title, job, starred,
#            labels, nickname, bday, not_dup => { uid => 1 } }
#   Hearth::Contacts::Rows::photo_link($photo)   an http(s) link, else undef

my @COLORS = ('#2F6DB5', '#2E8B57', '#C0392B', '#8E44AD', '#D35400', '#16A085', '#7F8C8D', '#B7950B');

sub row ($e) {
    my $card = $e->{card};
    my $name = $card->display_name;
    my @em = $card->emails; my @tel = $card->tels;
    my ($org, $title) = ($card->org, $card->title);
    my $photo = $card->photo;
    my $sum = 0; $sum += ord for split //, lc $name;
    return { %$e, name => (length $name ? $name : '(no name)'), named => (length $name ? 1 : 0), sort => lc($name), initial => $card->initial, color => $COLORS[ $sum % @COLORS ],
             photo => ($photo && $photo->{data} ? 1 : 0), photo_uri => photo_link($photo), emails => \@em, tels => \@tel, email => ($em[0] ? $em[0]{value} : ''), tel => ($tel[0] ? $tel[0]{value} : ''),
             org => $org, title => $title, job => join(', ', grep { length } $title, $org), starred => $card->starred, labels => [ $card->labels ], nickname => $card->nickname,
             bday => $card->bday, not_dup => { map { $_ => 1 } $card->not_dups } };
}
# a PHOTO that is a link goes into an <img src> only as http(s), the one kind of link a browser may be sent to fetch
# as a picture: a javascript:, data:, file: or other scheme gets the initials instead. Decided here, where the row is
# made, whatever the parser lets through. Hearth never fetches the link itself (no proxying: the browser loads it).
sub photo_link ($photo) { return $photo && defined $photo->{uri} && $photo->{uri} =~ m{^https?://}i ? $photo->{uri} : undef }

# a row of one's own to change: the same fields, the card a copy (the cache's rows are shared by every request of the
# process and never changed in place)
sub own ($r) { return { %$r, card => $r->{card}->clone } }

1;
