package Hearth::Contacts::DAV;
use v5.36;
use parent 'Hearth::Calendar::DAV';

# The CardDAV side of the calendar feature's DAV client: the same Radicale on the loopback, the
# same X-Remote-User (the account, and nobody else's rights), the same get / put / delete -- plus
# the address books, every card of one, and the first address book. Everything the contacts page
# and `hearth contacts import|export|purge` do goes through here, as the account: never a read
# of Radicale's files, so the page and a phone always agree.
#
#   my $dav = Hearth::Contacts::DAV->new(base => 'http://127.0.0.1:5232');
#   $dav->addressbooks($email)                      [ { href, slug, name } ]
#   $dav->cards($email, $href)                      [ { href, etag, vcf } ]   (an addressbook-query REPORT, every card)
#   $dav->get($email, $href)                        { etag, ics } or undef -- the card's text is in `ics` (the parent's name)
#   $dav->put($email, $href, $vcf, create => 1 | etag => $e)   { status, etag, stale }
#   $dav->delete($email, $href, etag => $e)         { status, stale, gone }
#   $dav->mkaddressbook($email, $href, $name)       { status } or { exists => 1 }   (an extended MKCOL, RFC 5689)
#   $dav->warm($email, $href, timeout => 600)       Radicale reads (and caches) every card of the book: the seconds it took

my %NS = (D => 'DAV:', CR => 'urn:ietf:params:xml:ns:carddav');

# the account's address books: href is the collection's path (/ann%40example.com/contacts/), slug its last segment
sub addressbooks ($self, $email) {
    my $r = $self->request($email, 'PROPFIND', Hearth::Calendar::DAV::user_path($email), depth => 1, body => <<'XML');
<D:propfind xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav"><D:prop><D:resourcetype/><D:displayname/></D:prop></D:propfind>
XML
    return [] if $r->{status} == 404;
    Hearth::Calendar::DAV::_fail('PROPFIND', $r) unless $r->{status} == 207;
    my $xpc = Hearth::Calendar::DAV::_xpc($r->{content});
    my @b;
    for my $resp ($xpc->findnodes('//D:response')) {
        next unless $xpc->findnodes('.//D:resourcetype/CR:addressbook', $resp)->size;
        my $href = $xpc->findvalue('D:href', $resp);
        my ($slug) = $href =~ m{([^/]+)/?$};
        my $name = $xpc->findvalue('.//D:displayname', $resp);
        push @b, { href => ($href =~ s{/*$}{/}r), slug => Hearth::Calendar::DAV::unesc($slug // ''), name => (length $name ? $name : Hearth::Calendar::DAV::unesc($slug // '')) };
    }
    return [ sort { lc $a->{name} cmp lc $b->{name} || $a->{slug} cmp $b->{slug} } @b ];
}

# every card of an address book, with its ETag: an addressbook-query whose filter matches everything
# (test="allof" with no prop-filter is vacuously true; Radicale, like the RFC, reads it that way)
sub cards ($self, $email, $href) {
    my $r = $self->request($email, 'REPORT', $href, depth => 1, body => <<'XML');
<CR:addressbook-query xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav"><D:prop><D:getetag/><CR:address-data/></D:prop><CR:filter test="allof"/></CR:addressbook-query>
XML
    Hearth::Calendar::DAV::_fail('REPORT', $r) unless $r->{status} == 207;
    my $xpc = Hearth::Calendar::DAV::_xpc($r->{content});
    my @c;
    for my $resp ($xpc->findnodes('//D:response')) {
        my $vcf = $xpc->findvalue('.//CR:address-data', $resp);
        next unless length $vcf;
        push @c, { href => $xpc->findvalue('D:href', $resp), etag => $xpc->findvalue('.//D:getetag', $resp), vcf => $vcf };
    }
    return \@c;
}

# a card is text/vcard, not text/calendar: the parent's put with the other type
sub put ($self, $email, $href, $vcf, %o) {
    my %h = $o{create} ? ('If-None-Match' => '*') : defined $o{etag} ? ('If-Match' => $o{etag}) : ();
    my $r = $self->request($email, 'PUT', $href, body => $vcf, type => 'text/vcard; charset=utf-8', headers => \%h);
    return { status => $r->{status}, stale => 1 } if $r->{status} == 412;
    Hearth::Calendar::DAV::_fail('PUT', $r) unless $r->{status} =~ /^20[014]$/;
    return { status => $r->{status}, etag => Hearth::Calendar::DAV::_etag($r) };
}

# Radicale reads every card of a collection once to cache it (a parse each, ~30 ms a card on a busy node): cards written
# into its files by an import (Hearth::Contacts::Files) are read at the next request that lists the book. warm() is that
# request, made by the import's worker with a timeout of its own (the page's 10 s would not do for thousands), so the
# person's first look at the list after an import finds the cache ready. Returns the seconds it took; dies on a refusal.
sub warm ($self, $email, $href, %o) {
    require Time::HiRes;
    my $t0 = Time::HiRes::time();
    my $body = qq{<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>};
    my %h = ('X-Remote-User' => lc $email, Depth => 1, 'Content-Type' => 'application/xml; charset=utf-8');
    my $r = $self->{warm_http} ? $self->{warm_http}->('PROPFIND', $self->{base} . $href, \%h, $body)
          : do { my $x = HTTP::Tiny->new(timeout => $o{timeout} // 600, max_redirect => 0)->request('PROPFIND', $self->{base} . $href, { headers => \%h, content => $body }); { status => $x->{status} } };
    die "the calendar server answered $r->{status} to PROPFIND\n" unless $r->{status} == 207;
    return Time::HiRes::time() - $t0;
}

# the first address book: an extended MKCOL naming the resource type, as DAVx5 and iOS send it
sub mkaddressbook ($self, $email, $href, $name) {
    my $n = $name =~ s/&/&amp;/gr =~ s/</&lt;/gr =~ s/>/&gt;/gr;
    my $r = $self->request($email, 'MKCOL', $href, body => <<"XML");
<D:mkcol xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav"><D:set><D:prop><D:resourcetype><D:collection/><CR:addressbook/></D:resourcetype><D:displayname>$n</D:displayname></D:prop></D:set></D:mkcol>
XML
    return { status => $r->{status}, exists => 1 } if $r->{status} == 405 || $r->{status} == 409;
    Hearth::Calendar::DAV::_fail('MKCOL', $r) unless $r->{status} == 201;
    return { status => 201 };
}

1;
