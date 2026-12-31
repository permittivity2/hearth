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
#   $dav->hrefs($email, $href)                      [ href, ... ]  every card Radicale lists in the book, by href alone (a PROPFIND of the
#                                                   ETags, Depth 1): what the import's verify and `hearth contacts verify` compare the files with
#   $dav->get($email, $href)                        { etag, ics } or undef -- the card's text is in `ics` (the parent's name)
#   $dav->put($email, $href, $vcf, create => 1 | etag => $e)   { status, etag, stale }
#   $dav->delete($email, $href, etag => $e)         { status, stale, gone }
#   $dav->mkaddressbook($email, $href, $name)       { status } or { exists => 1 }   (an extended MKCOL, RFC 5689)
#   $dav->warm($email, $href, timeout => 600)       Radicale reads (and caches) every card of the book and its sync history: the seconds it took
#   $dav->sync($email, $href, $token)               what changed in the book since $token (RFC 6578 sync-collection):
#                                                   { token, full => 0|1, changed => [ { href, etag, vcf } ], removed => [ href ] };
#                                                   no token, or one Radicale no longer knows: every card, full => 1
#   $dav->sync_p($email, $href, $token)             the same as a Mojo::Promise, over a non-blocking request (the page's daemon)
#   $dav->books_p($email)                           addressbooks() as a promise

my %NS = (D => 'DAV:', CR => 'urn:ietf:params:xml:ns:carddav');
sub new ($class, %o) { my $self = $class->SUPER::new(%o); $self->{http_p} = $o{http_p} if $o{http_p}; return $self }

# the account's address books: href is the collection's path (/ann%40example.com/contacts/), slug its last segment
sub addressbooks ($self, $email) {
    return _books_answer($self->request($email, 'PROPFIND', Hearth::Calendar::DAV::user_path($email), depth => 1, body => _books_body()));
}
sub _books_answer ($r) {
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

# every card of an address book by its href alone: a PROPFIND of the ETags, Depth 1 -- the collection's own response left
# out. Light where cards() is heavy (no address-data): a book of thousands answers in well under a second once Radicale has
# read it, and a card Radicale skipped as broken is simply not in the answer.
sub hrefs ($self, $email, $href) {
    my $r = $self->request($email, 'PROPFIND', $href, depth => 1, body => qq{<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>});
    Hearth::Calendar::DAV::_fail('PROPFIND', $r) unless $r->{status} == 207;
    my $xpc = Hearth::Calendar::DAV::_xpc($r->{content});
    return [ grep { length && !m{/$} } map { $xpc->findvalue('D:href', $_) } $xpc->findnodes('/D:multistatus/D:response') ];
}

# ---- what changed: a sync-collection REPORT (RFC 6578) -------------------------------------------------------------------
# Radicale answers a token-less sync with every card and a token; with the token, only the cards written since (address-data
# and etag) and the ones gone (a response with a 404 status); a token it no longer knows is refused with 403 valid-sync-token,
# and the sync starts over from nothing. Measured on Radicale 3.6 with 5,250 cards: every card 2.0 s (the addressbook-query
# REPORT: 2.5 s), nothing changed 0.5 s.
sub _sync_body ($token) {
    my $t = defined $token && length $token ? '<D:sync-token>' . ($token =~ s/&/&amp;/gr =~ s/</&lt;/gr) . '</D:sync-token>' : '<D:sync-token/>';
    return qq{<?xml version="1.0" encoding="utf-8"?><D:sync-collection xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav">$t<D:sync-level>1</D:sync-level><D:prop><D:getetag/><CR:address-data/></D:prop></D:sync-collection>};
}
# the 207's content -> { token, changed, removed }
sub parse_sync ($content) {
    my $xpc = Hearth::Calendar::DAV::_xpc($content);
    my (@changed, @removed);
    for my $resp ($xpc->findnodes('/D:multistatus/D:response')) {
        my $href = $xpc->findvalue('D:href', $resp);
        next unless length $href && $href !~ m{/$};
        my $st = $xpc->findvalue('D:status', $resp);
        if ($st =~ /\b404\b/) { push @removed, $href; next }
        my $vcf = $xpc->findvalue('D:propstat/D:prop/CR:address-data', $resp);
        next unless length $vcf;
        push @changed, { href => $href, etag => $xpc->findvalue('D:propstat/D:prop/D:getetag', $resp), vcf => $vcf };
    }
    return { token => $xpc->findvalue('/D:multistatus/D:sync-token'), changed => \@changed, removed => \@removed };
}
sub _sync_answer ($r, $had_token) {
    return undef if $had_token && ($r->{status} == 403 || $r->{status} == 409);       # valid-sync-token: start over
    Hearth::Calendar::DAV::_fail('REPORT sync-collection', $r) unless $r->{status} == 207;
    my $s = parse_sync($r->{content});
    $s->{full} = $had_token ? 0 : 1;
    return $s;
}
sub sync ($self, $email, $href, $token = undef) {
    my $had = defined $token && length $token;
    my $r = $self->request($email, 'REPORT', $href, depth => 0, body => _sync_body($had ? $token : undef));
    return _sync_answer($r, $had) // $self->sync($email, $href, undef);
}

# ---- the same, without blocking: a request on the daemon's own event loop (Mojo::UserAgent), so a page that waits for
# Radicale leaves the loop free for every other request (the metrics, /healthz, another person's page). Radicale may take
# a minute to read a book of thousands of cards the first time: the timeout is long, the page shows what it has meanwhile.
# http_p: ($method, $url, \%headers, $body) -> a promise of { status, headers, content }, a fake in tests.
sub ua ($self) {
    return $self->{ua} //= do { require Mojo::UserAgent; Mojo::UserAgent->new(max_redirects => 0, connect_timeout => 5, inactivity_timeout => 300, request_timeout => 300) };
}
sub _http_p ($self, $method, $url, $headers, $body) {
    return $self->{http_p}->($method, $url, $headers, $body) if $self->{http_p};
    return $self->ua->start_p($self->ua->build_tx($method => $url => $headers => (defined $body ? $body : ())))->then(sub ($tx) {
        my $res = $tx->result;
        my %h = map { lc($_) => $res->headers->header($_) } @{ $res->headers->names };
        return { status => $res->code, headers => \%h, content => $res->body };
    });
}
sub request_p ($self, $email, $method, $path, %o) {
    my %h = ('X-Remote-User' => lc $email, %{ $o{headers} // {} });
    $h{Depth} = $o{depth} if defined $o{depth};
    $h{'Content-Type'} = $o{type} // 'application/xml; charset=utf-8' if defined $o{body};
    my $body = $o{body};
    utf8::encode($body) if defined $body && utf8::is_utf8($body);
    return $self->_http_p($method, $self->{base} . $path, \%h, $body)->then(sub ($r) { $r->{headers} //= {}; return $r });
}
sub sync_p ($self, $email, $href, $token = undef) {
    my $had = defined $token && length $token;
    return $self->request_p($email, 'REPORT', $href, depth => 0, body => _sync_body($had ? $token : undef))->then(sub ($r) {
        my $s = _sync_answer($r, $had);
        return $s // $self->sync_p($email, $href, undef);
    });
}
sub books_p ($self, $email) {
    return $self->request_p($email, 'PROPFIND', Hearth::Calendar::DAV::user_path($email), depth => 1, body => _books_body())->then(sub ($r) { return _books_answer($r) });
}
sub _books_body () { return qq{<D:propfind xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav"><D:prop><D:resourcetype/><D:displayname/></D:prop></D:propfind>\n} }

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
# person's first look at the list after an import finds the cache ready. It is a sync-collection REPORT asking for the
# ETags only, the request the page makes (Hearth::Contacts::Cache): Radicale's first sync of a book also writes a history
# entry for every card, which a PROPFIND does not -- with only a PROPFIND made, the page's first sync after 3,000 imported
# cards took 48 s more on hearth-sb53 (and nginx answered 502 at 30). A server that will not sync is asked the PROPFIND.
# Returns the seconds it took; dies on a refusal.
sub warm ($self, $email, $href, %o) {
    require Time::HiRes;
    my $t0 = Time::HiRes::time();
    my $ask = sub ($method, $depth, $body) {
        my %h = ('X-Remote-User' => lc $email, Depth => $depth, 'Content-Type' => 'application/xml; charset=utf-8');
        return $self->{warm_http}->($method, $self->{base} . $href, \%h, $body) if $self->{warm_http};
        my $x = HTTP::Tiny->new(timeout => $o{timeout} // 600, max_redirect => 0)->request($method, $self->{base} . $href, { headers => \%h, content => $body });
        return { status => $x->{status} };
    };
    my $r = $ask->('REPORT', 0, qq{<?xml version="1.0"?><D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>});
    return Time::HiRes::time() - $t0 if $r->{status} == 207;
    $r = $ask->('PROPFIND', 1, qq{<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>});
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
