package Hearth::Calendar::DAV;
use v5.36;
use HTTP::Tiny;
use XML::LibXML;

# A small CalDAV client for Radicale on the loopback, speaking as one account: Radicale runs
# with `auth type = http_x_remote_user`, so a request from this machine carrying
# X-Remote-User: <email> is that person, with their rights (owner_only) and nobody else's.
# The web view uses it for everything -- it never reads Radicale's files -- so what the page
# shows and writes is exactly what a phone would see and do.
#
#   my $dav = Hearth::Calendar::DAV->new(base => 'http://127.0.0.1:5232');
#   $dav->calendars($email)                         [ { href, slug, name, color } ] (the account's calendars that take events)
#   $dav->events($email, $href, $from, $to)         [ { href, etag, ics } ] (a calendar-query REPORT with a time-range, UTC stamps)
#   $dav->uids($email, $href)                       { uid => href } for every item of the calendar (a REPORT without a range; the import's)
#   $dav->get($email, $href)                        { etag, ics } or undef (404)
#   $dav->put($email, $href, $ics, etag => $e)      { status, etag, stale } (If-Match; create => 1 sends If-None-Match: * instead)
#   $dav->delete($email, $href, etag => $e)         { status, stale }
#   $dav->mkcalendar($email, $href, $name)          { status }
#   $dav->proppatch($email, $href, name => .., color => ..)   { status }: a calendar renamed, recoloured (displayname, calendar-color)
#   $dav->items($email, $href)                      [ { href, etag, ics } ] every item of a calendar (a REPORT without a range)
#   $dav->ping                                      1 when Radicale answers (its own web page, no account needed)
# http: ($method, $url, \%headers, $body) -> { status, headers => {...}, content }, a fake in tests.

my %NS = (D => 'DAV:', C => 'urn:ietf:params:xml:ns:caldav', CR => 'urn:ietf:params:xml:ns:carddav', ICAL => 'http://apple.com/ns/ical/', CS => 'http://calendarserver.org/ns/');

sub new ($class, %o) { return bless { base => ($o{base} // 'http://127.0.0.1:5232') =~ s{/+$}{}r, http => $o{http} // \&_http }, $class }
sub base ($self) { return $self->{base} }
sub _http ($method, $url, $headers, $body) {
    my $r = HTTP::Tiny->new(timeout => 10, max_redirect => 0)->request($method, $url, { headers => $headers, (defined $body ? (content => $body) : ()) });
    return { status => $r->{status}, headers => $r->{headers} // {}, content => $r->{content} // '' };
}
# one path segment, as bytes: the account (ann@example.com), a collection, a file
sub esc ($s) { my $b = $s; utf8::encode($b) if utf8::is_utf8($b); $b =~ s/([^A-Za-z0-9._~-])/sprintf('%%%02X', ord $1)/ge; return $b }
sub unesc ($s) { my $u = $s =~ s/%([0-9A-Fa-f]{2})/chr hex $1/ger; utf8::decode($u); return $u }
sub user_path ($email) { return '/' . esc(lc $email) . '/' }

sub request ($self, $email, $method, $path, %o) {
    my %h = ('X-Remote-User' => lc $email, %{ $o{headers} // {} });
    $h{Depth} = $o{depth} if defined $o{depth};
    $h{'Content-Type'} = $o{type} // 'application/xml; charset=utf-8' if defined $o{body};
    my $body = $o{body};
    utf8::encode($body) if defined $body && utf8::is_utf8($body);
    my $r = $self->{http}->($method, $self->{base} . $path, \%h, $body);
    $r->{headers} //= {};
    return $r;
}
sub _xpc ($content) {
    my $doc = eval { XML::LibXML->load_xml(string => $content, no_network => 1, expand_entities => 0, load_ext_dtd => 0) } or die "the calendar server's answer was not XML\n";
    my $xpc = XML::LibXML::XPathContext->new($doc);
    $xpc->registerNs($_, $NS{$_}) for keys %NS;
    return $xpc;
}
sub _etag ($r) { my $e = $r->{headers}{etag} // $r->{headers}{ETag}; return $e }
sub _fail ($what, $r) { die "the calendar server answered $r->{status} to $what\n" }

sub ping ($self) {
    my $r = eval { $self->{http}->('GET', $self->{base} . '/.web/', {}, undef) } // { status => 599 };
    return ($r->{status} // 599) =~ /^[23]\d\d$/ ? 1 : 0;
}

# the account's calendars that hold events, by name: href is the collection's path on the server
# (/ann%40example.com/family/), slug its last segment (family), color what a client set (#rrggbb) or undef
sub calendars ($self, $email) {
    my $r = $self->request($email, 'PROPFIND', user_path($email), depth => 1, body => <<'XML');
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:ICAL="http://apple.com/ns/ical/"><D:prop><D:resourcetype/><D:displayname/><ICAL:calendar-color/><C:supported-calendar-component-set/></D:prop></D:propfind>
XML
    return [] if $r->{status} == 404;
    _fail('PROPFIND', $r) unless $r->{status} == 207;
    my $xpc = _xpc($r->{content});
    my @c;
    for my $resp ($xpc->findnodes('//D:response')) {
        next unless $xpc->findnodes('.//D:resourcetype/C:calendar', $resp)->size;
        my @comps = map { $_->getAttribute('name') } $xpc->findnodes('.//C:supported-calendar-component-set/C:comp', $resp);
        next if @comps && !grep { $_ eq 'VEVENT' } @comps;                  # a task list
        my $href = $xpc->findvalue('D:href', $resp);
        my ($slug) = $href =~ m{([^/]+)/?$};
        my $color = $xpc->findvalue('.//ICAL:calendar-color', $resp);
        $color = $color =~ /^(#[0-9A-Fa-f]{6})(?:[0-9A-Fa-f]{2})?$/ ? uc $1 : undef;
        my $name = $xpc->findvalue('.//D:displayname', $resp);
        push @c, { href => ($href =~ s{/*$}{/}r), slug => unesc($slug // ''), name => (length $name ? $name : unesc($slug // '')), color => $color };
    }
    return [ sort { lc $a->{name} cmp lc $b->{name} || $a->{slug} cmp $b->{slug} } @c ];
}

# the events of a calendar that touch [from, to) -- UTC stamps like 20260101T000000Z; Radicale
# expands recurrences for the filter, so a series that reaches into the range is in the answer
sub events ($self, $email, $href, $from, $to) {
    my $r = $self->request($email, 'REPORT', $href, depth => 1, body => <<"XML");
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop>
<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="$from" end="$to"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>
XML
    _fail('REPORT', $r) unless $r->{status} == 207;
    my $xpc = _xpc($r->{content});
    my @e;
    for my $resp ($xpc->findnodes('//D:response')) {
        my $ics = $xpc->findvalue('.//C:calendar-data', $resp);
        next unless length $ics;
        push @e, { href => $xpc->findvalue('D:href', $resp), etag => $xpc->findvalue('.//D:getetag', $resp), ics => $ics };
    }
    return \@e;
}

# every item of a calendar by UID -- events, to-dos and journal entries alike -- so an import can tell what is there already
# whatever file a client gave it: { uid => href }. A calendar-query with no time-range; Radicale answers every item.
sub uids ($self, $email, $href) {
    my $r = $self->request($email, 'REPORT', $href, depth => 1, body => <<'XML');
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop>
<C:filter><C:comp-filter name="VCALENDAR"/></C:filter></C:calendar-query>
XML
    return {} if $r->{status} == 404;
    _fail('REPORT', $r) unless $r->{status} == 207;
    my $xpc = _xpc($r->{content});
    my %u;
    for my $resp ($xpc->findnodes('//D:response')) {
        my $ics = $xpc->findvalue('.//C:calendar-data', $resp);
        next unless length $ics;
        my $item_href = $xpc->findvalue('D:href', $resp);
        $ics =~ s/\r\n?/\n/g; $ics =~ s/\n[ \t]//g;
        # the UID of the first component (a series' master and its overrides share it)
        my ($uid) = $ics =~ /^UID(?:;[^:\n]*)?:(.*)$/m or next;
        $uid =~ s/\s+$//; $uid =~ s/^"(.*)"$/$1/;
        $u{$uid} = $item_href if length $uid;
    }
    return \%u;
}

sub items ($self, $email, $href) {
    my $r = $self->request($email, 'REPORT', $href, depth => 1, body => <<'XML');
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop>
<C:filter><C:comp-filter name="VCALENDAR"/></C:filter></C:calendar-query>
XML
    return [] if $r->{status} == 404;
    _fail('REPORT', $r) unless $r->{status} == 207;
    my $xpc = _xpc($r->{content});
    my @e;
    for my $resp ($xpc->findnodes('//D:response')) {
        my $ics = $xpc->findvalue('.//C:calendar-data', $resp);
        next unless length $ics;
        push @e, { href => $xpc->findvalue('D:href', $resp), etag => $xpc->findvalue('.//D:getetag', $resp), ics => $ics };
    }
    return \@e;
}
# a calendar's name and colour, as a phone's "Edit calendar" sets them
sub proppatch ($self, $email, $href, %p) {
    my $x = sub ($s) { return $s =~ s/&/&amp;/gr =~ s/</&lt;/gr =~ s/>/&gt;/gr };
    my $props = join '', (defined $p{name} ? '<D:displayname>' . $x->($p{name}) . '</D:displayname>' : ''), (defined $p{color} ? '<ICAL:calendar-color>' . $x->($p{color}) . '</ICAL:calendar-color>' : '');
    my $r = $self->request($email, 'PROPPATCH', $href, body => qq{<D:propertyupdate xmlns:D="DAV:" xmlns:ICAL="http://apple.com/ns/ical/"><D:set><D:prop>$props</D:prop></D:set></D:propertyupdate>});
    _fail('PROPPATCH', $r) unless $r->{status} == 207 || $r->{status} == 200;
    if ($r->{status} == 207 && $r->{content} =~ /HTTP\/1\.[01] (4\d\d|5\d\d)/) { die "the calendar server refused the change ($1)\n" }
    return { status => $r->{status} };
}
sub get ($self, $email, $href) {
    my $r = $self->request($email, 'GET', $href);
    return undef if $r->{status} == 404;
    _fail('GET', $r) unless $r->{status} == 200;
    my $ics = $r->{content};
    utf8::decode($ics);
    return { etag => _etag($r), ics => $ics };
}
# write an event: create => 1 refuses to replace one (If-None-Match: *); etag => $e refuses to
# overwrite a changed one (If-Match) -- either refusal comes back as stale => 1
sub put ($self, $email, $href, $ics, %o) {
    my %h = $o{create} ? ('If-None-Match' => '*') : defined $o{etag} ? ('If-Match' => $o{etag}) : ();
    my $r = $self->request($email, 'PUT', $href, body => $ics, type => 'text/calendar; charset=utf-8', headers => \%h);
    return { status => $r->{status}, stale => 1 } if $r->{status} == 412;
    _fail('PUT', $r) unless $r->{status} =~ /^20[014]$/;
    return { status => $r->{status}, etag => _etag($r) };
}
sub delete ($self, $email, $href, %o) {
    my $r = $self->request($email, 'DELETE', $href, headers => { defined $o{etag} ? ('If-Match' => $o{etag}) : () });
    return { status => $r->{status}, stale => 1 } if $r->{status} == 412;
    return { status => $r->{status}, gone => 1 } if $r->{status} == 404;
    _fail('DELETE', $r) unless $r->{status} =~ /^20[04]$/;
    return { status => $r->{status} };
}
sub mkcalendar ($self, $email, $href, $name) {
    my $n = $name =~ s/&/&amp;/gr =~ s/</&lt;/gr =~ s/>/&gt;/gr;
    my $r = $self->request($email, 'MKCALENDAR', $href, body => <<"XML");
<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><D:displayname>$n</D:displayname>
<C:supported-calendar-component-set><C:comp name="VEVENT"/><C:comp name="VTODO"/><C:comp name="VJOURNAL"/></C:supported-calendar-component-set></D:prop></D:set></C:mkcalendar>
XML
    return { status => $r->{status}, exists => 1 } if $r->{status} == 405 || $r->{status} == 409;
    _fail('MKCALENDAR', $r) unless $r->{status} == 201;
    return { status => 201 };
}

1;
