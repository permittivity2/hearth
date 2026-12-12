package Hearth::Search::Sources;
use v5.36;
use HTTP::Tiny;
use Mojo::Util ();
use XML::LibXML;

# What the search page asks, live and on the person's own behalf -- no copy of
# anyone's data here, only the question and the answer:
#   notes     notes.notes, the same full-text search the notes app has
#   files     the names under the account's drive folder
#   calendar  Radicale, a calendar-query REPORT with text-match on the summary,
#   contacts  description and location; an addressbook-query on name, email,
#             organisation and phone
# Every source answers { hits => [...], total => N, error => undef | 'why' }; a
# hit is { kind, title, snippet, when, url }. One source failing costs the page
# that section and nothing else. (Mail is not here: webmail and any IMAP client
# search a mailbox with the person's own sign-in.)

sub new ($class, %o) {
    return bless {
        dbh        => $o{dbh},            # a database handle with notes.notes, or undef
        drive_root => $o{drive_root},     # <root> of the drive feature, or undef
        radicale   => $o{radicale},       # http://127.0.0.1:5232, or undef
        http       => $o{http} // \&_http,# code: ($method, $url, \%headers, $body) -> { status, content }
        urls       => $o{urls} // {},     # kind -> base URL of the app that shows a hit (notes, drive, calendar, contacts)
        limit      => $o{limit} // 20,
    }, $class;
}
sub _http ($method, $url, $headers, $body) {
    my $r = HTTP::Tiny->new(timeout => 8)->request($method, $url, { headers => $headers, (defined $body ? (content => $body) : ()) });
    return { status => $r->{status}, content => $r->{content} // '' };
}
sub kinds ($self) {
    return grep { $self->has($_) } qw(notes files calendar contacts);
}
sub has ($self, $kind) {
    return $kind eq 'notes' ? !!$self->{dbh} : $kind eq 'files' ? !!$self->{drive_root}
         : ($kind eq 'calendar' || $kind eq 'contacts') ? !!$self->{radicale} : 0;
}

# every source asked for (all of them by default), each on its own
sub all ($self, $acct, $q, @kinds) {
    @kinds = $self->kinds unless @kinds;
    my %r;
    for my $k (grep { $self->has($_) } @kinds) {
        my $res = eval { $self->$k($acct, $q) };
        $r{$k} = $res // { hits => [], total => 0, error => _clean($@ || 'no answer') };
    }
    return \%r;
}

sub _words ($q) { return grep { length } split /\s+/, lc($q // '') }
sub _clean ($e) { $e = "$e"; $e =~ s/\s+/ /g; $e =~ s/\s*at \S+ line \d+\.?\s*$//; $e =~ s/^DBD::Pg::\S+ failed: //; return $e }
sub _trim ($s, $n = 160) { $s //= ''; $s =~ s/\s+/ /g; $s =~ s/^\s+|\s+$//g; return length($s) > $n ? substr($s, 0, $n - 3) . '...' : $s }

# ---- notes -----------------------------------------------------------------------------
sub notes ($self, $acct, $q) {
    my $like = '%' . ($q =~ s/([%_\\])/\\$1/gr) . '%';
    # the body is HTML-escaped before ts_headline marks the matches, so the only tags in a snippet are its <b></b>
    my $rows = $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }, $q, $q, $acct->{account_id}, $q, $like, $q, $self->{limit} + 1);
SELECT note_id, title, left(body, 400) AS body,
       ts_headline('simple', replace(replace(replace(left(body, 20000), '&', '&amp;'), '<', '&lt;'), '>', '&gt;'), websearch_to_tsquery('simple', ?), 'MaxFragments=1, MaxWords=24, MinWords=8, StartSel=<b>, StopSel=</b>') AS snippet,
       ts_rank(search, websearch_to_tsquery('simple', ?)) AS rank, updated_at
  FROM notes.notes
 WHERE account_id = ? AND deleted_at IS NULL AND (search @@ websearch_to_tsquery('simple', ?) OR title ILIKE ?)
 ORDER BY ts_rank(search, websearch_to_tsquery('simple', ?)) DESC, updated_at DESC
 LIMIT ?
SQL
    my @hits = map { {
        kind => 'note', title => (length $_->{title} ? $_->{title} : _first_line($_->{body})),
        snippet => ($_->{snippet} =~ /<b>/ ? $_->{snippet} : _trim($_->{body})), snippet_html => ($_->{snippet} =~ /<b>/ ? 1 : 0),
        when => substr("$_->{updated_at}", 0, 16), url => ($self->{urls}{notes} ? "$self->{urls}{notes}/n/$_->{note_id}" : undef),
    } } @$rows;
    return _cut(\@hits, $self->{limit});
}
sub _first_line ($body) { my ($l) = grep { /\S/ } split /\n/, $body // ''; return _trim($l // 'Untitled', 80) }
sub _cut ($hits, $limit) { my $total = @$hits; splice @$hits, $limit if @$hits > $limit; return { hits => $hits, total => $total, more => ($total > $limit ? 1 : 0), error => undef } }

# ---- files: the names under the drive folder (never the content); dot entries, the page's .Trash among them, are skipped ----
sub files ($self, $acct, $q) {
    my @words = _words($q) or return { hits => [], total => 0, error => undef };
    my $root = "$self->{drive_root}/$acct->{account_id}";
    my @hits;
    return _cut(\@hits, $self->{limit}) unless -d $root;
    my @stack = ('');
    my ($seen, $cut) = (0, 0);
    WALK: while (defined(my $rel = shift @stack)) {
        opendir my $dh, (length $rel ? "$root/$rel" : $root) or next;
        for my $n (sort grep { !/^\./ } readdir $dh) {
            my $r = length $rel ? "$rel/$n" : $n;
            my @st = lstat "$root/$r";
            next if -l _;
            if (++$seen > 50000) { $cut = 1; last WALK }           # a folder that big is only searched this far
            my $is_dir = -d _;
            push @stack, $r if $is_dir;
            my $lc = lc $r;
            next if grep { index($lc, $_) < 0 } @words;
            my $dir = $r =~ m{(.*)/}s ? $1 : '';
            push @hits, { kind => ($is_dir ? 'folder' : 'file'), title => $n, snippet => (length $dir ? "in $dir" : 'in the top folder'), size => ($is_dir ? undef : $st[7]),
                          when => _stamp($st[9]), url => ($self->{urls}{drive} ? "$self->{urls}{drive}/" . ($is_dir ? 'f' : 'd') . '/' . join('/', map { Mojo::Util::url_escape($_) } split m{/}, $r) : undef) };
        }
    }
    @hits = sort { $b->{when} cmp $a->{when} } @hits;
    my $r = _cut(\@hits, $self->{limit});
    $r->{truncated} = 1 if $cut;
    return $r;
}
sub _stamp ($t) { my @t = localtime $t; return sprintf('%04d-%02d-%02d %02d:%02d', $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1]) }

# ---- calendar and contacts: Radicale, as the person --------------------------------------
my %NS = (D => 'DAV:', C => 'urn:ietf:params:xml:ns:caldav', CR => 'urn:ietf:params:xml:ns:carddav');
sub _dav ($self, $email, $method, $path, $body, $depth = 1) {
    my $r = $self->{http}->($method, $self->{radicale} . $path, { 'X-Remote-User' => $email, Depth => $depth, 'Content-Type' => 'application/xml; charset=utf-8' }, $body);
    die "the calendar server answered $r->{status}\n" unless $r->{status} == 207;
    my $doc = XML::LibXML->load_xml(string => $r->{content});
    my $xpc = XML::LibXML::XPathContext->new($doc);
    $xpc->registerNs($_, $NS{$_}) for keys %NS;
    return $xpc;
}
# the person's collections: [ { href, kind => calendar|addressbook, name } ]
sub collections ($self, $email) {
    my $xpc = $self->_dav($email, 'PROPFIND', '/' . Mojo::Util::url_escape($email) . '/', '<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:displayname/></D:prop></D:propfind>');
    my @c;
    for my $resp ($xpc->findnodes('//D:response')) {
        my $href = $xpc->findvalue('D:href', $resp);
        my $kind = $xpc->findnodes('.//D:resourcetype/C:calendar', $resp)->size ? 'calendar' : $xpc->findnodes('.//D:resourcetype/CR:addressbook', $resp)->size ? 'addressbook' : next;
        push @c, { href => $href, kind => $kind, name => $xpc->findvalue('.//D:displayname', $resp) };
    }
    return @c;
}
sub calendar ($self, $acct, $q) {
    my (%seen, @hits);
    for my $c (grep { $_->{kind} eq 'calendar' } $self->collections($acct->{email})) {
        for my $prop (qw(SUMMARY DESCRIPTION LOCATION)) {
            my $xpc = $self->_dav($acct->{email}, 'REPORT', $c->{href}, <<"XML");
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop>
<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:prop-filter name="$prop"><C:text-match collation="i;unicode-casemap">@{[ _xml($q) ]}</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>
XML
            for my $resp ($xpc->findnodes('//D:response')) {
                my $href = $xpc->findvalue('D:href', $resp);
                next if $seen{$href}++;
                my $p = _ical($xpc->findvalue('.//C:calendar-data', $resp), 'VEVENT');
                push @hits, { kind => 'event', title => ($p->{SUMMARY} // '(no title)'), snippet => _trim(join(' - ', grep { length } $p->{LOCATION}, $p->{DESCRIPTION}), 140), calendar => $c->{name},
                              when => _ical_when($p->{DTSTART}), sort => ($p->{DTSTART} // ''), url => ($self->{urls}{calendar} ? $self->{urls}{calendar} . $href : undef) };
            }
        }
    }
    @hits = sort { $b->{sort} cmp $a->{sort} } @hits;
    delete $_->{sort} for @hits;
    return _cut(\@hits, $self->{limit});
}
sub contacts ($self, $acct, $q) {
    my (%seen, @hits);
    for my $c (grep { $_->{kind} eq 'addressbook' } $self->collections($acct->{email})) {
        for my $prop (qw(FN EMAIL ORG TEL NICKNAME)) {
            my $xpc = $self->_dav($acct->{email}, 'REPORT', $c->{href}, <<"XML");
<CR:addressbook-query xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav"><D:prop><D:getetag/><CR:address-data/></D:prop>
<CR:filter><CR:prop-filter name="$prop"><CR:text-match collation="i;unicode-casemap" match-type="contains">@{[ _xml($q) ]}</CR:text-match></CR:prop-filter></CR:filter></CR:addressbook-query>
XML
            for my $resp ($xpc->findnodes('//D:response')) {
                my $href = $xpc->findvalue('D:href', $resp);
                next if $seen{$href}++;
                my $p = _ical($xpc->findvalue('.//CR:address-data', $resp), 'VCARD');
                # the contacts app's card when that feature is on (urls.contacts), else the card itself on the calendar site
                my $url = $self->{urls}{contacts} && length($p->{UID} // '') ? $self->{urls}{contacts} . '/c/' . Mojo::Util::url_escape($p->{UID}) : $self->{urls}{calendar} ? $self->{urls}{calendar} . $href : undef;
                push @hits, { kind => 'contact', title => ($p->{FN} // '(no name)'), snippet => _trim(join(' - ', grep { length } @{ $p->{_all}{EMAIL} // [] }, @{ $p->{_all}{TEL} // [] }, $p->{ORG}), 140),
                              book => $c->{name}, when => '', url => $url };
            }
        }
    }
    @hits = sort { lc $a->{title} cmp lc $b->{title} } @hits;
    return _cut(\@hits, $self->{limit});
}
sub _xml ($s) { return $s =~ s/&/&amp;/gr =~ s/</&lt;/gr =~ s/>/&gt;/gr }
# the properties of the first component of that kind: unfolded, unescaped, the first value and every value
sub _ical ($text, $comp) {
    $text //= '';
    $text =~ s/\r?\n[ \t]//g;
    my ($body) = $text =~ /BEGIN:\Q$comp\E\r?\n(.*?)END:\Q$comp\E/s;
    my %p;
    for my $line (split /\r?\n/, $body // $text) {
        next unless $line =~ /^([A-Za-z0-9-]+)(?:;[^:]*)?:(.*)$/;
        my ($k, $v) = (uc $1, $2);
        $v =~ s/\\n/ /g; $v =~ s/\\([,;\\])/$1/g;
        $p{$k} //= $v;
        push @{ $p{_all}{$k} }, $v;
    }
    return \%p;
}
sub _ical_when ($dt) {
    return '' unless defined $dt && $dt =~ /^(\d{4})(\d\d)(\d\d)(?:T(\d\d)(\d\d))?/;
    return defined $4 ? "$1-$2-$3 $4:$5" . ($dt =~ /Z$/ ? ' UTC' : '') : "$1-$2-$3";
}

1;
