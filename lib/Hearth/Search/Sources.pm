package Hearth::Search::Sources;
use v5.36;
use Time::HiRes ();
use HTTP::Tiny;
use Mojo::Util ();
use Mojo::JSON ();
use XML::LibXML;
use Encode ();
use MIME::Base64 ();
use Time::Local qw(timelocal timegm);
use Hearth::Util qw(valid_ipv4 bool);
use Hearth::Drive::Extract ();
use Hearth::Mail::Client ();

# What the search page asks, live and on the person's own behalf -- no copy of
# anyone's data here, only the question and the answer:
#   notes     notes.notes, the same full-text search the notes app has
#   files     the names under the account's drive folder, asked of the drive daemon (GET /api/find) with the
#             same short-lived token as mail: the daemon owns the folder, this one cannot read a shared root
#   calendar  Radicale, a calendar-query REPORT with text-match on the summary,
#   contacts  description and location; an addressbook-query on name, email,
#             organisation and phone
#   mail      the person's mailbox over IMAP (TLS, 993) as that person: XOAUTH2 with a short-lived
#             access token the daemon mints itself in identity.oauth_tokens (client `hearth-search`,
#             bound to the signed-in session, deleted after the search) -- Dovecot asks the login
#             about it, exactly as for Roundcube. Subject, sender and recipients always, the body
#             of folders of at most mail_body_max messages. Hearth::Mail::Client is the connection (shared with the API).
# Every source answers { hits => [...], total => N, error => undef | 'why' }; a
# hit is { kind, title, snippet, when, url }. One source failing costs the page
# that section and nothing else. A date range (range => { from, to }, YYYY-MM-DD,
# either end may be absent) narrows notes (updated), files (modified), calendar
# (events in the range), mail (arrival); contacts have no date and ignore it. The files source also takes
# filters on what the files say about themselves (file_filters: kind, camera, person, tag -- the drive's
# index answers them); a photo's date for the range is the day it was TAKEN, and the hit says so. A file hit
# carries only what a line may say (camera, size of the picture, a document's title) and never a sensitive
# fact (a photo's coordinates): what Ask mode hands to a third party is built from these lines.

sub new ($class, %o) {
    return bless {
        dbh        => $o{dbh},            # a database handle with notes.notes, or undef
        drive_url  => $o{drive_url},      # the drive daemon's loopback address (files are asked of it as the person), or undef
        radicale   => $o{radicale},       # http://127.0.0.1:5232, or undef
        http       => $o{http} // \&_http,# code: ($method, $url, \%headers, $body) -> { status, content }
        urls       => $o{urls} // {},     # kind -> base URL of the app that shows a hit (notes, drive, calendar, contacts)
        limit      => $o{limit} // 20,
        range      => $o{range} // {},    # { from => 'YYYY-MM-DD', to => 'YYYY-MM-DD' }, either may be missing
        mail       => $o{mail},           # mail_settings(): { host, name, webmail_url, body_max, ca_file, ca_path }, or undef: no mail source
        imap       => $o{imap} // \&_imap,# code: (%mail_settings, timeout => s) -> an object like Hearth::Mail::Client
        token      => $o{token} // ($o{store} ? store_token($o{store}, redirect_uri => $o{redirect_uri}) : undef),   # code: ($acct) -> ($access_token, $cleanup_code)
        budget     => $o{budget} // 10,   # seconds for the whole mail source
        now        => $o{now} // sub { time },
    }, $class;
}
sub _imap (%o) { return Hearth::Mail::Client->new(%o) }
sub _http ($method, $url, $headers, $body) {
    my $r = HTTP::Tiny->new(timeout => 8)->request($method, $url, { headers => $headers, (defined $body ? (content => $body) : ()) });
    return { status => $r->{status}, content => $r->{content} // '' };
}
sub drive_url ($self) { return $self->{drive_url} }
sub kinds ($self) {
    return grep { $self->has($_) } qw(notes files calendar contacts mail);
}
sub has ($self, $kind) {
    return $kind eq 'notes' ? !!$self->{dbh} : $kind eq 'files' ? !!$self->{drive_url}
         : ($kind eq 'calendar' || $kind eq 'contacts') ? !!$self->{radicale} : $kind eq 'mail' ? !!$self->{mail} : 0;
}

# ---- the date range ------------------------------------------------------------------------
# two form values -> { from, to } of the valid YYYY-MM-DD ones (a bad one is ignored, from after to is swapped)
sub parse_range ($from, $to) {
    my %r;
    for my $p ([ from => $from ], [ to => $to ]) {
        my ($k, $v) = @$p;
        next unless defined $v && !ref $v && $v =~ /^\s*(\d{4})-(\d\d)-(\d\d)\s*$/;
        my ($y, $m, $d) = ($1, $2, $3);
        next unless $y >= 1900 && $y <= 2200 && eval { timegm(0, 0, 0, $d, $m - 1, $y); 1 };
        $r{$k} = "$y-$m-$d";
    }
    @r{qw(from to)} = @r{qw(to from)} if $r{from} && $r{to} && $r{from} gt $r{to};
    return \%r;
}
# the range the next questions are asked with (the page sets it before `all`, Ask mode gets it the same way)
sub range ($self, @set) {
    if (@set) { $self->{range} = parse_range($set[0]{from}, $set[0]{to}); return $self }
    return $self->{range};
}
# the range as local epoch seconds: (first second of `from` or undef, last second of `to` or undef)
sub _range_epochs ($r) {
    my ($f, $t) = map { defined $_ && /^(\d{4})-(\d\d)-(\d\d)$/ ? [ $1, $2, $3 ] : undef } @$r{qw(from to)};
    return ($f ? timelocal(0, 0, 0, $f->[2], $f->[1] - 1, $f->[0]) : undef, $t ? timelocal(59, 59, 23, $t->[2], $t->[1] - 1, $t->[0]) : undef);
}

# every source asked for (all of them by default), each on its own. One access token is minted for the
# request when a source needs one (mail, files asked of the drive daemon) and shared by them; it is deleted
# at the end, whatever happened.
sub all ($self, $acct, $q, @kinds) {
    @kinds = $self->kinds unless @kinds;
    my @run = grep { $self->has($_) } @kinds;
    my %r;
    my ($raw, $done);
    if ($self->{token} && (length($q // '') || %{ $self->file_filters }) && grep { $_ eq 'mail' || ($_ eq 'files' && $self->{drive_url}) } @run) {
        ($raw, $done) = eval { $self->{token}->($acct) };
        $self->{shared} = [ $raw, undef ] if defined $raw && length $raw;
    }
    for my $k (@run) {
        my $res = eval { $self->$k($acct, $q) };
        $r{$k} = $res // { hits => [], total => 0, error => _clean($@ || 'no answer') };
    }
    delete $self->{shared};
    eval { $done->() } if $done;
    return \%r;
}
# the token of this request: the one `all` minted, else (a source asked on its own) a fresh one and its cleanup
sub _token ($self, $acct) {
    return @{ $self->{shared} } if $self->{shared};
    return $self->{token} ? eval { $self->{token}->($acct) } : ();
}

sub _words ($q) { return grep { length } split /\s+/, lc($q // '') }
sub _clean ($e) { $e = "$e"; $e =~ s/\s+/ /g; $e =~ s/ $//; $e =~ s/\s*at \S+ line \d+\.?\s*$//; $e =~ s/^DBD::Pg::\S+ failed: //; return $e }
sub _trim ($s, $n = 160) { $s //= ''; $s =~ s/\s+/ /g; $s =~ s/^\s+|\s+$//g; return length($s) > $n ? substr($s, 0, $n - 3) . '...' : $s }

# ---- notes -----------------------------------------------------------------------------
sub notes ($self, $acct, $q) {
    my $like = '%' . ($q =~ s/([%_\\])/\\$1/gr) . '%';
    # the body is HTML-escaped before ts_headline marks the matches, so the only tags in a snippet are its <b></b>
    my ($from, $to) = @{ $self->{range} }{qw(from to)};
    my $when = ($from && $to) ? ' AND updated_at::date BETWEEN ? AND ?' : $from ? ' AND updated_at::date >= ?' : $to ? ' AND updated_at::date <= ?' : '';
    my $sql = <<'SQL';
SELECT note_id, title, left(body, 400) AS body,
       ts_headline('simple', replace(replace(replace(left(body, 20000), '&', '&amp;'), '<', '&lt;'), '>', '&gt;'), websearch_to_tsquery('simple', ?), 'MaxFragments=1, MaxWords=24, MinWords=8, StartSel=<b>, StopSel=</b>') AS snippet,
       ts_rank(search, websearch_to_tsquery('simple', ?)) AS rank, updated_at
  FROM notes.notes
 WHERE account_id = ? AND deleted_at IS NULL AND (search @@ websearch_to_tsquery('simple', ?) OR title ILIKE ?)@WHEN@
 ORDER BY ts_rank(search, websearch_to_tsquery('simple', ?)) DESC, updated_at DESC
 LIMIT ?
SQL
    $sql =~ s/\@WHEN\@/$when/;
    my $rows = $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, $q, $q, $acct->{account_id}, $q, $like, grep({ defined } $from, $to), $q, $self->{limit} + 1);
    my @hits = map { {
        kind => 'note', id => $_->{note_id} + 0, title => (length $_->{title} ? $_->{title} : _first_line($_->{body})),
        snippet => ($_->{snippet} =~ /<b>/ ? $_->{snippet} : _trim($_->{body})), snippet_html => ($_->{snippet} =~ /<b>/ ? 1 : 0),
        when => substr("$_->{updated_at}", 0, 16), url => ($self->{urls}{notes} ? "$self->{urls}{notes}/n/$_->{note_id}" : undef),
    } } @$rows;
    return _cut(\@hits, $self->{limit});
}
sub _first_line ($body) { my ($l) = grep { /\S/ } split /\n/, $body // ''; return _trim($l // 'Untitled', 80) }
sub _cut ($hits, $limit) { my $total = @$hits; splice @$hits, $limit if @$hits > $limit; return { hits => $hits, total => $total, more => ($total > $limit ? 1 : 0), error => undef } }

# ---- files: the names of the drive's rows (never the content); the dot names a synced device hid are the drive's to leave out ----
# Asked of the DRIVE DAEMON as the person (GET /api/find with the request's bearer token): the daemon owns the rows
# and the blobs, and nothing of a name is on the disk to walk (docs/drive.md, "The layout on disk"). The answer has
# the shape of Hearth::Drive::Index::answer.
sub file_filters ($self, @set) {
    if (@set) {
        my %f;
        for my $k (qw(kind camera person tag)) { my $v = $set[0]{$k}; next unless defined $v && !ref $v; $v =~ s/\s+/ /g; $v =~ s/^ | $//g; next unless length $v; next if $k eq 'kind' && $v !~ /^(?:image|video|audio|pdf|doc|archive)$/; $f{$k} = substr($v, 0, 100) }
        $self->{file_filters} = \%f;
        return $self;
    }
    return $self->{file_filters} // {};
}
sub files ($self, $acct, $q) {
    my %ff = %{ $self->file_filters };
    my @words = _words($q);
    return { hits => [], total => 0, error => undef } unless @words || %ff;
    my ($t0, $t1) = _range_epochs($self->{range});
    die "no drive daemon address\n" unless $self->{drive_url};
    my ($raw, $done) = $self->_token($acct);
    die "could not ask the drive\n" unless defined $raw && length $raw;
    my $r = eval { $self->_drive_find($raw, $q, $t0, $t1, %ff) };
    my $err = $@;
    eval { $done->() } if $done;
    die $err if $err;
    my @hits = map { $self->_file_hit($_) } @{ $r->{hits} };
    return { hits => \@hits, total => $r->{total} // scalar(@hits), more => ($r->{more} ? 1 : 0), truncated => ($r->{truncated} ? 1 : 0), indexed => ($r->{indexed} ? 1 : 0), needs_index => ($r->{needs_index} ? 1 : 0), error => undef };
}
sub _drive_find ($self, $token, $q, $t0, $t1, %ff) {
    my $qs = join '&', 'q=' . Mojo::Util::url_escape(Encode::encode('UTF-8', $q)), 'limit=' . $self->{limit}, (defined $t0 ? "taken_from=$t0" : ()), (defined $t1 ? "taken_to=$t1" : ()),
        map { "$_=" . Mojo::Util::url_escape(Encode::encode('UTF-8', $ff{$_})) } sort keys %ff;
    my $res = eval { $self->{http}->('GET', "$self->{drive_url}/api/find?$qs", { Authorization => "Bearer $token", Accept => 'application/json' }, undef) };
    die "could not ask the drive\n" unless $res && ($res->{status} // 0) == 200;
    my $j = eval { Mojo::JSON::decode_json($res->{content}) };
    die "the drive gave no answer\n" unless ref $j eq 'HASH' && ref $j->{hits} eq 'ARRAY';
    return $j;
}
# a drive hit { id, name, rel, is_dir, size, mtime } -> the page's hit; the link is the drive's address by the row's id
# (docs/drive.md "Addresses": /d/<id>, /f/<id> -- no name in a URL), by its path only for a hit without one
sub _file_hit ($self, $h) {
    my $dir = $h->{rel} =~ m{(.*)/}s ? $1 : '';
    my $is_dir = $h->{is_dir} ? 1 : 0;
    my $at = (!$is_dir && defined $h->{taken} && $h->{taken} =~ /^(\d{4}-\d\d-\d\d)/) ? "taken $1" : undef;
    my $about = join " \x{b7} ", _file_facts($h->{facts});
    my $where = (defined $h->{id} && $h->{id} =~ /^\d+$/) ? $h->{id} : join('/', map { Mojo::Util::url_escape(Encode::encode('UTF-8', $_)) } split m{/}, $h->{rel});
    return { kind => ($is_dir ? 'folder' : 'file'), (defined $h->{id} && $h->{id} =~ /^\d+$/ ? (id => $h->{id} + 0) : ()), title => $h->{name}, snippet => join(" \x{b7} ", (length $dir ? "in $dir" : 'in the top folder'), (length $about ? $about : ())), size => ($is_dir ? undef : $h->{size}),
             when => $at // _stamp($h->{mtime}), url => ($self->{urls}{drive} ? "$self->{urls}{drive}/" . ($is_dir ? 'f' : 'd') . "/$where" : undef) };
}
# what a file hit's line may say about the file: the camera, the picture's size, the length, a document's title, author and
# pages. A key the catalogue marks sensitive is dropped here whatever the drive sent (defence in depth: Ask mode builds
# its prompt from these lines, and a place never leaves the realm).
sub _file_facts ($f) {
    return () unless ref $f eq 'HASH';
    my %f = map { $_ => $f->{$_} } grep { !Hearth::Drive::Extract::is_sensitive($_) && defined $f->{$_} && !ref $f->{$_} } keys %$f;
    my @o;
    my $cam = $f{'image.camera_model'} // $f{'image.camera_make'};
    push @o, _trim($cam, 60) if defined $cam;
    push @o, int($f{'media.width'}) . ' x ' . int($f{'media.height'}) if defined $f{'media.width'} && defined $f{'media.height'};
    push @o, sprintf('%d:%02d', int($f{'media.duration_s'} / 60), int($f{'media.duration_s'}) % 60) if defined $f{'media.duration_s'};
    push @o, _trim($f{'doc.title'}, 80) if defined $f{'doc.title'};
    push @o, 'by ' . _trim($f{'doc.author'}, 60) if defined $f{'doc.author'};
    push @o, int($f{'doc.page_count'}) . ' pages' if defined $f{'doc.page_count'};
    push @o, _trim($f{'audio.artist'}, 60) if defined $f{'audio.artist'};
    return @o;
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
    my $tr = _time_range($self->{range});
    for my $c (grep { $_->{kind} eq 'calendar' } $self->collections($acct->{email})) {
        for my $prop (qw(SUMMARY DESCRIPTION LOCATION)) {
            my $xpc = $self->_dav($acct->{email}, 'REPORT', $c->{href}, <<"XML");
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop>
<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">$tr<C:prop-filter name="$prop"><C:text-match collation="i;unicode-casemap">@{[ _xml($q) ]}</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>
XML
            for my $resp ($xpc->findnodes('//D:response')) {
                my $href = $xpc->findvalue('D:href', $resp);
                next if $seen{$href}++;
                my $p = _ical($xpc->findvalue('.//C:calendar-data', $resp), 'VEVENT');
                # the handles an app passes to calendar-event: the calendar's slug and the event's file (the last two segments of
                # the href, as calendar-events names them), and the event's UID
                my ($slug, $file) = map { Mojo::Util::url_unescape($_) } (split m{/}, $href =~ s{/+$}{}r)[-2, -1];
                push @hits, { kind => 'event', title => ($p->{SUMMARY} // '(no title)'), snippet => _trim(join(' - ', grep { length } $p->{LOCATION}, $p->{DESCRIPTION}), 140), calendar => $c->{name},
                              id => (length($p->{UID} // '') ? $p->{UID} : $file), uid => $p->{UID}, calendar_id => $slug, file => $file,
                              when => _ical_when($p->{DTSTART}), sort => ($p->{DTSTART} // ''), url => ($self->{urls}{calendar} ? $self->{urls}{calendar} . $href : undef) };
            }
        }
    }
    @hits = sort { $b->{sort} cmp $a->{sort} } @hits;
    delete $_->{sort} for @hits;
    return _cut(\@hits, $self->{limit});
}
# the CalDAV time-range of the date range (UTC days), or nothing
sub _time_range ($r) {
    my ($f, $t) = @$r{qw(from to)};
    return '' unless $f || $t;
    return '<C:time-range' . ($f ? ' start="' . ($f =~ tr/-//dr) . 'T000000Z"' : '') . ($t ? ' end="' . ($t =~ tr/-//dr) . 'T235959Z"' : '') . '/>';
}
sub contacts ($self, $acct, $q) {          # the range does not apply: a card has no date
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
                # the handle an app passes to contacts-get: the card's UID (id and uid), and the address book's slug
                my ($book) = map { Mojo::Util::url_unescape($_) } (split m{/}, $c->{href} =~ s{/+$}{}r)[-1];
                push @hits, { kind => 'contact', title => ($p->{FN} // '(no name)'), snippet => _trim(join(' - ', grep { length } @{ $p->{_all}{EMAIL} // [] }, @{ $p->{_all}{TEL} // [] }, $p->{ORG}), 140),
                              id => $p->{UID}, uid => $p->{UID}, book_id => $book, book => $c->{name}, when => '', url => $url };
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


# ---- mail: the person's mailbox over IMAP, as the person ------------------------------------
use constant OAUTH_CLIENT => 'hearth-search';
my %MON = (1 => 'Jan', 2 => 'Feb', 3 => 'Mar', 4 => 'Apr', 5 => 'May', 6 => 'Jun', 7 => 'Jul', 8 => 'Aug', 9 => 'Sep', 10 => 'Oct', 11 => 'Nov', 12 => 'Dec');
my %MONNUM = reverse %MON;

sub _random ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

# the OAuth client the access tokens belong to (identity.oauth_tokens has a foreign key to it): made when
# missing, never overwritten; its secret is random and kept by nobody -- no one can use the client to ask
# for tokens, only this daemon writes them. 1 made, 0 there already or no OAuth tables.
sub ensure_oauth_client ($store, %o) {
    return 0 unless $store->oauth_table_ok;
    return 0 if $store->oauth_client(OAUTH_CLIENT);
    $store->set_oauth_client(client_id => OAUTH_CLIENT, name => 'Hearth search', secret => _random(48), redirect_uri => $o{redirect_uri} // 'https://search.invalid/');
    return 1;
}
# a token minter on the identity store: ($acct) -> ($raw access token, $cleanup); the token is good for two
# minutes; bound to the account's signed-in session when the request has one (it dies with it), else alone
sub store_token ($store, %o) {
    my $ensured;
    return sub ($acct) {
        my $sid = $acct->{session_id};          # an app's or a personal token has none (the API mints its mail token the same way): the token then stands alone for two minutes
        $sid = undef unless defined $sid && length $sid;
        $ensured //= eval { ensure_oauth_client($store, %o); 1 } ? 1 : 0;
        my $raw = _random(48);
        $store->create_oauth_token(token => $raw, kind => 'access', client_id => OAUTH_CLIENT, session_id => $sid, account_id => $acct->{account_id}, seconds => 120);
        return ($raw, sub { $store->delete_oauth_token($raw) });
    };
}

# mail_fts (default true): the mail server has a full-text index (features.mail.fts, Dovecot's fts-xapian), so the text of
# every folder is searched whatever its size; false keeps the old cap (mail_body_max: bigger folders by headers only)
# where the mail is, from the loaded config ({ base_domain, features => { search, mail } }): features.search.mail_host,
# else the vip of the mail feature when it runs here, else nothing (no mail source). The certificate must carry
# mail_name (imap.<base_domain> for an address, the host name itself otherwise) -- as for Roundcube (Hearth::Webmail).
sub mail_settings ($cfg) {
    my $bd = $cfg->{base_domain} // '';
    my $f = $cfg->{features}{search}; $f = {} unless ref $f eq 'HASH';
    my $str = sub ($v) { return (defined $v && !ref $v && $v =~ /\S/) ? lc($v =~ s/^\s+|\s+$//gr) : undef };
    my $host = $str->($f->{mail_host});
    if (!defined $host) {
        my $m = $cfg->{features}{mail};
        my $vip = ref $m eq 'HASH' && bool($m->{enabled}) ? $str->($m->{vip}) : undef;
        $host = $vip if defined $vip && valid_ipv4($vip);
    }
    return undef unless defined $host;
    my $name = $str->($f->{mail_name}) // (valid_ipv4($host) ? "imap.$bd" : $host);
    my $url = $str->($f->{webmail_url}) // "https://webmail.$bd";
    my $max = $f->{mail_body_max};
    my ($ca) = grep { -f } (($ENV{HEARTH_TLS_DIR} // '/etc/hearth/tls') . '/ca.crt', ($ENV{HEARTH_CA_DIR} // '/etc/hearth/ca') . '/ca.crt');
    return { host => $host, name => $name, webmail_url => ($url =~ s{/+$}{}r), fts => ((!defined $f->{mail_fts} || bool($f->{mail_fts})) ? 1 : 0), body_max => (defined $max && !ref $max && $max =~ /^\d+$/ ? $max + 0 : 5000), ca_file => $ca, ca_path => '/etc/ssl/certs' };
}

# one word as an IMAP string: quoted, or a literal when it is not plain ASCII (the search says CHARSET UTF-8); the client's
sub _imap_word ($w) { return Hearth::Mail::Client::imap_word($w) }
sub _imap_date ($ymd) { my ($y, $m, $d) = $ymd =~ /^(\d{4})-(\d\d)-(\d\d)$/ or return undef; return sprintf('%d-%s-%04d', $d, $MON{ $m + 0 }, $y) }
# the search keys for the words and the range: every word in the subject, the sender or a recipient (or, with
# body => 1, the text too); SINCE the first day and BEFORE the day after the last
sub mail_criteria ($q, %o) {
    my @words = grep { length } split /\s+/, $q // '';
    splice @words, 6 if @words > 6;
    my @k;
    for my $w (map { _imap_word($_) } @words) {
        my $h = "OR OR SUBJECT $w FROM $w TO $w";
        push @k, $o{body} ? "OR $h BODY $w" : $h;
    }
    my ($f, $t) = @{ $o{range} // {} }{qw(from to)};
    push @k, 'SINCE ' . _imap_date($f) if $f;
    if ($t && $t =~ /^(\d{4})-(\d\d)-(\d\d)$/) { my @n = gmtime(timegm(0, 0, 12, $3, $2 - 1, $1) + 86400); push @k, 'BEFORE ' . sprintf('%d-%s-%04d', $n[3], $MON{ $n[4] + 1 }, $n[5] + 1900) }
    return join ' ', @k;
}

# modified UTF-7 (IMAP folder names) -> characters; the client's
sub _utf7 ($s) { return Hearth::Mail::Client::utf7_decode($s) }
sub _mime ($v) { return '' unless defined $v; my $d = eval { Encode::decode('MIME-Header', $v) }; return $d // $v }
sub _internal ($d) {      # '22-Dec-2026 03:04:05 +0100' -> epoch
    return undef unless defined $d && $d =~ /^\s*(\d{1,2})-(\w{3})-(\d{4}) (\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)/ && $MONNUM{$2};
    my $e = eval { timegm($6, $5, $4, $1, $MONNUM{$2} - 1, $3) } // return undef;
    return $e - ($7 eq '-' ? -1 : 1) * ($8 * 3600 + $9 * 60);
}

# the folders to search, in order: INBOX, Sent, Archive, the rest; Trash and Junk left out
sub _mail_order (@folders) {
    my (@use, %rank);
    for my $f (@folders) {
        my %a = map { $_ => 1 } @{ $f->{attrs} // [] };
        next if $a{'\noselect'} || $a{'\nonexistent'} || $a{'\trash'} || $a{'\junk'};
        my ($leaf) = lc(_utf7($f->{name})) =~ m{([^./]*)$};
        next if $leaf =~ /^(?:trash|junk|spam|deleted items|deleted messages|junk e-?mail|bulk mail)$/;
        $rank{ $f->{name} } = lc($f->{name}) eq 'inbox' ? 0 : ($a{'\sent'} || $leaf =~ /^(?:sent|sent items|sent mail|sent messages)$/) ? 1 : ($a{'\archive'} || $leaf =~ /^archives?$/) ? 2 : 3;
        push @use, $f;
    }
    return sort { $rank{ $a->{name} } <=> $rank{ $b->{name} } || lc $a->{name} cmp lc $b->{name} } @use;
}

sub mail ($self, $acct, $q) {
    my $m = $self->{mail} or die "no mail server here\n";
    return { hits => [], total => 0, error => undef } unless _words($q);
    my ($raw, $done) = $self->_token($acct);
    die "could not sign in to the mail server\n" unless defined $raw && length $raw;
    my $res = eval { $self->_mail_search($acct, $q, $raw) };
    my $err = $@;
    eval { $done->() } if $done;          # the token goes whether the search worked or not
    die $err if $err;
    return $res;
}
sub _mail_search ($self, $acct, $q, $token) {
    my $deadline = $self->{now}->() + $self->{budget};
    my $imap = $self->{imap}->(%{ $self->{mail} }, timeout => 8);
    my $res = eval { $imap->login($acct->{email}, $token); $self->_mail_folders($imap, $q, $deadline) };
    my $err = $@;
    eval { $imap->logout };
    die $err if $err;
    return $res;
}
sub _mail_folders ($self, $imap, $q, $deadline) {
    my $m = $self->{mail};
    my @order = _mail_order($imap->folders);
    my $sort = $imap->has_sort;
    my ($limit, $now) = ($self->{limit}, $self->{now});
    my (@hits, @done, @headers_only, @late, $failed);
    my $total = 0;
    my $t0 = Time::HiRes::time();
    for my $f (@order) {
        if ($now->() >= $deadline) { push @late, $f->{name}; next }
        my $name = _utf7($f->{name});
        my $ok = eval {
            my $n = $imap->open($f->{name});
            my $body = $m->{fts} || $n <= $m->{body_max};
            if ($n) {
                my $uids = $imap->find(mail_criteria($q, body => $body, range => $self->{range}), sort => $sort);
                $total += @$uids;
                my @take = @$uids > $limit ? @{$uids}[0 .. $limit - 1] : @$uids;
                push @hits, map { $self->_mail_hit($_, $name) } $imap->summaries(@take);
                push @headers_only, $name unless $body;
            }
            1;
        };
        $ok ? push(@done, $name) : $failed++;
    }
    die "the mail server did not answer\n" unless @done;
    @hits = sort { $b->{epoch} <=> $a->{epoch} } @hits;
    my $more = $total > $limit ? 1 : 0;
    splice @hits, $limit if @hits > $limit;
    delete $_->{epoch} for @hits;
    my @note;
    push @note, sprintf('searched %d folder%s in %.1f s%s', scalar(@done), (@done == 1 ? '' : 's'), Time::HiRes::time() - $t0, ($m->{fts} ? ', through the full-text index' : '')) unless @late;
    push @note, 'searched ' . join(', ', @done) . '; the other folders were not reached' if @late;
    push @note, join(', ', @headers_only) . (@headers_only > 1 ? ' are' : ' is') . ' large: searched by subject, sender and recipients only, not the text' if @headers_only;
    push @note, "could not search $failed folder" . ($failed > 1 ? 's' : '') if $failed;
    return { folders => scalar(@done), seconds => sprintf('%.2f', Time::HiRes::time() - $t0) + 0, hits => \@hits, total => $total, more => $more, truncated => (@late ? 1 : 0), note => join('. ', @note), error => undef };
}
sub _mail_hit ($self, $s, $folder) {
    my $ep = _internal($s->{internal});
    my ($from, $to) = (_trim(_mime($s->{from}), 80), _trim(_mime($s->{to}), 80));
    my $subject = _trim(_mime($s->{subject}), 200);
    return { kind => 'mail', title => (length $subject ? $subject : '(no subject)'),
             snippet => _trim(join(" \x{b7} ", grep { length } (length $from ? "From $from" : ''), (length $to ? "To $to" : '')), 160),
             when => ($ep ? _stamp($ep) : ''), epoch => $ep // 0, folder => $folder, uid => (defined $s->{uid} && $s->{uid} =~ /^\d+$/ ? $s->{uid} + 0 : $s->{uid}), size => (defined $s->{size} && $s->{size} =~ /^\d+$/ ? $s->{size} + 0 : undef),
             url => "$self->{mail}{webmail_url}/?_task=mail&_mbox=" . Mojo::Util::url_escape(Encode::encode('UTF-8', $folder)) . "&_uid=$s->{uid}&_action=show" };
}
# for `hearth search probe`: the drive daemon's /healthz, nothing more (no session to search with)
sub files_probe ($self) {
    die "no drive daemon address: the files are not searched here\n" unless $self->{drive_url};
    my $res = eval { $self->{http}->('GET', "$self->{drive_url}/healthz", {}, undef) };
    die "the drive daemon at $self->{drive_url} does not answer /healthz\n" unless $res && ($res->{status} // 0) == 200;
    return "asks the drive daemon at $self->{drive_url} (a signed-in session does the search); /healthz answers";
}
# for `hearth search probe`: connect only (no one is signed in on the command line), say what the server offers
sub mail_probe ($self) {
    my $p = $self->{imap}->(%{ $self->{mail} }, timeout => 8)->probe;
    return 'connects: TLS ok, XOAUTH2 ' . ($p->{xoauth2} ? 'offered' : 'NOT offered');
}

1;
