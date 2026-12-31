package Hearth::API::Recipients;
use v5.36;
use Unicode::Normalize ();
use JSON::PP ();
use Encode ();
use Hearth::Mail::Client ();
use Hearth::Identity::Account ();
use Hearth::Util qw(errmsg);

# Recipient suggestions (docs/api.md "Recipient suggestions"; the ability mail-recipients): the people a compose box
# offers as the person types a To, Cc or Bcc -- from two places, merged:
#
#   contacts  the account's address book, read through the contacts app's own JSON (GET /api/contacts on a node that
#             runs the contacts feature, relayed with the caller's token: Hearth::API::Relay->fetch), one row per
#             email address of a card, the favorites (starred) marked;
#   recent    the addresses the account wrote to, from the To, Cc and Bcc lines of the newest SENT_MAX messages of its
#             Sent folder, read over IMAP as the person (as mail-list) -- scored by frequency x recency: every message
#             counts 0.5 ^ (its age in days / HALF_LIFE_DAYS), so ten messages last year weigh less than three this week.
#             The account's own addresses never count: its address, anything at its own domain (<local>.<domain>, the
#             masked addresses), its aliases blocked or not, and any address at a domain whose catch-all is its.
#
# A contact and a recent address that are the same address are one row: the contact's name, the contact's id, and the
# recent row's last use. Ranked: an exact match of the words typed first (the whole address or the whole name), then a
# prefix of the name, the address or the company, then a prefix of a word of them (every word typed must start one); within
# each, the favorites, then the frequency x recency score, then the last use, then the name. Matching ignores case and
# accents (NFKD, the combining marks dropped, fold case). An empty q is every row by the same order -- what a phone fills
# a list with before anything is typed.
#
# What is kept: the two lists per account for CACHE_SECONDS (the contacts and the recent rows apiece, keyed by the
# account id -- never a result, never across accounts), at most CACHE_ACCOUNTS accounts, the oldest dropped. The query
# text is never logged (the relay's line names the contacts path and its paging only; nginx's location for the path
# writes no access log, Hearth::API's LIMIT). A per-account rate of $RATE_PER_SECOND (10) calls a second, kept here, on top
# of nginx's per-address one.

use constant SENT_MAX         => 300;       # the newest messages of Sent read for the recent list
use constant HALF_LIFE_DAYS   => 30;
use constant CACHE_SECONDS    => 60;
use constant CACHE_ACCOUNTS   => 2000;
use constant CONTACTS_PAGE    => 500;       # the contacts app's own cap on a page
use constant CONTACTS_MAX     => 5000;      # the cards read at most (ten pages)
our $RATE_PER_SECOND = 10;    # a test raises it
use constant Q_MAX            => 100;
use constant LIMIT_DEFAULT    => 8;
use constant LIMIT_MAX        => 25;

# the letters that do not decompose, as a person types them without the accent (fold)
my %FLAT = ("\x{f8}" => "o", "\x{111}" => "d", "\x{142}" => "l", "\x{e6}" => "ae", "\x{153}" => "oe", "\x{fe}" => "th", "\x{f0}" => "d", "\x{131}" => "i");
my %CACHE;      # account_id => { contacts => { at, rows }, recent => { at, rows } }
my %HITS;       # account_id => [ times of the calls in the last second ]

sub forget () { %CACHE = (); %HITS = (); return }

# ---- the words ------------------------------------------------------------------------------------------------------
# a string folded for matching: decomposed, the accents dropped, case folded, spaces squeezed
sub fold ($s) {
    return '' unless defined $s;
    my $d = Unicode::Normalize::NFKD("$s");
    $d =~ s/\p{M}+//g;
    $d = fc $d;
    $d =~ s/([\x{f8}\x{111}\x{142}\x{e6}\x{153}\x{fe}\x{f0}\x{131}])/$FLAT{$1}/g;      # letters NFKD leaves whole: o d l ae oe th d i
    $d =~ s/\s+/ /g; $d =~ s/^ | $//g;
    return $d;
}
# the words of a folded string: runs of letters and digits ("ann.other@example.com" -> ann, other, example, com)
sub words ($f) { return grep { length } split /[^\p{L}\p{N}]+/, $f }

# how well a row matches the folded query: 0 exact, 1 a prefix of a whole field, 2 every word typed starts a word of the
# row; undef no match. An empty query matches everything at 1 (no row is preferred for it).
sub match_rank ($row, $qf) {
    return 1 unless length $qf;
    my @fields = grep { length } map { fold($_) } $row->{name}, $row->{address}, $row->{organization};
    my ($name, $addr) = (fold($row->{name}), fold($row->{address}));
    return 0 if $addr eq $qf || (length $name && $name eq $qf);
    return 1 if grep { index($_, $qf) == 0 } @fields;
    my @have = map { words($_) } @fields;
    my @want = words($qf);
    return undef unless @want;
    for my $w (@want) { return undef unless grep { index($_, $w) == 0 } @have }
    return 2;
}

# ---- the parts of an address line ---------------------------------------------------------------------------------------
# "Ann Other <ann@example.com>, bob@example.com" -> ( [name, address] ... ), the address lower-cased, the name decoded
sub pairs ($line) {
    return () unless defined $line && length $line;
    # a header written in raw UTF-8 (RFC 6532; a client that never encodes) is read as UTF-8, then any encoded words decoded
    my $raw = $line;
    if ($raw !~ /[^\x00-\xff]/ && $raw =~ /[\x80-\xff]/) { my $u = eval { Encode::decode('UTF-8', "$raw", Encode::FB_CROAK) }; $raw = $u if defined $u }
    my $text = Hearth::Mail::Client::decode_header($raw) // $raw;
    my @out;
    if (eval { require Email::Address::XS; 1 }) {
        for my $a (Email::Address::XS->parse($text)) {
            next unless $a->is_valid && defined $a->address;
            my $n = $a->phrase;
            push @out, [ (defined $n && length $n ? $n : undef), lc $a->address ];
        }
        return @out if @out;
    }
    for my $part (split /,(?=(?:[^"]*"[^"]*")*[^"]*$)/, $text) {
        my ($n, $a);
        if ($part =~ /^\s*(.*?)\s*<([^<>\s]+@[^<>\s]+)>\s*$/) { ($n, $a) = ($1, $2); $n =~ s/^"|"$//g; $n =~ s/\\(.)/$1/g }
        elsif ($part =~ /^\s*([^\s<>@]+@[^\s<>@]+)\s*$/) { $a = $1 }
        push @out, [ (defined $n && length $n ? $n : undef), lc $a ] if defined $a;
    }
    return @out;
}

# ---- the account's own addresses --------------------------------------------------------------------------------------
# a code ref: is this address the account's own? (its address, its own domain, its aliases -- enabled, paused or blocked
# -- and the domains whose catch-all is its)
sub own_test ($store, $me, $domains) {
    my $email = lc($me->{email} // '');
    my $own = Hearth::Identity::Account::own_domain($email, $domains);
    my (%addr, %dom);
    $addr{$email} = 1;
    for my $a (eval { $store->aliases_of($me->{account_id}) }) {
        my $x = lc($a->{address} // '');
        if ($x =~ /^@(.+)$/) { $dom{$1} = 1 } elsif (length $x) { $addr{$x} = 1 }
    }
    $dom{ lc $own } = 1 if defined $own && length $own;
    return sub ($address) {
        my $x = lc $address;
        return 1 if $addr{$x};
        my ($d) = $x =~ /@(.+)$/ or return 0;
        return $dom{$d} ? 1 : 0;
    };
}

# ---- the two lists ------------------------------------------------------------------------------------------------------
# the recent rows from the summaries of sent messages (Hearth::Mail::Client->summaries): { address => { name, address,
# score, times, last_used } }; $own a code ref (own_test); $now the clock
sub recent_from ($summaries, $own, $now = time) {
    my %by;
    for my $s (@$summaries) {
        my $when = Hearth::Mail::Client::parse_date($s->{date}) // Hearth::Mail::Client::parse_date($s->{internal});
        my $age = defined $when ? ($now - $when) / 86400 : 365;
        $age = 0 if $age < 0;
        my $w = 0.5 ** ($age / HALF_LIFE_DAYS);
        my %seen;
        for my $p (map { pairs($s->{$_}) } qw(to cc bcc)) {
            my ($n, $a) = @$p;
            next unless $a =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ && length $a <= 254;
            next if $seen{$a}++ || $own->($a);
            my $r = $by{$a} //= { address => $a, name => undef, score => 0, times => 0, last_used => undef, name_at => -1 };
            $r->{score} += $w;
            $r->{times}++;
            $r->{last_used} = $when if defined $when && (!defined $r->{last_used} || $when > $r->{last_used});
            # the name from the newest message that gave one
            if (defined $n && length $n && ($when // 0) >= $r->{name_at}) { $r->{name} = $n; $r->{name_at} = $when // 0 }
        }
    }
    delete $_->{name_at} for values %by;
    return \%by;
}

# the recent rows of the account, from its mailbox (or the cache): dies with the mail server's words
sub recent ($c, $me) {
    my $key = $me->{account_id};
    my $hit = $CACHE{$key}{recent};
    return $hit->{rows} if $hit && time - $hit->{at} < CACHE_SECONDS;
    my ($imap, $done, undef, $status, $words) = Hearth::API::Mail::open_session($c);
    die { status => $status, error => $words } unless $imap;
    my @sum = eval {
        my $sent = $imap->special('\\sent');
        my @s;
        if (defined $sent && $imap->open($sent)) {
            my $uids = $imap->uids;
            splice @$uids, SENT_MAX if @$uids > SENT_MAX;
            @s = $imap->summaries(@$uids);
        }
        @s;
    };
    my $err = $@;
    $done->();
    die "the mail server failed: " . errmsg($err) . "\n" if $err;
    my $own = own_test($c->app->identity, $me, Hearth::API::Account::mail_domains($c->app));
    my $rows = recent_from(\@sum, $own);
    keep($key, recent => $rows);
    return $rows;
}

# the contact rows of the account (or the cache): [ { name, address, organization, contact_id, label, favorite } ], one per
# address of a card, the trash apart; dies with the relay's or the app's words
sub contacts ($c, $me) {
    my $key = $me->{account_id};
    my $hit = $CACHE{$key}{contacts};
    return $hit->{rows} if $hit && time - $hit->{at} < CACHE_SECONDS;
    my @rows;
    my $offset = 0;
    while ($offset < CONTACTS_MAX) {
        my $r = $c->app->relay->fetch($c, feature => 'contacts', path => '/api/contacts', query => 'limit=' . CONTACTS_PAGE . "&offset=$offset", max_bytes => 32 * 1048576);
        my $j = eval { JSON::PP->new->utf8->decode($r->{body} // '') };
        if (($r->{code} // 0) != 200 || ref $j ne 'HASH') {
            my $why = ref $j eq 'HASH' && defined $j->{error} ? $j->{error} : 'answered ' . ($r->{code} // 'nothing');
            die { status => (($r->{code} // 0) == 503 ? 503 : 502), error => "the contacts did not answer: $why" };
        }
        for my $card (@{ ref $j->{items} eq 'ARRAY' ? $j->{items} : [] }) {
            next unless ref $card eq 'HASH';
            my @emails = ref $card->{emails} eq 'ARRAY' ? @{ $card->{emails} } : (defined $card->{email} ? ({ value => $card->{email} }) : ());
            my $name = (grep { defined && !ref && /\S/ } $card->{name}, $card->{nickname})[0];
            for my $e (@emails) {
                my ($v, $type) = ref $e eq 'HASH' ? ($e->{value}, $e->{type}) : ($e, undef);
                next unless defined $v && !ref $v;
                $v = lc($v =~ s/^\s+|\s+$//gr);
                next unless $v =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
                push @rows, { name => $name, address => $v, organization => (defined $card->{org} && !ref $card->{org} && length $card->{org} ? $card->{org} : undef),
                              contact_id => (defined $card->{uid} ? "$card->{uid}" : undef), label => (defined $type && !ref $type && length $type ? lc $type : undef),
                              favorite => ($card->{starred} ? 1 : 0) };
            }
        }
        last unless defined $j->{next} && $j->{next} =~ /^\d+$/ && $j->{next} > $offset;
        $offset = $j->{next} + 0;
    }
    keep($key, contacts => \@rows);
    return \@rows;
}

sub keep ($key, $what, $rows) {
    my $now = time;
    if (keys %CACHE >= CACHE_ACCOUNTS && !$CACHE{$key}) {
        # the stale ones go first; still full: the oldest
        for my $k (keys %CACHE) { delete $CACHE{$k} unless grep { $now - $_->{at} < CACHE_SECONDS } values %{ $CACHE{$k} } }
        if (keys %CACHE >= CACHE_ACCOUNTS) {
            my ($old) = sort { _newest($CACHE{$a}) <=> _newest($CACHE{$b}) } keys %CACHE;
            delete $CACHE{$old};
        }
    }
    $CACHE{$key}{$what} = { at => $now, rows => $rows };
    return;
}
sub _newest ($h) { my ($n) = sort { $b <=> $a } map { $_->{at} } values %$h; return $n // 0 }

# ---- the merge and the order --------------------------------------------------------------------------------------------
# the contact rows and the recent rows (either may be undef: not asked) as one list, ranked for the folded query, at most $limit:
# ( \@rows, $total )
sub merge ($contacts, $recent, $qf, $limit) {
    my (%by, @order);
    for my $r (@{ $contacts // [] }) {
        my $have = $by{ $r->{address} };
        if ($have) { $have->{favorite} ||= $r->{favorite}; next }     # one row an address: the first card's, a favorite if any is
        push @order, $by{ $r->{address} } = { %$r, source => 'contact', score => 0, times => 0, last_used => undef };
    }
    for my $a (sort keys %{ $recent // {} }) {
        my $r = $recent->{$a};
        if (my $have = $by{$a}) {
            @$have{qw(score times last_used)} = @$r{qw(score times last_used)};
            $have->{name} //= $r->{name};
            next;
        }
        push @order, $by{$a} = { name => $r->{name}, address => $a, organization => undef, contact_id => undef, label => undef, favorite => 0, source => 'recent', score => $r->{score}, times => $r->{times}, last_used => $r->{last_used} };
    }
    my @hit;
    for my $r (@order) { my $m = match_rank($r, $qf); push @hit, [ $m, $r ] if defined $m }
    @hit = sort { $a->[0] <=> $b->[0] || $b->[1]{favorite} <=> $a->[1]{favorite} || $b->[1]{score} <=> $a->[1]{score}
                  || ($b->[1]{last_used} // 0) <=> ($a->[1]{last_used} // 0) || fold($a->[1]{name} // $a->[1]{address}) cmp fold($b->[1]{name} // $b->[1]{address})
                  || $a->[1]{address} cmp $b->[1]{address} } @hit;
    my $total = scalar @hit;
    splice @hit, $limit if @hit > $limit;
    return ([ map { $_->[1] } @hit ], $total);
}

# one row as the API answers it
sub item ($r) {
    return { name => $r->{name}, address => $r->{address}, source => $r->{source},
             last_used => (defined $r->{last_used} ? Hearth::Util::iso_time($r->{last_used}) : undef),
             contact_id => $r->{contact_id}, label => $r->{label}, favorite => ($r->{favorite} ? JSON::PP::true : JSON::PP::false) };
}

# ---- the rate ----------------------------------------------------------------------------------------------------------
# 1 when the account may make one more call now (and the call is counted), 0 when it made $RATE_PER_SECOND in the last second
sub allow ($key, $now = undef) {
    $now //= do { require Time::HiRes; Time::HiRes::time() };
    my $l = $HITS{$key} //= [];
    shift @$l while @$l && $now - $l->[0] >= 1;
    if (keys %HITS > CACHE_ACCOUNTS) { for my $k (keys %HITS) { delete $HITS{$k} unless @{ $HITS{$k} } && $now - $HITS{$k}[-1] < 1 } $HITS{$key} //= $l }
    return 0 if @$l >= $RATE_PER_SECOND;
    push @$l, $now;
    return 1;
}

# ---- the handler ---------------------------------------------------------------------------------------------------------
sub handle ($c) {
    my $me = $c->api_current;
    $c->res->headers->cache_control('no-store');
    unless (allow($me->{account_id})) { $c->res->headers->header('Retry-After' => 1); return $c->api_error(429, 'too many requests: ' . $RATE_PER_SECOND . ' a second at most') }
    my $q = $c->param('q') // '';
    return $c->api_error(400, 'q is at most ' . Q_MAX . ' characters') if length $q > Q_MAX;
    return $c->api_error(400, 'q has no control characters') if $q =~ /[\x00-\x1f\x7f]/;
    my $limit = Hearth::API::Account::limit_param($c, LIMIT_DEFAULT, LIMIT_MAX);
    my $kinds = $c->param('kinds');
    my %k;
    if (defined $kinds && length($kinds =~ s/\s+//gr)) {
        for (grep { length } map { s/^\s+|\s+$//gr } split /,/, lc $kinds) {
            return $c->api_error(400, "kinds is contacts, recent or both (separated by a comma), not '$_'") unless /^(?:contacts|recent)$/;
            $k{$_} = 1;
        }
    }
    %k = (contacts => 1, recent => 1) unless %k;
    my (%got, %why, @status);
    for my $kind (qw(contacts recent)) {
        next unless $k{$kind};
        my $rows = eval { $kind eq 'contacts' ? contacts($c, $me) : recent($c, $me) };
        if (my $e = $@) {
            my $words = ref $e eq 'HASH' ? $e->{error} : errmsg($e);
            $why{$kind} = $words;
            push @status, ref $e eq 'HASH' && $e->{status} ? $e->{status} : ($words =~ /^no (?:node runs|mail server)/ ? 503 : 502);
            next;
        }
        $got{$kind} = $rows;
    }
    # nothing asked could answer: the first source's reason, as the other abilities give it
    if (!%got) { my ($kind) = grep { $why{$_} } qw(contacts recent); return $c->api_error($status[0] // 502, $why{$kind}) }
    my ($rows, $total) = merge($got{contacts}, $got{recent}, fold($q), $limit);
    return $c->render(json => { items => [ map { item($_) } @$rows ], total => $total, q => $q, unavailable => \%why });
}

1;
