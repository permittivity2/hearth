package Hearth::Search::IMAP;
use v5.36;
use MIME::Base64 ();

# The one IMAP connection the search page's mail source makes, as the signed-in person, over TLS on 993
# with XOAUTH2 -- the way Roundcube signs in to Dovecot, which asks the login service about the token
# (docs/search.md, "Mail"). A thin face on Mail::IMAPClient with exactly the calls Hearth::Search::Sources
# makes (a test passes a fake with the same methods):
#
#   my $imap = Hearth::Search::IMAP->new(host => ..., name => ..., ca_file => ..., ca_path => ..., timeout => 8);
#   $imap->login($email, $access_token);   # dies "the mail server did not answer" / "could not sign in to the mail server"
#   $imap->folders;                        # ({ name => raw (modified UTF-7) name, attrs => [lowercased flags] }, ...)
#   $imap->has_sort;                       # the server sorts (SORT capability)
#   $imap->open($folder);                  # read-only (EXAMINE); the number of messages in it
#   $imap->find($criteria, sort => 1);     # UIDs, newest first; $criteria is the IMAP search string (see Sources::mail_criteria)
#   $imap->summaries(@uids);               # ({ uid, internal, size, subject, from, to }, ...) raw header values
#   $imap->probe;                          # connect only: { tls => 1, xoauth2 => 0|1 }
#   $imap->logout;
# Mail::IMAPClient is loaded when a connection is made, not when this file is read (the feature's packages
# are installed after hearthd is).

sub new ($class, %o) { return bless { timeout => 8, %o }, $class }

sub _fail ($self, $why) { die "$why\n" }
sub _client ($self) {
    return $self->{c} if $self->{c};
    require Mail::IMAPClient; require IO::Socket::SSL;
    @Hearth::Search::IMAP::Client::ISA = ('Mail::IMAPClient') unless @Hearth::Search::IMAP::Client::ISA;
    # the Hearth CA with the system store beside it as a directory, or the system bundle alone (as Roundcube's connection)
    my @trust = defined $self->{ca_file} ? (SSL_ca_file => $self->{ca_file}, SSL_ca_path => ($self->{ca_path} // '/etc/ssl/certs')) : (SSL_ca_file => '/etc/ssl/certs/ca-certificates.crt');
    my $name = $self->{name} // $self->{host};
    my $c = Hearth::Search::IMAP::Client->new(Server => $self->{host}, Port => 993, Timeout => $self->{timeout}, Uid => 1, Peek => 1, Debug => 0, Reconnectretry => 0,
        Ssl => [ SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_PEER(), SSL_verifycn_name => $name, SSL_hostname => $name, @trust ]);
    unless ($c) {
        my $e = "$@ " . (do { no warnings "once"; $IO::Socket::SSL::SSL_ERROR } // '');
        $self->_fail($e =~ /certificate|verif/i ? "the mail server's certificate is not trusted (it must carry the name $name)" : 'the mail server did not answer');
    }
    return $self->{c} = $c;
}

sub login ($self, $email, $token) {
    my $c = $self->_client;
    # on a refused token Dovecot sends the error as a challenge: answer it with an empty line, as XOAUTH2 says
    my $ok = $c->authenticate('XOAUTH2', sub ($code, $cl) { return length($code // '') ? '' : MIME::Base64::encode_base64("user=$email\x01auth=Bearer $token\x01\x01", '') });
    $self->_fail('could not sign in to the mail server') unless $ok;
    return 1;
}

sub probe ($self) {
    my $c = $self->_client;
    my $x = $c->has_capability('AUTH=XOAUTH2') ? 1 : 0;
    $self->logout;
    return { tls => 1, xoauth2 => $x };
}

sub folders ($self) {
    my $c = $self->_client;
    my $l = $c->folders_hash or $self->_fail('the mail server did not answer');
    return map { { name => $_->{name}, attrs => [ map { lc } @{ $_->{attrs} // [] } ] } } @$l;
}
sub has_sort ($self) { return $self->_client->has_capability('SORT') ? 1 : 0 }

sub open ($self, $folder) {
    my $c = $self->_client;
    my $n = $c->message_count($folder);
    $self->_fail("could not open the folder") unless defined $n;
    return 0 unless $n;
    $c->examine($folder) or $self->_fail('could not open the folder');
    return $n;
}

# $criteria: the search keys after the character set, e.g. 'OR OR SUBJECT "a" FROM "a" TO "a" SINCE 1-Dec-2026'
sub find ($self, $criteria, %o) {
    my $c = $self->_client;
    my @uids;
    if ($o{sort}) { @uids = $c->sort('(REVERSE ARRIVAL)', 'UTF-8', $criteria) }
    else          { @uids = reverse sort { $a <=> $b } $c->search("CHARSET UTF-8 $criteria") }       # the highest UID is the newest
    $self->_fail('the mail server did not answer') if !@uids && defined $c->LastError && $c->LastError =~ /\b(?:NO|BAD)\b/;
    return \@uids;
}

sub summaries ($self, @uids) {
    return () unless @uids;
    my $c = $self->_client;
    my $h = $c->fetch_hash(\@uids, 'UID', 'INTERNALDATE', 'RFC822.SIZE', 'BODY.PEEK[HEADER.FIELDS (SUBJECT FROM TO DATE)]') or $self->_fail('the mail server did not answer');
    my @r;
    for my $uid (@uids) {
        my $e = $h->{$uid} or next;
        my ($hk) = grep { /^BODY\[HEADER/ } keys %$e;
        my %hd = parse_headers($hk ? $e->{$hk} : '');
        push @r, { uid => $uid, internal => $e->{INTERNALDATE}, size => $e->{'RFC822.SIZE'}, subject => $hd{subject}, from => $hd{from}, to => $hd{to} };
    }
    return @r;
}

# a header block -> (lowercased name => unfolded value); the first of each name
sub parse_headers ($text) {
    $text //= '';
    $text =~ s/\r?\n[ \t]+/ /g;
    my %h;
    for my $l (split /\r?\n/, $text) { $h{lc $1} //= $2 if $l =~ /^([A-Za-z-]+):[ \t]*(.*?)\s*$/ }
    return %h;
}

sub logout ($self) { my $c = delete $self->{c}; eval { $c->logout } if $c; return 1 }
sub DESTROY ($self) { eval { $self->logout } }

# ---- the client: Mail::IMAPClient with a command that may carry several literals --------------------
# Words that are not ASCII go into a search as literals ({n}CRLF<bytes>); Mail::IMAPClient sends the
# first literal of a command and then the rest as one line, so a command with two or more is cut here
# into the parts around each, a continuation ("+") waited for after every marker.
package Hearth::Search::IMAP::Client;
use v5.36;

# "a {3}\r\nabc b {2}\r\nde\r\n" -> ("a {3}\r\n", "abc b {2}\r\n", "de\r\n"): the marker of a literal is
# found only outside literals (the bytes of one are skipped by their count)
sub split_literals ($s) {
    my @parts;
    my ($pos, $start) = (0, 0);
    while ($pos < length $s) {
        my $rest = substr($s, $pos);
        last unless $rest =~ /\{(\d+)\}\r\n/;
        my ($n, $end) = ($1, $pos + $+[0]);
        last if $end >= length $s;                       # a marker with nothing after it is no literal
        push @parts, substr($s, $start, $end - $start);
        ($start, $pos) = ($end, $end + $n);
    }
    push @parts, substr($s, $start) if $start < length $s;
    return @parts;
}
sub _send_line ($self, $string, $suppress = 0) {
    my @marks = $string =~ /\{\d+\}\r\n/g;
    return $self->SUPER::_send_line($string, $suppress) if @marks < 2;
    $string =~ s/\r?\n?\z/\r\n/ unless $suppress;
    my @parts = split_literals($string);
    for my $i (0 .. $#parts) {
        my $last = $i == $#parts;
        my $p = $parts[$i];
        $self->_send_bytes(\$p) or return undef;
        unless ($last) { my $code = $self->_get_response($self->Count, '+') or return undef; return undef unless $code eq '+' }
    }
    return 1;
}

1;
