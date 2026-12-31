package Hearth::Mail::Client;
use v5.36;
use MIME::Base64 ();
use Encode ();
use Time::Local qw(timegm);

# The mail server, as the person: IMAP over TLS on 993 and submission over STARTTLS on 587, both signed in with
# XOAUTH2 -- the way Roundcube signs in to Dovecot and Postfix, which ask the login service about the token
# (docs/mail.md, "XOAUTH2"). Two daemons use it: the search daemon's mail source (Hearth::Search::Sources, with
# a token of its client hearth-search) and the API's mail abilities (Hearth::API::Mail, a token of hearth-api).
# A thin face on Mail::IMAPClient and Net::SMTP with exactly the calls those two make; a test passes a fake with
# the same methods. The libraries are loaded when a connection is made, not when this file is read (a feature's
# packages are installed after hearthd is).
#
#   my $m = Hearth::Mail::Client->new(host => ..., name => ..., smtp_name => ..., ca_file => ..., ca_path => ..., timeout => 8);
#   $m->login($email, $access_token);   # dies "the mail server did not answer" / "could not sign in to the mail server"
#   $m->folders;                        # ({ name => raw (modified UTF-7) name, attrs => [lowercased flags] }, ...)
#   $m->mailboxes;                      # ({ name => decoded name, raw, role => inbox|sent|drafts|trash|junk|archive|undef, messages, unseen }, ...)
#   $m->has_sort;                       # the server sorts (SORT capability)
#   $m->status($folder);                # STATUS without selecting: { messages, unseen, uidvalidity, uidnext }, dies "no mailbox named ..."
#   $m->uids_from($uid, limit => n);    # the open folder's UIDs from $uid up, oldest first (a client's "what came since")
#   $m->subscribed;                     # the subscribed folders' raw names (LSUB); [] when the server keeps none
#   $m->open($folder);                  # read-only (EXAMINE); the number of messages in it, dies "no mailbox named ..."
#   $m->select($folder);                # read-write (SELECT); the same answer
#   $m->find($criteria, sort => 1);     # UIDs, newest first; $criteria is the IMAP search string (Hearth::Search::Sources::mail_criteria)
#   $m->uids(before => $uid, q => $words);   # the open folder's UIDs newest first: all, those below `before`, or the TEXT matches of the words
#   $m->summaries(@uids);               # ({ uid, internal, size, flags => [..], subject, from, to, cc, bcc (a draft's), date, message_id, content_type }, ...) raw header values
#   $m->message($uid);                  # the whole message, bytes (BODY.PEEK[]: the \Seen flag is not touched)
#   $m->size($uid);                     # RFC822.SIZE, or undef for no such message (a cap checked before the bytes)
#   $m->header_block($uid);             # the header section, bytes as stored (BODY.PEEK[HEADER])
#   $m->flags($uid);                    # [ '\Seen', ... ] or undef for no such message
#   $m->set_flags($uid, add => ['\Seen'], remove => ['\Flagged']);
#   $m->move($uid, $folder);            # to another folder (made when missing): the new UID when the server says it (COPYUID), else undef
#   $m->destroy($uid);                  # \Deleted and expunged: gone for good
#   $m->special($use);                  # the folder with the special-use flag (\Trash, \Sent ...), or the usual name when it exists
#   $m->ensure_folder($name);           # made and subscribed when missing; the name
#   $m->append($folder, $raw, @flags);  # a message into a folder (a sent copy); the new UID when the server says it (APPENDUID), else undef
#   $m->quota;                          # { bytes, limit_bytes } from GETQUOTAROOT INBOX, or undef when the server keeps none
#   $m->probe;                          # connect only: { tls => 1, xoauth2 => 0|1 }
#   $m->logout;
#   $m->send(email => ..., token => ..., from => ..., to => [..], message => $raw);   # over submission as the person; dies with the server's words
#
# And the pure helpers both daemons share (no connection): parse_headers, parse_message, compose (text alone, or with
# attachments as multipart/mixed), strip_html, parse_date, utf7_decode, utf7_encode, imap_word.

sub new ($class, %o) { return bless { timeout => 8, port => 993, smtp_port => 587, %o }, $class }

sub _fail ($self, $why) { die "$why\n" }
# the trust: the Hearth CA with the system store beside it as a directory, or the system bundle alone (as Roundcube's connection)
sub _trust ($self) {
    return defined $self->{ca_file} ? (SSL_ca_file => $self->{ca_file}, SSL_ca_path => ($self->{ca_path} // '/etc/ssl/certs')) : (SSL_ca_file => '/etc/ssl/certs/ca-certificates.crt');
}
sub _client ($self) {
    return $self->{c} if $self->{c};
    eval { require Mail::IMAPClient; require IO::Socket::SSL; 1 } or $self->_fail('the mail client library is not installed on this node (libmail-imapclient-perl: sudo hearth apply installs it)');
    @Hearth::Mail::Client::IMAP::ISA = ('Mail::IMAPClient') unless @Hearth::Mail::Client::IMAP::ISA;
    my $name = $self->{name} // $self->{host};
    my $c = Hearth::Mail::Client::IMAP->new(Server => $self->{host}, Port => $self->{port}, Timeout => $self->{timeout}, Uid => 1, Peek => 1, Debug => 0, Reconnectretry => 0, Ignoresizeerrors => 1,
        Ssl => [ SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_PEER(), SSL_verifycn_name => $name, SSL_hostname => $name, $self->_trust ]);
    unless ($c) {
        my $e = "$@ " . (do { no warnings "once"; $IO::Socket::SSL::SSL_ERROR } // '');
        $self->_fail($e =~ /certificate|verif/i ? "the mail server's certificate is not trusted (it must carry the name $name)" : 'the mail server did not answer');
    }
    return $self->{c} = $c;
}

# XOAUTH2: one line with the address and the bearer token; on a refused token Dovecot sends the error as a
# challenge, answered with an empty line as XOAUTH2 says
sub xoauth2 ($email, $token) { return MIME::Base64::encode_base64("user=$email\x01auth=Bearer $token\x01\x01", '') }
sub login ($self, $email, $token) {
    my $c = $self->_client;
    my $ok = $c->authenticate('XOAUTH2', sub ($code, $cl) { return length($code // '') ? '' : xoauth2($email, $token) });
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

# the folders a client lists, with their counts: INBOX first, then the special ones, then the rest by name
my %ROLE = ('\sent' => 'sent', '\drafts' => 'drafts', '\trash' => 'trash', '\junk' => 'junk', '\archive' => 'archive');
my %BY_NAME = (inbox => 'inbox', sent => 'sent', 'sent messages' => 'sent', 'sent items' => 'sent', drafts => 'drafts', trash => 'trash', junk => 'junk', spam => 'junk', archive => 'archive', archives => 'archive');
my %RANK = (inbox => 0, drafts => 1, sent => 2, archive => 3, junk => 4, trash => 5);
sub role_of ($f) {
    return 'inbox' if lc($f->{name}) eq 'inbox';
    for my $a (@{ $f->{attrs} // [] }) { return $ROLE{$a} if $ROLE{$a} }
    my ($leaf) = lc(utf7_decode($f->{name})) =~ m{([^./]*)$};
    return $BY_NAME{$leaf};
}
sub mailboxes ($self) {
    my $c = $self->_client;
    my @out;
    for my $f ($self->folders) {
        my %a = map { $_ => 1 } @{ $f->{attrs} };
        next if $a{'\noselect'} || $a{'\nonexistent'};
        my ($n, $u) = (0, 0);
        if (my @st = $c->status($f->{name}, 'MESSAGES', 'UNSEEN')) {
            my $line = join ' ', @st;
            $n = $1 if $line =~ /MESSAGES (\d+)/;
            $u = $1 if $line =~ /UNSEEN (\d+)/;
        }
        push @out, { name => utf7_decode($f->{name}), raw => $f->{name}, role => role_of($f), messages => $n + 0, unseen => $u + 0 };
    }
    return sort { ($RANK{ $a->{role} // '' } // 9) <=> ($RANK{ $b->{role} // '' } // 9) || lc $a->{name} cmp lc $b->{name} } @out;
}

# STATUS of a folder without selecting it: { messages, unseen, uidvalidity, uidnext } -- what a client polling for changes
# keeps (uidvalidity: the folder's identity, uidnext: the next UID it will give); dies "no mailbox named ..." for a folder that
# is not there
sub status ($self, $folder) {
    my $c = $self->_client;
    my @st = $c->status($folder, qw(MESSAGES UNSEEN UIDVALIDITY UIDNEXT));
    # the untagged STATUS line carries the numbers; a folder that is not there answers a tagged NO alone (Mail::IMAPClient hands every line back)
    my ($line) = grep { /^\* STATUS / } @st;
    $self->_fail("no mailbox named " . utf7_decode($folder)) unless defined $line;
    my %r = (messages => 0, unseen => 0, uidvalidity => 0, uidnext => 0);
    $r{messages} = $1 + 0 if $line =~ /\bMESSAGES (\d+)/; $r{unseen} = $1 + 0 if $line =~ /\bUNSEEN (\d+)/;
    $r{uidvalidity} = $1 + 0 if $line =~ /\bUIDVALIDITY (\d+)/; $r{uidnext} = $1 + 0 if $line =~ /\bUIDNEXT (\d+)/;
    return \%r;
}
# the open folder's UIDs from $uid up, oldest first (UID n:* -- the server answers the last message too when nothing is at or
# above n, so the answer is filtered); limit => the most to answer
sub uids_from ($self, $uid, %o) {
    my $c = $self->_client;
    $uid = 1 unless defined $uid && $uid =~ /^\d+$/ && $uid >= 1;
    my @uids = $c->search("UID $uid:*");
    $self->_fail('the mail server did not answer') if !@uids && defined $c->LastError && $c->LastError =~ /\b(?:NO|BAD)\b/;
    @uids = sort { $a <=> $b } grep { /^\d+$/ && $_ >= $uid } @uids;
    splice @uids, $o{limit} if defined $o{limit} && @uids > $o{limit};
    return \@uids;
}
# the names of the subscribed folders (LSUB), raw; an empty list when the server keeps no subscriptions
sub subscribed ($self) { my $c = $self->_client; my $l = $c->subscribed; return [ grep { defined && length } @{ ref $l eq 'ARRAY' ? $l : [] } ] }

sub _open ($self, $folder, $write) {
    my $c = $self->_client;
    my $n = $c->message_count($folder);
    $self->_fail("no mailbox named " . utf7_decode($folder)) unless defined $n;
    if ($n || $write) { ($write ? $c->select($folder) : $c->examine($folder)) or $self->_fail('could not open the folder') }
    return $n;
}
sub open   ($self, $folder) { return $self->_open($folder, 0) }
sub select ($self, $folder) { return $self->_open($folder, 1) }

# $criteria: the search keys after the character set, e.g. 'OR OR SUBJECT "a" FROM "a" TO "a" SINCE 1-Dec-2026'
sub find ($self, $criteria, %o) {
    my $c = $self->_client;
    my @uids;
    if ($o{sort}) { @uids = $c->sort('(REVERSE ARRIVAL)', 'UTF-8', $criteria) }
    else          { @uids = reverse sort { $a <=> $b } $c->search("CHARSET UTF-8 $criteria") }       # the highest UID is the newest
    $self->_fail('the mail server did not answer') if !@uids && defined $c->LastError && $c->LastError =~ /\b(?:NO|BAD)\b/;
    return \@uids;
}
# the open folder's UIDs, newest first (by UID: what a client pages by): every one, those below `before`, or the ones whose
# text (TEXT: headers and body, the full-text index when the server has one) holds every word of `q`
sub uids ($self, %o) {
    my $c = $self->_client;
    my @k;
    push @k, 'UID 1:' . ($o{before} - 1) if defined $o{before} && $o{before} =~ /^\d+$/ && $o{before} > 1;
    return [] if defined $o{before} && $o{before} =~ /^\d+$/ && $o{before} <= 1;
    my @words = grep { length } split /\s+/, $o{q} // '';
    splice @words, 8 if @words > 8;
    push @k, map { 'TEXT ' . imap_word($_) } @words;
    push @k, 'UNSEEN' if $o{unseen};
    push @k, 'ALL' unless @k;
    my @uids = $c->search((@words ? 'CHARSET UTF-8 ' : '') . join(' ', @k));
    $self->_fail('the mail server did not answer') if !@uids && defined $c->LastError && $c->LastError =~ /\b(?:NO|BAD)\b/;
    return [ reverse sort { $a <=> $b } grep { /^\d+$/ } @uids ];
}

sub summaries ($self, @uids) {
    return () unless @uids;
    my $c = $self->_client;
    my $h = $c->fetch_hash(\@uids, 'UID', 'FLAGS', 'INTERNALDATE', 'RFC822.SIZE', 'BODY.PEEK[HEADER.FIELDS (SUBJECT FROM TO CC BCC DATE MESSAGE-ID CONTENT-TYPE)]') or $self->_fail('the mail server did not answer');
    my @r;
    for my $uid (@uids) {
        my $e = $h->{$uid} or next;
        my ($hk) = grep { /^BODY\[HEADER/ } keys %$e;
        my %hd = parse_headers($hk ? $e->{$hk} : '');
        push @r, { uid => $uid, internal => $e->{INTERNALDATE}, size => $e->{'RFC822.SIZE'}, flags => [ split ' ', $e->{FLAGS} // '' ],
                   subject => $hd{subject}, from => $hd{from}, to => $hd{to}, cc => $hd{cc}, bcc => $hd{bcc}, date => $hd{date}, message_id => $hd{'message-id'}, content_type => $hd{'content-type'} };
    }
    return @r;
}

sub message ($self, $uid) {
    my $c = $self->_client;
    my $s = $c->message_string($uid);
    $self->_fail('no such message') unless defined $s && length $s;
    return $s;
}
# the message's size as the server keeps it (RFC822.SIZE), or undef for no such message: asked before the bytes, for a cap
sub size ($self, $uid) {
    my $c = $self->_client;
    my $h = $c->fetch_hash([$uid], 'RFC822.SIZE') or $self->_fail('the mail server did not answer');
    my $e = $h->{$uid} or return undef;
    return defined $e->{'RFC822.SIZE'} && $e->{'RFC822.SIZE'} =~ /^\d+$/ ? $e->{'RFC822.SIZE'} + 0 : undef;
}
# the header section of a message, bytes as stored (BODY.PEEK[HEADER]: never sets \Seen), the blank line after it included
sub header_block ($self, $uid) {
    my $c = $self->_client;
    my $h = $c->fetch_hash([$uid], 'BODY.PEEK[HEADER]') or $self->_fail('the mail server did not answer');
    my $e = $h->{$uid} or $self->_fail('no such message');
    my ($k) = grep { /^BODY\[HEADER\]$/ } keys %$e;
    $self->_fail('no such message') unless $k && defined $e->{$k};
    return $e->{$k};
}

sub flags ($self, $uid) {
    my $c = $self->_client;
    my $f = $c->flags($uid);
    return ref $f eq 'ARRAY' ? $f : (ref $f eq 'HASH' ? $f->{$uid} : undef);
}
sub set_flags ($self, $uid, %o) {
    my $c = $self->_client;
    for my $pair ([ '+FLAGS.SILENT', $o{add} ], [ '-FLAGS.SILENT', $o{remove} ]) {
        my ($what, $list) = @$pair;
        next unless ref $list eq 'ARRAY' && @$list;
        $c->store($uid, $what, '(' . join(' ', @$list) . ')') or $self->_fail('could not change the flags: ' . ($c->LastError // 'the mail server did not answer'));
    }
    return 1;
}
# copy, mark deleted, expunge the one message (UID EXPUNGE with UIDPLUS, which Dovecot has; else the folder's EXPUNGE)
sub move ($self, $uid, $to) {
    my $c = $self->_client;
    $self->ensure_folder($to);
    my $r = $c->move($to, $uid) or $self->_fail('could not move the message: ' . ($c->LastError // 'the mail server did not answer'));
    $self->_expunge($uid);
    return (!ref $r && $r =~ /^\d+$/) ? $r + 0 : undef;
}
sub destroy ($self, $uid) {
    my $c = $self->_client;
    $c->delete_message($uid) or $self->_fail('could not delete the message: ' . ($c->LastError // 'the mail server did not answer'));
    $self->_expunge($uid);
    return 1;
}
sub _expunge ($self, $uid) {
    my $c = $self->_client;
    if ($c->has_capability('UIDPLUS')) { $c->uidexpunge($uid) } else { $c->expunge }
    return 1;
}
my %USUAL = ('\trash' => 'Trash', '\sent' => 'Sent', '\drafts' => 'Drafts', '\junk' => 'Junk', '\archive' => 'Archive');
sub special ($self, $use) {
    $use = lc $use; $use = "\\$use" unless $use =~ /^\\/;
    my @f = $self->folders;
    my ($by_flag) = grep { grep { $_ eq $use } @{ $_->{attrs} } } @f;
    return $by_flag->{name} if $by_flag;
    my $usual = $USUAL{$use} or return undef;
    my ($by_name) = grep { lc($_->{name}) eq lc $usual } @f;
    return $by_name ? $by_name->{name} : undef;
}
sub ensure_folder ($self, $name) {
    my $c = $self->_client;
    return $name if $c->exists($name);
    $c->create($name) or $self->_fail("could not make the folder " . utf7_decode($name) . ': ' . ($c->LastError // 'the mail server did not answer'));
    $c->subscribe($name);
    return $name;
}
sub append ($self, $folder, $raw, @flags) {
    my $c = $self->_client;
    $self->ensure_folder($folder);
    my $r = $c->append_string($folder, $raw, (@flags ? join(' ', @flags) : undef));
    $self->_fail('could not save the message: ' . ($c->LastError // 'the mail server did not answer')) unless defined $r;
    return (!ref $r && $r =~ /^\d+$/) ? $r + 0 : undef;
}
# GETQUOTAROOT INBOX: the quota root the mailbox is under and its STORAGE line, used and limit in kilobytes (Dovecot's quota
# plugin; a server without one, or without a root for the INBOX, answers nothing)
sub quota ($self) {
    my $c = $self->_client;
    return undef unless $c->has_capability('QUOTA');
    my $lines = $c->getquotaroot('INBOX') or return undef;
    return parse_quota(@$lines);
}
# the QUOTA lines of a GETQUOTAROOT answer -> { bytes, limit_bytes } (undef limit for none), or undef without a STORAGE resource
sub parse_quota (@lines) {
    for my $l (@lines) {
        next unless $l =~ /^\* QUOTA .*\bSTORAGE (\d+) (\d+)/;
        return { bytes => $1 * 1024, limit_bytes => ($2 > 0 ? $2 * 1024 : undef) };
    }
    return undef;
}

sub logout ($self) { my $c = delete $self->{c}; eval { $c->logout } if $c; return 1 }
sub DESTROY ($self) { eval { $self->logout } }

# ---- submission --------------------------------------------------------------------------------------------------
# A message out through the realm's submission port as the person: STARTTLS with the certificate verified (the
# name smtp_name, smtp.<base_domain> by default), AUTH XOAUTH2 with the same kind of token IMAP takes, then the
# envelope and the message. Postfix checks the sender against the account's own addresses (smtpd_sender_login_maps)
# and refuses one that is not theirs; the caller checks first, this is the net. Dies with plain words -- and with the
# server's own words where it refused something -- so the caller can tell the person.
#   send(email => the account's address (the SASL identity), token => ..., from => the envelope sender, to => [ every recipient ], message => $raw)
#   -> { queued => "2.0.0 Ok: queued as ..." }
sub send ($self, %m) {
    eval { require Net::SMTP; require IO::Socket::SSL; 1 } or $self->_fail('the mail client library is not installed on this node (libio-socket-ssl-perl: sudo hearth apply installs it)');
    my $name = $self->{smtp_name} // $self->{name} // $self->{host};
    my $smtp = Net::SMTP->new($self->{host}, Port => $self->{smtp_port}, Timeout => $self->{timeout}) or $self->_fail('the mail server did not answer on the submission port');
    my $said = sub { my $t = $smtp->message // ''; $t =~ s/\s+/ /g; $t =~ s/^\s+|\s+$//g; return $t };
    unless ($smtp->starttls(SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_PEER(), SSL_verifycn_name => $name, SSL_hostname => $name, $self->_trust)) {
        my $e = $said->() . ' ' . (do { no warnings "once"; $IO::Socket::SSL::SSL_ERROR } // '');
        $self->_fail($e =~ /certificate|verif/i ? "the mail server's certificate is not trusted (it must carry the name $name)" : 'the mail server would not start TLS' . (length $e ? ": $e" : ''));
    }
    # AUTH XOAUTH2 by hand: Authen::SASL has no XOAUTH2 of its own. 235 is in; 334 carries the refusal as a challenge,
    # answered with an empty line, then 535 says so
    $smtp->command('AUTH', 'XOAUTH2', xoauth2($m{email}, $m{token}))->response;
    if (($smtp->code // 0) == 334) { $smtp->command('')->response }
    $self->_fail('could not sign in to the mail server') unless ($smtp->code // 0) == 235;
    $smtp->mail($m{from}) or $self->_fail('the mail server refused the sender: ' . $said->());
    my @to = ref $m{to} eq 'ARRAY' ? @{ $m{to} } : ($m{to});
    $smtp->recipient(@to, { SkipBad => 0 }) or $self->_fail('the mail server refused a recipient: ' . $said->());
    $smtp->data($m{message}) or $self->_fail('the mail server did not take the message: ' . $said->());
    my $queued = $said->();
    $smtp->quit;
    return { queued => $queued };
}

# ---- the pure helpers --------------------------------------------------------------------------------------------

# a header block -> (lowercased name => unfolded value); the first of each name
sub parse_headers ($text) {
    $text //= '';
    $text =~ s/\r?\n[ \t]+/ /g;
    my %h;
    for my $l (split /\r?\n/, $text) { $h{lc $1} //= $2 if $l =~ /^([A-Za-z-]+):[ \t]*(.*?)\s*$/ }
    return %h;
}
# a MIME-encoded header value -> characters
# an X-Hearth-From-Chosen value: does it say the From was chosen? (Hearth::Mail::BlockLink::chosen_value, the milter's reading)
sub chosen_line ($v) { return (defined $v && $v =~ /^\s*(?:yes|true|1)\s*$/i) ? 1 : 0 }
sub decode_header ($v) { return undef unless defined $v; my $d = eval { Encode::decode('MIME-Header', $v) }; return $d // $v }

# one word as an IMAP string: quoted, or a literal when it is not plain ASCII (the search says CHARSET UTF-8)
sub imap_word ($w) {
    $w =~ s/[\x00-\x1f\x7f]//g;
    if ($w =~ /[^\x20-\x7e]/) { my $b = Encode::encode('UTF-8', $w); return '{' . length($b) . "}\r\n" . $b }
    $w =~ s/(["\\])/\\$1/g;
    return qq("$w");
}

# modified UTF-7 (IMAP folder names) <-> characters
sub utf7_decode ($s) {
    $s //= '';
    $s =~ s{&([^-]*)-}{ my $b = $1; $b eq '' ? '&' : do { $b =~ tr{,}{/}; $b .= '=' x ((4 - length($b) % 4) % 4); Encode::decode('UTF-16BE', MIME::Base64::decode_base64($b)) } }ge;
    return $s;
}
sub utf7_encode ($s) {
    $s //= '';
    return $s unless $s =~ /[&\x00-\x1f\x7f-\x{10ffff}]/;
    my $out = '';
    while (length $s) {
        if ($s =~ s/^([\x20-\x25\x27-\x7e]+)//) { $out .= $1; next }
        if ($s =~ s/^&//) { $out .= '&-'; next }
        $s =~ s/^([^\x20-\x7e]+)//;
        my $b = MIME::Base64::encode_base64(Encode::encode('UTF-16BE', $1), '');
        $b =~ s/=+$//; $b =~ tr{/}{,};
        $out .= "&$b-";
    }
    return $out;
}

# an RFC 5322 date ("Thu, 24 Dec 2026 10:40:12 +0100") -> epoch, or undef; an INTERNALDATE ("24-Dec-2026 10:40:12 +0100") too
my %MON = (jan => 0, feb => 1, mar => 2, apr => 3, may => 4, jun => 5, jul => 6, aug => 7, sep => 8, oct => 9, nov => 10, dec => 11);
my %ZONE = (UT => 0, GMT => 0, Z => 0, EST => -5, EDT => -4, CST => -6, CDT => -5, MST => -7, MDT => -6, PST => -8, PDT => -7);
sub parse_date ($d) {
    return undef unless defined $d && $d =~ /(\d{1,2})[- ]([A-Za-z]{3})[- ](\d{4})\s+(\d{1,2}):(\d\d)(?::(\d\d))?\s*(?:([+-])(\d\d):?(\d\d)|([A-Za-z]{1,4}))?/;
    my ($dd, $mon, $y, $h, $mi, $s, $sign, $oh, $om, $zone) = ($1, lc $2, $3, $4, $5, $6 // 0, $7, $8, $9, $10);
    return undef unless exists $MON{$mon};
    my $e = eval { timegm($s, $mi, $h, $dd, $MON{$mon}, $y) } // return undef;
    if (defined $sign) { $e -= ($sign eq '-' ? -1 : 1) * ($oh * 3600 + $om * 60) }
    elsif (defined $zone && exists $ZONE{ uc $zone }) { $e -= $ZONE{ uc $zone } * 3600 }
    return $e;
}

# HTML -> the text a person would read: scripts and styles gone, block ends as line breaks, tags out, the common entities back
sub strip_html ($h) {
    $h //= '';
    $h =~ s{<(script|style|head)\b.*?</\1\s*>}{ }gis;
    $h =~ s{<a\b([^>]*)>(.*?)</a\s*>}{anchor_text($1, $2)}gise;
    $h =~ s{<br\s*/?>|</(p|div|li|tr|h[1-6]|blockquote|pre)\s*>}{\n}gi;
    $h =~ s/<[^>]+>/ /g;
    for ($h) { s/&nbsp;/ /g; s/&lt;/</g; s/&gt;/>/g; s/&quot;/"/g; s/&#39;|&apos;/'/g; s/&#(\d+);/chr($1)/ge; s/&#x([0-9a-f]+);/chr(hex $1)/gie; s/&amp;/&/g }
    $h =~ s/[ \t]+/ /g; $h =~ s/ *\n */\n/g; $h =~ s/\n{3,}/\n\n/g; $h =~ s/^\s+|\s+$//g;
    return $h;
}

# bytes of an unknown character set as characters: UTF-8 when they are, else Latin-1 (every byte a character)
sub to_chars ($b) {
    $b //= '';
    my $copy = $b;
    my $d = eval { Encode::decode('UTF-8', $copy, Encode::FB_CROAK()) };
    return $d // Encode::decode('ISO-8859-1', $b);
}

# a link as plain text: "label (url)" -- the label alone when it is the address itself (or there is no usable address: none,
# a fragment, a script), the address alone in brackets for a label with no words (an image); mailto: is kept so a client can
# tell a mail address from a page. The entities of both are left for strip_html to decode with the rest.
sub anchor_text ($attrs, $inner) {
    my $url = '';
    $url = $1 // $2 // $3 if $attrs =~ /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i;
    $url =~ s/^\s+|\s+$//g; $url =~ s/[\r\n\t]//g;
    return $inner if !length $url || $url =~ /^#/ || $url =~ /^(?:javascript|data|vbscript):/i || $url =~ /[<>]/;
    (my $label = $inner) =~ s/<[^>]+>/ /g;
    $label =~ s/&nbsp;|\s+/ /g; $label =~ s/^\s+|\s+$//g;
    my $same = sub ($a, $b) { $a =~ s{/+$}{}; $b =~ s{/+$}{}; return lc $a eq lc $b };
    my $bare = $url =~ s/^mailto://ir =~ s/\?.*$//r;
    for my $l ($label, $label =~ s/&amp;/&/gr) { return $inner if $same->($l, $url) || $same->($l, $bare) || $same->($l =~ s{^https?://}{}ir, $url =~ s{^https?://}{}ir) }
    return length $label ? "$inner ($url)" : "($url)";
}

# the whole message, read for a person or a script: the headers decoded, the text (the first text/plain leaf, else
# the first text/html one with its tags stripped), and the attachments -- every leaf that is not that text: a part with a
# file name or marked attachment, or of another type -- each with its index (what mail-attachment takes), name, type and
# size, `content_id` (its Content-ID without the angle brackets, undef when none: what a cid: link in the HTML names) and
# `inline` (1 for a part marked inline, one inside a multipart/related without an attachment disposition or with a
# Content-ID, or one the HTML references by cid: -- an image the HTML shows -- else 0); `parts`
# holds the Email::MIME parts behind the attachments, in the same order, for the caller that wants the bytes. `html` is
# the first text/html leaf decoded to characters (undef when there is none): the message's own HTML, nothing cleaned.
# Needs Email::MIME (the mail feature's package libemail-mime-perl; the API's too).
sub parse_message ($raw) {
    require Email::MIME;
    my $msg = Email::MIME->new($raw);
    my %h = map { $_->[0] => decode_header(scalar $msg->header_raw($_->[1])) } ([ subject => 'Subject' ], [ from => 'From' ], [ to => 'To' ], [ cc => 'Cc' ], [ reply_to => 'Reply-To' ]);
    $h{$_} = undef for grep { defined $h{$_} && !length $h{$_} } keys %h;
    my %raw = map { $_->[0] => scalar($msg->header_raw($_->[1])) } ([ date => 'Date' ], [ message_id => 'Message-ID' ], [ in_reply_to => 'In-Reply-To' ], [ references => 'References' ]);
    $_ =~ s/\s+/ /g for grep { defined } values %raw;
    # where the message was delivered: every Delivered-To (Dovecot's LMTP writes the envelope recipient) and X-Original-To line, top first, as addresses
    my %dest = map { my $n = $_->[1]; ($_->[0] => do { my %s; [ grep { !$s{$_}++ } map { addresses_of($_) } $msg->header_raw($n) ] }) } ([ delivered_to => 'Delivered-To' ], [ original_to => 'X-Original-To' ]);
    my ($plain, $html, @att, @parts);
    my $n = 0;
    # the leaves in walk_parts' order (a part, then its subparts), each with whether a multipart/related holds it; and every
    # part with its IMAP section number (RFC 3501 6.4.5: a multipart's children 1, 2 ..., theirs 1.1, 1.2 ...; a message that is
    # not multipart is part 1) -- the tree `mime` describes and mail-part serves by id
    my (@leaves, @mime, %by_id);
    my $walk; $walk = sub ($p, $related, $id, $parent, $ptype) {
        my @sub = $p->subparts;
        my $ct = lc($p->content_type // 'text/plain');
        my ($type) = $ct =~ /^\s*([^;\s]+)/;
        $type //= 'text/plain';
        if (length $id) {
            my $row = { id => $id, parent => (length $parent ? $parent : undef), type => $type, multipart => (@sub ? 1 : 0), alternative => ($ptype eq 'multipart/alternative' ? 1 : 0) };
            push @mime, $row; $by_id{$id} = $p;
            $row->{leaf} = scalar @leaves unless @sub;
        }
        return push @leaves, [ $p, $related ] unless @sub;
        my $rel = $related || ($type eq 'multipart/related' ? 1 : 0);
        my $i = 0;
        $walk->($_, $rel, (length $id ? "$id." : '') . ++$i, $id, $type) for @sub;
    };
    my @top = $msg->subparts;
    $walk->($msg, 0, (@top ? '' : '1'), '', '');
    undef $walk;
    my %leaf_role;      # leaf number -> [ role, attachment index ]
    for my $leaf (@leaves) {
        my ($p, $related) = @$leaf;
        $n++;
        my $ct = lc($p->content_type // 'text/plain');
        my ($type) = $ct =~ /^\s*([^;\s]+)/;
        $type //= 'application/octet-stream';
        my $disp = $p->header_raw('Content-Disposition') // '';
        my $name = eval { $p->filename };
        $name = undef if defined $name && !length $name;
        my $is_text = $type =~ m{^text/(?:plain|html)$} && $disp !~ /^\s*attachment/i && !defined $name;
        if ($is_text && $type eq 'text/plain' && !defined $plain) { $plain = eval { $p->body_str } // $p->body; $leaf_role{ $n - 1 } = ['text'] }
        elsif ($is_text && $type eq 'text/html' && !defined $html) { $html = eval { $p->body_str } // to_chars($p->body); $leaf_role{ $n - 1 } = ['html'] }
        else {
            my $body = $p->body // '';
            push @parts, $p;
            my $cid = $p->header_raw('Content-ID');
            $cid =~ s/^\s*<?\s*|\s*>?\s*$//g if defined $cid;
            $cid = undef if defined $cid && !length $cid;
            my $inline = ($disp =~ /^\s*inline\b/i || ($related && (defined $cid || $disp !~ /^\s*attachment\b/i))) ? 1 : 0;
            push @att, { index => scalar(@att) + 1, name => (defined $name ? decode_header($name) : "part-$n"), type => $type, size => length $body, content_id => $cid, inline => $inline };
            $leaf_role{ $n - 1 } = [ 'attachment', $att[-1] ];
        }
    }
    # a part the HTML shows by cid: is inline whatever its Content-Disposition says (a sender may mark the image attachment)
    if (defined $html && grep { !$_->{inline} && defined $_->{content_id} } @att) {
        my %ref = map { (lc(s/%([0-9A-Fa-f]{2})/chr hex $1/ger) => 1) } $html =~ /\bcid:([^"'\s)>]+)/gi;
        $_->{inline} = 1 for grep { !$_->{inline} && defined $_->{content_id} && $ref{ lc $_->{content_id} } } @att;
    }
    my $text = defined $plain ? $plain : defined $html ? strip_html($html) : '';
    $text =~ s/\r\n/\n/g;
    return { %h, %raw, %dest, date_epoch => parse_date($raw{date}), text => $text, text_from => (defined $plain ? 'plain' : defined $html ? 'html' : 'none'), html => $html, attachments => \@att, parts => \@parts, size => length $raw,
             mime => [ map { mime_row($_, $by_id{ $_->{id} }, $leaf_role{ $_->{leaf} // -1 }) } @mime ], part_by_id => \%by_id };
}

# one row of the MIME tree (mail-read's `parts`): id (the IMAP section number), parent (null at the top), type, charset,
# encoding (the Content-Transfer-Encoding), size (the decoded bytes of a leaf; null for a multipart), disposition (inline,
# attachment or null), filename, content_id (without the angle brackets), inline, role (text: the part mail-read's `text`
# comes from; html: `html`'s; attachment: listed in `attachments`, `attachment` its index there; multipart: a container),
# alternative (a child of multipart/alternative: one of the same content's versions)
sub mime_row ($r, $p, $role) {
    my $ctype = $p->header_raw('Content-Type') // '';
    my ($cs) = $ctype =~ /\bcharset\s*=\s*"?([^";\s]+)/i;
    my $cte = $p->header_raw('Content-Transfer-Encoding');
    $cte = lc($cte =~ s/^\s+|\s+$//gr) if defined $cte;
    my $disp = $p->header_raw('Content-Disposition') // '';
    my ($d) = $disp =~ /^\s*(inline|attachment)\b/i;
    my $name = $r->{multipart} ? undef : eval { $p->filename };
    $name = undef if defined $name && !length $name;
    my $cid = $p->header_raw('Content-ID');
    $cid =~ s/^\s*<?\s*|\s*>?\s*$//g if defined $cid;
    $cid = undef if defined $cid && !length $cid;
    my ($rl, $att) = @{ $role // [] };
    $rl //= $r->{multipart} ? 'multipart' : 'attachment';
    return { id => $r->{id}, parent => $r->{parent}, type => $r->{type}, charset => (defined $cs ? lc $cs : undef), encoding => (defined $cte && length $cte ? $cte : undef),
             size => ($r->{multipart} ? undef : length($p->body // '')), disposition => (defined $d ? lc $d : undef), filename => (defined $name ? decode_header($name) : undef),
             content_id => $cid, inline => ($rl eq 'html' || $rl eq 'text' ? 1 : $att ? $att->{inline} : 0), role => $rl, attachment => ($att ? $att->{index} : undef),
             alternative => $r->{alternative} };
}

# the header section of a message's bytes: everything up to the first empty line (that line left out); the whole when there is none
sub header_section ($raw) {
    $raw //= '';
    return $raw =~ /\A(.*?\r?\n)\r?\n/s ? $1 : ($raw =~ /\A\r?\n/ ? '' : $raw);
}
# the header section as text, as received: folded lines kept, line ends LF, each line UTF-8 when its bytes are, else Latin-1
# (an encoded word stays as it was written: headers_list decodes)
sub headers_text ($hdr) {
    $hdr //= '';
    $hdr =~ s/\r\n/\n/g;
    return join '', map { to_chars($_) } split /(?<=\n)/, $hdr;
}
# the header section as a list, in order: { name, value } -- the value unfolded, its encoded words decoded, trimmed
sub headers_list ($hdr) {
    my $t = headers_text($hdr);
    $t =~ s/\n(?=[ \t])//g;
    my @l;
    for my $line (split /\n/, $t) {
        next unless $line =~ /^([^:\s][^:]*?)[ \t]*:[ \t]*(.*?)\s*$/;
        my ($name, $v) = ($1, $2);
        my $d = eval { Encode::decode('MIME-Header', $v) };
        push @l, { name => $name, value => $d // $v };
    }
    return \@l;
}

# a message to send: text/plain in UTF-8, the headers encoded, Date and Message-ID set; returns ($raw, $message_id).
#   compose(from => { address, name }, to => [..], cc => [..], bcc => [..] (a draft's: written as a Bcc line), subject => ..., text => ..., in_reply_to => ..., references => ..., now => epoch, host => for the Message-ID,
#           attachments => [ { name, type, body (bytes) }, ... ], headers => [ name => value, ... ] (extra lines))
# With attachments the message is multipart/mixed: the text first, then each file as its own part, base64, with the
# name on the Content-Type and the Content-Disposition (RFC 2231 `filename*=` beside an ASCII `filename=` when the
# name has characters outside ASCII, as mail-attachment serves one).
sub compose (%m) {
    require Email::MIME; require Email::MessageID; require Email::Date::Format;
    my $from = ref $m{from} eq 'HASH' ? $m{from} : { address => $m{from} };
    my ($host) = $m{host} // ($from->{address} =~ /@(.+)$/)[0] // 'localhost';
    my $mid = $m{message_id} // Email::MessageID->new(host => $host)->in_brackets;
    # the address lines are written here as RFC 5322 mailbox lists in ASCII (Hearth::Mail::Addresses::header: a name quoted
    # where it needs it, RFC 2047 when it is not ASCII) and set raw in their places after the message is made: Email::MIME's
    # own encoding of header_str turned every name with a comma into base64
    require Hearth::Mail::Addresses;
    my @lines = ([ From => [$from] ]);
    push @lines, [ To => $m{to} ] if ref $m{to} ne 'ARRAY' || @{ $m{to} };     # a draft may have no recipient yet
    push @lines, [ Cc => $m{cc} ] if ref $m{cc} eq 'ARRAY' && @{ $m{cc} };
    push @lines, [ Bcc => $m{bcc} ] if ref $m{bcc} eq 'ARRAY' && @{ $m{bcc} };      # a draft's alone: a message sent never carries one
    my @hdr = map { ($_->[0] => 'placeholder@example.invalid') } @lines;
    my $set = sub ($mime) { $mime->header_raw_set($_->[0] => Hearth::Mail::Addresses::header(ref $_->[1] eq 'ARRAY' ? $_->[1] : [ $_->[1] ])) for @lines; return $mime };
    push @hdr, 'Subject' => ($m{subject} // ''), 'Date' => Email::Date::Format::email_date($m{now} // time), 'Message-ID' => $mid;
    push @hdr, 'In-Reply-To' => $m{in_reply_to} if defined $m{in_reply_to} && length $m{in_reply_to};
    push @hdr, 'References' => $m{references} if defined $m{references} && length $m{references};
    push @hdr, @{ $m{headers} } if ref $m{headers} eq 'ARRAY';     # extra lines as [ name, value, ... ] (a draft's X-Hearth-From-Chosen)
    my $text = $m{text} // '';
    $text =~ s/\r?\n/\n/g;
    $text .= "\n" unless $text eq '' || $text =~ /\n\z/;
    my @att = @{ ref $m{attachments} eq 'ARRAY' ? $m{attachments} : [] };
    unless (@att) {
        my $mime = $set->(Email::MIME->create(header_str => \@hdr, attributes => { content_type => 'text/plain', charset => 'UTF-8', encoding => 'quoted-printable' }, body_str => $text));
        return ($mime->as_string, $mid);
    }
    my @parts = Email::MIME->create(attributes => { content_type => 'text/plain', charset => 'UTF-8', encoding => 'quoted-printable' }, body_str => $text);
    for my $a (@att) {
        my $type = ($a->{type} // '') =~ m{^[\w.+-]+/[\w.+-]+$} ? lc $a->{type} : 'application/octet-stream';
        my ($plain, $disp) = disposition_of($a->{name});
        # a forwarded message (message/rfc822) is carried as it is: RFC 2046 5.2.1 allows only 7bit, 8bit or binary for it
        # (base64 makes Dovecot and other programs show an empty envelope); a line past 998 bytes cannot be 8bit: octet-stream
        my ($enc, $body) = ('base64', $a->{body} // '');
        if ($type eq 'message/rfc822') {
            if (grep { length($_) > 998 } split /\r?\n/, $body, -1) { $type = 'application/octet-stream' }
            else { $enc = $body =~ /[^\x00-\x7f]/ ? '8bit' : '7bit' }
        }
        push @parts, Email::MIME->create(header => [ 'Content-Disposition' => $disp ], attributes => { content_type => $type, name => $plain, encoding => $enc }, body => $body);
    }
    my $mime = $set->(Email::MIME->create(header_str => \@hdr, attributes => { content_type => 'multipart/mixed' }, parts => \@parts));
    return ($mime->as_string, $mid);
}
# an attachment's name on the wire: ($ascii, $content_disposition) -- control characters, quotes and slashes out, the ASCII
# form in filename=, and the real name percent-encoded in filename*= when it holds a character outside ASCII (RFC 2231)
sub disposition_of ($name) {
    (my $plain = (defined $name && length $name) ? $name : 'attachment') =~ s/[\x00-\x1f\x7f"\\\/]/_/g;
    my $ascii = $plain =~ s/[^\x20-\x7e]/_/gr;
    my $disp = qq{attachment; filename="$ascii"};
    $disp .= "; filename*=UTF-8''" . (Encode::encode('UTF-8', $plain) =~ s/([^A-Za-z0-9._~-])/sprintf('%%%02X', ord $1)/ger) if $plain ne $ascii;
    return ($ascii, $disp);
}
# a To/Cc/From line from addresses: a bare address, or { address, name } with the name quoted when it needs it
sub address_line ($list) {
    my @out;
    for my $a (ref $list eq 'ARRAY' ? @$list : ($list)) {
        next unless defined $a;
        my ($addr, $name) = ref $a eq 'HASH' ? ($a->{address}, $a->{name}) : ($a, undef);
        next unless defined $addr && length $addr;
        if (defined $name && length($name =~ s/^\s+|\s+$//gr)) { (my $q = $name) =~ s/["\\]/\\$&/g; push @out, ($q =~ /^[A-Za-z0-9 !#\$%&'*+\/=?^_`{|}~.-]+$/ && $q !~ /[.]/ ? $q : qq("$q")) . " <$addr>" }
        else { push @out, $addr }
    }
    return join ', ', @out;
}
# the bare addresses of a header line ("Ann <a@example.com>, b@example.com" -> a@example.com, b@example.com), lower-cased
sub addresses_of ($line) {
    return () unless defined $line && length $line;
    my @a;
    if (eval { require Email::Address::XS; 1 }) { @a = map { $_->address } grep { $_->is_valid } Email::Address::XS->parse($line) }
    else { @a = $line =~ /<([^<>\s@]+@[^<>\s@]+)>/g; @a = grep { /^[^\s@]+@[^\s@]+$/ } map { s/^\s+|\s+$//gr } split /,/, $line unless @a }
    my %seen;
    return grep { !$seen{$_}++ } map { lc } @a;
}

# ---- the IMAP client: Mail::IMAPClient with a command that may carry several literals ---------------------------
# Words that are not ASCII go into a search as literals ({n}CRLF<bytes>); Mail::IMAPClient sends the first literal
# of a command and then the rest as one line, so a command with two or more is cut here into the parts around each,
# a continuation ("+") waited for after every marker.
package Hearth::Mail::Client::IMAP;
use v5.36;

# "a {3}\r\nabc b {2}\r\nde\r\n" -> ("a {3}\r\n", "abc b {2}\r\n", "de\r\n"): the marker of a literal is found only outside
# literals (the bytes of one are skipped by their count)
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
