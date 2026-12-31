# The mail abilities of the API (Hearth::API::Mail, docs/api.md "Mail") over a fake mail client and a fake identity
# store: the two-minute token minted for the call and deleted after it, the folders, the list with its paging and
# search, a message read with its text and attachments, an attachment's bytes, a message sent (the sender checked
# against the account's own addresses, the copy in Sent, the audit), moved, flagged, deleted to the Trash and from it,
# the usage; a read token refused on a write; the errors (no mail server known, a mailbox that will not open, a folder
# or message that is not there). Then the client's pure helpers: where the mail is, the headers, UTF-7, dates, HTML,
# the message parsed and composed.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Mail::Client;
use Hearth::API::Mail;
use JSON::PP ();
use MIME::Base64 ();
use Time::Local qw(timegm);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
plan skip_all => 'Email::MIME is not installed (apt install libemail-mime-perl)' unless eval { require Email::MIME; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{MOJO_LOG_LEVEL} = 'fatal';
$ENV{HEARTH_TLS_DIR} = "$FindBin::Bin/no-such-dir"; $ENV{HEARTH_CA_DIR} = "$FindBin::Bin/no-such-dir";
$ENV{HEARTH_FLEET_OVERVIEW} = "$FindBin::Bin/no-such-dir/fleet-overview.json";     # no master's file on this box: the overview is what a test hands in
my $EPOCH = timegm(12, 40, 9, 24, 11, 2026);     # 2026-12-24T09:40:12Z, the stamp the messages below carry
require Hearth::API::App;

# ---- the pure helpers -----------------------------------------------------------------------------------------------
{
    # where the mail is: api.mail_host, else search.mail_host, else webmail.mail_host, else the mail feature here (vip, else the
    # loopback), else the fleet overview's word, else nothing
    my $base = { base_domain => 'example.com', features => { api => { enabled => 1 } } };
    is Hearth::API::Mail::settings($base), undef, 'no mail anywhere: no settings';
    my $s = Hearth::API::Mail::settings({ %$base, features => { api => { mail_host => ' 198.51.100.141 ' } } });
    is_deeply [ @$s{qw(host name smtp_name ca_path)} ], [ '198.51.100.141', 'imap.example.com', 'smtp.example.com', '/etc/ssl/certs' ], 'an address: the certificate names are imap./smtp.<base_domain>';
    ok !defined $s->{ca_file}, 'no Hearth CA on this box: the system store';
    $s = Hearth::API::Mail::settings({ %$base, features => { api => { mail_host => 'Mail.Example.net' } } });
    is_deeply [ @$s{qw(host name smtp_name)} ], [ 'mail.example.net', 'mail.example.net', 'mail.example.net' ], 'a host name is its own certificate name';
    $s = Hearth::API::Mail::settings({ %$base, features => { api => { mail_host => '198.51.100.141', mail_name => 'imap.example.net', smtp_name => 'out.example.net' } } });
    is_deeply [ @$s{qw(name smtp_name)} ], [ 'imap.example.net', 'out.example.net' ], 'the names may be set';
    is Hearth::API::Mail::settings({ %$base, features => { api => {}, search => { mail_host => '198.51.100.9' }, webmail => { mail_host => '198.51.100.10' } } })->{host}, '198.51.100.9', 'the search daemon\'s mail_host is the next default';
    is Hearth::API::Mail::settings({ %$base, features => { api => {}, webmail => { mail_host => ' 198.51.100.10 ' }, mail => { enabled => 1, vip => '198.51.100.241' } } })->{host}, '198.51.100.10', 'then webmail\'s (a webmail node knows the mail server)';
    is Hearth::API::Mail::settings({ %$base, features => { api => {}, mail => { enabled => 1, vip => '198.51.100.241' } } })->{host}, '198.51.100.241', 'then the mail feature\'s vip';
    is Hearth::API::Mail::settings({ %$base, features => { api => {}, mail => { enabled => 1 } } })->{host}, '127.0.0.1', 'a mail node without a vip: the loopback (its certificate carries imap.<base_domain>)';
    is Hearth::API::Mail::settings({ %$base, features => { api => {}, mail => { enabled => 0, vip => '198.51.100.241' } } }), undef, 'a mail feature that is off counts for nothing';

    # the fleet overview's word (overview_mail_host): the mail vip a reachable mail node holds, else a mail vip anyone reports,
    # else the first mail node's own address; rows that are unreachable, without mail, or with mail off or down count for nothing
    my $T = JSON::PP::true; my $F = JSON::PP::false;
    my $row = sub ($node, $state, @vips) { { node => $node, hostname => $node =~ s/\..*//r, reachable => $T, features => { mail => { state => $state }, web => { state => 'ok' } }, vips => \@vips } };
    my $vip = sub ($held, $address = '198.51.100.241') { { feature => 'mail', address => $address, held => $held ? $T : $F } };
    my $ov = { generated_at => time, features => [qw(mail web)], nodes => [
        { node => '198.51.100.1', reachable => $F, error => 'no answer', features => {} },
        $row->('198.51.100.11', 'ok'),                                                           # a web node: no mail
        $row->('198.51.100.21', 'ok', $vip->(0)), $row->('198.51.100.22', 'problem', $vip->(1), { feature => 'web', address => '198.51.100.240', held => $T }), $row->('198.51.100.23', 'ok', $vip->(0)) ] };
    delete $ov->{nodes}[1]{features}{mail};
    is Hearth::API::Mail::overview_mail_host($ov), '198.51.100.241', 'the mail vip the holder reports, whoever holds it and whatever the doctor says of the node';
    $_->{vips}[0]{held} = $F for @{ $ov->{nodes} }[2 .. 4];
    is Hearth::API::Mail::overview_mail_host($ov), '198.51.100.241', 'nobody holds it right now (a failover): still the vip -- it stays the pool\'s address';
    $_->{vips} = [] for @{ $ov->{nodes} }[2 .. 4];
    is Hearth::API::Mail::overview_mail_host($ov), '198.51.100.21', 'no vip anywhere: the first reachable mail node\'s own address';
    $ov->{nodes}[2]{reachable} = $F; $ov->{nodes}[3]{features}{mail}{state} = 'down';
    is Hearth::API::Mail::overview_mail_host($ov), '198.51.100.23', 'an unreachable node and one whose mail is down are passed over';
    $ov->{nodes}[4]{features}{mail}{state} = 'off';
    is Hearth::API::Mail::overview_mail_host($ov), undef, 'no mail node left: nothing';
    is Hearth::API::Mail::overview_mail_host({}), undef, 'no overview at all: nothing'; is Hearth::API::Mail::overview_mail_host(undef), undef;

    # settings() asks the overview only when the config names nothing, and keeps its answer a minute
    my $reads = 0; my $answer = { nodes => [ $row->('198.51.100.21', 'ok', $vip->(1)) ] };
    my $get = sub { $reads++; return $answer };
    Hearth::API::Mail::forget_fleet();
    my $now = 1_800_000_000;
    is Hearth::API::Mail::settings({ %$base, features => { api => {}, search => { mail_host => '198.51.100.9' } } }, overview => $get, now => $now)->{host}, '198.51.100.9', 'a host from the config: the overview is not asked'; is $reads, 0;
    $s = Hearth::API::Mail::settings($base, overview => $get, now => $now);
    is_deeply [ @$s{qw(host name smtp_name)} ], [ '198.51.100.241', 'imap.example.com', 'smtp.example.com' ], 'nothing in the config: the vip from the overview, the names imap./smtp.<base_domain>'; is $reads, 1, 'one read';
    $answer = { nodes => [] };
    is Hearth::API::Mail::settings($base, overview => $get, now => $now + 59)->{host}, '198.51.100.241', 'the answer is kept for a minute'; is $reads, 1, 'no second read within it';
    is Hearth::API::Mail::settings($base, overview => $get, now => $now + 60), undef, 'a minute on, the overview is read again: no mail node now, nothing'; is $reads, 2;
    is Hearth::API::Mail::settings($base, overview => $get, now => $now + 90), undef, 'nothing is kept as well'; is $reads, 2, 'so a node that knows nothing does not read the overview on every call';
    $answer = { nodes => [ $row->('198.51.100.22', 'ok') ] };
    Hearth::API::Mail::forget_fleet();
    is Hearth::API::Mail::settings($base, overview => $get, now => $now + 90)->{host}, '198.51.100.22', 'forgotten, read again: a mail node without a vip is its own address'; is $reads, 3;
    $get = sub { die "the database is away\n" };
    Hearth::API::Mail::forget_fleet();
    is Hearth::API::Mail::settings($base, overview => $get, now => $now), undef, 'an overview that cannot be read is none';
    is Hearth::API::Mail::settings($base), undef, 'no overview given (a plain config read): the config alone';
    Hearth::API::Mail::forget_fleet();

    my %h = Hearth::Mail::Client::parse_headers("Subject: a\r\n b\r\nFrom: Ann <a\@example.com>\r\nTo: z\r\n\r\n");
    is_deeply \%h, { subject => 'a b', from => 'Ann <a@example.com>', to => 'z' }, 'a header block, unfolded';
    is Hearth::Mail::Client::decode_header('=?UTF-8?B?aMOpbGxv?='), "h\x{e9}llo", 'a MIME-encoded header decoded';
    is Hearth::Mail::Client::utf7_decode('Sent &- Items &AOk-t&AOk-'), "Sent & Items \x{e9}t\x{e9}", 'folder names: modified UTF-7 in';
    is Hearth::Mail::Client::utf7_encode("Sent & Items \x{e9}t\x{e9}"), 'Sent &- Items &AOk-t&AOk-', '... and out';
    is Hearth::Mail::Client::utf7_encode('INBOX/Plain'), 'INBOX/Plain', 'ASCII is left as it is';
    is Hearth::Mail::Client::utf7_decode(Hearth::Mail::Client::utf7_encode("\x{65e5}\x{672c}")), "\x{65e5}\x{672c}", 'a round trip';
    is Hearth::Mail::Client::imap_word('pie'), '"pie"', 'a word quoted'; is Hearth::Mail::Client::imap_word("caf\x{e9}"), "{5}\r\ncaf\xc3\xa9", 'a word that is not ASCII is a literal';
    is Hearth::Mail::Client::parse_date('Thu, 24 Dec 2026 10:40:12 +0100'), $EPOCH, 'an RFC 5322 date with an offset';
    is Hearth::Mail::Client::parse_date('24-Dec-2026 09:40:12 +0000'), $EPOCH, 'an INTERNALDATE';
    is Hearth::Mail::Client::parse_date('Thu, 24 Dec 2026 04:40:12 EST'), $EPOCH, 'a zone by name';
    is Hearth::Mail::Client::parse_date('Thu, 24 Dec 2026 09:40 GMT'), $EPOCH - 12, 'no seconds';
    is Hearth::Mail::Client::parse_date('yesterday'), undef, 'nonsense is nothing';
    is Hearth::Mail::Client::strip_html('<html><head><style>p{}</style></head><body><p>Hi &amp; bye</p><script>x()</script><div>Next&nbsp;line<br>more</div></body></html>'), "Hi & bye\nNext line\nmore", 'HTML to the text a person reads';
    is Hearth::Mail::Client::address_line([ { address => 'a@example.com', name => 'Ann' }, 'b@example.com', { address => 'c@example.com', name => 'Smith, John' } ]), 'Ann <a@example.com>, b@example.com, "Smith, John" <c@example.com>', 'address lines: a name quoted when it needs it';
    is_deeply [ Hearth::Mail::Client::addresses_of('Ann <A@Example.com>, "B, C" <b@example.com>, b@example.com') ], [ 'a@example.com', 'b@example.com' ], 'the bare addresses of a line, lower-cased, once each';
    is_deeply [ Hearth::Mail::Client::IMAP::split_literals("1 SEARCH SUBJECT {5}\r\ncaf\xc3\xa9 FROM {5}\r\ncaf\xc3\xa9\r\n") ], [ "1 SEARCH SUBJECT {5}\r\n", "caf\xc3\xa9 FROM {5}\r\n", "caf\xc3\xa9\r\n" ], 'a command with several literals is cut after each marker';
    is Hearth::Mail::Client::xoauth2('ann@example.com', 'tok'), 'dXNlcj1hbm5AZXhhbXBsZS5jb20BYXV0aD1CZWFyZXIgdG9rAQE=', 'the XOAUTH2 line';
    is_deeply Hearth::Mail::Client::parse_quota("* QUOTAROOT \"INBOX\" \"User quota\"\r\n", "* QUOTA \"User quota\" (STORAGE 3072 1073741824 MESSAGE 12 0)\r\n", "7 OK Getquotaroot completed\r\n"), { bytes => 3145728, limit_bytes => 1099511627776 }, 'a GETQUOTAROOT answer: STORAGE used and limit, kilobytes to bytes';
    is_deeply Hearth::Mail::Client::parse_quota("* QUOTA \"User quota\" (STORAGE 10 0)\r\n"), { bytes => 10240, limit_bytes => undef }, 'a limit of 0 is none';
    is Hearth::Mail::Client::parse_quota("* QUOTAROOT \"INBOX\"\r\n", "7 OK done\r\n"), undef, 'no root, no quota';
}
# a message composed: UTF-8 text, the headers encoded, Date and Message-ID set; and parsed back
my ($raw, $mid) = Hearth::Mail::Client::compose(from => { address => 'shop@ann.example.com', name => 'Ann' }, to => ['bob@example.com'], cc => ['c@example.com'], subject => "H\x{e9}llo", text => "Caf\x{e9}?\r\nYes", in_reply_to => '<p1@example.com>', references => '<p1@example.com>', now => $EPOCH);
like $mid, qr/^<[^@\s]+\@ann\.example\.com>$/, 'the Message-ID is made at the sender\'s domain';
(my $lines = $raw) =~ s/\r\n/\n/g;     # the wire's CRLF, for the line checks
like $lines, qr/^From: Ann <shop\@ann\.example\.com>$/m, 'From with the name'; like $lines, qr/^To: bob\@example\.com$/m; like $lines, qr/^Cc: c\@example\.com$/m;
like $lines, qr/^Subject: =\?UTF-8\?/m, 'the subject encoded'; like $lines, qr/^Date: Thu, 24 Dec 2026 /m, 'the Date set'; like $lines, qr/^In-Reply-To: <p1\@example\.com>$/m; like $lines, qr/^Message-ID: \Q$mid\E$/m;
like $lines, qr/^Content-Type: text\/plain; charset=UTF-8$/mi, 'plain text in UTF-8'; like $lines, qr/^Content-Transfer-Encoding: quoted-printable$/m;
{
    my $m = Hearth::Mail::Client::parse_message($raw);
    is $m->{subject}, "H\x{e9}llo", 'parsed back: the subject decoded'; is $m->{from}, 'Ann <shop@ann.example.com>'; is $m->{text}, "Caf\x{e9}?\nYes\n", 'the text, line ends normalised';
    is $m->{text_from}, 'plain'; is_deeply $m->{attachments}, [], 'no attachments'; is $m->{date_epoch}, $EPOCH, 'the date as an epoch'; is $m->{in_reply_to}, '<p1@example.com>';
}
# composed with attachments: multipart/mixed, the text first, each file base64 with its name (RFC 2231 for one outside ASCII), read back
{
    my ($r2) = Hearth::Mail::Client::compose(from => { address => 'ann@example.com', name => 'Ann' }, to => ['bob@example.com'], subject => 'Files', text => "Two files.\n", now => $EPOCH,
                                             attachments => [ { name => 'a.pdf', type => 'application/pdf', body => "%PDF-1.4\n\x00\xff" }, { name => "r\x{e9}sum\x{e9}.txt", type => 'text/plain', body => 'cv' }, { name => undef, type => 'nonsense', body => 'z' } ]);
    my $m = Hearth::Mail::Client::parse_message($r2);
    is $m->{text}, "Two files.\n", 'the text part first'; is $m->{text_from}, 'plain';
    is_deeply $m->{attachments}, [ { index => 1, name => 'a.pdf', type => 'application/pdf', size => 11, content_id => undef, inline => 0 }, { index => 2, name => "r\x{e9}sum\x{e9}.txt", type => 'text/plain', size => 2, content_id => undef, inline => 0 }, { index => 3, name => 'attachment', type => 'application/octet-stream', size => 1, content_id => undef, inline => 0 } ], 'three attachments: names decoded, a bad type is octet-stream, no name is "attachment"';
    is $m->{parts}[0]->body, "%PDF-1.4\n\x00\xff", 'the bytes survive base64';
    (my $flat = $r2) =~ s/\r?\n[ \t]+/ /g;     # the headers unfolded (Email::MIME folds a long one at the semicolon)
    like $flat, qr/^Content-Disposition: attachment; filename="r_sum_\.txt"; filename\*=UTF-8''r%C3%A9sum%C3%A9\.txt\r?$/m, 'RFC 2231 beside an ASCII filename';
    like $flat, qr/^Content-Type: application\/pdf; name="?a\.pdf"?/m, 'the name on the Content-Type too';
    is_deeply [ Hearth::Mail::Client::disposition_of("a/b\\c\"d\x{e9}.txt") ], [ 'a_b_c_d_.txt', "attachment; filename=\"a_b_c_d_.txt\"; filename*=UTF-8''a_b_c_d%C3%A9.txt" ], 'slashes, backslashes and quotes become underscores';
}
# a multipart message: text and html alternatives, a PDF attached, an inline image with a name -- the text is the plain part, the files are listed
my $mixed = join "\r\n",
    'From: Ann <ann@example.com>', 'To: you@example.com', 'Subject: Menu', 'Date: Thu, 24 Dec 2026 10:40:12 +0100', 'Message-ID: <m1@example.com>', 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="outer"', '',
    '--outer', 'Content-Type: multipart/alternative; boundary="inner"', '',
    '--inner', 'Content-Type: text/plain; charset=UTF-8', '', 'See the menu.', '--inner', 'Content-Type: text/html; charset=UTF-8', '', '<p>See the <b>menu</b>.</p>', '--inner--',
    '--outer', 'Content-Type: application/pdf; name="menu.pdf"', 'Content-Disposition: attachment; filename="menu.pdf"', 'Content-Transfer-Encoding: base64', '', 'JVBERi0xLjQK', '--outer', 'Content-Type: image/png', 'Content-Disposition: inline; filename="logo.png"', 'Content-Transfer-Encoding: base64', '', 'iVBORw0KGgo=', '--outer--', '';
{
    my $m = Hearth::Mail::Client::parse_message($mixed);
    is $m->{text}, 'See the menu.', 'the plain alternative is the text (the line end before the boundary is the boundary\'s)'; is $m->{text_from}, 'plain';
    is_deeply $m->{attachments}, [ { index => 1, name => 'menu.pdf', type => 'application/pdf', size => 9, content_id => undef, inline => 0 }, { index => 2, name => 'logo.png', type => 'image/png', size => 8, content_id => undef, inline => 1 } ], 'the attachments, indexed, with name, type and size (and inline for the one marked so)';
    # an image marked attachment that the HTML shows by cid: inline all the same (the iOS app's report, 2026-12-29); a PDF with a Content-ID nobody references stays an attachment
    my $cid = join "\r\n", 'From: a@example.com', 'Subject: x', 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="o"', '',
        '--o', 'Content-Type: text/html; charset=UTF-8', '', '<p>Hi</p><img src="cid:Pic%401@Example.com">',
        '--o', 'Content-Type: image/png; name="pic.png"', 'Content-Disposition: attachment; filename="pic.png"', 'Content-ID: <pic@1@example.com>', 'Content-Transfer-Encoding: base64', '', 'iVBORw0KGgo=',
        '--o', 'Content-Type: application/pdf; name="a.pdf"', 'Content-Disposition: attachment; filename="a.pdf"', 'Content-ID: <unused@example.com>', 'Content-Transfer-Encoding: base64', '', 'JVBERi0xLjQK', '--o--', '';
    is_deeply [ map { $_->{inline} } @{ Hearth::Mail::Client::parse_message($cid)->{attachments} } ], [ 1, 0 ], 'referenced by cid: (escaped, any case) inline though marked attachment; an unreferenced Content-ID not';
    is $m->{html}, '<p>See the <b>menu</b>.</p>', 'the html alternative beside the text';
    is $m->{parts}[0]->body, "%PDF-1.4\n", 'the bytes behind an attachment';
    my $html_only = "From: a\@example.com\r\nTo: b\@example.com\r\nSubject: x\r\nContent-Type: text/html\r\n\r\n<div>Only <i>HTML</i> here</div>\r\n";
    my $h = Hearth::Mail::Client::parse_message($html_only);
    is $h->{text}, 'Only HTML here', 'HTML alone: the tags stripped'; is $h->{text_from}, 'html'; is $h->{date_epoch}, undef, 'no Date header';
}

# ---- the fakes --------------------------------------------------------------------------------------------------------
{
    package FakeStore;
    # api_token_resolve as the store answers it; address_kind by the store's rule for ann (her address, her domain ann.example.com, her aliases);
    # create/delete_oauth_token record what the API minted
    my %ann = (account_id => 1, email => 'ann@example.com', display_name => 'Ann', roles => ['user'], status => 'active');
    sub new { bless { tokens => { ('r' x 48) => { %ann, kind => 'personal', scope => 'read', name => 'phone', session_id => undef }, ('w' x 48) => { %ann, kind => 'session', scope => 'write', name => undef, session_id => 's1' } },
                      minted => [], dropped => [], audit => [], aliases => { 'news@example.com' => { enabled => 1 }, 'old@example.com' => { enabled => 0 }, '@catch.example.com' => { enabled => 1 } } }, shift }
    sub api_token_resolve ($self, $raw) { my $t = $self->{tokens}{$raw} or return undef; return { %$t } }
    sub find ($self, $email) { return lc $email eq 'ann@example.com' ? { %ann, created_at => '2026-12-01 09:00:00+00' } : undef }
    sub create_oauth_token ($self, %t) { die "no database\n" if $self->{no_db}; push @{ $self->{minted} }, { %t }; 1 }
    sub delete_oauth_token ($self, $raw) { push @{ $self->{dropped} }, $raw; 1 }
    sub aliases_of ($self, $id) { return map { { address => $_, enabled => $self->{aliases}{$_}{enabled}, forward_to => undef } } sort keys %{ $self->{aliases} } }
    sub find_alias ($self, $address) { return undef }
    sub address_kind ($self, $id, $address, $domains = undef) {
        my $a = lc $address;
        return { kind => 'primary' } if $a eq 'ann@example.com';
        return undef if $a eq 'bob@example.com';
        return { kind => 'alias', alias => $self->{aliases}{$a} } if $self->{aliases}{$a};
        my ($dom) = $a =~ /@(.+)$/;
        return { kind => 'catchall' } if $self->{aliases}{"\@$dom"};
        return { kind => 'domain' } if $dom eq 'ann.example.com';
        return undef;
    }
    sub _audit ($self, $id, $event, $details) { push @{ $self->{audit} }, { account_id => $id, event => $event, details => { %$details } }; 1 }
    sub count_sessions ($self) { 1 }
    sub dbh { undef }

    package FakeMail;
    # Hearth::Mail::Client with a mailbox in memory: folders => { name => { attrs, messages => { uid => { raw, flags } } } }
    sub new ($class, %o) { my $s = bless { log => [], sent => [], %o }, $class; $s->{folders} //= {}; return $s }
    sub login ($s, $email, $tok) { push @{ $s->{log} }, "login $email"; $s->{token} = $tok; die "could not sign in to the mail server\n" if $s->{bad_login}; 1 }
    sub logout ($s) { push @{ $s->{log} }, 'logout'; 1 }
    sub folders ($s) { return map { { name => $_, attrs => [ @{ $s->{folders}{$_}{attrs} // [] } ] } } sort keys %{ $s->{folders} } }
    sub mailboxes ($s) {
        my @o;
        for my $f ($s->folders) { my $m = $s->{folders}{ $f->{name} }{messages} // {}; push @o, { name => Hearth::Mail::Client::utf7_decode($f->{name}), raw => $f->{name}, role => Hearth::Mail::Client::role_of($f), messages => scalar(keys %$m), unseen => scalar(grep { !grep { $_ eq '\Seen' } @{ $_->{flags} } } values %$m) } }
        return sort { ($a->{role} // 'zz') cmp ($b->{role} // 'zz') } @o;
    }
    sub _f ($s, $name) { my $f = $s->{folders}{$name} or die "no mailbox named " . Hearth::Mail::Client::utf7_decode($name) . "\n"; $s->{cur} = $name; return $f }
    sub open ($s, $name) { push @{ $s->{log} }, "examine $name"; return scalar keys %{ $s->_f($name)->{messages} } }
    sub select ($s, $name) { push @{ $s->{log} }, "select $name"; return scalar keys %{ $s->_f($name)->{messages} } }
    sub uids ($s, %o) {
        push @{ $s->{log} }, 'uids ' . join(' ', map { "$_=$o{$_}" } sort keys %o);
        my $m = $s->{folders}{ $s->{cur} }{messages};
        my @u = reverse sort { $a <=> $b } keys %$m;
        @u = grep { $_ < $o{before} } @u if defined $o{before};
        @u = grep { !grep { lc eq '\\seen' } @{ $m->{$_}{flags} // [] } } @u if $o{unseen};
        @u = grep { my $r = $m->{$_}{raw}; my $q = $o{q}; (grep { index(lc $r, lc $_) >= 0 } split ' ', $q) == split(' ', $q) } @u if defined $o{q};
        return \@u;
    }
    sub status ($s, $name) { my $f = $s->{folders}{$name} or die "no mailbox named " . Hearth::Mail::Client::utf7_decode($name) . "\n"; my @u = sort { $a <=> $b } keys %{ $f->{messages} }; push @{ $s->{log} }, "status $name";
                            return { messages => scalar @u, unseen => scalar(grep { !grep { $_ eq '\Seen' } @{ $f->{messages}{$_}{flags} } } @u), uidvalidity => $f->{uidvalidity} // 1700000000, uidnext => ($f->{uidnext} // ((@u ? $u[-1] : 0) + 1)) } }
    sub uids_from ($s, $uid, %o) { my @u = sort { $a <=> $b } grep { $_ >= $uid } keys %{ $s->{folders}{ $s->{cur} }{messages} }; push @{ $s->{log} }, "uids_from $uid"; splice @u, $o{limit} if defined $o{limit} && @u > $o{limit}; return \@u }
    sub subscribed ($s) { return $s->{subscribed} // [ sort keys %{ $s->{folders} } ] }
    sub summaries ($s, @uids) {
        my $m = $s->{folders}{ $s->{cur} }{messages};
        return map { my $e = $m->{$_}; my ($hdr) = split /\r\n\r\n/, $e->{raw}; my %h = Hearth::Mail::Client::parse_headers($hdr);
                     { uid => $_, internal => '24-Dec-2026 09:40:12 +0000', size => length $e->{raw}, flags => [ @{ $e->{flags} } ], subject => $h{subject}, from => $h{from}, to => $h{to}, cc => $h{cc}, bcc => $h{bcc}, date => $h{date}, message_id => $h{'message-id'}, content_type => $h{'content-type'} } } grep { $m->{$_} } @uids;
    }
    sub message ($s, $uid) { my $e = $s->{folders}{ $s->{cur} }{messages}{$uid} or die "no such message\n"; return $e->{raw} }
    sub flags ($s, $uid) { my $e = $s->{folders}{ $s->{cur} }{messages}{$uid} or return undef; return [ @{ $e->{flags} } ] }
    sub set_flags ($s, $uid, %o) { my $e = $s->{folders}{ $s->{cur} }{messages}{$uid}; my %f = map { $_ => 1 } @{ $e->{flags} }; $f{$_} = 1 for @{ $o{add} // [] }; delete $f{$_} for @{ $o{remove} // [] }; $e->{flags} = [ sort keys %f ]; 1 }
    sub ensure_folder ($s, $name) { $s->{folders}{$name} //= { attrs => [], messages => {} }; push @{ $s->{log} }, "ensure $name"; return $name }
    sub special ($s, $use) { my ($f) = grep { grep { $_ eq lc $use } @{ $_->{attrs} } } $s->folders; return $f ? $f->{name} : undef }
    sub move ($s, $uid, $to) { my $e = delete $s->{folders}{ $s->{cur} }{messages}{$uid}; $s->ensure_folder($to); my $new = 1 + (sort { $b <=> $a } keys %{ $s->{folders}{$to}{messages} }, 100)[0]; $s->{folders}{$to}{messages}{$new} = $e; push @{ $s->{log} }, "move $uid $to"; return $new }
    sub destroy ($s, $uid) { delete $s->{folders}{ $s->{cur} }{messages}{$uid}; push @{ $s->{log} }, "destroy $uid"; 1 }
    # the new message takes the next uid (501 in an empty folder); no_appenduid: the server does not say it (no UIDPLUS), as find() must then
    sub append ($s, $folder, $raw, @flags) { $s->ensure_folder($folder); my $m = $s->{folders}{$folder}{messages}; my $uid = 1 + (sort { $b <=> $a } keys %$m, 500)[0]; $m->{$uid} = { raw => $raw, flags => [@flags] }; push @{ $s->{log} }, "append $folder " . join(' ', @flags); return $s->{no_appenduid} ? undef : $uid }
    sub find ($s, $criteria, %o) { push @{ $s->{log} }, "find $criteria"; my ($mid) = $criteria =~ /^HEADER Message-ID "(.+)"$/ or return []; my $m = $s->{folders}{ $s->{cur} }{messages}; return [ reverse sort { $a <=> $b } grep { $m->{$_}{raw} =~ /^Message-ID: \Q$mid\E\r?$/mi } keys %$m ] }
    sub quota ($s) { return $s->{quota} }
    sub send ($s, %m) { push @{ $s->{log} }, 'send'; die "the mail server refused a recipient: 550 5.1.1 <nobody\@example.com>: Recipient address rejected\n" if grep { $_ eq 'nobody@example.com' } @{ $m{to} }; die "the mail server did not answer on the submission port\n" if $s->{smtp_down}; die "the mail server did not take the message: 552 5.3.4 Message size exceeds fixed limit\n" if $s->{too_big}; push @{ $s->{sent} }, { %m }; return { queued => '2.0.0 Ok: queued as 4F2B1C0D3E' } }
}
my $msg1 = "From: Bob <bob\@example.com>\r\nTo: ann\@example.com\r\nSubject: =?UTF-8?B?THVuY2g/?=\r\nDate: Thu, 24 Dec 2026 10:40:12 +0100\r\nMessage-ID: <l1\@example.com>\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nNoon?\r\n";
sub mailbox () {
    return { INBOX => { attrs => [], messages => { 1 => { raw => "From: a\@example.com\r\nTo: ann\@example.com\r\nSubject: old\r\nDate: Mon, 1 Dec 2026 08:00:00 +0000\r\n\r\nfirst\r\n", flags => ['\Seen'] },
                                                   2 => { raw => $msg1, flags => [] }, 3 => { raw => $mixed =~ s/you\@example\.com/ann\@example.com/r, flags => ['\Seen', '\Flagged'] } } },
             Sent => { attrs => ['\sent'], messages => {} }, Trash => { attrs => ['\trash'], messages => { 7 => { raw => "Subject: junk\r\n\r\nx\r\n", flags => [] } } },
             Lists => { attrs => [], messages => {} } };
}

{ package FakeRelay; sub new ($class, $ov) { bless { ov => $ov }, $class } sub overview ($self) { return $self->{ov} } }
my $store = FakeStore->new;
my $mail = FakeMail->new(folders => mailbox(), quota => { bytes => 3145728, limit_bytes => 1073741824 });
my @made;
my $t = Test::Mojo->new('Hearth::API::App');
my $app = $t->app;
$app->hearth({ base_domain => 'example.com', features => { api => { enabled => 1, mail_host => '198.51.100.141' }, identity => {}, web => {}, mail => { enabled => 1, domains => ['example.com'] } } });
$app->identity($store);
$app->mail_client(sub (%o) { push @made, { %o }; return $mail });
my $R = { Authorization => 'Bearer ' . ('r' x 48) };
my $W = { Authorization => 'Bearer ' . ('w' x 48) };

# ---- the records are registered
ok((grep { $_->{id} eq 'mail-send' && $_->{path} eq '/mail/send' && $_->{scope} eq 'write' && $_->{status} == 202 } @{ $app->abilities }), 'the mail abilities are registered from the contract');
is scalar(grep { $_->{path} =~ m{^/mail/} } @{ $app->abilities }), 23, 'twenty-three of them (the recipient suggestions, what came since, the three of the drafts, the identities and the webmail\'s identities\' five, the whole message, one part and the headers among them)';

# ---- the mailboxes, and the token's life
$t->get_ok('/api/v1/mail/mailboxes' => $R)->status_is(200)->json_is('/total', 4)->json_is('/items/0/name', 'INBOX')->json_is('/items/0/role', 'inbox')->json_is('/items/0/messages', 3)->json_is('/items/0/unseen', 1)
  ->json_is('/items/1/role', 'sent')->json_is('/items/2/role', 'trash')->json_is('/items/3/name', 'Lists')->json_is('/items/3/role', undef);
is scalar @{ $store->{minted} }, 1, 'one token minted for the call';
my $tok = $store->{minted}[0];
is_deeply [ @$tok{qw(kind client_id session_id account_id seconds)} ], [ 'access', 'hearth-api', undef, 1, 120 ], 'an access token of hearth-api, no session, two minutes';
ok !exists $tok->{scope}, 'no scope named (the column\'s default): it is not an API token -- no session, so the resolver never takes it';
is_deeply $store->{dropped}, [ $tok->{token} ], 'and deleted when the call was answered';
is $mail->{token}, $tok->{token}, 'the client signed in with it';
is_deeply [ @{ $made[0] }{qw(host name smtp_name timeout)} ], [ '198.51.100.141', 'imap.example.com', 'smtp.example.com', 20 ], 'the client made from the settings';
is_deeply [ grep { /^(login|logout)/ } @{ $mail->{log} } ], [ 'login ann@example.com', 'logout' ], 'signed in as the person, signed out after';
$t->get_ok('/api/v1/mail/mailboxes' => $W)->status_is(200)->json_is('/total', 4); is scalar @{ $store->{minted} }, 2, 'a session token mints one too'; is $store->{minted}[1]{session_id}, undef, 'still bound to no session';
$t->get_ok('/api/v1/mail/mailboxes')->status_is(401)->json_is('/error', 'not signed in');

# ---- the list: newest first, paging, the search, the shape of a row
$t->get_ok('/api/v1/mail/messages' => $R)->status_is(200)->json_is('/mailbox', 'INBOX')->json_is('/total', 3)->json_is('/next', undef)
  ->json_is('/items/0/uid', 3)->json_is('/items/0/has_attachments', JSON::PP::true)->json_is('/items/0/flags/flagged', JSON::PP::true)->json_is('/items/0/flags/seen', JSON::PP::true)
  ->json_is('/items/1/uid', 2)->json_is('/items/1/subject', 'Lunch?')->json_is('/items/1/from', 'Bob <bob@example.com>')->json_is('/items/1/date', '2026-12-24T09:40:12Z')->json_is('/items/1/flags/seen', JSON::PP::false)->json_is('/items/1/has_attachments', JSON::PP::false)
  ->json_is('/items/2/uid', 1)->json_is('/items/2/date', '2026-12-01T08:00:00Z');
ok !exists $t->tx->res->json->{items}[1]{text}, 'a row carries no body';
$t->get_ok('/api/v1/mail/messages?limit=2' => $R)->status_is(200)->json_is('/total', 3)->json_is('/next', 2)->json_has('/items/1')->json_hasnt('/items/2');
$t->get_ok('/api/v1/mail/messages?limit=2&before=2' => $R)->status_is(200)->json_is('/items/0/uid', 1)->json_is('/next', undef)->json_is('/total', 3);
$t->get_ok('/api/v1/mail/messages?q=noon' => $R)->status_is(200)->json_is('/total', 1)->json_is('/items/0/uid', 2);
like $mail->{log}[-2], qr/^uids q=noon$/, 'the words go to the server\'s search';
$t->get_ok('/api/v1/mail/messages?mailbox=Lists' => $R)->status_is(200)->json_is('/total', 0)->json_is('/items', []);
$t->get_ok('/api/v1/mail/messages?mailbox=Nope' => $R)->status_is(404)->json_is('/error', 'no mailbox named Nope');
is $store->{dropped}[-1], $store->{minted}[-1]{token}, 'the token is dropped on a failure too';
$t->get_ok('/api/v1/mail/messages?mailbox=' . ('x' x 300) => $R)->status_is(400)->json_like('/error', qr/at most 255/);

# ---- what came since: the cursor established, then the arrivals per mailbox, the counts from STATUS, the caps, a rebuilt mailbox
{
    $mail->{folders} = mailbox();
    my $n_log = @{ $mail->{log} };
    $t->get_ok('/api/v1/mail/changes' => $R)->status_is(200)->json_is('/mailboxes/0/name', 'INBOX')->json_is('/mailboxes/0/total', 3)->json_is('/mailboxes/0/unseen', 1)->json_is('/mailboxes/0/uidvalidity', 1700000000)->json_is('/mailboxes/0/uidnext', 4)
      ->json_is('/mailboxes/0/changed', [])->json_is('/mailboxes/0/more', JSON::PP::false)->json_is('/mailboxes/2/name', 'Trash')->json_is('/mailboxes/2/total', 1)->json_like('/cursor', qr/^[A-Za-z0-9_-]+$/, 'the first call: every mailbox with its counts, nothing changed, a cursor');
    is scalar @{ $t->tx->res->json->{mailboxes} }, 4, 'every subscribed mailbox'; ok !grep({ /^(?:examine|select)/ } @{ $mail->{log} }[ $n_log .. $#{ $mail->{log} } ]), 'nothing opened: STATUS alone';
    my $cursor = $t->tx->res->json->{cursor};
    is_deeply Hearth::API::Mail::cursor_decode($cursor), { INBOX => '1700000000:4', Sent => '1700000000:1', Trash => '1700000000:8', Lists => '1700000000:1' }, 'the cursor: uidvalidity:uidnext per mailbox, base64url of compact JSON';
    is Hearth::API::Mail::cursor_encode({ INBOX => '1700000000:4' }), 'eyJJTkJPWCI6IjE3MDAwMDAwMDA6NCJ9', 'canonical, no padding';
    # nothing new: the same cursor, empty lists
    $t->get_ok("/api/v1/mail/changes?since=$cursor" => $R)->status_is(200)->json_is('/mailboxes/0/changed', [])->json_is('/cursor', $cursor, 'nothing arrived: the cursor stands');
    # two arrive in INBOX, one in Lists
    $mail->{folders}{INBOX}{messages}{4} = { raw => "From: Ann <ann\@example.com>\r\nTo: ann\@example.com\r\nSubject: The plan\r\nDate: Sat, 26 Dec 2026 09:12:00 +0000\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x--\r\n", flags => [] };
    $mail->{folders}{INBOX}{messages}{5} = { raw => "From: shop\@example.com\r\nTo: ann\@example.com\r\nSubject: Your order\r\nDate: Sat, 26 Dec 2026 09:40:12 +0000\r\n\r\nShipped.\r\n", flags => ['\Seen'] };
    $mail->{folders}{Lists}{messages}{1} = { raw => "From: list\@example.com\r\nTo: ann\@example.com\r\nSubject: Digest\r\nDate: Sat, 26 Dec 2026 10:00:00 +0000\r\n\r\nx\r\n", flags => [] };
    $t->get_ok("/api/v1/mail/changes?since=$cursor" => $R)->status_is(200)->json_is('/mailboxes/0/total', 5)->json_is('/mailboxes/0/unseen', 2)->json_is('/mailboxes/0/uidnext', 6)
      ->json_is('/mailboxes/0/changed/0/uid', 4)->json_is('/mailboxes/0/changed/0/seen', JSON::PP::false)->json_is('/mailboxes/0/changed/0/from', 'Ann <ann@example.com>')->json_is('/mailboxes/0/changed/0/subject', 'The plan')->json_is('/mailboxes/0/changed/0/date', '2026-12-26T09:12:00Z')->json_is('/mailboxes/0/changed/0/has_attachments', JSON::PP::true)->json_is('/mailboxes/0/changed/0/flags/seen', JSON::PP::false)
      ->json_is('/mailboxes/0/changed/1/uid', 5)->json_is('/mailboxes/0/changed/1/seen', JSON::PP::true)->json_is('/mailboxes/0/changed/1/subject', 'Your order')->json_hasnt('/mailboxes/0/changed/2')
      ->json_is('/mailboxes/3/name', 'Lists')->json_is('/mailboxes/3/changed/0/uid', 1)->json_is('/mailboxes/3/changed/0/subject', 'Digest')->json_is('/mailboxes/1/changed', [], 'the arrivals since, oldest first, per mailbox; untouched mailboxes empty');
    ok !exists $t->tx->res->json->{mailboxes}[0]{changed}[0]{text}, 'never a body';
    like join(' ', @{ $mail->{log} }), qr/examine INBOX uids_from 4 .*examine Lists uids_from 1/, 'only the mailboxes that moved on are opened, from the cursor\'s uidnext';
    my $c2 = $t->tx->res->json->{cursor}; is Hearth::API::Mail::cursor_decode($c2)->{INBOX}, '1700000000:6', 'the cursor moved on'; is Hearth::API::Mail::cursor_decode($c2)->{Lists}, '1700000000:2';
    $t->get_ok("/api/v1/mail/changes?since=$c2" => $R)->status_is(200)->json_is('/mailboxes/0/changed', [])->json_is('/cursor', $c2, 'and nothing is reported twice');
    # a message read or deleted meanwhile does not show as a change; the counts say it
    $mail->{folders}{INBOX}{messages}{4}{flags} = ['\Seen']; delete $mail->{folders}{INBOX}{messages}{1};
    $t->get_ok("/api/v1/mail/changes?since=$c2" => $R)->status_is(200)->json_is('/mailboxes/0/changed', [])->json_is('/mailboxes/0/total', 4)->json_is('/mailboxes/0/unseen', 1, 'a flag or a deletion: the counts move, changed stays empty');
    # only some mailboxes
    $t->get_ok("/api/v1/mail/changes?since=$c2&mailboxes=Lists,INBOX" => $R)->status_is(200)->json_is('/mailboxes/0/name', 'Lists')->json_is('/mailboxes/1/name', 'INBOX')->json_hasnt('/mailboxes/2', 'the mailboxes named, in that order');
    is_deeply [ sort keys %{ Hearth::API::Mail::cursor_decode($t->tx->res->json->{cursor}) } ], [ 'INBOX', 'Lists' ], 'the cursor covers what was asked';
    $t->get_ok("/api/v1/mail/changes?mailboxes=Nope" => $R)->status_is(404)->json_is('/error', 'no mailbox named Nope');
    # the cap: 250 arrive, 200 come with more, the cursor stands after the last one; the next call brings the rest
    $mail->{folders}{INBOX}{messages}{$_} = { raw => "From: a\@example.com\r\nSubject: m$_\r\n\r\nx\r\n", flags => [] } for 10 .. 259;
    $t->get_ok("/api/v1/mail/changes?since=$c2" => $R)->status_is(200)->json_is('/mailboxes/0/more', JSON::PP::true)->json_is('/mailboxes/0/changed/0/uid', 10)->json_is('/mailboxes/0/changed/199/uid', 209)->json_hasnt('/mailboxes/0/changed/200')->json_is('/mailboxes/0/uidnext', 260, 'two hundred at a time, oldest first; uidnext is the server\'s');
    my $c3 = $t->tx->res->json->{cursor}; is Hearth::API::Mail::cursor_decode($c3)->{INBOX}, '1700000000:210', 'the cursor stands after the last one reported';
    $t->get_ok("/api/v1/mail/changes?since=$c3" => $R)->status_is(200)->json_is('/mailboxes/0/more', JSON::PP::false)->json_is('/mailboxes/0/changed/0/uid', 210)->json_is('/mailboxes/0/changed/49/uid', 259)->json_hasnt('/mailboxes/0/changed/50', 'the next call brings the other fifty');
    # a rebuilt mailbox (another uidvalidity): reported whole again
    $mail->{folders} = mailbox(); $mail->{folders}{INBOX}{uidvalidity} = 1800000000;
    $t->get_ok("/api/v1/mail/changes?since=$c2" => $R)->status_is(200)->json_is('/mailboxes/0/uidvalidity', 1800000000)->json_is('/mailboxes/0/changed/0/uid', 1)->json_is('/mailboxes/0/changed/2/uid', 3, 'uidvalidity changed: the mailbox whole again');
    is Hearth::API::Mail::cursor_decode($t->tx->res->json->{cursor})->{INBOX}, '1800000000:4';
    # a cursor from elsewhere
    $t->get_ok('/api/v1/mail/changes?since=nonsense!' => $R)->status_is(400)->json_like('/error', qr/^since is not a cursor this API made/);
    $t->get_ok('/api/v1/mail/changes?since=' . MIME::Base64::encode_base64url('{"INBOX":"x"}') => $R)->status_is(400, 'a shape this API never made');
    $t->get_ok('/api/v1/mail/changes?since=' . MIME::Base64::encode_base64('{"INBOX":"1:1"}', '') => $R)->status_is(200, 'standard base64 with padding is taken too');
    # a server without subscriptions: every mailbox
    { local $mail->{subscribed} = []; $t->get_ok('/api/v1/mail/changes' => $R)->status_is(200); is scalar @{ $t->tx->res->json->{mailboxes} }, 4, 'no LSUB answer: every mailbox' }
    { local $mail->{subscribed} = ['INBOX']; $t->get_ok('/api/v1/mail/changes' => $R)->status_is(200); is scalar @{ $t->tx->res->json->{mailboxes} }, 1, 'subscribed to INBOX alone: INBOX alone' }
    { local $mail->{subscribed} = ['Sent']; $t->get_ok('/api/v1/mail/changes' => $R)->status_is(200); my $m = $t->tx->res->json->{mailboxes}; is scalar @$m, 2, 'subscribed to Sent alone (a fresh account: the server subscribed only the folders it made): INBOX still'; is $m->[0]{name}, 'INBOX', '... and first' or diag explain $m }
    $mail->{folders} = mailbox();
}

# ---- a message read, an attachment downloaded
$t->get_ok('/api/v1/mail/messages/2' => $R)->status_is(200)->json_is('/uid', 2)->json_is('/mailbox', 'INBOX')->json_is('/subject', 'Lunch?')->json_is('/from_address', 'bob@example.com')
  ->json_is('/text', "Noon?\n")->json_is('/text_from', 'plain')->json_is('/attachments', [])->json_is('/message_id', '<l1@example.com>')->json_is('/date', '2026-12-24T09:40:12Z')->json_is('/flags/seen', JSON::PP::false);
is_deeply $mail->{folders}{INBOX}{messages}{2}{flags}, [], 'reading did not mark it read';
# seen=1: marked read in the same call (a write: a read token may not), the flags answered as they are afterwards
$t->get_ok('/api/v1/mail/messages/2?seen=1' => $R)->status_is(403)->json_is('/error', 'this token may only read: seen=1 marks the message read, which takes a write token');
is_deeply $mail->{folders}{INBOX}{messages}{2}{flags}, [], 'and nothing was marked';
$t->get_ok('/api/v1/mail/messages/2?seen=1' => $W)->status_is(200)->json_is('/uid', 2)->json_is('/text', "Noon?\n")->json_is('/flags/seen', JSON::PP::true, 'seen=1 with a write token: read, and marked');
is_deeply $mail->{folders}{INBOX}{messages}{2}{flags}, ['\Seen'], 'the flag on the server'; ok((grep { /^select INBOX$/ } @{ $mail->{log} }[-3 .. -1]), 'the folder opened for writing');
$t->get_ok('/api/v1/mail/messages/2?seen=1' => $W)->status_is(200)->json_is('/flags/seen', JSON::PP::true, 'again: already read, nothing to do');
$t->get_ok('/api/v1/mail/messages/2?seen=0' => $W)->status_is(200); is_deeply $mail->{folders}{INBOX}{messages}{2}{flags}, ['\Seen'], 'seen=0 marks nothing (it is not an unmark)';
$mail->{folders}{INBOX}{messages}{2}{flags} = [];
$t->get_ok('/api/v1/mail/messages/3' => $R)->status_is(200)->json_is('/text', 'See the menu.')->json_is('/attachments/0/name', 'menu.pdf')->json_is('/attachments/1/type', 'image/png');
$t->get_ok('/api/v1/mail/messages/3/attachments/1' => $R)->status_is(200)->content_type_is('application/pdf')->header_is('Content-Disposition', 'attachment; filename="menu.pdf"')->content_is("%PDF-1.4\n");
$t->get_ok('/api/v1/mail/messages/3/attachments/3' => $R)->status_is(404)->json_like('/error', qr/no attachment 3 \(it has 2\)/);
$t->get_ok('/api/v1/mail/messages/2/attachments/1' => $R)->status_is(404)->json_like('/error', qr/no attachment 1$/);
$t->get_ok('/api/v1/mail/messages/9' => $R)->status_is(404)->json_is('/error', 'no such message');
$t->get_ok('/api/v1/mail/messages/abc' => $R)->status_is(400)->json_is('/error', 'the uid is a whole number');

# ---- sending: the sender rule, the copy in Sent, the audit, the refusals
my $n_audit = @{ $store->{audit} };
$t->post_ok('/api/v1/mail/send' => $R => json => { to => 'bob@example.com', text => 'hi' })->status_is(403)->json_is('/error', 'this token may only read');
$t->post_ok('/api/v1/mail/send' => $W => json => { to => ['bob@example.com', 'carol@example.com'], cc => 'dave@example.com', subject => "Lunch\x{e9}", text => "Noon it is.\n", in_reply_to => 'l1@example.com' })
  ->status_is(202)->json_is('/from', 'ann@example.com')->json_is('/to', ['bob@example.com', 'carol@example.com'])->json_is('/cc', ['dave@example.com'])->json_is('/bcc', [])->json_like('/message_id', qr/^<.+\@example\.com>$/)->json_is('/queued', '2.0.0 Ok: queued as 4F2B1C0D3E')->json_is('/saved_to', 'Sent');
my $sent = $mail->{sent}[-1];
is_deeply [ @$sent{qw(email from)} ], [ 'ann@example.com', 'ann@example.com' ], 'the SASL identity is the account, the envelope sender the from'; is_deeply $sent->{to}, [qw(bob@example.com carol@example.com dave@example.com)], 'every recipient in the envelope';
is $sent->{token}, $store->{minted}[-1]{token}, 'sent with a token minted for the call'; is $store->{dropped}[-1], $sent->{token}, 'and dropped after';
my $sl = $sent->{message} =~ s/\r\n/\n/gr;
like $sl, qr/^From: Ann <ann\@example\.com>$/m, 'the From line carries the account\'s name'; like $sl, qr/^In-Reply-To: <l1\@example\.com>$/m, 'in_reply_to gets its brackets'; like $sl, qr/^Subject: =\?UTF-8\?/m;
like $sl, qr/^To: bob\@example\.com, carol\@example\.com$/m, 'To in the headers'; like $sl, qr/^Cc: dave\@example\.com$/m, 'Cc in the headers'; unlike $sl, qr/^Bcc:/mi, 'never a Bcc line';
my ($copy) = values %{ $mail->{folders}{Sent}{messages} }; is $copy->{raw}, $sent->{message}, 'the copy in Sent is the message as sent'; is_deeply $copy->{flags}, ['\Seen'], 'read';
is $store->{audit}[-1]{event}, 'mail.sent', 'audited'; is_deeply [ @{ $store->{audit}[-1]{details} }{qw(from recipients via)} ], [ 'ann@example.com', 3, 'api' ], 'from, how many, via api'; ok !grep({ /Noon/ } values %{ $store->{audit}[-1]{details} }), 'never the text';
# the addresses the account may send as: its own domain, an alias (blocked or not), a catch-all; another account's address no
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', from => 'Shop@Ann.example.com', text => 'x' })->status_is(202)->json_is('/from', 'shop@ann.example.com');
like $mail->{sent}[-1]{message} =~ s/\r\n/\n/gr, qr/^From: Ann <shop\@ann\.example\.com>$/m, 'a masked address at the own domain, lower-cased';
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', from => 'old@example.com', text => 'x' })->status_is(202, 'a blocked alias of hers may still be written from');
# the addresses she may write from: from the store alone, no mailbox opened (t/80-identities.t has them against the database)
{
    my $made = @made;
    $t->get_ok('/api/v1/mail/identities' => $R)->status_is(200)->json_is('/default', 'ann@example.com')->json_is('/own_domain', '*@ann.example.com')->json_is('/total', 4)
      ->json_is('/items/0/kind', 'own')->json_is('/items/0/default', JSON::PP::true)->json_is('/items/1/address', '*@ann.example.com')->json_is('/items/2/address', 'news@example.com')
      ->json_is('/items/3/address', '*@catch.example.com')->json_is('/items/3/identity', 'ann@catch.example.com')->json_is('/items/3/kind', 'catch-all-domain')
      ->json_is('/rule', 'you may send from ann@example.com, any address at ann.example.com, news@example.com or any address at catch.example.com');
    is scalar @made, $made, 'no mail client made for it';
}
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', from => 'anything@catch.example.com', text => 'x' })->status_is(202, 'an address her catch-all takes');
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'ann@example.com', from => 'bob@example.com', text => 'x' })->status_is(400)->json_like('/error', qr/^'bob\@example\.com' is not one of your addresses: you may send only from ann\@example\.com, any address at ann\.example\.com, news\@example\.com or any address at catch\.example\.com \(mail-identities lists them\)$/);
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'ann@example.com', from => 'stranger@elsewhere.example.net', text => 'x' })->status_is(400)->json_like('/error', qr/^'stranger\@elsewhere\.example\.net' is not one of your addresses: you may send only from/);
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'ann@example.com', from => 'not an address', text => 'x' })->status_is(400)->json_is('/error', "from: 'not an address' is not an address");
is scalar(grep { $_->{event} eq 'mail.sent' } @{ $store->{audit} }), 4, 'four sends audited, the refused ones not';
# the body's shape
$t->post_ok('/api/v1/mail/send' => $W => json => { text => 'x' })->status_is(400)->json_is('/error', 'to: at least one recipient');
$t->post_ok('/api/v1/mail/send' => $W => json => { to => [], text => 'x' })->status_is(400)->json_is('/error', 'to: at least one recipient');
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'nope', text => 'x' })->status_is(400)->json_is('/error', "to: 'nope' is not an address");
$t->post_ok('/api/v1/mail/send' => $W => json => { to => [ { a => 1 } ] })->status_is(400)->json_like('/error', qr/^to: every recipient is an address/);
$t->post_ok('/api/v1/mail/send' => $W => json => { to => [ map { "r$_\@example.com" } 1 .. 101 ] })->status_is(400)->json_is('/error', 'at most 100 recipients in all');
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', subject => [1] })->status_is(400)->json_is('/error', 'subject is a string');
$t->post_ok('/api/v1/mail/send' => $W => '[1]')->status_is(400)->json_is('/error', 'the body must be a JSON object');
# the server's refusals: a recipient it will not take is the client's fault (400, its words); a server down is 502
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'nobody@example.com', text => 'x' })->status_is(400)->json_like('/error', qr/^the mail server refused a recipient: 550 5\.1\.1/);
is $store->{dropped}[-1], $store->{minted}[-1]{token}, 'the token is dropped on a refusal';
{ local $mail->{smtp_down} = 1; $t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', text => 'x' })->status_is(502)->json_is('/error', 'the message was not sent: the mail server did not answer on the submission port') }
# a copy that cannot be saved does not unsend the message
{ local $mail->{bad_login} = 1; $t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', text => 'x' })->status_is(202)->json_is('/saved_to', undef, 'sent, no copy: saved_to is null') }

# ---- attachments: file parts in a multipart body, files of the drive by id (through the relay, as the person), the caps
{
    package FakeDriveRelay;
    # Hearth::API::Relay's fetch as the send uses it: GET /i/<id> on the drive, with the caller's token -- a canned drive of two files
    sub new ($class, %o) { bless { ov => {}, fetched => [], files => { 57 => { name => 'menu.pdf', type => 'application/pdf', body => "%PDF-1.4\n" x 3 }, 58 => { name => "Caf\x{e9} list.txt", type => 'text/plain; charset=UTF-8', body => 'tea' } }, %o }, $class }
    sub overview ($self) { return $self->{ov} }
    sub fetch ($self, $c, %o) {
        push @{ $self->{fetched} }, { %o, auth => $c->req->headers->authorization };
        die "no node runs drive in this realm\n" if $self->{no_node};
        die "drive is not reachable: Connection refused\n" if $self->{dead};
        my ($id) = $o{path} =~ m{^/i/(\d+)$} or return { code => 400, headers => Mojo::Headers->new, body => '{"error":"bad"}' };
        my $f = $self->{files}{$id} or return { code => 404, headers => Mojo::Headers->new->content_type('application/json'), body => '{"error":"no such file"}' };
        return { code => 413, headers => Mojo::Headers->new, body => '', too_big => 1 } if $o{max_bytes} && length($f->{body}) > $o{max_bytes};
        my $h = Mojo::Headers->new->content_type($f->{type});
        my ($plain, $disp) = Hearth::Mail::Client::disposition_of($f->{name});
        $h->content_disposition($disp);
        return { code => 200, headers => $h, body => $f->{body} };
    }
}
require Mojo::Headers;
my $drive = FakeDriveRelay->new;
$app->relay($drive);
$mail->{folders} = mailbox();
# a multipart body: the fields as a form (to repeated and with commas), two file parts
$t->post_ok('/api/v1/mail/send' => $W => form => { to => ['bob@example.com', 'carol@example.com, dave@example.com'], subject => 'Menu', text => 'See the files.', file => [ { content => "%PDF-1.4\nx", filename => 'menu.pdf', 'Content-Type' => 'application/pdf' }, { content => 'a,b', filename => "/tmp/odd/caf\x{e9}.csv", 'Content-Type' => 'text/csv' } ] })
  ->status_is(202)->json_is('/to', ['bob@example.com', 'carol@example.com', 'dave@example.com'])->json_is('/attachments/0/name', 'menu.pdf')->json_is('/attachments/0/type', 'application/pdf')->json_is('/attachments/0/size', 10)
  ->json_is('/attachments/1/name', "caf\x{e9}.csv")->json_is('/attachments/1/type', 'text/csv')->json_like('/size', qr/^\d{3,}$/);
ok !exists $t->tx->res->json->{attachments}[0]{drive_id}, 'a file part carries no drive id';
{
    my $m = Hearth::Mail::Client::parse_message($mail->{sent}[-1]{message});
    is $m->{text}, "See the files.\n", 'the text is the first part'; is $m->{text_from}, 'plain';
    is_deeply $m->{attachments}, [ { index => 1, name => 'menu.pdf', type => 'application/pdf', size => 10, content_id => undef, inline => 0 }, { index => 2, name => "caf\x{e9}.csv", type => 'text/csv', size => 3, content_id => undef, inline => 0 } ], 'the attachments, read back as mail-read lists them';
    is $m->{parts}[0]->body, "%PDF-1.4\nx", 'the bytes'; is $m->{parts}[1]->body, 'a,b';
    like $mail->{sent}[-1]{message}, qr/^Content-Type: multipart\/mixed; boundary=/m, 'multipart/mixed'; like $mail->{sent}[-1]{message}, qr/^Content-Transfer-Encoding: base64/m, 'base64';
    (my $flat = $mail->{sent}[-1]{message}) =~ s/\r?\n[ \t]+/ /g;
    like $flat, qr/^Content-Disposition: attachment; filename="caf_\.csv"; filename\*=UTF-8''caf%C3%A9\.csv/m, 'a name outside ASCII: an ASCII filename= and the real one in filename*= (RFC 2231)';
    is $store->{audit}[-1]{details}{attachments}, 2, 'the audit counts the attachments';
}
# files of the drive by id: JSON with attachments, or drive_id (a list, one, or a form field repeated); fetched as the person through the relay
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', subject => 'Menu', text => 'Attached.', attachments => [ { drive_id => 57 } ], drive_id => '58' })
  ->status_is(202)->json_is('/attachments/0/name', 'menu.pdf')->json_is('/attachments/0/drive_id', 57)->json_is('/attachments/0/size', 27)->json_is('/attachments/1/name', "Caf\x{e9} list.txt")->json_is('/attachments/1/type', 'text/plain')->json_is('/attachments/1/drive_id', 58);
is_deeply [ map { $_->{path} } @{ $drive->{fetched} } ], [ '/i/57', '/i/58' ], 'each file fetched by its id (GET /i/<id> on the drive)'; is $drive->{fetched}[0]{feature}, 'drive'; is $drive->{fetched}[0]{auth}, 'Bearer ' . ('w' x 48), 'with the caller\'s token: the drive answers as the person';
ok $drive->{fetched}[0]{max_bytes} > 30 * 1048576, 'capped at what still fits the message';
{
    my $m = Hearth::Mail::Client::parse_message($mail->{sent}[-1]{message});
    is_deeply [ map { $_->{name} } @{ $m->{attachments} } ], [ 'menu.pdf', "Caf\x{e9} list.txt" ], 'both in the message'; is $m->{parts}[1]->body, 'tea', 'the drive\'s bytes';
}
$t->post_ok('/api/v1/mail/send' => $W => form => { to => 'bob@example.com', text => 'x', drive_id => [57, 58] })->status_is(202)->json_is('/attachments/1/drive_id', 58, 'drive_id repeated in a form');
$t->post_ok('/api/v1/mail/send' => $W => form => { to => 'bob@example.com', text => 'x', attachments => '[{"drive_id": 57}]' })->status_is(202)->json_is('/attachments/0/drive_id', 57, 'attachments as JSON text in a form');
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', text => 'x', drive_id => 99 })->status_is(404)->json_is('/error', 'no file with the id 99 in your drive');
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', text => 'x', drive_id => 'abc' })->status_is(400)->json_is('/error', "drive_id: 'abc' is not the id of a file in your drive");
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', text => 'x', attachments => [ 57 ] })->status_is(400)->json_is('/error', 'attachments is a list of {"drive_id": <id>}');
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', text => 'x', attachments => { drive_id => 57 } })->status_is(400)->json_like('/error', qr/^attachments is a list/);
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', text => 'x', drive_id => [ 1 .. 51 ] })->status_is(400)->json_is('/error', 'at most 50 attachments');
{ local $drive->{no_node} = 1; $t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', text => 'x', drive_id => 57 })->status_is(503)->json_is('/error', 'no node runs drive in this realm') }
{ local $drive->{dead} = 1; $t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', text => 'x', drive_id => 57 })->status_is(502)->json_is('/error', 'the drive did not answer for the file 57: drive is not reachable: Connection refused') }
# the caps: a part too big for what the mail server takes once encoded (50 MB), a drive file the relay would not read whole
is Hearth::API::Mail::room_for(0), int((50 * 1048576 - 4096) * 57 / 78), 'the room for files: 36 MB in a 50 MB message';
$t->post_ok('/api/v1/mail/send' => $W => form => { to => 'bob@example.com', text => 'x', file => { content => 'x' x (37 * 1048576), filename => 'big.bin' } })->status_is(413)->json_like('/error', qr/^the file big\.bin is too big: the attachments may add up to 36 MB in one message \(the mail server takes 50 MB once they are encoded\)$/);
{ local $drive->{files}{57}{body} = 'x' x (37 * 1048576); $t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', text => 'x', drive_id => 57 })->status_is(413)->json_like('/error', qr/^the file 57 is too big to attach: the attachments may add up to 36 MB$/) }
# the sum counts: two files that fit alone do not fit together
$t->post_ok('/api/v1/mail/send' => $W => form => { to => 'bob@example.com', text => 'x', file => [ { content => 'x' x (20 * 1048576), filename => 'a.bin' }, { content => 'y' x (20 * 1048576), filename => 'b.bin' } ] })->status_is(413)->json_like('/error', qr/^the file b\.bin is too big/);
# the mail server's own refusal of the size is a 413 with its words
{ local $mail->{too_big} = 1; $t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', text => 'x' })->status_is(413)->json_like('/error', qr/^the message is too big for the mail server: the mail server did not take the message: 552 5\.3\.4 Message size exceeds fixed limit$/) }
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', text => 'plain again' })->status_is(202)->json_is('/attachments', [], 'no attachments: an empty list, the message plain');
unlike $mail->{sent}[-1]{message}, qr/multipart/, 'text/plain as before';
$app->relay(FakeRelay->new({}));     # the send's own relay stand-in is done with; the connection tests below set theirs

# ---- drafts: the Drafts folder made when missing, a save, a save over an earlier draft, the list, a delete; a draft sent by its uid
{
    $mail->{folders} = mailbox();
    my $n_audit = @{ $store->{audit} };
    $t->get_ok('/api/v1/mail/drafts' => $R)->status_is(200)->json_is('/mailbox', 'Drafts')->json_is('/items', [])->json_is('/total', 0)->json_is('/next', undef);
    ok $mail->{folders}{Drafts}, 'no Drafts folder on the server: one is made'; ok((grep { $_ eq 'ensure Drafts' } @{ $mail->{log} }), 'through ensure_folder (made and subscribed)');
    $t->post_ok('/api/v1/mail/drafts' => $R => json => { subject => 'x' })->status_is(403, 'a read token saves no draft');
    # a draft with nothing but a subject: no recipient yet is fine
    $t->post_ok('/api/v1/mail/drafts' => $W => json => { subject => 'Half a thought' })->status_is(200)->json_is('/uid', 501)->json_is('/mailbox', 'Drafts')->json_is('/replaced', undef)->json_like('/message_id', qr/^<.+\@example\.com>$/);
    my $d1 = $mail->{folders}{Drafts}{messages}{501};
    is_deeply [ sort @{ $d1->{flags} } ], [ '\Draft', '\Seen' ], 'stored with \Draft and \Seen'; unlike $d1->{raw}, qr/^To:/m, 'no To line while there is no recipient';
    like $d1->{raw} =~ s/\r\n/\n/gr, qr/^From: Ann <ann\@example\.com>$/m, 'the From line as a send writes it';
    # a draft over it: the new one appended, the old one deleted, the new uid answered
    $t->post_ok('/api/v1/mail/drafts' => $W => json => { uid => 501, to => ['bob@example.com'], cc => 'carol@example.com', bcc => ['dave@example.com'], subject => "Lunch\x{e9}", text => "Noon?\n", in_reply_to => 'l1@example.com' })
      ->status_is(200)->json_is('/uid', 502)->json_is('/replaced', 501);
    ok !$mail->{folders}{Drafts}{messages}{501}, 'the old draft is gone'; my $d2 = $mail->{folders}{Drafts}{messages}{502}; ok $d2, 'the new one is there';
    my $dl = $d2->{raw} =~ s/\r\n/\n/gr;
    like $dl, qr/^To: bob\@example\.com$/m; like $dl, qr/^Cc: carol\@example\.com$/m; like $dl, qr/^Bcc: dave\@example\.com$/m, 'the draft keeps its Bcc line'; like $dl, qr/^In-Reply-To: <l1\@example\.com>$/m;
    like join(' ', @{ $mail->{log} }), qr/append Drafts \\Draft \\Seen .*select Drafts destroy 501/, 'appended first, the old one deleted after';
    # the list: newest first, the row's fields, never the text
    $t->post_ok('/api/v1/mail/drafts' => $W => json => { to => 'erin@example.com', subject => 'Second' })->status_is(200)->json_is('/uid', 503);
    $t->get_ok('/api/v1/mail/drafts' => $R)->status_is(200)->json_is('/total', 2)->json_is('/items/0/uid', 503)->json_is('/items/0/subject', 'Second')->json_is('/items/0/to', 'erin@example.com')->json_is('/items/0/bcc', undef)
      ->json_is('/items/1/uid', 502)->json_is('/items/1/subject', "Lunch\x{e9}")->json_is('/items/1/bcc', 'dave@example.com')->json_is('/items/1/cc', 'carol@example.com')->json_is('/items/1/has_attachments', JSON::PP::false)->json_like('/items/1/size', qr/^\d+$/)->json_like('/items/1/date', qr/^\d{4}-\d\d-\d\dT/);
    ok !exists $t->tx->res->json->{items}[0]{text}, 'a row carries no text';
    $t->get_ok('/api/v1/mail/drafts?limit=1' => $R)->status_is(200)->json_is('/next', 503)->json_hasnt('/items/1');
    $t->get_ok('/api/v1/mail/drafts?limit=1&before=503' => $R)->status_is(200)->json_is('/items/0/uid', 502)->json_is('/next', undef);
    # a server flagging another folder \Drafts: that one is used
    { local $mail->{folders}{'Entw&APw-rfe'} = { attrs => ['\drafts'], messages => {} }; $t->post_ok('/api/v1/mail/drafts' => $W => json => { subject => 'z' })->status_is(200)->json_is('/mailbox', "Entw\x{fc}rfe", 'the special-use \Drafts folder, whatever it is called') }
    # no APPENDUID from the server: the uid found by the Message-ID
    { local $mail->{no_appenduid} = 1; $t->post_ok('/api/v1/mail/drafts' => $W => json => { subject => 'no uidplus' })->status_is(200)->json_is('/uid', 504, 'the uid found by its Message-ID'); like $mail->{log}[-2] // '', qr/^find HEADER Message-ID "</ }
    # the refusals
    $t->post_ok('/api/v1/mail/drafts' => $W => json => { uid => 999, subject => 'x' })->status_is(404)->json_is('/error', 'no draft with the uid 999');
    ok !grep({ $_->{raw} =~ /Subject: x\r/ } values %{ $mail->{folders}{Drafts}{messages} }), 'nothing saved when the uid is no draft';
    $t->post_ok('/api/v1/mail/drafts' => $W => json => { uid => 'abc' })->status_is(400)->json_like('/error', qr/^uid is the whole number of a draft/);
    $t->post_ok('/api/v1/mail/drafts' => $W => json => { to => 'nope' })->status_is(400)->json_is('/error', "to: 'nope' is not an address");
    $t->post_ok('/api/v1/mail/drafts' => $W => json => { from => 'bob@example.com', subject => 'x' })->status_is(400)->json_like('/error', qr/is not one of your addresses: you may send only from ann\@example\.com/);
    $t->post_ok('/api/v1/mail/drafts' => $W => form => { subject => 'x', file => { content => 'abc', filename => 'a.txt' } })->status_is(400)->json_like('/error', qr/^a draft holds text only in this version/, 'a file part is refused with a sentence');
    $t->post_ok('/api/v1/mail/drafts' => $W => json => { subject => 'x', drive_id => 57 })->status_is(400)->json_like('/error', qr/^a draft holds text only/, 'so is a drive file');
    $t->post_ok('/api/v1/mail/drafts' => $W => form => { subject => 'From a form', to => 'bob@example.com' })->status_is(200, 'a form body is taken as well');
    is scalar(grep { $_->{event} eq 'mail.sent' } @{ $store->{audit} }[ $n_audit .. $#{ $store->{audit} } ]), 0, 'saving sends nothing and audits nothing';
    is scalar(@{ $mail->{sent} }), $mail->{n_sent} // scalar(@{ $mail->{sent} }), 'nothing went out';
    # delete
    $t->delete_ok('/api/v1/mail/drafts/503' => $R)->status_is(403);
    $t->delete_ok('/api/v1/mail/drafts/503' => $W)->status_is(200)->json_is('/uid', 503)->json_is('/deleted', JSON::PP::true)->json_is('/mailbox', 'Drafts');
    ok !$mail->{folders}{Drafts}{messages}{503}, 'gone for good'; ok !grep({ $_->{raw} =~ /Subject: Second/ } values %{ $mail->{folders}{Trash}{messages} }), 'not to the Trash';
    $t->delete_ok('/api/v1/mail/drafts/503' => $W)->status_is(404)->json_is('/error', 'no draft with the uid 503');
    # send a draft: as it is, the Bcc into the envelope and out of the headers, a new Date and Message-ID, then deleted
    my $n_sent = @{ $mail->{sent} };
    my $old_mid = ($d2->{raw} =~ /^Message-ID: (\S+)\r?$/mi)[0];
    $t->post_ok('/api/v1/mail/send' => $W => json => { draft_uid => 502 })->status_is(202)->json_is('/draft_uid', 502)->json_is('/draft_deleted', JSON::PP::true)->json_is('/from', 'ann@example.com')
      ->json_is('/to', ['bob@example.com'])->json_is('/cc', ['carol@example.com'])->json_is('/bcc', ['dave@example.com'])->json_is('/saved_to', 'Sent')->json_like('/message_id', qr/^<.+\@example\.com>$/);
    is scalar @{ $mail->{sent} }, $n_sent + 1, 'one message out';
    my $s = $mail->{sent}[-1];
    is_deeply $s->{to}, [qw(bob@example.com carol@example.com dave@example.com)], 'every recipient of the draft in the envelope, the Bcc one too'; is $s->{from}, 'ann@example.com';
    my $sl = $s->{message} =~ s/\r\n/\n/gr;
    unlike $sl, qr/^Bcc:/mi, 'no Bcc line in the message sent'; like $sl, qr/^Subject: =\?UTF-8\?/m, 'the subject as saved'; like $sl, qr/^In-Reply-To: <l1\@example\.com>$/m, 'the reply headers kept';
    my $new_mid = ($sl =~ /^Message-ID: (\S+)$/mi)[0]; isnt $new_mid, $old_mid, 'a new Message-ID'; is $new_mid, $t->tx->res->json->{message_id}, 'the one answered';
    like $sl, qr/^From: Ann <ann\@example\.com>$/m, 'From as a send sets it';
    is Hearth::Mail::Client::parse_message($s->{message})->{text}, "Noon?\n", 'the text as saved';
    is $s->{token}, $store->{minted}[-1]{token}, 'submission with the token of the call'; is $store->{dropped}[-1], $s->{token}, 'dropped after';
    ok !$mail->{folders}{Drafts}{messages}{502}, 'the draft is deleted'; ok((grep { $_->{raw} eq $s->{message} } values %{ $mail->{folders}{Sent}{messages} }), 'the copy in Sent is the message as sent');
    is $store->{audit}[-1]{event}, 'mail.sent', 'audited as a send'; is $store->{audit}[-1]{details}{draft}, 1, 'from a draft'; is $store->{audit}[-1]{details}{recipients}, 3;
    # the refusals around draft_uid
    $t->post_ok('/api/v1/mail/send' => $W => json => { draft_uid => 502 })->status_is(404)->json_is('/error', 'no draft with the uid 502', 'sent once: gone');
    $t->post_ok('/api/v1/mail/send' => $W => json => { draft_uid => 504, to => 'bob@example.com' })->status_is(400)->json_is('/error', 'draft_uid sends the draft as it is saved: give it alone (no to), or send the fields of a message without it');
    $t->post_ok('/api/v1/mail/send' => $W => form => { draft_uid => 504, file => { content => 'x', filename => 'a.txt' } })->status_is(400)->json_like('/error', qr/\(no file\)/, 'a file part with it too');
    $t->post_ok('/api/v1/mail/send' => $W => json => { draft_uid => 'x' })->status_is(400)->json_is('/error', 'draft_uid is the whole number of a draft (from mail-drafts)');
    $t->post_ok('/api/v1/mail/send' => $W => json => { draft_uid => 504 })->status_is(400)->json_is('/error', 'the draft has no recipients: save it with to first');
    ok $mail->{folders}{Drafts}{messages}{504}, 'a draft that could not go stays';
    $t->post_ok('/api/v1/mail/send' => $R => json => { draft_uid => 504 })->status_is(403, 'a read token sends no draft');
    # a recipient the server refuses: 400 with its words, the draft kept
    $t->post_ok('/api/v1/mail/drafts' => $W => json => { to => 'nobody@example.com', subject => 'x' })->status_is(200);
    my $bad = $t->tx->res->json->{uid};
    $t->post_ok('/api/v1/mail/send' => $W => json => { draft_uid => $bad })->status_is(400)->json_like('/error', qr/^the mail server refused a recipient/);
    ok $mail->{folders}{Drafts}{messages}{$bad}, 'the draft stays when the send fails';
    # a draft another client saved, with a file attached: it goes with its parts
    $mail->{folders}{Drafts}{messages}{600} = { raw => $mixed =~ s/you\@example\.com/bob\@example.com/r =~ s/^From: Ann <ann\@example\.com>/From: shop\@ann.example.com/mr, flags => ['\Draft'] };
    $t->post_ok('/api/v1/mail/send' => $W => json => { draft_uid => 600 })->status_is(202)->json_is('/from', 'shop@ann.example.com', 'the sender the draft names, checked as hers');
    my $pm = Hearth::Mail::Client::parse_message($mail->{sent}[-1]{message});
    is_deeply [ map { $_->{name} } @{ $pm->{attachments} } ], [ 'menu.pdf', 'logo.png' ], 'a draft webmail saved with files goes with them';
    $mail->{folders}{Drafts}{messages}{601} = { raw => "From: bob\@example.com\r\nTo: carol\@example.com\r\nSubject: s\r\n\r\nx\r\n", flags => ['\Draft'] };
    $t->post_ok('/api/v1/mail/send' => $W => json => { draft_uid => 601 })->status_is(400)->json_like('/error', qr/^the draft's sender will not do: 'bob\@example\.com' is not one of your addresses/);
    $mail->{folders} = mailbox();
}

# ---- move, flags, delete
$mail->{folders} = mailbox();
$t->post_ok('/api/v1/mail/messages/2/move' => $R => json => { to => 'Lists' })->status_is(403);
$t->post_ok('/api/v1/mail/messages/2/move' => $W => json => { to => 'Lists' })->status_is(200)->json_is('/uid', 2)->json_is('/mailbox', 'INBOX')->json_is('/to', 'Lists')->json_is('/new_uid', 101);
ok !$mail->{folders}{INBOX}{messages}{2}, 'gone from INBOX'; ok $mail->{folders}{Lists}{messages}{101}, 'in Lists';
$t->post_ok('/api/v1/mail/messages/101/move' => $W => json => { mailbox => 'Lists', to => 'Archive' })->status_is(200)->json_is('/to', 'Archive'); ok $mail->{folders}{Archive}, 'a folder that was not there is made';
$t->post_ok('/api/v1/mail/messages/1/move' => $W => json => {})->status_is(400)->json_is('/error', 'to: the folder to move the message to');
$t->post_ok('/api/v1/mail/messages/1/move' => $W => json => { to => 'INBOX' })->status_is(400)->json_is('/error', 'the message is in that folder already');
$t->post_ok('/api/v1/mail/messages/99/move' => $W => json => { to => 'Lists' })->status_is(404)->json_is('/error', 'no such message');
$t->post_ok('/api/v1/mail/messages/1/flags' => $W => json => { seen => JSON::PP::false, flagged => 'true' })->status_is(200)->json_is('/flags/seen', JSON::PP::false)->json_is('/flags/flagged', JSON::PP::true)->json_is('/flags/answered', JSON::PP::false);
is_deeply $mail->{folders}{INBOX}{messages}{1}{flags}, ['\Flagged'], 'the flags on the server';
$t->post_ok('/api/v1/mail/messages/1/flags' => $W => json => { answered => 1 })->status_is(200)->json_is('/flags/answered', JSON::PP::true)->json_is('/flags/flagged', JSON::PP::true, 'a flag not named is kept');
$t->post_ok('/api/v1/mail/messages/1/flags' => $W => json => {})->status_is(400)->json_like('/error', qr/^nothing to change/);
$t->post_ok('/api/v1/mail/messages/1/flags' => $W => json => { seen => 1, mailbox => 'Nope' })->status_is(404);
my $n2 = @{ $store->{audit} };
$t->delete_ok('/api/v1/mail/messages/3' => $W)->status_is(200)->json_is('/trashed', JSON::PP::true)->json_is('/to', 'Trash')->json_is('/deleted', JSON::PP::false)->json_is('/new_uid', 101);
ok !$mail->{folders}{INBOX}{messages}{3}, 'out of INBOX'; ok $mail->{folders}{Trash}{messages}{101}, 'in the Trash'; is scalar @{ $store->{audit} }, $n2, 'a move to the Trash is not audited';
$t->delete_ok('/api/v1/mail/messages/101?mailbox=Trash' => $W)->status_is(200)->json_is('/deleted', JSON::PP::true)->json_is('/trashed', JSON::PP::false)->json_is('/mailbox', 'Trash');
ok !$mail->{folders}{Trash}{messages}{101}, 'gone for good'; is $store->{audit}[-1]{event}, 'mail.deleted', 'and audited'; is_deeply [ @{ $store->{audit}[-1]{details} }{qw(mailbox uid)} ], [ 'Trash', 101 ];
$t->delete_ok('/api/v1/mail/messages/3' => $R)->status_is(403, 'a read token deletes nothing');
# no Trash on the server: one is made
delete $mail->{folders}{Trash};
$t->delete_ok('/api/v1/mail/messages/1' => $W)->status_is(200)->json_is('/to', 'Trash'); ok $mail->{folders}{Trash}, 'the Trash made';

# ---- usage
$t->get_ok('/api/v1/mail/usage' => $R)->status_is(200)->json_is('/bytes', 3145728)->json_is('/limit_bytes', 1073741824)->json_is('/percent', 0)->json_is('/messages', 2)->json_is('/unseen', 2)->json_has('/limits')->json_has('/usage');
{ local $mail->{quota} = undef; $t->get_ok('/api/v1/mail/usage' => $R)->status_is(200)->json_is('/bytes', undef)->json_is('/percent', undef, 'a server without quotas: nulls') }
{ local $mail->{quota} = { bytes => 900, limit_bytes => 1000 }; $t->get_ok('/api/v1/mail/usage' => $R)->json_is('/percent', 90) }

# ---- the failures around the connection
{ local $mail->{bad_login} = 1; $t->get_ok('/api/v1/mail/mailboxes' => $R)->status_is(502)->json_is('/error', 'could not open your mailbox: could not sign in to the mail server'); is $store->{dropped}[-1], $store->{minted}[-1]{token}, 'the token is dropped when the sign-in fails' }
{ local $store->{no_db} = 1; $t->get_ok('/api/v1/mail/mailboxes' => $R)->status_is(500)->json_like('/error', qr/^could not make a token for the mailbox: no database/) }
# nothing names a mail server and the fleet overview knows no mail node: 503 on every mail ability
$app->hearth({ base_domain => 'example.com', features => { api => { enabled => 1 }, identity => {}, web => {} } });
$app->relay(FakeRelay->new({ nodes => [ { node => '198.51.100.11', reachable => JSON::PP::true, features => { web => { state => 'ok' } } } ] }));
Hearth::API::Mail::forget_fleet();
$t->get_ok('/api/v1/mail/mailboxes' => $R)->status_is(503)->json_is('/error', 'no mail server is known to this node: the fleet overview names no mail node, and features.api.mail_host is not set');
$t->post_ok('/api/v1/mail/send' => $W => json => { to => 'bob@example.com', text => 'x' })->status_is(503)->json_like('/error', qr/^no mail server is known/);
# the overview names the mail pool: the API on a login node finds it by itself (the relay's read of the overview, cached a minute)
$app->relay(FakeRelay->new({ nodes => [ { node => '198.51.100.21', reachable => JSON::PP::true, features => { mail => { state => 'ok' } }, vips => [ { feature => 'mail', address => '198.51.100.241', held => JSON::PP::true } ] } ] }));
Hearth::API::Mail::forget_fleet();
@made = ();
$t->get_ok('/api/v1/mail/mailboxes' => $R)->status_is(200);
is_deeply [ @{ $made[0] }{qw(host name smtp_name)} ], [ '198.51.100.241', 'imap.example.com', 'smtp.example.com' ], 'the mailbox opened at the mail vip the overview names, under the suite bundle\'s names';
$app->relay(FakeRelay->new({}));
$t->get_ok('/api/v1/mail/mailboxes' => $R)->status_is(200, 'the overview gone a moment later: the answer of a minute ago still serves');
Hearth::API::Mail::forget_fleet();
$t->get_ok('/api/v1/mail/mailboxes' => $R)->status_is(503, '... until it is read again');

done_testing;
