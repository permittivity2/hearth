# The whole message over the API (Gardner 2026-12-29: "the ENTIRE email is available"): mail-raw (the message as stored,
# bytes or base64 in JSON, Range, the caps, the MCP tool's smaller cap), mail-part (one MIME part by its IMAP section
# number, the safe serving rule), mail-headers (the header section alone), and mail-read's additions (headers,
# headers_list, parts; parts=0) -- every earlier field with its type unchanged. The fixture t/data/mail-full-message.eml is
# multipart/mixed: multipart/alternative (text/plain in ISO-8859-1, multipart/related: the HTML in ISO-8859-1 + an inline
# PNG by cid:), an SVG attachment and an attached message; folded headers, encoded words, raw Latin-1 and UTF-8 header bytes.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Mail::Client;
use Hearth::API::Mail;
use JSON::PP ();
use MIME::Base64 ();
use Digest::SHA ();
use Encode ();

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
plan skip_all => 'Email::MIME is not installed (apt install libemail-mime-perl)' unless eval { require Email::MIME; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{MOJO_LOG_LEVEL} = 'fatal';
$ENV{HEARTH_TLS_DIR} = "$FindBin::Bin/no-such-dir"; $ENV{HEARTH_CA_DIR} = "$FindBin::Bin/no-such-dir";
$ENV{HEARTH_FLEET_OVERVIEW} = "$FindBin::Bin/no-such-dir/fleet-overview.json";
require Hearth::API::App;

my $fixture = do { open my $f, '<:raw', "$FindBin::Bin/data/mail-full-message.eml" or die "the fixture: $!"; local $/; <$f> };
ok length $fixture > 1000 && $fixture =~ /\r\n/, 'the fixture is there, with CRLF line ends';
my $PNG = MIME::Base64::decode_base64('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==');

# ---- the pure helpers ----------------------------------------------------------------------------------------------------------
my $hdr = Hearth::Mail::Client::header_section($fixture);
like $hdr, qr/\AReturn-Path: <ann\@example\.com>\r\n/, 'the header section starts at the top';
like $hdr, qr/  boundary="mix"\r\n\z/, 'and ends with the last header line (the empty line left out)';
is Hearth::Mail::Client::header_section("A: b\n\nbody"), "A: b\n", 'LF line ends too';
is Hearth::Mail::Client::header_section("\r\nbody"), '', 'no headers at all';
my $text = Hearth::Mail::Client::headers_text($hdr);
unlike $text, qr/\r/, 'headers: LF line ends';
like $text, qr/^Received: from mx\.example\.net \(mx\.example\.net \[192\.0\.2\.25\]\)\n\tby mail\.example\.com \(Postfix\) with ESMTPS id 4QX1Y2Z3;\n\tTue, 29 Dec 2026/m, 'folded lines kept as received';
like $text, qr/^Subject: =\?ISO-8859-1\?Q\?Caf=E9\?=\n =\?ISO-8859-1\?Q\?_au_lait\?=\n/m, 'encoded words as written';
like $text, qr/^X-Note: na\x{ef}ve latin-1 bytes$/m, 'raw Latin-1 bytes read as Latin-1';
like $text, qr/^X-Utf: \x{e9}t\x{e9} in UTF-8$/m, 'raw UTF-8 bytes read as UTF-8';
my $list = Hearth::Mail::Client::headers_list($hdr);
is_deeply [ map { $_->{name} } @$list ], [qw(Return-Path Delivered-To Received From To Subject Date Message-ID X-Note X-Utf MIME-Version Content-Type)], 'headers_list: every header, in order';
my %hl = map { $_->{name} => $_->{value} } @$list;
is $hl{Subject}, "Caf\x{e9} au lait", 'unfolded and decoded';
is $hl{From}, "Ren\x{e9}e <ann\@example.com>", 'an encoded display name decoded';
like $hl{Received}, qr/^from mx\.example\.net .*\tby mail\.example\.com .*\tTue, 29 Dec 2026 10:40:12 \+0000 \(UTC\)$/, 'a folded value on one line';

my $m = Hearth::Mail::Client::parse_message($fixture);
is_deeply [ map { [ $_->{id}, $_->{parent}, $_->{type}, $_->{role} ] } @{ $m->{mime} } ],
          [ [ '1', undef, 'multipart/alternative', 'multipart' ], [ '1.1', '1', 'text/plain', 'text' ], [ '1.2', '1', 'multipart/related', 'multipart' ],
            [ '1.2.1', '1.2', 'text/html', 'html' ], [ '1.2.2', '1.2', 'image/png', 'attachment' ], [ '2', undef, 'image/svg+xml', 'attachment' ], [ '3', undef, 'message/rfc822', 'attachment' ] ],
          'every MIME part with its IMAP section number, parent, type and role';
is_deeply [ map { $_->{attachment} } @{ $m->{mime} } ], [ undef, undef, undef, undef, 1, 2, 3 ], 'an attachment part names its index in attachments';
is $m->{part_by_id}{'1.2.2'}->body, $PNG, 'the id reaches the bytes of the right part';
is_deeply [ map { $_->{name} } @{ $m->{attachments} } ], [ 'logo.png', 'chart.svg', 'part-5' ], 'the attachments as before';
my $single = Hearth::Mail::Client::parse_message("From: a\@example.com\r\nSubject: x\r\nContent-Type: text/plain\r\n\r\nhello\r\n");
is_deeply [ map { [ $_->{id}, $_->{role} ] } @{ $single->{mime} } ], [ [ '1', 'text' ] ], 'a message that is not multipart: part 1';

# ---- the fakes (as t/93's), with the server's size and header fetch, and the flags kept -------------------------------------------
{
    package FakeStore;
    my %ann = (account_id => 1, email => 'ann@example.com', display_name => 'Ann', roles => ['user'], status => 'active');
    sub new { bless { tokens => { ('r' x 48) => { %ann, kind => 'personal', scope => 'read', name => 'phone', session_id => undef }, ('w' x 48) => { %ann, kind => 'session', scope => 'write', name => undef, session_id => 's1' } }, minted => [], dropped => [] }, shift }
    sub api_token_resolve ($self, $raw) { my $t = $self->{tokens}{$raw} or return undef; return { %$t } }
    sub find ($self, $email) { return lc $email eq 'ann@example.com' ? { %ann } : undef }
    sub create_oauth_token ($self, %t) { push @{ $self->{minted} }, { %t }; 1 }
    sub delete_oauth_token ($self, $raw) { push @{ $self->{dropped} }, $raw; 1 }
    sub count_sessions ($self) { 1 }
    sub _audit { 1 }
    sub dbh { undef }

    package FakeMail;
    sub new ($class, %o) { return bless { log => [], %o }, $class }
    sub login ($s, $email, $tok) { push @{ $s->{log} }, "login $email"; 1 }
    sub logout ($s) { push @{ $s->{log} }, 'logout'; 1 }
    sub _f ($s, $name) { my $f = $s->{folders}{$name} or die "no mailbox named $name\n"; $s->{cur} = $name; return $f }
    sub open ($s, $name) { push @{ $s->{log} }, "examine $name"; return scalar keys %{ $s->_f($name)->{messages} } }
    sub select ($s, $name) { push @{ $s->{log} }, "select $name"; return scalar keys %{ $s->_f($name)->{messages} } }
    sub _m ($s, $uid) { return $s->{folders}{ $s->{cur} }{messages}{$uid} }
    sub size ($s, $uid) { push @{ $s->{log} }, "size $uid"; my $e = $s->_m($uid) or return undef; return length $e->{raw} }
    sub message ($s, $uid) { push @{ $s->{log} }, "body.peek $uid"; my $e = $s->_m($uid) or die "no such message\n"; return $e->{raw} }
    sub header_block ($s, $uid) { push @{ $s->{log} }, "header.peek $uid"; my $e = $s->_m($uid) or die "no such message\n"; return Hearth::Mail::Client::header_section($e->{raw}) . "\r\n" }
    sub flags ($s, $uid) { my $e = $s->_m($uid) or return undef; return [ @{ $e->{flags} } ] }
    sub set_flags ($s, $uid, %o) { my $e = $s->_m($uid); push @{ $e->{flags} }, @{ $o{add} // [] }; 1 }
}
my $big = "From: a\@example.com\r\nSubject: big\r\nContent-Type: text/plain\r\n\r\n" . ("x" x 76 . "\r\n") x 15_000;     # ~1.2 MB
my $mail = FakeMail->new(folders => { INBOX => { messages => { 7 => { raw => $fixture, flags => [] }, 8 => { raw => $big, flags => [] } } } });
my $store = FakeStore->new;
my $t = Test::Mojo->new('Hearth::API::App');
my $app = $t->app;
my %cfg = (base_domain => 'example.com', features => { api => { enabled => 1, mail_host => '198.51.100.141' }, identity => {}, web => {}, mail => { enabled => 1, domains => ['example.com'] } });
$app->hearth({ %cfg });
$app->identity($store);
$app->mail_client(sub (%o) { return $mail });
my $R = { Authorization => 'Bearer ' . ('r' x 48) };
my $W = { Authorization => 'Bearer ' . ('w' x 48) };
my $seen = sub ($uid) { return scalar grep { lc eq '\\seen' } @{ $mail->{folders}{INBOX}{messages}{$uid}{flags} } };

# ---- mail-raw: the bytes as stored ------------------------------------------------------------------------------------------------
$mail->{log} = [];
$t->get_ok('/api/v1/mail/messages/7/raw' => $R)->status_is(200)->content_type_is('message/rfc822')
  ->header_is('X-Content-Type-Options' => 'nosniff')->header_like('Content-Security-Policy' => qr/sandbox/)->header_is('Accept-Ranges' => 'bytes')
  ->header_is('X-Hearth-Sha256' => Digest::SHA::sha256_hex($fixture))
  ->header_is('Content-Disposition' => q{attachment; filename="Caf_ au lait.eml"; filename*=UTF-8''Caf%C3%A9%20au%20lait.eml}, 'named after the subject, ASCII and UTF-8');
ok $t->tx->res->body eq $fixture, 'the bytes are the stored message, byte for byte';
is Digest::SHA::sha256_hex($t->tx->res->body), Digest::SHA::sha256_hex($fixture), 'the same sha256';
is_deeply [ grep { !/^login|^logout/ } @{ $mail->{log} } ], [ 'examine INBOX', 'size 7', 'body.peek 7' ], 'read-only, the size asked before the bytes, BODY.PEEK';
is $seen->(7), 0, '\\Seen not set';
$t->get_ok('/api/v1/mail/messages/7/raw' => { %$R, Range => 'bytes=0-10' })->status_is(206)->header_is('Content-Range' => 'bytes 0-10/' . length $fixture)->content_is(substr($fixture, 0, 11), 'a Range answered with the slice');
$t->get_ok('/api/v1/mail/messages/7/raw?format=b64' => $R)->status_is(200)->json_is('/uid', 7)->json_is('/mailbox', 'INBOX')->json_is('/encoding', 'base64')
  ->json_is('/size', length $fixture)->json_is('/content_type', 'message/rfc822')->json_is('/sha256', Digest::SHA::sha256_hex($fixture))->json_is('/filename', "Caf\x{e9} au lait.eml");
ok MIME::Base64::decode_base64($t->tx->res->json->{data}) eq $fixture, 'b64: the round trip gives the stored bytes';
$t->get_ok('/api/v1/mail/messages/7/raw?format=pdf' => $R)->status_is(400)->json_like('/error', qr/^format is raw/);
$t->get_ok('/api/v1/mail/messages/99/raw' => $R)->status_is(404, 'no such message');
$t->get_ok('/api/v1/mail/messages/7/raw?mailbox=Nope' => $R)->status_is(404, 'no such folder');
# the cap: the size the server keeps, asked first -- the bytes never read
$app->hearth({ %cfg, features => { %{ $cfg{features} }, api => { %{ $cfg{features}{api} }, mail_raw_max_mb => 1 } } });
$mail->{log} = [];
$t->get_ok('/api/v1/mail/messages/8/raw' => $R)->status_is(413)->json_like('/error', qr/^the message is \d+ bytes, more than the 1 MB this realm serves at once \(features\.api\.mail_raw_max_mb\)/);
ok !(grep { /^body\.peek/ } @{ $mail->{log} }), 'over the cap: the bytes were never fetched';
$t->get_ok('/api/v1/mail/messages/8/parts/1' => $R)->status_is(413, 'mail-part under the same cap');
$app->hearth({ %cfg });
$t->get_ok('/api/v1/mail/messages/8/raw' => $R)->status_is(200, 'under the default 64 MB it goes');

# ---- mail-part: one part by its id, the safe rule ---------------------------------------------------------------------------------
$t->get_ok('/api/v1/mail/messages/7/parts/1.1' => $R)->status_is(200)->content_type_is('text/plain; charset=iso-8859-1')->header_is('X-Content-Type-Options' => 'nosniff')
  ->header_like('Content-Disposition' => qr/^inline; filename="part-1\.1\.txt"$/)->content_is("Caf\xe9 au lait at noon?", 'the text part decoded from quoted-printable, its own charset');
$t->get_ok('/api/v1/mail/messages/7/parts/1.1?charset=utf-8' => $R)->status_is(200)->content_type_is('text/plain; charset=utf-8');
is $t->tx->res->body, Encode::encode('UTF-8', "Caf\x{e9} au lait at noon?"), 'charset=utf-8: converted';
$t->get_ok('/api/v1/mail/messages/7/parts/1.2.1' => $R)->status_is(200)->content_type_is('text/html; charset=iso-8859-1')
  ->header_is('X-Content-Type-Options' => 'nosniff')->header_is('Content-Security-Policy' => "default-src 'none'; sandbox")
  ->header_like('Content-Disposition' => qr/^attachment; /, 'HTML: always an attachment, sandboxed, never sniffed');
like $t->tx->res->body, qr{<script>alert\(1\)</script>}, 'the bytes as they are (nothing runs: it is an attachment)';
$t->get_ok('/api/v1/mail/messages/7/parts/1.2.1?download=0' => $R)->header_like('Content-Disposition' => qr/^attachment; /, 'download=0 does not make HTML inline');
$t->get_ok('/api/v1/mail/messages/7/parts/1.2.2' => $R)->status_is(200)->content_type_is('image/png')->header_is('Content-Disposition' => 'inline; filename="logo.png"', 'an image inline');
ok $t->tx->res->body eq $PNG, 'the inline image\'s bytes';
$t->get_ok('/api/v1/mail/messages/7/parts/1.2.2?download=1' => $R)->header_is('Content-Disposition' => 'attachment; filename="logo.png"', 'download=1: an attachment');
$t->get_ok('/api/v1/mail/messages/7/parts/1.2.2' => { %$R, Range => 'bytes=1-3' })->status_is(206)->content_is(substr($PNG, 1, 3), 'a Range');
$t->get_ok('/api/v1/mail/messages/7/parts/2' => $R)->status_is(200)->content_type_is('image/svg+xml')->header_is('Content-Disposition' => 'attachment; filename="chart.svg"', 'SVG: an attachment')
  ->header_is('Content-Security-Policy' => "default-src 'none'; sandbox");
$t->get_ok('/api/v1/mail/messages/7/parts/3' => $R)->status_is(200)->content_type_is('message/rfc822')->header_is('Content-Disposition' => 'attachment; filename="part-3.eml"', 'an attached message: an .eml')
  ->content_like(qr/^From: Carl <carl\@example\.org>\r\nSubject: The forwarded one\r\n/);
$t->get_ok('/api/v1/mail/messages/7/parts/9' => $R)->status_is(404)->json_like('/error', qr/^the message has no part 9/);
$t->get_ok('/api/v1/mail/messages/7/parts/1.9' => $R)->status_is(404);
$t->get_ok('/api/v1/mail/messages/7/parts/1' => $R)->status_is(400)->json_is('/error', 'part 1 is a multipart/alternative container: ask for one of its parts (1.1, 1.2)');
$t->get_ok('/api/v1/mail/messages/7/parts/x' => $R)->status_is(400)->json_like('/error', qr/^the part id is its section number/);
$t->get_ok('/api/v1/mail/messages/7/parts/0' => $R)->status_is(400);
$t->get_ok('/api/v1/mail/messages/7/parts/1.1?charset=latin-1' => $R)->status_is(400);
is $seen->(7), 0, 'still not \\Seen';

# ---- the attachment's answer gets the same safety headers (added; the bytes and the type as before) -----------------------------
$t->get_ok('/api/v1/mail/messages/7/attachments/2' => $R)->status_is(200)->content_type_is('image/svg+xml')->header_is('X-Content-Type-Options' => 'nosniff')->header_like('Content-Security-Policy' => qr/sandbox/);

# ---- mail-read: the additions, the old fields as they were --------------------------------------------------------------------------
$t->get_ok('/api/v1/mail/messages/7' => $R)->status_is(200)->json_is('/subject', "Caf\x{e9} au lait")->json_is('/text', "Caf\x{e9} au lait at noon?")->json_is('/text_from', 'plain')
  ->json_is('/headers', $text)->json_is('/headers_list/5', { name => 'Subject', value => "Caf\x{e9} au lait" })
  ->json_is('/parts/3/id', '1.2.1')->json_is('/parts/3/role', 'html')->json_is('/parts/4/content_id', 'logo@example.com')->json_is('/parts/4/attachment', 1)
  ->json_is('/parts/1/charset', 'iso-8859-1')->json_is('/parts/1/encoding', 'quoted-printable')->json_is('/parts/0/size', undef)->json_is('/parts/0/parent', undef);
my $j = $t->tx->res->json;
my $body = $t->tx->res->body;
like $body, qr/"size":70[,}]/, 'a part\'s size a number';
ok((!grep { !JSON::PP::is_bool($_->{inline}) || !JSON::PP::is_bool($_->{alternative}) } @{ $j->{parts} }), 'inline and alternative JSON booleans');
is_deeply [ sort keys %{ $j->{parts}[0] } ], [ sort qw(id parent type charset encoding size disposition filename content_id inline role attachment alternative) ], 'a part\'s keys';
is_deeply [ sort keys %{ $j->{attachments}[0] } ], [ sort qw(index name type size content_id inline) ], 'the attachments\' keys as before';
ok JSON::PP::is_bool($j->{html_truncated}) && !ref $j->{size} && $j->{size} == length $fixture && !ref $j->{delivered_to}, 'the earlier fields\' types as before';
my @old = qw(uid mailbox from from_address to cc reply_to subject date message_id in_reply_to flags size text text_from attachments html html_truncated delivered_to original_to reply_from);
is_deeply [ grep { !exists $j->{$_} } @old ], [], 'every earlier field still there';
$t->get_ok('/api/v1/mail/messages/7?parts=0' => $R)->status_is(200);
my $j0 = $t->tx->res->json;
ok !exists $j0->{headers} && !exists $j0->{headers_list} && !exists $j0->{parts}, 'parts=0 leaves the three out';
is_deeply [ sort keys %$j0 ], [ sort @old, qw(from_parsed to_list cc_list reply_to_list) ], 'and the answer is the earlier one, with the parsed addresses (docs/api.md "Names and addresses")';
is $seen->(7), 0, 'mail-read leaves \\Seen alone as before';
# every part id of the list reaches the bytes the parser gives that part
for my $p (grep { $_->{role} ne 'multipart' } @{ $j->{parts} }) {
    $t->get_ok("/api/v1/mail/messages/7/parts/$p->{id}" => $R)->status_is(200);
    ok $t->tx->res->body eq ($m->{part_by_id}{ $p->{id} }->body // ''), "part $p->{id}: the right bytes ($p->{type})";
    is length $t->tx->res->body, $p->{size}, "part $p->{id}: size as listed";
}

# ---- mail-headers: the header section alone ---------------------------------------------------------------------------------------
$mail->{log} = [];
$t->get_ok('/api/v1/mail/messages/7/headers' => $R)->status_is(200)->json_is('/uid', 7)->json_is('/headers', $text)->json_is('/headers_list', $j->{headers_list});
ok !(grep { /^body\.peek/ } @{ $mail->{log} }) && (grep { /^header\.peek 7$/ } @{ $mail->{log} }), 'BODY.PEEK[HEADER] only: the body never fetched';
$t->get_ok('/api/v1/mail/messages/99/headers' => $R)->status_is(404);

# ---- MCP: mail-raw is a tool, always base64 in JSON, under the smaller cap; mail-part is no tool ----------------------------------------
my $rpc = sub ($name, $args) { return { jsonrpc => '2.0', id => 1, method => 'tools/call', params => { name => $name, arguments => $args } } };
my %mh = (%$W, Accept => 'application/json, text/event-stream', 'X-Forwarded-For' => '203.0.113.9');
$t->post_ok('/mcp' => \%mh => json => $rpc->('mail-raw', { uid => 7 }))->status_is(200)->json_is('/result/isError', JSON::PP::false)
  ->json_is('/result/structuredContent/encoding', 'base64')->json_is('/result/structuredContent/size', length $fixture);
ok MIME::Base64::decode_base64($t->tx->res->json->{result}{structuredContent}{data}) eq $fixture, 'MCP: base64 whatever format says, the same bytes';
$t->post_ok('/mcp' => \%mh => json => $rpc->('mail-raw', { uid => 7, format => 'raw' }))->status_is(200)->json_is('/result/structuredContent/encoding', 'base64', 'format=raw through MCP: still base64');
$t->post_ok('/mcp' => \%mh => json => $rpc->('mail-raw', { uid => 8 }))->status_is(200)->json_is('/result/isError', JSON::PP::true)
  ->json_like('/result/content/0/text', qr/^413: the message is \d+ bytes, more than the 512 KB an AI client may take/, 'the smaller cap for an AI client');
$t->post_ok('/mcp' => \%mh => json => $rpc->('mail-part', { uid => 7, id => '1.1' }))->status_is(200)->json_like('/error/message', qr/^Unknown tool: mail-part/, 'mail-part is no tool (bytes)');
$t->post_ok('/mcp' => \%mh => json => $rpc->('mail-headers', { uid => 7 }))->status_is(200)->json_is('/result/structuredContent/headers', $text, 'mail-headers is a tool');
$t->get_ok('/api/v1/mail/messages/8/raw' => { %$R, 'X-Hearth-MCP' => 1 })->status_is(413, 'a client sending the MCP header itself only gets the smaller cap');

# ---- the records ------------------------------------------------------------------------------------------------------------------
my %idx = map { $_->{id} => $_ } @{ $app->abilities };
is $idx{'mail-raw'}{path}, '/mail/messages/:uid/raw'; is $idx{'mail-part'}{path}, '/mail/messages/:uid/parts/#id'; is $idx{'mail-headers'}{path}, '/mail/messages/:uid/headers';
is $idx{$_}{scope}, 'read', "$_: a read token" for qw(mail-raw mail-part mail-headers);
ok((grep { $_->{name} eq 'parts' && $_->{in} eq 'query' } @{ $idx{'mail-read'}{params} }), 'mail-read: parts=0 documented');
my $resp = JSON::PP->new->decode($idx{'mail-read'}{response});
ok exists $resp->{headers} && exists $resp->{headers_list} && exists $resp->{parts}, 'mail-read\'s example shows the additions';

# a forwarded message (message/rfc822) is attached as it is: 7bit or 8bit, never base64 (RFC 2046 5.2.1); a very long line makes it octet-stream
{
    my $inner = "From: a\@example.com\nSubject: inner\n\nhello\n";
    my ($raw) = Hearth::Mail::Client::compose(from => 'ann@example.com', to => ['b@example.net'], subject => 'Fwd', text => 'see', attachments => [ { name => 'inner.eml', type => 'message/rfc822', body => $inner } ]);
    like $raw, qr{Content-Type: message/rfc822.*?Content-Transfer-Encoding: 7bit}si, 'message/rfc822 part: 7bit for ASCII';
    unlike $raw, qr{Content-Type: message/rfc822[^\n]*\n(?:[^\n]+\n)*?[^\n]*base64}i, 'message/rfc822 part: never base64';
    my ($raw8) = Hearth::Mail::Client::compose(from => 'ann@example.com', to => ['b@example.net'], subject => 'Fwd', text => 'see', attachments => [ { name => 'i.eml', type => 'message/rfc822', body => "Subject: \xc3\xa9\n\nx\n" } ]);
    like $raw8, qr{Content-Transfer-Encoding: 8bit}i, '...8bit when the message has 8-bit bytes';
    my ($rawl) = Hearth::Mail::Client::compose(from => 'ann@example.com', to => ['b@example.net'], subject => 'Fwd', text => 'see', attachments => [ { name => 'l.eml', type => 'message/rfc822', body => ("x" x 1200) . "\n" } ]);
    like $rawl, qr{Content-Type: application/octet-stream}i, '...a line past 998 bytes: octet-stream (base64)';
}

done_testing;
