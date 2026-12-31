# Names and addresses (docs/api.md "Names and addresses"): Hearth::Mail::Addresses reads the address lists real mail clients
# write -- Outlook's unquoted "Last, First <address>" and its semicolons, Gmail's and Apple Mail's quoted names, Thunderbird's
# encoded words, old comments, groups, mailto: links -- and refuses what would inject a header. Then the API takes them in
# mail-send and the drafts (the header a proper mailbox list, the envelope bare addresses), and answers from_parsed, to_list,
# cc_list and reply_to_list beside the string fields. Fake mail client.
use v5.36;
use utf8;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Mail::Addresses;
use Encode ();
use JSON::PP ();

binmode Test::More->builder->$_, ':encoding(UTF-8)' for qw(output failure_output todo_output);

sub P ($in, %o) { my ($i, $p) = Hearth::Mail::Addresses::parse($in, strict => 1, %o); return ($i, $p) }
sub pairs ($in, %o) { my ($i) = P($in, %o); return [ map { [ $_->{name}, $_->{address} ] } @$i ] }
sub ok_list ($in, $want, $what) { my ($i, $p) = P($in); is_deeply [ map { [ $_->{name}, $_->{address} ] } @$i ], $want, $what; is scalar(@$p), 0, "$what: no problems" or diag explain $p }
sub bad ($in, $piece, $what, $why = undef) {
    my ($i, $p) = P($in);
    ok scalar(@$p), "$what: refused";
    is $p->[0]{piece}, $piece, "$what: the piece named" if defined $piece;
    like $p->[0]{why}, $why, "$what: why" if $why;
}

# ---- the shapes mail clients write ----
ok_list 'jeff20170316@gmail.com', [ [ undef, 'jeff20170316@gmail.com' ] ], 'a bare address';
ok_list 'Jeff Gardner <jeff20170316@gmail.com>', [ [ 'Jeff Gardner', 'jeff20170316@gmail.com' ] ], 'the outbox bug: Name <address>';
ok_list '<ann@example.com>', [ [ undef, 'ann@example.com' ] ], 'an address alone in brackets';
ok_list '"Gardner, Jeff" <jeff@x.com>', [ [ 'Gardner, Jeff', 'jeff@x.com' ] ], 'a quoted name with a comma';
ok_list 'Gardner, Jeff <jeff@x.com>; Other Person <o@y.com>', [ [ 'Gardner, Jeff', 'jeff@x.com' ], [ 'Other Person', 'o@y.com' ] ], 'Outlook: unquoted comma, semicolons';
ok_list 'Gardner, Jeff <jeff@x.com>, Smith, Ann <ann@y.com>', [ [ 'Gardner, Jeff', 'jeff@x.com' ], [ 'Smith, Ann', 'ann@y.com' ] ], 'Outlook: unquoted commas, commas between';
ok_list 'Smith, John, Jr. <j@x.com>', [ [ 'Smith, John, Jr.', 'j@x.com' ] ], 'two unquoted commas in one name';
ok_list 'Gardner, Jeff <jeff@x.com>;', [ [ 'Gardner, Jeff', 'jeff@x.com' ] ], 'Outlook: a trailing semicolon';
ok_list "a\@x.com; b\@y.com;  ", [ [ undef, 'a@x.com' ], [ undef, 'b@y.com' ] ], 'semicolons and a trailing one with spaces';
ok_list "a\@x.com,,, ,b\@y.com", [ [ undef, 'a@x.com' ], [ undef, 'b@y.com' ] ], 'empty pieces';
ok_list "a\@x.com\nb\@y.com\r\nc\@z.com", [ [ undef, 'a@x.com' ], [ undef, 'b@y.com' ], [ undef, 'c@z.com' ] ], 'one per line';
ok_list 'a@x.com b@y.com', [ [ undef, 'a@x.com' ], [ undef, 'b@y.com' ] ], 'space-separated addresses';
ok_list '"Example, Ann; the \"boss\"" <ann@example.com>', [ [ 'Example, Ann; the "boss"', 'ann@example.com' ] ], 'a quoted name: comma, semicolon, escaped quotes';
ok_list '"Back\\\\slash" <b@x.com>', [ [ 'Back\\slash', 'b@x.com' ] ], 'an escaped backslash';
ok_list 'ann@example.com (Ann Example)', [ [ 'Ann Example', 'ann@example.com' ] ], 'an old-style comment as the name';
ok_list 'Ann Example <ann@example.com> (work)', [ [ 'Ann Example', 'ann@example.com' ] ], 'Name <address> (comment): the comment dropped';
ok_list 'Ann (the boss) Example <ann@example.com>', [ [ 'Ann Example', 'ann@example.com' ] ], 'a comment inside the name';
ok_list '=?UTF-8?B?SsO2cmcgTcO8bGxlcg==?= <jm@example.de>', [ [ 'Jörg Müller', 'jm@example.de' ] ], 'an encoded-word name (B)';
ok_list '=?iso-8859-1?Q?J=F6rg_M=FCller?= <jm@example.de>', [ [ 'Jörg Müller', 'jm@example.de' ] ], 'an encoded-word name (Q, Latin-1)';
ok_list '=?UTF-8?Q?J=C3=B6rg?= =?UTF-8?Q?_M=C3=BCller?= <jm@example.de>', [ [ 'Jörg Müller', 'jm@example.de' ] ], 'two encoded words joined';
ok_list '"=?UTF-8?B?R2FyZG5lciwgSmVmZg==?=" <j@x.com>', [ [ 'Gardner, Jeff', 'j@x.com' ] ], 'an encoded word inside quotes (common, not by the RFC)';
ok_list '=?UTF-8?B?R2FyZG5lciwgSmVmZg==?= <j@x.com>, b@y.com', [ [ 'Gardner, Jeff', 'j@x.com' ], [ undef, 'b@y.com' ] ], 'an encoded name with a comma in it';
ok_list 'undisclosed-recipients:;', [], 'group syntax: nobody';
ok_list 'undisclosed-recipients:; ann@example.com', [ [ undef, 'ann@example.com' ] ], 'an empty group then an address';
ok_list 'Friends: a@x.com, Bob <b@y.com>;', [ [ undef, 'a@x.com' ], [ 'Bob', 'b@y.com' ] ], 'a group: its members';
ok_list 'mailto:ann@example.com', [ [ undef, 'ann@example.com' ] ], 'mailto:';
ok_list 'MAILTO:ann@example.com?subject=hi', [ [ undef, 'ann@example.com' ] ], 'mailto: with a query';
ok_list 'Ann <mailto:ann@example.com>', [ [ 'Ann', 'ann@example.com' ] ], 'mailto: in brackets';
ok_list 'Ann <ann@example.com>, ANN@EXAMPLE.COM, Other <ann@Example.com>', [ [ 'Ann', 'ann@example.com' ] ], 'duplicates without regard to case: the first kept';
ok_list 'ann@example.com, Ann Example <ANN@example.com>', [ [ 'Ann Example', 'ann@example.com' ] ], 'a duplicate gives the first one its name';
ok_list "\x{a0}Ann\x{a0}Example\x{a0}<ann\@example.com>\x{a0},\x{a0}b\@y.com\x{a0}", [ [ 'Ann Example', 'ann@example.com' ], [ undef, 'b@y.com' ] ], 'non-breaking spaces';
ok_list "\tAnn <ann\@example.com>\t", [ [ 'Ann', 'ann@example.com' ] ], 'tabs around';
ok_list "Ann <ann\@example.com>\x{ff1b}Bob <bob\@example.com>\x{ff0c}c\@z.com", [ [ 'Ann', 'ann@example.com' ], [ 'Bob', 'bob@example.com' ], [ undef, 'c@z.com' ] ], 'full-width semicolon and comma';
ok_list 'jeff@x.com <jeff@x.com>', [ [ undef, 'jeff@x.com' ] ], 'a name that is the address: no name';
ok_list '"jeff@x.com" <jeff@x.com>', [ [ undef, 'jeff@x.com' ] ], 'a quoted name that is the address';
ok_list "'jeff\@x.com' <jeff\@x.com>", [ [ undef, 'jeff@x.com' ] ], 'Outlook\'s single-quoted address as the name';
ok_list 'other@y.com <jeff@x.com>', [ [ 'other@y.com', 'jeff@x.com' ] ], 'a name that is another address is only a name';
ok_list "'Jeff Gardner' <jeff\@x.com>", [ [ 'Jeff Gardner', 'jeff@x.com' ] ], 'single quotes around a name';
ok_list 'Jeff Gardner jeff@x.com', [ [ 'Jeff Gardner', 'jeff@x.com' ] ], 'a name then a bare address';
ok_list 'Jeff<jeff@x.com>', [ [ 'Jeff', 'jeff@x.com' ] ], 'no space before the bracket';
ok_list '<a@x.com><b@y.com>', [ [ undef, 'a@x.com' ], [ undef, 'b@y.com' ] ], 'two bracketed with nothing between';
ok_list 'Ann <ann@example.com', [ [ 'Ann', 'ann@example.com' ] ], 'an unclosed bracket at the end';
ok_list 'Ann <ann@example.com, Bob <bob@example.com>', [ [ 'Ann', 'ann@example.com' ], [ 'Bob', 'bob@example.com' ] ], 'an unclosed bracket before a comma';
ok_list '"Ann <ann@example.com>', [ [ 'Ann', 'ann@example.com' ] ], 'a stray quote';
ok_list 'Ann) <ann@example.com>', [ [ 'Ann', 'ann@example.com' ] ], 'a stray parenthesis';
ok_list 'Zoë Ünal <zoe@example.com>', [ [ 'Zoë Ünal', 'zoe@example.com' ] ], 'a name in letters outside ASCII';
ok_list '山田 太郎 <taro@example.jp>、hanako@example.jp', [ [ '山田 太郎', 'taro@example.jp' ], [ undef, 'hanako@example.jp' ] ], 'Japanese, the ideographic comma';
ok_list 'first.last+tag@sub.example.co.uk', [ [ undef, 'first.last+tag@sub.example.co.uk' ] ], 'plus and dots';
ok_list "o'brien\@example.ie", [ [ undef, "o'brien\@example.ie" ] ], 'an apostrophe in the address';
ok_list [ 'Ann <ann@example.com>', 'b@y.com' ], [ [ 'Ann', 'ann@example.com' ], [ undef, 'b@y.com' ] ], 'a list of strings';
ok_list [ 'Gardner, Jeff <jeff@x.com>; Bob <b@y.com>' ], [ [ 'Gardner, Jeff', 'jeff@x.com' ], [ 'Bob', 'b@y.com' ] ], 'one list element with several';
ok_list [ { name => 'Ann', address => 'ann@example.com' }, { address => 'b@y.com' } ], [ [ 'Ann', 'ann@example.com' ], [ undef, 'b@y.com' ] ], '{name, address} objects';
ok_list '', [], 'nothing';
ok_list " ;, \n ", [], 'separators only';
ok_list 'Apple Mail <ann@example.com>,  "Doe, John" <john@example.com>', [ [ 'Apple Mail', 'ann@example.com' ], [ 'Doe, John', 'john@example.com' ] ], 'Apple Mail\'s mix';
ok_list 'Thunderbird =?UTF-8?Q?Br=C3=BCcke?= <tb@example.org>', [ [ 'Thunderbird Brücke', 'tb@example.org' ] ], 'text and an encoded word';

# IDN
{
    my ($i, $p) = P('Ann <ann@bücher.example>');
    if (eval { require Mojo::Util; Mojo::Util->can('punycode_encode') }) { is $i->[0]{address}, 'ann@xn--bcher-kva.example', 'an IDN domain goes out as xn--'; is scalar(@$p), 0 }
    else { like $p->[0]{why}, qr/outside ASCII/, 'no punycode: refused' }
}
bad 'jörg@example.de', 'jörg@example.de', 'letters outside ASCII before the @', qr/SMTPUTF8/;

# ---- refused ----
bad 'xyz', 'xyz', 'a word';
bad 'xyz, a@x.com', 'xyz', 'a word then an address';
bad 'Jeff, a@x.com', 'Jeff', 'a name piece before a bare address is not carried';
bad 'Jeff, <a@x.com>', 'Jeff', 'nor before a bracketed address without a name';
bad 'jeff@gmail', 'jeff@gmail', 'no dot in the domain';
bad 'Jeff <jeff@gmail>', 'jeff@gmail', 'no dot, in brackets';
bad '<>', '<>', 'empty brackets';
bad 'Jeff <>', '<>', 'a name and empty brackets';
bad '@example.com', '@example.com', 'no local part';
bad 'a@@example.com', 'a@@example.com', 'two @';
bad '<a b@example.com>', 'a b@example.com', 'a space in the address';
bad '<a@[127.0.0.1]>', 'a@[127.0.0.1]', 'a domain literal';
bad(('x' x 250) . '@example.com', undef, 'longer than 254');
bad(('x' x 65) . '@example.com', undef, 'a local part longer than 64');
bad "\"Jeff\r\nBcc: victim\@evil.example\" <j\@x.com>", 'j@x.com', 'a CR LF in a quoted name: no header slips in';
bad "\"Jeff\x00\" <j\@x.com>", 'j@x.com', 'a NUL in a name', qr/control/;
bad "Jeff\x07 <j\@x.com>", 'j@x.com', 'a bell in a name', qr/control/;
bad '=?UTF-8?B?SmVmZg0KQmNjOiB4QHkuY29t?= <j@x.com>', 'j@x.com', 'an encoded word hiding a CR LF', qr/control/;
bad [ { name => "A\nB", address => 'a@x.com' } ], 'a@x.com', 'an object with a newline in the name', qr/control/;
bad [ { address => [] } ], '', 'an object with a list for an address';
bad [ [] ], '', 'a list inside the list';
bad 'a@x.com, b@y', 'b@y', 'the bad one of two';
{ my ($i, $p) = P('a@x.com, b@y, c@z.com'); is scalar(@$i), 2, 'the good ones are still read'; is scalar(@$p), 1 }

# ---- reading a header as stored: lenient ----
{
    my ($i) = Hearth::Mail::Addresses::from_header("=?UTF-8?B?R2FyZG5lciwgSmVmZg==?= <j\@x.com>,\r\n \"Doe, John\" <john\@example.com>, weird\@local");
    is_deeply [ map { [ $_->{name}, $_->{address} ] } @$i ], [ [ 'Gardner, Jeff', 'j@x.com' ], [ 'Doe, John', 'john@example.com' ], [ undef, 'weird@local' ] ], 'a folded header, lenient on the address';
    ($i) = Hearth::Mail::Addresses::from_header(Encode::encode('UTF-8', 'Zoë <z@example.com>'));
    is $i->[0]{name}, 'Zoë', '8-bit UTF-8 bytes in a header';
    ($i) = Hearth::Mail::Addresses::from_header("J\xf6rg <j\@example.de>");
    is $i->[0]{name}, 'Jörg', 'Latin-1 bytes in a header';
    ($i) = Hearth::Mail::Addresses::from_header('=?UTF-8?B?SmVmZg0KQmNjOiB4QHkuY29t?= <j@x.com>');
    is $i->[0]{name}, 'Jeff Bcc: x@y.com', 'control characters in a read name become spaces';
    ($i) = Hearth::Mail::Addresses::from_header(undef);
    is_deeply $i, [], 'no header';
}

# ---- the writer ----
is Hearth::Mail::Addresses::header([ { name => 'Gardner, Jeff', address => 'j@x.com' }, { name => 'Bob', address => 'b@y.com' }, 'c@z.com' ]), '"Gardner, Jeff" <j@x.com>, Bob <b@y.com>, c@z.com', 'quoted where needed';
is Hearth::Mail::Addresses::header([ { name => 'Ann "the boss" O\'Neil', address => 'a@x.com' } ]), '"Ann \"the boss\" O\'Neil" <a@x.com>', 'quotes escaped';
is Hearth::Mail::Addresses::header([ { name => 'J. Smith', address => 'j@x.com' } ]), '"J. Smith" <j@x.com>', 'a dot is quoted';
like Hearth::Mail::Addresses::header([ { name => 'Jörg, Müller', address => 'j@x.com' } ]), qr/^=\?UTF-8\?Q\?[!-~]+\?= <j\@x\.com>$/, 'letters outside ASCII: RFC 2047';
{
    my $h = Hearth::Mail::Addresses::header([ { name => 'Jörg, Müller', address => 'j@x.com' } ]);
    my ($i) = Hearth::Mail::Addresses::from_header($h);
    is $i->[0]{name}, 'Jörg, Müller', 'and read back';
    my $long = Hearth::Mail::Addresses::header([ { name => 'Ölkännchen ' x 12, address => 'o@x.com' } ]);
    unlike $long, qr/[\r\n]/, 'a long encoded name stays one line (the writer folds)';
    ($i) = Hearth::Mail::Addresses::from_header($long);
    like $i->[0]{name}, qr/^Ölkännchen( Ölkännchen){11}$/, 'a long encoded name read back';
}
# round trip: what the writer makes, the reader reads the same
for my $case ([ 'Gardner, Jeff', 'j@x.com' ], [ 'Plain', 'p@x.com' ], [ 'a "q" \\ b', 'q@x.com' ], [ '山田 太郎', 't@x.jp' ]) {
    my $h = Hearth::Mail::Addresses::header([ { name => $case->[0], address => $case->[1] } ]);
    is_deeply pairs($h), [ $case ], "round trip: $case->[0]";
}

# ---- through the API: mail-send and the drafts take them; the read side answers the lists ----
SKIP: {
    skip 'Mojolicious or Email::MIME is not installed', 1 unless eval { require Test::Mojo; require Email::MIME; 1 };
    $ENV{MOJO_REVERSE_PROXY} = 1; $ENV{MOJO_LOG_LEVEL} = 'fatal';
    $ENV{HEARTH_TLS_DIR} = "$FindBin::Bin/no-such-dir"; $ENV{HEARTH_CA_DIR} = "$FindBin::Bin/no-such-dir"; $ENV{HEARTH_FLEET_OVERVIEW} = "$FindBin::Bin/no-such-dir/fleet-overview.json";
    require Hearth::API::App; require Hearth::API::Mail; require Hearth::Mail::Client;
    {
        package FakeStore;
        my %ann = (account_id => 1, email => 'ann@example.com', display_name => 'Ann Example', roles => ['user'], status => 'active');
        sub new ($class) { bless { audit => [] }, $class }
        sub api_token_resolve ($self, $raw) { return $raw eq ('w' x 48) ? { %ann, kind => 'session', scope => 'write', session_id => 's1' } : undef }
        sub find ($self, $email) { return lc $email eq 'ann@example.com' ? { %ann } : undef }
        sub create_oauth_token { 1 } sub delete_oauth_token { 1 }
        sub address_kind ($self, $id, $address, $domains = undef) { my $a = lc $address; return { kind => 'primary' } if $a eq 'ann@example.com'; return { kind => 'alias' } if $a eq 'shop@example.com'; return undef }
        sub _audit ($self, $id, $event, $details) { push @{ $self->{audit} }, $event; 1 }
        sub count_sessions { 1 }
        sub dbh { undef }
        package FakeMail;
        sub new ($class, %o) { bless { sent => [], folders => { INBOX => {}, Sent => {}, Drafts => {} }, %o }, $class }
        sub login { 1 } sub logout { 1 }
        sub special ($s, $use) { return { '\sent' => 'Sent', '\drafts' => 'Drafts' }->{ lc $use } }
        sub ensure_folder ($s, $n) { $s->{folders}{$n} //= {}; $n }
        sub open ($s, $n) { $s->{cur} = $n; scalar keys %{ $s->{folders}{$n} } } sub select ($s, $n) { $s->{cur} = $n; scalar keys %{ $s->{folders}{$n} } }
        sub append ($s, $f, $raw, @fl) { my $m = $s->{folders}{$f}; my $u = 1 + (sort { $b <=> $a } keys %$m, 500)[0]; $m->{$u} = { raw => $raw, flags => [@fl] }; return $u }
        sub message ($s, $uid) { my $e = $s->{folders}{ $s->{cur} }{$uid} or die "no such message\n"; $e->{raw} }
        sub flags ($s, $uid) { my $e = $s->{folders}{ $s->{cur} }{$uid} or return undef; [ @{ $e->{flags} } ] }
        sub destroy ($s, $uid) { delete $s->{folders}{ $s->{cur} }{$uid}; 1 }
        sub uids ($s, %o) { [ sort { $b <=> $a } keys %{ $s->{folders}{ $s->{cur} } } ] }
        sub summaries ($s, @uids) {
            map { my $u = $_; my $raw = $s->{folders}{ $s->{cur} }{$u}{raw}; my %h = Hearth::Mail::Client::parse_headers(Hearth::Mail::Client::header_section($raw));
                  { uid => $u, flags => $s->{folders}{ $s->{cur} }{$u}{flags}, size => length $raw, %h{qw(subject from to cc bcc date)}, content_type => $h{'content-type'} } } @uids
        }
        sub send ($s, %m) { push @{ $s->{sent} }, { %m }; return { queued => '2.0.0 Ok: queued as 1A2B' } }
    }
    my $mail = FakeMail->new;
    my $t = Test::Mojo->new('Hearth::API::App');
    my $app = $t->app;
    $app->hearth({ base_domain => 'example.com', features => { api => { enabled => 1, mail_host => '198.51.100.141' }, identity => {}, web => {}, mail => { enabled => 1, domains => ['example.com'] } } });
    $app->identity(FakeStore->new);
    $app->mail_client(sub (%o) { return $mail });
    my $W = { Authorization => 'Bearer ' . ('w' x 48) };
    my $hdr = sub ($raw, $name) { my $m = Email::MIME->new($raw); return scalar $m->header_raw($name) };

    # the outbox bug itself
    $t->post_ok('/api/v1/mail/send' => $W => json => { to => ['Jeff Gardner <jeff20170316@gmail.com>'], subject => 's', text => 't' })->status_is(202)
      ->json_is('/to', ['jeff20170316@gmail.com'], 'to stays a list of bare addresses')
      ->json_is('/to_list', [ { name => 'Jeff Gardner', address => 'jeff20170316@gmail.com' } ]);
    is_deeply $mail->{sent}[-1]{to}, ['jeff20170316@gmail.com'], 'the envelope: the bare address';
    is $hdr->($mail->{sent}[-1]{message}, 'To'), 'Jeff Gardner <jeff20170316@gmail.com>', 'the To line carries the name';

    # Outlook's style in one string, Cc and Bcc too
    $t->post_ok('/api/v1/mail/send' => $W => json => { to => 'Gardner, Jeff <jeff@x.com>; Bob <bob@y.com>', cc => '"Doe, Jane" <jane@z.com>', bcc => ['Secret Person <s@q.com>', 'jeff@X.com'], subject => 's', text => 't' })->status_is(202)
      ->json_is('/to', [ 'jeff@x.com', 'bob@y.com' ])->json_is('/cc', ['jane@z.com'])->json_is('/bcc', [ 's@q.com', 'jeff@X.com' ])
      ->json_is('/to_list/0', { name => 'Gardner, Jeff', address => 'jeff@x.com' })->json_is('/bcc_list/0/name', 'Secret Person');
    my $s = $mail->{sent}[-1];
    is_deeply $s->{to}, [ 'jeff@x.com', 'bob@y.com', 'jane@z.com', 's@q.com' ], 'the envelope: bare addresses, once each';
    is $hdr->($s->{message}, 'To') =~ s/\r?\n\s+/ /gr, '"Gardner, Jeff" <jeff@x.com>, Bob <bob@y.com>', 'To: a proper mailbox list';
    is $hdr->($s->{message}, 'Cc'), '"Doe, Jane" <jane@z.com>', 'Cc';
    unlike $s->{message}, qr/^Bcc:|Secret Person|s\@q\.com/mi, 'no Bcc in the headers';
    my @su = sort { $b <=> $a } keys %{ $mail->{folders}{Sent} };
    like $mail->{folders}{Sent}{ $su[0] }{raw}, qr/^To: "Gardner, Jeff" <jeff\@x\.com>, Bob <bob\@y\.com>/m, 'the copy in Sent shows the names';
    is $hdr->($s->{message}, 'From'), 'Ann Example <ann@example.com>', 'From: the account\'s name';

    # a name outside ASCII: RFC 2047 on the wire, the name back on reading
    $t->post_ok('/api/v1/mail/send' => $W => json => { to => 'Jörg Müller <jm@example.de>', subject => 's', text => 't' })->status_is(202);
    like $hdr->($mail->{sent}[-1]{message}, 'To'), qr/^=\?UTF-8\?Q\?J=C3=B6rg_M=C3=BCller\?= <jm\@example\.de>$/, 'an encoded word on the To line';
    unlike $mail->{sent}[-1]{message}, qr/[^\x00-\x7f]/, 'the message is ASCII';

    # from as a mailbox; the name given is kept
    $t->post_ok('/api/v1/mail/send' => $W => json => { to => 'b@y.com', from => 'Shop Desk <shop@example.com>', subject => 's', text => 't' })->status_is(202)->json_is('/from', 'shop@example.com');
    is $hdr->($mail->{sent}[-1]{message}, 'From'), 'Shop Desk <shop@example.com>', 'From: the name given';
    is $mail->{sent}[-1]{from}, 'shop@example.com', 'the envelope sender bare';
    $t->post_ok('/api/v1/mail/send' => $W => json => { to => 'b@y.com', from => 'a@example.com, b@example.com', subject => 's', text => 't' })->status_is(400)->json_like('/error', qr/^from: one address/);
    $t->post_ok('/api/v1/mail/send' => $W => json => { to => 'b@y.com', from => 'Mallory <mallory@evil.example>', subject => 's', text => 't' })->status_is(400)->json_like('/error', qr/not one of your addresses/);

    # refused: the first piece named
    $t->post_ok('/api/v1/mail/send' => $W => json => { to => ['xyz'], subject => 's', text => 't' })->status_is(400)->json_is('/error', "to: 'xyz' is not an address");
    $t->post_ok('/api/v1/mail/send' => $W => json => { to => 'a@x.com', cc => 'Bob <bob@y>', subject => 's', text => 't' })->status_is(400)->json_is('/error', "cc: 'bob\@y' is not an address");
    $t->post_ok('/api/v1/mail/send' => $W => json => { to => "\"Jeff\r\nBcc: v\@evil.example\" <j\@x.com>", subject => 's', text => 't' })->status_is(400);
    $t->post_ok('/api/v1/mail/send' => $W => json => { to => [ { name => "J\nX", address => 'j@x.com' } ], subject => 's', text => 't' })->status_is(400)->json_like('/error', qr/^to: .*control characters/);
    $t->post_ok('/api/v1/mail/send' => $W => json => { to => [ { name => 'Ann', address => 'a@x.com' } ], subject => 's', text => 't' })->status_is(202)->json_is('/to_list/0/name', 'Ann', '{name, address} objects');
    $t->post_ok('/api/v1/mail/send' => $W => json => { to => [ 1, 2 ], subject => 's', text => 't' })->status_is(400);
    $t->post_ok('/api/v1/mail/send' => $W => json => { to => join(', ', map { "p$_\@x.com" } 1 .. 101), subject => 's', text => 't' })->status_is(400)->json_like('/error', qr/at most 100/);
    $t->post_ok('/api/v1/mail/send' => $W => form => { to => 'Gardner, Jeff <jeff@x.com>; bob@y.com', subject => 's', text => 't' })->status_is(202)->json_is('/to', [ 'jeff@x.com', 'bob@y.com' ], 'a form field');

    # a draft keeps the names; sending it sends to the bare addresses
    $t->post_ok('/api/v1/mail/drafts' => $W => json => { to => 'Gardner, Jeff <jeff@x.com>', bcc => 'Hidden <h@q.com>', subject => 'd', text => 't' })->status_is(200);
    my $duid = $t->tx->res->json->{uid};
    like $mail->{folders}{Drafts}{$duid}{raw}, qr/^To: "Gardner, Jeff" <jeff\@x\.com>\r?$/m, 'the draft\'s To line';
    like $mail->{folders}{Drafts}{$duid}{raw}, qr/^Bcc: Hidden <h\@q\.com>\r?$/m, 'the draft\'s Bcc line';
    $t->get_ok('/api/v1/mail/drafts' => $W)->status_is(200)->json_is('/items/0/to', '"Gardner, Jeff" <jeff@x.com>', 'mail-drafts: to as a string still')
      ->json_is('/items/0/to_list', [ { name => 'Gardner, Jeff', address => 'jeff@x.com' } ])->json_is('/items/0/bcc_list/0/address', 'h@q.com');
    $t->post_ok('/api/v1/mail/send' => $W => json => { draft_uid => $duid })->status_is(202)->json_is('/to', ['jeff@x.com'])->json_is('/to_list/0/name', 'Gardner, Jeff');
    is_deeply $mail->{sent}[-1]{to}, [ 'jeff@x.com', 'h@q.com' ], 'the draft\'s envelope';
    unlike $mail->{sent}[-1]{message}, qr/^Bcc:/mi, 'no Bcc line goes';

    # the read side: from_parsed, to_list, cc_list, reply_to_list beside the strings
    $mail->{folders}{INBOX}{7} = { raw => "From: =?UTF-8?B?R2FyZG5lciwgSmVmZg==?= <jeff\@x.com>\r\nTo: Ann Example <ann\@example.com>, \"Doe, John\" <john\@example.com>\r\nCc: Smith, Bob <bob\@y.com>\r\nReply-To: list\@lists.example\r\nSubject: hi\r\nMessage-ID: <m7\@x.com>\r\n\r\nhello\r\n", flags => [] };
    $t->get_ok('/api/v1/mail/messages/7' => $W)->status_is(200)
      ->json_is('/from', 'Gardner, Jeff <jeff@x.com>', 'from: the string as before')->json_is('/from_address', 'jeff@x.com')
      ->json_is('/from_parsed', { name => 'Gardner, Jeff', address => 'jeff@x.com' }, 'from_parsed: the encoded comma did not split')
      ->json_is('/to_list', [ { name => 'Ann Example', address => 'ann@example.com' }, { name => 'Doe, John', address => 'john@example.com' } ])
      ->json_is('/cc_list', [ { name => 'Smith, Bob', address => 'bob@y.com' } ], 'cc_list: Outlook\'s unquoted comma')
      ->json_is('/reply_to_list', [ { name => undef, address => 'list@lists.example' } ])
      ->json_is('/cc', 'Smith, Bob <bob@y.com>', 'cc: the string as before');
    $mail->{folders}{INBOX}{8} = { raw => "Subject: no one\r\n\r\nx\r\n", flags => [] };
    $t->get_ok('/api/v1/mail/messages/8' => $W)->status_is(200)->json_is('/from_parsed', undef)->json_is('/to_list', [])->json_is('/cc_list', [])->json_is('/reply_to_list', []);
    $t->get_ok('/api/v1/mail/messages?mailbox=INBOX' => $W)->status_is(200);
    my ($row) = grep { $_->{uid} == 7 } @{ $t->tx->res->json->{items} };
    is_deeply $row->{from_parsed}, { name => 'Gardner, Jeff', address => 'jeff@x.com' }, 'mail-list: from_parsed';
    is_deeply $row->{to_list}[1], { name => 'Doe, John', address => 'john@example.com' }, 'mail-list: to_list';
    is_deeply $row->{cc_list}, [ { name => 'Smith, Bob', address => 'bob@y.com' } ], 'mail-list: cc_list';
    is $row->{cc}, 'Smith, Bob <bob@y.com>', 'mail-list: cc the string';
    ($row) = grep { $_->{uid} == 8 } @{ $t->tx->res->json->{items} };
    is $row->{from_parsed}, undef, 'mail-list: no From, null';
    is_deeply $row->{to_list}, [], 'mail-list: no To, an empty list';
}

done_testing;
