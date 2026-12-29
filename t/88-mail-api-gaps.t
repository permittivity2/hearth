# The four gaps the phone apps found in the mail and calendar abilities (all additive, nothing of an answer's shape changed):
# (1) mail-read carries the message's HTML (`html`, `html_truncated`) and each attachment its `content_id` and `inline`
# (a multipart/related image the HTML names by cid:), mail-attachment serves an inline part by its index as any other,
# and an HTML-only message's text keeps its links as "label (url)"; (2) mail-list takes unseen=1; (3) calendar-suggestions
# items carry the Message-ID they came from and the API finds the message's mailbox and uid; (4) save-suggestion's body
# is relayed (the app's half -- the edited fields saved -- is in t/68).
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Mail::Client;
use Hearth::API::Mail;
use JSON::PP ();
use Mojo::Promise ();
use Mojo::Headers ();

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
plan skip_all => 'Email::MIME is not installed (apt install libemail-mime-perl)' unless eval { require Email::MIME; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{MOJO_LOG_LEVEL} = 'fatal';
$ENV{HEARTH_TLS_DIR} = "$FindBin::Bin/no-such-dir"; $ENV{HEARTH_CA_DIR} = "$FindBin::Bin/no-such-dir";
$ENV{HEARTH_FLEET_OVERVIEW} = "$FindBin::Bin/no-such-dir/fleet-overview.json";
require Hearth::API::App;

# ---- the pure helpers: links kept in the text, the HTML and the inline parts of a multipart/related message ----------
{
    my $s = \&Hearth::Mail::Client::strip_html;
    is $s->('<p>See <a href="https://example.com/menu">the menu</a> or <a href="mailto:ann@example.com">write to Ann</a>.</p>'),
       'See the menu (https://example.com/menu) or write to Ann (mailto:ann@example.com).', 'a link keeps its address, mailto: included';
    is $s->('<a href="https://example.com/">https://example.com</a>'), 'https://example.com', 'a label that is the address: once';
    is $s->('<a href="mailto:ann@example.com">ann@example.com</a>'), 'ann@example.com', 'a mail address as its own label: once';
    is $s->('<a href="https://example.com/x?a=1&amp;b=2"><img src="cid:logo"></a>'), '(https://example.com/x?a=1&b=2)', 'an image link: the address alone, its entities decoded';
    is $s->('<a href="#top">Top</a> <a href="javascript:void(0)">Click</a> <a name="x">Anchor</a>'), 'Top Click Anchor', 'a fragment, a script, no href: the label alone';
    is $s->("<A HREF='https://example.com/a'>A <b>link</b></A>"), 'A link (https://example.com/a)', 'upper case, single quotes, tags inside the label';
}
my $png = "\x89PNG\r\n\x1a\n";
my $related = join "\r\n",
    'From: Ann <ann@example.com>', 'To: bob@example.com', 'Subject: Logo', 'Date: Thu, 24 Dec 2026 10:40:12 +0100', 'Message-ID: <rel1@example.com>', 'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="mix"', '',
    '--mix', 'Content-Type: multipart/related; boundary="rel"', '',
    '--rel', 'Content-Type: text/html; charset=UTF-8', 'Content-Transfer-Encoding: quoted-printable', '',
    '<p>Caf=C3=A9 <a href=3D"https://example.com/m">menu</a></p><img src=3D"cid:logo1@example.com">',
    '--rel', 'Content-Type: image/png', 'Content-ID: <logo1@example.com>', 'Content-Transfer-Encoding: base64', '', 'iVBORw0KGgo=',
    '--rel--',
    '--mix', 'Content-Type: application/pdf; name="menu.pdf"', 'Content-Disposition: attachment; filename="menu.pdf"', 'Content-ID: <pdf1@example.com>', 'Content-Transfer-Encoding: base64', '', 'JVBERi0xLjQK',
    '--mix--', '';
{
    my $m = Hearth::Mail::Client::parse_message($related);
    is $m->{html}, qq{<p>Caf\x{e9} <a href="https://example.com/m">menu</a></p><img src="cid:logo1\@example.com">}, 'the html part decoded to characters, as it came';
    is $m->{text}, "Caf\x{e9} menu (https://example.com/m)", 'HTML only: the text stripped, the link kept'; is $m->{text_from}, 'html';
    is_deeply $m->{attachments}, [ { index => 1, name => 'part-2', type => 'image/png', size => 8, content_id => 'logo1@example.com', inline => 1 },
                                   { index => 2, name => 'menu.pdf', type => 'application/pdf', size => 9, content_id => 'pdf1@example.com', inline => 0 } ], 'the related image inline with its Content-ID; the PDF an attachment';
    my $plain = Hearth::Mail::Client::parse_message("From: a\@example.com\r\nSubject: x\r\nContent-Type: text/plain\r\n\r\nhi\r\n");
    is $plain->{html}, undef, 'no html part: undef';
    my $latin = Hearth::Mail::Client::parse_message("From: a\@example.com\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=x-unknown-thing\r\n\r\n<p>caf\xe9</p>\r\n");
    is $latin->{html}, "<p>caf\x{e9}</p>\r\n", 'bytes of a character set nobody knows: UTF-8 when they are, else Latin-1';
    my ($h, $cut) = Hearth::API::Mail::html_capped('<p>' . ('x' x 20) . '</p><img src="a">', 30);
    is $h, '<p>' . ('x' x 20) . '</p>', 'cut at the cap, a tag left half open dropped'; is $cut, 1;
    is_deeply [ Hearth::API::Mail::html_capped(undef) ], [ undef, 0 ], 'none: undef, not cut';
}

# ---- the fakes (as t/67's) ---------------------------------------------------------------------------------------------
{
    package FakeStore;
    my %ann = (account_id => 1, email => 'ann@example.com', display_name => 'Ann', roles => ['user'], status => 'active');
    sub new { bless { tokens => { ('r' x 48) => { %ann, kind => 'personal', scope => 'read', name => 'phone', session_id => undef }, ('w' x 48) => { %ann, kind => 'session', scope => 'write', name => undef, session_id => 's1' } }, minted => [], dropped => [] }, shift }
    sub api_token_resolve ($self, $raw) { my $t = $self->{tokens}{$raw} or return undef; return { %$t } }
    sub find ($self, $email) { return lc $email eq 'ann@example.com' ? { %ann } : undef }
    sub create_oauth_token ($self, %t) { push @{ $self->{minted} }, { %t }; 1 }
    sub delete_oauth_token ($self, $raw) { push @{ $self->{dropped} }, $raw; 1 }
    sub count_sessions ($self) { 1 }
    sub dbh { undef }

    package FakeMail;
    sub new ($class, %o) { return bless { log => [], %o }, $class }
    sub login ($s, $email, $tok) { push @{ $s->{log} }, "login $email"; die "could not sign in to the mail server\n" if $s->{bad_login}; 1 }
    sub logout ($s) { push @{ $s->{log} }, 'logout'; 1 }
    sub folders ($s) { return map { { name => $_, attrs => [ @{ $s->{folders}{$_}{attrs} // [] } ] } } sort keys %{ $s->{folders} } }
    sub special ($s, $use) { my ($f) = grep { grep { $_ eq lc $use } @{ $_->{attrs} } } $s->folders; return $f ? $f->{name} : undef }
    sub _f ($s, $name) { my $f = $s->{folders}{$name} or die "no mailbox named $name\n"; $s->{cur} = $name; return $f }
    sub open ($s, $name) { push @{ $s->{log} }, "examine $name"; return scalar keys %{ $s->_f($name)->{messages} } }
    sub select ($s, $name) { return $s->open($name) }
    sub uids ($s, %o) {
        push @{ $s->{log} }, 'uids ' . join(' ', map { "$_=$o{$_}" } sort keys %o);
        my $m = $s->{folders}{ $s->{cur} }{messages};
        my @u = reverse sort { $a <=> $b } keys %$m;
        @u = grep { $_ < $o{before} } @u if defined $o{before};
        @u = grep { !grep { lc eq '\\seen' } @{ $m->{$_}{flags} } } @u if $o{unseen};
        return \@u;
    }
    sub summaries ($s, @uids) {
        my $m = $s->{folders}{ $s->{cur} }{messages};
        return map { my %h = Hearth::Mail::Client::parse_headers($m->{$_}{raw} =~ s/\r?\n\r?\n.*//sr); +{ uid => $_, flags => $m->{$_}{flags}, size => length $m->{$_}{raw}, subject => $h{subject}, from => $h{from}, to => $h{to}, date => $h{date}, 'content-type' => $h{'content-type'} } } @uids;
    }
    sub message ($s, $uid) { my $e = $s->{folders}{ $s->{cur} }{messages}{$uid} or die "no such message\n"; return $e->{raw} }
    sub flags ($s, $uid) { return [ @{ $s->{folders}{ $s->{cur} }{messages}{$uid}{flags} } ] }
    sub find ($s, $criteria, %o) { push @{ $s->{log} }, "find $criteria"; my ($mid) = $criteria =~ /^HEADER Message-ID "(.+)"$/ or return []; my $m = $s->{folders}{ $s->{cur} }{messages}; return [ reverse sort { $a <=> $b } grep { $m->{$_}{raw} =~ /^Message-ID: \Q$mid\E\r?$/mi } keys %$m ] }

    package FakeRelay;
    # the calendar app's answer to GET /app/api/suggestions, as fetch gives it
    sub new ($class, %o) { return bless { %o }, $class }
    sub overview ($self) { return {} }
    sub fetch_p ($self, $c, %o) {
        push @{ $self->{asked} }, $o{path};
        return Mojo::Promise->reject("no node runs calendar in this realm\n") if $self->{down};
        my $h = Mojo::Headers->new; $h->content_type($self->{type} // 'application/json');
        return Mojo::Promise->resolve({ code => $self->{code} // 200, headers => $h, body => $self->{body} });
    }
}
my $plain_unread = "From: Bob <bob\@example.com>\r\nTo: ann\@example.com\r\nSubject: Lunch\r\nMessage-ID: <l1\@example.com>\r\nContent-Type: text/plain\r\n\r\nNoon?\r\n";
my $mail = FakeMail->new(folders => { INBOX => { attrs => [], messages => { 1 => { raw => $plain_unread =~ s/Lunch/Old/r =~ s/l1\@/l0@/r, flags => ['\Seen'] }, 2 => { raw => $plain_unread, flags => [] }, 3 => { raw => $related, flags => [] }, 4 => { raw => $plain_unread =~ s/l1\@/l4@/r, flags => ['\Seen', '\Flagged'] } } },
                                      Archive => { attrs => ['\archive'], messages => { 9 => { raw => $plain_unread =~ s/l1\@/arch1@/r, flags => ['\Seen'] } } } });
my $store = FakeStore->new;
my $t = Test::Mojo->new('Hearth::API::App');
my $app = $t->app;
$app->hearth({ base_domain => 'example.com', features => { api => { enabled => 1, mail_host => '198.51.100.141' }, identity => {}, web => {}, mail => { enabled => 1, domains => ['example.com'] } } });
$app->identity($store);
$app->mail_client(sub (%o) { return $mail });
my $R = { Authorization => 'Bearer ' . ('r' x 48) };
my $W = { Authorization => 'Bearer ' . ('w' x 48) };

# ---- (1) mail-read: html, html_truncated, content_id, inline; mail-attachment serves the inline part by its index ----
$t->get_ok('/api/v1/mail/messages/3' => $R)->status_is(200)
  ->json_is('/html', qq{<p>Caf\x{e9} <a href="https://example.com/m">menu</a></p><img src="cid:logo1\@example.com">})->json_is('/html_truncated', JSON::PP::false)
  ->json_is('/text', "Caf\x{e9} menu (https://example.com/m)")->json_is('/text_from', 'html')
  ->json_is('/attachments/0/index', 1)->json_is('/attachments/0/type', 'image/png')->json_is('/attachments/0/content_id', 'logo1@example.com')->json_is('/attachments/0/inline', JSON::PP::true)
  ->json_is('/attachments/1/name', 'menu.pdf')->json_is('/attachments/1/content_id', 'pdf1@example.com')->json_is('/attachments/1/inline', JSON::PP::false);
my $j = $t->tx->res->json;
ok(JSON::PP::is_bool($j->{attachments}[0]{inline}), 'inline is a JSON boolean'); ok(!ref $j->{attachments}[0]{size} && $j->{attachments}[0]{size} == 8, 'size still a number');
is_deeply [ sort keys %{ $j->{attachments}[0] } ], [ sort qw(index name type size content_id inline) ], 'the old keys of an attachment all there, the two new beside them';
like $t->tx->res->body, qr/"size":8,/, 'a number on the wire, not a string';
$t->get_ok('/api/v1/mail/messages/3/attachments/1' => $R)->status_is(200)->content_type_is('image/png')->content_is($png, 'the inline image by its index, as any attachment');
$t->get_ok('/api/v1/mail/messages/2' => $R)->status_is(200)->json_is('/html', undef)->json_is('/html_truncated', JSON::PP::false)->json_is('/text', "Noon?\n")->json_is('/attachments', []);
ok exists $t->tx->res->json->{html}, 'html is there (null) for a message without one';

# ---- (2) mail-list unseen=1: only the unread, total their count, paging as usual, the flag says nothing else changed ----
$t->get_ok('/api/v1/mail/messages?unseen=1' => $R)->status_is(200)->json_is('/total', 2)->json_is('/items/0/uid', 3)->json_is('/items/1/uid', 2)->json_is('/next', undef);
like $mail->{log}[-2], qr/^uids unseen=1$/, 'UNSEEN asked of the server';
$t->get_ok('/api/v1/mail/messages?unseen=1&limit=1' => $R)->status_is(200)->json_is('/total', 2)->json_is('/items/0/uid', 3)->json_is('/next', 3);
$t->get_ok('/api/v1/mail/messages?unseen=1&limit=1&before=3' => $R)->status_is(200)->json_is('/items/0/uid', 2)->json_is('/next', undef);
$t->get_ok('/api/v1/mail/messages?unseen=0' => $R)->status_is(200)->json_is('/total', 4, 'unseen=0: every message, the folder\'s count');
like $mail->{log}[-2], qr/^uids $/, 'nothing asked beyond the plain list';

# ---- (3) calendar-suggestions: message_id from the app, mailbox and uid found by the API -------------------------------
my $sugg = sub (@mids) { JSON::PP->new->encode({ items => [ map { { token => sprintf('%064x', $_->[0]), title => 'T', when => '2026-01-24 19:00', where => '', kind => 'meal', why => 'w', confidence => 'high', sender => 'bob@example.com', subject => 'Lunch', dated => 1, message_id => $_->[1] } } @mids ], total => scalar @mids }) };
my $relay = FakeRelay->new(body => $sugg->([ 1, '<l1@example.com>' ], [ 2, '<arch1@example.com>' ], [ 3, '<gone@example.com>' ], [ 4, undef ], [ 5, '<l1@example.com>' ]));
$app->relay($relay);
$mail->{log} = [];
$t->get_ok('/api/v1/calendar/suggestions' => $R)->status_is(200)->json_is('/total', 5)
  ->json_is('/items/0/message_id', '<l1@example.com>')->json_is('/items/0/mailbox', 'INBOX')->json_is('/items/0/uid', 2)
  ->json_is('/items/1/mailbox', 'Archive')->json_is('/items/1/uid', 9)
  ->json_is('/items/2/message_id', '<gone@example.com>')->json_is('/items/2/mailbox', undef)->json_is('/items/2/uid', undef)
  ->json_is('/items/3/message_id', undef)->json_is('/items/3/mailbox', undef)
  ->json_is('/items/4/uid', 2)->json_is('/items/0/dated', 1)->json_is('/items/0/title', 'T');
like $t->tx->res->body, qr/"uid":2,/, 'the uid a number';
is scalar(grep { /^find / } @{ $mail->{log} }), 1 + 2 + 2, 'one search per Message-ID and folder, a repeated one not asked again';
is_deeply [ grep { /^log/ } @{ $mail->{log} } ], [ 'login ann@example.com', 'logout' ], 'one mailbox session for the list';
$mail->{bad_login} = 1;
$t->get_ok('/api/v1/calendar/suggestions' => $R)->status_is(200)->json_is('/total', 5)->json_is('/items/0/message_id', '<l1@example.com>')->json_is('/items/0/mailbox', undef)->json_is('/items/0/uid', undef);
$mail->{bad_login} = 0;
$relay->{code} = 404; $relay->{body} = '{"error":"the calendar\'s AI is not turned on (features.calendar.ai.enabled): there are no suggestions"}';
$t->get_ok('/api/v1/calendar/suggestions' => $R)->status_is(404)->json_like('/error', qr/AI is not turned on/, 'the app\'s refusal comes back as it was');
$relay->{down} = 1;
$t->get_ok('/api/v1/calendar/suggestions' => $R)->status_is(502)->json_like('/error', qr/no node runs calendar/);

# ---- (4) the ability records: the new parameter and fields are documented, the old ones kept ---------------------------
my %idx = map { $_->{id} => $_ } @{ $app->abilities };
ok((grep { $_->{name} eq 'unseen' && $_->{in} eq 'query' } @{ $idx{'mail-list'}{params} }), 'mail-list documents unseen');
like $idx{'mail-read'}{description}, qr/`html`.*`html_truncated`.*`content_id`.*`inline`/s, 'mail-read documents the new fields';
my $resp = JSON::PP->new->decode($idx{'mail-read'}{response});
is_deeply [ sort keys %{ $resp->{attachments}[1] } ], [ sort qw(index name type size content_id inline) ], 'the example answer shows them';
ok exists $resp->{html} && exists $resp->{html_truncated} && exists $resp->{text} && exists $resp->{text_from}, 'the example keeps text and text_from beside html';
is_deeply [ map { $_->{name} } @{ $idx{'save-suggestion'}{params} } ], [ qw(token calendar title start end location all_day description) ], 'save-suggestion takes the edited fields';
my $sresp = JSON::PP->new->decode($idx{'calendar-suggestions'}{response});
ok exists $sresp->{items}[0]{$_}, "calendar-suggestions' example has $_" for qw(message_id mailbox uid token dated);

done_testing;
