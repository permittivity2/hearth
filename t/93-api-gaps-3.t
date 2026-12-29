# Four small API gaps the iOS 0.8.0 app found (2026-12-29; all additive, no answer field changes its JSON type):
# (1) mail-read: an attachment the HTML references by cid: is `inline` true even when its Content-Disposition says
# attachment (and one inside multipart/related with a Content-ID); (2) save-suggestion takes `calendar` (the app's half is
# in t/68); (3) calendar-suggestions takes `message_id`, or `uid` + `mailbox`, to answer one message's suggestions alone;
# (4) the drive uploads' on_conflict (the drive app's and the relay's halves are in t/89) -- here: the ability records.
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

# ---- (1) the parser: inline by the cid: reference, by multipart/related with a Content-ID, by the disposition ----------------
# what Apple Mail and Outlook send: the image inside multipart/related but marked attachment, the HTML showing it by cid:
my $apple = join "\r\n",
    'From: Ann <ann@example.com>', 'To: bob@example.com', 'Subject: Photo', 'Date: Tue, 29 Dec 2026 10:40:12 +0100', 'Message-ID: <ap1@example.com>', 'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="mix"', '',
    '--mix', 'Content-Type: multipart/related; boundary="rel"', '',
    '--rel', 'Content-Type: text/html; charset=UTF-8', '', '<p>Look</p><img src="cid:IMG_1@apple.example"><img src=\'cid:sig@apple.example\'>',
    '--rel', 'Content-Type: image/jpeg; name="IMG_1.jpg"', 'Content-Disposition: attachment; filename="IMG_1.jpg"', 'Content-ID: <IMG_1@apple.example>', 'Content-Transfer-Encoding: base64', '', '/9j/4AAQ',
    '--rel', 'Content-Type: image/png; name="logo.png"', 'Content-Disposition: attachment; filename="logo.png"', 'Content-ID: <logo@apple.example>', 'Content-Transfer-Encoding: base64', '', 'iVBORw0KGgo=',
    '--rel', 'Content-Type: image/png', 'Content-Transfer-Encoding: base64', '', 'iVBORw0KGgo=',
    '--rel--',
    '--mix', 'Content-Type: image/png; name="sig.png"', 'Content-Disposition: attachment; filename="sig.png"', 'Content-ID: <sig@apple.example>', 'Content-Transfer-Encoding: base64', '', 'iVBORw0KGgo=',
    '--mix', 'Content-Type: application/pdf; name="menu.pdf"', 'Content-Disposition: attachment; filename="menu.pdf"', 'Content-ID: <pdf@apple.example>', 'Content-Transfer-Encoding: base64', '', 'JVBERi0xLjQK',
    '--mix', 'Content-Type: application/pdf; name="plain.pdf"', 'Content-Disposition: attachment; filename="plain.pdf"', 'Content-Transfer-Encoding: base64', '', 'JVBERi0xLjQK',
    '--mix--', '';
{
    my $m = Hearth::Mail::Client::parse_message($apple);
    is_deeply [ map { [ $_->{name}, $_->{content_id}, $_->{inline} ] } @{ $m->{attachments} } ],
              [ [ 'IMG_1.jpg', 'IMG_1@apple.example', 1 ], [ 'logo.png', 'logo@apple.example', 1 ], [ 'part-4', undef, 1 ], [ 'sig.png', 'sig@apple.example', 1 ], [ 'menu.pdf', 'pdf@apple.example', 0 ], [ 'plain.pdf', undef, 0 ] ],
              'referenced by cid: inline whatever the disposition (outside multipart/related too); in multipart/related with a Content-ID inline; a related part without disposition inline (as before); an unreferenced attachment not';
    my $no_html = Hearth::Mail::Client::parse_message($apple =~ s{Content-Type: text/html; charset=UTF-8}{Content-Type: text/plain; charset=UTF-8}r);
    is $no_html->{attachments}[3]{inline}, 0, 'no HTML, nothing referenced: sig.png outside multipart/related, marked attachment, stays an attachment';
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
my $mail = FakeMail->new(folders => { INBOX => { attrs => [], messages => { 7 => { raw => $apple, flags => [] } } }, Archive => { attrs => ['\archive'], messages => {} } });
my $store = FakeStore->new;
my $t = Test::Mojo->new('Hearth::API::App');
my $app = $t->app;
$app->hearth({ base_domain => 'example.com', features => { api => { enabled => 1, mail_host => '198.51.100.141' }, identity => {}, web => {}, mail => { enabled => 1, domains => ['example.com'] } } });
$app->identity($store);
$app->mail_client(sub (%o) { return $mail });
my $R = { Authorization => 'Bearer ' . ('r' x 48) };

# ---- (1) mail-read answers it: inline a JSON boolean, true for the image marked attachment the HTML shows --------------------
$t->get_ok('/api/v1/mail/messages/7' => $R)->status_is(200)
  ->json_is('/attachments/0/name', 'IMG_1.jpg')->json_is('/attachments/0/content_id', 'IMG_1@apple.example')->json_is('/attachments/0/inline', JSON::PP::true)
  ->json_is('/attachments/3/inline', JSON::PP::true)->json_is('/attachments/4/inline', JSON::PP::false)->json_is('/attachments/5/inline', JSON::PP::false);
my $j = $t->tx->res->json;
ok((!grep { !JSON::PP::is_bool($_->{inline}) } @{ $j->{attachments} }), 'every inline a JSON boolean, as before');
is_deeply [ sort keys %{ $j->{attachments}[0] } ], [ sort qw(index name type size content_id inline) ], 'the same keys as before';
$t->get_ok('/api/v1/mail/messages/7/attachments/1' => $R)->status_is(200)->content_type_is('image/jpeg', 'the inline image by its index, as before');

# ---- (3) calendar-suggestions filtered to one message ------------------------------------------------------------------------
$mail->{folders}{INBOX}{messages}{2} = { raw => "From: b\@example.com\r\nSubject: Lunch\r\nMessage-ID: <l1\@example.com>\r\nContent-Type: text/plain\r\n\r\nNoon?\r\n", flags => [] };
$mail->{folders}{Archive}{messages}{9} = { raw => "From: b\@example.com\r\nSubject: Old\r\nMessage-ID: <arch1\@example.com>\r\nContent-Type: text/plain\r\n\r\nx\r\n", flags => [] };
my $sugg = sub (@mids) { JSON::PP->new->encode({ items => [ map { { token => sprintf('%064x', $_->[0]), title => "T$_->[0]", when => '2026-01-24 19:00', where => '', kind => 'meal', why => 'w', confidence => 'high', sender => 'bob@example.com', subject => 'Lunch', dated => 1, message_id => $_->[1] } } @mids ], total => scalar @mids }) };
my $relay = FakeRelay->new(body => $sugg->([ 1, '<l1@example.com>' ], [ 2, '<arch1@example.com>' ], [ 3, '<gone@example.com>' ], [ 4, undef ], [ 5, '<L1@Example.com>' ]));
$app->relay($relay);
$t->get_ok('/api/v1/calendar/suggestions' => $R)->status_is(200)->json_is('/total', 5, 'no filter: every suggestion, as before');
$t->get_ok('/api/v1/calendar/suggestions?message_id=%3Cl1%40example.com%3E' => $R)->status_is(200)->json_is('/total', 2)->json_is('/items/0/title', 'T1')->json_is('/items/1/title', 'T5')->json_is('/items/0/uid', 2)->json_is('/items/0/mailbox', 'INBOX', 'message_id with the brackets: that message\'s (the id compared without case)');
$t->get_ok('/api/v1/calendar/suggestions?message_id=l1@example.com' => $R)->status_is(200)->json_is('/total', 2, 'without the brackets the same');
$mail->{log} = [];
$t->get_ok('/api/v1/calendar/suggestions?message_id=nobody@example.com' => $R)->status_is(200)->json_is('/total', 0)->json_is('/items', [], 'a Message-ID with none: an empty list, not an error');
is scalar(grep { /^login/ } @{ $mail->{log} }), 0, 'and no mailbox opened for nothing';
$t->get_ok('/api/v1/calendar/suggestions?uid=9&mailbox=Archive' => $R)->status_is(200)->json_is('/total', 1)->json_is('/items/0/title', 'T2')->json_is('/items/0/message_id', '<arch1@example.com>', 'uid + mailbox: that message\'s');
like $t->tx->res->body, qr/"total":1[,}]/, 'total a number';
$t->get_ok('/api/v1/calendar/suggestions?uid=2&mailbox=INBOX&message_id=%3Carch1%40example.com%3E' => $R)->status_is(200)->json_is('/total', 0, 'both given: both must match');
$t->get_ok('/api/v1/calendar/suggestions?uid=2&mailbox=INBOX&message_id=l1@example.com' => $R)->status_is(200)->json_is('/total', 2);
$t->get_ok('/api/v1/calendar/suggestions?uid=2' => $R)->status_is(400)->json_like('/error', qr/^uid and mailbox go together/);
$t->get_ok('/api/v1/calendar/suggestions?mailbox=INBOX' => $R)->status_is(400);
$t->get_ok('/api/v1/calendar/suggestions?uid=x&mailbox=INBOX' => $R)->status_is(400)->json_like('/error', qr/^uid is a number/);

# ---- the records: the new parameters documented, nothing taken away -----------------------------------------------------------
my %idx = map { $_->{id} => $_ } @{ $app->abilities };
my $has = sub ($id, $name, $in) { return scalar grep { $_->{name} eq $name && $_->{in} eq $in } @{ $idx{$id}{params} // [] } };
ok $has->('calendar-suggestions', 'message_id', 'query') && $has->('calendar-suggestions', 'uid', 'query') && $has->('calendar-suggestions', 'mailbox', 'query'), 'calendar-suggestions: message_id, uid, mailbox';
ok $has->('save-suggestion', 'calendar', 'body'), 'save-suggestion: calendar';
ok $has->('save-suggestion', $_, 'body'), "save-suggestion keeps $_" for qw(title start end location all_day description);
ok $has->($_, 'on_conflict', 'body'), "$_: on_conflict" for qw(drive-upload drive-upload-start drive-upload-finish);
like $idx{'mail-read'}{description}, qr/references by `cid:`/, 'mail-read says how inline is decided';
for my $id (qw(drive-upload drive-upload-finish)) {
    my $resp = JSON::PP->new->decode($idx{$id}{response});
    my $row = $id eq 'drive-upload' ? $resp->{items}[0] : $resp;
    ok JSON::PP::is_bool($row->{renamed}) && defined $row->{requested_name} && length $row->{name}, "$id: the example answer shows renamed, requested_name and name";
}
like $idx{'calendar-suggestions'}{description}, qr/`message_id`.*`uid` and `mailbox`/s;

done_testing;
