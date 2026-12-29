# A From the person chose (docs/mail.md "A From the person chose"): the reply-identity milter rewrites a reply From the
# account's own address to the masked address the original came to only as a DEFAULT -- a submission carrying
# X-Hearth-From-Chosen: yes keeps its From; the milter deletes that header from every message it sees (submitted or
# inbound), so a copy written from outside means nothing and never reaches a mailbox. The API sets the header (mail-send's
# from / from_chosen, a draft's own marker) on the copy handed to submission only; mail-read answers reply_from (the
# recorded default) and delivered_to / original_to. Fake database, fake milter context, fake mail client.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Mail::BlockLink;
use Hearth::Mail::BlockLink::Store;
use Hearth::Mail::Client;
use JSON::PP ();

plan skip_all => 'Email::MIME is not installed (apt install libemail-mime-perl)' unless eval { require Email::MIME; 1 };

# ---- a fake suite database: ann (1) with the alias shop@, the reply-identity records
{
    package FakeDBH;
    sub new { bless { accounts => { 'ann@example.com' => 1, 'bob@example.com' => 2 }, aliases => { 'shop@example.com' => { id => 1, enabled => 1 }, 'paused@example.com' => { id => 1, enabled => 0 } },
                      replies => {}, links => {} }, shift }
    sub ping { 1 }
    sub selectrow_array ($self, $sql, $attr = undef, @b) {
        return (1) if $sql =~ /to_regclass\('mail\.(?:block_links|block_link_optout|reply_identity)'\)/;
        if ($sql =~ /SELECT address FROM mail\.reply_identity WHERE account_id = \? AND message_id = \?/) { my $r = $self->{replies}{"$b[0]|$b[1]"} or return (); return ($r->{address}) }
        if ($sql =~ /SELECT 1 FROM identity\.aliases WHERE lower\(address\) = \? AND NOT enabled/) { my $l = $self->{aliases}{ $b[0] }; return $l && !$l->{enabled} ? (1) : () }
        return () if $sql =~ /SELECT 1 FROM mail\.block_link_optout/;
        if ($sql =~ /FROM identity\.aliases l JOIN identity\.accounts a USING \(account_id\) WHERE lower\(l\.address\) = \? AND l\.enabled/) { my $l = $self->{aliases}{ $b[0] } or return (); return $l->{enabled} ? ($l->{id}) : () }
        if ($sql =~ /SELECT account_id FROM identity\.accounts WHERE lower\(email\) = \? AND status = 'active'/) { my $a = $self->{accounts}{ $b[0] }; return $a ? ($a) : () }
        return () if $sql =~ /SELECT account_id FROM identity\.accounts WHERE replace/;
        die "unexpected query: $sql";
    }
    sub do ($self, $sql, $attr = undef, @b) {
        if ($sql =~ /^INSERT INTO mail\.block_links/) { $self->{links}{ $b[0] } = 1; return 1 }
        if ($sql =~ /^INSERT INTO mail\.reply_identity/) { $self->{replies}{"$b[0]|$b[1]"} //= { address => $b[2] }; return 1 }
        die "unexpected do: $sql";
    }
    package FakeCtx;
    sub new { bless { priv => undef, sym => { $_[1] ? %{ $_[1] } : () }, headers => [], body => [], changed => [] }, $_[0] }
    sub setpriv ($s, $p) { $s->{priv} = $p; 1 } sub getpriv ($s) { $s->{priv} }
    sub getsymval ($s, $k) { $s->{sym}{$k} }
    sub addheader ($s, $n, $v) { push @{ $s->{headers} }, [ $n, $v ]; 1 }
    sub replacebody ($s, $data) { push @{ $s->{body} }, $data; 1 }
    sub chgheader ($s, $n, $i, $v) { push @{ $s->{changed} }, [ $n, $i, $v ]; 1 }
    sub chgfrom ($s, $from) { $s->{envfrom} = $from; 1 }
}
my $dbh = FakeDBH->new;
my @log;
sub bl (%m) { return Hearth::Mail::BlockLink->new(config => { base_domain => 'example.com', features => { mail => { block_link => 'both', %m } }, database => { host => 'x' } }, dbh => $dbh, log => sub (@l) { push @log, @l }) }
sub feed ($b, %m) {
    my $cb = $b->callbacks;
    my $ctx = FakeCtx->new($m{sym});
    my @rc;
    push @rc, $cb->{connect}->($ctx, 'client.example.com', undef), $cb->{envfrom}->($ctx, '<s@example.net>');
    push @rc, $cb->{envrcpt}->($ctx, "<$_>") for @{ $m{rcpt} };
    push @rc, $cb->{data}->($ctx);
    push @rc, $cb->{header}->($ctx, @$_) for @{ $m{headers} };
    push @rc, $cb->{eoh}->($ctx), $cb->{body}->($ctx, "hi\r\n", 4), $cb->{eom}->($ctx), $cb->{close}->($ctx);
    return ($ctx, [ grep { $_ != 100 } @rc ]);
}
my $DEL = sub (@i) { map { [ 'X-Hearth-From-Chosen', $_, '' ] } @i };

# ---- the milter: the default rewrite without the marker, none with it; the marker stripped everywhere
{
    $dbh->{replies}{'1|orig-1@example.net'} = { address => 'shop@example.com' };
    my $AUTH = { '{auth_authen}' => 'ann@example.com' };
    my $reply = sub (@more) { [ [ 'From', 'Ann <ann@example.com>' ], [ 'To', 's@example.net' ], [ 'In-Reply-To', '<orig-1@example.net>' ], @more, [ 'Content-Type', 'text/plain' ] ] };
    my ($ctx, $bad) = feed(bl(), sym => $AUTH, rcpt => ['s@example.net'], headers => $reply->());
    is_deeply $bad, [], 'CONTINUE throughout';
    is_deeply $ctx->{changed}, [ [ 'From', 1, 'Ann <shop@example.com>' ] ], 'no marker: the default -- From rewritten to the masked address the original came to';
    is $ctx->{envfrom}, '<shop@example.com>', 'the envelope too';

    @log = ();
    ($ctx, $bad) = feed(bl(), sym => $AUTH, rcpt => ['s@example.net'], headers => $reply->([ 'X-Hearth-From-Chosen', ' yes' ]));
    is_deeply $bad, [], 'CONTINUE with the marker';
    is_deeply $ctx->{changed}, [ $DEL->(1) ], 'the marker: From left as written, only the marker deleted';
    ok !defined $ctx->{envfrom}, 'the envelope untouched';
    is_deeply \@log, [ 'reply identity: the sender chose its From -- left as written' ], 'one line, no address';

    ($ctx) = feed(bl(), sym => $AUTH, rcpt => ['s@example.net'], headers => $reply->([ 'X-Hearth-From-Chosen', 'no' ]));
    is_deeply $ctx->{changed}, [ $DEL->(1), [ 'From', 1, 'Ann <shop@example.com>' ] ], 'a marker that does not say yes: the default rewrite, the marker deleted all the same';
    ($ctx) = feed(bl(), sym => $AUTH, rcpt => ['s@example.net'], headers => $reply->([ 'X-Hearth-From-Chosen', 'yes' ], [ 'x-hearth-from-chosen', 'yes' ]));
    is_deeply $ctx->{changed}, [ $DEL->(2, 1) ], 'two copies (any case): both deleted, last first';
    ($ctx) = feed(bl(reply_identity => 0), sym => $AUTH, rcpt => ['s@example.net'], headers => $reply->([ 'X-Hearth-From-Chosen', 'yes' ]));
    is_deeply $ctx->{changed}, [ $DEL->(1) ], 'reply identity off: nothing rewritten, the marker still deleted';

    # inbound on port 25: a marker a stranger wrote is deleted, and the message gets what it would have got
    %{ $dbh->{links} } = ();
    ($ctx, $bad) = feed(bl(), rcpt => ['shop@example.com'], headers => [ [ 'From', 'Someone <s@example.net>' ], [ 'To', 'shop@example.com' ], [ 'Message-ID', '<in-2@example.net>' ], [ 'X-Hearth-From-Chosen', 'yes' ], [ 'Content-Type', 'text/plain' ] ]);
    is_deeply $bad, [], 'inbound: CONTINUE';
    is_deeply $ctx->{changed}, [ $DEL->(1) ], 'inbound: the outside marker deleted';
    is scalar(keys %{ $dbh->{links} }), 1, 'the block link made as ever'; is $ctx->{headers}[0][0], 'List-Unsubscribe', 'its header added';
    is $dbh->{replies}{'1|in-2@example.net'}{address}, 'shop@example.com', 'the reply identity recorded as ever';
    ($ctx) = feed(bl(), rcpt => ['ann@example.com'], headers => [ [ 'From', 's@example.net' ], [ 'To', 'ann@example.com' ], [ 'X-Hearth-From-Chosen', 'yes' ], [ 'Content-Type', 'text/plain' ] ]);
    is_deeply $ctx->{changed}, [ $DEL->(1) ], 'inbound to the own address (nothing else to do): the marker deleted all the same';
    ok !defined $ctx->{envfrom}, 'and nothing else';
    # a client's submission of mail that is no reply: the marker deleted, nothing else
    ($ctx) = feed(bl(), sym => $AUTH, rcpt => ['s@example.net'], headers => [ [ 'From', 'ann@example.com' ], [ 'X-Hearth-From-Chosen', 'yes' ] ]);
    is_deeply $ctx->{changed}, [ $DEL->(1) ], 'not a reply: the marker deleted';
    ok Hearth::Mail::BlockLink::chosen_value('Yes'), 'yes in any case'; ok Hearth::Mail::BlockLink::chosen_value('true'); ok !Hearth::Mail::BlockLink::chosen_value('maybe'), 'anything else is no'; ok !Hearth::Mail::BlockLink::chosen_value(undef);
    is Hearth::Mail::BlockLink::message_id(' <a@b> '), 'a@b', 'message_id lives in the Store now, same answer'; is Hearth::Mail::BlockLink::Store::message_id_of('a@b'), 'a@b';
}

# ---- the client's helpers
{
    my $raw = "Delivered-To: ann\@example.com\r\nX-Original-To: shop\@example.com\r\nDelivered-To: Ann\@Example.com\r\nFrom: s\@example.net\r\nTo: x\@example.net\r\nSubject: s\r\nMessage-ID: <m9\@example.net>\r\n\r\nhi\r\n";
    my $m = Hearth::Mail::Client::parse_message($raw);
    is_deeply $m->{delivered_to}, ['ann@example.com'], 'Delivered-To lines as addresses, once each';
    is_deeply $m->{original_to}, ['shop@example.com'], 'X-Original-To';
    is_deeply Hearth::Mail::Client::parse_message("Subject: s\r\n\r\nx\r\n")->{delivered_to}, [], 'none: an empty list';
    my ($c) = Hearth::Mail::Client::compose(from => 'ann@example.com', to => ['s@example.net'], subject => 's', text => 'x', headers => [ 'X-Hearth-From-Chosen', 'yes' ]);
    like $c, qr/^X-Hearth-From-Chosen: yes\r?$/m, 'compose takes extra lines';
    ok Hearth::Mail::Client::chosen_line(' yes '), 'chosen_line'; ok !Hearth::Mail::Client::chosen_line('no');
}

# ---- the API: mail-send, the drafts, mail-read
SKIP: {
    skip 'Mojolicious is not installed', 1 unless eval { require Test::Mojo; 1 };
    $ENV{MOJO_REVERSE_PROXY} = 1; $ENV{MOJO_LOG_LEVEL} = 'fatal';
    $ENV{HEARTH_TLS_DIR} = "$FindBin::Bin/no-such-dir"; $ENV{HEARTH_CA_DIR} = "$FindBin::Bin/no-such-dir"; $ENV{HEARTH_FLEET_OVERVIEW} = "$FindBin::Bin/no-such-dir/fleet-overview.json";
    require Hearth::API::App; require Hearth::API::Mail;
    {
        package FakeStore;
        my %ann = (account_id => 1, email => 'ann@example.com', display_name => 'Ann', roles => ['user'], status => 'active');
        sub new ($class, $dbh) { bless { dbh => $dbh, minted => [], audit => [] }, $class }
        sub api_token_resolve ($self, $raw) { return $raw eq ('w' x 48) ? { %ann, kind => 'session', scope => 'write', session_id => 's1' } : undef }
        sub find ($self, $email) { return lc $email eq 'ann@example.com' ? { %ann } : undef }
        sub create_oauth_token ($self, %t) { push @{ $self->{minted} }, { %t }; 1 }
        sub delete_oauth_token { 1 }
        sub address_kind ($self, $id, $address, $domains = undef) {
            my $a = lc $address;
            return { kind => 'primary' } if $a eq 'ann@example.com';
            return { kind => 'alias' } if $a eq 'shop@example.com' || $a eq 'paused@example.com';
            return { kind => 'domain' } if $a =~ /\@ann\.example\.com$/;
            return undef;
        }
        sub _audit ($self, $id, $event, $details) { push @{ $self->{audit} }, $event; 1 }
        sub count_sessions { 1 }
        sub dbh ($self) { $self->{dbh} }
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
        sub send ($s, %m) { push @{ $s->{sent} }, { %m }; return { queued => '2.0.0 Ok: queued as 1A2B' } }
    }
    my $store = FakeStore->new($dbh);
    my $mail = FakeMail->new;
    my $t = Test::Mojo->new('Hearth::API::App');
    my $app = $t->app;
    $app->hearth({ base_domain => 'example.com', features => { api => { enabled => 1, mail_host => '198.51.100.141' }, identity => {}, web => {}, mail => { enabled => 1, domains => ['example.com'] } } });
    $app->identity($store);
    $app->mail_client(sub (%o) { return $mail });
    my $W = { Authorization => 'Bearer ' . ('w' x 48) };
    my $MARK = qr/\AX-Hearth-From-Chosen: yes\r?\n/;
    my $sent_copy = sub { my @u = sort { $b <=> $a } keys %{ $mail->{folders}{Sent} }; $mail->{folders}{Sent}{ $u[0] }{raw} };
    my $send = sub ($body) { $t->post_ok('/api/v1/mail/send' => $W => json => { to => ['s@example.net'], subject => 'Re: hi', text => 'ok', %$body }) };

    $send->({ from => 'ann@example.com', in_reply_to => '<orig-1@example.net>' })->status_is(202)->json_is('/from', 'ann@example.com')->json_is('/from_chosen', JSON::PP::true);
    like $mail->{sent}[-1]{message}, $MARK, 'a reply From the own address, from given: the marker on top of what submission gets';
    is scalar(() = $mail->{sent}[-1]{message} =~ /^X-Hearth-From-Chosen:/mg), 1, 'once';
    unlike $sent_copy->(), qr/X-Hearth-From-Chosen/, 'never on the copy in Sent';
    $send->({ from => 'ann@example.com', from_chosen => JSON::PP::false, in_reply_to => '<orig-1@example.net>' })->status_is(202)->json_is('/from_chosen', JSON::PP::false);
    unlike $mail->{sent}[-1]{message}, qr/X-Hearth-From-Chosen/, 'from_chosen false: no marker (the suite decides)';
    $send->({ in_reply_to => '<orig-1@example.net>' })->status_is(202)->json_is('/from_chosen', JSON::PP::false);
    unlike $mail->{sent}[-1]{message}, qr/X-Hearth-From-Chosen/, 'no from: no marker (today\'s behaviour)';
    $send->({ in_reply_to => '<orig-1@example.net>', from_chosen => 'true' })->status_is(202)->json_is('/from_chosen', JSON::PP::true);
    like $mail->{sent}[-1]{message}, $MARK, 'from_chosen true without from (the own address): the marker';
    $send->({ from => 'shop@example.com', in_reply_to => '<orig-1@example.net>' })->status_is(202)->json_is('/from_chosen', JSON::PP::true);
    unlike $mail->{sent}[-1]{message}, qr/X-Hearth-From-Chosen/, 'From a masked address: no marker needed (the milter leaves it alone)';
    $send->({ from => 'ann@example.com' })->status_is(202);
    unlike $mail->{sent}[-1]{message}, qr/X-Hearth-From-Chosen/, 'not a reply: no marker';
    $send->({ from => 'ann@example.com', from_chosen => 'perhaps' })->status_is(400)->json_is('/error', 'from_chosen is true or false');
    $t->post_ok('/api/v1/mail/send' => $W => form => { to => 's@example.net', subject => 'x', text => 'y', from => 'ann@example.com', in_reply_to => '<orig-1@example.net>', from_chosen => 'no' })->status_is(202)->json_is('/from_chosen', JSON::PP::false, 'a form field too');

    # a draft keeps the choice it was saved with
    $t->post_ok('/api/v1/mail/drafts' => $W => json => { to => ['s@example.net'], subject => 'Re: hi', text => 'ok', from => 'ann@example.com', in_reply_to => '<orig-1@example.net>' })->status_is(200)->json_is('/from_chosen', JSON::PP::true);
    my $duid = $t->tx->res->json->{uid};
    like $mail->{folders}{Drafts}{$duid}{raw}, qr/^X-Hearth-From-Chosen: yes\r?$/m, 'the draft carries the marker';
    $t->post_ok('/api/v1/mail/send' => $W => json => { draft_uid => $duid })->status_is(202)->json_is('/from_chosen', JSON::PP::true);
    like $mail->{sent}[-1]{message}, $MARK, 'sent from the draft: the marker on top';
    is scalar(() = $mail->{sent}[-1]{message} =~ /^X-Hearth-From-Chosen:/mg), 1, 'once (the draft\'s own line taken out)';
    unlike $sent_copy->(), qr/X-Hearth-From-Chosen/, 'not in Sent';
    $t->post_ok('/api/v1/mail/drafts' => $W => json => { to => ['s@example.net'], subject => 'Re: hi', text => 'ok', from => 'ann@example.com', in_reply_to => '<orig-1@example.net>' })->status_is(200);
    $duid = $t->tx->res->json->{uid};
    $t->post_ok('/api/v1/mail/send' => $W => json => { draft_uid => $duid, from_chosen => JSON::PP::false })->status_is(202)->json_is('/from_chosen', JSON::PP::false, 'from_chosen beside draft_uid wins');
    unlike $mail->{sent}[-1]{message}, qr/X-Hearth-From-Chosen/, 'and no marker goes';
    $t->post_ok('/api/v1/mail/drafts' => $W => json => { to => ['s@example.net'], subject => 'Re: hi', text => 'ok', in_reply_to => '<orig-1@example.net>' })->status_is(200)->json_is('/from_chosen', JSON::PP::false);
    unlike $mail->{folders}{Drafts}{ $t->tx->res->json->{uid} }{raw}, qr/X-Hearth-From-Chosen/, 'a draft without from: no marker';

    # mail-read: reply_from (the recorded default), delivered_to, original_to
    $mail->{folders}{INBOX}{7} = { raw => "Delivered-To: ann\@example.com\r\nFrom: s\@example.net\r\nTo: x\@example.net\r\nSubject: hi\r\nMessage-ID: <orig-1\@example.net>\r\n\r\nhello\r\n", flags => [] };
    $t->get_ok('/api/v1/mail/messages/7' => $W)->status_is(200)->json_is('/reply_from', 'shop@example.com', 'the masked address the original came to (here by Bcc: the envelope)')
      ->json_is('/delivered_to', 'ann@example.com')->json_is('/original_to', undef);
    $mail->{folders}{INBOX}{8} = { raw => "From: s\@example.net\r\nTo: ann\@example.com\r\nSubject: hi\r\nMessage-ID: <none\@example.net>\r\n\r\nhello\r\n", flags => [] };
    $t->get_ok('/api/v1/mail/messages/8' => $W)->status_is(200)->json_is('/reply_from', undef, 'nothing recorded: null (the own address)');
    $dbh->{replies}{'1|orig-9@example.net'} = { address => 'paused@example.com' };
    $mail->{folders}{INBOX}{9} = { raw => "From: s\@example.net\r\nSubject: hi\r\nMessage-ID: <orig-9\@example.net>\r\n\r\nhello\r\n", flags => [] };
    $t->get_ok('/api/v1/mail/messages/9' => $W)->status_is(200)->json_is('/reply_from', undef, 'the recorded address blocked since: null');
    { local $store->{dbh} = undef; $t->get_ok('/api/v1/mail/messages/7' => $W)->status_is(200)->json_is('/reply_from', undef, 'no database: null, the read still answers') }
}

done_testing;
