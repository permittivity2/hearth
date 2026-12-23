# The click-to-block link: the milter's resolution and footer injection (fake database handle
# and milter context), the mail feature's side of it (config, units, milter order, status,
# purge, reconcile), and the login service's /block/<token> page with fake stores.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Mail;
use Hearth::Mail::BlockLink;
use Hearth::Mail::BlockLink::Store;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state secrets tls postfix dovecot dovecot/conf.d spool spool/private vhosts run);
chmod 0700, "$d/secrets";
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(mail identity db login);
spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
spew_atomic("$d/secrets/db.password", "secret\n"); chmod 0600, "$d/secrets/db.password";
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets"; $ENV{HEARTH_TLS_DIR} = "$d/tls"; $ENV{HEARTH_POSTFIX_DIR} = "$d/postfix"; $ENV{HEARTH_DOVECOT_DIR} = "$d/dovecot"; $ENV{HEARTH_POSTFIX_QUEUE} = "$d/spool";
$ENV{HEARTH_DKIM_DIR} = "$d/dkim"; $ENV{HEARTH_OPENDKIM_CONF} = "$d/opendkim.conf"; $ENV{HEARTH_MAIL_GRANTS_STATE} = "$d/state/mail-grants.sql"; $ENV{HEARTH_BLOCKLINK_RUN} = "$d/run/version";

# ---- a fake suite database: accounts, aliases, the block_links table
{
    package FakeDBH;
    sub new { bless { accounts => { 'ann@home.test' => { id => 1, status => 'active' }, 'bob@home.test' => { id => 2, status => 'active' }, 'off@home.test' => { id => 3, status => 'disabled' } },
                      aliases => { 'shop@home.test' => { id => 1, enabled => 1 }, 'paused@home.test' => { id => 1, enabled => 0 }, '@home.test' => { id => 2, enabled => 1 }, 'gone@home.test' => { id => 3, enabled => 1 } },
                      links => {}, replies => {}, table => 1, reply_table => 1, pings => 0, fail => 0 }, shift }
    sub ping ($self) { $self->{pings}++; 1 }
    sub _active ($self, $id) { my ($a) = grep { $_->{id} == $id } values %{ $self->{accounts} }; return $a && $a->{status} eq 'active' }
    sub selectrow_array ($self, $sql, $attr = undef, @b) {
        die "database is down\n" if $self->{fail};
        return ($self->{table} ? 1 : 0) if $sql =~ /to_regclass\('mail\.block_links'\)/;
        return ($self->{table} ? 1 : 0) if $sql =~ /to_regclass\('mail\.block_link_optout'\)/;
        return ($self->{reply_table} ? 1 : 0) if $sql =~ /to_regclass\('mail\.reply_identity'\)/;
        if ($sql =~ /SELECT address FROM mail\.reply_identity WHERE account_id = \? AND message_id = \? AND received_at > now\(\) - make_interval\(days => \?\)/) {
            die "reply_days must be 400 (got $b[2])\n" unless $b[2] == 400;
            my $r = $self->{replies}{"$b[0]|$b[1]"} or return (); return $r->{old} ? () : ($r->{address});
        }
        if ($sql =~ /SELECT 1 FROM identity\.aliases WHERE lower\(address\) = \? AND NOT enabled/) { my $l = $self->{aliases}{ $b[0] }; return $l && !$l->{enabled} ? (1) : () }
        return ($self->{optout}{ $b[0] } ? (1) : ()) if $sql =~ /SELECT 1 FROM mail\.block_link_optout WHERE account_id = \?/;
        if ($sql =~ /FROM identity\.aliases l JOIN identity\.accounts a USING \(account_id\) WHERE lower\(l\.address\) = \? AND l\.enabled/) {
            my $l = $self->{aliases}{ $b[0] } or return ();
            return $l->{enabled} && $self->_active($l->{id}) ? ($l->{id}) : ();
        }
        if ($sql =~ /SELECT account_id FROM identity\.accounts WHERE lower\(email\) = \? AND status = 'active'/) { my $a = $self->{accounts}{ $b[0] }; return $a && $a->{status} eq 'active' ? ($a->{id}) : () }
        # the own-domain rule: the account whose address with the @ made a dot is the key
        if ($sql =~ /SELECT account_id FROM identity\.accounts WHERE replace\(lower\(email\), '\@', '\.'\) = \? AND status = 'active'/) { my ($e) = grep { ($_ =~ s/\@/./r) eq $b[0] } keys %{ $self->{accounts} }; my $a = $e ? $self->{accounts}{$e} : undef; return $a && $a->{status} eq 'active' ? ($a->{id}) : () }
        die "unexpected query: $sql";
    }
    sub selectrow_hashref ($self, $sql, $attr = undef, @b) {
        die "unexpected query: $sql" unless $sql =~ /FROM mail\.block_links WHERE token = \?/;
        my $l = $self->{links}{ $b[0] } or return undef;
        return $l->{old} ? undef : { token => $b[0], recipients => $l->{recipients}, created_at => '2026-12-09 10:00:00+00' };
    }
    sub do ($self, $sql, $attr = undef, @b) {
        if ($sql =~ /^INSERT INTO mail\.block_links/) { $self->{links}{ $b[0] } = { recipients => $b[1] }; return 1 }
        if ($sql =~ /^DELETE FROM mail\.block_links/) { my @old = grep { $self->{links}{$_}{old} } keys %{ $self->{links} }; delete $self->{links}{$_} for @old; return @old ? scalar @old : '0E0' }
        if ($sql =~ /^INSERT INTO mail\.block_link_optout/) { $self->{optout}{ $b[0] } = 1; return 1 }
        if ($sql =~ /^DELETE FROM mail\.block_link_optout/) { delete $self->{optout}{ $b[0] }; return 1 }
        if ($sql =~ /^INSERT INTO mail\.reply_identity \(account_id, message_id, address, via\) VALUES \(\?, \?, \?, \?\) ON CONFLICT DO NOTHING/) {
            return '0E0' if $self->{replies}{"$b[0]|$b[1]"}; $self->{replies}{"$b[0]|$b[1]"} = { address => $b[2], via => $b[3] }; return 1;
        }
        if ($sql =~ /^DELETE FROM mail\.reply_identity WHERE received_at < now\(\) - make_interval\(days => \?\)/) { my @old = grep { $self->{replies}{$_}{old} } keys %{ $self->{replies} }; delete $self->{replies}{$_} for @old; return @old ? scalar @old : '0E0' }
        die "unexpected do: $sql";
    }
}
my $dbh = FakeDBH->new;
my @log;
sub bl (%o) { return Hearth::Mail::BlockLink->new(config => { base_domain => 'home.test', features => { mail => { block_link => 'both', %{ $o{mail} // {} } } }, database => { host => 'x' } }, dbh => $dbh, log => sub (@l) { push @log, @l }, %{ $o{more} // {} }) }

# ---- resolution, as Postfix delivers
{
    my $b = bl();
    is_deeply $b->resolve('<Shop@Home.test>'), { address => 'shop@home.test', account_id => 1, kind => 'alias' }, 'an exact alias (angle brackets and case dropped)';
    is_deeply $b->resolve('ann@home.test'), { address => 'ann@home.test', account_id => 1, kind => 'primary' }, 'an account\'s own address is primary -- the catch-all does not take it';
    is_deeply $b->resolve('anything@home.test'), { address => 'anything@home.test', account_id => 2, kind => 'catchall' }, 'the domain\'s catch-all for everything else';
    is $b->resolve('x@elsewhere.test'), undef, 'another domain: nothing';
    is_deeply $b->resolve('off@home.test'), { address => 'off@home.test', account_id => 2, kind => 'catchall' }, 'a disabled account is no mailbox: the catch-all takes its address, as Postfix does';
    is_deeply $b->resolve('gone@home.test'), { address => 'gone@home.test', account_id => 2, kind => 'catchall' }, 'an alias of a disabled account falls to the catch-all, as Postfix does';
    # an account that asked for no link: its alias and catch-all hits are left out; its own address stays primary
    $dbh->{optout}{1} = 1;
    is $b->resolve('shop@home.test'), undef, 'opted out: the alias earns no link';
    is $b->resolve('ann@home.test')->{kind}, 'primary', 'the primary address is still resolved (never a link anyway)';
    $dbh->{optout}{2} = 1;
    is $b->resolve('anything@home.test'), undef, 'opted out: the catch-all hit earns no link';
    delete $dbh->{optout}{1}; delete $dbh->{optout}{2};
    is $b->resolve('shop@home.test')->{kind}, 'alias', 'back in: resolved again';
    my $st = Hearth::Mail::BlockLink::Store->new(dbh => $dbh);
    ok $st->optout_table_ok, 'opt-out table seen'; ok !$st->opted_out(1), 'not opted out';
    $st->set_optout(1, 1); ok $st->opted_out(1), 'opted out'; $st->set_optout(1, 0); ok !$st->opted_out(1), 'back';
    is_deeply $b->resolve('paused@home.test'), { address => 'paused@home.test', account_id => 2, kind => 'catchall' }, 'a paused alias is not an alias (Postfix refuses it before we hear of it; the catch-all is what the query says)';
    is $b->resolve('garbage'), undef, 'not an address';
    # every account's own domain: anything@ann.home.test is ann's (kind domain); an explicit catch-all row for that domain wins; nobody's domain is nobody's
    is_deeply $b->resolve('<Anything@Ann.home.test>'), { address => 'anything@ann.home.test', account_id => 1, kind => 'domain' }, 'an address at an account\'s own domain resolves to the account, kind domain';
    is_deeply $b->resolve('ann@ann.home.test'), { address => 'ann@ann.home.test', account_id => 1, kind => 'domain' }, 'the local part does not matter';
    is $b->resolve('x@off.home.test'), undef, 'a disabled account\'s domain: nothing';
    is $b->resolve('x@nobody.home.test'), undef, 'no such account: nothing';
    is $b->resolve('x@deep.ann.home.test'), undef, 'a name below the own domain is not it';
    $dbh->{aliases}{'@bob.home.test'} = { id => 1, enabled => 1 };
    is_deeply $b->resolve('x@bob.home.test'), { address => 'x@bob.home.test', account_id => 1, kind => 'catchall' }, 'an explicit catch-all row for the domain (an administrator\'s) wins over the own-domain rule';
    delete $dbh->{aliases}{'@bob.home.test'};
    is $b->resolve('x@bob.home.test')->{kind}, 'domain', 'without it, bob\'s own domain is bob\'s';
    $dbh->{optout}{1} = 1; is $b->resolve('x@ann.home.test'), undef, 'opted out: the own-domain hit earns no link'; delete $dbh->{optout}{1};
    ok Hearth::Mail::BlockLink::wants_link([ { kind => 'primary' }, { kind => 'alias' } ]), 'an alias among the recipients earns a link';
    ok Hearth::Mail::BlockLink::wants_link([ { kind => 'domain' } ]), 'an own-domain address earns a link';
    ok !Hearth::Mail::BlockLink::wants_link([ { kind => 'primary' } ]), 'primary addresses only: nothing to block, no link';
    is $b->settings->{url}, 'https://login.home.test', 'the link base defaults to the login under base_domain';
    is bl(mail => { block_link_url => 'https://sso.example.net/' })->settings->{url}, 'https://sso.example.net', 'block_link_url overrides (trailing slash dropped)';
    is bl(mail => { block_link => 'Header' })->settings->{mode}, 'header', 'mode lowercased';
}

# ---- what goes into the message
my $LINK = 'https://login.home.test/block/' . ('ab' x 32);
is Hearth::Mail::BlockLink::header_value($LINK), "<$LINK>", 'List-Unsubscribe value';
like Hearth::Mail::BlockLink::footer_text($LINK), qr/^\n\n-- \nThis message was sent to one of your addresses\. To block that address:\n\Q$LINK\E\n$/, 'text footer: a signature block, generic words, the link';
like Hearth::Mail::BlockLink::footer_html($LINK), qr/<a href="\Q$LINK\E">To block that address<\/a>/, 'html footer links';
# the "Reply from the alias" line: above the block line, naming the masked address only
is Hearth::Mail::BlockLink::footer_text($LINK, undef, 'shop@home.test'), "\n\n-- \nReply from the alias: a reply to this message goes out from shop\@home.test.\nThis message was sent to one of your addresses. To block that address:\n$LINK\n", 'text footer with the reply line first';
like Hearth::Mail::BlockLink::footer_html($LINK, 'https://cal/x', 'a&b@home.test'), qr{^<div style="[^"]+">Reply from the alias: a reply to this message goes out from a&amp;b\@home\.test\.<br>This message was sent to one of your addresses\. <a href="\Q$LINK\E">To block that address</a><br><a href="https://cal/x">Add this to your calendar</a></div>$}, 'html footer: reply line (escaped, no link), block line, calendar line';
{
    my $ra = \&Hearth::Mail::BlockLink::reply_alias;
    my @one = ({ address => 'shop@home.test', account_id => 1, kind => 'alias' }, { address => 'ann@home.test', account_id => 1, kind => 'primary' }, { address => 'x@ann.home.test', account_id => 1, kind => 'domain' });
    is $ra->(\@one, {}), 'shop@home.test', 'no To/Cc kept: the first envelope recipient';
    is $ra->(\@one, { to => 'Someone <other@elsewhere.test>, "X" <X@Ann.home.test>' }), 'x@ann.home.test', 'the first of the account\'s addresses on the To line wins (case and display names aside)';
    is $ra->(\@one, { to => 'other@elsewhere.test', cc => 'shop@home.test, x@ann.home.test' }), 'shop@home.test', 'else the first on Cc';
    is $ra->(\@one, { to => 'ann@home.test, shop@home.test' }), undef, 'the account\'s own address winning: no line (a reply from it changes nothing)';
    is $ra->([ $one[1] ], {}), undef, 'a message to the primary address alone: no line';
    is $ra->([ @one, { address => 'bobs@home.test', account_id => 2, kind => 'alias' } ], {}), undef, 'two accounts on the message: no line (one person\'s alias is nobody else\'s business)';
    is $ra->([], {}), undef, 'nobody: no line';
}
like Hearth::Mail::BlockLink::footer_html('https://x/?a=1&b=<2>'), qr/href="https:\/\/x\/\?a=1&amp;b=&lt;2&gt;"/, 'html-escaped';
ok Hearth::Mail::BlockLink::is_protected('multipart/signed; protocol="application/pgp-signature"; boundary=x'), 'multipart/signed is protected';
ok Hearth::Mail::BlockLink::is_protected('application/pkcs7-mime; smime-type=enveloped-data'), 'S/MIME is protected';
ok Hearth::Mail::BlockLink::is_protected('multipart/encrypted; protocol="application/pgp-encrypted"'), 'encrypted is protected';
ok !Hearth::Mail::BlockLink::is_protected('multipart/alternative; boundary=x'), 'alternative is not';
ok !Hearth::Mail::BlockLink::is_protected(undef), 'no content type is not';

SKIP: {
    skip 'Email::MIME is not installed (apt install libemail-mime-perl)', 18 unless eval { require Email::MIME; 1 };
    my $inj = \&Hearth::Mail::BlockLink::inject_footer;
    # plain text, CRLF as Postfix hands it over
    my $out = $inj->("Content-Type: text/plain; charset=utf-8\r\n", "Hello there,\r\n\r\nthe body.\r\n", $LINK);
    is $out, "Hello there,\r\n\r\nthe body.\r\n\r\n\r\n-- \r\nThis message was sent to one of your addresses. To block that address:\r\n$LINK\r\n", 'text/plain: the footer appended, CRLF kept' or diag $out;
    # no MIME headers at all: RFC 2045 says text/plain
    $out = $inj->('', "just text\r\n", $LINK);
    like $out, qr/^just text\r\n\r\n\r\n-- \r\nThis message was sent/, 'a message without a Content-Type is text/plain' or diag $out;
    unlike $out, qr/Content-Type/, 'and gets no headers in its body';
    # multipart/alternative with a quoted-printable text part and an html part
    my $hdr = "MIME-Version: 1.0\r\nContent-Type: multipart/alternative;\r\n boundary=\"bb\"\r\n";
    my $body = "--bb\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhello caf=C3=A9\r\nline two\r\n--bb\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>hi</p></body></html>\r\n--bb--\r\n";
    $out = $inj->($hdr, $body, $LINK);
    ok defined $out, 'multipart/alternative touched';
    like $out, qr/^--bb\r\nContent-Type: text\/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhello caf=C3=A9\r\nline two\r\n\r\n--=20\r\nThis message was sent to one of your addresses\. To block that address:\r\n/, 'the text part: footer re-encoded as quoted-printable, boundary kept' or diag $out;
    { require MIME::QuotedPrint; my ($qp) = $out =~ /quoted-printable\r\n\r\n(.*?)\r\n--bb\r\n/s; like MIME::QuotedPrint::decode_qp($qp =~ s/\r\n/\n/gr), qr/\n\Q$LINK\E\n$/, 'the link survives the soft line breaks' }
    like $out, qr{<p>hi</p><div style="[^"]+">This message was sent to one of your addresses\. <a href="\Q$LINK\E">To block that address</a></div></body></html>}, 'the html part: footer before </body>' or diag $out;
    unlike $out, qr/=0D/, 'no CR encoded into the quoted-printable part';
    like $out, qr/--bb--\r\n$/, 'closing boundary last';
    unlike $out, qr/^MIME-Version/m, 'the top headers are not in the body';
    unlike $out, qr/\A\r\n/, 'and no blank line opens it';
    # html without </body>, base64-encoded
    require MIME::Base64;
    $out = $inj->("Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n", MIME::Base64::encode_base64("<p>no body tag</p>\r\n", "\r\n"), $LINK);
    my $dec = MIME::Base64::decode_base64($out);
    like $dec, qr{^<p>no body tag</p>\r?\n<div style=.*To block that address</a></div>$}s, 'base64 html: decoded, footer appended, re-encoded' or diag $dec;
    # multipart/signed: untouched
    is $inj->("Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=\"s\"\r\n", "--s\r\nContent-Type: text/plain\r\n\r\nsigned text\r\n--s\r\nContent-Type: application/pgp-signature\r\n\r\nSIG\r\n--s--\r\n", $LINK), undef, 'multipart/signed: no footer';
    is $inj->("Content-Type: application/pkcs7-mime; name=smime.p7m\r\nContent-Transfer-Encoding: base64\r\n", "AAAA\r\n", $LINK), undef, 'S/MIME: no footer';
    # inline PGP in a text part
    is $inj->("Content-Type: text/plain\r\n", "-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA256\r\n\r\nhi\r\n-----BEGIN PGP SIGNATURE-----\r\nx\r\n-----END PGP SIGNATURE-----\r\n", $LINK), undef, 'inline PGP: no footer';
    # attachment only
    is $inj->("Content-Type: multipart/mixed; boundary=\"m\"\r\n", "--m\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n--m--\r\n", $LINK), undef, 'no text part: no footer';
    # nested: mixed > alternative > plain + html, plus an attachment
    $out = $inj->("Content-Type: multipart/mixed; boundary=\"m\"\r\n", "--m\r\nContent-Type: multipart/alternative; boundary=\"a\"\r\n\r\n--a\r\nContent-Type: text/plain\r\n\r\nplain\r\n--a\r\nContent-Type: text/html\r\n\r\n<b>html</b>\r\n--a--\r\n--m\r\nContent-Type: application/pdf; name=x.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n--m--\r\n", $LINK);
    like $out, qr/plain\r\n\r\n-- \r\nThis message/, 'nested: text leaf gets the footer (a part\'s last line end belongs to the boundary)'; like $out, qr{<b>html</b><div style=}, 'nested: html leaf gets the footer'; like $out, qr/AAAA\r\n--m--\r\n$/, 'nested: the attachment and the outer boundary survive';
}

# ---- the callbacks, with a fake milter context
{
    package FakeCtx;
    sub new { bless { priv => undef, sym => { $_[1] ? %{ $_[1] } : () }, headers => [], body => [] }, $_[0] }
    sub setpriv ($s, $p) { $s->{priv} = $p; 1 } sub getpriv ($s) { $s->{priv} }
    sub getsymval ($s, $k) { $s->{sym}{$k} }
    sub addheader ($s, $n, $v) { push @{ $s->{headers} }, [ $n, $v ]; 1 }
    sub replacebody ($s, $data) { push @{ $s->{body} }, $data; 1 }
    sub chgheader ($s, $n, $i, $v) { push @{ $s->{changed} }, [ $n, $i, $v ]; 1 }
    sub chgfrom ($s, $from) { die "chgfrom: SMFIF_CHGFROM not in capability list\n" if $s->{no_chgfrom}; $s->{envfrom} = $from; 1 }
}
my $MSG_HDR = [ [ 'From', 'Someone <s@elsewhere.test>' ], [ 'To', 'shop@home.test' ], [ 'Subject', 'offer' ], [ 'Content-Type', 'text/plain; charset=utf-8' ] ];
{
    # envfrom failed (settings unreadable): priv stays the empty hash from connect; every later callback must still continue
    my $cb = bl()->callbacks;
    my $ctx = FakeCtx->new;
    $cb->{connect}->($ctx, 'client.test', undef);
    my @rc = map { $cb->{$_}->($ctx) } qw(data eoh);
    push @rc, $cb->{envrcpt}->($ctx, '<shop@home.test>'), $cb->{header}->($ctx, 'Subject', 'x'), $cb->{body}->($ctx, 'hi', 2), $cb->{eom}->($ctx);
    ok !(grep { !defined $_ || $_ != 100 } @rc), 'an empty priv (envfrom failed) continues everywhere, nothing dies';
    is scalar(@{ $ctx->{headers} }), 0, 'and adds nothing';
}
sub feed ($b, %m) {
    my $cb = $b->callbacks;
    my $ctx = $m{ctx} // FakeCtx->new($m{sym});
    my @rc;
    push @rc, $cb->{connect}->($ctx, 'client.test', undef);
    push @rc, $cb->{envfrom}->($ctx, '<s@elsewhere.test>');
    push @rc, $cb->{envrcpt}->($ctx, "<$_>") for @{ $m{rcpt} };
    push @rc, $cb->{data}->($ctx);
    push @rc, $cb->{header}->($ctx, @$_) for @{ $m{headers} // $MSG_HDR };
    push @rc, $cb->{eoh}->($ctx);
    push @rc, $cb->{body}->($ctx, $_, length $_) for @{ $m{body} // [ "hello\r\n", "world\r\n" ] };
    push @rc, $cb->{eom}->($ctx);
    push @rc, $cb->{close}->($ctx);
    return ($ctx, [ grep { $_ != 100 } @rc ]);
}
SKIP: {
    skip 'Email::MIME is not installed', 23 unless eval { require Email::MIME; 1 };
    @log = (); %{ $dbh->{links} } = ();
    my ($ctx, $bad) = feed(bl(), rcpt => ['shop@home.test']);
    is_deeply $bad, [], 'every callback answered CONTINUE';
    is scalar keys %{ $dbh->{links} }, 1, 'one link stored';
    my ($token) = keys %{ $dbh->{links} };
    like $token, qr/^[0-9a-f]{64}$/, 'a 32-byte token, hex';
    is $dbh->{links}{$token}{recipients}, '[{"account_id":1,"address":"shop@home.test","kind":"alias"}]', 'the resolved recipients, as JSON';
    is_deeply $ctx->{headers}, [ [ 'List-Unsubscribe', "<https://login.home.test/block/$token>" ] ], 'the header carries the link';
    is scalar @{ $ctx->{body} }, 1, 'the body replaced in one chunk';
    like $ctx->{body}[0], qr/^hello\r\nworld\r\n\r\n\r\n-- \r\nReply from the alias: a reply to this message goes out from shop\@home\.test\.\r\nThis message was sent to one of your addresses\. To block that address:\r\nhttps:\/\/login\.home\.test\/block\/\Q$token\E\r\n$/, 'with the footer: the reply line (the alias the To line names), then the block line' or diag $ctx->{body}[0];
    like $log[-1], qr/^link added: 1 recipient \(1 alias\), header yes, footer yes with the reply line$/, 'logged without the token or the address' or diag "@log";
    unlike "@log", qr/\Q$token\E|shop\@/, 'the log never names the token or an address';
    # the reply line follows the To line, and is left out when the message is for two accounts
    ($ctx, $bad) = feed(bl(), rcpt => [ 'anything@home.test', 'ann@home.test' ], headers => [ [ 'To', 'ann@home.test' ], [ 'Cc', 'anything@home.test' ], [ 'Content-Type', 'text/plain' ] ]);
    like $ctx->{body}[0], qr/-- \r\nThis message was sent/, 'To names the account\'s own address: the block line alone' or diag $ctx->{body}[0];
    unlike $ctx->{body}[0], qr/Reply from the alias/, 'no reply line then';
    ($ctx, $bad) = feed(bl(), rcpt => [ 'shop@home.test', 'anything@home.test' ], headers => [ [ 'To', 'x@elsewhere.test' ], [ 'Content-Type', 'text/plain' ] ]);
    unlike $ctx->{body}[0], qr/Reply from the alias/, 'ann\'s alias and bob\'s catch-all hit on one message: no reply line'; like $ctx->{body}[0], qr/To block that address/, 'the block line still';
    like $log[-1], qr/footer yes$/, 'and the log says footer yes alone';
    # an opted-out account's address is not among the recipients, so its footer opt-out covers the reply line too
    $dbh->{optout}{1} = 1;
    ($ctx, $bad) = feed(bl(), rcpt => [ 'shop@home.test', 'anything@home.test' ]);
    like $ctx->{body}[0], qr/Reply from the alias: a reply to this message goes out from anything\@home\.test\./, 'ann opted out: bob\'s catch-all hit is the one recipient left, the line names it';
    $dbh->{optout}{1} = 0;
    ($ctx, $bad) = feed(bl(mail => { block_link => 'header' }), rcpt => ['shop@home.test']);
    is_deeply $ctx->{body}, [], 'header mode: no footer, so no reply line either';
    # several recipients: one link, every kind recorded, deduplicated
    %{ $dbh->{links} } = ();
    ($ctx, $bad) = feed(bl(), rcpt => [ 'shop@home.test', 'SHOP@home.test', 'ann@home.test', 'stranger@home.test', 'x@elsewhere.test' ]);
    ($token) = keys %{ $dbh->{links} };
    is $dbh->{links}{$token}{recipients}, '[{"account_id":1,"address":"shop@home.test","kind":"alias"},{"account_id":1,"address":"ann@home.test","kind":"primary"},{"account_id":2,"address":"stranger@home.test","kind":"catchall"}]', 'one row: alias, primary and catch-all hits; a repeat and a foreign address dropped';
    like $log[-1], qr/3 recipients \(1 alias, 1 catchall, 1 primary\)/, 'logged by kind';
    # to primary addresses only: no link at all
    %{ $dbh->{links} } = ();
    ($ctx, $bad) = feed(bl(), rcpt => ['ann@home.test']);
    is scalar keys %{ $dbh->{links} }, 0, 'a message to an account\'s own address gets no link'; is_deeply $ctx->{headers}, [], 'no header'; is_deeply $ctx->{body}, [], 'no footer';
    # an authenticated session (submission): nothing, whatever the recipient
    ($ctx, $bad) = feed(bl(), rcpt => ['shop@home.test'], sym => { '{auth_authen}' => 'ann@home.test' });
    is scalar keys %{ $dbh->{links} }, 0, 'authenticated: no link'; is_deeply $ctx->{headers}, [], 'authenticated: no header'; is_deeply $bad, [], 'and CONTINUE throughout';
    ($ctx, $bad) = feed(bl(), rcpt => ['shop@home.test'], sym => { '{daemon_name}' => 'ORIGINATING' });
    is scalar keys %{ $dbh->{links} }, 0, 'the submission service (daemon_name ORIGINATING): no link';
    # modes
    ($ctx, $bad) = feed(bl(mail => { block_link => 'header' }), rcpt => ['shop@home.test']);
    is scalar @{ $ctx->{headers} }, 1, 'header mode: the header'; is_deeply $ctx->{body}, [], 'header mode: no footer';
    ($ctx, $bad) = feed(bl(mail => { block_link => 'body' }), rcpt => ['shop@home.test']);
    is_deeply $ctx->{headers}, [], 'body mode: no header'; is scalar @{ $ctx->{body} }, 1, 'body mode: the footer';
    %{ $dbh->{links} } = ();
    ($ctx, $bad) = feed(bl(mail => { block_link => 'off' }), rcpt => ['shop@home.test']);
    is scalar keys %{ $dbh->{links} }, 0, 'off: nothing'; is_deeply $bad, [], 'off: CONTINUE';
}
# fail open: the database is down
{
    @log = (); $dbh->{fail} = 1;
    my ($ctx, $bad) = feed(bl(), rcpt => ['shop@home.test']);
    is_deeply $bad, [], 'database down: every callback still CONTINUE'; is_deeply $ctx->{headers}, [], 'nothing added';
    like $log[0], qr/^envrcpt: database is down -- the message goes through untouched$/, 'the error logged';
    $dbh->{fail} = 0;
    # a big body: the header still goes, the footer is skipped
    SKIP: { skip 'Email::MIME is not installed', 3 unless eval { require Email::MIME; 1 };
        @log = ();
        ($ctx, $bad) = feed(bl(more => { max_body => 10 }), rcpt => ['shop@home.test'], body => [ 'x' x 20 ]);
        is scalar @{ $ctx->{headers} }, 1, 'big body: the header'; is_deeply $ctx->{body}, [], 'big body: no footer'; like $log[-1], qr/footer no \(body too big\)/, 'said so'; }
    # a protected message: header only
    SKIP: { skip 'Email::MIME is not installed', 2 unless eval { require Email::MIME; 1 };
        ($ctx, $bad) = feed(bl(), rcpt => ['shop@home.test'], headers => [ [ 'Content-Type', 'multipart/signed; boundary="s"' ] ]);
        is scalar @{ $ctx->{headers} }, 1, 'signed: the header'; is_deeply $ctx->{body}, [], 'signed: body untouched'; }
    like join("\n", @{ [ eval { bl()->run('--bogus'); 1 } ? () : ($@) ] }), qr/^usage: hearth-mail-blocklink/, 'run: a bad option is a usage error';
}

# ---- the reply identity: the pieces
{
    is Hearth::Mail::BlockLink::message_id('<abc@x.test>'), 'abc@x.test', 'a Message-ID without its brackets';
    is Hearth::Mail::BlockLink::message_id(" <One\@X.test>\r\n <two\@x.test>"), 'One@X.test', 'the first of several, whitespace dropped, case kept';
    is Hearth::Mail::BlockLink::message_id('bare@x.test'), 'bare@x.test', 'a bare id (a client that wrote no brackets)';
    is Hearth::Mail::BlockLink::message_id(''), undef, 'empty: none'; is Hearth::Mail::BlockLink::message_id(undef), undef, 'undef: none';
    is Hearth::Mail::BlockLink::message_id('<' . ('x' x 1000) . '@y>'), undef, 'a 1000-character id is nobody\'s key';
    is Hearth::Mail::BlockLink::last_reference('<a@x> <b@x>' . "\r\n\t" . '<c@x>'), 'c@x', 'References: the last id is the parent'; is Hearth::Mail::BlockLink::last_reference('nothing'), undef, 'no ids: none';
    is Hearth::Mail::BlockLink::single_address('Ann Example <Ann@home.test>'), 'ann@home.test', 'one mailbox with a name, lowercased';
    is Hearth::Mail::BlockLink::single_address('"Example, Ann" <ann@home.test>'), 'ann@home.test', 'a quoted name with a comma';
    is Hearth::Mail::BlockLink::single_address("=?UTF-8?Q?Ann_=C3=85?=\r\n <ann\@home.test>"), 'ann@home.test', 'an encoded word, folded';
    is Hearth::Mail::BlockLink::single_address('ann@home.test'), 'ann@home.test', 'bare'; is Hearth::Mail::BlockLink::single_address('<ann@home.test>'), 'ann@home.test', 'bracketed';
    is Hearth::Mail::BlockLink::single_address('a@home.test, b@home.test'), undef, 'two mailboxes: not one'; is Hearth::Mail::BlockLink::single_address('Ann <a@home.test>, Bob <b@home.test>'), undef, 'two named mailboxes: not one';
    is Hearth::Mail::BlockLink::single_address('Friends: a@home.test;'), undef, 'a group: not one'; is Hearth::Mail::BlockLink::single_address('Ann'), undef, 'no address: none';
    is Hearth::Mail::BlockLink::rewrite_address('Ann Example <ann@home.test>', 'ann@home.test', 'shop@home.test'), 'Ann Example <shop@home.test>', 'the address swapped, the name kept';
    is Hearth::Mail::BlockLink::rewrite_address("=?UTF-8?Q?Ann_=C3=85?= <Ann\@Home.test>", 'ann@home.test', 'shop@home.test'), '=?UTF-8?Q?Ann_=C3=85?= <shop@home.test>', 'an encoded name byte for byte, the old address matched in any case';
    is Hearth::Mail::BlockLink::rewrite_address('ann@home.test', 'ann@home.test', 'shop@home.test'), 'shop@home.test', 'bare to bare';
    is Hearth::Mail::BlockLink::rewrite_address('"ann@home.test" <ann@home.test>', 'ann@home.test', 'shop@home.test'), 'shop@home.test', 'a name that names the own address is dropped: it would hand out what the alias hides';
    is Hearth::Mail::BlockLink::rewrite_address('Bob <bob@home.test>', 'ann@home.test', 'shop@home.test'), undef, 'another address: not rewritten';
    is Hearth::Mail::BlockLink::rewrite_address('a@home.test, ann@home.test', 'ann@home.test', 'shop@home.test'), undef, 'two mailboxes: not rewritten';
    # reply_choices: a row per account, each its own winner; the own address winning means no row
    my $R = sub ($a, $id, $k) { { address => $a, account_id => $id, kind => $k } };
    is_deeply [ Hearth::Mail::BlockLink::reply_choices([ $R->('shop@home.test', 1, 'alias'), $R->('ann@home.test', 1, 'primary'), $R->('anything@home.test', 2, 'catchall') ], { to => 'Ann <ann@home.test>, x@elsewhere.test', cc => 'shop@home.test' }) ],
        [ { account_id => 2, address => 'anything@home.test', via => 'envelope' } ], 'ann: To names her own address (no row); bob: nothing on To/Cc, his envelope address';
    is_deeply [ Hearth::Mail::BlockLink::reply_choices([ $R->('ann@home.test', 1, 'primary'), $R->('shop@home.test', 1, 'alias') ], { to => 'x@elsewhere.test', cc => 'SHOP@home.test' }) ],
        [ { account_id => 1, address => 'shop@home.test', via => 'cc' } ], 'Cc names the alias: it wins over the envelope order';
    is_deeply [ Hearth::Mail::BlockLink::reply_choices([ $R->('ann@home.test', 1, 'primary') ], {}) ], [], 'the own address alone: nothing';
    is_deeply [ Hearth::Mail::BlockLink::reply_choices([], {}) ], [], 'nobody: nothing';
    # reply_on: whenever the milter runs, unless set false
    ok Hearth::Mail::BlockLink::reply_on({ block_link => 'both' }, 'both', undef), 'on with the block link';
    ok Hearth::Mail::BlockLink::reply_on({}, 'header', undef), 'on with the header mode too';
    ok Hearth::Mail::BlockLink::reply_on({}, 'off', { url => 'x' }), 'on with the calendar links alone';
    ok !Hearth::Mail::BlockLink::reply_on({}, 'off', undef), 'off when the milter would not run';
    ok !Hearth::Mail::BlockLink::reply_on({ reply_identity => 0 }, 'both', undef), 'off when set false'; ok !Hearth::Mail::BlockLink::reply_on({ reply_identity => 'no' }, 'both', undef), '(or no)';
    ok Hearth::Mail::BlockLink::reply_on({ reply_identity => 1 }, 'both', undef), 'and on when set true';
    is bl()->settings->{reply}, 1, 'the settings carry it'; is bl(mail => { reply_identity => 'false' })->settings->{reply}, 0, 'and its switch';
}

# ---- the reply identity: recorded inbound
SKIP: {
    skip 'Email::MIME is not installed', 20 unless eval { require Email::MIME; 1 };
    my $H = sub (@more) { [ [ 'From', 'Someone <s@elsewhere.test>' ], [ 'Message-ID', '<orig-1@elsewhere.test>' ], @more, [ 'Content-Type', 'text/plain' ] ] };
    %{ $dbh->{replies} } = (); %{ $dbh->{links} } = (); @log = ();
    my ($ctx, $bad) = feed(bl(), rcpt => ['shop@home.test'], headers => $H->([ 'To', 'Shop <Shop@home.test>' ]));
    is_deeply $bad, [], 'CONTINUE throughout';
    is_deeply $dbh->{replies}, { '1|orig-1@elsewhere.test' => { address => 'shop@home.test', via => 'to' } }, 'recorded: account 1, the id without its brackets, the alias the To line names';
    like $log[-1], qr/^link added: 1 recipient \(1 alias\), header yes, footer yes with the reply line, reply identity for 1 account$/, 'the log counts it' or diag "@log";
    unlike "@log", qr/orig-1|shop\@/, 'and never names the id or the address';
    ($ctx, $bad) = feed(bl(), rcpt => ['shop@home.test'], headers => $H->([ 'To', 'Shop <Shop@home.test>' ]));
    is scalar keys %{ $dbh->{replies} }, 1, 'a second copy of the message (a retry, a second alias in the transaction): no second row';
    like $log[-1], qr/with the reply line$/, 'and nothing counted';
    # to the own address: nothing to record
    %{ $dbh->{replies} } = ();
    feed(bl(), rcpt => ['ann@home.test'], headers => $H->([ 'To', 'ann@home.test' ]));
    is_deeply $dbh->{replies}, {}, 'the own address: nothing (a reply from it changes nothing)';
    # two accounts: a row each, each its own winner -- the footer has no line (one body for both), the records are private
    feed(bl(), rcpt => [ 'ann@home.test', 'shop@home.test', 'anything@home.test' ], headers => $H->([ 'To', 'x@elsewhere.test' ], [ 'Cc', 'shop@home.test' ]));
    is_deeply $dbh->{replies}, { '1|orig-1@elsewhere.test' => { address => 'shop@home.test', via => 'cc' }, '2|orig-1@elsewhere.test' => { address => 'anything@home.test', via => 'envelope' } }, 'two accounts: ann\'s alias from Cc, bob\'s catch-all hit from the envelope';
    like $log[-1], qr/footer yes, reply identity for 2 accounts$/, 'no reply line in the footer, two records' or diag "@log";
    # header mode: no footer, the record all the same
    %{ $dbh->{replies} } = ();
    ($ctx) = feed(bl(mail => { block_link => 'header' }), rcpt => ['shop@home.test'], headers => $H->([ 'To', 'shop@home.test' ]));
    is_deeply $ctx->{body}, [], 'header mode: no footer'; is scalar keys %{ $dbh->{replies} }, 1, 'recorded all the same'; like $log[-1], qr/footer no, reply identity for 1 account$/, 'logged';
    # an opted-out account gets no footer, and still its reply identity
    %{ $dbh->{replies} } = (); $dbh->{optout}{1} = 1;
    ($ctx) = feed(bl(), rcpt => ['shop@home.test'], headers => $H->([ 'To', 'shop@home.test' ]));
    is_deeply $ctx->{headers}, [], 'opted out: no link'; is scalar keys %{ $dbh->{replies} }, 1, 'the reply identity is not the footer: recorded';
    like $log[-1], qr/^reply identity recorded for 1 account$/, 'its own log line when nothing else happened' or diag "@log";
    $dbh->{optout}{1} = 0;
    # reply_identity false: nothing recorded, and the footer makes no promise
    %{ $dbh->{replies} } = ();
    ($ctx) = feed(bl(mail => { reply_identity => 0 }), rcpt => ['shop@home.test'], headers => $H->([ 'To', 'shop@home.test' ]));
    is_deeply $dbh->{replies}, {}, 'reply_identity false: nothing recorded'; unlike $ctx->{body}[0], qr/Reply from the alias/, 'and no reply line in the footer'; like $ctx->{body}[0], qr/To block that address/, 'the block line stays';
    # no Message-ID: nothing to key on
    feed(bl(), rcpt => ['shop@home.test'], headers => [ [ 'To', 'shop@home.test' ], [ 'Content-Type', 'text/plain' ] ]);
    is_deeply $dbh->{replies}, {}, 'no Message-ID: nothing recorded';
    # the table missing (an older schema): nothing recorded, no error
    @log = (); $dbh->{reply_table} = 0;
    feed(bl(), rcpt => ['shop@home.test'], headers => $H->([ 'To', 'shop@home.test' ]));
    is_deeply $dbh->{replies}, {}, 'no table: nothing recorded'; unlike "@log", qr/error|unexpected|nothing recorded/, 'quietly'; $dbh->{reply_table} = 1;
}

# ---- the reply identity: applied on submission
{
    my $RH = sub (@h) { [ @h, [ 'Content-Type', 'text/plain' ] ] };
    my $sub = sub (%m) { feed(bl(%{ delete $m{bl} // {} }), rcpt => ['s@elsewhere.test'], sym => { '{auth_authen}' => 'ann@home.test' }, body => ['hi'], %m) };
    my $reply = sub (@h) { $RH->([ 'From', 'Ann <ann@home.test>' ], [ 'To', 's@elsewhere.test' ], [ 'In-Reply-To', '<orig-1@elsewhere.test>' ], @h) };
    %{ $dbh->{replies} } = ('1|orig-1@elsewhere.test' => { address => 'shop@home.test', via => 'to' }); %{ $dbh->{links} } = (); @log = ();
    my ($ctx, $bad) = $sub->(headers => $reply->());
    is_deeply $bad, [], 'CONTINUE throughout';
    is_deeply $ctx->{changed}, [ [ 'From', 1, 'Ann <shop@home.test>' ] ], 'From rewritten to the alias the original came to, the display name kept';
    is $ctx->{envfrom}, '<shop@home.test>', 'the envelope sender too';
    is_deeply $ctx->{headers}, [], 'no link header'; is_deeply $ctx->{body}, [], 'no footer'; is scalar keys %{ $dbh->{links} }, 0, 'no link stored';
    is_deeply \@log, [ 'reply identity: a reply by account 1 goes out from the masked address (alias) the original came to -- From and the envelope sender rewritten' ], 'one line, no addresses';
    # Reply-To and Sender naming the own address go with it; one naming someone else stays
    ($ctx) = $sub->(headers => $reply->([ 'Reply-To', 'ann@home.test' ], [ 'Sender', 'Ann <ann@home.test>' ]));
    is_deeply $ctx->{changed}, [ [ 'From', 1, 'Ann <shop@home.test>' ], [ 'Reply-To', 1, 'shop@home.test' ], [ 'Sender', 1, 'Ann <shop@home.test>' ] ], 'Reply-To and Sender swapped too (they would hand the own address out)';
    ($ctx) = $sub->(headers => $reply->([ 'Reply-To', 'Bob <bob@home.test>' ]));
    is_deeply $ctx->{changed}, [ [ 'From', 1, 'Ann <shop@home.test>' ] ], 'a Reply-To naming someone else is left alone';
    # References without In-Reply-To: the last id is the parent
    ($ctx) = $sub->(headers => $RH->([ 'From', 'ann@home.test' ], [ 'References', '<older@elsewhere.test> <orig-1@elsewhere.test>' ]));
    is_deeply $ctx->{changed}, [ [ 'From', 1, 'shop@home.test' ] ], 'References only: the last id; a bare From becomes the bare alias';
    # a name that names the own address is dropped
    ($ctx) = $sub->(headers => $RH->([ 'From', '"ann@home.test" <ann@home.test>' ], [ 'In-Reply-To', '<orig-1@elsewhere.test>' ]));
    is_deeply $ctx->{changed}, [ [ 'From', 1, 'shop@home.test' ] ], 'a display name that is the own address is dropped';
    # left alone: not a reply; a reply to a message nobody recorded; From already the alias; From another address; two mailboxes
    @log = ();
    ($ctx) = $sub->(headers => $RH->([ 'From', 'Ann <ann@home.test>' ])); is_deeply $ctx->{changed} // [], [], 'not a reply: untouched';
    ($ctx) = $sub->(headers => $RH->([ 'From', 'Ann <ann@home.test>' ], [ 'In-Reply-To', '<unknown@elsewhere.test>' ])); is_deeply $ctx->{changed} // [], [], 'In-Reply-To matching nothing: untouched'; ok !defined $ctx->{envfrom}, 'envelope untouched';
    ($ctx) = $sub->(headers => $RH->([ 'From', 'Ann <shop@home.test>' ], [ 'In-Reply-To', '<orig-1@elsewhere.test>' ])); is_deeply $ctx->{changed} // [], [], 'From already the alias (an identity): untouched';
    ($ctx) = $sub->(headers => $RH->([ 'From', 'Ann <other@home.test>' ], [ 'In-Reply-To', '<orig-1@elsewhere.test>' ])); is_deeply $ctx->{changed} // [], [], 'From some other address: untouched (Postfix judged the envelope already)';
    ($ctx) = $sub->(headers => $RH->([ 'From', 'ann@home.test, bob@home.test' ], [ 'In-Reply-To', '<orig-1@elsewhere.test>' ])); is_deeply $ctx->{changed} // [], [], 'two From mailboxes: untouched';
    is_deeply \@log, [], 'nothing logged for a reply left alone';
    # another account's record is not this account's
    ($ctx) = feed(bl(), rcpt => ['s@elsewhere.test'], sym => { '{auth_authen}' => 'bob@home.test' }, headers => $RH->([ 'From', 'Bob <bob@home.test>' ], [ 'In-Reply-To', '<orig-1@elsewhere.test>' ]));
    is_deeply $ctx->{changed} // [], [], 'bob replying to a message recorded for ann: untouched';
    # the recorded address is older than 400 days, paused meanwhile, or another account's now
    $dbh->{replies}{'1|orig-1@elsewhere.test'}{old} = 1; ($ctx) = $sub->(headers => $reply->()); is_deeply $ctx->{changed} // [], [], 'a record past its 400 days: untouched'; delete $dbh->{replies}{'1|orig-1@elsewhere.test'}{old};
    $dbh->{aliases}{'shop@home.test'}{enabled} = 0; ($ctx) = $sub->(headers => $reply->()); is_deeply $ctx->{changed} // [], [], 'the alias blocked since: untouched (it takes no mail, so nothing leaves from it)'; $dbh->{aliases}{'shop@home.test'}{enabled} = 1;
    $dbh->{aliases}{'shop@home.test'}{id} = 2; ($ctx) = $sub->(headers => $reply->()); is_deeply $ctx->{changed} // [], [], 'the alias someone else\'s now: untouched'; $dbh->{aliases}{'shop@home.test'}{id} = 1;
    # a login that is no account's own address (a disabled account's): untouched
    ($ctx) = feed(bl(), rcpt => ['s@elsewhere.test'], sym => { '{auth_authen}' => 'off@home.test' }, headers => $RH->([ 'From', 'off@home.test' ], [ 'In-Reply-To', '<orig-1@elsewhere.test>' ]));
    is_deeply $ctx->{changed} // [], [], 'a login that is no active account: untouched';
    # the switch: reply_identity false skips authenticated mail as before
    ($ctx) = $sub->(bl => { mail => { reply_identity => 0 } }, headers => $reply->()); is_deeply $ctx->{changed} // [], [], 'reply_identity false: untouched';
    # port 25 (no login): never, even for a reply that names a recorded message
    ($ctx) = feed(bl(), rcpt => ['shop@home.test'], headers => $RH->([ 'From', 'Ann <ann@home.test>' ], [ 'To', 'shop@home.test' ], [ 'In-Reply-To', '<orig-1@elsewhere.test>' ]));
    is_deeply $ctx->{changed} // [], [], 'inbound on 25: no rewrite'; ok !defined $ctx->{envfrom}, 'no envelope change';
    # the MTA refusing chgfrom: the header alone, said so
    @log = (); my $no = FakeCtx->new({ '{auth_authen}' => 'ann@home.test' }); $no->{no_chgfrom} = 1;
    ($ctx) = feed(bl(), ctx => $no, rcpt => ['s@elsewhere.test'], headers => $reply->(), body => ['hi']);
    is_deeply $ctx->{changed}, [ [ 'From', 1, 'Ann <shop@home.test>' ] ], 'From rewritten'; ok !defined $ctx->{envfrom}, 'the envelope could not be';
    like $log[-1], qr/From \(the envelope sender could not be changed\) rewritten$/, 'and the log says so';
    # the database away: untouched, logged, CONTINUE
    @log = (); $dbh->{fail} = 1;
    ($ctx, $bad) = $sub->(headers => $reply->());
    is_deeply $bad, [], 'database down: CONTINUE'; is_deeply $ctx->{changed} // [], [], 'untouched'; like $log[0], qr/^eom: database is down -- the message goes through untouched$/, 'logged';
    $dbh->{fail} = 0;
}

# ---- the store
{
    my $st = Hearth::Mail::BlockLink::Store->new(dbh => $dbh);
    ok $st->table_ok, 'table there'; $dbh->{table} = 0; ok !$st->table_ok, 'or not'; $dbh->{table} = 1;
    my $t = $st->create([ { address => 'a@b', account_id => 1, kind => 'alias' } ]);
    like $t, qr/^[0-9a-f]{64}$/, 'token'; is_deeply $st->find($t)->{recipients}, [ { address => 'a@b', account_id => 1, kind => 'alias' } ], 'found, decoded';
    is $st->find('nope'), undef, 'malformed: undef without a query'; is $st->find('0' x 64), undef, 'unknown';
    $dbh->{links}{$t}{old} = 1; is $st->find($t), undef, 'old: undef'; is $st->purge, 1, 'purged one'; is $st->purge, 0, 'then none';
    is $st->days, 90, '90 days';
    # the reply identity
    %{ $dbh->{replies} } = ();
    is $st->reply_days, 400, 'records live 400 days'; ok $st->reply_table_ok, 'the table';
    is $st->record_reply(1, 'id@x', 'Shop@home.test', 'to'), 1, 'recorded'; is $st->record_reply(1, 'id@x', 'other@home.test', 'cc'), 0, 'the same message again: the first record wins';
    is $st->reply_address(1, 'id@x'), 'shop@home.test', 'read back, lowercased'; is $st->reply_address(2, 'id@x'), undef, 'another account: nothing'; is $st->reply_address(1, undef), undef, 'no id: nothing, no query';
    ok $st->paused('paused@home.test'), 'a paused alias'; ok !$st->paused('shop@home.test'), 'an enabled one is not'; ok !$st->paused('nobody@home.test'), 'nor an unknown address';
    $dbh->{replies}{'1|id@x'}{old} = 1; is $st->reply_address(1, 'id@x'), undef, 'old: gone from a reply\'s view'; is $st->purge_replies, 1, 'purged one'; is $st->purge_replies, 0, 'then none';
}

# ---- the mail feature's side
my (@cmds, %active, %banner);
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, [@cmd];
    my $j = "@cmd";
    if ($j =~ /is-active -- (\S+)/) { return ($active{$1} ? 0 : 3, '', '') }
    if ($cmd[0] eq 'postqueue') { return (0, "Mail queue is empty\n", '') }
    if ($cmd[0] eq 'postconf') { return (1, '', '') }
    if ($cmd[0] eq 'dovecot') { return (0, "2.4.2\n", '') }
    return (0, '', '');
};
require Hearth::CLI;
sub cli ($cfg) { return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI' }
sub mail (%fcfg) { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); return Hearth::Mail->new(cli => cli($cfg), name => 'mail', config => $cfg, fcfg => { enabled => 1, mailbox_root => "$d/vhosts", fts => 0, %fcfg }, runner => $runner, connect => sub { $dbh }, migrate => sub { () }, probe => sub ($port) { $banner{$port} }) }
sub run_verb ($m, @argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; $m->{cli}{out} = $o; $m->{cli}{err} = $e; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; close $e; $m->{cli}{out} = \*STDOUT; $m->{cli}{err} = \*STDERR; return ($rc, $out, $err, $x) }
{
    spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n  identity:\n    enabled: true\n  login:\n    enabled: true\n");
    my $m = mail();
    is $m->block_link, 'off', 'off by default'; ok !$m->block_link_on, 'not on';
    is_deeply [ $m->units ], [ 'hearth-mail-usage.timer' ], 'off: no unit of its own (the usage timer is the feature\'s, not the link\'s)';
    unlike $m->postfix_settings->{smtpd_milters}, qr/8893/, 'off: no milter in postfix';
    is_deeply $m->check->{problems}, [], 'off: fine';
    my $on = mail(block_link => 'both');
    ok $on->block_link_on, 'both is on'; is_deeply [ $on->units ], [ 'hearth-mail-blocklink.service', 'hearth-mail-blocklink-purge.timer', 'hearth-mail-usage.timer' ], 'on: the milter unit and the purge timer';
    is $on->block_link_url, 'https://login.home.test', 'the link base'; is mail(block_link => 'header', block_link_url => 'https://sso.other.test/')->block_link_url, 'https://sso.other.test', 'overridden, trailing slash dropped';
    is $on->postfix_settings->{smtpd_milters}, 'inet:127.0.0.1:8891 inet:127.0.0.1:8893', 'on: after opendkim';
    is $on->postfix_settings->{non_smtpd_milters}, 'inet:127.0.0.1:8891', 'never on the sendmail path';
    is mail(block_link => 'header', dkim => 0)->postfix_settings->{smtpd_milters}, 'inet:127.0.0.1:8893', 'alone without dkim';
    # a helper milter (rspamd) comes before ours whatever the order of the features
    spew_atomic("$d/features/antispam.yml", "name: antispam\nsummary: a\nmodule: Hearth::Module::FakeSpam\n");
    spew_atomic("$d/config.d/antispam.yml", "features:\n  antispam:\n    enabled: true\n");
    { package Hearth::Module::FakeSpam; use parent 'Hearth::Module'; sub postfix_milters ($self) { return 'inet:127.0.0.1:11332' } }
    $INC{'Hearth/Module/FakeSpam.pm'} = 1;
    is mail(block_link => 'both')->postfix_settings->{smtpd_milters}, 'inet:127.0.0.1:8891 inet:127.0.0.1:11332 inet:127.0.0.1:8893', 'opendkim, rspamd, then the block link: verification sees the untouched body';
    is mail(block_link => 'both')->submission_milters, 'inet:127.0.0.1:8893,inet:127.0.0.1:8891,inet:127.0.0.1:11332', 'submission: the block link FIRST (the reply identity rewrites From), then opendkim signs it, then rspamd';
    unlink "$d/features/antispam.yml", "$d/config.d/antispam.yml";
    # the reply identity: on whenever the milter runs, unless set false; the submission service then has its own milter order
    ok !$m->reply_identity, 'off with the milter off'; ok $on->reply_identity, 'on with the block link'; ok mail(block_link => 'header')->reply_identity, 'in header mode too';
    ok mail(calendar_links => 1)->reply_identity, 'and with the calendar links alone'; ok !mail(block_link => 'both', reply_identity => 0)->reply_identity, 'off when set false';
    is $m->submission_milters, undef, 'off: the submission service takes main.cf\'s milters';
    is $on->submission_milters, 'inet:127.0.0.1:8893,inet:127.0.0.1:8891', 'on: the block link before opendkim';
    is mail(block_link => 'both', dkim => 0)->submission_milters, 'inet:127.0.0.1:8893', 'without dkim: alone';
    is +{ $on->master_services }->{'submission/inet'}[1]{smtpd_milters}, 'inet:127.0.0.1:8893,inet:127.0.0.1:8891', 'the submission service carries it';
    ok !exists +{ $m->master_services }->{'submission/inet'}[1]{smtpd_milters}, 'off: no milter parameter on the service';
    ok !exists +{ Hearth::Mail::submission_params() }->{smtpd_milters}, 'the bare parameters have none';
    is $on->postfix_settings->{smtpd_milters}, 'inet:127.0.0.1:8891 inet:127.0.0.1:8893', 'inbound order unchanged: the block link last';
    like join("\n", @{ mail(reply_identity => 1)->check->{notes} }), qr/reply_identity is set but the milter does not run here/, 'set on with the milter off: a note';
    is_deeply [ grep { /reply_identity/ } @{ $on->check->{notes} } ], [], 'on with the milter: no note';
    # config checks
    like join("\n", @{ mail(block_link => 'maybe')->check->{problems} }), qr/block_link must be off, header, body or both \(got 'maybe'\)/, 'bad mode';
    like join("\n", @{ mail(block_link => 'both', block_link_url => 'login.home.test')->check->{problems} }), qr/block_link_url must be an http\(s\) URL/, 'bad url';
    is_deeply mail(block_link => 'both', block_link_url => 'https://sso.other.test:8443/x')->check->{problems}, [], 'a url with a port and a path is fine';
    is_deeply [ grep { /block_link/ } @{ mail(block_link => 'both')->check->{notes} } ], [], 'login enabled here: no note';
    spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n  identity:\n    enabled: true\n");
    like join("\n", @{ mail(block_link => 'both')->check->{notes} }), qr/block_link points at https:\/\/login\.home\.test but the login feature is not enabled here: set block_link_url/, 'login elsewhere and no url: a note';
    is_deeply [ grep { /block_link/ } @{ mail(block_link => 'both', block_link_url => 'https://login.other.test')->check->{notes} } ], [], 'with the url set: no note';
    # liveness: the milter runs but does not answer
    %active = ('hearth-mail-blocklink.service' => 1); %banner = ();
    like join("\n", @{ mail(block_link => 'both')->check->{problems} }), qr/the block-link milter is running but does not answer on 127\.0\.0\.1:8893/, 'running, silent: a problem for doctor';
    $banner{8893} = '';
    is_deeply mail(block_link => 'both')->check->{problems}, [], 'answering: none';
    %active = (); delete $banner{8893};
    is_deeply mail(block_link => 'both')->check->{problems}, [], 'not running: left to the unit check';
    # status
    %banner = (25 => '220 x', 143 => '* OK', 8893 => '');
    my ($rc, $out) = run_verb(mail(block_link => 'both'), 'status');
    like $out, qr/^  block link:     both \(milter on 127\.0\.0\.1:8893 answering\), links at https:\/\/login\.home\.test\/block\/\.\.\.$/m, 'status shows the mode and the milter' or diag $out; is $rc, 0, 'ok';
    delete $banner{8893};
    ($rc, $out) = run_verb(mail(block_link => 'header'), 'status'); like $out, qr/block link:     header \(milter on 127\.0\.0\.1:8893 NOT answering\)/, 'and when it is silent'; is $rc, 1, 'exit 1 then';
    ($rc, $out) = run_verb(mail(), 'status'); like $out, qr/^  block link:     off$/m, 'off';
    like $out, qr/^  reply identity: off \(the milter does not run\)$/m, 'status: the reply identity off with the milter';
    ($rc, $out) = run_verb(mail(block_link => 'both'), 'status'); like $out, qr/^  reply identity: on \(a reply to mail that came to a masked address goes out from it; the milter first on submission\)$/m, 'status: on';
    ($rc, $out) = run_verb(mail(block_link => 'both', reply_identity => 0), 'status'); like $out, qr/^  reply identity: off \(reply_identity: false\)$/m, 'status: switched off';
    $_->{cli}{opt}{json} = 1 for my $jm = mail(block_link => 'both'); ($rc, $out) = run_verb($jm, 'status'); like $out, qr/"block_link" : "both"/, 'json: the mode'; like $out, qr/"block_link_milter" : false/, 'json: the milter'; like $out, qr/"reply_identity" : true/, 'json: the reply identity';
    # the purge verb
    %{ $dbh->{links} } = (); $dbh->{links}{ 'a' x 64 } = { recipients => '[]', old => 1 }; $dbh->{links}{ 'b' x 64 } = { recipients => '[]' };
    %{ $dbh->{replies} } = ('1|a@x' => { address => 'a@home.test', via => 'to', old => 1 }, '1|b@x' => { address => 'b@home.test', via => 'to' });
    ($rc, $out) = run_verb(mail(), 'blocklink', 'purge'); is $out, "mail: dropped 1 block link older than 90 days\nmail: dropped 1 reply-identity record older than 400 days\n", 'purge drops old links and old reply records' or diag $out; is scalar keys %{ $dbh->{links} }, 1, 'the fresh one stays'; is scalar keys %{ $dbh->{replies} }, 1, 'the fresh record too';
    $dbh->{reply_table} = 0; ($rc, $out) = run_verb(mail(), 'blocklink', 'purge'); is $out, "mail: dropped 0 block links older than 90 days\n", 'without the reply table: the links alone'; $dbh->{reply_table} = 1;
    $dbh->{table} = 0; ($rc, $out) = run_verb(mail(), 'blocklink', 'purge'); like $out, qr/no block links table yet/, 'without the table: says so'; $dbh->{table} = 1;
    my $dry = mail(); $dry->{cli}{opt}{'dry-run'} = 1; ($rc, $out) = run_verb($dry, 'blocklink', 'purge'); like $out, qr/would drop block links older than 90 days and reply-identity records older than 400/, 'dry run';
    my ($x_rc, $x_out, $x_err, $x) = run_verb(mail(), 'blocklink'); like $x, qr/^usage: hearth mail blocklink purge/, 'usage';
    # reconcile: off with the units running -> stopped; on from an older hearthd -> restarted
    %active = ('hearth-mail-blocklink.service' => 1, 'hearth-mail-blocklink-purge.timer' => 1); @cmds = ();
    is_deeply [ mail()->reconcile ], [ 'stopped hearth-mail-blocklink.service (block_link is off)', 'stopped hearth-mail-blocklink-purge.timer (block_link is off)' ], 'off: the units are stopped';
    like join("\n", map { "@$_" } @cmds), qr/systemctl --no-ask-password disable --now -- hearth-mail-blocklink\.service/, 'with disable --now';
    @cmds = (); spew_atomic("$d/run/version", "0.0.1\n");
    is_deeply [ mail(block_link => 'both')->reconcile ], [ "restarted hearth-mail-blocklink.service (ran 0.0.1, now $Hearth::VERSION)" ], 'an older daemon is restarted';
    spew_atomic("$d/run/version", "$Hearth::VERSION\n"); is_deeply [ mail(block_link => 'both')->reconcile ], [], 'the current one is left alone';
    %active = (); is_deeply [ mail(block_link => 'both')->reconcile ], [], 'not running: nothing (the apply step starts it)';
    # prepare: the service user
    @cmds = (); my @ch = mail(block_link => 'both')->_prepare_blocklink_user;
    like "@ch", qr/created user hearth-mail/, 'the user' unless getpwnam('hearth-mail');
    like join("\n", map { "@$_" } @cmds), qr/useradd --system --gid hearth --home-dir \/nonexistent --no-create-home --shell \/usr\/sbin\/nologin --comment Hearth mail block-link milter hearth-mail/, 'useradd as the daemons do' unless getpwnam('hearth-mail');
    is((stat "$d/secrets")[2] & 07777, 0750, 'secrets dir opened to the group') if getgrnam('hearth');
    is_deeply [ grep { /the mail schema/ } map { $_->{what} } mail()->data ], [ 'the mail schema (quotas, what the mailboxes hold, block links) and the mail role' ], 'data names the links';
    # what Postfix asks: an account's own address maps to itself (the catch-all does not take it), a paused alias is refused at RCPT
    like mail()->alias_query, qr/UNION SELECT email FROM identity\.accounts WHERE lower\(email\) = lower\('%s'\) AND status = 'active' UNION SELECT email FROM identity\.accounts WHERE status = 'active' AND replace\(lower\(email\), '\@', '\.'\) = substr\(lower\('%s'\), 2\)/, 'an account address maps to itself (the catch-all does not take it), then the own-domain rule';
    like Hearth::Mail::blocked_query(), qr/^SELECT 'REJECT 5\.1\.1 This address is not accepting mail' FROM identity\.aliases WHERE lower\(address\) = lower\('%s'\) AND NOT enabled$/, 'a paused alias: REJECT from check_recipient_access, catch-all or not';
    like mail()->postfix_settings->{smtpd_recipient_restrictions}, qr{^check_recipient_access proxy:pgsql:\Q$d\E/postfix/hearth-blocked\.cf, permit_mynetworks}, 'checked before the permits';
}

# ---- the login service's page
SKIP: {
    skip 'Mojolicious is not installed (apt install libmojolicious-perl)', 130 unless eval { require Test::Mojo; 1 };
    $ENV{MOJO_REVERSE_PROXY} = 1;
    require Hearth::Login::App;
    require Hearth::Identity::Password;
    {
        package FakeStore;
        sub new { my $h = Hearth::Identity::Password::hash('open sesame');
                  bless { accounts => { 1 => { account_id => 1, email => 'ann@home.test', display_name => 'Ann', status => 'active', roles => 'user', hash => $h },
                                        2 => { account_id => 2, email => 'bob@home.test', display_name => 'Bob', status => 'active', roles => 'user', hash => $h } },
                          aliases => { 'shop@home.test' => { alias_id => 1, address => 'shop@home.test', account_id => 1, enabled => 1 }, 'old@home.test' => { alias_id => 2, address => 'old@home.test', account_id => 1, enabled => 0 },
                                       'bobs@home.test' => { alias_id => 3, address => 'bobs@home.test', account_id => 2, enabled => 1 }, '@home.test' => { alias_id => 4, address => '@home.test', account_id => 1, enabled => 1 } },
                          sessions => {}, audit => [] }, shift }
        sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a }
        sub password_hash ($self, $id) { return $self->{accounts}{$id}{hash} }
        sub recent_failures ($self, @) { 0 }
        sub login_failed ($self, @) { 1 }
        sub create_session ($self, %s) { $self->{sessions}{ $s{session_id} } = { %s, expires_at => '2027-01-01 00:00:00+00' }; 1 }
        sub session ($self, $id) { my $s = $self->{sessions}{$id} or return undef; my $a = $self->{accounts}{ $s->{account_id} }; return { %$s, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, roles => $a->{roles} } }
        sub touch_session ($self, $id) { 1 }
        sub count_sessions ($self) { return scalar keys %{ $self->{sessions} } }
        sub find_alias ($self, $address) { my $a = $self->{aliases}{ lc $address } or return undef; return { %$a, email => $self->{accounts}{ $a->{account_id} }{email} } }
        sub aliases_of ($self, $id) { return map { { %$_ } } grep { $_->{account_id} == $id } values %{ $self->{aliases} } }
        sub sessions_of ($self, $id) { () }
        # the ownership rule and the block, as Hearth::Identity::Store spells them (t/42 runs the real ones against the schema)
        sub address_kind ($self, $id, $address, $domains = undef) {
            my $addr = lc $address; my ($domain) = $addr =~ /@(.+)$/ or return undef;
            my $me = $self->{accounts}{$id} or return undef;
            return { kind => 'primary' } if lc($me->{email}) eq $addr;
            return undef if $self->find($addr);
            if (my $a = $self->find_alias($addr)) { return $a->{account_id} == $id ? { kind => 'alias', alias => $a } : undef }
            if (my $c = $self->find_alias("\@$domain")) { return $c->{account_id} == $id ? { kind => 'catchall', alias => $c } : undef if $c->{enabled} // 1 }
            my ($mine) = lc($me->{email}) =~ /@(.+)$/;
            return { kind => 'domain' } if $domain eq Hearth::Util::own_domain($me->{email}) && (!$domains || grep { $_ eq $mine } @$domains);
            return undef;
        }
        sub block_alias ($self, $id, $address, %o) {
            my $addr = lc $address; my $k = $self->address_kind($id, $addr, $o{domains});
            die "$addr is an account's own address\n" if $k && $k->{kind} eq 'primary'; die "$addr is not one of your addresses\n" unless $k;
            my $how;
            if ($k->{kind} eq 'alias') { $self->{aliases}{$addr}{enabled} = 0; $how = 'paused' } else { $self->{aliases}{$addr} = { alias_id => 99, address => $addr, account_id => $id, enabled => 0 }; $how = 'added' }
            @{ $self->{aliases}{$addr} }{qw(blocked_at blocked_via blocked_link)} = ('2026-12-10 09:30:00+00', $o{via} // 'block_link', (($o{via} // 'block_link') eq 'block_link' ? $o{link} : undef));
            push @{ $self->{audit} }, "alias.blocked:$addr:$how:" . ($o{via} // '?') . ($k->{kind} ne 'alias' ? ":$k->{kind}" : '') . (defined $o{link} ? ':' . substr($o{link}, 0, 4) : '');
            return $how;
        }
        sub unblock_alias ($self, $id, $address, %o) { my $a = $self->{aliases}{ lc $address }; return 0 unless $a && $a->{account_id} == $id && !($a->{enabled} // 1); $a->{enabled} = 1; delete @$a{qw(blocked_at blocked_via blocked_link)}; push @{ $self->{audit} }, 'alias.unblocked:' . lc($address) . ':' . ($o{via} // '?'); 1 }
    }
    {
        package FakeLinks;
        sub new { bless { links => {}, looked => [], optout => {}, table => 1 }, shift }
        sub find ($self, $t) { push @{ $self->{looked} }, $t; return $self->{links}{$t} }
        sub table_ok ($self) { $self->{table} }
        # the masked addresses mail came to, from the links (the real one is SQL over mail.block_links; t/42 runs it)
        sub seen ($self, $id, $limit = 200) { my %s; for my $l (values %{ $self->{links} }) { for my $r (@{ $l->{recipients} }) { next unless $r->{account_id} == $id && $r->{kind} ne 'primary'; my $e = $s{ $r->{address} } //= { address => $r->{address}, kind => $r->{kind}, last_seen => '2026-12-09 10:00:00+00', messages => 0 }; $e->{messages}++ } } return sort { $a->{address} cmp $b->{address} } values %s }
        sub optout_table_ok ($self) { $self->{table} }
        sub opted_out ($self, $id) { $self->{optout}{$id} ? 1 : 0 }
        sub set_optout ($self, $id, $out) { if ($out) { $self->{optout}{$id} = 1 } else { delete $self->{optout}{$id} } 1 }
    }
    my $store = FakeStore->new;
    my $links = FakeLinks->new;
    my $T = 'c' x 64;
    $links->{links}{$T} = { token => $T, recipients => [ { address => 'shop@home.test', account_id => 1, kind => 'alias' }, { address => 'old@home.test', account_id => 1, kind => 'alias' },
                                                         { address => 'ann@home.test', account_id => 1, kind => 'primary' }, { address => 'random@home.test', account_id => 1, kind => 'catchall' },
                                                         { address => 'thing@ann.home.test', account_id => 1, kind => 'domain' },
                                                         { address => 'bobs@home.test', account_id => 2, kind => 'alias' } ], created_at => 'now' };
    my $t = Test::Mojo->new('Hearth::Login::App');
    $t->app->hearth({ base_domain => 'home.test', features => { login => {} } });
    $t->app->store($store); $t->app->blocklinks($links);
    $t->ua->max_redirects(0);
    # a stranger: sent to sign in, and the link is never looked up
    $t->get_ok("/block/$T")->status_is(302)->header_is(Location => "/login?next=%2Fblock%2F$T");
    is_deeply $links->{looked}, [], 'GET signed out: the token was not looked up';
    $t->post_ok("/block/$T" => { Origin => 'http://login.home.test' } => form => { address => 'shop@home.test' })->status_is(302, 'POST signed out: to the login too');
    is_deeply $links->{looked}, [], 'and no lookup either'; is $store->{aliases}{'shop@home.test'}{enabled}, 1, 'nothing blocked';
    # signed in as ann
    $t->post_ok('/login' => form => { email => 'ann@home.test', password => 'open sesame', next => "/block/$T" })->status_is(302)->header_is(Location => "/block/$T");
    $t->get_ok('/block/nope')->status_is(404)->text_like('h1' => qr/not valid any more/); is_deeply $links->{looked}, [], 'a malformed token is not even looked up';
    $t->get_ok('/block/' . ('0' x 64))->status_is(404)->text_like('h1' => qr/not valid any more/); is_deeply $links->{looked}, [ '0' x 64 ], 'an unknown one was';
    # the page: "Manage blocked addresses" -- the message's addresses of hers that are not blocked yet, ticked; her own address
    # named as unblockable; her paused alias not offered (it is in the block list below); nothing of bob's; her whole block list
    $t->get_ok("/block/$T")->status_is(200)->text_like('h1' => qr/^Manage blocked addresses/)
      ->element_exists('form#offer[action="/block/' . $T . '"] input[type=checkbox][name=address][value="shop@home.test"][checked]', 'her alias: ticked')
      ->element_exists('form#offer input[type=checkbox][name=address][value="random@home.test"][checked]', 'the catch-all hit: ticked')
      ->content_like(qr/random\@home\.test<\/strong> \(it reaches you through your catch-all\)/, 'said to be the catch-all\'s')
      ->element_exists('form#offer input[type=checkbox][name=address][value="thing@ann.home.test"]', 'an address at her own domain: offered')
      ->content_like(qr/thing\@ann\.home\.test<\/strong> \(an address at your own domain\)/, 'said to be at her own domain')
      ->text_like('form#offer p' => qr/This message was sent to the addresses below\. Untick any you do NOT want to block/)
      ->text_is('form#offer button[type=submit]' => 'Add to block list')
      ->element_exists_not('form#offer input[value="old@home.test"]', 'her paused alias is not offered')
      ->element_exists('#blocklist form#blocked-rows[action="/block/' . $T . '/unblock"] .item[data-a="old@home.test"] button[name=address][value="old@home.test"]', 'it sits in her block list below, with Unblock')
      ->text_like('#blocklist .panel__title small' => qr/^\(1\)$/, 'one blocked address')
      ->element_exists('input[type=search][data-filter="#blocked-rows"]', 'a filter box over the list')
      ->element_exists_not('form#offer input[value="ann@home.test"]', 'her own address is not offered')
      ->content_like(qr/<strong>ann\@home\.test<\/strong>, your account's main address\. It cannot be blocked/, 'and named as unblockable')
      ->content_unlike(qr/bobs\@home\.test/, 'bob\'s alias on the same link is not shown to ann')
      ->element_exists('a.btn[href="/account"]', 'Manage account')
      ->header_is('Cache-Control' => 'no-store');
    # POST guards: origin, then whose the addresses are
    $t->post_ok("/block/$T" => { Origin => 'https://evil.example' } => form => { address => 'shop@home.test' })->status_is(403);
    is $store->{aliases}{'shop@home.test'}{enabled}, 1, 'foreign origin: nothing blocked';
    $t->post_ok("/block/$T" => { Origin => 'http://login.home.test' } => form => { address => 'bobs@home.test' })->status_is(403)->text_like('.error' => qr/Not one of your addresses on this link: bobs\@home\.test/)->text_like('h1' => qr/Manage blocked addresses/, 'the page again, with the error');
    is $store->{aliases}{'bobs@home.test'}{enabled}, 1, 'bob\'s alias untouched';
    $t->post_ok("/block/$T" => { Origin => 'http://login.home.test' } => form => { address => 'ann@home.test' })->status_is(403, 'the primary address cannot be chosen');
    $t->post_ok("/block/$T" => { Origin => 'http://login.home.test' } => form => {})->status_is(400)->text_like('.error' => qr/Tick at least one address/);
    $t->post_ok('/block/' . ('0' x 64) => { Origin => 'http://login.home.test' } => form => { address => 'shop@home.test' })->status_is(404);
    # the real thing: her alias paused, the catch-all address gets its own paused alias; back to the page (a redirect), where
    # the addresses sit in the block list, each saying it was blocked from this message's link
    $t->post_ok("/block/$T" => { Origin => 'http://login.home.test' } => form => { address => [ 'shop@home.test', 'random@home.test', 'thing@ann.home.test' ] })->status_is(302)->header_is(Location => "/block/$T");
    is $store->{aliases}{'shop@home.test'}{enabled}, 0, 'the alias is paused';
    is_deeply $store->{aliases}{'random@home.test'}, { alias_id => 99, address => 'random@home.test', account_id => 1, enabled => 0, blocked_at => '2026-12-10 09:30:00+00', blocked_via => 'block_link', blocked_link => $T }, 'the catch-all address is now an exact alias, paused, remembering the link';
    is $store->{aliases}{'thing@ann.home.test'}{enabled}, 0, 'the own-domain address too: the paused row is the block (Postfix refuses it at RCPT from now on)';
    is_deeply $store->{audit}, [ 'alias.blocked:shop@home.test:paused:block_link:cccc', 'alias.blocked:random@home.test:added:block_link:catchall:cccc', 'alias.blocked:thing@ann.home.test:added:block_link:domain:cccc' ], 'audited as alias.blocked, via the link, with the kind and the link';
    $t->get_ok("/block/$T")->status_is(200)->text_like('.notice' => qr/^Blocked: shop\@home\.test, random\@home\.test, thing\@ann\.home\.test\. Mail to them is refused from now on\.$/, 'the notice on the page')
      ->element_exists_not('form#offer', 'nothing left to offer')->text_like('#all-blocked span' => qr/Everything this message was sent to is already on your block list/)
      ->text_like('#blocklist .panel__title small' => qr/^\(4\)$/, 'four blocked')
      ->text_like('#blocked-rows .item[data-a="shop@home.test"] small' => qr/^blocked 2026-12-10 09:30 from this message's link .{1,3} last mail 2026-12-09$/, 'the second click: the address in the list, blocked from this link, when mail last came')
      ->text_like('#blocked-rows .item[data-a="old@home.test"] small' => qr/^blocked: mail to it is refused/, 'a row that does not say where from says the plain thing')
      ->element_exists('#blocked-rows .item[data-a="shop@home.test"] button[value="shop@home.test"]', 'with Unblock');
    # a block from another link, or from the page, is said so; the newest block first, the ones that do not say when last
    $store->{aliases}{'old@home.test'}{blocked_at} = '2026-12-01 08:00:00+00'; $store->{aliases}{'old@home.test'}{blocked_via} = 'block_link'; $store->{aliases}{'old@home.test'}{blocked_link} = 'e' x 64;
    $store->{aliases}{'random@home.test'}{blocked_at} = '2026-12-05 09:30:00+00'; $store->{aliases}{'random@home.test'}{blocked_via} = 'page'; delete $store->{aliases}{'random@home.test'}{blocked_link};
    $t->get_ok("/block/$T")->text_like('#blocked-rows .item[data-a="old@home.test"] small' => qr/^blocked 2026-12-01 08:00 from a message's link/)->text_like('#blocked-rows .item[data-a="random@home.test"] small' => qr/^blocked 2026-12-05 09:30 on the account page/)
      ->content_like(qr/data-a="shop\@home\.test".*data-a="thing\@ann\.home\.test".*data-a="random\@home\.test".*data-a="old\@home\.test"/s, 'newest block first');
    # unblock from the page: the row is resumed and the address offered again above
    $t->post_ok("/block/$T/unblock" => { Origin => 'http://login.home.test' } => form => { address => 'shop@home.test' })->status_is(302)->header_is(Location => "/block/$T");
    is $store->{aliases}{'shop@home.test'}{enabled}, 1, 'unblocked'; is $store->{audit}[-1], 'alias.unblocked:shop@home.test:block_link', 'audited via the link';
    $t->get_ok("/block/$T")->status_is(200)->text_like('.notice' => qr/shop\@home\.test is unblocked: mail to it reaches you again/)->element_exists('form#offer input[type=checkbox][value="shop@home.test"][checked]', 'offered again')
      ->text_like('#blocklist .panel__title small' => qr/^\(3\)$/)->element_exists_not('#blocked-rows .item[data-a="shop@home.test"]', 'and out of the list');
    $t->post_ok("/block/$T/unblock" => { Origin => 'http://login.home.test' } => form => { address => 'bobs@home.test' })->status_is(400)->text_like('.error' => qr/bobs\@home\.test is not a blocked address of yours/);
    $t->post_ok("/block/$T/unblock" => form => { address => 'thing@ann.home.test' })->status_is(403, 'no origin: refused'); is $store->{aliases}{'thing@ann.home.test'}{enabled}, 0, 'and nothing changed';
    $t->post_ok("/block/$T" => { Origin => 'http://login.home.test' } => form => { address => 'shop@home.test' })->status_is(302, 'blocked again from the link');
    # a link that is nobody's business of hers: the page says so, offers nothing, shows no list
    my $T2 = 'd' x 64;
    $links->{links}{$T2} = { token => $T2, recipients => [ { address => 'bobs@home.test', account_id => 2, kind => 'alias' } ] };
    $t->get_ok("/block/$T2")->status_is(200)->content_like(qr/This link is for another account: the message was not sent to any address of <strong>ann\@home\.test/, 'another account\'s link: nothing shown, nothing offered')
      ->element_exists_not('form#offer')->element_exists_not('#blocklist', 'her block list is not shown on another account\'s link')->element_exists('a.btn[href="/account"]');
    $t->post_ok("/block/$T2" => { Origin => 'http://login.home.test' } => form => { address => 'bobs@home.test' })->status_is(403);
    $t->post_ok("/block/$T2/unblock" => { Origin => 'http://login.home.test' } => form => { address => 'bobs@home.test' })->status_is(400);
    # the account page: the blocked ones in their own block (newest first, where each came from), the own domain explained, the delivering ones in theirs
    $t->get_ok('/account')->status_is(200)->content_like(qr/Every address at <strong>\@ann\.home\.test<\/strong> is yours/, 'her own domain')
      ->text_like('details#blocked summary h2 small' => qr/^\(4\)$/, 'four blocked (shop, random, thing, old)')
      ->text_like('details#blocked #blocked-rows .item[data-a="thing@ann.home.test"] small' => qr/^blocked 2026-12-10 09:30 from a message's link .{1,3} last mail 2026-12-09$/, 'the blocked own-domain address: from a link (which one is not this page\'s business), when mail last came')
      ->content_like(qr/<form method="post" action="\/account\/unblock" class="rows" id="blocked-rows">/, 'the shared list, unblocking on the account page')
      ->content_unlike(qr/bobs\@home\.test/, 'nothing of bob\'s')->element_exists('#blocked-rows button[value="thing@ann.home.test"]', 'with an Unblock button')
      ->element_exists_not('details#addresses .item[data-a="shop@home.test"]', 'a blocked address is not among the delivering ones');
    $t->post_ok('/account/unblock' => { Origin => 'http://login.home.test' } => form => { address => 'thing@ann.home.test' })->status_is(302);
    is $store->{aliases}{'thing@ann.home.test'}{enabled}, 1, 'unblocked from the page';
    $t->get_ok('/account')->content_like(qr/<div class="item on" data-a="thing\@ann\.home\.test"><div class="who"><span class="addr">thing\@ann\.home\.test<\/span><small>at your own domain .{1,3} last mail 2026-12-09<\/small>/, 'listed as delivering again, at her own domain')
      ->text_like('details#blocked summary h2 small' => qr/^\(3\)$/);
    # the footer (block link + reply line) can be turned off for one account
    $t->get_ok('/account')->status_is(200)->content_like(qr/The footer link in your mail/)->content_like(qr/Stop adding the footer to my mail/, 'on by default')->content_like(qr/Reply from the alias/, 'the reply line is explained with it');
    $t->post_ok('/account/blocklink' => { Origin => 'http://login.home.test' } => form => { on => 0 })->status_is(302);
    ok $links->{optout}{1}, 'opted out';
    $t->get_ok('/account')->content_like(qr/Your incoming mail carries no footer -- no block link, no reply line/)->content_like(qr/Add the footer to my mail again/, 'the page says so');
    $t->post_ok('/account/blocklink' => { Origin => 'http://login.home.test' } => form => { on => 1 })->status_is(302);
    ok !$links->{optout}{1}, 'back on';
    $links->{table} = 0;
    $t->get_ok('/account')->content_unlike(qr/The footer link in your mail/, 'no table (mail never enabled in the suite): no section');
    $t->post_ok('/account/blocklink' => { Origin => 'http://login.home.test' } => form => { on => 0 })->status_is(400)->content_like(qr/not set up in this suite/);
    $links->{table} = 1;
}

done_testing;
