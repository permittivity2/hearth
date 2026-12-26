# The mailer: where the suite's mail goes out (the mail feature here, else the mail host;
# features.login.smtp overrides), the message, a transport that fails.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Mailer;

my $m = Hearth::Mailer->for_suite({ base_domain => 'home.test', features => { mail => { enabled => 1 } } });
is $m->where, '127.0.0.1:25', 'the mail feature here: the local postfix'; is $m->from, 'noreply@home.test', 'from noreply at base_domain';
is Hearth::Mailer->for_suite({ base_domain => 'home.test', features => {} })->where, 'mail.home.test:25', 'no mail here: the mail host';
is Hearth::Mailer->for_suite({ base_domain => 'home.test', features => { mail => { enabled => 0, hostname => 'mx.home.test' } } })->where, 'mx.home.test:25', 'the mail feature\'s hostname when set';
my $o = Hearth::Mailer->for_suite({ base_domain => 'home.test', features => { login => { smtp => 'relay.home.test:2525', mail_from => 'hearth@home.test' }, mail => { enabled => 1 } } });
is $o->where, 'relay.home.test:2525', 'features.login.smtp wins'; is $o->from, 'hearth@home.test', 'mail_from wins';
is Hearth::Mailer->for_suite({ base_domain => 'home.test', features => { login => { smtp => 'relay.home.test' } } })->where, 'relay.home.test:25', 'a host alone means port 25';

my @sent;
my $t = Hearth::Mailer->new(from => 'noreply@home.test', transport => sub ($from, $to, $msg) { push @sent, [ $from, $to, $msg ]; 1 });
ok $t->send(to => 'ann@home.test', subject => 'Hello', body => "line one\nline two\n", now => 1_796_600_000), 'sent';
is $sent[0][0], 'noreply@home.test', 'envelope from'; is $sent[0][1], 'ann@home.test', 'envelope to';
my $msg = $sent[0][2];
like $msg, qr/^From: noreply\@home\.test\r\nTo: ann\@home\.test\r\nSubject: Hello\r\nDate: \w{3}, \d\d \w{3} 2026 \d\d:\d\d:\d\d [+-]\d{4}\r\nMessage-ID: <1796600000\.\d+\.[a-z0-9]{12}\@home\.test>\r\nMIME-Version: 1\.0\r\nContent-Type: text\/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\nAuto-Submitted: auto-generated\r\n\r\nline one\r\nline two\r\n$/, 'the message: headers, CRLF, the body';
like exception(sub { $t->send(to => 'not an address', subject => 'x', body => 'y') }), qr/is not an address/, 'a bad recipient is refused before anything is sent';
# an attachment (the welcome mail's QR): multipart/mixed, the text first, the file base64 with its disposition and Content-ID
ok $t->send(to => 'ann@home.test', subject => 'With a picture', body => "see the file\n", now => 1_796_600_000, attachments => [ { name => 'hearth connect.png', type => 'image/png', data => "\x89PNG\r\n\x1a\n" . ('x' x 100), cid => 'hearth-connect@home.test', inline => 1 }, { name => 'notes.txt', type => 'text/plain', data => 'hello' } ]), 'sent with attachments';
$msg = $sent[1][2];
like $msg, qr/^MIME-Version: 1\.0\r\nContent-Type: multipart\/mixed; boundary="(=_hearth_[a-z0-9]{24})"\r\nAuto-Submitted: auto-generated\r\n\r\nThis is a multi-part message in MIME format\.\r\n--\1\r\nContent-Type: text\/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nsee the file\r\n\r\n--\1\r\n/m, 'multipart/mixed, the text part first' or diag $msg;
like $msg, qr/^Content-Type: image\/png; name="hearth_connect\.png"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: inline; filename="hearth_connect\.png"\r\nContent-ID: <hearth-connect\@home\.test>\r\n\r\niVBORw0KGgp4eHh4/m, 'the PNG inline, named (spaces made safe), with its Content-ID, base64' or diag $msg;
like $msg, qr/^Content-Type: text\/plain; name="notes\.txt"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename="notes\.txt"\r\n\r\naGVsbG8=\r\n--=_hearth_[a-z0-9]{24}--\r\n$/m, 'a plain attachment without a Content-ID, then the closing boundary' or diag $msg;
unlike $msg, qr/^Content-Type: text\/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\nAuto-Submitted/m, 'the top-level headers are the multipart ones';
like $t->message(to => 'a@home.test', subject => 's', body => 'b', attachments => []), qr/^MIME-Version: 1\.0\r\nContent-Type: text\/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\nAuto-Submitted: auto-generated\r\n\r\nb$/m, 'an empty list: the plain message as before';
my $f = Hearth::Mailer->new(transport => sub { die "connection refused\n" });
like exception(sub { $f->send(to => 'ann@home.test', subject => 'x', body => 'y') }), qr/connection refused/, 'a transport failure comes back as the error';

sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }
done_testing;
