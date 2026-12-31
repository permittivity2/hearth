# The mail side of the server hardening of the review of 2026-12-31 (S8, L22), without Dovecot: the request kind
# mail.kick-account (served where the mail vip is held: `doveadm kick <user>` -- no -f, which means another thing on each
# of 2.3 and 2.4 -- then `doveadm auth cache flush <user>`; nobody connected is no failure; a wildcard address refused), and
# the doctor's problem when Dovecot's passdb does not carry the lock's or the app passwords' clauses.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use File::Temp qw(tempdir);
use Hearth::Util qw(spew_atomic);
use Hearth::Mail;

my @argv;
my %answer;      # 'kick' | 'flush' => [rc, out, err]
my $runner = sub (@a) { push @argv, "@a"; my $k = $a[1] eq 'kick' ? 'kick' : 'flush'; return @{ $answer{$k} // [0, '', ''] } };
my $d = tempdir(CLEANUP => 1);
my $mail = bless { runner => $runner, fcfg => { mailbox_root => "$d/vhosts" }, dovecot_dir => $d }, 'Hearth::Mail';

# ---- S8: mail.kick-account -----------------------------------------------------------------------------------------------------
my %rq = $mail->admin_requests;
is $rq{'mail.kick-account'}{code}, 'request_kick_account', 'the kind and its method';
is $rq{'mail.kick-account'}{serves}, 'vip_held', 'served where the mail vip is held (a pool of one always holds it)';
%answer = (kick => [0, "1 connections kicked\n", '']);
my @l = $mail->request_kick_account({ email => 'Ann@Example.com', account_id => 7, reason => 'lock' });
is_deeply \@argv, ['doveadm kick ann@example.com', 'doveadm auth cache flush ann@example.com'], 'doveadm kick <user> (no -f), then the auth cache flush';
like $l[0], qr/^kicked the open mail connections of ann\@example\.com: 1 connections kicked$/, 'said';
like $l[1], qr/^flushed Dovecot's auth cache for ann\@example\.com$/;
@argv = (); %answer = (kick => [68, '', "no users found\n"], flush => [75, '', "auth cache is disabled\n"]);
@l = $mail->request_kick_account({ email => 'bob@example.com' });
like $l[0], qr/^kicked the open mail connections of bob\@example\.com/, 'nobody connected (2.3: exit 68): no failure';
like $l[1], qr/auth cache was not flushed \(no cache, or: auth cache is disabled\)/, 'a flush that fails is noted, not a failure';
%answer = (kick => [75, '', "Error: anvil not reachable\n"]);
like((eval { $mail->request_kick_account({ email => 'cat@example.com' }); 1 } ? '' : $@), qr/^mail\.kick-account: doveadm kick failed: Error: anvil not reachable$/, 'a real failure fails the request');
@argv = ();
like((eval { $mail->request_kick_account({ email => '*@example.com' }); 1 } ? '' : $@), qr/is not an email address/, 'a wildcard is refused (it would kick others)');
like((eval { $mail->request_kick_account({}); 1 } ? '' : $@), qr/^mail\.kick-account: no email given$/, 'no address: dies');
is scalar(@argv), 0, 'and nothing ran';
require Hearth::Identity::Admin;
like Hearth::Identity::Admin::request_words('mail.kick-account', { email => 'ann@example.com', reason => 'lock' }), qr/^end the open mail connections of ann\@example\.com \(after: lock\)$/, 'the admin page\'s words';

# ---- L22: the doctor names a passdb that does not enforce the lock or the app passwords ----------------------------------------
{
    no warnings 'redefine';
    my %st = (lock_table_ok => 1, lock_ready => 0, app_pw_table_ok => 1, app_pw_ready => 0);
    local *Hearth::Mail::dbh = sub ($self) { return 1 };
    local *Hearth::Mail::lock_table_ok = sub ($self) { $st{lock_table_ok} };
    local *Hearth::Mail::lock_ready = sub ($self) { $st{lock_ready} };
    local *Hearth::Mail::app_pw_table_ok = sub ($self) { $st{app_pw_table_ok} };
    local *Hearth::Mail::app_pw_ready = sub ($self) { $st{app_pw_ready} };
    my @p = $mail->passdb_enforcement_problems;
    is scalar(@p), 2, 'no grants: two problems';
    like $p[0], qr/^the account lock is not enforced for IMAP and submission/, 'the lock';
    like $p[1], qr/^app passwords are not enforced for IMAP and submission/, 'the app passwords';
    @st{qw(lock_ready app_pw_ready)} = (1, 1);
    is_deeply [ $mail->passdb_enforcement_problems ], [], 'grants there, nothing rendered yet: nothing to say of the files';
    mkdir "$d/conf.d";
    spew_atomic("$d/conf.d/90-hearth.conf", "passdb sql {\n  query = SELECT ... WHERE status = 'active'\n}\n");
    @p = $mail->passdb_enforcement_problems;
    like "@p", qr/rendered before the lock's grant/, 'rendered before the grant: the lock\'s clause missing';
    like "@p", qr/rendered before the app passwords' grants/, 'and the app-password passdb';
    spew_atomic("$d/conf.d/90-hearth.conf", "passdb hearth_app {\n query = SELECT * FROM identity.app_password_lookup(...)\n}\npassdb sql {\n  query = SELECT ... AND locked_at IS NULL\n}\n");
    is_deeply [ $mail->passdb_enforcement_problems ], [], 'both clauses there: quiet';
    @st{qw(lock_table_ok app_pw_table_ok lock_ready app_pw_ready)} = (0, 0, 0, 0);
    is_deeply [ $mail->passdb_enforcement_problems ], [], 'before identity 030/031: nothing to say';
}

done_testing;
