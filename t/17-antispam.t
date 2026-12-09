# The antispam feature: rspamd's local.d rendered from the config, the Sieve rule,
# the hooks the mail feature renders (milter, Dovecot 2.3/2.4 config), restart on
# change, stats parsing, verbs -- rspamd, rspamc, sievec and systemctl faked.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Antispam;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state rspamd sieve);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(antispam mail);
spew_atomic("$d/config.d/antispam.yml", "features:\n  antispam:\n    enabled: true\n  mail:\n    enabled: true\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_RSPAMD_DIR} = "$d/rspamd"; $ENV{HEARTH_SIEVE_DIR} = "$d/sieve";

my (@cmds, %rsp);
%rsp = (active => 1, stat => "Messages scanned: 120\nMessages with action reject: 7\nMessages with action add header: 11\nMessages with action no action: 100\nMessages learned: 3\n",
        symbols => "Action: reject\nScore: 1000.00 / 15.00\nSymbol: GTUBE (1000.00)\n");
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, { argv => [@cmd], stdin => $opt->{stdin} };
    my $j = "@cmd";
    return ($rsp{active} ? 0 : 3, '', '') if $j =~ /is-active/;
    if ($cmd[0] eq 'rspamc') {
        return ($rsp{down} ? 1 : 0, $rsp{down} ? '' : $rsp{stat}, $rsp{down} ? 'cannot connect' : '') if $cmd[-1] eq 'stat';
        return (0, $rsp{symbols}, '') if $cmd[-1] eq 'symbols';
        return (0, "success = true;\n", '') if $cmd[-1] =~ /^learn_/;
    }
    return ($rsp{configtest_fail} ? 1 : 0, '', $rsp{configtest_fail} ? 'syntax error in local.d/actions.conf' : '') if $cmd[0] eq 'rspamadm';
    return (0, '', '');
};
my @rerendered;
{ package FakeMail; sub new { bless {}, shift } sub rerender ($self) { push @rerendered, 1; return ('postfix: set smtpd_milters', 'restarted dovecot') } sub name { 'mail' } }
require Hearth::CLI;
sub cli ($cfg) { return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI' }
sub as (%fcfg) { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); return Hearth::Antispam->new(cli => cli($cfg), name => 'antispam', config => $cfg, fcfg => { enabled => 1, %fcfg }, runner => $runner, mail => FakeMail->new) }

# ---- config
my $a = as();
is $a->spam_score, 6, 'spam_score default'; is $a->reject_score, 15, 'reject_score default'; ok !$a->greylist, 'greylist off by default'; ok $a->autolearn, 'autolearn on';
is_deeply $a->check->{problems}, [], 'good config';
like join("\n", @{ as(spam_score => 'x')->check->{problems} }), qr/spam_score must be a number/, 'bad score';
like join("\n", @{ as(spam_score => 20, reject_score => 10)->check->{problems} }), qr/reject_score must be above spam_score/, 'order of scores';
like join("\n", @{ as(greylist => 1)->check->{notes} }), qr/greylisting is on/, 'greylist noted';
is $a->postfix_milters, 'inet:127.0.0.1:11332', 'the milter for postfix';

# ---- what the mail feature renders for us
my $x24 = $a->dovecot_conf_extra(1);
like $x24, qr/^protocol lmtp \{\n  mail_plugins \{\n    sieve = yes\n  \}\n\}\nsieve_script hearth_before \{\n  type = before\n  path = \Q$d\E\/sieve\/hearth-before\.sieve\n\}\nnamespace inbox \{\n  mailbox Junk \{\n    auto = subscribe\n    special_use = \\Junk\n  \}\n\}\n$/, 'dovecot 2.4 extra' or diag $x24;
my $x23 = $a->dovecot_conf_extra(0);
like $x23, qr/^protocol lmtp \{\n  mail_plugins = \$mail_plugins sieve\n\}\nplugin \{\n  sieve_before = \Q$d\E\/sieve\/hearth-before\.sieve\n\}\nnamespace inbox/, 'dovecot 2.3 extra' or diag $x23;
like $a->sieve_text, qr/require \["fileinto", "mailbox"\];\nif header :matches "X-Spam-Status" "Yes\*" \{\n    fileinto :create "Junk";\n    stop;\n\}/, 'the sieve rule';

# ---- rspamd's local.d
my $f = $a->rspamd_files;
is_deeply [ sort keys %$f ], [qw(actions.conf classifier-bayes.conf dkim_signing.conf greylist.conf milter_headers.conf redis.conf worker-controller.inc worker-normal.inc worker-proxy.inc)], 'the files';
like $f->{'worker-proxy.inc'}, qr/bind_socket = "127\.0\.0\.1:11332";\nmilter = yes;.*self_scan = yes;/s, 'proxy worker is the milter';
like $f->{'worker-controller.inc'}, qr/bind_socket = "127\.0\.0\.1:11334";\nsecure_ip = "127\.0\.0\.1";/, 'controller trusts localhost (no password to keep)';
is $f->{'actions.conf'}, "reject = 15;\nadd_header = 6;\ngreylist = 4;\n", 'actions from the scores'; is $f->{'greylist.conf'}, "enabled = false;\n", 'greylist off';
is $f->{'dkim_signing.conf'}, "enabled = false;   # opendkim signs (mail feature)\n", 'rspamd does not sign';
like $f->{'classifier-bayes.conf'}, qr/backend = "redis";\nautolearn = true;/, 'bayes on redis';
is $f->{'milter_headers.conf'}, "use = [\"x-spamd-result\", \"x-spam-level\", \"x-spam-status\", \"authentication-results\"];\nskip_local = false;\nskip_authenticated = true;\n", 'the headers rspamd adds (real routines only; on local-origin mail too, not on authenticated submissions)';
is as(greylist => 1, autolearn => 0, spam_score => 8, reject_score => 20)->rspamd_files->{'actions.conf'}, "reject = 20;\nadd_header = 8;\ngreylist = 6;\n", 'scores from config';

# ---- prepare: files, configtest, sieve, the mail feature re-rendered
@cmds = (); @rerendered = ();
my @ch = $a->prepare;
like "@ch", qr/wrote \Q$d\E\/rspamd\/local\.d\/actions\.conf.*wrote \Q$d\E\/rspamd\/local\.d\/worker-proxy\.inc/, 'local.d written' or diag explain \@ch;
like "@ch", qr/wrote \Q$d\E\/sieve\/hearth-before\.sieve/, 'sieve written'; like "@ch", qr/mail: postfix: set smtpd_milters.*mail: restarted dovecot/, 'mail re-rendered and its changes reported';
is scalar @rerendered, 1, 'mail asked once';
like slurp("$d/rspamd/local.d/actions.conf"), qr/^# Managed by hearth \(antispam feature\).*\nreject = 15;\n/, 'managed header'; is((stat "$d/rspamd/local.d/actions.conf")[2] & 0777, 0644, 'readable by _rspamd');
ok((grep { "@{ $_->{argv} }" eq "sievec $d/sieve/hearth-before.sieve" } @cmds), 'sievec compiled the rule');
ok !grep({ $_->{argv}[0] eq 'rspamadm' } @cmds), 'configtest only when rspamadm is installed here (fakes: not)';
ok $a->{rspamd_changed}, 'rspamd marked changed';
@cmds = ();
is_deeply [ $a->reconcile ], [ 'restarted rspamd' ], 'reconcile restarts rspamd'; ok((grep { "@{ $_->{argv} }" =~ /restart -- rspamd\.service/ } @cmds), 'the restart');
# second time: nothing (the fake mail still reports its two lines)
my $b = as(); @rerendered = ();
@ch = $b->prepare;
is_deeply [ grep { !/^mail: / } @ch ], [], 'second prepare: nothing of ours' or diag explain \@ch; ok !$b->{rspamd_changed}, 'not marked';
is_deeply [ $b->reconcile ], [], 'no restart';
# a config change: one file updated, restart
my $c = as(reject_score => 20); @ch = $c->prepare;
like "@ch", qr/updated \Q$d\E\/rspamd\/local\.d\/actions\.conf/, 'changed file updated'; unlike "@ch", qr/greylist\.conf/, 'untouched files untouched';
$rsp{active} = 0; is_deeply [ $c->reconcile ], [], 'no restart when rspamd is not running'; $rsp{active} = 1;
# dry run writes nothing
{ my $dry = as(spam_score => 3); $dry->{cli}{opt}{'dry-run'} = 1; like "@{[ $dry->prepare ]}", qr/updated .*actions\.conf/, 'dry run says'; like slurp("$d/rspamd/local.d/actions.conf"), qr/reject = 20;/, 'and did nothing' }

# ---- stats and status
is_deeply $a->stats, { scanned => 120, spam => 7, marked => 11, ham => 100, learned => 3 }, 'rspamc stat parsed';
is $a->status_text, '120 scanned, 7 rejected, 11 marked', 'status text';
$rsp{down} = 1; is $a->stats, undef, 'not answering -> undef'; is $a->status_text, 'rspamd not answering', 'status text (down)'; like join("\n", @{ $a->check->{problems} }), qr/rspamd is not answering/, 'a problem, not a note';
{ local $ENV{HEARTH_RSPAMD_WAIT} = 0; ok !$a->wait_up, 'wait_up gives up at the deadline'; $a->{rspamd_changed} = 1; is_deeply [ $a->reconcile ], [ 'restarted rspamd (not answering yet)' ], 'reconcile says when rspamd is slow' }
$rsp{down} = 0; ok $a->wait_up, 'wait_up when it answers';

# ---- verbs
sub run_verb ($m, @argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; $m->{cli}{out} = $o; $m->{cli}{err} = $e; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; close $e; $m->{cli}{out} = \*STDOUT; $m->{cli}{err} = \*STDERR; return ($rc, $out, $err, $x) }
my ($rc, $out, $err, $x) = run_verb($a, 'status');
is $rc, 0, 'status ok'; like $out, qr/^antispam: rspamd answering on 127\.0\.0\.1:11332 \(milter\) and :11334 \(controller\)\n  scores:      mark from 6, reject from 15\n  scanned:     120\n  rejected:    7\n  marked:      11 \(filed into Junk on delivery\)\n  clean:       100\n  learned:     3\n$/, 'status text' or diag $out;
($rc, $out) = run_verb($a, 'status', '--json'); like $out, qr/"scanned" : 120/, 'status json';
@cmds = (); ($rc, $out) = run_verb($a, 'test');
is $rc, 0, 'GTUBE rejected -> exit 0'; like $out, qr/GTUBE scanned: action "reject", score 1000/, 'test output';
my ($sc) = grep { $_->{argv}[0] eq 'rspamc' } @cmds; like $sc->{stdin}, qr/GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL/, 'the GTUBE string went in on stdin'; like "@{ $sc->{argv} }", qr/^rspamc -h 127\.0\.0\.1:11333 symbols$/, 'scanned through the normal worker';
$rsp{symbols} = "Action: no action\nScore: 0.10 / 15.00\n"; ($rc, $out) = run_verb($a, 'test'); is $rc, 1, 'not rejected -> exit 1';
{
    open my $in, '<', \"From: a\@b.test\n\nhello\n"; local *STDIN = $in;
    @cmds = (); ($rc, $out) = run_verb($a, 'learn', 'spam');
    is $rc, 0, 'learn ok'; like $out, qr/learned as spam: ok/, 'learn says'; my ($l) = grep { $_->{argv}[-1] eq 'learn_spam' } @cmds; like $l->{stdin}, qr/hello/, 'the message went in on stdin';
}
($rc, $out, $err, $x) = run_verb($a, 'learn', 'maybe'); like $x, qr/^usage: hearth antispam learn spam\|ham/, 'learn usage';
($rc, $out, $err, $x) = run_verb($a, 'test', 'x'); like $x, qr/^usage: hearth antispam test/, 'test usage';

# ---- forget: hearth's local.d files and the Sieve rule go; what rspamd learned is data
{
    as()->prepare unless -f "$d/rspamd/local.d/actions.conf";
    spew_atomic("$d/rspamd/local.d/mine.conf", "# the admin's\n");
    spew_atomic("$d/sieve/hearth-before.svbin", "compiled");
    mkdir "$d/redis"; spew_atomic("$d/redis/dump.rdb", "REDIS");
    my $m = as(); $m->{redis_dir} = "$d/redis"; $m->{rspamd_var} = "$d/nowhere";
    my @c = $m->forget;
    like "@c", qr/removed \Q$d\E\/rspamd\/local\.d\/actions\.conf.*removed \Q$d\E\/sieve\/hearth-before\.sieve removed \Q$d\E\/sieve\/hearth-before\.svbin/, 'the files and the compiled rule' or diag explain \@c;
    ok !-e "$d/rspamd/local.d/actions.conf" && !-e "$d/rspamd/local.d/redis.conf", 'gone';
    ok -f "$d/rspamd/local.d/mine.conf", "a file without hearth's header is left alone";
    is_deeply [ map { $_->{path} } $m->data ], ["$d/redis"], "Redis' data is data (an absent directory is not listed)";
    is_deeply [ $m->forget ], [], 'idempotent';
    like "@{[ $m->forget_data ]}", qr/removed what rspamd learned/, '--data removes it'; ok !-d "$d/redis", 'gone';
    unlink "$d/rspamd/local.d/mine.conf";
}

done_testing;
