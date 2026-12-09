# Feature modules: the manifest's `module:` key, `hearth <feature> <verb>`
# dispatch, enabled checks, usage errors and status integration -- with a demo
# module defined right here.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Features;
use Hearth::CLI;
use Hearth::Util qw(spew_atomic slurp);

my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/web.yml", "name: web\nsummary: w\npackages: [nginx]\nunits: [nginx.service]\n");
spew_atomic("$d/features/demo.yml", "name: demo\nsummary: a module\nmodule: Hearth::Module::Demo\n");
spew_atomic("$d/features/bad.yml", "name: bad\nmodule: Not::Ours\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf";
$ENV{HEARTH_FEATURES_DIR} = "$d/features";
$ENV{HEARTH_STATE} = "$d/state/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc";
$ENV{HEARTH_PROC} = "$d/noproc";
$ENV{HEARTH_LOCK} = "$d/lock";
$ENV{HEARTH_NO_ROOT_CHECK} = 1;

# the demo module, in-line
{
    package Hearth::Module::Demo;
    use parent 'Hearth::Module';
    our $ROOT_CALLS = 0;
    sub verbs ($self) {
        return (
            { name => 'hello', args => '[--shout] [<who>]', summary => 'greet', code => 'cmd_hello' },
            { name => 'touch', summary => 'needs root', code => 'cmd_touch', root => 1 },
            { name => 'fail',  summary => 'dies', code => 'cmd_fail' },
        );
    }
    sub cmd_hello ($self, @args) {
        my $o = $self->getopts(\@args, 'shout');
        my $who = shift @args // 'world';
        die "usage: hearth demo hello [<who>]\n" if @args;
        my $msg = "hello $who";
        $msg = uc $msg if $o->{shout};
        if ($self->opt('json')) { $self->json({ msg => $msg }); return 0 }
        $self->say($msg);
        return 0;
    }
    sub cmd_touch ($self, @) { $ROOT_CALLS++; $self->say('touched'); return 0 }
    sub cmd_fail ($self, @) { die "demo: it broke\n" }
    sub check ($self) {
        return { problems => ($self->fcfg->{broken} ? ['broken is set'] : []), notes => ['a note'] };
    }
    sub status_text ($self) { 'demo text' }
}
$INC{'Hearth/Module/Demo.pm'} = 1;

# ---- manifests
my $f = Hearth::Features->new(dir => "$d/features");
is $f->get('demo')->{module}, 'Hearth::Module::Demo', 'module key read';
ok !defined $f->get('web')->{module}, 'no module by default';
like exception(sub { $f->get('bad') }), qr/module must be a Hearth:: class name/, 'module class name validated';
unlink "$d/features/bad.yml";   # a broken manifest is a config error for every command; out of the way now

# ---- dispatch
sub run (@argv) {
    my ($out, $err) = ('', '');
    open my $o, '>', \$out; open my $e, '>', \$err;
    my $rc;
    {
        local *STDOUT = $o; local *STDERR = $e;
        $rc = Hearth::CLI->run(@argv);
    }
    close $o; close $e;
    return ($rc, $out, $err);
}

my ($rc, $out, $err) = run('demo', 'help');
is $rc, 0, 'help works even when not enabled';
like $out, qr/usage: hearth demo <verb>/, 'usage header';
like $out, qr/hello \[--shout\] \[<who>\]\s+greet/, 'verb listed with its args and summary';

($rc, $out, $err) = run('demo', 'hello');
is $rc, 1, 'a verb needs the feature enabled';
like $err, qr/demo is not enabled \(sudo hearth enable demo\)/, 'says how to enable';

spew_atomic("$d/config.d/demo.yml", "features:\n  demo:\n    enabled: true\n");
($rc, $out, $err) = run('demo', 'hello');
is $rc, 0, 'verb runs once enabled';
is $out, "hello world\n", 'default output';

($rc, $out, $err) = run('demo', 'hello', '--shout', 'bob');
is $out, "HELLO BOB\n", 'module parses its own option after the global parser passed it through';

($rc, $out, $err) = run('--json', 'demo', 'hello');
like $out, qr/"msg" : "hello world"/, 'global --json reaches the module';

($rc, $out, $err) = run('demo', 'hello', '--nope');
is $rc, 2, 'unknown module option is a usage error';
like $err, qr/unknown option '--nope'/, 'names the option';

($rc, $out, $err) = run('demo', 'hello', 'a', 'b');
is $rc, 2, 'die "usage: ..." -> exit 2';
like $err, qr/^usage: hearth demo hello/, 'usage printed without the hearth: prefix';

($rc, $out, $err) = run('demo', 'nothing');
is $rc, 2, 'unknown verb is a usage error';
like $err, qr/unknown verb 'nothing'/, 'names the verb';

($rc, $out, $err) = run('demo', 'fail');
is $rc, 1, 'a failing verb exits 1';
like $err, qr/^hearth: demo: it broke/, 'error prefixed';

($rc, $out, $err) = run('demo', 'touch');
is $rc, 0, 'root verb runs (HEARTH_NO_ROOT_CHECK)';
is $Hearth::Module::Demo::ROOT_CALLS, 1, 'root verb called once';

($rc, $out, $err) = run('web', 'anything');
is $rc, 2, 'a feature without a module has no commands';
like $err, qr/web has no commands of its own/, 'explains';

($rc, $out, $err) = run('nosuch', 'x');
is $rc, 2, 'unknown command stays a usage error';
like $err, qr/unknown command 'nosuch'/, 'names it';

($rc, $out, $err) = run('status', '--bogus');
is $rc, 2, 'built-in commands reject options the global parser passed through';

# ---- status integration
($rc, $out, $err) = run('status');
is $rc, 0, 'status ok: a note is not a problem' or diag $out, $err;
like $out, qr/^demo\s+enabled\s+demo text/m, 'module status_text shown in the UNITS column';
like $out, qr/warning: demo: a note/, 'module note shown as a warning';

spew_atomic("$d/config.d/demo.yml", "features:\n  demo:\n    enabled: true\n    broken: true\n");
($rc, $out, $err) = run('status');
is $rc, 1, 'a module problem makes status exit 1';
like $out, qr/warning: demo: broken is set/, 'the problem is printed';

($rc, $out, $err) = run('--json', 'status', 'demo');
like $out, qr/"module" : "Hearth::Module::Demo"/, 'json row names the module';
like $out, qr/"problem" : true/, 'json row flags the problem';

($rc, $out, $err) = run('help');
like $out, qr/<feature> <verb>\s+a feature's own commands/, 'help mentions feature commands';
like $out, qr/^\s+logs \[<feature>\]/m, 'help lists logs'; like $out, qr/^\s+doctor\s+every check/m, 'help lists doctor';

# doctor: every check in one place
($rc, $out, $err) = run('doctor');
is $rc, 1, 'doctor finds the problem demo has' or diag $out;
like $out, qr/^\s+BAD  demo: broken is set/m, 'the module problem is listed'; like $out, qr/^\s+(ok|BAD)\s+hearth\.target is /m, 'target checked';
like $out, qr/^\s+ok\s+RAM: 0 MB declared/m, 'RAM checked'; like $out, qr/^\d+ problems?$/m, 'summary';
spew_atomic("$d/config.d/demo.yml", "features:\n  demo:\n    enabled: true\n");
($rc, $out, $err) = run('--json', 'doctor');
like $out, qr/"healthy" : (true|false)/, 'json doctor';
($rc, $out, $err) = run('logs', 'nosuch');
is $rc, 2, 'logs of an unknown feature is a usage error';
($rc, $out, $err) = run('logs', 'nosuch', '--lines', '3');
unlike $err, qr/unknown option/, '--lines reaches the logs command (not rejected as a global leftover)'; like $err, qr/nosuch/, 'and the unknown feature is what fails';
is_deeply [ Hearth::CLI::_logs_options('-n', '3', '-f', '--since', 'yesterday') ], [ '-n', '3', '-f', '--since', 'yesterday' ], 'logs options: separate values';
is_deeply [ Hearth::CLI::_logs_options('-n5', '--since=1h') ], [ '-n', '5', '--since', '1h' ], 'logs options: joined values';
is_deeply [ Hearth::CLI::_logs_options() ], [ '-n', '100' ], 'logs options: default 100 lines';
like exception(sub { Hearth::CLI::_logs_options('--nope') }), qr/^usage: hearth logs/, 'logs options: unknown is a usage error';
($rc, $out, $err) = run('logs', 'demo', '--bogus');
is $rc, 2, 'logs rejects unknown options'; like $err, qr/^usage: /, 'logs usage';

# a manifest may put its verbs under another word
spew_atomic("$d/features/people.yml", "name: people\nsummary: p\nmodule: Hearth::Module::Demo\ncommand: folk\n");
spew_atomic("$d/config.d/people.yml", "features:\n  people:\n    enabled: true\n");
($rc, $out, $err) = run('folk', 'hello', 'you');
is $rc, 0, 'command alias dispatches' or diag $err; is $out, "hello you\n", 'to the module';
($rc, $out, $err) = run('people', 'hello');
is $rc, 0, 'the feature name still works';
($rc, $out, $err) = run('folk', 'nope');
like $err, qr/usage: hearth folk: unknown verb/, 'usage uses the command word';
spew_atomic("$d/features/badcmd.yml", "name: badcmd\nsummary: b\ncommand: x\n");
like exception(sub { Hearth::Features->new(dir => "$d/features")->get('badcmd') }), qr/command needs a module/, 'command without a module rejected';
unlink "$d/features/badcmd.yml";

sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }

# ---- forget through the CLI: refusals, dry run, the drop-in and the state, another file naming it
($rc, $out, $err) = run('forget');
is $rc, 2, 'forget needs a feature'; like $err, qr/usage: hearth forget <feature>/, 'usage';
($rc, $out, $err) = run('forget', 'demo', 'extra');
is $rc, 2, 'leftover rejected';
($rc, $out, $err) = run('enable', 'demo');
is $rc, 0, 'demo enabled' or diag $err;
($rc, $out, $err) = run('forget', 'demo');
is $rc, 1, 'an enabled feature is refused'; like $err, qr/demo is enabled; `sudo hearth disable demo` first/, 'told to disable first';
ok -f "$d/config.d/demo.yml", 'drop-in untouched';
($rc, $out, $err) = run('disable', 'demo');
is $rc, 0, 'demo disabled' or diag $err;
# several features on one line: every name checked first, then each in turn
($rc, $out, $err) = run('enable', 'demo', 'nosuch');
is $rc, 2, 'an unknown name refuses the whole line'; like $err, qr/unknown feature 'nosuch'/, 'and says which'; ok !Hearth::Config->new(conf_path => "$d/hearth.conf")->is_enabled('demo'), 'nothing was enabled';
($rc, $out, $err) = run('enable', 'demo', 'demo');
is $rc, 0, 'two names, in turn' or diag $err; like $out, qr/^demo: enabled .*\n(?:.*\n)*demo: already enabled; re-applying/m, 'each reported';
($rc, $out, $err) = run('disable', 'demo', 'demo');
is $rc, 0, 'disable likewise' or diag $err; ok !Hearth::Config->new(conf_path => "$d/hearth.conf")->is_enabled('demo'), 'off again';
($rc, $out, $err) = run('forget', 'demo', '--dry-run');
is $rc, 0, 'dry run ok' or diag $err; like $out, qr/^demo: would forget$/m, 'dry run says so'; ok -f "$d/config.d/demo.yml", 'dry run keeps the drop-in';
($rc, $out, $err) = run('forget', '--data', 'demo', '-n');
like $out, qr/^demo: would forget \(with its data\)$/m, '--data shows in the headline';
($rc, $out, $err) = run('forget', 'demo');
is $rc, 0, 'forgotten' or diag $err;
like $out, qr/^demo: forgotten\n  demo: removed \Q$d\E\/config\.d\/demo\.yml$/m, 'the drop-in went' or diag $out;
ok !-e "$d/config.d/demo.yml", 'file gone';
unlike slurp("$d/state/state.yml"), qr/^\s+demo:/m, 'the state forgot it';
($rc, $out, $err) = run('forget', 'demo');
is $rc, 0, 'again: fine'; like $out, qr/^demo: forgotten$/m, 'nothing more to say';
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfeatures:\n  demo: false\n");
($rc, $out, $err) = run('forget', 'demo');
like $err, qr/warning: demo: features\.demo is also set in \Q$d\E\/hearth\.conf -- hearth keeps asserting it off/, 'another file setting it is named, not touched';
like slurp("$d/hearth.conf"), qr/demo: false/, 'hearth.conf untouched';
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");

done_testing;
