#!/usr/bin/perl
# collect.pl -- one collection of one suite for the Hearth sentry (contrib/sentry/README.md).
#
#   collect.pl --suite <name> [--date YYYY-MM-DD] [--transport fleet|ssh-each] [--fake-facts <dir>]
#              [--no-outside] [--no-fleet] [--no-rotate] [--config <suites.yml>] [--quiet]
#
# Runs the fixed read-only command table against the suite named in suites.yml (the master's fleet verbs, the
# metrics node's alerts and PromQL, the identity node's audit and accounts, the block node's bad-ips, the dns
# node's zones, and the outside-in probes from offsite and jumper), writes every answer into
# <sentry_dir>/runs/<date>/<suite>/, diffs the run against latest/<suite>/ (diff.md, diff.json), then makes it
# the latest. Exit 0: the diff is empty. 1: changes. 2: collection errors (a non-empty diff by definition).
#
# Nothing a node answers is ever put into a command: hosts come from suites.yml only, the verbs are constants.
use v5.36;
use FindBin ();
use lib "$FindBin::Bin/lib";
use Getopt::Long qw(GetOptions);
use POSIX qw(strftime);
use File::Path qw(make_path remove_tree);
use File::Copy qw(copy);
use JSON::PP ();
use Time::HiRes ();
use Sentry::Suites ();
use Sentry::Collect ();
use Sentry::Outside ();
use Sentry::Diff ();

my %o = (config => $ENV{SENTRY_CONFIG} // "$ENV{HOME}/claude/hearth/sentry/suites.yml");
GetOptions(\%o, 'suite=s', 'date=s', 'transport=s', 'fake-facts=s', 'no-outside', 'no-fleet', 'no-rotate', 'config=s', 'quiet', 'help') or usage(2);
usage(0) if $o{help};
usage(2, 'which suite? --suite <name>') unless defined $o{suite};
usage(2, '--date takes YYYY-MM-DD') if defined $o{date} && $o{date} !~ /^\d{4}-\d{2}-\d{2}$/;
usage(2, '--transport takes fleet or ssh-each') if defined $o{transport} && $o{transport} !~ /^(?:fleet|ssh-each)$/;
die "collect: --fake-facts $o{'fake-facts'} is not a directory\n" if defined $o{'fake-facts'} && !-d $o{'fake-facts'};

my $t_start = Time::HiRes::time();
my $cfg   = Sentry::Suites::load($o{config});
my $suite = Sentry::Suites::suite($cfg, $o{suite});
my $date  = $o{date} // strftime('%Y-%m-%d', localtime);
my $sentry_dir = $cfg->{sentry_dir};
my $run_dir    = "$sentry_dir/runs/$date/$suite->{name}";
my $latest_dir = "$sentry_dir/latest/$suite->{name}";
make_path($run_dir, { mode => 0700 });
# a second collection of the same day replaces the first: nothing stale stays behind to be read as today's
unlink glob("$run_dir/*.json"), glob("$run_dir/*.txt"), glob("$run_dir/*.raw"), glob("$run_dir/*.md"), glob("$run_dir/nodes/*.json");
my $log = $o{quiet} ? sub { } : sub ($m) { say STDERR strftime('%H:%M:%S', localtime) . " [$suite->{name}] $m" };
my $transport = $o{transport} // $suite->{transport};
die "collect: suite $suite->{name} has no master: --transport ssh-each or --fake-facts\n" if $transport eq 'fleet' && !$suite->{master} && !$o{'fake-facts'} && !$o{'no-fleet'};
die "collect: suite $suite->{name} lists no nodes for ssh-each\n" if $transport eq 'ssh-each' && !@{ $suite->{nodes} } && !$o{'fake-facts'};

$log->("collection $date into $run_dir (transport $transport" . ($o{'fake-facts'} ? ", facts from $o{'fake-facts'}" : '') . ')');
my $c = Sentry::Collect->new(cfg => $cfg, suite => $suite, run_dir => $run_dir, transport => $transport, fake_facts => $o{'fake-facts'}, no_fleet => $o{'no-fleet'}, log => $log);
$c->{date} = $date;

step('the fleet: security facts' . ($suite->{master} && !$o{'no-fleet'} ? ', doctor, overview, nodes' : ''), sub { $c->collect_fleet });
step('the metrics node: alerts and the PromQL list', sub { $c->collect_metrics }) if $suite->{metrics_node};
step('the identity node: audit and accounts', sub { $c->collect_identity }) if $suite->{identity_node};
step('the block node: bad-ips', sub { $c->collect_badips }) if $suite->{badips_node};
step('the dns node: zones', sub { $c->collect_dns }) if $suite->{dns_node};
if (!$o{'no-outside'} && @{ $suite->{edges} }) {
    step('outside-in from offsite and jumper', sub {
        my $out = Sentry::Outside->new(cfg => $cfg, suite => $suite, log => $log, run => sub ($target, $script, $timeout) {
            my $r = $c->run_argv([ 'ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '--', $target, 'sh -s' ], $timeout, $script);
            $c->{timings}{"outside:$target"} = $r->{seconds};
            $c->write_raw("outside-$target.txt", $r->{out} // '');          # the probes' own words, for the analyst and for debugging a parser
            return $r;
        });
        my $data = $out->collect;
        $c->error('outside', $_) for @{ $data->{errors} };
        $c->write_json('outside.json', $data);
    });
}
else { $log->('outside-in skipped' . (@{ $suite->{edges} } ? ' (--no-outside)' : ' (the suite has no edges)')) }

$c->write_json('suite.json', $c->suite_json);
$c->write_json('errors.json', [ $c->errors ]);
my $summary = $c->summary;
$summary->{seconds} = sprintf('%.0f', Time::HiRes::time() - $t_start);
$c->write_json('summary.json', $summary);

# the diff against the latest collection of this suite, then this one becomes the latest
my $allow = eval { Sentry::Diff::load_allowlist("$sentry_dir/allowlist.yml") } // do { $c->error('allowlist', "allowlist.yml: $@"); [] };
my $d = Sentry::Diff::diff($latest_dir, $run_dir, allowlist => $allow, suite => $suite->{name});
$d->{date} = $date;
$c->write_json('diff.json', $d);
$c->write_raw('diff.md', Sentry::Diff::render_md($d, date => $date));
unless ($o{'no-rotate'}) {
    my $tmp = "$latest_dir.new";
    remove_tree($tmp) if -d $tmp;
    make_path("$tmp/nodes", { mode => 0700 });
    for my $f (glob("$run_dir/*.json"), glob("$run_dir/*.txt")) { next if $f =~ m{/(?:diff|summary)\.json$}; copy($f, "$tmp/" . ($f =~ s{.*/}{}r)) or die "copy $f: $!\n" }
    for my $f (glob("$run_dir/nodes/*.json")) { copy($f, "$tmp/nodes/" . ($f =~ s{.*/}{}r)) or die "copy $f: $!\n" }
    remove_tree($latest_dir) if -d $latest_dir;
    rename $tmp, $latest_dir or die "rename $tmp: $!\n";
}
my $cn = $d->{counts};
my $verdict = $d->{baseline} ? 'baseline (first collection)' : $d->{empty} ? 'no change' : "$cn->{added} added, $cn->{removed} removed, $cn->{changed} changed";
$log->("done in $summary->{seconds} s: $verdict; known $cn->{known}; errors $cn->{errors}; nodes $summary->{nodes}{collected}" . (defined $summary->{nodes}{expected} ? "/$summary->{nodes}{expected}" : ''));
say "$suite->{name} $date: $verdict; errors $cn->{errors}; $run_dir/diff.md";
exit($cn->{errors} ? 2 : $d->{empty} ? 0 : 1);

sub step ($what, $code) {
    my $t0 = Time::HiRes::time();
    $log->($what);
    eval { $code->(); 1 } or $c->error($what, "died: $@");
    $log->(sprintf('  %.0f s', Time::HiRes::time() - $t0));
}
sub usage ($exit, $msg = undef) {
    say STDERR "collect: $msg" if $msg;
    print { $exit ? *STDERR : *STDOUT } "usage: collect.pl --suite <name> [--date YYYY-MM-DD] [--transport fleet|ssh-each] [--fake-facts <dir>] [--no-outside] [--no-fleet] [--no-rotate] [--config <suites.yml>] [--quiet]\n";
    exit $exit;
}
