#!/usr/bin/perl
# diff.pl -- the sentry's diff between two collections of one suite, by hand.
#
#   diff.pl --suite <name> --before <date|latest|dir> --after <date|dir> [--json] [--allowlist <file>] [--config <suites.yml>]
#
# A date names <sentry_dir>/runs/<date>/<suite>; `latest` names latest/<suite>; a directory stands as it is.
# Prints diff.md (or diff.json with --json). Exit 0 empty / 1 changes / 2 the later run recorded collection errors.
use v5.36;
use FindBin ();
use lib "$FindBin::Bin/lib";
use Getopt::Long qw(GetOptions);
use JSON::PP ();
use Sentry::Suites ();
use Sentry::Diff ();

my %o = (config => $ENV{SENTRY_CONFIG} // "$ENV{HOME}/claude/hearth/sentry/suites.yml");
GetOptions(\%o, 'suite=s', 'before=s', 'after=s', 'json', 'allowlist=s', 'config=s', 'help') or usage(2);
usage(0) if $o{help};
usage(2, '--suite, --before and --after are needed') unless defined $o{suite} && defined $o{before} && defined $o{after};
my $cfg = Sentry::Suites::load($o{config});
my $suite = Sentry::Suites::suite($cfg, $o{suite});
my $dir = sub ($x) {
    return $x if -d $x;
    return "$cfg->{sentry_dir}/latest/$suite->{name}" if $x eq 'latest';
    return "$cfg->{sentry_dir}/runs/$x/$suite->{name}" if $x =~ /^\d{4}-\d{2}-\d{2}$/;
    die "diff: '$x' is neither a date, 'latest' nor a directory\n";
};
my ($before, $after) = ($dir->($o{before}), $dir->($o{after}));
die "diff: no collection at $after\n" unless -d $after;
my $allow = Sentry::Diff::load_allowlist($o{allowlist} // "$cfg->{sentry_dir}/allowlist.yml");
my $d = Sentry::Diff::diff($before, $after, allowlist => $allow, suite => $suite->{name});
my ($date) = $after =~ m{/(\d{4}-\d{2}-\d{2})/};
print $o{json} ? JSON::PP->new->utf8->canonical->pretty->encode($d) : Sentry::Diff::render_md($d, date => $date // $after);
exit($d->{counts}{errors} ? 2 : $d->{empty} ? 0 : 1);

sub usage ($exit, $msg = undef) {
    say STDERR "diff: $msg" if $msg;
    print { $exit ? *STDERR : *STDOUT } "usage: diff.pl --suite <name> --before <date|latest|dir> --after <date|dir> [--json] [--allowlist <file>] [--config <suites.yml>]\n";
    exit $exit;
}
