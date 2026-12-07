package Hearth::Util;
use v5.36;
use Exporter 'import';
use File::Temp qw(tempfile);
use File::Basename qw(dirname basename);
use File::Path qw(make_path);
use Fcntl qw(:flock);

our @EXPORT_OK = qw(run_cmd bool slurp spew_atomic lock_file);

# Run a command (list form, never a shell), capture stdout and stderr
# separately, return (exit_status, stdout, stderr). Exit 127 = could not exec.
sub run_cmd (@cmd) {
    my ($efh, undef) = tempfile(UNLINK => 1);
    my $pid = open(my $ofh, '-|') // die "fork: $!\n";
    if (!$pid) {
        open STDERR, '>&', $efh or exit 126;
        exec { $cmd[0] } @cmd;
        exit 127;
    }
    my $out = do { local $/; <$ofh> // '' };
    close $ofh;
    my $exit = $? == -1 ? 127 : ($? >> 8);
    seek $efh, 0, 0;
    my $err = do { local $/; <$efh> // '' };
    close $efh;
    return ($exit, $out, $err);
}

# YAML/JSON booleans, 1/0, and the usual words -> 1 or 0.
sub bool ($v) {
    return 0 unless defined $v;
    return($v ? 1 : 0) if ref $v;            # JSON::PP::Boolean etc.
    return 1 if $v =~ /^\s*(1|true|yes|on)\s*$/i;
    return 0;
}

sub slurp ($path) {
    open my $fh, '<', $path or die "read $path: $!\n";
    local $/;
    my $s = <$fh>;
    close $fh;
    return $s;
}

# Write via a temp file in the same directory and rename, so a reader never
# sees a half-written file and a crash never leaves a truncated one.
sub spew_atomic ($path, $content, $mode = 0644) {
    my $dir = dirname($path);
    make_path($dir) unless -d $dir;
    my ($fh, $tmp) = tempfile(basename($path) . ".XXXXXX", DIR => $dir);
    print {$fh} $content or die "write $tmp: $!\n";
    close $fh or die "close $tmp: $!\n";
    chmod $mode, $tmp or die "chmod $tmp: $!\n";
    rename $tmp, $path or die "rename $tmp -> $path: $!\n";
    return 1;
}

# Exclusive lock on a path; returns the handle (lock held until it goes away).
sub lock_file ($path) {
    make_path(dirname($path)) unless -d dirname($path);
    open my $fh, '>>', $path or die "open lock $path: $!\n";
    flock($fh, LOCK_EX | LOCK_NB)
        or die "another hearth is running (lock $path held)\n";
    return $fh;
}

1;
