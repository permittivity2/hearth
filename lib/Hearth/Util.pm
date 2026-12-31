package Hearth::Util;
use v5.36;
use Exporter 'import';
use File::Temp qw(tempfile);
use File::Basename qw(dirname basename);
use File::Path qw(make_path);
use POSIX ();
use Time::Local ();
use Fcntl qw(:flock F_GETFD F_SETFD FD_CLOEXEC);

our @EXPORT_OK = qw(run_cmd bool slurp spew_atomic lock_file table read_secret write_secret valid_domain valid_hostname valid_ipv4 errmsg http_get parse_size size_text bytes_text DEFAULT_QUOTA random_token same_string redact metrics_node fleet_dns_node fleet_dns_nodes own_domain node_label in_container cert_covers one_line throttle_words close_listeners_on_exec csv_cell);

# Every account owns a domain: its address with the @ turned into a dot (ann@example.com owns
# ann.example.com), and any address at it is the account's (docs/mail.md, "Every account's own
# domain"). One rule, in one place: Postfix's maps spell it in SQL (Hearth::Mail), the block-link
# milter, the login's account page and Roundcube's identity check all come here or copy it
# literally. Lower-cased, since addresses match case-insensitively everywhere else too.
sub own_domain ($email) { return lc($email // '') =~ s/@/./r }

# A copy of a data structure (the effective config, a tool's arguments) with every value under a
# secret-looking key replaced by '***': password, passwd, secret, token, passphrase, and key in its
# api/private/access/auth forms or as the whole word -- except the *_file, *_path and *_dir keys,
# which name the file a secret lives in, Hearth's way of keeping secrets out of the config at all.
# Hashes and lists under such a key go as a whole; everything else is copied as it is.
my $SECRET_KEY = qr/(?:password|passwd|secret|token|passphrase|(?:api|private|access|auth)[_-]?key|^key$|_key$)/i;
sub redact ($data) {
    return $data unless ref $data;
    return [ map { redact($_) } @$data ] if ref $data eq 'ARRAY';
    return $data unless ref $data eq 'HASH';
    return { map { $_ => ($_ =~ $SECRET_KEY && $_ !~ /_(?:file|path|dir)$/i ? '***' : redact($data->{$_})) } keys %$data };
}

# Run a command (list form, never a shell), capture stdout and stderr
# separately, return (exit_status, stdout, stderr). Exit 127 = could not exec.
# A trailing hashref holds options: { stdin => "text fed to the command" } --
# the way to hand a command a secret without putting it on its command line.
# $n random characters from /dev/urandom: 'url' (A-Za-z0-9_-, 64), 'alnum' (62) or 'hex' (16). No modulo
# bias: a byte is used only when the alphabet divides the range it falls in (rejection for 62).
my %ALPHABET = (url => [ 'A' .. 'Z', 'a' .. 'z', 0 .. 9, '_', '-' ], alnum => [ 'a' .. 'z', 'A' .. 'Z', 0 .. 9 ], hex => [ 0 .. 9, 'a' .. 'f' ]);
sub random_token ($n, $kind = 'url') {
    my $c = $ALPHABET{$kind} or die "random_token: unknown alphabet '$kind'\n";
    my $limit = 256 - 256 % @$c;                 # 256 for 64 and 16, 248 for 62
    my $out = '';
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    while (length $out < $n) {
        read $fh, my $bytes, $n - length $out or die "cannot read /dev/urandom: $!\n";
        $out .= join '', map { $c->[ $_ % @$c ] } grep { $_ < $limit } map { ord } split //, $bytes;
    }
    close $fh;
    $out = substr $out, 0, $n;
    # a token that begins with - or _ reads as an option on a command line (hearth notes unshare <token>):
    # the url alphabet's first character is always a letter or digit
    substr($out, 0, 1) = random_token(1, 'alnum') if $kind eq 'url' && $n && $out =~ /^[-_]/;
    return $out;
}

# fleet.metrics: the fleet address of the node that scrapes the fleet (the metrics feature's server), or
# undef when none is named. The one address every exporter is opened to; the firewall and nginx read it here.
sub metrics_node ($cfg) {
    my $f = ref $cfg eq 'HASH' ? $cfg->{fleet} : undef;
    my $m = ref $f eq 'HASH' ? $f->{metrics} : undef;
    return defined $m && !ref $m && $m =~ /\S/ ? ($m =~ s/^\s+|\s+$//gr) : undef;
}

# does a certificate's list of DNS names (its subjectAltName, lower-cased) cover a host: the name itself, or a wildcard *.x whose one label
# is the host's -- what a bundle of scope suite carries (docs/certificates.md): the node's own name is under *.base_domain
sub cert_covers ($names, $host) {
    $host = lc($host // '');
    for my $n (@{ $names // [] }) {
        return 1 if $n eq $host;
        return 1 if $n =~ /^\*\.(.+)$/ && $host =~ /^[^.]+\.\Q$1\E$/;
    }
    return 0;
}

# fleet.dns: the dns node(s) a node without the dns feature asks to publish its DNS-01 proofs, through
# their fleet listeners (docs/fleet.md, "DNS-01 through the listener"): one fleet address or a list of
# them, tried in order -- fleet_dns_nodes is every one (none when unset), fleet_dns_node the first or undef
sub fleet_dns_nodes ($cfg) {
    my $f = ref $cfg eq 'HASH' ? $cfg->{fleet} : undef;
    my $n = ref $f eq 'HASH' ? $f->{dns} : undef;
    my %seen;
    return grep { !$seen{$_}++ } map { s/^\s+|\s+$//gr } grep { defined && !ref && /\S/ } (ref $n eq 'ARRAY' ? @$n : ($n));
}
sub fleet_dns_node ($cfg) { my @n = fleet_dns_nodes($cfg); return @n ? $n[0] : undef }

# something a client typed, made fit for one log line: every run of whitespace or control characters becomes one
# "?" (so the line stays one line and a word stays one word), at most $max characters, "(none)" when empty. The
# daemons write a sign-in failure to the journal this way (docs/badips.md: the badips rules read the address after it).
sub one_line ($s, $max = 120) {
    my $t = $s // q{};
    $t =~ s/[\s\p{Cc}]+/?/g;
    $t = substr($t, 0, $max) if length $t > $max;
    return length $t ? $t : q{(none)};
}
# the journal line for a sign-in refused while the throttle is in force: "throttled" only when this client's own
# failures reached the limit (the badips rules ban on that word), else "refused" -- the account is under attack from
# elsewhere and the person at this address is not the guesser; no rule counts that line
sub throttle_words ($email, $client, $client_hit) {
    return $client_hit ? 'sign-in throttled for ' . one_line($email) . " from $client" : 'sign-in refused for ' . one_line($email) . " from $client: the account is throttled";
}

# equal strings, in time that does not depend on where they differ (secrets, token hashes)
# a CSV cell for a spreadsheet (RFC 4180): a value that starts with = + - @ (or a tab or a carriage return) could be taken for a
# formula, so it gets a ' in front; then quotes where a comma, a quote or a line break needs them. The domains' CSV and the
# contacts' export both write with it; the contacts' import takes the ' off again (Hearth::Contacts::VCard::google_csv_card).
sub csv_cell ($v) {
    $v = '' unless defined $v;
    $v = "'$v" if $v =~ /^[=+\-@\t\r]/;
    return $v =~ /[",\r\n]/ ? '"' . ($v =~ s/"/""/gr) . '"' : $v;
}
sub same_string ($a, $b) {
    return 0 unless defined $a && defined $b && length $a == length $b;
    my $x = 0;
    $x |= ord(substr $a, $_, 1) ^ ord(substr $b, $_, 1) for 0 .. length($a) - 1;
    return $x == 0 ? 1 : 0;
}

sub run_cmd (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    my ($efh, undef) = tempfile(UNLINK => 1);
    my $ifh;
    if (defined $opt->{stdin}) {
        ($ifh, undef) = tempfile(UNLINK => 1);
        print {$ifh} $opt->{stdin};
        seek $ifh, 0, 0;
    }
    my $limited = defined $opt->{max} || defined $opt->{timeout};
    my $pid = open(my $ofh, '-|') // die "fork: $!\n";
    if (!$pid) {
        setpgrp(0, 0) if $limited;      # one process group to kill on a timeout
        open STDERR, '>&', $efh or exit 126;
        if ($ifh) { open STDIN, '<&', $ifh or exit 126 }
        if (defined $opt->{cwd}) { chdir $opt->{cwd} or exit 126 }
        exec { $cmd[0] } @cmd;
        exit 127;
    }
    my ($out, $cut, $timed_out) = ('', 0, 0);
    if ($limited) {
        # opt max: keep at most that many bytes of stdout and of stderr (the rest is read and dropped, so the child
        # never blocks); opt timeout: seconds, then the child's group is killed, the exit is 124 and opt timed_out is
        # set -- a backstop, a caller that wants a clean stop wraps the command in timeout(1)
        my $max = $opt->{max} // 0;
        my $deadline = defined $opt->{timeout} ? time + $opt->{timeout} : undef;
        require IO::Select;
        my $sel = IO::Select->new($ofh);
        while (1) {
            my $wait = defined $deadline ? $deadline - time : 1;
            if ($wait <= 0) { $timed_out = 1; last }
            next unless $sel->can_read($wait > 1 ? 1 : $wait);
            my $n = sysread($ofh, my $chunk, 65536);
            last unless $n;
            if ($max && length $out >= $max) { $cut = 1; next }
            $out .= $chunk;
            if ($max && length $out > $max) { $out = substr $out, 0, $max; $cut = 1 }
        }
        if ($timed_out) { kill 'TERM', -$pid; select undef, undef, undef, 1; kill 'KILL', -$pid }
    }
    else { $out = do { local $/; <$ofh> // '' } }
    close $ofh;
    my $exit = $timed_out ? 124 : $? == -1 ? 127 : ($? >> 8);
    $opt->{timed_out} = 1 if $timed_out;
    seek $efh, 0, 0;
    my $err;
    if (defined $opt->{max}) { read $efh, $err, $opt->{max} + 1; $err //= ''; if (length $err > $opt->{max}) { $err = substr $err, 0, $opt->{max}; $cut = 1 } }
    else { $err = do { local $/; <$efh> // '' } }
    $opt->{truncated} = 1 if $cut;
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


# ---- added with the module layer (0.2.0) -------------------------------------

# Column-aligned text table: table(\@header, \@row, \@row, ...) -> lines.
# a size as people write it ('500M', '2G', '1T', '1.5G', '10GB', '0') -> whole MB, or undef when it is not one: a bare
# number is MB; K M G T P E, with or without a B (or iB), any case; a fraction of a megabyte rounds up (512K is 1 MB), so
# nothing but 0 comes out as 0 (0 is every quota's word for unlimited)
my %SIZE_UNIT = (k => 1 / 1024, m => 1, g => 1024, t => 1024 ** 2, p => 1024 ** 3, e => 1024 ** 4);
sub parse_size ($s) {
    return undef unless defined $s && $s =~ /^\s*(\d+(?:\.\d+)?)\s*([kmgtpe])?(?:i?b)?\s*$/i;
    my $mb = $1 * $SIZE_UNIT{ lc($2 // 'm') };
    return $mb == int $mb ? int $mb : int($mb) + 1;
}
# and back to words: the largest unit that says it exactly, whole or to one decimal (2 GB, 1.5 TB, 1000 GB), else about one
# decimal of the largest unit it reaches (2.2 GB); megabytes under a gigabyte; 0 is 'unlimited'
my @SIZE_WORDS = ([ 1024 ** 4, 'EB' ], [ 1024 ** 3, 'PB' ], [ 1024 ** 2, 'TB' ], [ 1024, 'GB' ]);
sub size_text ($mb) {
    return 'unlimited' unless $mb;
    for my $u (@SIZE_WORDS) {
        next if $mb < $u->[0];
        my $n = $mb / $u->[0];
        return "$n $u->[1]" if $n == int $n || $n * 10 == int($n * 10);     # 2 GB, 1.5 TB, 1000 GB: exact
    }
    for my $u (@SIZE_WORDS) { return sprintf('%.1f %s', $mb / $u->[0], $u->[1]) if $mb >= $u->[0] }
    return "$mb MB";
}
# a byte count as people read it (what a mailbox or a folder holds): bytes under a kilobyte, KB under a megabyte, then size_text's
# words of the whole megabytes ("2.2 GB", "312 MB"); undef (never counted) is '?'
sub bytes_text ($bytes) {
    return '?' unless defined $bytes;
    return "$bytes B" if $bytes < 1024;
    return int($bytes / 1024) . ' KB' if $bytes < 1048576;
    return size_text(int($bytes / 1048576 + 0.5));
}
# a time as the API says it, ISO 8601 in UTC: unix seconds, or a database stamp ('2026-12-23 10:40:12+00', '2026-12-23 10:40:12.123456-06')
# -> '2026-12-23T10:40:12Z' (a stamp with an offset is moved to UTC: '2026-12-23 10:40:12-06' is 16:40:12Z); undef for nothing, anything else as it came
sub iso_time ($t) {
    return undef unless defined $t && length $t;
    return POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime $t) if $t =~ /^\d{9,}(?:\.\d+)?$/;
    if ($t =~ /^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)(?:\.\d+)?(?:([+-])(\d\d)(?::?(\d\d))?|Z)?$/) {
        my ($Y, $M, $D, $h, $m, $s, $sign, $oh, $om) = ($1, $2, $3, $4, $5, $6, $7, $8 // 0, $9 // 0);
        my $epoch = eval { Time::Local::timegm($s, $m, $h, $D, $M - 1, $Y) } // return "$t";
        $epoch -= ($sign eq '-' ? -1 : 1) * ($oh * 3600 + $om * 60) if defined $sign;
        return POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime $epoch);
    }
    return "$t";
}
# the quota every mailbox and every drive folder has unless the config or the account says otherwise (features.mail.quota,
# features.drive.quota, hearth mail|drive quota <email> <size>)
# A Mojolicious daemon keeps its listening sockets inheritable ($^F is raised while it listens), so every child it runs
# -- a verb under the fleet listener, exiftool under the drive, sendmail under the login -- would hold the socket too: ss
# names the child as the socket's user, and a child that outlives a restart keeps the port. Hooked on before_server_start
# (the acceptors exist a tick later): the listening sockets close on exec.
sub close_listeners_on_exec ($server) {
    $server->ioloop->next_tick(sub {
        for my $id (@{ $server->acceptors }) {
            my $acc = $server->ioloop->acceptor($id) or next;
            my $h = $acc->handle or next;
            fcntl($h, F_SETFD, FD_CLOEXEC);
        }
    });
    return;
}

use constant DEFAULT_QUOTA => '100G';   # every mailbox's and drive folder's limit unless features.<f>.quota says otherwise (a terabyte before; schema mail 006 / drive 009 kept it for the accounts of then)

sub table ($head, @rows) {
    my @w = map { length } @$head;
    for my $r (@rows) { for my $i (0 .. $#$r) { my $l = length($r->[$i] // ''); $w[$i] = $l if $l > $w[$i] } }
    my $fmt = join('  ', map { "%-$w[$_]s" } 0 .. $#w - 1) . "  %s";
    return map { sprintf($fmt, map { $_ // '' } @$_) =~ s/\s+$//r } $head, @rows;
}

# A secret lives in its own file (root, 0600), is read at use and is never put
# on a command line, in a log or in an error message. The error text names the
# file, never its content.
sub read_secret ($path) {
    die "secret file $path does not exist\n" unless -e $path;
    die "secret file $path is not a regular file\n" unless -f _;
    open my $fh, '<', $path or die "cannot read secret file $path: $!\n";
    local $/;
    my $s = <$fh> // '';
    close $fh;
    $s =~ s/\s+\z//;
    die "secret file $path is empty\n" unless length $s;
    return $s;
}

# Owner-only: the directory 0700, the file 0600.
sub write_secret ($path, $content) {
    my $dir = dirname($path);
    unless (-d $dir) {                  # a new directory is owner-only; an existing one keeps its mode
        make_path($dir, { mode => 0700 });   # (a daemon feature may have opened it to the hearth group)
        chmod 0700, $dir;
    }
    spew_atomic($path, "$content\n", 0600);
    return $path;
}

# A registrable domain or a host name: lower-case labels, at least two.
sub valid_hostname ($h) {
    return defined $h && !ref $h
        && $h =~ /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/ ? 1 : 0;
}
sub valid_domain ($d) { return valid_hostname($d) }

# A node's own label under base_domain: the first label of its hostname, lower-cased -- the fleet
# listener's certificate name is <label>.<base_domain>. A hostname that is not a DNS label gives 'node'.
sub node_label ($hostname) {
    my ($l) = lc($hostname // '') =~ /^\s*([a-z0-9-]+)/;
    return defined $l && $l =~ /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/ ? $l : 'node';
}

sub valid_ipv4 ($ip) {
    return 0 unless defined $ip && $ip =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
    return (grep { $_ > 255 } $1, $2, $3, $4) ? 0 : 1;
}

# An exception as a one-line message for people: trailing whitespace and any
# Carp "at FILE line N." suffix gone.
sub errmsg ($e) {
    $e = "$e";
    $e =~ s/\s+\z//;
    $e =~ s/\s*\bat \S+ line \d+\.?\s*\z//;
    return $e;
}

# A plain HTTP/1.1 GET to a local server for a given Host name (HTTP::Tiny cannot
# send a Host that differs from the URL): http_get(host => "webmail.example.com",
# path => "/", peer => "127.0.0.1", port => 80) -> { success, status, reason, headers, content }.
sub http_get (%o) {
    require IO::Socket::INET;
    require IO::Select;
    my $host = $o{host} // die "http_get: host required\n";
    my $path = $o{path} // '/';
    my %peer = (PeerAddr => $o{peer} // '127.0.0.1', PeerPort => $o{port} // ($o{ssl} ? 443 : 80), Proto => 'tcp', Timeout => $o{timeout} // 5);
    # ssl: a liveness probe of this node's own :443 -- the certificate itself is the certificates feature's business
    my $sock = $o{ssl} ? do { require IO::Socket::SSL; IO::Socket::SSL->new(%peer, SSL_verify_mode => 0, SSL_hostname => $host) }
                       : IO::Socket::INET->new(%peer)
        or return { success => 0, status => 599, reason => 'cannot connect: ' . ($@ || ($o{ssl} && $IO::Socket::SSL::SSL_ERROR) || 'no answer'), content => '' };
    print {$sock} "GET $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: hearth\r\nConnection: close\r\n\r\n";
    my $buf = '';
    my $sel = IO::Select->new($sock);
    while (($o{ssl} && $sock->pending) || $sel->can_read($o{timeout} // 5)) {
        my $n = $sock->sysread(my $chunk, 65536);
        last unless $n;
        $buf .= $chunk;
        last if length $buf > ($o{max} // 1_000_000);
    }
    close $sock;
    my ($head, $body) = split /\r?\n\r?\n/, $buf, 2;
    my ($status, $reason) = ($head // '') =~ m{^HTTP/1\.[01] (\d{3}) ?(.*)} ? ($1, $2) : (599, 'no HTTP response');
    my %h;
    for (split /\r?\n/, $head // '') { $h{lc $1} = $2 if /^([^:\s]+):\s*(.*)$/ }
    return { success => ($status >= 200 && $status < 300 ? 1 : 0), status => $status + 0, reason => $reason, headers => \%h, content => $body // '' };
}

# the container kind this box runs in ('lxc', 'systemd-nspawn', ...) as systemd records it in /run/systemd/container, or
# undef on bare metal and in a VM; HEARTH_CONTAINER sets it for tests (an empty value: not a container)
sub in_container () {
    return (length $ENV{HEARTH_CONTAINER} ? $ENV{HEARTH_CONTAINER} : undef) if exists $ENV{HEARTH_CONTAINER};
    return undef unless -f '/run/systemd/container';
    my $k = eval { slurp('/run/systemd/container') } // '';
    $k =~ s/\s+//g;
    return length $k ? $k : undef;
}

1;
