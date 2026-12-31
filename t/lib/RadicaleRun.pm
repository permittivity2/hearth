package RadicaleRun;
use v5.36;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use IO::Socket::INET ();
use POSIX ();
use Time::HiRes ();

# A throwaway Radicale for the tests that must see what the real server sees (t/110-contacts-hardening-*.t): Radicale 3.x
# started on a loopback port of its own with the config Hearth renders for the calendar feature (Hearth::Calendar::
# render_config: http_x_remote_user, owner_only, multifilesystem) over a temporary collections directory, stopped and removed
# when the object goes. Found where it is: the system's python3 (`python3 -c 'import radicale'`), or the directory
# $ENV{RADICALE_PYTHONPATH} names (a python3-radicale package extracted with dpkg -x). Nothing is installed.
#
#   my $rad = RadicaleRun->start or plan skip_all => RadicaleRun->why;     # undef when no Radicale is found
#   $rad->base          'http://127.0.0.1:NNNNN'
#   $rad->dir           the collections directory (Radicale's filesystem_folder: what HEARTH_RADICALE_DIR names)
#   $rad->log           the text of its log so far
#   $rad->stop

my $why = 'no Radicale here (apt install python3-radicale, or RADICALE_PYTHONPATH=<dir with radicale/ and vobject/>)';
sub why { return $why }

sub _python () {
    for my $pp ($ENV{RADICALE_PYTHONPATH}, undef) {
        my @env = defined $pp ? ("PYTHONPATH=$pp") : ();
        my $ok = system('env', @env, 'python3', '-c', 'import radicale, vobject') == 0;
        return ($pp) if $ok;
    }
    return ();
}
sub available { my @p = _python(); return @p ? 1 : 0 }

sub _free_port () {
    my $s = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp') or die "no port: $!\n";
    my $p = $s->sockport; close $s; return $p;
}
sub start ($class, %o) {
    my @py = _python();
    return undef unless @py;
    my $pp = $py[0];
    my $root = $o{dir} // tempdir(CLEANUP => 1);
    my $coll = "$root/collections";
    make_path("$coll/collection-root");
    my $port = _free_port();
    my $conf = "$root/radicale.conf";
    open my $cf, '>', $conf or die "$conf: $!\n";
    print {$cf} <<"EOT";
[server]
hosts = 127.0.0.1:$port
max_connections = 20
max_content_length = 100000000
timeout = 30

[auth]
type = http_x_remote_user

[rights]
type = owner_only

[storage]
type = multifilesystem
filesystem_folder = $coll

[web]
type = internal

[logging]
level = warning
EOT
    close $cf;
    my $log = "$root/radicale.log";
    my $pid = fork // die "fork: $!\n";
    if (!$pid) {
        open STDOUT, '>', $log; open STDERR, '>&', \*STDOUT;
        $ENV{PYTHONPATH} = $pp if defined $pp;
        POSIX::setsid();
        { no warnings 'exec'; exec 'python3', '-m', 'radicale', '--config', $conf; }
        POSIX::_exit(127);
    }
    my $self = bless { pid => $pid, port => $port, dir => $coll, root => $root, log => $log }, $class;
    for (1 .. 100) {
        last if IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'tcp', Timeout => 1);
        if (waitpid($pid, POSIX::WNOHANG()) == $pid) { $why = 'Radicale would not start: ' . substr($self->log, 0, 500); return undef }
        Time::HiRes::sleep(0.1);
    }
    return $self;
}
sub base ($self) { return "http://127.0.0.1:$self->{port}" }
sub dir ($self) { return $self->{dir} }
sub log ($self) { open my $fh, '<', $self->{log} or return ''; local $/; return scalar <$fh> }
sub stop ($self) {
    return unless $self->{pid};
    kill 'TERM', $self->{pid};
    for (1 .. 50) { last if waitpid($self->{pid}, POSIX::WNOHANG()) == $self->{pid}; Time::HiRes::sleep(0.1) }
    kill 'KILL', $self->{pid}; waitpid($self->{pid}, 0);
    delete $self->{pid};
}
sub DESTROY ($self) { $self->stop }

1;
