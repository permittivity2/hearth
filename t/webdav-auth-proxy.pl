#!/usr/bin/perl
# webdav-auth-proxy.pl -- a loopback proxy for a test tool that wants the password on its command line (litmus): every
# request is forwarded to the target with an Authorization header read from a file (0600), so the credential is never on
# a command line or in a process list. Sandbox test runs only; nothing under t/ is shipped.
#
#   t/webdav-auth-proxy.pl --listen http://127.0.0.1:8090 --target http://127.0.0.1:8088 --netrc ~/.netrc --machine 127.0.0.1
#
# --netrc: the file with `machine <m> login <user> password <pw>` lines; --machine picks the line. Bodies are buffered
# (litmus' are small); hrefs in answers are passed through untouched (the daemon writes paths, not hosts).
use v5.36;
use Getopt::Long;
use Mojolicious::Lite -signatures;
use Mojo::UserAgent;
use Mojo::Util qw(b64_encode);

my %o = (listen => 'http://127.0.0.1:8090', target => 'http://127.0.0.1:8088', machine => '127.0.0.1');
GetOptions(\%o, 'listen=s', 'target=s', 'netrc=s', 'machine=s') or die "usage\n";
die "--netrc <file> is needed\n" unless defined $o{netrc};
my ($user, $pw);
open my $fh, '<', $o{netrc} or die "$o{netrc}: $!\n";
while (<$fh>) { if (/^machine\s+\Q$o{machine}\E\s+login\s+(\S+)\s+password\s+(\S+)/) { ($user, $pw) = ($1, $2); last } }
close $fh;
die "no line for machine $o{machine} in $o{netrc}\n" unless defined $pw;
my $cred = 'Basic ' . b64_encode("$user:$pw", '');
my $ua = Mojo::UserAgent->new(max_redirects => 0, inactivity_timeout => 120);
$ua->max_response_size(0);

app->log->level('info');
app->hook(after_build_tx => sub ($tx, $app) { $tx->req->max_message_size(0) });
any '/*rel' => { rel => '' } => sub ($c) {
    my $req = $c->req;
    my $url = Mojo::URL->new($o{target});
    $url->path($req->url->path->to_string);
    $url->query($req->url->query);
    my $tx = $ua->build_tx($req->method => $url);
    for my $name (@{ $req->headers->names }) {
        next if lc($name) =~ /^(?:host|authorization|connection|content-length|transfer-encoding|expect)$/;
        $tx->req->headers->header($name => $req->headers->header($name));
    }
    $tx->req->headers->authorization($cred);
    $tx->req->body($req->body);
    $c->render_later;
    $ua->start($tx => sub ($ua, $tx) {
        my $res = $tx->res;
        $c->res->code($res->code // 502);
        for my $name (@{ $res->headers->names }) {
            next if lc($name) =~ /^(?:connection|transfer-encoding|content-length|server|date)$/;
            $c->res->headers->header($name => $res->headers->header($name));
        }
        $c->res->body($res->body);
        $c->rendered;
    });
};
app->start('daemon', '-l', $o{listen});
