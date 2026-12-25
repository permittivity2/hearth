#!/usr/bin/perl
# webdav-fake-server.pl -- run Hearth::WebDAV::App over the in-memory row store (t/lib/FakeDriveStore.pm) for a
# sandbox proof with cadaver, litmus, davfs2 and curl, before the real Hearth::Drive::Store lands. Nothing under t/
# is shipped.
#
#   t/webdav-fake-server.pl --root /srv/hearth/drive --listen http://127.0.0.1:8088 --accel 1 \
#       --passwords /path/to/passwords --tokens /path/to/tokens [--account 9001]
#
# --passwords: a file (0600) of `email:password` lines the fake login accepts; --tokens: a file of `token:scope` lines
# (scope read|write) resolved as personal API tokens of the one account; --account: the account id the files live
# under (<root>/<id>/...); --accel 0 serves the bytes itself (no nginx in front), 1 answers X-Accel-Redirect for
# nginx's /_blob/ location; --anonymous: a request without an Authorization header is given the first password
# file entry's credential server-side, for a tool (litmus) that would otherwise want the password on its command
# line -- loopback test runs only. Credentials never on the command line.
use v5.36;
use FindBin ();
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use Getopt::Long;
use Mojo::Server::Daemon;
use Mojo::Util qw(b64_decode);
require Hearth::WebDAV::App;
require FakeDriveStore;

my %o = (listen => 'http://127.0.0.1:8088', accel => 1, account => 9001, quota => 0, max_file_mb => 64);
GetOptions(\%o, 'root=s', 'listen=s', 'accel=i', 'account=i', 'passwords=s', 'tokens=s', 'quota=s', 'max_file_mb=i', 'tree', 'anonymous') or die "usage\n";
die "--root <dir> is needed\n" unless defined $o{root};
my (%pw, %tok);
if ($o{passwords}) { open my $fh, '<', $o{passwords} or die "$o{passwords}: $!\n"; while (<$fh>) { chomp; next unless /\S/; my ($u, $p) = split /:/, $_, 2; $pw{lc $u} = $p } close $fh }
if ($o{tokens}) { open my $fh, '<', $o{tokens} or die "$o{tokens}: $!\n"; while (<$fh>) { chomp; next unless /\S/; my ($t, $s) = split /:/, $_, 2; $tok{$t} = $s // 'write' } close $fh }
my ($email) = sort keys %pw;
$email //= 'someone@example.com';

{
    package FakeIdentity;
    sub new ($class, %a) { return bless {%a}, $class }
    sub api_token_resolve ($self, $raw) { my $s = $tok{$raw // ''} or return undef; return { account_id => $o{account}, email => $email, display_name => 'Fake', status => 'active', roles => ['user'], kind => 'personal', scope => $s, name => 'fake', expires_at => '2027-01-01 00:00:00+00' } }
    sub list ($self, %x) { return [ { account_id => $o{account}, email => $email, status => 'active' } ] }
    sub count_sessions ($self) { return 1 }
}

my $app = Hearth::WebDAV::App->new;
$app->hearth({ base_domain => 'example.com', features => { webdav => {}, drive => { root => $o{root}, quota => $o{quota}, max_file_mb => $o{max_file_mb} }, login => {}, identity => {}, web => {} } });
my $store = FakeDriveStore->new(root => $o{root});
$store->set_layout($o{account}, 'tree') if $o{tree};
$app->identity(FakeIdentity->new);
$app->store($store);
$app->accel($o{accel});
$app->auth_check(sub ($authorization) {
    my ($cred) = ($authorization // '') =~ /^Basic\s+(\S+)/ or return { status => 401, headers => {} };
    my ($u, $p) = split /:/, (b64_decode($cred) // ''), 2;
    return { status => 401, headers => {} } unless defined $p && defined $pw{ lc($u // '') } && $pw{ lc $u } eq $p;
    return { status => 200, headers => { 'X-Hearth-Account' => $o{account}, 'X-Hearth-Email' => lc $u, 'X-Hearth-Roles' => 'user' } };
});
if ($o{anonymous}) {
    die "--anonymous needs a --passwords file with one entry\n" unless %pw;
    my $cred = 'Basic ' . Mojo::Util::b64_encode("$email:$pw{$email}", '');
    $app->hook(before_dispatch => sub ($c) { $c->req->headers->authorization($cred) unless $c->req->headers->authorization });
    # the app judges a PUT on the body event already (put_begin): the credential must be there first, so this listener goes ahead of its
    $app->hook(after_build_tx => sub ($tx, $a) {
        my $content = $tx->req->content;
        my @after = @{ $content->subscribers('body') };
        $content->unsubscribe('body');
        $content->on(body => sub ($content) { $tx->req->headers->authorization($cred) unless $tx->req->headers->authorization });
        $content->on(body => $_) for @after;
    });
}
$app->log->level('info');
$app->log->info("fake webdav: root $o{root}, account $o{account}, accel $o{accel}, " . scalar(keys %pw) . ' password(s), ' . scalar(keys %tok) . ' token(s), listening on ' . $o{listen});
Mojo::Server::Daemon->new(app => $app, listen => [ $o{listen} ])->run;
