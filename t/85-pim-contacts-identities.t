# The PIM gaps the phone apps found, API first (docs/api.md, docs/contacts.md "The photo", docs/webmail.md "Your identities,
# over the API and on the account page", docs/ai.md "Your AI approvals", docs/search.md "Ask over the API"):
# (1) the contacts app's JSON family with a fake CardDAV client: the trash emptied and one card destroyed for good (confirm
#     asked for), the photo as bytes, set three ways (the image as the body, a multipart part, base64 in JSON), refused when it
#     is no image or too big, taken off, and `photo` on create and update;
# (2) the API: the five new contacts abilities relayed with what they need, the search's ai switch in the query, the index;
# (3) the search app: hits carry the handles of their own abilities, and Ask over the API (ai=1) -- off, no agreement (409 with
#     the notice), answered;
# (4) on a throwaway PostgreSQL (skipped where none can be made): Roundcube's identities through Hearth::Webmail::Identities as
#     the suite's own role after the webmail's grants (list with the sync first, create, update, the default, remove that stays
#     removed, the rules in words), the API's mail-identity-* and their audit, the AI approvals (Hearth::AI::Consents and
#     ai-consents | ai-consent-agree | ai-consent-withdraw: the four uses, stale words refused, each record where its feature
#     keeps it), blocked-list's `why` and `q`, and the account page's "Your identities" and "AI approvals".
use v5.36;
use utf8;
use Test::More;
use FindBin ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use IO::Socket::IP;
use MIME::Base64 ();
use JSON::PP ();
use Hearth;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{MOJO_LOG_LEVEL} = 'fatal';
require Hearth::Contacts::App;
require Hearth::Calendar::DAV;
require Hearth::API::App;
require Hearth::API::Relay;
require Hearth::Search::App;
require Hearth::Search::AI;
require Mojo::IOLoop;
require Mojo::Server::Daemon;
require Mojo::JSON;

my $PNG = "\x89PNG\r\n\x1a\n" . ("\0" x 40);
my $JPG = "\xFF\xD8\xFF\xE0" . ('j' x 60);

# ================================================================================================================
# (1) the contacts app
# ================================================================================================================
{
    package FakeDAV;
    sub new { bless { acct => {}, calls => [], seq => 0 }, shift }
    sub base ($self) { 'http://fake:5232' }
    sub ping ($self) { 1 }
    sub add_book ($self, $email, $slug, %o) { $self->{acct}{$email}{$slug} = { name => $o{name} // ucfirst $slug, items => {} } }
    sub add ($self, $email, $slug, $file, $vcf) { $self->{acct}{$email}{$slug}{items}{$file} = { vcf => $vcf, etag => '"e' . ++$self->{seq} . '"' } }
    sub files ($self, $email, $slug) { return sort keys %{ $self->{acct}{$email}{$slug}{items} // {} } }
    sub item ($self, $email, $slug, $file) { return $self->{acct}{$email}{$slug}{items}{$file} }
    sub _href ($email, $slug, $file = undef) { return '/' . Hearth::Calendar::DAV::esc($email) . "/$slug/" . (defined $file ? Hearth::Calendar::DAV::esc($file) : '') }
    sub _split ($self, $email, $href) { my ($u, $slug, $file) = $href =~ m{^/([^/]+)/([^/]+)/([^/]*)$} or return (); return () unless Hearth::Calendar::DAV::unesc($u) eq lc $email; return ($slug, Hearth::Calendar::DAV::unesc($file)) }
    sub addressbooks ($self, $email) { my $x = $self->{acct}{ lc $email } // {}; return [ sort { lc $a->{name} cmp lc $b->{name} } map { { href => _href(lc $email, $_), slug => $_, name => $x->{$_}{name} } } keys %$x ] }
    sub cards ($self, $email, $href) {
        my ($slug) = $self->_split($email, $href) or die "no such address book\n";
        my $b = $self->{acct}{ lc $email }{$slug} or die "404\n";
        return [ map { { href => _href(lc $email, $slug, $_), etag => $b->{items}{$_}{etag}, vcf => $b->{items}{$_}{vcf} } } sort keys %{ $b->{items} } ];
    }
    sub get ($self, $email, $href) { my ($slug, $file) = $self->_split($email, $href) or return undef; my $it = $self->{acct}{ lc $email }{$slug}{items}{$file} or return undef; return { etag => $it->{etag}, ics => $it->{vcf} } }
    sub put ($self, $email, $href, $vcf, %o) {
        push @{ $self->{calls} }, [ 'PUT', $href ];
        my ($slug, $file) = $self->_split($email, $href) or die "403\n";
        my $b = $self->{acct}{ lc $email }{$slug} or die "404\n";
        my $it = $b->{items}{$file};
        return { status => 412, stale => 1 } if $o{create} && $it;
        return { status => 412, stale => 1 } if defined $o{etag} && (!$it || $it->{etag} ne $o{etag});
        $b->{items}{$file} = { vcf => $vcf, etag => '"e' . ++$self->{seq} . '"' };
        return { status => ($it ? 204 : 201), etag => $b->{items}{$file}{etag} };
    }
    sub delete ($self, $email, $href, %o) {
        push @{ $self->{calls} }, [ 'DELETE', $href ];
        my ($slug, $file) = $self->_split($email, $href) or die "403\n";
        my $it = $self->{acct}{ lc $email }{$slug}{items}{$file} or return { status => 404, gone => 1 };
        return { status => 412, stale => 1 } if defined $o{etag} && $it->{etag} ne $o{etag};
        delete $self->{acct}{ lc $email }{$slug}{items}{$file};
        return { status => 200 };
    }
    sub mkaddressbook ($self, $email, $href, $name) { my ($slug) = $href =~ m{/([^/]+)/$}; return { status => 405, exists => 1 } if $self->{acct}{ lc $email }{$slug}; $self->add_book(lc $email, $slug, name => $name); return { status => 201 } }
}
my $dav = FakeDAV->new;
my $me = 'ann@home.test';
sub card ($uid, $fn, @more) { return join '', map { "$_\r\n" } 'BEGIN:VCARD', 'VERSION:3.0', "UID:$uid", "FN:$fn", @more, 'END:VCARD' }
$dav->add_book($me, 'contacts', name => 'Contacts');
$dav->add_book($me, 'trash', name => 'Trash');
$dav->add($me, 'contacts', 'ann.vcf', card('ann', 'Ann Other', 'EMAIL:ann@example.com'));
$dav->add($me, 'contacts', 'linked.vcf', card('linked', 'Link Person', 'PHOTO;VALUE=uri:https://pics.example/l.jpg'));
$dav->add($me, 'trash', 'old1.vcf', card('old1', 'Old One', 'X-HEARTH-TRASHED:2026-12-01T00:00:00Z'));
$dav->add($me, 'trash', 'old2.vcf', card('old2', 'Old Two', 'X-HEARTH-TRASHED:2026-12-02T00:00:00Z'));
$dav->add($me, 'trash', 'old3.vcf', card('old3', 'Old Three', 'X-HEARTH-TRASHED:2026-12-03T00:00:00Z'));
my $c = Test::Mojo->new('Hearth::Contacts::App');
$c->app->hearth({ base_domain => 'home.test', features => { contacts => {}, calendar => { enabled => 1 }, login => { enabled => 1 } } });
$c->app->dav($dav);
$c->ua->max_redirects(0);
$c->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'contacts.home.test'); $tx->req->headers->header('X-Hearth-Email' => $me); $tx->req->headers->header('X-Hearth-Account' => 7) });
my %O = (Origin => 'https://contacts.home.test');

# the trash for good
$c->get_ok('/api/trash')->status_is(200)->json_is('/total' => 3);
$c->delete_ok('/api/trash/old1' => \%O)->status_is(400)->json_like('/error' => qr/confirm=true/, 'one card for good: confirm asked for');
$c->delete_ok('/api/trash/ann?confirm=true' => \%O)->status_is(404)->json_like('/error' => qr/not in the trash/, 'a live card is not destroyed: the trash first');
$c->delete_ok('/api/trash/old1?confirm=true' => \%O)->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/uid' => 'old1')->json_is('/deleted' => Mojo::JSON->true);
is_deeply [ $dav->files($me, 'trash') ], [ 'old2.vcf', 'old3.vcf' ], 'old1 is gone from the server';
$c->delete_ok('/api/trash/old1?confirm=true' => \%O)->status_is(404, 'twice: not there any more');
$c->post_ok('/api/trash/empty' => \%O => json => {})->status_is(400)->json_like('/error' => qr/send confirm=true/, 'emptying: confirm asked for');
$c->post_ok('/api/trash/empty' => \%O => json => { confirm => Mojo::JSON->false })->status_is(400, 'confirm false is no confirm');
is scalar(() = $dav->files($me, 'trash')), 2, 'nothing deleted without it';
$c->post_ok('/api/trash/empty' => { Origin => 'https://evil.test' } => json => { confirm => Mojo::JSON->true })->status_is(403, 'from elsewhere: refused');
$c->post_ok('/api/trash/empty' => \%O => json => { confirm => Mojo::JSON->true })->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/deleted' => 2)->json_is('/failed' => 0);
is_deeply [ $dav->files($me, 'trash') ], [], 'the trash is empty';
$c->post_ok('/api/trash/empty?confirm=true' => \%O)->status_is(200)->json_is('/deleted' => 0, 'confirm in the query too; an empty trash: nothing to do');
is scalar(() = $dav->files($me, 'contacts')), 2, 'the live cards untouched';

# the photo
$c->get_ok('/api/contacts/ann/photo')->status_is(404)->json_is('/error' => 'This contact has no photo.');
$c->get_ok('/api/contacts/linked/photo')->status_is(404)->json_is('/uri' => 'https://pics.example/l.jpg', 'a photo at a link: 404 with the link');
$c->get_ok('/api/contacts/nobody/photo')->status_is(404)->json_is('/error' => 'No such contact.');
$c->put_ok('/api/contacts/ann/photo' => { %O, 'Content-Type' => 'image/png' } => $PNG)->status_is(200)->json_is('/uid' => 'ann')->json_is('/photo/mime' => 'image/png')->json_is('/photo/bytes' => length $PNG)->json_like('/etag' => qr/^"e\d+"$/);
like $dav->item($me, 'contacts', 'ann.vcf')->{vcf}, qr/^PHOTO;ENCODING=b;TYPE=PNG:/m, 'written onto the card as a phone stores it (vCard 3.0)';
$c->get_ok('/api/contacts/ann/photo')->status_is(200)->content_type_is('image/png')->header_is('Cache-Control' => 'private, no-store');
is $c->tx->res->body, $PNG, 'the bytes back, the same';
$c->put_ok('/api/contacts/ann/photo' => \%O => form => { file => { content => $JPG, filename => 'ann.jpg', 'Content-Type' => 'image/jpeg' } })->status_is(200)->json_is('/photo/mime' => 'image/jpeg', 'a multipart part `file`');
$c->get_ok('/api/contacts/ann/photo')->status_is(200)->content_type_is('image/jpeg'); is $c->tx->res->body, $JPG;
$c->put_ok('/api/contacts/ann/photo' => \%O => json => { data => 'data:image/png;base64,' . MIME::Base64::encode_base64($PNG, '') })->status_is(200)->json_is('/photo/mime' => 'image/png', 'JSON: a data: URI');
$c->put_ok('/api/contacts/ann/photo' => \%O => json => { data => MIME::Base64::encode_base64($JPG) })->status_is(200)->json_is('/photo/mime' => 'image/jpeg', 'JSON: plain base64 (line breaks and all)');
$c->put_ok('/api/contacts/ann/photo' => { %O, 'Content-Type' => 'text/plain' } => 'not an image')->status_is(400)->json_is('/error' => 'The photo must be a JPEG, PNG, GIF or WebP image.');
$c->put_ok('/api/contacts/ann/photo' => { %O, 'Content-Type' => 'image/jpeg' } => "\xFF\xD8\xFF" . ('x' x (2 * 1024 * 1024)))->status_is(400)->json_is('/error' => 'The photo is too big (2 MB at most).');
$c->put_ok('/api/contacts/ann/photo' => \%O => json => { data => '!!!' })->status_is(400)->json_is('/error' => 'photo is not base64');
$c->put_ok('/api/contacts/ann/photo' => \%O => json => { nothing => 1 })->status_is(400)->json_like('/error' => qr/"data"/);
$c->put_ok('/api/contacts/ann/photo' => { %O, 'Content-Type' => 'image/png' } => '')->status_is(400)->json_is('/error' => 'The photo is empty.');
$c->get_ok('/api/contacts/ann/photo')->status_is(200)->content_type_is('image/jpeg', 'a refused photo changes nothing');
$c->delete_ok('/api/contacts/ann/photo' => \%O)->status_is(200)->json_is('/photo' => undef);
unlike $dav->item($me, 'contacts', 'ann.vcf')->{vcf}, qr/PHOTO/, 'off the card';
$c->get_ok('/api/contacts/ann/photo')->status_is(404);
$c->get_ok('/api/contacts/ann')->status_is(200)->json_is('/has_photo' => Mojo::JSON->false);
# `photo` on create and update
$c->post_ok('/api/contacts' => \%O => json => { name => 'Pic Person', photo => MIME::Base64::encode_base64($PNG, '') })->status_is(201)->json_is('/has_photo' => Mojo::JSON->true)->json_is('/photo/mime' => 'image/png')->json_is('/photo/bytes' => length $PNG);
my $pic = $c->tx->res->json('/uid');
$c->post_ok('/api/contacts' => \%O => json => { name => 'Bad Pic', photo => MIME::Base64::encode_base64('plain text', '') })->status_is(400)->json_is('/error' => 'The photo must be a JPEG, PNG, GIF or WebP image.');
$c->post_ok('/api/contacts' => \%O => json => { name => 'Bad Pic', photo => [1] })->status_is(400)->json_like('/error' => qr/^photo is base64/);
$c->patch_ok("/api/contacts/$pic" => \%O => json => { title => 'Painter' })->status_is(200)->json_is('/has_photo' => Mojo::JSON->true, 'no photo key: the photo stays');
$c->patch_ok("/api/contacts/$pic" => \%O => json => { photo => { data => MIME::Base64::encode_base64($JPG, '') } })->status_is(200)->json_is('/photo/mime' => 'image/jpeg', '{ data } replaces it');
$c->patch_ok("/api/contacts/$pic" => \%O => json => { photo => undef })->status_is(200)->json_is('/has_photo' => Mojo::JSON->false)->json_is('/photo' => undef, 'photo: null takes it off');

# ================================================================================================================
# (2) the API: relayed
# ================================================================================================================
{
    package FakeStore;
    my %ann = (account_id => 1, email => 'ann@example.com', display_name => 'Ann', roles => ['user'], status => 'active', expires_at => '2027-01-01 00:00:00+00');
    sub new { bless { tokens => { ('r' x 48) => { %ann, kind => 'personal', scope => 'read', name => 'phone', session_id => undef },
                                  ('w' x 48) => { %ann, kind => 'session', scope => 'write', name => undef, session_id => 's1' } } }, shift }
    sub api_token_resolve ($self, $raw) { my $t = $self->{tokens}{$raw} or return undef; return { %$t } }
    sub _audit ($self, @a) { 1 }
    sub count_sessions ($self) { 1 }
    sub dbh { undef }
    package FakeApps;
    use Mojo::Base 'Mojolicious', -signatures;
    our @SEEN;
    sub startup ($self) {
        $self->mode('production');
        $self->routes->any('/*whatever' => { whatever => '' } => sub ($c) {
            my $req = $c->req;
            push @SEEN, { method => $req->method, path => $req->url->path->to_string, query => $req->url->query->to_string, ct => $req->headers->content_type, body => $req->body,
                          uploads => [ map { { name => $_->name, filename => $_->filename, size => $_->size } } @{ $req->uploads } ] };
            if ($SEEN[-1]{path} =~ m{/photo$} && $req->method eq 'GET') { $c->res->headers->content_type('image/png'); return $c->render(data => $PNG) }
            return $c->render(json => { seen => { method => $SEEN[-1]{method}, path => $SEEN[-1]{path}, query => $SEEN[-1]{query} } });
        });
    }
}
sub free_port () { my $s = IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => 0, Listen => 1, ReuseAddr => 1) or die "no port: $@"; my $p = $s->sockport; close $s; return $p }
my $port = free_port();
my $fake = Mojo::Server::Daemon->new(app => FakeApps->new, listen => [ "http://127.0.0.1:$port" ], silent => 1)->start;
my $t = Test::Mojo->new('Hearth::API::App');
$t->ua->ioloop(Mojo::IOLoop->singleton); $t->ua->server->ioloop(Mojo::IOLoop->singleton);
my $app = $t->app;
$app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } });
$app->identity(FakeStore->new);
$app->relay(Hearth::API::Relay->new(app => $app, scheme => 'http', port => $port, nodes_for => sub ($f) { [ { address => '127.0.0.1', name => 'node-a' } ] }));
my %R = (Authorization => 'Bearer ' . ('r' x 48)); my %W = (Authorization => 'Bearer ' . ('w' x 48));
sub seen () { return $FakeApps::SEEN[-1] }

$t->get_ok('/api/v1' => \%R)->status_is(200);
my %idx = map { $_->{id} => $_ } @{ $t->tx->res->json->{abilities} };
is $idx{'contacts-empty-trash'}{path}, '/api/v1/contacts/trash/empty'; is $idx{'contacts-empty-trash'}{method}, 'POST';
is $idx{'contacts-destroy'}{path}, '/api/v1/contacts/trash/{uid}'; is $idx{'contacts-destroy'}{method}, 'DELETE';
is $idx{'contacts-photo'}{path}, '/api/v1/contacts/{uid}/photo'; is $idx{'contacts-set-photo'}{method}, 'PUT'; is $idx{'contacts-remove-photo'}{method}, 'DELETE';
is_deeply [ map { $_->{name} } grep { ($_->{type} // '') eq 'file' } @{ $idx{'contacts-set-photo'}{params} } ], ['file'], 'set-photo: the part `file`';
ok scalar(grep { $_->{name} eq 'photo' } @{ $idx{'contacts-create'}{params} }), 'contacts-create takes photo'; ok scalar(grep { $_->{name} eq 'photo' } @{ $idx{'contacts-update'}{params} }), '... and contacts-update';
ok $idx{$_}, "$_ in the index" for qw(mail-identity-list mail-identity mail-identity-create mail-identity-update mail-identity-delete ai-consents ai-consent-agree ai-consent-withdraw);
is $idx{'mail-identity'}{path}, '/api/v1/mail/identities/{id}'; is $idx{'ai-consent-agree'}{path}, '/api/v1/ai/consents/{use}';
ok scalar(grep { $_->{name} eq 'ai' } @{ $idx{search}{params} }), 'search takes ai';
$t->post_ok('/api/v1/contacts/trash/empty' => \%W => json => { confirm => Mojo::JSON->true })->status_is(200)->json_is('/seen/path' => '/api/trash/empty')->json_is('/seen/method' => 'POST');
is_deeply Mojo::JSON::decode_json(seen()->{body}), { confirm => Mojo::JSON->true }, 'the body as it came';
$t->delete_ok('/api/v1/contacts/trash/old%201?confirm=true' => \%W)->status_is(200)->json_is('/seen/path' => '/api/trash/old%201')->json_is('/seen/query' => 'confirm=true', 'the uid escaped, confirm in the query');
$t->get_ok('/api/v1/contacts/ann/photo' => \%R)->status_is(200)->content_type_is('image/png'); is $t->tx->res->body, $PNG, 'the image through, as bytes';
$t->put_ok('/api/v1/contacts/ann/photo' => { %W, 'Content-Type' => 'image/jpeg' } => $JPG)->status_is(200)->json_is('/seen/method' => 'PUT')->json_is('/seen/path' => '/api/contacts/ann/photo');
is seen()->{ct}, 'image/jpeg', 'the type'; is seen()->{body}, $JPG, 'the bytes as they came';
$t->put_ok('/api/v1/contacts/ann/photo' => \%W => form => { file => { content => $PNG, filename => 'a.png', 'Content-Type' => 'image/png' } })->status_is(200);
is_deeply seen()->{uploads}, [ { name => 'file', filename => 'a.png', size => length $PNG } ], 'a multipart part keeps its file';
$t->delete_ok('/api/v1/contacts/ann/photo' => \%W)->status_is(200)->json_is('/seen/method' => 'DELETE')->json_is('/seen/path' => '/api/contacts/ann/photo');
my $n = @FakeApps::SEEN;
$t->put_ok('/api/v1/contacts/ann/photo' => { %R, 'Content-Type' => 'image/jpeg' } => $JPG)->status_is(403)->json_is('/error' => 'this token may only read');
$t->post_ok('/api/v1/contacts/trash/empty' => \%R => json => {})->status_is(403);
is scalar(@FakeApps::SEEN), $n, 'a read token: nothing relayed';
$t->get_ok('/api/v1/search?q=butter&ai=1' => \%R)->status_is(200)->json_is('/seen/path' => '/api/search')->json_is('/seen/query' => 'q=butter&ai=1', 'ai rides in the query to the search app');
$fake->stop;

# ================================================================================================================
# (3) the search app: the handles, and Ask over the API
# ================================================================================================================
{
    package SIdentity;
    my $ann = { account_id => 1, email => 'ann@home.test', display_name => 'Ann', status => 'active', roles => 'user' };
    sub new { bless {}, shift }
    sub session ($self, $id) { return $id eq ('a' x 48) ? { session_id => $id, %$ann, expires_at => '2027-01-01' } : undef }
    sub touch_session { 1 }
    sub api_token_resolve ($self, $raw) { return undef }
    sub find ($self, $e) { return $ann }
    sub count_sessions { 1 }
    package SSources;
    sub new ($class, %o) { bless { %o }, $class }
    sub kinds ($self) { qw(contacts calendar) }
    sub has ($self, $k) { 1 }
    sub all ($self, $acct, $q, @k) { return { contacts => { hits => [ { kind => 'contact', title => 'Mom', id => 'c1', uid => 'c1', book_id => 'book', book => 'People', when => '', url => 'https://contacts.home.test/c/c1' } ], total => 1, error => undef },
                                              calendar => { hits => [ { kind => 'event', title => 'Dinner', id => 'e1', uid => 'e1', calendar_id => 'home', file => 'e1.ics', calendar => 'Home', when => '2026-12-24 18:00', url => 'x' } ], total => 1, error => undef } } }
    package SAI;
    sub new ($class, %o) { bless { st => { enabled => 1, configured => 1, consented => 0 }, %o }, $class }
    sub status ($self, $id) { return { %{ $self->{st} } } }
    sub ask ($self, $me, $q, $src, @k) { $self->{asked}++; return { state => 'answered', answer => 'Dinner is at Mom\'s.', cited => [ { kind => 'event', title => 'Dinner', source => 'calendar', n => 1, snippet_html => 1 } ], results => $src->all($me, $q, @k), kinds => ['calendar'], queries => ['dinner'] } }
}
my $s = Test::Mojo->new('Hearth::Search::App');
$s->app->hearth({ base_domain => 'home.test', features => { search => {}, login => {} } });
$s->app->identity(SIdentity->new); $s->app->sources('https', SSources->new);
my $sai = SAI->new; $s->app->ai($sai);
$s->ua->on(start => sub ($ua, $tx) { $tx->req->headers->cookie('hearth_session=' . ('a' x 48)); $tx->req->headers->header(Host => 'search.home.test') });
$s->get_ok('/api/search?q=dinner')->status_is(200)->json_is('/results/contacts/hits/0/id' => 'c1')->json_is('/results/contacts/hits/0/book_id' => 'book')
  ->json_is('/results/calendar/hits/0/calendar_id' => 'home')->json_is('/results/calendar/hits/0/file' => 'e1.ics')->json_hasnt('/answer', 'no ai: no answer');
$s->get_ok('/api/search?q=dinner&ai=1')->status_is(409)->json_is('/consent_required' => Mojo::JSON->true)->json_is('/use' => 'search')->json_like('/error' => qr/^Ask needs your agreement to the search's AI notice first: .*ai-consent-agree/)
  ->json_is('/sha' => Hearth::Search::AI::notice_sha256())->json_like('/notice' => qr/sends your data to an AI service/);
ok !$sai->{asked}, 'nothing asked before the agreement';
$sai->{st}{enabled} = 0;
$s->get_ok('/api/search?q=dinner&ai=1')->status_is(503)->json_like('/error' => qr/Ask \(the search's AI\) is off in this suite/);
$sai->{st} = { enabled => 1, configured => 0 };
$s->get_ok('/api/search?q=dinner&ai=1')->status_is(503)->json_like('/error' => qr/no AI service/);
$sai->{st} = { enabled => 1, configured => 1, consented => 1 };
$s->get_ok('/api/search?q=dinner&ai=true')->status_is(200)->json_is('/answer/state' => 'answered')->json_is('/answer/answer' => 'Dinner is at Mom\'s.')->json_is('/answer/cited/0/title' => 'Dinner')
  ->json_hasnt('/answer/cited/0/snippet_html')->json_is('/answer/queries' => ['dinner'])->json_is('/answer/sources' => ['calendar'])->json_is('/results/calendar/total' => 1, 'the results beside the answer');
is $sai->{asked}, 1, 'asked once';
$s->get_ok('/api/search?ai=1')->status_is(400)->json_is('/error' => 'q is required');

# the host Roundcube files a user under, from the config (Hearth::Webmail::Identities::roundcube_host)
{
    require Hearth::Webmail::Identities;
    my $rh = \&Hearth::Webmail::Identities::roundcube_host;
    is $rh->({ features => { webmail => { enabled => 1, mail_host => ' 10.0.0.41 ' } } }), '10.0.0.41', 'features.webmail.mail_host, trimmed';
    is $rh->({ features => { webmail => { mail_host => 'ssl://Mail.Example.com:993' } } }), 'mail.example.com', 'the bare host, as Roundcube keeps it (scheme and port dropped), even where the webmail is not enabled';
    is $rh->({ features => { webmail => { enabled => 1 }, mail => { enabled => 1, vip => '10.0.0.241' } } }), '10.0.0.241', 'the webmail with the mail pool here: its vip';
    is $rh->({ features => { webmail => { enabled => 1 }, mail => { enabled => 1 } } }), 'localhost', 'the mail feature here without a vip: localhost';
    is $rh->({ features => { api => {} } }), undef, 'nothing here says it';
}

# ================================================================================================================
# (4) on PostgreSQL: the identities, the AI approvals, the blocks, the account page
# ================================================================================================================
SKIP: {
    require Pg; no warnings 'once';
    my $pg = Pg::start(modules => [qw(identity search calendar contacts)]) or skip $Pg::why, 1;
    my $dbh = $pg->{dbh};
    require Hearth::Identity::Store; require Hearth::Identity::Password; require Hearth::Webmail; require Hearth::Webmail::Identities; require Hearth::AI::Consents;
    my $store = Hearth::Identity::Store->new(dbh => $dbh);
    my $pw = 'a long test password';
    my $ann = $store->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user']);
    my $bob = $store->create(email => 'bob@example.com', display_name => 'Bob', secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user']);
    $store->add_alias($ann, 'sales@example.net');
    $store->add_alias($ann, '@example.org');

    # Roundcube's database as its pgsql schema makes it, the function and the tag table as the webmail's apply makes them
    $dbh->do('CREATE DATABASE roundcube');
    (my $rdsn = $pg->{dsn}) =~ s/dbname=postgres/dbname=roundcube/;
    my $su = DBI->connect($rdsn, 'postgres', '', { RaiseError => 1, PrintError => 0, AutoCommit => 1 });
    $su->do('SET client_min_messages TO warning');
    $su->do($_) for split /;\n/, <<'SQL';
CREATE SEQUENCE users_seq INCREMENT BY 1 NO MAXVALUE NO MINVALUE CACHE 1;
CREATE TABLE users (
    user_id integer DEFAULT nextval('users_seq'::text) PRIMARY KEY,
    username varchar(128) DEFAULT '' NOT NULL,
    mail_host varchar(128) DEFAULT '' NOT NULL,
    created timestamp with time zone DEFAULT now() NOT NULL,
    last_login timestamp with time zone DEFAULT NULL,
    failed_login timestamp with time zone DEFAULT NULL,
    failed_login_counter integer DEFAULT NULL,
    "language" varchar(16),
    preferences text DEFAULT ''::text NOT NULL,
    CONSTRAINT users_username_key UNIQUE (username, mail_host)
);
CREATE SEQUENCE identities_seq START WITH 1 INCREMENT BY 1 NO MAXVALUE NO MINVALUE CACHE 1;
CREATE TABLE identities (
    identity_id integer DEFAULT nextval('identities_seq'::text) PRIMARY KEY,
    user_id integer NOT NULL REFERENCES users (user_id) ON DELETE CASCADE ON UPDATE CASCADE,
    changed timestamp with time zone DEFAULT now() NOT NULL,
    del smallint DEFAULT 0 NOT NULL,
    standard smallint DEFAULT 0 NOT NULL,
    name varchar(128) NOT NULL,
    organization varchar(128),
    email varchar(128) NOT NULL,
    "reply-to" varchar(128),
    bcc varchar(128),
    signature text,
    html_signature integer DEFAULT 0 NOT NULL
)
SQL
    $su->do(Hearth::Webmail::roundcube_identities_sql());
    # the suite's own role, with nothing in roundcube until the grants (CONNECT is PUBLIC's by default: taken away to prove the grant)
    $dbh->do("CREATE ROLE suite LOGIN PASSWORD 'x'");
    $dbh->do('REVOKE CONNECT ON DATABASE roundcube FROM PUBLIC');
    my $as_suite = sub { DBI->connect($rdsn, 'suite', 'x', { RaiseError => 1, PrintError => 0, AutoCommit => 1 }) };
    ok !eval { $as_suite->(); 1 }, 'before the grants: the suite\'s role cannot even connect';
    my $grant_probe = sub { ($su->selectrow_array(Hearth::Webmail::identities_grant_probe('suite')))[0] ? 1 : 0 };
    is $grant_probe->(), 0, 'the probe says not granted';
    $su->do($_) for grep { /\S/ } split /;\n/, Hearth::Webmail::identities_grant_sql('suite');
    is $grant_probe->(), 1, 'the grants as the webmail\'s apply makes them: the probe says granted';
    my $rc = $as_suite->();
    ok !eval { $rc->do('DELETE FROM identities'); 1 }, 'the role never deletes a row of Roundcube\'s';

    my $w = Hearth::Webmail::Identities->new(rc => $rc, store => $store);
    my $f = sub (%b) { Hearth::Webmail::Identities::fields({ %b }, create => (delete $b{_create} ? 1 : 0)) };
    my $err = sub ($code) { eval { $code->(); 1 } and return 'no error'; my ($st, $m) = Hearth::Webmail::Identities::failure($@); return "$st $m" };
    is $err->(sub { $w->list('ann@example.com') }), '409 No mail server is known for the webmail here (features.webmail.mail_host is not set, nobody has opened the webmail, and the fleet names no mail node): open the webmail once, then come back.', 'no Roundcube user, no mail server known: said in words';
    # Roundcube's first sign-in for bob: his user row and its own default identity
    my ($bu) = $su->selectrow_array("INSERT INTO users (username, mail_host, last_login) VALUES ('bob\@example.com', 'ssl://mail.example.com', now()) RETURNING user_id");
    $su->do("INSERT INTO identities (user_id, standard, name, email) VALUES (?, 1, 'Bob', 'bob\@example.com')", undef, $bu);
    # ann never opened the webmail: her user is made with the one mail server every other user has, then the sync fills her list
    my $l = $w->list('ann@example.com');
    my ($au) = $su->selectrow_array("SELECT user_id FROM users WHERE username = 'ann\@example.com'");
    ok $au, 'ann\'s Roundcube user made'; is +($su->selectrow_array('SELECT mail_host FROM users WHERE user_id = ?', undef, $au))[0], 'ssl://mail.example.com', '... with the suite\'s mail server, as her first sign-in would find it';
    is $l->{total}, 3, 'her three addresses: her own, the alias, the catch-all\'s'; is $l->{default}, 'ann@example.com', 'her own the default';
    is_deeply [ map { $_->{email} } @{ $l->{items} } ], [ 'ann@example.com', 'ann@example.org', 'sales@example.net' ], 'the default first, then by address';
    is $l->{items}[0]{default}, JSON::PP::true; is $l->{items}[1]{made_by}, 'hearth', 'made for her'; is $l->{items}[0]{name}, 'Ann', 'named with her display name';
    is $l->{synced}, 3, 'the sync ran first';
    is $w->list('ann@example.com')->{synced}, 0, 'again: nothing to sync';
    is $w->list('ann@example.com', q => 'SALES')->{total}, 1, 'q: by address, any case';
    is $w->list('ann@example.com', q => 'ann')->{total}, 3, 'q: by name too';
    is $w->list('ann@example.com', q => '%')->{total}, 0, 'a % is a character, not a wildcard';
    my $p = $w->list('ann@example.com', limit => 2); is scalar @{ $p->{items} }, 2; is $p->{next}, 2, 'paged';
    my ($sales) = grep { $_->{email} eq 'sales@example.net' } @{ $l->{items} };
    # update: the person's fields; the sync never writes over them
    my $u = $w->update('ann@example.com', $sales->{id}, $f->(name => '  Ann  Sales ', signature => "-- \r\nAnn\r\n", reply_to => 'help@example.net,  ann@example.com ', bcc => '', html_signature => JSON::PP::false, organization => 'Shop'));
    is $u->{name}, 'Ann Sales', 'the name, spaces folded'; is $u->{signature}, "-- \nAnn", 'the signature, line ends made plain'; is $u->{reply_to}, 'help@example.net, ann@example.com', 'two reply-to addresses';
    is $u->{organization}, 'Shop'; is $u->{made_by}, 'hearth', 'still the row Hearth made';
    $w->sync('ann@example.com');
    is $w->get('ann@example.com', $sales->{id})->{name}, 'Ann Sales', 'the sync keeps her name';
    my ($raw) = $su->selectrow_hashref('SELECT "reply-to" AS rt, signature FROM identities WHERE identity_id = ?', undef, $sales->{id});
    is $raw->{rt}, 'help@example.net, ann@example.com', 'in Roundcube\'s own row: "reply-to"'; is $raw->{signature}, "-- \nAnn", '... and the signature';
    # the default moves
    $u = $w->update('ann@example.com', $sales->{id}, $f->(default => JSON::PP::true));
    is $u->{default}, JSON::PP::true, 'sales is the default now';
    is_deeply $su->selectcol_arrayref('SELECT email FROM identities WHERE user_id = ? AND del = 0 AND standard = 1', undef, $au), ['sales@example.net'], 'one default, the old one let go';
    is $err->(sub { $w->update('ann@example.com', $sales->{id}, $f->(default => JSON::PP::false)) }), '400 This is your default identity: make another one the default instead.', 'the default is not undone by itself';
    is $err->(sub { $w->remove('ann@example.com', $sales->{id}) }), '409 This is your default identity: make another one the default first, then remove this one.', 'the default is not removed';
    # create, refusals, remove that stays removed
    my $shop = $w->create('ann@example.com', $f->(_create => 1, email => 'Shop@Ann.Example.com', name => 'Ann at the shop'));
    is $shop->{email}, 'shop@ann.example.com', 'made (lower-cased)'; is $shop->{made_by}, 'you', 'made by her'; is $shop->{default}, JSON::PP::false;
    is $err->(sub { $w->create('ann@example.com', $f->(_create => 1, email => 'shop@ann.example.com')) }), '409 You have an identity for shop@ann.example.com already: change that one.', 'no second live row of one address';
    is $err->(sub { $f->(_create => 1, name => 'x') }), '400 email is required: the address the identity writes from';
    is $err->(sub { $f->(email => 'not an address') }), '400 email is an address, like shop@you.example.com';
    is $err->(sub { $f->(reply_to => 'a@b.example, nope') }), '400 reply_to is an address (several with commas), or empty';
    is $err->(sub { $f->(name => 'x' x 129) }), '400 name is 128 characters at most';
    is $err->(sub { $f->(signature => 'x' x 20001) }), '400 the signature is 20000 characters at most';
    is $err->(sub { $f->(name => [1]) }), '400 name is text';
    is $err->(sub { Hearth::Webmail::Identities::fields('x') }), '400 the body must be a JSON object';
    is $err->(sub { $w->get('ann@example.com', 999999) }), '404 No such identity.';
    is $err->(sub { $w->get('bob@example.com', $shop->{id}) }), '404 No such identity.', 'one of another account\'s is none of yours';
    is $err->(sub { $w->update('ann@example.com', $shop->{id}, $f->(email => 'ann@example.org')) }), '409 You have an identity for ann@example.org already.', 'an address change into a live one';
    my ($org) = grep { $_->{email} eq 'ann@example.org' } @{ $w->list('ann@example.com')->{items} };
    ok $w->remove('ann@example.com', $org->{id}), 'the catch-all\'s identity removed';
    is $err->(sub { $w->get('ann@example.com', $org->{id}) }), '404 No such identity.', 'gone';
    is +($su->selectrow_array('SELECT del FROM identities WHERE identity_id = ?', undef, $org->{id}))[0], 1, 'removed the way Roundcube removes: del = 1';
    is $w->list('ann@example.com')->{synced}, 0, 'the sync does not bring it back (its tag remembers)';
    ok $w->remove('ann@example.com', $shop->{id}), 'her own one removed';
    is +($su->selectrow_array('SELECT count(*) FROM hearth_identities WHERE identity_id = ?', undef, $shop->{id}))[0], 1, 'and tagged, so it is never made for her';
    is $w->list('ann@example.com')->{total}, 2, 'two left';

    # ---- the API's mail-identity-*: the same code, the address held to the rule, audited
    my $ta = Test::Mojo->new('Hearth::API::App');
    $ta->app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {}, mail => { domains => ['example.net'] } } });
    $ta->app->identity($store);
    Hearth::Webmail::Identities->for_app($ta->app, $w);
    $dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/')");
    $ta->post_ok('/api/v1/auth/login' => json => { email => 'ann@example.com', password => $pw })->status_is(200);
    my %A = (Authorization => 'Bearer ' . $ta->tx->res->json('/token'));
    $ta->get_ok('/api/v1/mail/identities/list' => \%A)->status_is(200)->json_is('/total' => 2)->json_is('/default' => 'sales@example.net')->json_is('/items/0/email' => 'sales@example.net')->json_is('/items/0/default' => Mojo::JSON->true)
      ->json_is('/items/0/reply_to' => 'help@example.net, ann@example.com')->json_is('/items/0/html_signature' => Mojo::JSON->false)->json_like('/items/0/changed' => qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
    $ta->get_ok('/api/v1/mail/identities/list?q=ann%40example.com&limit=1' => \%A)->status_is(200)->json_is('/total' => 1)->json_is('/items/0/email' => 'ann@example.com');
    my $own_id = $ta->tx->res->json('/items/0/id');
    $ta->get_ok("/api/v1/mail/identities/$own_id" => \%A)->status_is(200)->json_is('/email' => 'ann@example.com')->json_is('/made_by' => 'hearth', 'her own: made for her by the sync (she never opened the webmail)');
    $ta->get_ok('/api/v1/mail/identities/abc' => \%A)->status_is(404);
    $ta->post_ok('/api/v1/mail/identities' => \%A => json => { email => 'stranger@elsewhere.example' })->status_is(400)->json_like('/error' => qr/^'stranger\@elsewhere\.example' is not one of your addresses: you may send only from ann\@example\.com, any address at ann\.example\.com/);
    $ta->post_ok('/api/v1/mail/identities' => \%A => json => { email => 'news@ann.example.com', signature => '-- news', default => Mojo::JSON->true })->status_is(201)->json_is('/email' => 'news@ann.example.com')->json_is('/name' => 'Ann', 'no name: the display name')->json_is('/default' => Mojo::JSON->true);
    my $news = $ta->tx->res->json('/id');
    $ta->post_ok('/api/v1/mail/identities' => \%A => json => {})->status_is(400)->json_is('/error' => 'email is required: the address the identity writes from');
    $ta->patch_ok("/api/v1/mail/identities/$news" => \%A => json => { name => 'Newsletter', bcc => 'archive@ann.example.com' })->status_is(200)->json_is('/name' => 'Newsletter')->json_is('/bcc' => 'archive@ann.example.com')->json_is('/signature' => '-- news', 'the rest kept');
    $ta->patch_ok("/api/v1/mail/identities/$news" => \%A => json => { email => 'x@elsewhere.example' })->status_is(400)->json_like('/error' => qr/is not one of your addresses/);
    $ta->delete_ok("/api/v1/mail/identities/$news" => \%A)->status_is(409, 'the default is not removed');
    $ta->patch_ok("/api/v1/mail/identities/$own_id" => \%A => json => { default => Mojo::JSON->true })->status_is(200)->json_is('/default' => Mojo::JSON->true);
    $ta->delete_ok("/api/v1/mail/identities/$news" => \%A)->status_is(200)->json_is('/removed' => Mojo::JSON->true)->json_is('/id' => $news);
    $ta->get_ok("/api/v1/mail/identities/$news" => \%A)->status_is(404);
    is_deeply [ map { $_->[0] } @{ $dbh->selectall_arrayref("SELECT event FROM identity.audit WHERE event LIKE 'identity.%' ORDER BY audit_id") } ], [ 'identity.created', 'identity.changed', 'identity.changed', 'identity.removed' ], 'every write audited';
    # a read token reads, never writes
    my $raw_read = $store->create_personal_token($ann, name => 'phone', scope => 'read');
    $ta->post_ok('/api/v1/mail/identities' => { Authorization => "Bearer $raw_read" } => json => { email => 'x@ann.example.com' })->status_is(403);
    $ta->get_ok('/api/v1/mail/identities/list' => { Authorization => "Bearer $raw_read" })->status_is(200);
    # a suite without the webmail, a role not granted, a database down: said so
    is $err->(sub { Hearth::Webmail::Identities::connect_failure("cannot connect to the database roundcube on db:5432 as hearth: FATAL:  database \"roundcube\" does not exist\n") }),
       '404 This suite has no webmail: the identities are the webmail\'s (its From lines, names and signatures).';
    like $err->(sub { Hearth::Webmail::Identities::connect_failure("FATAL: permission denied for database \"roundcube\"\n") }), qr/^503 .*sudo hearth apply on a webmail node/;
    my $tn = Test::Mojo->new('Hearth::API::App');
    $tn->app->hearth({ base_domain => 'example.com', database => { host => '127.0.0.1', port => free_port(), user => 'postgres' }, features => { api => {}, identity => {}, web => {} } });
    $tn->app->identity($store);
    $tn->get_ok('/api/v1/mail/identities/list' => \%A)->status_is(503)->json_like('/error' => qr/^The webmail's database did not answer: /);

    # ---- the AI approvals
    my $k = Hearth::AI::Consents->new(dbh => $dbh, available => 1);
    my $items = $k->list($ann);
    is_deeply [ map { $_->{use} } @$items ], [ 'search', 'calendar', 'calendar-auto', 'contacts' ], 'four uses, in order';
    ok !grep({ $_->{agreed} } @$items), 'none agreed'; ok !grep({ !$_->{available} } @$items), 'all available (the tables are there, an AI is)';
    is $items->[0]{sha}, Hearth::Search::AI::notice_sha256(), 'search: the notice\'s sha'; like $items->[2]{notice}, qr/as it arrives/, 'calendar-auto: its own words';
    is $err->(sub { $k->agree($ann, 'search', 'a' x 64) }), '400 The notice has changed since you read it: read it again (ai-consents) and send its sha.', 'stale words refused';
    is $err->(sub { $k->agree($ann, 'weather', 'x') }), '404 no such use of the AI: weather (they are search, calendar, calendar-auto, contacts)';
    is $err->(sub { Hearth::AI::Consents->new(dbh => $dbh, available => 0)->agree($ann, 'search', $items->[0]{sha}) }), '503 This suite has no AI service: there is nothing to agree to.';
    for my $i (@$items) { my $after = $k->agree($ann, $i->{use}, uc $i->{sha}); ok $after->{agreed}, "$i->{use}: agreed (the sha in any case)"; like $after->{agreed_at}, qr/^\d{4}-\d\d-\d\dT/, '... with when' }
    # each record where its own feature keeps it, read by its own class
    require Hearth::Search::AI; require Hearth::Calendar::AI::Consent; require Hearth::Contacts::AI::Consent; require Hearth::Calendar::MailLinks;
    ok Hearth::Search::AI::Store->new(dbh => $dbh)->consented($ann, Hearth::Search::AI::consent_tag()), 'search: the search page sees it';
    ok Hearth::Calendar::AI::Consent->new(dbh => $dbh)->state($ann)->{agreed}, 'calendar: the calendar sees it';
    ok Hearth::Contacts::AI::Consent->new(dbh => $dbh)->state($ann)->{agreed}, 'contacts: Merge & fix sees it';
    my $ml = Hearth::Calendar::MailLinks->new(dbh => $dbh)->settings($ann);
    ok $ml->{auto_propose} && $ml->{mail_links_enabled}, 'calendar-auto: the proposals on, and the mail links with them'; is $ml->{auto_consent}, Hearth::Calendar::AI::Consent::notice_sha256('auto');
    ok !$k->withdraw($ann, 'calendar-auto')->{agreed}, 'withdrawn';
    $ml = Hearth::Calendar::MailLinks->new(dbh => $dbh)->settings($ann);
    ok !$ml->{auto_propose} && $ml->{mail_links_enabled}, 'calendar-auto off: the links stay';
    # an agreement to older words is stale
    $dbh->do("UPDATE contacts.ai_consent SET consent = ? WHERE account_id = ?", undef, 'b' x 64, $ann);
    my ($cc) = grep { $_->{use} eq 'contacts' } @{ $k->list($ann) };
    ok !$cc->{agreed} && $cc->{stale}, 'contacts: agreed to words that changed -- not agreed, stale';
    ok !$k->list($bob)->[0]{agreed}, 'bob agreed to nothing';
    # through the API
    $ta->get_ok('/api/v1/ai/consents' => \%A)->status_is(200)->json_is('/total' => 4)->json_is('/items/0/use' => 'search')->json_is('/items/0/agreed' => Mojo::JSON->true)->json_is('/items/2/agreed' => Mojo::JSON->false)
      ->json_is('/items/3/stale' => Mojo::JSON->true)->json_is('/ai' => Mojo::JSON->false, 'no AI in this suite\'s config')->json_is('/items/0/available' => Mojo::JSON->false);
    $ta->post_ok('/api/v1/ai/consents/contacts' => \%A => json => { sha => Hearth::Contacts::AI::Consent::notice_sha256() })->status_is(503)->json_is('/error' => 'This suite has no AI service: there is nothing to agree to.');
    $ta->app->hearth({ %{ $ta->app->hearth }, fleet => { ai => ['192.0.2.9'] } });
    $ta->post_ok('/api/v1/ai/consents/contacts' => \%A => json => { sha => 'nope' })->status_is(400)->json_like('/error' => qr/^The notice has changed/);
    $ta->post_ok('/api/v1/ai/consents/contacts' => \%A => json => { sha => Hearth::Contacts::AI::Consent::notice_sha256() })->status_is(200)->json_is('/use' => 'contacts')->json_is('/agreed' => Mojo::JSON->true)->json_is('/stale' => Mojo::JSON->false);
    $ta->delete_ok('/api/v1/ai/consents/search' => \%A)->status_is(200)->json_is('/agreed' => Mojo::JSON->false);
    ok !Hearth::Search::AI::Store->new(dbh => $dbh)->consented($ann, Hearth::Search::AI::consent_tag()), 'withdrawn through the API: the search page sees it';
    $ta->post_ok('/api/v1/ai/consents/weather' => \%A => json => { sha => 'x' })->status_is(404);
    $ta->post_ok('/api/v1/ai/consents/search' => { Authorization => "Bearer $raw_read" } => json => { sha => 'x' })->status_is(403);
    is +($dbh->selectrow_array("SELECT count(*) FROM identity.audit WHERE event IN ('ai.agreed', 'ai.withdrawn')"))[0], 2, 'audited';
    # the old contacts abilities answer the same record (the app reads contacts.ai_consent)
    ok Hearth::Contacts::AI::Consent->new(dbh => $dbh)->state($ann)->{agreed}, 'contacts-ai-consent sees the agreement made here';

    # ---- blocked-list: the why in words, q
    $store->block_alias($ann, 'deals@ann.example.com', via => 'api', domains => ['example.com']);
    $store->block_alias($ann, 'spam@ann.example.com', via => 'block_link', domains => ['example.com']);
    $ta->get_ok('/api/v1/blocks' => \%A)->status_is(200)->json_is('/total' => 2);
    my %why = map { $_->{address} => $_->{why} } @{ $ta->tx->res->json('/items') };
    like $why{'deals@ann.example.com'}, qr/^blocked \d{4}-\d\d-\d\d \d\d:\d\d through the API$/, 'through the API, in words';
    like $why{'spam@ann.example.com'}, qr/^blocked \d{4}-\d\d-\d\d \d\d:\d\d from a message's link$/, 'from a message\'s link';
    $ta->get_ok('/api/v1/blocks?q=DEALS' => \%A)->status_is(200)->json_is('/total' => 1)->json_is('/items/0/address' => 'deals@ann.example.com');

    # ---- the account page: Your identities, AI approvals
    require Hearth::Login::App;
    my $tl = Test::Mojo->new('Hearth::Login::App');
    $tl->app->hearth({ base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, webmail => { enabled => 1 }, mail => { domains => ['example.net'] } } });
    $tl->app->store($store); $tl->ua->max_redirects(0);
    Hearth::Webmail::Identities->for_app($tl->app, $w);
    my %H = (Origin => 'https://account.example.com');
    $tl->post_ok('/login' => form => { email => 'ann@example.com', password => $pw, next => '/account' })->status_is(302);
    $tl->get_ok('/account')->status_is(200)->element_exists('nav a[href="/account/identities"]', 'the bar: Your identities')->element_exists('nav a[href="/account/ai"]', '... and AI approvals');
    $tl->get_ok('/account/identities')->status_is(200)->text_like('h1' => qr/Your identities/)->element_count_is('.rows .item', 2)
      ->element_exists('form[action="/account/identities/add"] input[name=email]')->element_exists('form[role=search] input[name=q]')
      ->element_exists('nav a.is-active[href="/account/identities"]', 'its item marked')->element_exists('nav a[href="/account#addresses"]', 'the others lead back to the account page')
      ->content_like(qr/You may write from ann\@example\.com, any address at ann\.example\.com, sales\@example\.net or any address at example\.org/, 'the rule, short');
    $tl->get_ok('/account/identities?q=sales')->status_is(200)->element_count_is('.rows .item', 1);
    $tl->post_ok('/account/identities/add' => \%H => form => { email => 'x@elsewhere.example' })->status_is(400)->text_like('.banner--error' => qr/x\@elsewhere\.example is not one of your addresses/);
    $tl->post_ok('/account/identities/add' => form => { email => 'club@ann.example.com' })->status_is(403, 'a POST from elsewhere');
    $tl->post_ok('/account/identities/add' => \%H => form => { email => 'club@ann.example.com', name => '' })->status_is(302)->header_like(Location => qr{^/account/identities/\d+$});
    my ($club) = $tl->tx->res->headers->location =~ m{(\d+)$};
    $tl->get_ok("/account/identities/$club")->status_is(200)->text_like('h1' => qr/club\@ann\.example\.com/)->element_exists('input[name=name][value=Ann]', 'named with her display name')
      ->element_exists("form[action=\"/account/identities/$club/remove\"]")->text_like('.banner--ok' => qr/is an identity now/);
    $tl->post_ok("/account/identities/$club" => \%H => form => { email => 'club@ann.example.com', name => 'The Club', signature => "-- \r\nthe club", reply_to => 'nope', organization => '' })->status_is(400)->text_like('.banner--error' => qr/reply_to is an address/)
      ->element_exists('input[name=name][value="The Club"]', 'the form keeps what was typed');
    $tl->post_ok("/account/identities/$club" => \%H => form => { email => 'club@ann.example.com', name => 'The Club', signature => "-- \r\nthe club", reply_to => '', organization => '', default => 1 })->status_is(302);
    my $saved = $w->get('ann@example.com', $club);
    is $saved->{name}, 'The Club'; is $saved->{signature}, "-- \nthe club"; is $saved->{default}, JSON::PP::true, 'the page made it the default';
    $tl->get_ok("/account/identities/$club")->status_is(200)->element_exists_not("form[action=\"/account/identities/$club/remove\"]", 'no Remove on the default')->element_exists_not('input[name=default]');
    $tl->post_ok("/account/identities/$own_id/remove" => \%H)->status_is(302)->header_is(Location => '/account/identities');
    is $err->(sub { $w->get('ann@example.com', $own_id) }), '404 No such identity.', 'removed from the page';
    $tl->get_ok('/account/identities/99999')->status_is(302)->header_is(Location => '/account/identities', 'not hers: back to the list');
    $tl->get_ok('/account/ai')->status_is(200)->element_count_is('section.panel[id^=ai-]', 4)->content_like(qr/This suite has no AI service/)
      ->element_exists('#ai-contacts form[action="/account/ai/withdraw"]', 'contacts: agreed, so Withdraw')->element_exists_not('#ai-search form[action="/account/ai/agree"]', 'no AI: no Agree');
    $tl->app->hearth({ %{ $tl->app->hearth }, fleet => { ai => ['192.0.2.9'] } });
    $tl->get_ok('/account/ai')->status_is(200)->element_exists('#ai-search form[action="/account/ai/agree"] input[name=sha][value="' . Hearth::Search::AI::notice_sha256() . '"]');
    $tl->post_ok('/account/ai/agree' => \%H => form => { use => 'search', sha => 'stale' })->status_is(200)->text_like('.banner--error' => qr/The notice has changed/);
    $tl->post_ok('/account/ai/agree' => \%H => form => { use => 'search', sha => Hearth::Search::AI::notice_sha256() })->status_is(302)->header_is(Location => '/account/ai');
    ok Hearth::Search::AI::Store->new(dbh => $dbh)->consented($ann, Hearth::Search::AI::consent_tag()), 'agreed on the page: the search sees it';
    $tl->post_ok('/account/ai/withdraw' => \%H => form => { use => 'contacts' })->status_is(302);
    ok !Hearth::Contacts::AI::Consent->new(dbh => $dbh)->state($ann)->{agreed}, 'withdrawn on the page';
    $tl->get_ok('/account/ai')->status_is(200)->text_like('.banner--ok' => qr/Merge & fix, in the contacts: off/);
    # ---- 0.120.1: the default identity Roundcube made at a first sign-in gets the display name; the user's mail server from the config
    my $cy = $store->create(email => 'cy@example.com', display_name => 'Cy', secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user']);
    my $dee = $store->create(email => 'dee@example.com', display_name => 'Dee', secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user']);
    # Roundcube's first sign-in for cy: its user and its own identity with no name, made the same moment
    my ($cu) = $su->selectrow_array("INSERT INTO users (username, mail_host, created) VALUES ('cy\@example.com', 'ssl://mail.example.com', now()) RETURNING user_id");
    $su->do("INSERT INTO identities (user_id, standard, name, email) VALUES (?, 1, '', 'cy\@example.com')", undef, $cu);
    my ($cyrow) = grep { $_->{email} eq 'cy@example.com' } @{ $w->list('cy@example.com')->{items} };
    is $cyrow->{name}, 'Cy', 'the identity Roundcube made with no name: the display name filled in';
    is $cyrow->{made_by}, 'hearth', 'and made_by says nobody typed it (the account\'s own address, made at the first sign-in)';
    $w->update('cy@example.com', $cyrow->{id}, $f->(name => ''));
    is $w->get('cy@example.com', $cyrow->{id})->{name}, '', 'a name the person cleared stays cleared';
    $w->list('cy@example.com');
    is $w->get('cy@example.com', $cyrow->{id})->{name}, '', '... through the next sync (the row was changed after its user was made)';
    # dee's own identity, named by nobody but changed long after her user was made (a phone cleared it): left alone
    my ($du) = $su->selectrow_array("INSERT INTO users (username, mail_host, created) VALUES ('dee\@example.com', 'ssl://mail.example.com', now() - interval '1 day') RETURNING user_id");
    $su->do("INSERT INTO identities (user_id, standard, name, email, changed) VALUES (?, 1, '', 'dee\@example.com', now())", undef, $du);
    my ($deerow) = grep { $_->{email} eq 'dee@example.com' } @{ $w->list('dee@example.com')->{items} };
    is $deerow->{name}, '', 'an empty name on a row edited since its user was made: never written over';
    # users on several mail servers (the webmail moved from the mail nodes to the web pool): the configured one wins
    $su->do("INSERT INTO users (username, mail_host, last_login) VALUES ('old\@example.com', 'localhost', now() - interval '1 day')");
    for my $e (qw(eve fay gus)) { $store->create(email => "$e\@example.com", display_name => ucfirst $e, secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user']) }
    my $host_of = sub ($e) { ($su->selectrow_array('SELECT mail_host FROM users WHERE username = ?', undef, $e))[0] };
    my $wc = Hearth::Webmail::Identities->new(rc => $rc, store => $store, mail_host => '10.0.0.41');
    is $wc->list('eve@example.com')->{total}, 1, 'eve, who never opened the webmail, on a suite with users on two mail servers: her list, not 409';
    is $host_of->('eve@example.com'), '10.0.0.41', '... her user filed under the configured mail server, where her first sign-in finds it';
    my $wn = Hearth::Webmail::Identities->new(rc => $rc, store => $store);
    $wn->list('fay@example.com');
    is $host_of->('fay@example.com'), 'ssl://mail.example.com', 'nothing configured here: the server the webmail\'s users signed in to last';
    # nobody in the webmail at all, nothing configured: the mail server the API opens (127.0.0.1 is Roundcube's localhost)
    $su->do('DELETE FROM users');
    my $wh = Hearth::Webmail::Identities->new(rc => $rc, store => $store, hint => sub { '127.0.0.1' });
    is $wh->list('gus@example.com')->{default}, 'gus@example.com', 'no user anywhere: made from the API\'s mail server';
    is $host_of->('gus@example.com'), 'localhost', '... 127.0.0.1 filed as localhost, as Roundcube names the loopback';
    is $err->(sub { Hearth::Webmail::Identities->new(rc => $rc, store => $store, hint => sub { undef })->list('fay@example.com') }), 'no error', 'fay has her user already';
    $su->do('DELETE FROM users');
    like $err->(sub { $wn->list('gus@example.com') }), qr/^409 No mail server is known for the webmail here/, 'nothing known at all: 409, in words';

    $su->disconnect; $rc->disconnect;
}

done_testing;
