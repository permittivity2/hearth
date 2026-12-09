# The notes app (Hearth::Notes::App under Test::Mojo with fake stores) and its
# CLI module (the site behind the login, prepare: user + schema, reconcile,
# accounts / export / purge).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth;
use Hearth::Util qw(spew_atomic slurp);

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;   # the root verbs run here without root
require Hearth::Notes::App;
require Hearth::Notes;
require Mojo::JSON;
require Hearth::CLI;

{
    package FakeIdentity;
    sub new { bless { accounts => { 1 => { account_id => 1, email => 'ann@home.test', display_name => 'Ann', status => 'active', roles => 'user' },
                                    2 => { account_id => 2, email => 'bob@home.test', display_name => 'Bob', status => 'active', roles => '' } },
                      sessions => { ('a' x 48) => 1, ('b' x 48) => 2 }, touched => {} }, shift }
    sub session ($self, $id) { my $acct = $self->{sessions}{$id} or return undef; my $a = $self->{accounts}{$acct}; return { session_id => $id, %$a, expires_at => '2027-01-01 00:00:00+00' } }
    sub touch_session ($self, $id) { $self->{touched}{$id}++; 1 }
    sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a }
    sub count_sessions ($self) { return scalar keys %{ $self->{sessions} } }

    package FakeNotes;    # notes.notes in memory, the same shapes the SQL returns
    my $clock = 0;
    sub _now { return sprintf('2026-12-09 10:%02d:%02d+00', int($clock / 60), $clock++ % 60) }
    sub new { bless { notes => {}, next => 0 }, shift }
    sub _row ($n) { return { %$n } }
    sub _list_row ($n) { my %r = %$n; $r{preview} = substr($n->{body}, 0, 200); $r{size} = length $n->{body}; delete $r{body}; return \%r }
    sub _mine ($self, $acct, $trash) { return grep { $_->{account_id} == $acct && (defined $_->{deleted_at} ? 1 : 0) == ($trash ? 1 : 0) } values %{ $self->{notes} } }
    sub list ($self, $acct, %o) {
        my @n = $self->_mine($acct, $o{trash});
        if (defined $o{q} && $o{q} =~ /\S/) { my $q = lc $o{q}; @n = grep { index(lc "$_->{title} $_->{body}", $q) >= 0 } @n }
        @n = $o{trash} ? sort { $b->{deleted_at} cmp $a->{deleted_at} } @n : sort { $b->{pinned} <=> $a->{pinned} || $b->{updated_at} cmp $a->{updated_at} || $b->{note_id} <=> $a->{note_id} } @n;
        return map { _list_row($_) } @n;
    }
    sub get ($self, $acct, $id) { my $n = $self->{notes}{$id}; return $n && $n->{account_id} == $acct ? _row($n) : undef }
    sub create ($self, $acct, %f) { my $id = ++$self->{next}; my $t = _now();
        $self->{notes}{$id} = { note_id => $id, account_id => $acct, title => $f{title} // '', body => $f{body} // '', pinned => ($f{pinned} ? 1 : 0), revision => 1, created_at => $t, updated_at => $t, deleted_at => undef }; return _row($self->{notes}{$id}) }
    sub save ($self, $acct, $id, %f) { my $n = $self->{notes}{$id}; return undef unless $n && $n->{account_id} == $acct && !defined $n->{deleted_at} && $n->{revision} == ($f{revision} // -1);
        @$n{qw(title body)} = ($f{title} // '', $f{body} // ''); $n->{revision}++; $n->{updated_at} = _now(); return _row($n) }
    sub set_pinned ($self, $acct, $id, $on) { my $n = $self->{notes}{$id}; return 0 unless $n && $n->{account_id} == $acct && !defined $n->{deleted_at}; $n->{pinned} = $on ? 1 : 0; 1 }
    sub trash ($self, $acct, $id) { my $n = $self->{notes}{$id}; return 0 unless $n && $n->{account_id} == $acct && !defined $n->{deleted_at}; $n->{deleted_at} = _now(); $n->{pinned} = 0; 1 }
    sub restore ($self, $acct, $id) { my $n = $self->{notes}{$id}; return 0 unless $n && $n->{account_id} == $acct && defined $n->{deleted_at}; $n->{deleted_at} = undef; $n->{updated_at} = _now(); 1 }
    sub destroy ($self, $acct, $id) { my $n = $self->{notes}{$id}; return 0 unless $n && $n->{account_id} == $acct && defined $n->{deleted_at}; delete $self->{notes}{$id}; 1 }
    sub empty_trash ($self, $acct) { my @t = $self->_mine($acct, 1); delete $self->{notes}{ $_->{note_id} } for @t; return scalar @t }
    sub purge ($self, $days) { my @old = grep { defined $_->{deleted_at} && $_->{old} } values %{ $self->{notes} }; delete $self->{notes}{ $_->{note_id} } for @old; return scalar @old }
    sub purgeable ($self, $days) { return scalar grep { defined $_->{deleted_at} && $_->{old} } values %{ $self->{notes} } }
    sub count ($self, $acct) { return { notes => scalar($self->_mine($acct, 0)), trash => scalar($self->_mine($acct, 1)) } }
    sub count_all ($self) { die "db gone\n" if $self->{dead}; return scalar keys %{ $self->{notes} } }
    sub accounts ($self) { my %by; for (values %{ $self->{notes} }) { my $r = $by{ $_->{account_id} } //= { account_id => $_->{account_id}, email => "acct$_->{account_id}\@home.test", notes => 0, trash => 0, last_change => '' };
        defined $_->{deleted_at} ? $r->{trash}++ : $r->{notes}++; $r->{last_change} = $_->{updated_at} if $_->{updated_at} gt $r->{last_change} } return map { $by{$_} } sort keys %by }
    sub all_of ($self, $acct) { return map { _row($_) } sort { $a->{note_id} <=> $b->{note_id} } grep { $_->{account_id} == $acct } values %{ $self->{notes} } }
}

my $ids = FakeIdentity->new;
my $notes = FakeNotes->new;
sub fresh (%o) {
    my $t = Test::Mojo->new('Hearth::Notes::App');
    $t->app->hearth({ base_domain => 'home.test', features => { notes => { trash_days => 14, %{ $o{fcfg} // {} } }, login => {} } });
    $t->app->store($notes); $t->app->identity($ids);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) {
        $tx->req->headers->cookie(join '; ', grep { length } ($tx->req->headers->cookie // ''), 'hearth_session=' . $o{as}) if $o{as};   # next to Mojolicious' own flash cookie
        $tx->req->headers->header(Host => 'notes.home.test') });
    return $t;
}
my %origin = (Origin => 'https://notes.home.test');

# ---- the daemon with nobody signed in
my $t = fresh();
$t->get_ok('/healthz')->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/hearthd' => $Hearth::VERSION)->json_is('/db' => 'ok')->json_is('/notes' => 'ok');
$notes->{dead} = 1;
$t->get_ok('/healthz')->status_is(503)->json_is('/notes' => 'error')->json_is('/db' => 'ok', 'identity is fine, the notes table is not');
$notes->{dead} = 0;
$t->get_ok('/')->status_is(302)->header_like(Location => qr{^http://login\.home\.test/login\?next=http%3A%2F%2Fnotes\.home\.test%2F$}, 'a stranger goes to the login and comes back here');
$t->get_ok('/n/5' => { 'X-Forwarded-Proto' => 'https' })->status_is(302)->header_like(Location => qr{^https://login\.home\.test/login\?next=https%3A%2F%2Fnotes\.home\.test%2Fn%2F5$}, 'with the scheme nginx saw');
$t->get_ok('/api/notes')->status_is(401)->json_is('/error' => 'not signed in');
$t->get_ok('/' => { Cookie => 'hearth_session=' . ('z' x 48) })->status_is(302, 'an unknown session is a stranger');

# ---- Ann signs in (cookie), writes, edits, pins, searches, trashes
my $ann = fresh(as => 'a' x 48);
$ann->get_ok('/')->status_is(200)->text_like('title' => qr/^Notes - Notes$/)->content_like(qr/No notes yet/)->header_is('Cache-Control' => 'no-store');
ok $ids->{touched}{ 'a' x 48 }, 'the session was touched';
$ann->get_ok('/new')->status_is(200)->element_exists('form#note input[name=title]')->element_exists('form#note textarea[name=body]')->element_exists_not('input[name=revision]');
$ann->post_ok('/new' => form => { title => 'Shopping', body => "milk\r\neggs" })->status_is(403)->content_like(qr/did not come from a page of home\.test/, 'a POST needs our Origin');
$ann->post_ok('/new' => \%origin => form => { title => '  Shopping  list ', body => "milk\r\neggs\r\n" })->status_is(302)->header_is(Location => '/n/1');
is $notes->{notes}{1}{title}, 'Shopping list', 'title trimmed and single-spaced'; is $notes->{notes}{1}{body}, "milk\neggs\n", 'CRLF normalised';
$ann->get_ok('/n/1')->status_is(200)->text_like('title' => qr/^Shopping list - Notes$/)->element_exists('input[name=revision][value=1]')->text_is('textarea' => "milk\neggs\n")->content_like(qr/Saved\./, 'flash notice after the redirect');
$ann->post_ok('/new' => \%origin => form => { title => '', body => "First line is the title\nmore here" })->status_is(302)->header_is(Location => '/n/2');
$ann->post_ok('/new' => \%origin => form => { title => 'x' x 201, body => '' })->status_is(400)->text_like('.error' => qr/title is too long/);
$ann->post_ok('/new' => \%origin => form => { title => 'big', body => 'x' x (1024 * 1024 + 1) })->status_is(400)->text_like('.error' => qr/too big \(1024 KB at most\)/);
my $small = fresh(as => 'a' x 48, fcfg => { max_note_kb => 1 });
$small->post_ok('/new' => \%origin => form => { title => 'big', body => 'x' x 1025 })->status_is(400)->text_like('.error' => qr/1 KB at most/, 'max_note_kb from config');
# the list: newest first, the first line standing in for a missing title, a preview
$ann->get_ok('/')->status_is(200)->text_is('ul.notes li:nth-child(1) .t' => 'First line is the title')->text_is('ul.notes li:nth-child(1) .p' => 'more here')
    ->text_is('ul.notes li:nth-child(2) .t' => 'Shopping list')->text_is('ul.notes li:nth-child(2) .p' => 'milk eggs');
# save with the revision we read; a stale one is refused and both texts shown
$ann->post_ok('/n/1' => \%origin => form => { title => 'Shopping list', body => "milk\neggs\nbread\n", revision => 1 })->status_is(302)->header_is(Location => '/n/1');
is $notes->{notes}{1}{revision}, 2, 'revision bumped';
$ann->post_ok('/n/1' => \%origin => form => { title => 'Shopping list', body => "milk\nbutter\n", revision => 1 })->status_is(409)
    ->text_like('.error' => qr/saved somewhere else after you opened it/)->text_is('textarea' => "milk\nbutter\n")->element_exists('input[name=revision][value=2]')
    ->text_like('h2' => qr/The saved version \(revision 2/)->text_is('pre.body' => "milk\neggs\nbread\n");
is $notes->{notes}{1}{body}, "milk\neggs\nbread\n", 'nothing overwritten';
$ann->post_ok('/n/1' => \%origin => form => { title => 'Shopping list', body => "milk\nbutter\n", revision => 2 })->status_is(302, 'saving again with the current revision keeps mine');
is $notes->{notes}{1}{body}, "milk\nbutter\n", 'and it is saved';
$ann->get_ok('/n/9')->status_is(404)->content_like(qr/No such note/);
$ann->post_ok('/n/9' => \%origin => form => { title => 'x', body => 'y', revision => 1 })->status_is(404);
# pinned first
$ann->post_ok('/n/1/pin' => \%origin => form => { on => 1 })->status_is(302)->header_is(Location => '/n/1');
$ann->get_ok('/n/1')->status_is(200)->text_like('.bar button.small' => qr/Unpin/)->content_like(qr/Pinned\./);
$ann->get_ok('/')->status_is(200)->text_is('ul.notes li:nth-child(1) .t' => 'Shopping list')->element_exists('ul.notes li:nth-child(1) .t.pin');
$ann->post_ok('/n/1/pin' => \%origin => form => { on => 0 })->status_is(302);
$ann->get_ok('/')->status_is(200)->element_exists_not('.pin')->text_is('ul.notes li:nth-child(1) .t' => 'Shopping list', 'unpinned: the last edited note first');
# an older edit sorts below a newer one
$ann->post_ok('/n/2' => \%origin => form => { title => '', body => "First line is the title\nmore here", revision => 1 })->status_is(302);
$ann->get_ok('/')->status_is(200)->text_is('ul.notes li:nth-child(1) .t' => 'First line is the title');
# search
$ann->get_ok('/?q=butter')->status_is(200)->text_like('title' => qr/^Search: butter/)->element_count_is('ul.notes li', 1)->text_is('ul.notes li .t' => 'Shopping list')->content_like(qr/1 note matching "butter"/);
$ann->get_ok('/?q=nothing-here')->status_is(200)->content_like(qr/Nothing matches/);
# plain text and export
$ann->get_ok('/n/1/text')->status_is(200)->content_type_like(qr{^text/plain})->header_is('Content-Disposition' => 'inline; filename="shopping-list.txt"')->content_is("Shopping list\n\nmilk\nbutter\n");
$ann->get_ok('/n/2/text')->status_is(200)->content_is("First line is the title\nmore here\n", 'no title line when there is no title');
$ann->get_ok('/export')->status_is(200)->header_like('Content-Disposition' => qr/^attachment; filename="notes-\d{4}-\d\d-\d\d\.json"$/)->json_is('/0/note_id' => 1)->json_is('/0/body' => "milk\nbutter\n")->json_is('/0/pinned' => Mojo::JSON->false)->json_is('/1/title' => '');
# the trash
$ann->post_ok('/n/2/trash' => \%origin)->status_is(302)->header_is(Location => '/');
$ann->get_ok('/')->status_is(200)->element_count_is('ul.notes li', 1)->content_like(qr/1 note in the trash/);
$ann->get_ok('/trash')->status_is(200)->text_like('title' => qr/^Trash/)->element_count_is('ul.notes li', 1)->content_like(qr/deleted for good after 14 days/, 'trash_days from config');
$ann->get_ok('/n/2')->status_is(200)->content_like(qr/This note is in the trash since/)->element_exists_not('form#note')->element_exists('form[action="/n/2/restore"]');
$ann->post_ok('/n/2' => \%origin => form => { title => 'x', body => 'y', revision => 1 })->status_is(409)->text_like('.error' => qr/in the trash; restore it first/);
$ann->post_ok('/n/1/destroy' => \%origin)->status_is(404, 'delete for good only from the trash');
$ann->post_ok('/n/2/restore' => \%origin)->status_is(302)->header_is(Location => '/n/2');
ok !defined $notes->{notes}{2}{deleted_at}, 'restored';
$ann->post_ok('/n/2/trash' => \%origin)->status_is(302);
$ann->post_ok('/n/2/destroy' => \%origin)->status_is(302)->header_is(Location => '/trash');
ok !$notes->{notes}{2}, 'gone';
$ann->post_ok('/new' => \%origin => form => { title => 'a', body => '' })->status_is(302); $ann->post_ok('/new' => \%origin => form => { title => 'b', body => '' })->status_is(302);
$ann->post_ok("/n/$_/trash" => \%origin)->status_is(302) for 3, 4;
$ann->post_ok('/trash/empty' => \%origin)->status_is(302)->header_is(Location => '/trash');
$ann->get_ok('/trash')->status_is(200)->content_like(qr/2 notes deleted for good/)->content_like(qr/The trash is empty/);
# Bob sees none of Ann's notes
my $bob = fresh(as => 'b' x 48);
$bob->get_ok('/')->status_is(200)->content_like(qr/No notes yet/);
$bob->get_ok('/n/1')->status_is(404); $bob->get_ok('/n/1/text')->status_is(404);
$bob->post_ok('/n/1' => \%origin => form => { title => 'mine now', body => '', revision => 3 })->status_is(404);
$bob->post_ok('/n/1/trash' => \%origin)->status_is(404);
is $notes->{notes}{1}{title}, 'Shopping list', 'untouched';
# the page links to the account and the sign-out, with the request's scheme
$ann->get_ok('/' => { 'X-Forwarded-Proto' => 'https' })->status_is(200)->element_exists('footer a[href="https://login.home.test/account"]')->element_exists('footer a[href="https://login.home.test/logout"]');

# ---- the JSON API: cookie or bearer; writes need our Origin or a bearer token
my $api = fresh();
my %bearer = (Authorization => 'Bearer ' . ('a' x 48));
$api->get_ok('/api/notes' => \%bearer)->status_is(200)->json_is('/notes/0/note_id' => 1)->json_is('/notes/0/preview' => "milk\nbutter\n")->json_is('/notes/0/size' => 12)->json_hasnt('/notes/0/body');
$api->get_ok('/api/notes/1' => \%bearer)->status_is(200)->json_is('/title' => 'Shopping list')->json_is('/body' => "milk\nbutter\n")->json_is('/revision' => 3);
$api->get_ok('/api/notes/77' => \%bearer)->status_is(404)->json_is('/error' => 'no such note');
$api->post_ok('/api/notes' => { Cookie => 'hearth_session=' . ('a' x 48) } => json => { title => 'from js', body => 'x' })->status_is(403)->json_like('/error' => qr/did not come from a page/, 'a cookie write needs our Origin');
$api->post_ok('/api/notes' => \%bearer => json => { title => 'Ideas', body => "one\ntwo", pinned => 1 })->status_is(201)->json_is('/title' => 'Ideas')->json_is('/pinned' => Mojo::JSON->true)->json_is('/revision' => 1);
my $id = $api->tx->res->json->{note_id};
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'Ideas', body => "one\ntwo\nthree" })->status_is(400)->json_like('/error' => qr/revision is required/);
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'Ideas', body => "one\ntwo\nthree", revision => 1 })->status_is(200)->json_is('/revision' => 2)->json_is('/body' => "one\ntwo\nthree");
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'Ideas', body => 'stale', revision => 1 })->status_is(409)->json_is('/error' => 'stale revision')->json_is('/current/revision' => 2)->json_is('/current/body' => "one\ntwo\nthree");
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'x' x 201, body => '', revision => 2 })->status_is(400);
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'Ideas', body => "one\ntwo\nthree", revision => 2, pinned => 0 })->status_is(200)->json_is('/pinned' => Mojo::JSON->false)->json_is('/revision' => 3);
$api->get_ok('/api/notes?q=three' => \%bearer)->status_is(200)->json_is('/notes/0/note_id' => $id)->json_hasnt('/notes/1');
$api->delete_ok("/api/notes/$id" => \%bearer)->status_is(200)->json_is('/trashed' => $id);
$api->get_ok('/api/notes' => \%bearer)->status_is(200)->json_hasnt('/notes/1'); $api->get_ok('/api/notes?trash=1' => \%bearer)->status_is(200)->json_is('/notes/0/note_id' => $id);
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'Ideas', body => 'z', revision => 3 })->status_is(409)->json_is('/error' => 'the note is in the trash');
$api->post_ok("/api/notes/1/restore" => \%bearer)->status_is(409)->json_is('/error' => 'the note is not in the trash');
$api->post_ok("/api/notes/$id/restore" => \%bearer)->status_is(200)->json_hasnt('/deleted_at');
$api->post_ok('/api/notes' => { Cookie => 'hearth_session=' . ('a' x 48), Origin => 'https://notes.home.test' } => json => { title => 'from the page', body => '' })->status_is(201, 'a cookie write with our Origin');
$api->get_ok('/api/notes' => { Authorization => 'Bearer ' . ('b' x 48) })->status_is(200)->json_hasnt('/notes/0', "bob's API sees nothing of ann's");

# ---- the CLI-side module
my $d = tempdir(CLEANUP => 1);
mkdir "$d/secrets"; chmod 0700, "$d/secrets"; spew_atomic("$d/secrets/db.password", "pw\n", 0600);
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets";
my (@cmds, %health, @migrated);
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; push @cmds, join ' ', @cmd; return (0, '', '') };
my $http = sub ($url) { return $health{res} // { success => 0, status => 599, reason => 'Internal Exception', content => 'Connection refused' } };
require Hearth::Config;
spew_atomic("$d/hearth.conf", "base_domain: home.test\ndatabase: { host: 127.0.0.1 }\nfeatures: { notes: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
sub mod (%o) { my $m = Hearth::Notes->new(cli => $cli, name => 'notes', config => $cfg, fcfg => { enabled => 1, %{ $o{fcfg} // {} } }, runner => $runner, http => $http,
                                          migrate => sub { push @migrated, 1; return @{ $o{pending} // [] } }); $m->{wait_tries} = 2; $m->{store} = $notes; $m->{identity} = $ids; return $m }
sub run_verb ($m, @argv) { my $out = ''; open my $o, '>', \$out; $m->{cli}{out} = $o; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; $m->{cli}{out} = \*STDOUT; return ($rc, $out, $x) }
my $m = mod();
is_deeply [ $m->http_sites ], [ { name => 'notes', host => 'notes', proxy => 'http://127.0.0.1:8082', auth => 1 } ], 'the notes site, behind the login';
is_deeply [ $m->firewall_ports ], [], 'nothing opened on the firewall: nginx fronts it';
is $m->url, 'http://notes.home.test', 'url'; is $m->unit, 'hearth-notes.service'; is $m->service_user, 'hearth-notes';
is $m->status_text, 'not answering', 'status text when down';
is_deeply $m->check, { problems => [], notes => [] }, 'a database, a sane listen: nothing to say';
like join("\n", @{ mod(fcfg => { trash_days => 'soon', max_note_kb => '1M', listen => 'notes:8082' })->check->{problems} }), qr/listen must be http:\/\/host:port.*\ntrash_days must be a whole number\nmax_note_kb must be a whole number/, 'config problems';
SKIP: {
    skip 'the hearth group exists on this machine', 3 if getgrnam('hearth');
    my @ch = mod(pending => ['migrated notes to 001'])->prepare;
    like "@ch", qr/created group hearth/, 'prepare creates the group'; like "@ch", qr/created user hearth-notes/, 'and the user';
    like "@ch", qr/migrated notes to 001/, 'and applies the schema before the daemon starts';
}
@migrated = ();
my @prep = mod()->prepare;
is_deeply \@prep, [], 'prepare: nothing to do once the user exists and the schema is current' if getgrnam('hearth') && getpwnam('hearth-notes');
ok @migrated, 'prepare applies the schema';
$health{res} = { success => 1, status => 200, reason => 'OK', content => '{"ok":true,"hearthd":"0.0.1","db":"ok"}' };
@cmds = (); @migrated = ();
like join(' ', mod(pending => ['migrated notes to 002'])->reconcile), qr/^migrated notes to 002 restarted hearth-notes \(ran 0\.0\.1, now \Q$Hearth::VERSION\E\)/, 'reconcile: migrations, then an old daemon restarted';
like "@cmds", qr/systemctl --no-ask-password restart -- hearth-notes\.service/, 'the restart command';
$health{res}{content} = qq({"ok":true,"hearthd":"$Hearth::VERSION","db":"ok"});
is_deeply [ $m->reconcile ], [], 'current daemon, current schema: left alone';
is $m->status_text, 'answering on 127.0.0.1:8082';
my ($rc, $out, $x) = run_verb($m, 'status'); is $rc, 0; like $out, qr/^notes: answering on http:\/\/127\.0\.0\.1:8082 \(hearthd \Q$Hearth::VERSION\E, db ok\)\n  at http:\/\/notes\.home\.test\/\n/, 'status';
($rc, $out, $x) = run_verb($m, 'url'); is $out, "http://notes.home.test/\n", 'url verb';
is_deeply [ $m->data ], [ { what => 'the notes (schema notes)', db => 1 } ], 'forget keeps nothing on disk; the notes are the database\'s';
# accounts: counts, never content
($rc, $out, $x) = run_verb($m, 'accounts'); is $rc, 0;
like $out, qr/^ACCOUNT\s+NOTES\s+TRASH\s+LAST CHANGE\nacct1\@home\.test\s+3\s+0\s+2026-12-09 10:\d\d\n$/, 'accounts table'; unlike $out, qr/Shopping|Ideas/, 'no titles';
$m->{cli}{opt}{json} = 1; ($rc, $out, $x) = run_verb($m, 'accounts'); like $out, qr/"notes" : 3/, 'json'; delete $m->{cli}{opt}{json};
# export: text files and notes.json
$notes->trash(1, $id);
($rc, $out, $x) = run_verb($m, 'export', 'ann@home.test', '--to', "$d/out"); is $rc, 0, 'export ok' or diag $x;
is $out, "exported 3 notes (1 in the trash) of ann\@home.test to $d/out\n", 'export summary';
ok -f "$d/out/1-shopping-list.txt", 'a text file per note'; is slurp("$d/out/1-shopping-list.txt"), "Shopping list\n\nmilk\nbutter\n";
ok -f "$d/out/trash/$id-ideas.txt", 'trashed notes under trash/'; ok -f "$d/out/notes.json", 'and notes.json';
like slurp("$d/out/notes.json"), qr/"title" : "Ideas"/, 'json has them all';
($rc, $out, $x) = run_verb($m, 'export', 'nobody@home.test', '--to', "$d/out2"); like $x, qr/no account nobody\@home\.test/, 'unknown account';
($rc, $out, $x) = run_verb($m, 'export', 'ann@home.test'); like $x, qr/^usage: hearth notes export/, '--to is required';
# purge: the timer's verb
$notes->{notes}{$id}{old} = 1;
$m->{cli}{opt}{'dry-run'} = 1; ($rc, $out, $x) = run_verb($m, 'purge'); is $out, "would drop 1 note from the trash (older than 30 days)\n", 'dry run counts'; delete $m->{cli}{opt}{'dry-run'};
ok $notes->{notes}{$id}, 'still there';
($rc, $out, $x) = run_verb(mod(fcfg => { trash_days => 14 }), 'purge'); is $out, "dropped 1 note from the trash (older than 14 days)\n", 'purged';
ok !$notes->{notes}{$id}, 'gone';
# the app re-makes both stores when the database handle is dead
{
    package DeadDbh; sub new { bless { alive => 1 }, shift } sub ping ($self) { $self->{alive} }
    package StoreWithDbh; sub new ($class, %o) { bless { dbh => $o{dbh} }, $class } sub dbh ($self) { $self->{dbh} }
}
{
    my $app = Hearth::Notes::App->new;
    my $dbh = DeadDbh->new; my $s1 = StoreWithDbh->new(dbh => $dbh);
    $app->store($s1); $app->identity(StoreWithDbh->new(dbh => $dbh));
    is $app->store, $s1, 'a live handle: the same store';
    $dbh->{alive} = 0;
    no warnings qw(redefine once);
    my $made = 0;
    local *Hearth::DB::Client::connect = sub { $made++; DeadDbh->new };
    $app->hearth({ base_domain => 'home.test', database => {} });
    my $s2 = $app->store;
    isnt $s2, $s1, 'a dead handle: a new store'; is $made, 1, 'reconnected once'; is ref $s2, 'Hearth::Notes::Store', 'the real class';
    is ref $app->identity, 'Hearth::Identity::Store', 'and the identity store came along'; is $app->identity->dbh, $s2->dbh, 'on the same handle'; is $made, 1, 'one connection for both';
}

done_testing;
