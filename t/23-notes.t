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
require Hearth::Notes::Store;
require Mojo::JSON;
require Hearth::CLI;

{
    package FakeIdentity;
    sub new { bless { accounts => { 1 => { account_id => 1, email => 'ann@home.test', display_name => 'Ann', status => 'active', roles => 'user' },
                                    2 => { account_id => 2, email => 'bob@home.test', display_name => 'Bob', status => 'active', roles => '' } },
                      sessions => { ('a' x 48) => 1, ('b' x 48) => 2 }, touched => {} }, shift }
    sub session ($self, $id) { my $acct = $self->{sessions}{$id} or return undef; my $a = $self->{accounts}{$acct}; return { session_id => $id, %$a, expires_at => '2027-01-01 00:00:00+00' } }
    sub touch_session ($self, $id) { $self->{touched}{$id}++; 1 }
    # the API's tokens (docs/api.md): a personal read token and a sign-in token of ann, as api_token_resolve answers them
    sub api_token_resolve ($self, $raw) { my %t = (('r' x 48) => { kind => 'personal', scope => 'read', name => 'phone', session_id => undef }, ('w' x 48) => { kind => 'session', scope => 'write', name => undef, session_id => 'a' x 48 });
                                          my $t = $t{$raw // ''} or return undef; return { %$t, %{ $self->{accounts}{1} }, roles => ['user'], expires_at => '2027-06-01 00:00:00+00' } }
    sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a }
    sub count_sessions ($self) { return scalar keys %{ $self->{sessions} } }

    package FakeNotes;    # notes.notes in memory, the same shapes the SQL returns
    my $clock = 0;
    sub _now { return sprintf('2026-12-09 10:%02d:%02d+00', int($clock / 60), $clock++ % 60) }
    sub new { bless { notes => {}, next => 0, shares => {}, versions => {}, vnext => 0, versions_kept => 20 }, shift }
    sub _row ($n) { return { %$n } }
    sub _nb ($n) { return defined $n && length $n ? $n : undef }
    sub _place ($f) { my $nb = _nb($f->{notebook}); return ($nb, defined $nb ? _nb($f->{folder}) : undef) }
    sub _list_row ($n) { my %r = %$n; $r{preview} = substr($n->{body}, 0, 200); $r{size} = length $n->{body}; delete $r{body}; return \%r }
    sub _mine ($self, $acct, $trash) { return grep { $_->{account_id} == $acct && (defined $_->{deleted_at} ? 1 : 0) == ($trash ? 1 : 0) } values %{ $self->{notes} } }
    sub list ($self, $acct, %o) {
        my @n = $self->_mine($acct, $o{trash});
        if (defined $o{q} && $o{q} =~ /\S/) { my $q = lc $o{q}; @n = grep { index(lc "$_->{title} $_->{body}", $q) >= 0 } @n }
        if (defined $o{notebook} && length $o{notebook}) {
            @n = grep { defined $_->{notebook} && $_->{notebook} eq $o{notebook} } @n;
            @n = grep { defined $_->{folder} && ($_->{folder} eq $o{folder} || index($_->{folder}, "$o{folder}/") == 0) } @n if defined $o{folder} && length $o{folder};
        }
        @n = grep { $_->{pinned} } @n if $o{pinned};
        @n = $o{trash} ? sort { $b->{deleted_at} cmp $a->{deleted_at} } @n : sort { $b->{pinned} <=> $a->{pinned} || $b->{updated_at} cmp $a->{updated_at} || $b->{note_id} <=> $a->{note_id} } @n;
        return map { _list_row($_) } @n;
    }
    sub get ($self, $acct, $id) { my $n = $self->{notes}{$id}; return $n && $n->{account_id} == $acct ? _row($n) : undef }
    sub create ($self, $acct, %f) { my $id = ++$self->{next}; my $t = _now(); my ($nb, $fd) = _place(\%f);
        $self->{notes}{$id} = { note_id => $id, account_id => $acct, title => $f{title} // '', body => $f{body} // '', format => $f{format} // 'markdown', notebook => $nb, folder => $fd, pinned => ($f{pinned} ? 1 : 0), revision => 1, created_at => $t, updated_at => $t, deleted_at => undef }; return _row($self->{notes}{$id}) }
    # a version when title, body or format changes; the last versions_kept stay
    sub _keep ($self, $n) { my $id = ++$self->{vnext}; $self->{versions}{$id} = { version_id => $id, note_id => $n->{note_id}, account_id => $n->{account_id}, revision => $n->{revision}, title => $n->{title}, format => $n->{format}, body => $n->{body}, saved_at => _now() };
        my @v = sort { $b->{version_id} <=> $a->{version_id} } grep { $_->{note_id} == $n->{note_id} } values %{ $self->{versions} }; delete $self->{versions}{ $_->{version_id} } for @v[ $self->{versions_kept} .. $#v ] }
    sub _changed ($n, %f) { return ($f{title} // '') ne $n->{title} || ($f{body} // '') ne $n->{body} || ($f{format} // 'markdown') ne $n->{format} }
    sub save ($self, $acct, $id, %f) { my $n = $self->{notes}{$id}; return undef unless $n && $n->{account_id} == $acct && !defined $n->{deleted_at} && $n->{revision} == ($f{revision} // -1);
        $self->_keep($n) if _changed($n, %f);
        my ($nb, $fd) = _place(\%f);
        @$n{qw(title body format notebook folder)} = ($f{title} // '', $f{body} // '', $f{format} // 'markdown', $nb, $fd); $n->{revision}++; $n->{updated_at} = _now(); return _row($n) }
    sub replace_at ($self, $acct, $id, %f) { my $n = $self->{notes}{$id}; return undef unless $n && $n->{account_id} == $acct && !defined $n->{deleted_at};
        $self->_keep($n) if _changed($n, %f);
        my ($nb, $fd) = _place(\%f);
        @$n{qw(title body format notebook folder pinned)} = ($f{title} // '', $f{body} // '', $f{format} // 'markdown', $nb, $fd, $f{pinned} ? 1 : 0); $n->{revision}++;
        $n->{created_at} = $f{created_at} if defined $f{created_at}; $n->{updated_at} = $f{updated_at} // $f{created_at} // _now(); return _row($n) }
    sub versions ($self, $acct, $id) { return map { my %r = %$_; $r{size} = length delete $r{body}; \%r } sort { $b->{version_id} <=> $a->{version_id} } grep { $_->{note_id} == $id && $_->{account_id} == $acct } values %{ $self->{versions} } }
    sub version ($self, $acct, $id, $vid) { my $v = $self->{versions}{$vid}; return $v && $v->{note_id} == $id && $v->{account_id} == $acct ? _row($v) : undef }
    sub set_pinned ($self, $acct, $id, $on) { my $n = $self->{notes}{$id}; return 0 unless $n && $n->{account_id} == $acct && !defined $n->{deleted_at}; $n->{pinned} = $on ? 1 : 0; 1 }
    sub trash ($self, $acct, $id) { my $n = $self->{notes}{$id}; return 0 unless $n && $n->{account_id} == $acct && !defined $n->{deleted_at}; $n->{deleted_at} = _now(); $n->{pinned} = 0; 1 }
    sub restore ($self, $acct, $id) { my $n = $self->{notes}{$id}; return 0 unless $n && $n->{account_id} == $acct && defined $n->{deleted_at}; $n->{deleted_at} = undef; $n->{updated_at} = _now(); 1 }
    sub destroy ($self, $acct, $id) { my $n = $self->{notes}{$id}; return 0 unless $n && $n->{account_id} == $acct && defined $n->{deleted_at}; delete $self->{notes}{$id}; delete $self->{versions}{$_} for grep { $self->{versions}{$_}{note_id} == $id } keys %{ $self->{versions} }; 1 }
    sub empty_trash ($self, $acct) { my @t = $self->_mine($acct, 1); $self->destroy($acct, $_->{note_id}) for @t; return scalar @t }
    sub purge ($self, $days) { my @old = grep { defined $_->{deleted_at} && $_->{old} } values %{ $self->{notes} }; delete $self->{notes}{ $_->{note_id} } for @old; return scalar @old }
    sub purgeable ($self, $days) { return scalar grep { defined $_->{deleted_at} && $_->{old} } values %{ $self->{notes} } }
    sub count ($self, $acct) { return { notes => scalar($self->_mine($acct, 0)), trash => scalar($self->_mine($acct, 1)), pinned => scalar(grep { $_->{pinned} } $self->_mine($acct, 0)) } }
    sub notebooks ($self, $acct) { my %c; $c{ $_->{notebook} }++ for grep { defined $_->{notebook} } $self->_mine($acct, 0); return map { { notebook => $_, notes => $c{$_} } } sort { lc $a cmp lc $b } keys %c }
    sub rename_notebook ($self, $acct, $from, $to) { my @n = grep { $_->{account_id} == $acct && defined $_->{notebook} && $_->{notebook} eq $from } values %{ $self->{notes} }; for (@n) { $_->{notebook} = _nb($to); $_->{folder} = undef unless defined $_->{notebook} } return scalar @n }
    sub folders ($self, $acct, $nb) { my %c; $c{ $_->{folder} }++ for grep { defined $_->{notebook} && $_->{notebook} eq $nb && defined $_->{folder} } $self->_mine($acct, 0); return Hearth::Notes::Store::folder_tree(%c) }
    sub rename_folder ($self, $acct, $nb, $from, $to) { my @n = grep { $_->{account_id} == $acct && defined $_->{notebook} && $_->{notebook} eq $nb && defined $_->{folder} && ($_->{folder} eq $from || index($_->{folder}, "$from/") == 0) } values %{ $self->{notes} };
        for (@n) { $_->{folder} = length $to ? $to . substr($_->{folder}, length $from) : undef } return scalar @n }
    sub by_title ($self, $acct, $title, $nb = undef) { $title = ($title // '') =~ s/\s+/ /gr =~ s/^ | $//gr; return undef unless length $title;
        my ($n) = sort { (defined $b->{notebook} && defined $nb && $b->{notebook} eq $nb ? 1 : 0) <=> (defined $a->{notebook} && defined $nb && $a->{notebook} eq $nb ? 1 : 0) || $b->{updated_at} cmp $a->{updated_at} } grep { lc $_->{title} eq lc $title } $self->_mine($acct, 0);
        return $n ? { note_id => $n->{note_id}, title => $n->{title}, notebook => $n->{notebook}, folder => $n->{folder} } : undef }
    sub find_titled ($self, $acct, $title, $nb) { return undef unless defined $title && length $title; my ($n) = sort { $a->{note_id} <=> $b->{note_id} } grep { $_->{title} eq $title && (defined $_->{notebook} ? $_->{notebook} : '') eq (_nb($nb) // '') } $self->_mine($acct, 0); return $n ? $n->{note_id} : undef }
    # shares: token -> row; expired => 1 is how a test moves the clock past expires_at
    sub share ($self, $acct, $id, $days = 0) { my $n = $self->{notes}{$id}; return undef unless $n && $n->{account_id} == $acct && !defined $n->{deleted_at};
        $self->unshare_note($acct, $id); my $t = Hearth::Notes::Store::new_token();
        return _row($self->{shares}{$t} = { token => $t, account_id => $acct, note_id => $id, created_at => _now(), expires_at => ($days ? "2026-12-" . (9 + $days) . " 10:00:00+00" : undef), expired => 0 }) }
    sub share_of ($self, $acct, $id) { my ($s) = grep { $_->{account_id} == $acct && $_->{note_id} == $id } values %{ $self->{shares} }; return $s ? _row($s) : undef }
    sub unshare_note ($self, $acct, $id) { my @s = grep { $_->{account_id} == $acct && $_->{note_id} == $id } values %{ $self->{shares} }; delete $self->{shares}{ $_->{token} } for @s; return scalar @s }
    sub shared ($self, $token) { my $s = $self->{shares}{$token} or return undef; return undef if $s->{expired}; my $n = $self->{notes}{ $s->{note_id} }; return undef if !$n || defined $n->{deleted_at};
        return { note_id => $n->{note_id}, title => $n->{title}, body => $n->{body}, format => $n->{format}, updated_at => $n->{updated_at}, expires_at => $s->{expires_at} } }
    sub shares ($self, %o) { return map { my $n = $self->{notes}{ $_->{note_id} }; +{ %$_, email => "acct$_->{account_id}\@home.test", state => (defined $n->{deleted_at} ? 'trashed' : $_->{expired} ? 'expired' : 'live') } }
        sort { $a->{created_at} cmp $b->{created_at} } grep { !defined $o{account_id} || $_->{account_id} == $o{account_id} } values %{ $self->{shares} } }
    sub unshare ($self, $token) { return delete $self->{shares}{$token} ? 1 : 0 }
    sub count_all ($self) { die "db gone\n" if $self->{dead}; return scalar keys %{ $self->{notes} } }
    sub accounts ($self) { my %by; for (values %{ $self->{notes} }) { my $r = $by{ $_->{account_id} } //= { account_id => $_->{account_id}, email => "acct$_->{account_id}\@home.test", notes => 0, trash => 0, notebooks => 0, nb => {}, last_change => '' };
        defined $_->{deleted_at} ? $r->{trash}++ : $r->{notes}++; $r->{nb}{ $_->{notebook} }++ if defined $_->{notebook} && !defined $_->{deleted_at}; $r->{last_change} = $_->{updated_at} if $_->{updated_at} gt $r->{last_change} }
        return map { $by{$_}{notebooks} = keys %{ delete $by{$_}{nb} }; $by{$_} } sort keys %by }
    sub all_of ($self, $acct) { return map { _row($_) } sort { $a->{note_id} <=> $b->{note_id} } grep { $_->{account_id} == $acct } values %{ $self->{notes} } }
    sub create_at ($self, $acct, %f) { my $n = $self->create($acct, %f); my $r = $self->{notes}{ $n->{note_id} };
        $r->{created_at} = $f{created_at} if defined $f{created_at}; $r->{updated_at} = $f{updated_at} // $f{created_at} // $r->{updated_at}; return _row($r) }
    sub find_same ($self, $acct, $title, $body) { my ($n) = sort { $a->{note_id} <=> $b->{note_id} } grep { $_->{account_id} == $acct && $_->{title} eq ($title // '') && $_->{body} eq ($body // '') } values %{ $self->{notes} }; return $n ? $n->{note_id} : undef }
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
$ann->get_ok('/')->status_is(200)->text_like('title' => qr/^Notes .{1,2} home\.test$/)->content_like(qr/No notes yet/)->header_is('Cache-Control' => 'no-store');
ok $ids->{touched}{ 'a' x 48 }, 'the session was touched';
$ann->get_ok('/new')->status_is(200)->element_exists('form#note input[name=title]')->element_exists('form#note textarea[name=body]')->element_exists_not('input[name=revision]');
$ann->post_ok('/new' => form => { title => 'Shopping', body => "milk\r\neggs" })->status_is(403)->content_like(qr/did not come from a page of home\.test/, 'a POST needs our Origin');
$ann->post_ok('/new' => \%origin => form => { title => '  Shopping  list ', body => "milk\r\neggs\r\n" })->status_is(302)->header_is(Location => '/n/1');
is $notes->{notes}{1}{title}, 'Shopping list', 'title trimmed and single-spaced'; is $notes->{notes}{1}{body}, "milk\neggs\n", 'CRLF normalised';
$ann->get_ok('/n/1')->status_is(200)->text_like('title' => qr/^Shopping list .{1,2} home\.test$/)->text_is('h2.note' => 'Shopping list')->text_is('.md p' => "milk\neggs")->content_like(qr/Saved\./, 'flash notice after the redirect')
    ->element_exists('a.btn[href="/n/1/edit"]', 'an Edit button')->element_exists_not('textarea')->element_exists('form[action="/n/1/share"] select[name=days]', 'share by link offered')->element_exists_not('form[action="/n/1/unshare"]');
$ann->get_ok('/n/1/edit')->status_is(200)->element_exists('input[name=revision][value=1]')->text_is('textarea' => "milk\neggs\n")->element_exists('input[name=notebook][list=notebooks]')->element_exists('a.btn[href="/n/1"]', 'the editor, with a way back');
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
is $notes->{notes}{1}{notebook}, undef, 'the form without a notebook field: none';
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
$ann->get_ok('/n/1')->status_is(200)->text_like('form[action="/n/1/pin"] button' => qr/Unpin/)->content_like(qr/Pinned\./)->element_exists('h2.note.pin');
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
$ann->get_ok('/export')->status_is(200)->header_like('Content-Disposition' => qr/^attachment; filename="notes-\d{4}-\d\d-\d\d\.json"$/)->json_is('/0/note_id' => 1)->json_is('/0/body' => "milk\nbutter\n")->json_is('/0/pinned' => Mojo::JSON->false)->json_is('/1/title' => '')->json_is('/0/notebook' => undef, 'export carries notebook (null: none)');
# the trash
$ann->post_ok('/n/2/trash' => \%origin)->status_is(302)->header_is(Location => '/');
$ann->get_ok('/')->status_is(200)->element_count_is('ul.notes li', 1); is $ann->tx->res->dom->at('nav.sidenav a[href="/trash"]')->all_text, 'Trash 1', 'the sidebar counts the trash';
$ann->get_ok('/trash')->status_is(200)->text_like('title' => qr/^Trash/)->element_count_is('ul.notes li', 1)->content_like(qr/deleted for good after 14 days/, 'trash_days from config');
$ann->get_ok('/n/2')->status_is(200)->content_like(qr/This note is in the trash since/)->element_exists_not('form#note')->element_exists('form[action="/n/2/restore"]')->element_exists_not('a[href="/n/2/edit"]')->element_exists_not('.share');
$ann->get_ok('/n/2/edit')->status_is(302)->header_is(Location => '/n/2', 'no editor for a trashed note');
$ann->post_ok('/n/2/share' => \%origin => form => { days => 7 })->status_is(409)->content_like(qr/in the trash cannot be shared/);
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
$ann->get_ok('/' => { 'X-Forwarded-Proto' => 'https' })->status_is(200)->element_exists('.menu a[href="https://account.home.test/"]', 'the account menu (the account site), with the scheme nginx saw')->element_exists('.menu form[action="https://login.home.test/logout"]');

# ---- Markdown: the note page renders it, the editor and the text keep the source
$ann->post_ok('/new' => \%origin => form => { title => 'Readme', body => "# Heading\n\nSome *em* and **strong** and `code`.\n\n- one\n- two\n\n```\nraw <b>\n```\n\nA [link](https://example.test/x) and <script>alert(1)</script> and [bad](javascript:alert(1)).\n" })->status_is(302);
my $md_id = ($ann->tx->res->headers->location =~ m{/n/(\d+)})[0];
$ann->get_ok("/n/$md_id")->status_is(200)->text_is('.md h1' => 'Heading')->element_exists('.md em')->element_exists('.md strong')->element_exists('.md code')->element_count_is('.md ul li', 2)
    ->text_is('.md pre code' => "raw <b>\n", 'code block: the <b> is text (escaped in the HTML)')->element_exists('.md a[href="https://example.test/x"]')->element_exists_not('.md a[href^="javascript"]')
    ->content_like(qr/&lt;script&gt;alert\(1\)&lt;\/script&gt;/, 'a script tag shows as text')->content_unlike(qr/<script>alert/, 'and is never markup')->content_like(qr/\[bad\]\(javascript:alert\(1\)\)/, 'a javascript: link is text');
$ann->get_ok("/n/$md_id/edit")->status_is(200)->text_like('textarea' => qr/^# Heading\n\nSome \*em\*/, 'the editor has the source');
$ann->get_ok("/n/$md_id/text")->status_is(200)->content_like(qr/^Readme\n\n# Heading\n/, 'plain text is the source');
$ann->get_ok('/')->status_is(200)->text_is('ul.notes li:nth-child(1) .t' => 'Readme')->text_like('ul.notes li:nth-child(1) .p' => qr/^# Heading Some \*em\*/, 'the list shows the source, escaped');
$ann->post_ok('/new' => \%origin => form => { title => '', body => "## Only a heading\nbody" })->status_is(302);
my $hid = ($ann->tx->res->headers->location =~ m{/n/(\d+)})[0];
$ann->get_ok("/n/$hid")->status_is(200)->text_is('h2.note' => 'Only a heading', 'a heading line stands in for the title without its marks');
$ann->post_ok("/n/$hid/trash" => \%origin)->status_is(302); $ann->post_ok("/n/$hid/destroy" => \%origin)->status_is(302);
# the editor still saves, and still refuses a stale revision
$ann->post_ok("/n/$md_id" => \%origin => form => { title => 'Readme', body => "# Heading\n\nchanged\n", revision => 1 })->status_is(302)->header_is(Location => "/n/$md_id");
$ann->get_ok("/n/$md_id")->status_is(200)->text_is('.md p' => 'changed');
$ann->post_ok("/n/$md_id" => \%origin => form => { title => 'Readme', body => "stale\n", revision => 1 })->status_is(409)->text_like('.error' => qr/saved somewhere else/)->text_is('textarea' => "stale\n")->text_is('pre.body' => "# Heading\n\nchanged\n", 'the saved version is shown as source')
    ->element_exists('input[name=revision][value=2]');
is $notes->{notes}{$md_id}{body}, "# Heading\n\nchanged\n", 'nothing overwritten';

# ---- notebooks: a name on the note; the sidebar, the filter, rename
$ann->get_ok('/')->status_is(200)->element_exists('nav.sidenav a.is-active[href="/"]')->element_exists('nav.sidenav a[href="/?pinned=1"]')->element_exists('nav.sidenav a[href="/trash"]')
    ->element_exists_not('nav.sidenav a.book', 'no notebooks yet: no notebook list');
is $ann->tx->res->dom->at('nav.sidenav a.is-active')->all_text, 'All 2', 'All, with the count';
$ann->get_ok('/new?notebook=Work')->status_is(200)->element_exists('input[name=notebook][value=Work]', 'a new note from a notebook starts in it');
$ann->post_ok('/new' => \%origin => form => { title => 'Plan', body => 'q1', notebook => '  Work ' })->status_is(302);
my $plan = ($ann->tx->res->headers->location =~ m{/n/(\d+)})[0];
is $notes->{notes}{$plan}{notebook}, 'Work', 'notebook trimmed';
$ann->post_ok('/new' => \%origin => form => { title => 'Budget', body => 'numbers', notebook => 'Work' })->status_is(302);
my $budget = ($ann->tx->res->headers->location =~ m{/n/(\d+)})[0];
$ann->post_ok('/new' => \%origin => form => { title => 'Cake', body => 'flour', notebook => 'home' })->status_is(302);
my $cake = ($ann->tx->res->headers->location =~ m{/n/(\d+)})[0];
$ann->post_ok('/new' => \%origin => form => { title => 'Long', body => '', notebook => 'x' x 101 })->status_is(400)->text_like('.error' => qr/notebook name is too long/);
$ann->get_ok('/')->status_is(200)->text_is('ul.notes li:nth-child(1) .m .nb' => 'home', 'the list names the notebook');
is_deeply [ map { $_->all_text } $ann->tx->res->dom->find('nav.sidenav a.book')->each ], [ 'home 1', 'Work 2' ], 'notebooks by name, with counts';
$ann->get_ok("/n/$plan")->status_is(200)->element_exists('.meta a[href="/?notebook=Work"]', 'the note links to its notebook');
$ann->get_ok("/n/$plan/edit")->status_is(200)->element_exists('input[name=notebook][value=Work]')->element_exists('datalist#notebooks option[value=Work]')->element_exists('datalist#notebooks option[value=home]', 'the editor offers the names in use');
$ann->get_ok('/?notebook=Work')->status_is(200)->text_like('title' => qr/^Work .{1,2} home\.test$/)->element_count_is('ul.notes li', 2)->element_exists('nav.sidenav a.is-active[href="/?notebook=Work"]')
    ->element_exists('form[action="/notebooks/rename"] input[name=from][value=Work]')->element_exists('header a[href="/new?notebook=Work"]', 'New note keeps the notebook');
$ann->get_ok('/?notebook=Work&q=numbers')->status_is(200)->element_count_is('ul.notes li', 1)->content_like(qr/1 note matching "numbers" in "Work"/, 'search within a notebook');
$ann->get_ok('/?notebook=Nope')->status_is(200)->element_count_is('ul.notes li', 0)->content_like(qr/This notebook is empty/);
$ann->get_ok('/?pinned=1')->status_is(200)->text_like('title' => qr/^Pinned/)->content_like(qr/No pinned notes/);
# moving a note between notebooks, and out
$ann->post_ok("/n/$cake" => \%origin => form => { title => 'Cake', body => 'flour', notebook => 'Food', revision => 1 })->status_is(302);
is $notes->{notes}{$cake}{notebook}, 'Food', 'moved';
$ann->post_ok("/n/$cake" => \%origin => form => { title => 'Cake', body => 'flour', notebook => '', revision => 2 })->status_is(302);
is $notes->{notes}{$cake}{notebook}, undef, 'and out: an empty name is no notebook';
$ann->post_ok("/n/$cake" => \%origin => form => { title => 'Cake', body => 'flour', notebook => 'home', revision => 3 })->status_is(302);
# rename: every note of the name
$ann->post_ok('/notebooks/rename' => \%origin => form => { from => 'Work', to => ' Office ' })->status_is(302)->header_is(Location => '/?notebook=Office');
is $notes->{notes}{$plan}{notebook}, 'Office', 'renamed'; is $notes->{notes}{$budget}{notebook}, 'Office', 'both'; is $notes->{notes}{$cake}{notebook}, 'home', 'the other notebook untouched';
$ann->get_ok('/?notebook=Office')->status_is(200)->content_like(qr/Renamed the notebook &quot;Work&quot; to &quot;Office&quot; \(2 notes\)/)->element_count_is('ul.notes li', 2);
$ann->post_ok('/notebooks/rename' => \%origin => form => { from => 'home', to => '' })->status_is(302)->header_is(Location => '/');
is $notes->{notes}{$cake}{notebook}, undef, 'removing a notebook keeps the notes';
$ann->get_ok('/')->status_is(200)->content_like(qr/Removed the notebook &quot;home&quot; \(1 note kept, no notebook\)/)->element_count_is('nav.sidenav a.book', 1);
$ann->post_ok('/notebooks/rename' => \%origin => form => { from => '', to => 'x' })->status_is(400);
$ann->post_ok('/notebooks/rename' => \%origin => form => { from => 'Office', to => 'x' x 101 })->status_is(400);
$ann->post_ok('/notebooks/rename' => \%origin => form => { from => 'Office', to => 'Work' })->status_is(302);
$ann->get_ok('/export')->status_is(200); is((grep { $_->{note_id} == $plan } @{ $ann->tx->res->json })[0]{notebook}, 'Work', 'export carries the notebook');
$bob->get_ok('/?notebook=Work')->status_is(200)->element_count_is('ul.notes li', 0)->element_exists_not('nav.sidenav a.book', "bob sees none of ann's notebooks");
$bob->post_ok('/notebooks/rename' => \%origin => form => { from => 'Work', to => 'Mine' })->status_is(302);
is $notes->{notes}{$plan}{notebook}, 'Work', "bob's rename touches nothing of ann's";

# ---- the pane: on every page, the list's context kept; the phone's drawer and back button
my $pub2 = fresh(); my $api2 = fresh(); my %bearer2 = (Authorization => 'Bearer ' . ('a' x 48));
$ann->get_ok('/')->status_is(200)->element_exists('body.notes.is-list', 'the list page')->element_exists('nav#pane.sidenav.pane form.search input[name=q]', 'the search box on top of the pane')
    ->element_exists('nav#pane .pane__books a.is-active[href="/"]', 'All is the open tab')->element_exists('nav#pane[data-back="/"]')->element_exists('nav#pane .sidenav__foot a[href="/trash"]')
    ->element_exists('.pane-bar label[for=pane-toggle]', 'the drawer button (shown on a phone)')->element_exists('input#pane-toggle.sidenav-toggle');
$ann->get_ok("/n/$plan")->status_is(200)->element_exists('body.notes.is-note', 'a note page')->element_exists('nav#pane', 'keeps the pane')
    ->element_exists("nav#pane ul.notes a.is-active[href=\"/n/$plan?notebook=Work\"]", "the open note marked in the list, its links in the same context")->element_exists('nav#pane .pane__books a.is-active[href="/?notebook=Work"]', "no context given: the note's notebook is open")
    ->element_count_is('nav#pane ul.notes li', 2, "the notebook's notes")->element_exists('.pane-bar a.back[href="/?notebook=Work"]', 'the way back to that list')->element_exists("a.btn.edit[href=\"/n/$plan/edit?notebook=Work\"]", 'Edit keeps the context');
$ann->get_ok("/n/$plan?notebook=")->status_is(200)->element_exists('nav#pane .pane__books a.is-active[href="/"]', 'notebook= (empty) is All')->element_count_is('nav#pane ul.notes li', 5)
    ->element_exists("nav#pane ul.notes a.is-active[href=\"/n/$plan?notebook=\"]")->element_exists('.pane-bar a.back[href="/?notebook="]')->element_exists('nav#pane[data-back="/?notebook="]', 'Esc goes back to All');
$ann->get_ok("/n/$plan?q=q1")->status_is(200)->element_count_is('nav#pane ul.notes li', 1); like $ann->tx->res->dom->at('nav#pane .pane__head')->all_text, qr/Search.*"q1".*clear/s, 'a search is a context too';
$ann->get_ok("/n/1?notebook=Work")->status_is(200)->element_count_is('nav#pane ul.notes li', 2)->element_exists_not('nav#pane ul.notes a.is-active', 'a note outside the open list: the list stays, nothing marked');
$ann->get_ok("/n/$plan/edit?notebook=Work")->status_is(200)->element_exists('nav#pane')->element_exists("a.btn[href=\"/n/$plan?notebook=Work\"]", 'Cancel goes back to the note in its context');
$ann->get_ok('/trash')->status_is(200)->element_exists('nav#pane .sidenav__foot a.is-active[href="/trash"]')->element_exists('nav#pane ul.notes', 'the live notes beside the trash');
$ann->get_ok('/?notebook=Work')->status_is(200)->content_like(qr/Keys: j\/k next and previous note/, 'the keys are named')->content_like(qr/e\.key === 'j' \|\| e\.key === 'k'/, 'and handled');

# ---- formats: text, html (sanitised) and wiki beside markdown; the editor's select; the pane names them
$ann->post_ok('/new' => \%origin => form => { title => 'Hostile', body => "<p>hi <b>x</b></p><script>alert(1)</script><a href=\"javascript:alert(1)\" onclick=\"x\">j</a><img src=\"https://img.test/i.png\" onerror=\"e\"><iframe src=\"https://x\"></iframe>", format => 'html' })->status_is(302);
my $html_id = ($ann->tx->res->headers->location =~ m{/n/(\d+)})[0];
is $notes->{notes}{$html_id}{format}, 'html', 'the format is stored';
$ann->get_ok("/n/$html_id")->status_is(200)->text_is('.md p b' => 'x', 'the tags that may stay do')->content_unlike(qr/<script>alert/, 'a script never comes back')->content_unlike(qr/onerror|onclick/, 'no handler')
    ->element_exists_not('.md a[href]', 'a javascript: href is dropped (the text stays)')->text_is('.md a' => 'j')->element_exists('.md img[src="https://img.test/i.png"][loading=lazy]', 'a web image stays')->element_exists_not('.md iframe')
    ->text_is('.meta .fmt' => 'HTML');
$ann->get_ok("/n/$html_id/edit")->status_is(200)->element_exists('select[name=format] option[value=html][selected]', 'the editor shows the format')->element_count_is('select[name=format] option', 4)
    ->text_like('textarea' => qr/^<p>hi <b>x<\/b><\/p><script>alert\(1\)<\/script>/, 'the source as typed');
$ann->get_ok('/')->status_is(200)->text_like("nav#pane ul.notes a[href=\"/n/$html_id\"] .m" => qr/\S HTML$/, 'the pane names a format that is not Markdown')->text_is("nav#pane ul.notes a[href=\"/n/$html_id\"] .p" => 'hi x j', 'the preview is the text, not the tags');
$ann->post_ok('/new' => \%origin => form => { title => 'Plain', body => "a <b> & *not em*\nsee https://x.test/p.", format => 'text' })->status_is(302);
my $text_id = ($ann->tx->res->headers->location =~ m{/n/(\d+)})[0];
$ann->get_ok("/n/$text_id")->status_is(200)->text_like('.md pre.text' => qr/^a <b> & \*not em\*\nsee /, 'text: as typed, escaped')->element_exists('.md pre.text a[href="https://x.test/p"]', 'a bare URL is a link')->element_exists_not('.md em')->text_is('.meta .fmt' => 'Plain text');
$ann->post_ok('/new' => \%origin => form => { title => 'Wiki', body => "== Head ==\n'''bold''' and ''em'' [[Shopping list]] and [[nope|make me]]s\n* one\n** two\n<b onclick=\"x\">typed</b><script>alert(1)</script>", format => 'wiki', notebook => 'Work' })->status_is(302);
my $wiki_id = ($ann->tx->res->headers->location =~ m{/n/(\d+)})[0];
$ann->get_ok("/n/$wiki_id")->status_is(200)->text_is('.md h2' => 'Head')->text_is('.md strong' => 'bold')->text_is('.md em' => 'em')->element_exists('.md ul li ul li', 'nested wiki lists')
    ->element_exists('.md a.wikilink[href="/n/1"]', '[[Title]] links to the note with that title')->text_is('.md a.wikilink[href="/n/1"]' => 'Shopping list')
    ->element_exists('.md a.wikilink--missing[href="/new?title=nope&notebook=Work"]', 'a missing title offers to make the note, in this notebook')->text_is('.md a.wikilink--missing' => 'make mes', 'shown as, with the trailing letters as on a wiki')
    ->text_is('.md b' => 'typed', 'typed HTML passes the gate')->content_unlike(qr/<script>alert|onclick/, 'the dangerous parts do not')->text_is('.meta .fmt' => 'Wiki');
$ann->get_ok('/new?title=nope&notebook=Work')->status_is(200)->element_exists('input[name=title][value=nope]')->element_exists('input[name=notebook][value=Work]', 'the make-this-note link prefills the editor');
$ann->post_ok('/new' => \%origin => form => { title => 'x', body => 'y', format => 'rtf' })->status_is(400)->text_like('.error' => qr/format must be markdown, text, html or wiki/);
# [[links]] in Markdown: case ignored, the note's own notebook first, shown-as text
$ann->post_ok("/n/$plan" => \%origin => form => { title => 'Plan', body => "See [[budget]] and [[Budget|the numbers]] and [[Not yet]].", notebook => 'Work', revision => $notes->{notes}{$plan}{revision} })->status_is(302);
$ann->get_ok("/n/$plan")->status_is(200)->element_count_is(".md a.wikilink[href=\"/n/$budget\"]", 2, 'a link per mention, case ignored')->text_is(".md a.wikilink[href=\"/n/$budget\"]:nth-of-type(2)" => 'the numbers')
    ->element_exists('.md a.wikilink--missing[href="/new?title=Not%20yet&notebook=Work"]');
$ann->post_ok("/n/$plan" => \%origin => form => { title => 'Plan', body => 'q1', notebook => 'Work', revision => $notes->{notes}{$plan}{revision} })->status_is(302);   # back as it was
# the public page: a [[link]] is text (nothing of the owner's is reachable), the format is rendered all the same
$ann->post_ok("/n/$wiki_id/share" => \%origin => form => { days => 0 })->status_is(302);
my ($wshare) = grep { $_->{note_id} == $wiki_id } values %{ $notes->{shares} };
$pub2->get_ok("/s/$wshare->{token}")->status_is(200)->text_is('.md h2' => 'Head')->text_is('.md strong' => 'bold')->element_exists_not('.md a.wikilink')->text_is('.md span.wikilink' => 'Shopping list', 'a plain span on the public page')->content_unlike(qr/<script>alert/);
$ann->post_ok("/n/$wiki_id/unshare" => \%origin)->status_is(302);
# the API carries the format
$api2->get_ok("/api/notes/$html_id" => \%bearer2)->status_is(200)->json_is('/format' => 'html')->json_like('/body' => qr/^<p>hi/)->json_like('/created_at' => qr/^2026-12-09T10:\d\d:\d\dZ$/)->json_like('/updated_at' => qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'the stamps ISO 8601 UTC');
$api2->post_ok('/api/notes' => \%bearer2 => json => { title => 'Api wiki', body => "'''b'''", format => 'wiki' })->status_is(201)->json_is('/format' => 'wiki');
# an API token in place of the session id (docs/api.md "One token everywhere"): a read token lists, and may not write; a sign-in token writes
{
    my $tk = fresh();
    my %read = (Authorization => 'Bearer ' . ('r' x 48)); my %write = (Authorization => 'Bearer ' . ('w' x 48));
    $tk->get_ok('/api/notes' => \%read)->status_is(200)->json_has('/notes', 'a personal read token lists the notes');
    $tk->post_ok('/api/notes' => \%read => json => { title => 'By token', body => 'no' })->status_is(403)->json_is('/error' => 'this token may only read', 'a read token may not POST');
    $tk->post_ok('/api/notes' => \%write => json => { title => 'By token', body => 'yes' })->status_is(201)->json_is('/title' => 'By token', 'a sign-in token writes');
    my $id = $tk->tx->res->json->{note_id};
    $tk->delete_ok("/api/notes/$id" => \%read)->status_is(403, 'DELETE is a write too');
    $tk->delete_ok("/api/notes/$id" => \%write)->status_is(200);
    $tk->get_ok('/api/notes' => { Authorization => 'Bearer ' . ('z' x 48) })->status_is(401, 'an unknown token: a stranger');
    $tk->post_ok("/n/$id/destroy" => \%write)->status_is(302, 'gone for good (the verbs below count what is left)');
}
my $apiw_id = $api2->tx->res->json->{note_id};
$api2->put_ok("/api/notes/$apiw_id" => \%bearer2 => json => { title => 'Api wiki', body => "''i''", revision => 1 })->status_is(200)->json_is('/format' => 'wiki', 'a PUT without format keeps it')->json_is('/revision' => 2);
$api2->put_ok("/api/notes/$apiw_id" => \%bearer2 => json => { title => 'Api wiki', body => "''i''", revision => 2, format => 'md' })->status_is(200)->json_is('/format' => 'markdown', 'md is markdown');
$api2->put_ok("/api/notes/$apiw_id" => \%bearer2 => json => { title => 'Api wiki', body => 'x', revision => 3, format => 'docx' })->status_is(400)->json_like('/error' => qr/format must be/);
$api2->get_ok('/api/notes' => \%bearer2)->status_is(200); { my ($row) = grep { $_->{note_id} == $html_id } @{ $api2->tx->res->json->{notes} }; is $row->{format}, 'html', 'the list carries the format' }

# ---- folders inside a notebook: a path on the note; the pane's tree; rename and remove
$ann->post_ok('/new' => \%origin => form => { title => 'Return 2025', body => 'forms', notebook => 'Work', folder => ' /Taxes//2025/ ' })->status_is(302);
my $tax = ($ann->tx->res->headers->location =~ m{/n/(\d+)})[0];
is $notes->{notes}{$tax}{folder}, 'Taxes/2025', 'the folder path cleaned';
$ann->post_ok('/new' => \%origin => form => { title => 'Lost', body => 'x', folder => 'Somewhere' })->status_is(400)->text_like('.error' => qr/A folder needs a notebook/);
$ann->post_ok('/new' => \%origin => form => { title => 'Long', body => 'x', notebook => 'Work', folder => 'x' x 201 })->status_is(400)->text_like('.error' => qr/folder path is too long/);
$ann->get_ok('/?notebook=Work')->status_is(200)->element_exists('nav#pane .pane__folders a.root.is-active[href="/?notebook=Work"]', 'the notebook root, open')
    ->element_exists('nav#pane .pane__folders a.folder[href="/?notebook=Work&folder=Taxes"][style="--d:0"]', 'the implied parent folder')->element_exists('nav#pane .pane__folders a.folder[href="/?notebook=Work&folder=Taxes%2F2025"][style="--d:1"]', 'the folder, one level in')
;
is $ann->tx->res->dom->at('nav#pane .pane__folders a.folder[href="/?notebook=Work&folder=Taxes%2F2025"]')->all_text, '2025 1', 'named by its last part, with its count';
like $ann->tx->res->dom->at("nav#pane ul.notes a[href=\"/n/$tax?notebook=Work\"] .m")->all_text, qr/in Taxes\/2025/, 'the row says where it is';
$ann->get_ok('/?notebook=Work&folder=Taxes')->status_is(200)->element_count_is('nav#pane ul.notes li', 1, 'a parent folder lists what is under it')->element_exists('nav#pane .pane__folders a.folder.is-active[href="/?notebook=Work&folder=Taxes"]')
    ->text_like('title' => qr/^Work \/ Taxes/)->text_is('.bar h2:nth-of-type(1)' => 'Notebook: Work')->element_exists('form[action="/folders/rename"] input[name=from][value=Taxes]', 'rename and remove the folder')
    ->element_exists("nav#pane ul.notes a[href=\"/n/$tax?notebook=Work&folder=Taxes\"]", 'the folder is the context');
$ann->get_ok('/?notebook=Work&folder=Taxes%2F2025')->status_is(200)->element_count_is('nav#pane ul.notes li', 1)->element_exists("nav#pane ul.notes a[href=\"/n/$tax?notebook=Work&folder=Taxes%2F2025\"]")->element_exists('header a[href="/new?notebook=Work&folder=Taxes%2F2025"]', 'a new note starts in the folder');
$ann->get_ok('/?notebook=Work&folder=Nope')->status_is(200)->element_count_is('nav#pane ul.notes li', 0)->content_like(qr/This folder is empty/);
$ann->get_ok("/n/$tax")->status_is(200)->element_exists('.meta a[href="/?notebook=Work&folder=Taxes%2F2025"]', 'the note links to its folder');
$ann->get_ok("/n/$tax/edit")->status_is(200)->element_exists('input[name=folder][value="Taxes/2025"]')->element_exists('datalist#nbfolders option[value="Taxes/2025"]')->element_exists('datalist#nbfolders option[value=Taxes]', 'the editor offers the notebook\'s folders');
$ann->post_ok('/folders/rename' => \%origin => form => { notebook => 'Work', from => 'Taxes', to => 'Tax' })->status_is(302)->header_is(Location => '/?notebook=Work&folder=Tax');
is $notes->{notes}{$tax}{folder}, 'Tax/2025', 'renaming a parent moves what is under it';
$ann->get_ok('/?notebook=Work&folder=Tax')->status_is(200)->content_like(qr/Renamed the folder &quot;Taxes&quot; to &quot;Tax&quot; \(1 note\)/);
$ann->post_ok('/folders/rename' => \%origin => form => { notebook => 'Work', from => 'Tax/2025', to => '' })->status_is(302)->header_is(Location => '/?notebook=Work');
is $notes->{notes}{$tax}{folder}, undef, 'removing a folder puts its notes at the root';
$ann->get_ok('/?notebook=Work')->status_is(200)->content_like(qr/Removed the folder &quot;Tax\/2025&quot; \(1 note kept, in &quot;Work&quot;\)/)->element_exists_not('nav#pane .pane__folders', 'no folders left: no folder list');
$ann->post_ok('/folders/rename' => \%origin => form => { notebook => '', from => 'x', to => 'y' })->status_is(400);
$ann->post_ok("/n/$tax" => \%origin => form => { title => 'Return 2025', body => 'forms', notebook => 'Work', folder => 'Tax/2025', revision => $notes->{notes}{$tax}{revision} })->status_is(302);
$ann->post_ok("/n/$tax" => \%origin => form => { title => 'Return 2025', body => 'forms', notebook => '', folder => 'Tax/2025', revision => $notes->{notes}{$tax}{revision} })->status_is(400)->text_like('.error' => qr/A folder needs a notebook/, 'leaving the notebook with a folder named: no');
$api2->put_ok("/api/notes/$tax" => \%bearer2 => json => { title => 'Return 2025', body => 'forms', notebook => '', revision => $notes->{notes}{$tax}{revision} })->status_is(200)->json_is('/folder' => undef, 'out of the notebook (the folder not mentioned): out of the folder too');
$api2->put_ok("/api/notes/$tax" => \%bearer2 => json => { title => 'Return 2025', body => 'forms', notebook => 'Work', folder => 'Tax/2025', revision => $notes->{notes}{$tax}{revision} })->status_is(200)->json_is('/folder' => 'Tax/2025', 'the API takes a folder');
$api2->get_ok('/api/notes?notebook=Work&folder=Tax' => \%bearer2)->status_is(200)->json_is('/notes/0/note_id' => $tax)->json_hasnt('/notes/1');
$api2->get_ok('/api/notebooks' => \%bearer2)->status_is(200); { my ($w) = grep { $_->{name} eq 'Work' } @{ $api2->tx->res->json->{notebooks} }; is_deeply $w->{folders}, [ 'Tax', 'Tax/2025' ], 'the notebooks carry their folders' }
$ann->post_ok('/notebooks/rename' => \%origin => form => { from => 'Work', to => '' })->status_is(302);
is $notes->{notes}{$tax}{folder}, undef, 'removing the notebook takes the folders with it';
$ann->post_ok("/n/$_" => \%origin => form => { title => $notes->{notes}{$_}{title}, body => $notes->{notes}{$_}{body}, format => $notes->{notes}{$_}{format}, notebook => 'Work', revision => $notes->{notes}{$_}{revision} })->status_is(302) for $plan, $budget, $wiki_id;   # back into Work
$ann->post_ok("/n/$_/trash" => \%origin)->status_is(302) and $ann->post_ok("/n/$_/destroy" => \%origin)->status_is(302) for $html_id, $text_id, $wiki_id, $tax, $apiw_id;

# ---- versions: a save that changes title, body or format keeps what was there; restore brings one back
$ann->post_ok('/new' => \%origin => form => { title => 'Draft', body => 'first', format => 'markdown' })->status_is(302);
my $draft = ($ann->tx->res->headers->location =~ m{/n/(\d+)})[0];
$ann->get_ok("/n/$draft")->status_is(200)->content_unlike(qr/earlier version/, 'a fresh note has none');
$ann->get_ok("/n/$draft/versions")->status_is(200)->content_like(qr/No earlier versions/);
$ann->post_ok("/n/$draft" => \%origin => form => { title => 'Draft', body => 'first', format => 'markdown', revision => 1 })->status_is(302);
is scalar(grep { $_->{note_id} == $draft } values %{ $notes->{versions} }), 0, 'a save that changes nothing keeps no version'; is $notes->{notes}{$draft}{revision}, 2, 'but counts as a save';
$ann->post_ok("/n/$draft" => \%origin => form => { title => 'Draft', body => 'second', format => 'markdown', revision => 2 })->status_is(302);
$ann->post_ok("/n/$draft" => \%origin => form => { title => 'Draft', body => 'second', format => 'text', revision => 3 })->status_is(302);
$ann->post_ok("/n/$draft" => \%origin => form => { title => 'Draft', body => 'stale', format => 'text', revision => 1 })->status_is(409);
my @dv = sort { $a->{version_id} <=> $b->{version_id} } grep { $_->{note_id} == $draft } values %{ $notes->{versions} };
is scalar(@dv), 2, 'two versions: the body change and the format change (the stale save kept none)';
is_deeply [ map { [ @$_{qw(revision body format)} ] } @dv ], [ [ 2, 'first', 'markdown' ], [ 3, 'second', 'markdown' ] ], 'each holds what was replaced, with the revision it had';
$ann->get_ok("/n/$draft")->status_is(200)->element_exists("a[href=\"/n/$draft/versions\"]")->content_like(qr/2 earlier versions/);
$ann->get_ok("/n/$draft/versions")->status_is(200)->element_count_is('table.versions tbody tr', 2); $ann->text_is('table.versions tbody tr:nth-child(1) td:nth-child(2)' => '3', 'newest first')->text_is('table.versions tbody tr:nth-child(1) td:nth-child(4)' => 'Markdown', 'with its format')
    ->element_exists("table.versions a[href=\"/n/$draft/versions/$dv[0]{version_id}\"]");
$ann->get_ok("/n/$draft/versions/$dv[0]{version_id}")->status_is(200)->text_is('.md p' => 'first', 'the old body, rendered in its old format')->content_like(qr/revision 2, saved 2026-12-09/)->element_exists("form[action=\"/n/$draft/versions/$dv[0]{version_id}/restore\"]");
$ann->get_ok("/n/$draft/versions/999")->status_is(404);
$ann->get_ok("/n/1/versions/$dv[0]{version_id}")->status_is(404, "another note's version id: no");
$bob->get_ok("/n/$draft/versions")->status_is(404);
$ann->post_ok("/n/$draft/versions/$dv[0]{version_id}/restore" => \%origin)->status_is(302)->header_is(Location => "/n/$draft");
is_deeply [ @{ $notes->{notes}{$draft} }{qw(body format revision)} ], [ 'first', 'markdown', 5 ], 'restored: the old text and format, a new revision';
is scalar(grep { $_->{note_id} == $draft } values %{ $notes->{versions} }), 3, 'what was current is kept as a version in its turn';
$ann->get_ok("/n/$draft")->status_is(200)->content_like(qr/Restored the version of 2026-12-09 10:\d\d \(revision 2\)/);
$api2->get_ok("/api/notes/$draft/versions" => \%bearer2)->status_is(200)->json_like('/versions/0/saved_at' => qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'saved_at ISO 8601 UTC')->json_is('/versions/0/revision' => 4)->json_is('/versions/0/format' => 'text')->json_is('/versions/0/size' => 6)->json_hasnt('/versions/0/body', 'no bodies in the list');
{   # the last versions_kept stay
    local $notes->{versions_kept} = 2;
    $ann->post_ok("/n/$draft" => \%origin => form => { title => 'Draft', body => "v$_", revision => $notes->{notes}{$draft}{revision} })->status_is(302) for 1 .. 3;
    is scalar(grep { $_->{note_id} == $draft } values %{ $notes->{versions} }), 2, 'trimmed to versions_kept';
}
$ann->post_ok("/n/$draft/trash" => \%origin)->status_is(302); $ann->post_ok("/n/$draft/destroy" => \%origin)->status_is(302);
is scalar(grep { $_->{note_id} == $draft } values %{ $notes->{versions} }), 0, 'gone with the note';

# ---- share links: public, read-only, revocable
my $pub = fresh();     # nobody signed in
$pub->get_ok('/s/' . ('q' x 24))->status_is(404)->content_like(qr/This link does not work/)->header_is('Cache-Control' => 'no-store')->header_is('X-Robots-Tag' => 'noindex');
$pub->get_ok('/s/short')->status_is(404, 'a token that is not a token');
$ann->post_ok("/n/$md_id/share" => \%origin => form => { days => 'soon' })->status_is(400)->content_like(qr/days must be 0, 1, 7 or 30/);
$ann->post_ok("/n/$md_id/share" => \%origin => form => { days => 0 })->status_is(302)->header_is(Location => "/n/$md_id");
my ($share) = values %{ $notes->{shares} };
is $share->{note_id}, $md_id, 'a share row'; like $share->{token}, qr/^[A-Za-z0-9_-]{24}$/, 'a URL-safe token'; is $share->{expires_at}, undef, 'never expires';
$ann->get_ok("/n/$md_id" => { 'X-Forwarded-Proto' => 'https' })->status_is(200)->content_like(qr/Shared by link\. Anyone with the link can read this note\./)
    ->element_exists(qq{input.link[value="https://notes.home.test/s/$share->{token}"]}, 'the link shown, with the scheme and host of the request')->content_like(qr/it does not expire/)
    ->element_exists("form[action=\"/n/$md_id/unshare\"]")->element_exists("form[action=\"/n/$md_id/share\"]", 'stop sharing, or replace the link');
$pub->get_ok("/s/$share->{token}")->status_is(200)->text_is('h1.note' => 'Readme')->text_is('.md h1' => 'Heading')->text_is('.md p' => 'changed')->content_like(qr/last updated 2026-12-09 10:/)
    ->header_is('Cache-Control' => 'no-store')->element_exists_not('.profile, .launcher, a[href^="/n/"]', 'no account menu, no links into the app')->content_unlike(qr/ann\@home\.test|login\.home\.test/, 'nothing about the owner');
my $touched = $ids->{touched}{ 'b' x 48 } // 0;
$pub->get_ok("/s/$share->{token}" => { 'X-Hearth-Account' => 2, 'X-Hearth-Email' => 'bob@home.test', 'X-Remote-User' => 'bob@home.test', Cookie => 'hearth_session=' . ('b' x 48) })->status_is(200)->text_is('h1.note' => 'Readme');
is $ids->{touched}{ 'b' x 48 } // 0, $touched, 'the public page reads no cookie: no session touched';
# edits show up on the link; the trash takes it down; restore brings it back
$ann->post_ok("/n/$md_id" => \%origin => form => { title => 'Readme', body => "edited <i>x</i>\n", revision => 2 })->status_is(302);
$pub->get_ok("/s/$share->{token}")->status_is(200)->text_is('.md p' => 'edited <i>x</i>')->content_like(qr/&lt;i&gt;x&lt;\/i&gt;/, 'the public page escapes too');
$ann->post_ok("/n/$md_id/trash" => \%origin)->status_is(302);
$pub->get_ok("/s/$share->{token}")->status_is(404, 'a trashed note is not served');
$ann->post_ok("/n/$md_id/restore" => \%origin)->status_is(302);
$pub->get_ok("/s/$share->{token}")->status_is(200, 'restored: back');
# a new link replaces the old one; expiry
$ann->post_ok("/n/$md_id/share" => \%origin => form => { days => 7 })->status_is(302);
$pub->get_ok("/s/$share->{token}")->status_is(404, 'the old link is dead');
($share) = values %{ $notes->{shares} };
is scalar(keys %{ $notes->{shares} }), 1, 'one link per note'; like $share->{expires_at}, qr/^2026-12-16/, 'seven days';
$ann->get_ok("/n/$md_id")->status_is(200)->content_like(qr/can read this note for 7 days/)->content_like(qr/until 2026-12-16 10:00/);
$pub->get_ok("/s/$share->{token}")->status_is(200);
$notes->{shares}{ $share->{token} }{expired} = 1;
$pub->get_ok("/s/$share->{token}")->status_is(404, 'expired: 404');
$ann->get_ok("/n/$md_id")->status_is(200)->content_like(qr/Shared by link \(expired\)/)->content_like(qr/it expired 2026-12-16/);
# stop sharing
$ann->post_ok("/n/$md_id/unshare" => \%origin)->status_is(302)->header_is(Location => "/n/$md_id");
is scalar(keys %{ $notes->{shares} }), 0, 'the row is gone';
$pub->get_ok("/s/$share->{token}")->status_is(404, 'and so is the page');
$ann->get_ok("/n/$md_id")->status_is(200)->content_like(qr/Not shared any more/)->element_exists("form[action=\"/n/$md_id/share\"] select[name=days]");
$ann->post_ok("/n/$md_id/unshare" => \%origin)->status_is(302); $ann->get_ok("/n/$md_id")->content_like(qr/This note was not shared/);
$bob->post_ok("/n/$md_id/share" => \%origin => form => { days => 0 })->status_is(404, "bob cannot share ann's note");
$bob->post_ok("/n/$md_id/unshare" => \%origin)->status_is(404);
$ann->post_ok("/n/999/share" => \%origin => form => { days => 0 })->status_is(404);
# two live links for the CLI section below: note 1 forever, Ideas (made by the API below) for a week -- see the verbs
$ann->post_ok('/n/1/share' => \%origin => form => { days => 0 })->status_is(302);

# ---- the JSON API: cookie or bearer; writes need our Origin or a bearer token
my $api = fresh();
my %bearer = (Authorization => 'Bearer ' . ('a' x 48));
$api->get_ok('/api/notes' => \%bearer)->status_is(200);
{ my %by = map { $_->{note_id} => $_ } @{ $api->tx->res->json->{notes} }; is $by{1}{preview}, "milk\nbutter\n", 'a preview'; is $by{1}{size}, 12, 'and the size'; ok !exists $by{1}{body}, 'no body in the list'; is $by{1}{notebook}, undef, 'notebook null when none' }
$api->get_ok('/api/notes/1' => \%bearer)->status_is(200)->json_is('/title' => 'Shopping list')->json_is('/body' => "milk\nbutter\n")->json_is('/revision' => 3);
$api->get_ok('/api/notes/77' => \%bearer)->status_is(404)->json_is('/error' => 'no such note');
$api->post_ok('/api/notes' => { Cookie => 'hearth_session=' . ('a' x 48) } => json => { title => 'from js', body => 'x' })->status_is(403)->json_like('/error' => qr/did not come from a page/, 'a cookie write needs our Origin');
$api->post_ok('/api/notes' => \%bearer => json => { title => 'Ideas', body => "one\ntwo", pinned => 1, notebook => 'Work' })->status_is(201)->json_is('/title' => 'Ideas')->json_is('/pinned' => Mojo::JSON->true)->json_is('/revision' => 1)->json_is('/notebook' => 'Work');
my $id = $api->tx->res->json->{note_id};
$api->get_ok('/api/notes?notebook=Work' => \%bearer)->status_is(200)->json_is('/notes/0/note_id' => $id, 'pinned first')->json_is('/notes/0/notebook' => 'Work')->json_hasnt('/notes/3');
$api->get_ok('/api/notes?pinned=1' => \%bearer)->status_is(200)->json_is('/notes/0/note_id' => $id)->json_hasnt('/notes/1');
$api->get_ok('/api/notebooks' => \%bearer)->status_is(200)->json_is('/notebooks/0/name' => 'Work')->json_is('/notebooks/0/notes' => 3)->json_hasnt('/notebooks/1');
$api->get_ok('/api/notebooks' => { Authorization => 'Bearer ' . ('b' x 48) })->status_is(200)->json_is('/notebooks' => []);
$api->get_ok('/api/notes/1' => \%bearer)->status_is(200)->json_is('/notebook' => undef, 'null when none');
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'Ideas', body => "one\ntwo\nthree" })->status_is(400)->json_like('/error' => qr/revision is required/);
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'Ideas', body => "one\ntwo\nthree", revision => 1 })->status_is(200)->json_is('/revision' => 2)->json_is('/body' => "one\ntwo\nthree")->json_is('/notebook' => 'Work', 'a PUT without notebook keeps it');
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'Ideas', body => 'stale', revision => 1 })->status_is(409)->json_is('/error' => 'stale revision')->json_is('/current/revision' => 2)->json_is('/current/body' => "one\ntwo\nthree");
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'x' x 201, body => '', revision => 2 })->status_is(400);
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'Ideas', body => "one\ntwo\nthree", revision => 2, pinned => 0, notebook => '' })->status_is(200)->json_is('/pinned' => Mojo::JSON->false)->json_is('/revision' => 3)->json_is('/notebook' => undef, 'an empty notebook takes it out');
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'Ideas', body => "one\ntwo\nthree", revision => 3, notebook => 'Work' })->status_is(200)->json_is('/revision' => 4)->json_is('/notebook' => 'Work');
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'Ideas', body => 'x', revision => 4, notebook => 'n' x 101 })->status_is(400)->json_like('/error' => qr/notebook name is too long/);
$api->get_ok('/api/notes?q=three' => \%bearer)->status_is(200)->json_is('/notes/0/note_id' => $id)->json_hasnt('/notes/1');
$api->delete_ok("/api/notes/$id" => \%bearer)->status_is(200)->json_is('/trashed' => $id);
$api->get_ok('/api/notes' => \%bearer)->status_is(200); ok !(grep { $_->{note_id} == $id } @{ $api->tx->res->json->{notes} }), 'trashed: out of the list'; $api->get_ok('/api/notes?trash=1' => \%bearer)->status_is(200)->json_is('/notes/0/note_id' => $id);
$api->put_ok("/api/notes/$id" => \%bearer => json => { title => 'Ideas', body => 'z', revision => 4 })->status_is(409)->json_is('/error' => 'the note is in the trash');
$api->post_ok("/api/notes/1/restore" => \%bearer)->status_is(409)->json_is('/error' => 'the note is not in the trash');
$api->post_ok("/api/notes/$id/restore" => \%bearer)->status_is(200)->json_hasnt('/deleted_at');
$api->post_ok('/api/notes' => { Cookie => 'hearth_session=' . ('a' x 48), Origin => 'https://notes.home.test' } => json => { title => 'from the page', body => '' })->status_is(201, 'a cookie write with our Origin');
$api->get_ok('/api/notes' => { Authorization => 'Bearer ' . ('b' x 48) })->status_is(200)->json_hasnt('/notes/0', "bob's API sees nothing of ann's");
$ann->post_ok("/n/$id/share" => \%origin => form => { days => 7 })->status_is(302);
$_->{expired} = 1 for grep { $_->{note_id} == $id } values %{ $notes->{shares} };     # the week passes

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
my ($site) = $m->http_sites;
is_deeply { %$site, extra => undef }, { name => 'notes', host => 'notes', proxy => 'http://127.0.0.1:8082', metrics => 'http://127.0.0.1:8082', auth => 1, extra => undef }, 'the notes site, behind the login (and where /metrics goes)';
like $site->{extra}, qr/^    location \/s\/ \{\n        auth_request off;\n        proxy_pass http:\/\/127\.0\.0\.1:8082;\n        proxy_http_version 1\.1;\n        proxy_set_header Host \$host;/, 'the share links pass nginx without a session, proxied like the rest';
like $site->{extra}, qr/X-Forwarded-Proto \$scheme;\n.*X-Forwarded-Host \$host;\n/, 'the same forwarding headers as /';
like $site->{extra}, qr/proxy_set_header X-Hearth-Account "";\n\s+proxy_set_header X-Hearth-Email "";\n\s+proxy_set_header X-Hearth-Roles "";\n\s+proxy_set_header X-Remote-User "";\n    \}\n$/, 'and the identity headers blanked so a visitor cannot forge them';
is [ mod(fcfg => { listen => 'http://127.0.0.1:9000/' })->http_sites ]->[0]{extra} =~ /proxy_pass (\S+);/ ? $1 : '', 'http://127.0.0.1:9000', 'a configured listen, without its trailing slash';
{
    require Hearth::Web;
    my $web = Hearth::Web->new(name => 'web', config => $cfg, fcfg => {});
    my $conf = $web->render({ %$site, kind => 'proxy', hosts => ['notes.home.test'], default => 0, login_listen => 'http://127.0.0.1:8081', login_url => 'http://login.home.test/login' });
    like $conf, qr/location \/ \{\n\s+auth_request \/_hearth\/auth;.*?\n    \}\n    location \/s\/ \{\n        auth_request off;/s, 'rendered: / behind the login, /s/ open, in one server block';
}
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
like $out, qr/^ACCOUNT\s+NOTES\s+TRASH\s+NOTEBOOKS\s+LAST CHANGE\nacct1\@home\.test\s+7\s+0\s+1\s+2026-12-09 10:\d\d\n$/, 'accounts table, with the notebook count'; unlike $out, qr/Shopping|Ideas|Work/, 'no titles, no notebook names';
$m->{cli}{opt}{json} = 1; ($rc, $out, $x) = run_verb($m, 'accounts'); like $out, qr/"notes" : 7/, 'json'; like $out, qr/"notebooks" : 1/, 'json notebooks'; delete $m->{cli}{opt}{json};
# shares: whose, which note, never the content
($rc, $out, $x) = run_verb($m, 'shares'); is $rc, 0, 'shares verb' or diag $x;
like $out, qr/^TOKEN\s+ACCOUNT\s+NOTE\s+CREATED\s+EXPIRES\s+STATE\n[A-Za-z0-9_-]{24}\s+acct1\@home\.test\s+1\s+2026-12-09 10:\d\d\s+never\s+live\n[A-Za-z0-9_-]{24}\s+acct1\@home\.test\s+$id\s+2026-12-09 10:\d\d\s+2026-12-16 10:00\s+expired\n$/, 'shares table' or diag $out;
unlike $out, qr/Shopping|Ideas|milk/, 'no content';
($rc, $out, $x) = run_verb($m, 'shares', 'bob@home.test'); is $out, "bob\@home.test shares no note\n", 'one account, none';
($rc, $out, $x) = run_verb($m, 'shares', 'nobody@home.test'); like $x, qr/no account nobody/, 'unknown account';
$m->{cli}{opt}{json} = 1; ($rc, $out, $x) = run_verb($m, 'shares', 'ann@home.test'); like $out, qr/"state" : "live"/, 'shares json'; like $out, qr/"note_id" : 1,/, 'ids as numbers'; delete $m->{cli}{opt}{json};
my ($tok1) = grep { $notes->{shares}{$_}{note_id} == 1 } keys %{ $notes->{shares} };
($rc, $out, $x) = run_verb($m, 'unshare', 'short'); like $x, qr/^usage: hearth notes unshare <token>/, 'a token looks like a token';
($rc, $out, $x) = run_verb($m, 'unshare', 'x' x 24); like $x, qr/no share link xxxx/, 'unknown token';
$m->{cli}{opt}{'dry-run'} = 1; ($rc, $out, $x) = run_verb($m, 'unshare', $tok1); like $out, qr/^would stop sharing/, 'dry run'; ok $notes->{shares}{$tok1}, 'still shared'; delete $m->{cli}{opt}{'dry-run'};
($rc, $out, $x) = run_verb($m, 'unshare', $tok1); is $rc, 0; like $out, qr/^stopped sharing: the link \Q$tok1\E no longer works/, 'unshared'; ok !$notes->{shares}{$tok1}, 'gone';
$pub->get_ok("/s/$tok1")->status_is(404, 'and the public page is gone with it');
# export: text files and notes.json
$notes->trash(1, $id);
($rc, $out, $x) = run_verb($m, 'export', 'ann@home.test', '--to', "$d/out"); is $rc, 0, 'export ok' or diag $x;
is $out, "exported 7 notes (1 in the trash, 1 notebook as folders) of ann\@home.test to $d/out\n", 'export summary';
ok -f "$d/out/1-shopping-list.md", 'a file per note, named by its format (no notebook: the top)'; is slurp("$d/out/1-shopping-list.md"), "Shopping list\n\nmilk\nbutter\n";
ok -f "$d/out/Work/$plan-plan.md", 'a notebook is a folder';
ok -f "$d/out/trash/$id-ideas.md", 'trashed notes under trash/'; ok -f "$d/out/notes.json", 'and notes.json';
my @jl = grep { length } split /\n/, slurp("$d/out/notes.jsonl");
is scalar(@jl), 6, 'notes.jsonl: one line per live note (the trash left out)';
is_deeply [ sort keys %{ JSON::PP->new->decode($jl[0]) } ], [qw(body created_at folder format notebook pinned title updated_at)], 'in the shape hearth notes import takes';
like slurp("$d/out/notes.json"), qr/"title" : "Ideas"/, 'json has them all'; like slurp("$d/out/notes.json"), qr/"notebook" : "Work"/, 'and the notebook';
($rc, $out, $x) = run_verb($m, 'export', 'nobody@home.test', '--to', "$d/out2"); like $x, qr/no account nobody\@home\.test/, 'unknown account';
($rc, $out, $x) = run_verb($m, 'export', 'ann@home.test'); like $x, qr/^usage: hearth notes export/, '--to is required';
# purge: the timer's verb
$notes->{notes}{$id}{old} = 1;
$m->{cli}{opt}{'dry-run'} = 1; ($rc, $out, $x) = run_verb($m, 'purge'); is $out, "would drop 1 note from the trash (older than 30 days)\n", 'dry run counts'; delete $m->{cli}{opt}{'dry-run'};
ok $notes->{notes}{$id}, 'still there';
($rc, $out, $x) = run_verb(mod(fcfg => { trash_days => 14 }), 'purge'); is $out, "dropped 1 note from the trash (older than 14 days)\n", 'purged';
ok !$notes->{notes}{$id}, 'gone';
# import: notes from another system, one JSON object per line on stdin; stamps kept, the same note not twice, faults reported
our $jsonl = join '', map { "$_\n" } (
    '{"title":"Shopping list","body":"milk\nbutter\n"}',
    '{"title":"Old plan","body":"from 2024\r\nline two","notebook":"Archive","pinned":true,"created_at":"2024-05-06T07:08:09Z","updated_at":"2024-06-01T00:00:00Z"}',
    '{"body":"No title here\nsecond line"}',
    '', '{"title":"  ","body":" \n"}', 'not json', '{"title":"x","body":"y","created_at":"yesterday"}', '{"title":["a"],"body":"y"}', '{"title":"x","body":"y","pinned":"maybe"}',
    '{"title":"Dated","body":"d","created_at":"2025-01-02 03:04:05+00","pinned":false,"notebook":null}',
);
my $before = scalar keys %{ $notes->{notes} };
sub import_notes (@argv) { my $e = ''; open my $in, '<', \$jsonl; open my $eh, '>', \$e; local *STDIN = $in; local $cli->{err} = $eh; my @r = run_verb($m, 'import', @argv); close $eh; return (@r, $e) }
my $err;
$m->{cli}{opt}{'dry-run'} = 1; ($rc, $out, $x, $err) = import_notes('ann@home.test'); delete $m->{cli}{opt}{'dry-run'};
is $rc, 1, 'dry run: exit 1, lines with faults' or diag $x;
is $out, "line 1: exists (#1), left as it is\nline 2: would create (in a notebook, pinned, dated 2024-05-06 07:08)\nline 3: would create (dated now)\nline 10: would create (dated 2025-01-02 03:04)\nwould create 3 notes for ann\@home.test, 1 existed, 5 lines skipped\n", 'dry run: what would happen, no content' or diag $out;
is $err, "line 5: the note is empty (no title, no body)\nline 6: not a JSON object\nline 7: created_at must be a date and time like 2025-01-02T03:04:05Z\nline 8: title must be a string\nline 9: pinned must be true or false\n", 'the faults, by line';
is scalar keys %{ $notes->{notes} }, $before, 'nothing written';
($rc, $out, $x, $err) = import_notes('ann@home.test'); is $rc, 1 or diag $x;
like $out, qr/^line 1: exists \(#1\), left as it is\nline 2: created #(\d+) \(in a notebook, pinned, dated 2024-05-06 07:08\)\nline 3: created #\d+ \(dated now\)\nline 10: created #\d+ \(dated 2025-01-02 03:04\)\ncreated 3 notes for ann\@home\.test, 1 existed, 5 lines skipped\n$/, 'created' or diag $out;
my ($old) = grep { $_->{title} eq 'Old plan' } values %{ $notes->{notes} };
is_deeply [ @$old{qw(account_id body notebook pinned created_at updated_at)} ], [ 1, "from 2024\nline two", 'Archive', 1, '2024-05-06T07:08:09Z', '2024-06-01T00:00:00Z' ], 'the stamps and the rest kept, CRLF normalised';
my ($untitled) = grep { $_->{body} eq "No title here\nsecond line" } values %{ $notes->{notes} }; is $untitled->{title}, '', 'no title: none stored (the first line stands in on the page)'; like $untitled->{created_at}, qr/^2026-12-09/, 'dated now';
my ($dated) = grep { $_->{title} eq 'Dated' } values %{ $notes->{notes} }; is $dated->{updated_at}, '2025-01-02 03:04:05+00', 'no updated_at: the created_at'; is $dated->{pinned}, 0; is $dated->{notebook}, undef;
($rc, $out, $x, $err) = import_notes('ann@home.test'); like $out, qr/created 0 notes for ann\@home\.test, 4 existed, 5 lines skipped\n$/, 'a second run adds nothing'; is scalar keys %{ $notes->{notes} }, $before + 3;
($rc, $out, $x, $err) = import_notes('nobody@home.test'); like $x, qr/no account nobody/, 'unknown account';
($rc, $out, $x, $err) = import_notes(); like $x, qr/^usage: hearth notes import <email>/, 'usage';
{ local $jsonl = '{"title":"big","body":"' . ('x' x 2000) . '"}' . "\n"; ($rc, $out, $x, $err) = import_notes('ann@home.test'); }
like $out, qr/^line 1: created/, 'a 2 KB body fits the default';
{ my $small = mod(fcfg => { max_note_kb => 1 }); $small->{store} = $notes; local $jsonl = '{"title":"big2","body":"' . ('x' x 2000) . '"}' . "\n"; my $e = ''; open my $in, '<', \$jsonl; open my $eh, '>', \$e; local *STDIN = $in; local $cli->{err} = $eh; ($rc, $out, $x) = run_verb($small, 'import', 'ann@home.test'); like $e, qr/body is too big \(1 KB at most: features\.notes\.max_note_kb\)/, 'max_note_kb holds for the import' }
# import: the format and the folder (what the old system's exporter sends), and --replace over a note that is there
{
    local $jsonl = join '', map { "$_\n" } (
        '{"title":"Taxes","body":"<p>due <b>April</b></p><script>alert(1)</script>","format":"html","notebook":"Work","folder":"Money/2025"}',
        q{{"title":"Wiki page","body":"== Head ==\n'''bold'''","format":"wiki","notebook":"Work","folder":"/Money//2025/"}},
        '{"title":"Plain","body":"as typed","format":"txt"}',
        '{"title":"Bad format","body":"x","format":"rtf"}',
        '{"title":"Homeless folder","body":"x","folder":"Money"}',
        '{"title":"Shopping list","body":"milk\nbutter\n","format":"text"}',
    );
    ($rc, $out, $x, $err) = import_notes('ann@home.test'); is $rc, 1, 'faults: exit 1' or diag $x;
    like $out, qr/^line 1: created #\d+ \(html, in a folder of a notebook, dated now\)\nline 2: created #\d+ \(wiki, in a folder of a notebook, dated now\)\nline 3: created #\d+ \(text, dated now\)\nline 6: exists \(#1\), left as it is\ncreated 3 notes/, 'formats named, folders placed' or diag $out;
    is $err, "line 4: format must be markdown, text, html or wiki\nline 5: a folder needs a notebook\n", 'a bad format and a folder without a notebook are faults';
    my ($taxes) = grep { $_->{title} eq 'Taxes' } values %{ $notes->{notes} }; is_deeply [ @$taxes{qw(format notebook folder)} ], [ 'html', 'Work', 'Money/2025' ], 'format and folder kept';
    my ($wiki) = grep { $_->{title} eq 'Wiki page' } values %{ $notes->{notes} }; is $wiki->{folder}, 'Money/2025', 'the folder path cleaned (slashes at the ends and doubled ones)';
    my ($plain) = grep { $_->{title} eq 'Plain' } values %{ $notes->{notes} }; is $plain->{format}, 'text', 'txt is text';
    is $notes->{notes}{1}{format}, 'markdown', 'without --replace the note that is there keeps its format';
    # --replace: the line's title in the line's notebook names the note to overwrite (a version kept when the content changes)
    my $vbefore = scalar keys %{ $notes->{versions} };
    $m->{cli}{opt}{'dry-run'} = 1; ($rc, $out, $x, $err) = import_notes('ann@home.test', '--replace'); delete $m->{cli}{opt}{'dry-run'};
    like $out, qr/^line 1: would replace #\d+ \(html, in a folder of a notebook, dated now\)\n.*line 6: would replace #1 \(text, dated now\)\nwould create 0 notes for ann\@home\.test, would replace 4, 0 existed, 2 lines skipped\n$/s, 'dry run says what --replace would do' or diag $out;
    is $notes->{notes}{1}{format}, 'markdown', 'and changes nothing';
    ($rc, $out, $x, $err) = import_notes('ann@home.test', '--replace');
    like $out, qr/line 6: replaced #1 \(text, dated now, now revision \d+\)\ncreated 0 notes for ann\@home\.test, replaced 4, 0 existed, 2 lines skipped\n$/, 'replaced' or diag $out;
    is $notes->{notes}{1}{format}, 'text', 'the note took the format'; is $notes->{notes}{1}{body}, "milk\nbutter\n", 'and the body';
    is scalar(keys %{ $notes->{versions} }), $vbefore + 1, 'one version kept: the format of #1 changed, the other three lines changed nothing';
    is $notes->{notes}{1}{revision}, 4, 'the revision moved on';
}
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
