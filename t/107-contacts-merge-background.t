# Merge all in the background (docs/contacts.md "Merge & fix"): the merge engine (Hearth::Contacts::Merge) -- the order of
# its three writes, a copy already in the trash, a survivor, a run taken up again -- and its safety when the worker is KILLED
# between any two writes (a forked child on an address book kept in a file, killed with SIGKILL after its first, second and
# third write: every contact is still somewhere, the run taken up again ends with every pair merged and one copy of each in
# the trash); then, on a throwaway PostgreSQL, contacts.merges (schema contacts/003), the worker of the kind contacts.merge
# in batches, the minute's housekeeping after a killed worker, a cancel, and the page and the JSON routes: a few pairs merged
# in the request with the answer it always had, many queued (202 with the run), one run at a time, the status, the cancel.
use v5.36;
use utf8;
use Test::More;
use FindBin ();
use File::Temp qw(tempdir);
use Storable ();
use Fcntl qw(:flock);
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use Hearth::Util qw(spew_atomic);
use Hearth::Calendar::DAV ();
use Hearth::Contacts::VCard ();
use Hearth::Contacts::Book ();
use Hearth::Contacts::Rows ();
use Hearth::Contacts::Merge ();
use Pg;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Test::Mojo; 1 };
$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;

sub vcf (@lines) { return join '', map { "$_\r\n" } 'BEGIN:VCARD', 'VERSION:3.0', @lines, 'END:VCARD' }

{
    # Radicale in a file: every call reads the store and writes it back under a lock, so a forked worker's writes are there
    # for the parent after the child is killed. kill_after => N: the process kills itself (SIGKILL) after its Nth write.
    package FileDAV;
    use v5.36;
    sub new ($class, %o) { my $s = bless { file => $o{file}, calls => [], kill_after => $o{kill_after}, writes => 0 }, $class; Storable::lock_store({ seq => 0, acct => {} }, $s->{file}) unless -e $s->{file}; return $s }
    sub base ($self) { 'http://fake:5232' }
    sub _tx ($self, $code) {
        open my $lk, '>>', "$self->{file}.lock" or die; flock $lk, Fcntl::LOCK_EX();
        my $st = Storable::retrieve($self->{file});
        my @r = $code->($st);
        Storable::store($st, $self->{file});
        close $lk;
        return wantarray ? @r : $r[0];
    }
    sub _wrote ($self) { $self->{writes}++; kill 'KILL', $$ if defined $self->{kill_after} && $self->{writes} >= $self->{kill_after} }
    sub _href ($email, $slug, $file = undef) { return '/' . Hearth::Calendar::DAV::esc($email) . "/$slug/" . (defined $file ? Hearth::Calendar::DAV::esc($file) : '') }
    sub _split ($email, $href) { my ($u, $slug, $file) = $href =~ m{^/([^/]+)/([^/]+)/([^/]*)$} or return (); return ($slug, Hearth::Calendar::DAV::unesc($file)) }
    sub add_book ($self, $email, $slug, %o) { $self->_tx(sub ($st) { $st->{acct}{$email}{$slug} //= { name => $o{name} // ucfirst $slug, items => {} } }) }
    sub add ($self, $email, $slug, $file, $vcf) { $self->_tx(sub ($st) { $st->{acct}{$email}{$slug}{items}{$file} = { vcf => $vcf, etag => '"e' . ++$st->{seq} . '"' } }) }
    sub dump ($self) { return Storable::retrieve($self->{file}) }
    sub addressbooks ($self, $email) {
        return $self->_tx(sub ($st) { my $ac = $st->{acct}{ lc $email } // {}; return [ sort { lc $a->{name} cmp lc $b->{name} } map { { href => _href(lc $email, $_), slug => $_, name => $ac->{$_}{name} } } keys %$ac ] });
    }
    sub cards ($self, $email, $href) {
        my ($slug) = _split($email, $href);
        return $self->_tx(sub ($st) { my $b = $st->{acct}{ lc $email }{$slug} or die "404\n"; return [ map { { href => _href(lc $email, $slug, $_), etag => $b->{items}{$_}{etag}, vcf => $b->{items}{$_}{vcf} } } sort keys %{ $b->{items} } ] });
    }
    sub get ($self, $email, $href) {
        my ($slug, $file) = _split($email, $href);
        return $self->_tx(sub ($st) { my $it = $st->{acct}{ lc $email }{$slug}{items}{$file} or return undef; return { etag => $it->{etag}, ics => $it->{vcf} } });
    }
    sub put ($self, $email, $href, $vcf, %o) {
        my ($slug, $file) = _split($email, $href);
        push @{ $self->{calls} }, [ 'PUT', $href ];
        my $r = $self->_tx(sub ($st) {
            my $b = $st->{acct}{ lc $email }{$slug} or die "the calendar server answered 404 to PUT\n";
            my $it = $b->{items}{$file};
            return { status => 412, stale => 1 } if $o{create} && $it;
            return { status => 412, stale => 1 } if defined $o{etag} && (!$it || $it->{etag} ne $o{etag});
            $b->{items}{$file} = { vcf => $vcf, etag => '"e' . ++$st->{seq} . '"' };
            return { status => ($it ? 204 : 201), etag => $b->{items}{$file}{etag} };
        });
        $self->_wrote unless $r->{stale};
        return $r;
    }
    sub delete ($self, $email, $href, %o) {
        my ($slug, $file) = _split($email, $href);
        push @{ $self->{calls} }, [ 'DELETE', $href ];
        my $r = $self->_tx(sub ($st) {
            my $it = $st->{acct}{ lc $email }{$slug}{items}{$file} or return { status => 404, gone => 1 };
            return { status => 412, stale => 1 } if defined $o{etag} && $it->{etag} ne $o{etag};
            delete $st->{acct}{ lc $email }{$slug}{items}{$file};
            return { status => 200 };
        });
        $self->_wrote if $r->{status} == 200;
        return $r;
    }
    sub mkaddressbook ($self, $email, $href, $name) {
        my ($slug) = $href =~ m{/([^/]+)/$};
        my $made = $self->_tx(sub ($st) { return 0 if $st->{acct}{ lc $email }{$slug}; $st->{acct}{ lc $email }{$slug} = { name => $name, items => {} }; return 1 });
        return $made ? { status => 201 } : { status => 405, exists => 1 };
    }
}

my $dir = tempdir(CLEANUP => 1);
my $E = 'ann@home.test';
# n pairs of one person on two cards (the same email): the older card (REV 2020) kept, the newer folded into it, each bringing
# a phone of its own; and a trio (three cards, one email) to see a survivor
sub book (%o) {
    my $dav = FileDAV->new(file => "$dir/" . ($o{name} // 'store') . '.st', ($o{kill_after} ? (kill_after => $o{kill_after}) : ()));
    $dav->add_book($E, 'contacts', name => 'Contacts');
    for my $i (1 .. ($o{pairs} // 3)) {
        $dav->add($E, 'contacts', "k$i.vcf", vcf("UID:k$i", "FN:Kim Person$i", "EMAIL:p$i\@example.com", 'REV:2021-01-01T00:00:00Z'));
        $dav->add($E, 'contacts', "d$i.vcf", vcf("UID:d$i", "FN:K. Person$i", "EMAIL:P$i\@Example.com", sprintf('TEL:+1 555 01%02d', $i), 'REV:2020-01-01T00:00:00Z'));
    }
    if ($o{trio}) { $dav->add($E, 'contacts', "t$_.vcf", vcf("UID:t$_", "FN:" . ('', 'Terry Trio', 'T. Trio', 'Terry Q. Trio')[$_], 'EMAIL:trio@example.com', 'REV:202' . (4 - $_) . '-01-01T00:00:00Z')) for 1 .. 3 }
    return $dav;
}
sub rows_of ($dav, $slug = 'contacts') { my $b = Hearth::Contacts::Book::books($dav, $E); my ($bk) = grep { $_->{slug} eq $slug } @{ $b->{live} }, ($b->{trash} // ()); return [] unless $bk; return [ map { Hearth::Contacts::Rows::row($_) } @{ Hearth::Contacts::Book::entries($dav, $E, [$bk]) } ] }
sub uids ($dav, $slug) { return [ sort map { $_->{uid} } @{ rows_of($dav, $slug) } ] }

# ================================================================================================================
# (1) the engine
# ================================================================================================================
{
    my $dav = book(name => 'one', pairs => 2, trio => 1);
    my $rows = rows_of($dav);
    my $plan = Hearth::Contacts::Merge::plan($rows, 'sure');
    is_deeply [ map { "$_->{keep}>$_->{drop}" } @$plan ], [ 'k1>d1', 'k2>d2', 't2>t3', 't1>t2', 't1>t3' ], 'the plan: the sure pairs in the page\'s order (by the kept card\'s name: T. Trio before Terry Trio), the card updated most recently kept';
    my $m = Hearth::Contacts::Merge->new(dav => $dav, email => $E);
    my $before = Storable::dclone($rows);
    my $st = $m->run(plan => $plan, rows => $rows);
    is_deeply $rows, $before, 'the rows handed in are not changed (the page\'s cache shares them)';
    is_deeply [ @$st{qw(merged skipped finished)} ], [ 4, 1, 1 ], 'four merged; t1>t3 skipped: t3 went into t2, then t2 into t1';
    is_deeply $st->{results}[4], { keep => 't1', drop => 't1', result => 'skipped', why => 'one card already' }, 'a survivor: both fold into t1';
    is_deeply [ map { $_->[0] } grep { $_->[1] =~ /k1|d1/ } @{ $dav->{calls} } ], [qw(PUT PUT DELETE)], 'one merge: the kept card written, the copy into the trash, the other deleted last';
    like $dav->{calls}[0][1], qr{/contacts/k1\.vcf$}; like $dav->{calls}[1][1], qr{/trash/d1\.vcf$}; like $dav->{calls}[2][1], qr{/contacts/d1\.vcf$};
    is_deeply uids($dav, 'contacts'), [qw(k1 k2 t1)], 'the kept cards are left'; is_deeply uids($dav, 'trash'), [qw(d1 d2 t2 t3)], 'the others are in the trash, once each';
    my ($k1) = grep { $_->{uid} eq 'k1' } @{ rows_of($dav) };
    is_deeply [ map { $_->{value} } @{ $k1->{tels} } ], [ '+1 555 0101' ], 'the kept card has the other\'s phone';
    is_deeply Hearth::Contacts::Merge::answer($st, 'sure'), { tier => 'sure', merged => 4, skipped => 1, reasons => [ 'Terry Q. Trio into Terry Trio: one card already (merged earlier in this run)' ], pairs => $st->{results} }, 'the answer contacts-merge-all has always given';
    # a copy already in the trash (an earlier run stopped after it): no second copy
    my $d2 = book(name => 'two', pairs => 1);
    $d2->add_book($E, 'trash', name => 'Trash');
    my ($drop) = grep { $_->{uid} eq 'd1' } @{ rows_of($d2) };
    $d2->add($E, 'trash', 'd1.vcf', vcf('UID:d1', 'FN:K. Person1', 'X-HEARTH-TRASHED:2026-12-31T00:00:00Z'));
    Hearth::Contacts::Merge->new(dav => $d2, email => $E)->to_trash($drop);
    is_deeply uids($d2, 'trash'), ['d1'], 'the copy in the trash is that copy'; is_deeply uids($d2, 'contacts'), ['k1'], 'and the card leaves its book';
    # a card of the same file name but another UID in the trash: a file of its own
    my $d3 = book(name => 'three', pairs => 1);
    $d3->add_book($E, 'trash', name => 'Trash');
    $d3->add($E, 'trash', 'd1.vcf', vcf('UID:someone-else', 'FN:Other'));
    ($drop) = grep { $_->{uid} eq 'd1' } @{ rows_of($d3) };
    Hearth::Contacts::Merge->new(dav => $d3, email => $E)->to_trash($drop);
    is_deeply uids($d3, 'trash'), [qw(d1 someone-else)], 'another card by that name stays, ours gets a name of its own';
    # changed meanwhile: skipped, said why, nothing lost
    my $d4 = book(name => 'four', pairs => 2);
    my $r4 = rows_of($d4);
    $d4->_tx(sub ($s) { $s->{acct}{$E}{contacts}{items}{'k2.vcf'}{etag} = '"phone"' });
    my $s4 = Hearth::Contacts::Merge->new(dav => $d4, email => $E)->run(plan => Hearth::Contacts::Merge::plan($r4, 'sure'), rows => $r4);
    is_deeply [ @$s4{qw(merged skipped)} ], [ 1, 1 ]; like $s4->{reasons}[0], qr/^K\. Person2 into Kim Person2: Kim Person2 was changed somewhere else meanwhile/;
    is_deeply uids($d4, 'contacts'), [qw(d2 k1 k2)], 'the skipped pair\'s cards both stay';
    # a budget: stops with finished 0, goes on from its position with the results so far
    my $d5 = book(name => 'five', pairs => 4);
    my $r5 = rows_of($d5); my $p5 = Hearth::Contacts::Merge::plan($r5, 'sure');
    my $t = 0; my $m5 = Hearth::Contacts::Merge->new(dav => $d5, email => $E, clock => sub { $t });
    my $saves = 0;
    my $s5 = $m5->run(plan => $p5, rows => $r5, budget => 2, save => sub ($st) { $saves++; $t++; 1 });
    is_deeply [ @$s5{qw(position merged finished)} ], [ 2, 2, 0 ], 'two pairs in the budget'; is $saves, 2, 'saved after every pair';
    my $s5b = Hearth::Contacts::Merge->new(dav => $d5, email => $E)->run(plan => $p5, rows => rows_of($d5), map { $_ => $s5->{$_} } qw(position merged skipped results reasons));
    is_deeply [ @$s5b{qw(position merged skipped finished)} ], [ 4, 4, 0, 1 ], 'taken up again: the rest'; is scalar @{ $s5b->{results} }, 4;
    my $s5c = Hearth::Contacts::Merge->new(dav => $d5, email => $E)->run(plan => $p5, rows => rows_of($d5), save => sub ($st) { 0 });
    ok $s5c->{stopped}, 'save answering 0 stops the run (a cancel)';
}

# ================================================================================================================
# (2) the worker killed between its writes: nothing is lost, the run taken up again finishes
# ================================================================================================================
for my $k (1 .. 6) {
    my $name = "kill$k";
    my $dav = book(name => $name, pairs => 3);
    my $plan = Hearth::Contacts::Merge::plan(rows_of($dav), 'sure');
    my $placef = "$dir/$name.place";
    Storable::store({ position => 0, merged => 0, skipped => 0, results => [], reasons => [] }, $placef);
    my $pid = fork // die "fork: $!";
    if (!$pid) {
        # the child: the worker, killed by itself (SIGKILL: no cleanup, no eval, no END) after its kth write
        my $kd = FileDAV->new(file => "$dir/$name.st", kill_after => $k);
        my $st0 = Storable::retrieve($placef);
        Hearth::Contacts::Merge->new(dav => $kd, email => $E)->run(plan => $plan, rows => rows_of($kd), %$st0,
            save => sub ($st) { Storable::store({ map { $_ => $st->{$_} } qw(position merged skipped results reasons) }, $placef); 1 });
        POSIX::_exit(0);
    }
    waitpid $pid, 0;
    is $? & 127, 9, "killed after write $k";
    my @all = sort (@{ uids($dav, 'contacts') }, @{ uids($dav, 'trash') });
    my %seen; my @every = grep { !$seen{$_}++ } @all;
    is_deeply \@every, [qw(d1 d2 d3 k1 k2 k3)], "after write $k: every contact is somewhere (its book or the trash)";
    # taken up again, as the worker does: the cards read fresh, the trash's uids known, from the saved place
    my $place = Storable::retrieve($placef);
    my %trash = map { $_ => 1 } @{ uids($dav, 'trash') };
    my $st = Hearth::Contacts::Merge->new(dav => FileDAV->new(file => "$dir/$name.st"), email => $E, trash_uids => \%trash)->run(plan => $plan, rows => rows_of($dav), %$place);
    ok $st->{finished}, "after write $k: the run taken up again finishes";
    is_deeply uids($dav, 'contacts'), [qw(k1 k2 k3)], 'the kept cards'; is_deeply uids($dav, 'trash'), [qw(d1 d2 d3)], 'one copy of each other card in the trash';
    is $st->{merged}, 3, 'every pair merged' or diag explain $st->{results};
    my ($k1) = grep { $_->{uid} eq 'k1' } @{ rows_of($dav) };
    is_deeply [ map { $_->{value} } @{ $k1->{emails} } ], [ 'p1@example.com' ], 'the email once (absorbed twice changes nothing)';
}
require POSIX;

# ================================================================================================================
# (3) the store, the worker and the routes, on a throwaway PostgreSQL
# ================================================================================================================
my $pg = Pg::start(modules => [qw(identity fleet contacts)]);
unless ($pg) { diag "no PostgreSQL here: $Pg::why"; done_testing; exit }
my $dbh = $pg->{dbh};
my %acct;
for my $e ($E, 'bob@home.test') { ($acct{$e}) = $dbh->selectrow_array("INSERT INTO identity.accounts (email, display_name) VALUES (?, ?) RETURNING account_id", undef, $e, $e) }
require Hearth::Contacts::Merges; require Hearth::Fleet::Requests; require Hearth::Contacts; require Hearth::CLI; require Hearth::Config;
my $store = Hearth::Contacts::Merges->new(dbh => $dbh);
my $rq = Hearth::Fleet::Requests->new(dbh => $dbh);
ok $store->tables_ok, 'contacts.merges is there (schema contacts/003)';
eval { $dbh->do("INSERT INTO contacts.merges (account_id, email, tier, state) VALUES (?, 'x', 'ai', 'queued')", undef, $acct{$E}) }; like $@, qr/check constraint/, 'the ai tier is never merged in bulk';

my $cfgd = tempdir(CLEANUP => 1);
spew_atomic("$cfgd/hearth.conf", "base_domain: home.test\nfeatures: { contacts: { enabled: true }, calendar: { enabled: true } }\n");
my $cfg = Hearth::Config->new(conf_path => "$cfgd/hearth.conf");
my $cli = bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI';
sub worker ($dav, %o) {
    my $m = Hearth::Contacts->new(cli => $cli, name => 'contacts', config => $cfg, fcfg => { enabled => 1, %{ $o{fcfg} // {} } }, runner => sub { (0, '', '') }, http => sub { {} }, dav => $dav, migrate => sub { () });
    $m->{dbh} = $dbh;
    return $m;
}
my $wdav = book(name => 'worker', pairs => 40);
my $plan = Hearth::Contacts::Merge::plan(rows_of($wdav), 'sure');
my $id = $store->add(account_id => $acct{$E}, email => $E, tier => 'sure', plan => $plan);
my $rid = $rq->add(kind => 'contacts.merge', args => { merge_id => $id, account_id => $acct{$E} }, asked_by => $E); $store->set_request($id, $rid);
my $row = $store->get($id, $acct{$E});
is_deeply [ @$row{qw(state tier pairs_found position)} ], [ 'queued', 'sure', 40, 0 ]; is scalar @{ $row->{plan} }, 40, 'the plan kept';
ok !$store->get($id, $acct{'bob@home.test'}), 'bob does not see it';
my $w = worker($wdav, fcfg => { merge_budget => 5 });
is { $w->admin_requests }->{'contacts.merge'}{code}, 'request_merge'; is { $w->admin_requests }->{'contacts.merge'}{serves}, 'serves_import', 'served where Radicale is live';
# one batch with a clock that says the budget (5 s) is spent after 9 pairs (half a second a look, the first at the start)
{
    no warnings 'redefine';
    my $n = 0; local *Hearth::Contacts::Merge::new = do { my $orig = \&Hearth::Contacts::Merge::new; sub ($class, %o) { $orig->($class, %o, clock => sub { $n++ * 0.5 }) } };
    my @out = $w->request_merge({ merge_id => $id });
    like $out[0], qr/^merge #$id for ann\@home\.test \(sure tier\): 9 of 40 pairs so far \(9 merged, 0 skipped\); goes on as request #\d+$/, 'a batch, the next queued' or diag explain \@out;
}
$row = $store->get_any($id);
is_deeply [ @$row{qw(state position merged)} ], [ 'running', 9, 9 ], 'its place saved'; ok !$row->{lease_until}, 'the lease let go between batches';
isnt $row->{request_id}, $rid, 'the next request on the row';
# killed in the middle of the next batch: the lease runs out, the minute queues it again, the next run finishes
{
    my $pid = fork // die;
    if (!$pid) { my $kd = FileDAV->new(file => "$dir/worker.st", kill_after => 7); my $kw = worker($kd); $kw->{dbh} = $pg->{connect}->(); $kw->request_merge({ merge_id => $id }); POSIX::_exit(0) }
    waitpid $pid, 0;
    is $? & 127, 9, 'the worker killed in the middle of a merge';
}
$row = $store->get_any($id);
is $row->{state}, 'running', 'the row still says running (nobody wrote its end)'; is $row->{position}, 11, 'the place saved after the two pairs done before the kill (the seventh write: the third pair\'s kept card)';
is_deeply [ $store->stalled(minutes => 2) ], [], 'not stalled while its lease runs';
$dbh->do("UPDATE contacts.merges SET lease_until = now() - interval '5 minutes', touched_at = now() - interval '5 minutes' WHERE merge_id = ?", undef, $id);
$dbh->do("UPDATE fleet.requests SET state = 'running' WHERE request_id = ?", undef, $row->{request_id});
my @l = $w->minutely;
like join("\n", @l), qr/^merge #$id for ann\@home\.test stopped at pair \d+ of 40: queued again as request #\d+$/m, 'the minute queues it again';
my @out = $w->request_merge({ merge_id => $id });
like $out[0], qr/^merge #$id for ann\@home\.test \(sure tier\): 40 merged, 0 skipped \(40 pairs in \d+ s\)$/, 'taken up again: every pair merged' or diag explain \@out, $store->get_any($id)->{results};
is $store->get_any($id)->{state}, 'done';
is scalar @{ uids($wdav, 'contacts') }, 40, 'forty cards left'; is scalar @{ uids($wdav, 'trash') }, 40, 'forty in the trash, one copy each';
is_deeply [ $w->request_merge({ merge_id => $id }) ], [ "merge #$id for ann\@home.test is done already" ];
# a cancel stops it
my $cid = $store->add(account_id => $acct{$E}, email => $E, tier => 'likely', plan => [ { keep => 'k1', drop => 'nobody', keep_name => 'K', drop_name => 'N', why => 'x' } ]);
ok $store->cancel($cid, $acct{$E}); ok !$store->cancel($cid, $acct{$E}), 'once';
is_deeply [ $w->request_merge({ merge_id => $cid }) ], [ "merge #$cid for ann\@home.test is cancelled already" ];
# purge after the days
$dbh->do("UPDATE contacts.merges SET ended_at = now() - interval '40 days'");
is $store->purge(days => 30), 2, 'finished runs purged after their days';

# ---- the page and the JSON routes ---------------------------------------------------------------------------------------
require Hearth::Contacts::App;
my $adav = book(name => 'app', pairs => 30);
sub app_as ($email, $dav) {
    my $t = Test::Mojo->new('Hearth::Contacts::App');
    $t->app->hearth({ base_domain => 'home.test', features => { contacts => {}, calendar => { enabled => 1 }, login => { enabled => 1 } } });
    $t->app->dav($dav);
    $t->app->store_for('contacts_merges', 'Hearth::Contacts::Merges', $store);
    $t->app->store_for('requests', 'Hearth::Fleet::Requests', $rq);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'contacts.home.test'); $tx->req->headers->header('X-Hearth-Email' => $email); $tx->req->headers->header('X-Hearth-Account' => $acct{$email}) });
    return $t;
}
my %origin = (Origin => 'https://contacts.home.test');
my %bearer = (Authorization => 'Bearer ' . ('t' x 48));
my $ann = app_as($E, $adav);
$ann->get_ok('/merge')->status_is(200)->text_is('section#sure form.all button' => 'Merge all 30 sure pairs')->content_like(qr/in the background: this page follows it/, 'the page says the run goes to the background');
# 30 pairs: more than a request may merge -- queued, 202 with the run
$ann->post_ok('/api/merge/all' => \%bearer => json => { tier => 'sure' })->status_is(202)->json_is('/ok' => Mojo::JSON->true)->json_is('/state' => 'queued')->json_is('/tier' => 'sure')
    ->json_is('/pairs_found' => 30)->json_is('/progress' => { done => 0, total => 30 })->json_like('/status_path' => qr{^/api/v1/contacts/merges/\d+$})->json_has('/job_id');
my $mid = $ann->tx->res->json->{merge_id};
is $ann->tx->res->json->{job_id}, $mid, 'job_id is the merge_id';
is_deeply [ @{ $rq->get($store->get_any($mid)->{request_id}) }{qw(kind state)} ], [ 'contacts.merge', 'queued' ], 'a fleet request of kind contacts.merge';
is_deeply [ map { $_->{keep} . '>' . $_->{drop} } @{ $store->get_any($mid)->{plan} }[0, 29] ], [ 'k1>d1', 'k9>d9' ], 'the plan in the page\'s order';
$ann->post_ok('/api/merge/all' => \%bearer => json => {})->status_is(409)->json_like('/error' => qr/^A Merge all of yours is queued already \(merge $mid\)/)->json_is('/merge_id' => $mid);
$ann->post_ok('/merge/all' => \%origin => form => { tier => 'sure', confirm => 'yes' })->status_is(302)->header_is(Location => "/merge/runs/$mid", 'the page goes to the run that is there');
$ann->get_ok('/merge')->element_exists('.merge-running')->element_exists_not('section#sure form.all', 'no second Merge all while one waits');
$ann->get_ok("/merge/runs/$mid")->status_is(200)->text_is('.merge-state' => 'waiting to start')->element_exists(qq{form[action="/merge/runs/$mid/cancel"]})->content_like(qr/location\.reload/, 'it repaints itself');
$ann->get_ok("/api/merges/$mid")->status_is(200)->header_is('Cache-Control' => 'no-store')->json_is('/state' => 'queued')->json_is('/pairs' => []);
$ann->get_ok('/api/merges')->status_is(200)->json_is('/total' => 1)->json_is('/items/0/merge_id' => $mid)->json_hasnt('/items/0/pairs');
app_as('bob@home.test', $adav)->get_ok("/api/merges/$mid")->status_is(404, 'not bob\'s');
# the worker merges it; the status then carries every pair's result, in the shape of the answer at once
worker($adav)->request_merge({ merge_id => $mid });
$ann->get_ok("/api/merges/$mid")->json_is('/state' => 'done')->json_is('/merged' => 30)->json_is('/skipped' => 0)->json_is('/pairs/0' => { keep => 'k1', drop => 'd1', result => 'merged', why => 'the same email address, p1@example.com; the initial K. Person1 could stand for Kim, with the same last name' })
    ->json_is('/summary' => '30 merged, 0 skipped');
$ann->post_ok("/api/merges/$mid/cancel" => \%bearer)->status_is(409)->json_is('/state' => 'done');
$ann->get_ok("/merge/runs/$mid")->text_is('.merge-state' => 'done')->content_unlike(qr/location\.reload/, 'a run that ended stays still');
# a few pairs: merged in the request, the answer it always had
my $sdav = book(name => 'small', pairs => 3, trio => 1);
my $sm = app_as($E, $sdav);
$sm->post_ok('/api/merge/all' => \%bearer => json => {})->status_is(200)->json_is('/ok' => Mojo::JSON->true)->json_is('/tier' => 'sure')->json_is('/merged' => 5)->json_is('/skipped' => 1)
    ->json_is('/pairs/0' => { keep => 'k1', drop => 'd1', result => 'merged', why => 'the same email address, p1@example.com; the initial K. Person1 could stand for Kim, with the same last name' })->json_hasnt('/merge_id');
is scalar @{ uids($sdav, 'trash') }, 5;
$sm->get_ok('/api/duplicates')->json_is('/total' => 0, 'the cache saw the merges at the next look');
# cancel over the API
my $c2 = $store->add(account_id => $acct{$E}, email => $E, tier => 'sure', plan => $plan);
$ann->post_ok("/api/merges/$c2/cancel" => \%bearer)->status_is(200)->json_is('/state' => 'cancelled');
$ann->post_ok("/merge/runs/$c2/cancel" => \%origin)->status_is(302); $ann->get_ok("/merge/runs/$c2")->content_like(qr/That merge is not running any more\./);

$pg->{stop}->();
done_testing;
