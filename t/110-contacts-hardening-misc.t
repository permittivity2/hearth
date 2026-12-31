# Fable review 3 (tracker open/2026-12-31_infra_fable-reviews/fable-3-contacts-safety.md), the lower findings:
#   L1  Restore from the trash never makes a second copy (a card of the same UID already back; a stale delete after the PUT)
#   L2  the AI token readable by more than root and the hearth group is a doctor PROBLEM
#   L3  the Markdown export: no link or image out of a note ([x](javascript:...), ![x](https://tracker))
#   L4  the daemon's card cache is bounded by the bytes of the cards too (features.contacts.cache_bytes)
#   L7  the worker keeps an import's bytes on disk between batches instead of fetching them from the database each time
use v5.36;
use utf8;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use Hearth;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Contacts;
use Hearth::Contacts::AI;
use Hearth::Contacts::Export;
use Hearth::Contacts::Cache;
use Hearth::Contacts::Book;
use Hearth::Contacts::DAV;
use Hearth::Contacts::VCard ();
use RadicaleRun;

$ENV{MOJO_REVERSE_PROXY} = 1;
$ENV{HEARTH_NO_ROOT_CHECK} = 1;

# ---- L2 ----------------------------------------------------------------------------------------------------------------
{
    my $h = 1234;
    is Hearth::Contacts::AI::token_loose(0100640, $h, $h), undef, '0640 root:hearth: as it should be';
    is Hearth::Contacts::AI::token_loose(0100600, 0, $h), undef, '0600 root:root: fine';
    is Hearth::Contacts::AI::token_loose(0100640, 0, $h), undef, '0640 root:root: root\'s own group';
    like Hearth::Contacts::AI::token_loose(0100644, $h, $h), qr/^readable by everyone \(mode 0644\)$/, '0644: readable by everyone';
    like Hearth::Contacts::AI::token_loose(0100640, 4321, $h), qr/^readable by the group \S+, not hearth \(mode 0640\)$/, 'another group';
    like Hearth::Contacts::AI::token_loose(0100660, $h, $h), qr/^writable by others than root \(mode 0660\)$/, 'group-writable';
    my $d = Hearth::Contacts::AI::diagnose(cfg => {}, token_state => 'readable', token_loose => 'readable by everyone (mode 0644)');
    is $d->{token_loose}, 'readable by everyone (mode 0644)', 'diagnose carries it';
    no warnings 'redefine';
    local *Hearth::Contacts::ai_diagnosis = sub ($self) { return { %$d, token_file => '/etc/hearth/secrets/ai.token' } };
    my $m = bless { }, 'Hearth::Contacts';
    is $m->ai_token_problem, 'the AI token /etc/hearth/secrets/ai.token is readable by everyone (mode 0644): sudo chown root:hearth /etc/hearth/secrets/ai.token && sudo chmod 0640 /etc/hearth/secrets/ai.token', 'the doctor\'s problem, with the fix';
    local *Hearth::Contacts::ai_diagnosis = sub ($self) { return { token => 'readable' } };
    is $m->ai_token_problem, undef, 'nothing when the mode is right';
}

# ---- L3 ----------------------------------------------------------------------------------------------------------------
{
    my $md = \&Hearth::Contacts::Export::md_cell;
    is $md->('[click](javascript:alert(1))'), '\[click\](javascript&#58;alert(1))', 'a link: no brackets, no scheme';
    is $md->('![x](https://tracker.example/p.gif)'), '!\[x\](https://tracker.example/p.gif)', 'an image: no brackets';
    is $md->('see [data](DATA:text/html;base64,xx) and [v](vbscript:x)'), 'see \[data\](DATA&#58;text/html;base64,xx) and \[v\](vbscript&#58;x)', 'data: and vbscript: too, any case';
    is $md->('+1 (555) 010-0100'), '+1 (555) 010-0100', 'a phone number\'s parentheses as they are';
    is $md->('a | b <i>x</i>'), 'a \| b &lt;i&gt;x&lt;/i&gt;', 'the pipe and markup as before';
}

# ---- L4 ----------------------------------------------------------------------------------------------------------------
{
    package ListDAV;
    use v5.36;
    sub new ($c, %o) { bless { %o }, $c }
    sub cards ($s, $email, $href) { return $s->{cards}{$email} // [] }
}
{
    is Hearth::Contacts::Cache::bytes_of('256M'), 256 * 1024 * 1024, 'cache_bytes: 256M';
    is Hearth::Contacts::Cache::bytes_of('1g'), 1024**3, '1g'; is Hearth::Contacts::Cache::bytes_of('5000'), 5000, 'bytes'; is Hearth::Contacts::Cache::bytes_of('lots'), undef, 'not a size';
    my $photo = 'PHOTO;ENCODING=b;TYPE=JPEG:' . ('A' x 20_000);
    my $card = sub ($e, $i) { { href => "/$e/c/$i.vcf", etag => "\"$i\"", vcf => "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:$e-$i\r\nFN:P $i\r\n$photo\r\nEND:VCARD\r\n" } };
    my %cards = map { my $e = "u$_\@example.test"; ($e => [ map { $card->($e, $_) } 1 .. 10 ]) } 1 .. 5;
    my $dav = ListDAV->new(cards => \%cards);
    my $t = 1000;
    my $cache = Hearth::Contacts::Cache->new(max_cards => 30000, max_bytes => 450_000, clock => sub { $t++ });
    $cache->refresh($dav, "u$_\@example.test", { href => "/u$_/c/", slug => 'c' }) for 1 .. 5;
    cmp_ok $cache->bytes, '<=', 450_000, sprintf('50 cards of 20 kB, a bound of 450 kB: %d bytes held', $cache->bytes);
    is $cache->accounts, 2, 'the accounts used longest ago left (two of ~200 kB fit)';
    is $cache->cards, 20, 'the card count bound alone would have kept all 50';
    my $big = Hearth::Contacts::Cache->new(max_cards => 30000, clock => sub { $t++ });
    $big->refresh($dav, "u$_\@example.test", { href => "/u$_/c/", slug => 'c' }) for 1 .. 5;
    is $big->accounts, 5, 'the default bound (256 MB) keeps them';
    $dav->{cards}{'u1@example.test'} = [ @{ $cards{'u1@example.test'} }[0 .. 4] ];
    my $before = $big->bytes;
    $big->refresh($dav, 'u1@example.test', { href => '/u1/c/', slug => 'c' });
    cmp_ok $big->bytes, '<', $before, 'cards gone from a book give their bytes back';
}

# ---- L7: the spool of an import between batches ------------------------------------------------------------------------------
{
    local $ENV{HEARTH_CONTACTS_SPOOL} = tempdir(CLEANUP => 1) . '/spool';
    { package OneStore; sub new { bless { calls => 0 }, shift } sub bytes { $_[0]{calls}++; return "BEGIN:VCARD\r\nEND:VCARD\r\n" } }
    my $store = OneStore->new;
    my $m = bless {}, 'Hearth::Contacts';
    my $row = { size => 24 };
    is $m->import_spool(7, $row, $store), "BEGIN:VCARD\r\nEND:VCARD\r\n", 'the first batch: from the database';
    is $m->import_spool(7, $row, $store), "BEGIN:VCARD\r\nEND:VCARD\r\n", 'the next: the same bytes';
    is $store->{calls}, 1, 'fetched from the database once';
    is sprintf('%04o', (stat "$ENV{HEARTH_CONTACTS_SPOOL}/7.bin")[2] & 07777), '0600', 'the copy is 0600';
    is $m->import_spool(7, { size => 99 }, $store), "BEGIN:VCARD\r\nEND:VCARD\r\n", 'a copy not of the row\'s size is not trusted';
    is $store->{calls}, 2, 'the database asked again';
    $m->import_spool_drop(7); ok !-e "$ENV{HEARTH_CONTACTS_SPOOL}/7.bin", 'gone when the import ends';
    spew_atomic("$ENV{HEARTH_CONTACTS_SPOOL}/8.bin", 'x'); utime time - 3 * 86400, time - 3 * 86400, "$ENV{HEARTH_CONTACTS_SPOOL}/8.bin";
    spew_atomic("$ENV{HEARTH_CONTACTS_SPOOL}/9.bin", 'x');
    is $m->import_spool_sweep, 1, 'a copy older than two days is swept'; ok -e "$ENV{HEARTH_CONTACTS_SPOOL}/9.bin", 'a fresh one stays';
}

# ---- L1: Restore, twice, against a real Radicale -------------------------------------------------------------------------------
my $rad = RadicaleRun->start;
SKIP: {
    skip 'no Radicale: ' . RadicaleRun->why, 1 unless $rad;
    skip 'Mojolicious is not installed', 1 unless eval { require Test::Mojo; 1 };
    my $dav = Hearth::Contacts::DAV->new(base => $rad->base);
    my $E = 'restore@example.test';
    my $b = Hearth::Contacts::Book::books($dav, $E);
    my $book = Hearth::Contacts::Book::make_book($dav, $E, 'Contacts', $b);
    $dav->put($E, $book->{href} . 'ann.vcf', "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:ann\r\nFN:Ann Other\r\nEMAIL:ann\@example.org\r\nEND:VCARD\r\n", create => 1);
    my $t = Test::Mojo->new('Hearth::Contacts::App');
    $t->app->hearth({ base_domain => 'home.test', features => { contacts => {}, calendar => { enabled => 1 }, login => { enabled => 1 } } });
    $t->app->dav($dav);
    $t->ua->max_redirects(0);
    $t->ua->on(start => sub ($ua, $tx) { $tx->req->headers->header(Host => 'contacts.home.test'); $tx->req->headers->header('X-Hearth-Email' => $E); $tx->req->headers->header('X-Hearth-Account' => 7) });
    my %origin = (Origin => 'https://contacts.home.test');
    my $count = sub ($slug) { my ($bk) = grep { $_->{slug} eq $slug } @{ Hearth::Contacts::Book::books($dav, $E)->{live} }, (Hearth::Contacts::Book::books($dav, $E)->{trash} // ()); return $bk ? scalar @{ $dav->cards($E, $bk->{href}) } : 0 };
    $t->post_ok('/c/ann/delete' => \%origin => form => { back => '/' })->status_is(302);
    is_deeply [ $count->('contacts'), $count->('trash') ], [ 0, 1 ], 'in the trash';
    # a restore whose delete from the trash failed earlier: the card is back in its book AND still in the trash
    my $trash = Hearth::Contacts::Book::books($dav, $E)->{trash};
    my ($copy) = @{ $dav->cards($E, $trash->{href}) };
    my $back = Hearth::Contacts::VCard->parse($copy->{vcf}); $back->set_trashed(undef);
    $dav->put($E, $book->{href} . 'ann.vcf', $back->to_string, create => 1);
    is_deeply [ $count->('contacts'), $count->('trash') ], [ 1, 1 ], 'the half-done restore: in both';
    $t->post_ok('/trash/restore' => \%origin => form => { uid => 'ann' })->status_is(302)->header_is(Location => '/c/ann');
    $t->get_ok('/c/ann')->content_like(qr/Ann Other is back\. \(It was back already; the copy in the trash is gone\.\)/);
    is_deeply [ $count->('contacts'), $count->('trash') ], [ 1, 0 ], 'pressed again: no second copy, the trash copy gone -- before: a second copy under a random name';
    # a stale delete after the PUT: the card is back, which is what was asked
    $t->post_ok('/c/ann/delete' => \%origin => form => { back => '/' })->status_is(302);
    {
        no warnings 'redefine';
        my $orig = \&Hearth::Calendar::DAV::delete;
        my $first = 1;
        local *Hearth::Calendar::DAV::delete = sub ($self, $email, $href, %o) { if ($first && $href =~ m{/trash/} && $o{etag}) { $first = 0; return { status => 412, stale => 1 } } return $orig->($self, $email, $href, %o) };
        $t->post_ok('/trash/restore' => \%origin => form => { uid => 'ann' })->status_is(302)->header_is(Location => '/c/ann', 'a stale delete from the trash after the card went back: success, not "Could not restore it"');
    }
    is_deeply [ $count->('contacts'), $count->('trash') ], [ 1, 0 ], 'one copy, the trash cleaned up';
}
$rad->stop if $rad;

done_testing;
