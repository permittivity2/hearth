# Fable review 3 (tracker open/2026-12-31_infra_fable-reviews/fable-3-contacts-safety.md), F6: the upload's scan was quadratic
# on unterminated BEGIN:VCARD blocks (every one counted the lines from the start of the file) and ran in one go inside the
# contacts daemon. Now: line numbers only for the problems kept, counted on from the last; scan_p does the work on the event
# loop a slice at a time -- a 50 MB hostile file in seconds, the loop never held for more than ~100 ms (the test allows 500 ms: a loaded CI runner measured 103 ms) (vCards or CSV: an
# unclosed quote, millions of empty rows, millions of broken blocks).
use v5.36;
use utf8;
use Test::More;
use FindBin ();
use Time::HiRes ();
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use Hearth::Contacts::Import;

plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Mojo::IOLoop; require Mojo::Promise; 1 };

my $MB = 1024 * 1024;
my $unit = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Broken\r\n";
my %hostile = (
    'broken vCard blocks'   => [ 'x.vcf', $unit x int(50 * $MB / length $unit) ],
    'one card never ended'  => [ 'x.vcf', "BEGIN:VCARD\r\n" . ("X-PAD:yyyyyyyyyy\r\n" x int(49 * $MB / 19)) ],
    'a CSV quote never closed' => [ 'x.csv', "Name,E-mail 1 - Value\r\n\"" . ("a,b\r\n" x int(49 * $MB / 5)) ],
    'a CSV of empty rows'   => [ 'x.csv', "Name,E-mail 1 - Value\r\n" . (",\r\n" x int(49 * $MB / 3)) ],
);
# the old cost, for the record: 16,000 broken blocks took 0.72 s and every doubling four times as long (the review's PoC B)
{
    my $t0 = Time::HiRes::time;
    my $s = eval { Hearth::Contacts::Import::scan(bytes => $unit x 16_000, name => 'x.vcf') };
    like $@, qr/^nothing to import: line 1: BEGIN:VCARD without END:VCARD/, '16,000 broken blocks: nothing to import, the first problem said';
    cmp_ok Time::HiRes::time - $t0, '<', 0.5, 'in well under the 0.72 s it took';
    my $mixed = ($unit x 30) . "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Whole\r\nEND:VCARD\r\n" . ($unit x 3);
    my $m = Hearth::Contacts::Import::scan(bytes => $mixed, name => 'x.vcf');
    is_deeply [ @$m{qw(cards problem_count)} ], [ 1, 33 ], 'one whole card, 33 problems counted';
    is scalar @{ $m->{problems} }, 20, 'twenty kept';
    is $m->{problems}[0], 'line 1: BEGIN:VCARD without END:VCARD -- that card is left out', 'the first at line 1';
    is $m->{problems}[19], 'line 58: BEGIN:VCARD without END:VCARD -- that card is left out', 'the twentieth at line 58 (three lines a block)';
}
for my $what (sort keys %hostile) {
    my ($name, $bytes) = @{ $hostile{$what} };
    my $t0 = Time::HiRes::time;
    my $s = eval { Hearth::Contacts::Import::scan(bytes => $bytes, name => $name) };
    my $err = $@;
    my $t = Time::HiRes::time - $t0;
    cmp_ok $t, '<', 5, sprintf('%s (%.0f MB): scan in %.2f s', $what, length($bytes) / $MB, $t);
    # on the event loop: a timer every 10 ms keeps count of the longest the loop was held
    my ($last, $max, $res) = (Time::HiRes::time, 0, undef);
    my $tick = Mojo::IOLoop->recurring(0.01 => sub { my $n = Time::HiRes::time; $max = $n - $last if $n - $last > $max; $last = $n });
    $t0 = Time::HiRes::time;
    Hearth::Contacts::Import::scan_p(bytes => $bytes, name => $name)->then(sub ($r) { $res = $r }, sub ($e) { $res = $e })->finally(sub { Mojo::IOLoop->stop });
    Mojo::IOLoop->start;
    Mojo::IOLoop->remove($tick);
    my $tp = Time::HiRes::time - $t0;
    cmp_ok $tp, '<', 5, sprintf('%s: scan_p in %.2f s', $what, $tp);
    cmp_ok $max, '<', 0.5, sprintf('%s: the loop never held longer than %.0f ms', $what, $max * 1000);
    is ref $res eq 'HASH' ? 'scan' : "$res" =~ s/\n//r, ref $s eq 'HASH' ? 'scan' : "$err" =~ s/\n//r, "$what: scan_p answers what scan answers";
}
# scan_p on a good file answers the same counts as scan
{
    my $good = join '', map { "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:P $_\r\nEMAIL:p$_\@example.test\r\n" . ($_ % 2 ? "TEL:+1 555 $_\r\n" : '') . "END:VCARD\r\n" } 1 .. 20_000;
    my $s = Hearth::Contacts::Import::scan(bytes => $good, name => 'x.vcf');
    my $p; Hearth::Contacts::Import::scan_p(bytes => $good, name => 'x.vcf')->then(sub ($r) { $p = $r })->finally(sub { Mojo::IOLoop->stop }); Mojo::IOLoop->start;
    is_deeply $p, $s, 'a good file: the same answer either way';
    is_deeply [ @$s{qw(cards with_email with_phone)} ], [ 20000, 20000, 10000 ], 'the counts';
    my $bom = Hearth::Contacts::Import::scan(bytes => "\xEF\xBB\xBFName,E-mail 1 - Value\r\nAnn,a\@example.test\r\n,\r\nBob,\r\n", name => 'x.csv');
    is_deeply [ @$bom{qw(kind cards with_email problem_count)} ], [ 'csv', 2, 1, 0 ], 'a CSV with a byte-order mark read as bytes; an empty row passed over as before';
}

done_testing;
