package Hearth::Duration;
use v5.36;
use Exporter 'import';
our @EXPORT_OK = qw(parse_minutes minutes_words);

# A length of time as an administrator or a person types it (docs/vault.md "Durations"): a plain number is MINUTES; or
# units w (weeks), d (days), h (hours), m (minutes), combined, in any case, with or without spaces:
#
#   90      90 minutes          2d4h5m   2 days 4 hours 5 minutes      1w   7 days      28d   40320 minutes
#   0       zero (where the caller allows it, "no end" / "never")
#
# parse_minutes($text, %opt) -> whole minutes, or dies with a sentence saying what is wrong (no "at ..." suffix):
#   allow_zero => 1      0 (or 0d, 0h ...) is accepted; without it, zero is refused
#   max        => N      more than N minutes is refused, in words
#   min        => N      less than N minutes is refused (zero excepted when allow_zero)
#   name       => 'x'    what the text is, for the messages ("the entry timeout")
# A unit may appear once, largest first (y mo w d h m); "1h2d" is refused rather than guessed at. `m` is MINUTES, `mo` is
# months: 30 days (43200 minutes); `y` is 365 days (525600 minutes). "5mon" or "1M" as months is not guessed: `mo` only
# (case-insensitive, so "1M" is one minute, not a month).

use constant PER => { y => 525600, mo => 43200, w => 10080, d => 1440, h => 60, m => 1 };

sub parse_minutes ($text, %o) {
    my $name = $o{name} // 'the duration';
    die "$name is empty: give minutes (90) or units (2d4h5m, 1w)\n" unless defined $text && !ref $text && $text =~ /\S/;
    my $t = lc $text; $t =~ s/^\s+|\s+$//g;
    my $n;
    if ($t =~ /^\d{1,9}$/) { $n = $t + 0 }
    else {
        my $rest = $t =~ s/\s+//gr;
        die "$name '$text' is not a length of time: minutes (90) or units y mo w d h m (1y, 6mo, 2d4h5m, 1w; m is minutes, mo is months)\n" unless $rest =~ /^(?:\d{1,9}(?:mo|[ywdhm]))+$/;
        my ($total, $last) = (0, 99);
        my @order = qw(y mo w d h m);
        while ($rest =~ /(\d{1,9})(mo|[ywdhm])/g) {
            my ($v, $u) = ($1 + 0, $2);
            my ($i) = grep { $order[$_] eq $u } 0 .. $#order;
            die "$name '$text': the unit $u comes twice or out of order (write the largest first: y mo w d h m)\n" if $i <= ($last == 99 ? -1 : $last);
            $last = $i;
            $total += $v * PER->{$u};
        }
        $n = $total;
    }
    die "$name '$text' is too long\n" if $n > 2_000_000_000;
    die "$name cannot be zero\n" if $n == 0 && !$o{allow_zero};
    die "$name '$text' is shorter than the smallest allowed, " . minutes_words($o{min}) . "\n" if defined $o{min} && $n > 0 && $n < $o{min};
    die "$name '$text' is longer than the longest allowed, " . minutes_words($o{max}) . "\n" if defined $o{max} && $n > $o{max};
    return $n;
}

# whole minutes in words: 40320 -> "4 weeks", 1500 -> "1 day 1 hour", 0 -> "no time"
sub minutes_words ($m) {
    return 'no time' unless $m;
    my @p;
    for my $u ([ w => 'week', 10080 ], [ d => 'day', 1440 ], [ h => 'hour', 60 ], [ m => 'minute', 1 ]) {
        my $v = int($m / $u->[2]); $m -= $v * $u->[2];
        push @p, "$v $u->[1]" . ($v == 1 ? '' : 's') if $v;
    }
    return join ' ', @p;
}

1;
