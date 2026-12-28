# Sizes as people write them (Hearth::Util parse_size / size_text): K M G T P E, a B or iB after, fractions, and back to
# words in the largest unit that says it exactly; DEFAULT_QUOTA is what every mailbox and drive folder gets unless set.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Util qw(parse_size size_text bytes_text DEFAULT_QUOTA);

my %in = ('500M' => 500, '2G' => 2048, '3g' => 3072, '1T' => 1048576, '1t' => 1048576, '1P' => 1073741824, '1E' => 1099511627776,
          '1.5G' => 1536, '1.3g' => 1332, '10GB' => 10240, '2GiB' => 2048, '512K' => 1, '100k' => 1, '1024K' => 1, '2048KB' => 2,
          '0' => 0, '0M' => 0, '12' => 12, ' 2 G ' => 2048, '1000G' => 1024000, '1000000M' => 1000000);
is parse_size($_), $in{$_}, "$_ -> $in{$_} MB" for sort keys %in;
is parse_size($_), undef, "'$_' is not a size" for ('lots', '', 'G', '-1G', '1X', '1 000M', '1.G', 'unlimited');
is parse_size(undef), undef, 'undef is not a size';

my %out = (0 => 'unlimited', 500 => '500 MB', 1023 => '1023 MB', 1024 => '1 GB', 1536 => '1.5 GB', 2048 => '2 GB', 2288 => '2.2 GB',
           10240 => '10 GB', 1024000 => '1000 GB', 1048576 => '1 TB', 1572864 => '1.5 TB', 1073741824 => '1 PB', 1099511627776 => '1 EB',
           1048577 => '1.0 TB');
is size_text($_), $out{$_}, "$_ MB reads $out{$_}" for sort { $a <=> $b } keys %out;
is size_text(0.5), '0.5 MB', 'a fraction of a megabyte stays as it is (a byte count made MB by the caller)';

# a byte count as people read it (what a mailbox or a folder holds): bytes, KB, then size_text's words of the megabytes
my %bytes = (0 => '0 B', 13 => '13 B', 1023 => '1023 B', 1024 => '1 KB', 13312 => '13 KB', 1048575 => '1023 KB', 1048576 => '1 MB', 3145728 => '3 MB',
             2362232013 => '2.2 GB', 1099511627776 => '1 TB');
is bytes_text($_), $bytes{$_}, "$_ bytes read $bytes{$_}" for sort { $a <=> $b } keys %bytes;
is bytes_text(undef), '?', 'never counted is a question mark';

is DEFAULT_QUOTA, '100G', 'the default quota is 100 GB (a terabyte before; t/78)'; is parse_size(DEFAULT_QUOTA), 102400, 'and parses'; is size_text(parse_size(DEFAULT_QUOTA)), '100 GB', 'and reads 100 GB';
done_testing;
