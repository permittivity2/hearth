package Hearth::Domains::Query;
use v5.36;
use POSIX ();
use Hearth::Domains::Check ();
use Hearth::Domains::Store ();

# The realm's domains as a list a person or a program can search, filter, sort, page and download (docs/domains.md "The
# list: search, filters, sorting, CSV"): the admin page's Domains (login.<bd>/admin/domains, its CSV download) and the
# API's domains-list (`q`, `registrar`, `level`, `expires_within_days`, `glue`, `sort`, `limit`, `offset`, `format=csv`)
# both come here, so the page and the API answer the same rows in the same order.
#
#   parse(\%params, api => 0|1)   -> ($query, @problems)   the words as typed, checked; nothing filtered yet
#   run(\@rows, $query, now => )  -> { rows => [the page], all => [every match, sorted], total => N }
#                                    every row gets its words (Hearth::Domains::Check::words) as {w} once
#   csv(\@rows, resolvers => [...], now => )  -> the CSV text (RFC 4180, CRLF, every cell guarded against a formula)
#
# The rows are Hearth::Domains::Store's. Searching and filtering is done here, over the rows of one SELECT: the level and
# the headline are words the code makes (not columns), and a realm of a few thousand domains is a few milliseconds.

use constant SORTS      => qw(domain owner registrar state expires checked);
use constant LEVELS     => qw(ok note waiting problem unknown removed);
use constant PAGE_SIZES => (50, 100, 250);
use constant PAGE_SIZE  => 50;
use constant LIMIT_MAX  => 10000;
use constant CSV_COLUMNS_HEAD => qw(domain owner registrar state state_since expires days_left);
use constant CSV_COLUMNS_TAIL => qw(auto_renew locked whois_privacy level headline uuid);     # uuid (identity 025) last: the columns before it never move

sub _s ($v) { return undef unless defined $v && !ref $v; $v =~ s/^\s+|\s+$//g; return length $v ? $v : undef }

# what was asked, checked: { q, state, registrar, owner, level, expires_within_days, glue, sort, desc, limit, offset }
# (keys left out when not asked). api => 1: `limit`/`offset` as given (no limit: every row); else the page's `per`/`page`.
sub parse ($p, %o) {
    my (%q, @bad);
    if (defined(my $v = _s($p->{q}))) { $v = lc $v; $v =~ s/\.$//; push @bad, 'q is at most 253 characters' if length $v > 253; $q{q} = $v if length $v }
    if (defined(my $v = _s($p->{state}))) { (grep { $_ eq $v } Hearth::Domains::Store::STATES()) ? ($q{state} = $v) : push @bad, 'state is one of: ' . join(', ', Hearth::Domains::Store::STATES()) }
    if (defined(my $v = _s($p->{registrar}))) { $q{registrar} = $v }
    if (defined(my $v = _s($p->{owner}))) { $q{owner} = lc $v }
    if (defined(my $v = _s($p->{level}))) { $v = lc $v; (grep { $_ eq $v } LEVELS) ? ($q{level} = $v) : push @bad, 'level is one of: ' . join(', ', LEVELS) }
    if (defined(my $v = _s($p->{expires_within_days} // $p->{expires}))) { $v =~ /^\d{1,5}$/ ? ($q{expires_within_days} = $v + 0) : push @bad, 'expires_within_days is a whole number of days (0 to 99999)' }
    if (defined(my $v = _s($p->{glue}))) { $v = lc $v; $v = 'bad' if $v eq 'not' || $v eq 'no'; $v =~ /^(?:ok|bad)$/ ? ($q{glue} = $v) : push @bad, 'glue is ok or bad' }
    if (defined(my $v = _s($p->{sort}))) {
        my ($desc, $k) = $v =~ /^(-?)(\w+)$/ ? ($1, lc $2) : ('', '');
        (grep { $_ eq $k } SORTS) ? (@q{qw(sort desc)} = ($k, $desc ? 1 : 0)) : push @bad, 'sort is one of: ' . join(', ', SORTS) . ' (a leading - sorts the other way)';
    }
    $q{desc} = 1 if !$o{api} && defined $q{sort} && (_s($p->{dir}) // '') eq 'desc';
    if ($o{api}) {
        if (defined(my $v = _s($p->{limit}))) { ($v =~ /^\d{1,6}$/ && $v >= 1 && $v <= LIMIT_MAX) ? ($q{limit} = $v + 0) : push @bad, 'limit is a whole number from 1 to ' . LIMIT_MAX }
        if (defined(my $v = _s($p->{offset}))) { $v =~ /^\d{1,9}$/ ? ($q{offset} = $v + 0) : push @bad, 'offset is a whole number from 0' }
    } else {
        my $per = _s($p->{per}) // PAGE_SIZE; $per = PAGE_SIZE unless grep { $_ == ($per =~ /^\d+$/ ? $per : -1) } PAGE_SIZES;
        my $page = _s($p->{page}) // 1; $page = 1 unless $page =~ /^\d{1,7}$/ && $page >= 1;
        @q{qw(per page limit offset)} = ($per + 0, $page + 0, $per + 0, ($page - 1) * $per);
    }
    return (\%q, @bad);
}

# the query back as URL parameters (the page's links: a header to sort by, the pager, the CSV download)
sub params ($q, %over) {
    my %p = map { defined $q->{$_} ? ($_ => $q->{$_}) : () } qw(q state registrar owner level glue);
    $p{expires} = $q->{expires_within_days} if defined $q->{expires_within_days};
    $p{sort} = ($q->{desc} ? '-' : '') . $q->{sort} if defined $q->{sort};
    $p{per} = $q->{per} if defined $q->{per} && $q->{per} != PAGE_SIZE;
    $p{page} = $q->{page} if defined $q->{page} && $q->{page} > 1;
    for my $k (keys %over) { defined $over{$k} ? ($p{$k} = $over{$k}) : delete $p{$k} }
    return \%p;
}

sub _matches ($r, $q, $now) {
    # q: a part of the name, or the start of the domain's id (eight characters or more of its uuid)
    return 0 if defined $q->{q} && index($r->{domain}, $q->{q}) < 0 && !(length $q->{q} >= 8 && defined $r->{uuid} && index(lc $r->{uuid}, $q->{q}) == 0);
    return 0 if defined $q->{state} && $r->{state} ne $q->{state};
    if (defined $q->{registrar}) {
        my $reg = $r->{registrar} // '';
        if (lc $q->{registrar} eq 'none') { return 0 if length $reg && !$r->{no_registrar} }
        else { return 0 unless lc $reg eq lc $q->{registrar} }
    }
    if (defined $q->{owner}) {
        if ($q->{owner} eq 'none') { return 0 if defined $r->{account_id} || $r->{base} }
        elsif ($q->{owner} =~ /^\d+$/) { return 0 unless defined $r->{account_id} && $r->{account_id} == $q->{owner} }
        else { return 0 unless defined $r->{owner} && lc $r->{owner} eq $q->{owner} }
    }
    return 0 if defined $q->{level} && $r->{w}{level} ne $q->{level};
    return 0 if defined $q->{expires_within_days} && !(defined $r->{reg_days_left} && $r->{reg_days_left} <= $q->{expires_within_days});
    if (defined $q->{glue}) { my $ok = $r->{glue_ok} ? 1 : 0; return 0 if ($q->{glue} eq 'ok') != $ok }
    return 1;
}

# the sort: the column asked (a row without a value last, whichever way), then the domain; no sort asked: the base
# domain first, then by name (the order the table always had)
sub _key ($r, $k) {
    return $r->{domain} if $k eq 'domain';
    return $r->{base} ? '' : $r->{owner} if $k eq 'owner';       # the realm's own domain first: it is everyone's
    return length($r->{registrar} // '') ? lc $r->{registrar} : undef if $k eq 'registrar';
    return $r->{state} if $k eq 'state';
    return $r->{reg_expires} if $k eq 'expires';
    return $r->{glue_checked_epoch} if $k eq 'checked';
    return undef;
}
sub _sorted ($rows, $q) {
    my $k = $q->{sort};
    return sort { $b->{base} <=> $a->{base} || $a->{domain} cmp $b->{domain} } @$rows unless defined $k;
    my $num = $k eq 'checked';
    my $dir = $q->{desc} ? -1 : 1;
    my @k = map { [ _key($_, $k), $_ ] } @$rows;
    return map { $_->[1] } sort {
        my ($x, $y) = ($a->[0], $b->[0]);
        (!defined $x || !defined $y) ? ((defined $x ? 0 : 1) <=> (defined $y ? 0 : 1) || $a->[1]{domain} cmp $b->[1]{domain})
          : (($num ? $x <=> $y : lc $x cmp lc $y) * $dir || $a->[1]{domain} cmp $b->[1]{domain})
    } @k;
}

sub run ($rows, $q, %o) {
    my $now = $o{now} // time;
    $_->{w} //= Hearth::Domains::Check::words($_, now => $now) for @$rows;
    my @all = _sorted([ grep { _matches($_, $q, $now) } @$rows ], $q);
    my $off = $q->{offset} // 0;
    my @page = defined $q->{limit} ? @all[ grep { $_ < @all } $off .. $off + $q->{limit} - 1 ] : $off ? @all[ grep { $_ < @all } $off .. $#all ] : @all;
    return { rows => \@page, all => \@all, total => scalar @all };
}

# ---- CSV -------------------------------------------------------------------------------------------------------------
sub columns (%o) { return (CSV_COLUMNS_HEAD, (map { "glue_$_" } @{ $o{resolvers} // [ Hearth::Domains::Check::RESOLVERS ] }), CSV_COLUMNS_TAIL) }

# a cell for a spreadsheet: a value that starts with = + - @ (or a tab or carriage return) could be taken for a formula,
# so it gets a ' in front; then RFC 4180 quoting where a comma, a quote or a line break needs it
sub cell ($v) {
    $v = '' unless defined $v;
    $v = "'$v" if $v =~ /^[=+\-@\t\r]/;
    return $v =~ /[",\r\n]/ ? '"' . ($v =~ s/"/""/gr) . '"' : $v;
}
sub _yn ($v) { return defined $v ? ($v ? 'yes' : 'no') : '' }

sub csv_row ($r, %o) {
    my $now = $o{now} // time;
    my $w = $r->{w} //= Hearth::Domains::Check::words($r, now => $now);
    my $g = ref $r->{glue} eq 'HASH' ? $r->{glue}{resolvers} // {} : {};
    my %v = (domain => $r->{domain}, owner => ($r->{base} ? '' : $r->{owner} // ''), registrar => ($r->{no_registrar} ? 'none (TEST)' : $r->{registrar} // ''),
             state => $r->{state}, state_since => (defined $r->{state_epoch} ? POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime $r->{state_epoch}) : ''),
             expires => $r->{reg_expires} // '', days_left => $r->{reg_days_left} // '',
             auto_renew => _yn($r->{reg_auto_renew}), locked => _yn($r->{reg_locked}), whois_privacy => _yn($r->{reg_whois_privacy}),
             level => $w->{level}, headline => $w->{headline}, uuid => $r->{uuid} // '',
             (map { my $x = $g->{$_}; ("glue_$_" => (ref $x eq 'HASH' ? ($x->{ok} ? 'ok' : 'no') : '')) } @{ $o{resolvers} // [ Hearth::Domains::Check::RESOLVERS ] }));
    return join(',', map { cell($v{$_}) } columns(%o)) . "\r\n";
}
sub csv ($rows, %o) { return join(',', map { cell($_) } columns(%o)) . "\r\n" . join('', map { csv_row($_, %o) } @$rows) }

# the resolvers the rows were checked at (the CSV's glue columns, the table's), else the defaults
sub resolvers_of ($rows, $configured = undef) {
    my %s; for my $r (@$rows) { $s{$_} = 1 for keys %{ ref $r->{glue} eq 'HASH' ? $r->{glue}{resolvers} // {} : {} } }
    my @r = sort keys %s;
    return @r ? @r : ref $configured eq 'ARRAY' && @$configured ? @$configured : (Hearth::Domains::Check::RESOLVERS);
}

1;
