package Hearth::Domains::Check;
use v5.36;
use POSIX ();
use Hearth::Util ();
use JSON::PP ();

# The domains checks in plain functions (docs/domains.md), shared by the domains feature's verbs and timer, the API's
# domain-status and the admin page's Check now: what the realm expects of a domain's delegation, the glue as two public
# resolvers see it, the step of the state machine, and every row in words. Nothing here opens a database or a socket of
# its own: the resolver is a code ref (Hearth::DNS::Probe::query by default; a fake in tests).
#
#   expected(nameservers => [...], public_ip => [...], base_domain => $bd)   { nameservers => [fqdn], addresses => { host => [ip] } }
#   glue($domain, $expected, probe => sub ($server, $name, $type), resolvers => [...], now => $epoch)
#       { ok, at, resolvers => { <ip> => { ns => [...], a => { host => [ips] }, ok, error, problems => [...] } }, problems => [...] }
#   next_state($state, $glue_ok)          the state after a glue check: added/glue-pending -> active once both resolvers agree
#   words($row, now => $epoch)            { headline, level => ok|waiting|problem|unknown, lines => [...] } -- the page's, the CLI's, the API's
#   problems($row, now => $epoch)         (\@problems, \@notes) for the doctor
#   item($row, now => $epoch)             the row as the API answers it (JSON booleans, ISO stamps, the words)

use constant RESOLVERS => ('8.8.8.8', '1.1.1.1');
use constant EXPIRY_PROBLEM_DAYS => 14;
use constant EXPIRY_NOTE_DAYS    => 30;
use constant PENDING_NOTE_HOURS  => 24;
use constant STALE_HOURS         => 24;

sub _host ($h) { return lc(($h // '') =~ s/\.$//r) }
sub _set (@l) { my %s; return join ' ', sort grep { length && !$s{$_}++ } @l }

# The realm's side of a delegation, as the dns feature derives it (Hearth::DNS::desired): the NS names (a bare label is
# made whole under base_domain) and, for a nameserver under base_domain, its one address -- the i-th name the i-th public
# address, as its glue at the registrar. A nameserver outside base_domain has no address the realm answers for (none expected).
sub expected (%o) {
    my $bd = lc($o{base_domain} // '');
    my @ns = map { my $n = _host($_); $n =~ /\./ ? $n : "$n.$bd" } grep { defined && length } @{ $o{nameservers} // [] };
    my @ips = grep { defined && length } @{ $o{public_ip} // [] };
    my %a;
    my $i = 0;
    for my $n (@ns) { next unless length $bd && ($n eq $bd || $n =~ /\.\Q$bd\E$/); $a{$n} = @ips ? [ $ips[ $i++ % @ips ] ] : [] }
    return { nameservers => \@ns, addresses => \%a };
}

# The expected set from what a node can see: features.domains.nameservers/public_ip when the operator set them, else the
# dns feature's block here (a dns node), else the facts a dns node wrote (fleet.facts, feature dns: nameservers made whole,
# public_ip) -- the API and login nodes have no dns block -- else ns1.<base_domain> with no address known.
sub expected_for (%o) {
    my $cfg = ref $o{cfg} eq 'HASH' ? $o{cfg} : {};
    my $f = ref $cfg->{features} eq 'HASH' ? $cfg->{features} : {};
    my ($dm, $dns) = map { ref $f->{$_} eq 'HASH' ? $f->{$_} : {} } qw(domains dns);
    my $bd = $cfg->{base_domain};
    my $list = sub ($v) { return ref $v eq 'ARRAY' ? [ @$v ] : defined $v && length $v ? [ $v ] : [] };
    if (@{ $list->($dm->{nameservers}) }) {
        return expected(base_domain => $bd, nameservers => $list->($dm->{nameservers}), public_ip => @{ $list->($dm->{public_ip}) } ? $list->($dm->{public_ip}) : $list->($dns->{public_ip}));
    }
    if (Hearth::Util::bool($dns->{enabled}) && @{ $list->($dns->{public_ip}) }) {
        return expected(base_domain => $bd, nameservers => @{ $list->($dns->{nameservers}) } ? $list->($dns->{nameservers}) : ['ns1'], public_ip => $list->($dns->{public_ip}));
    }
    for my $row (sort { ($b->{at} // 0) <=> ($a->{at} // 0) } grep { ($_->{feature} // '') eq 'dns' } @{ $o{facts} // [] }) {
        my $fx = $row->{facts} // {};
        next unless ref $fx->{nameservers} eq 'ARRAY' && @{ $fx->{nameservers} };
        return expected(base_domain => $bd, nameservers => $fx->{nameservers}, public_ip => $list->($fx->{public_ip}));
    }
    return expected(base_domain => $bd, nameservers => ['ns1'], public_ip => []);
}

# a glue check's result into the row, and the step of the state machine it allows: the new state (or the old one)
sub record_glue ($store, $row, $g, $exp) {
    $store->save_glue($row->{domain}, ok => $g->{ok}, glue => $g, expected => $exp);
    my $to = next_state($row->{state}, $g->{ok}, $row);
    $store->set_state($row->{domain}, $to) if $to ne ($row->{state} // '');
    return $to;
}

sub default_probe () { return sub ($server, $name, $type) { require Hearth::DNS::Probe; return Hearth::DNS::Probe::query($server, $name, $type, 3) } }

# Ask each resolver for the domain's NS set and each nameserver host's A set (the hosts it named, and the expected ones it
# did not name), and compare with the realm's: ok when every resolver names exactly the expected nameservers and every
# expected nameserver's addresses are exactly the expected ones.
sub glue ($domain, $exp, %o) {
    my $probe = $o{probe} // default_probe();
    my @resolvers = @{ $o{resolvers} // [ RESOLVERS ] };
    my $now = $o{now} // time;
    $domain = _host($domain);
    my @want_ns = @{ $exp->{nameservers} // [] };
    my %want_a = %{ $exp->{addresses} // {} };
    my (%by, @all_problems);
    for my $r (@resolvers) {
        my %one = (ns => [], a => {}, ok => 0, error => undef, problems => []);
        my $ans = eval { $probe->($r, $domain, 'NS') };
        if (!$ans) { $one{error} = 'no answer: ' . ($@ =~ s/\s+$//r); }
        elsif (($ans->{rcode} // '') ne 'NOERROR') { $one{error} = ($ans->{rcode} eq 'NXDOMAIN' ? "$r does not know $domain (NXDOMAIN): the registry has no delegation for it" : "$r answered $ans->{rcode}") }
        else {
            my %s;
            $one{ns} = [ sort grep { !$s{$_}++ } map { _host($_->{data}) } grep { ($_->{type} // '') eq 'NS' && _host($_->{name}) eq $domain } @{ $ans->{answers} // [] } ];
            my %seen;
            for my $h (grep { !$seen{$_}++ } @{ $one{ns} }, @want_ns) {
                my $a = eval { $probe->($r, $h, 'A') };
                if (!$a) { $one{a}{$h} = undef; push @{ $one{problems} }, "$r: no answer for the address of $h"; next }
                $one{a}{$h} = [ sort map { $_->{data} } grep { ($_->{type} // '') eq 'A' } @{ $a->{answers} // [] } ];
            }
        }
        if (defined $one{error}) { push @{ $one{problems} }, $one{error} }
        else {
            push @{ $one{problems} }, (@{ $one{ns} } ? "$r sees the nameservers " . join(', ', @{ $one{ns} }) : "$r sees no nameservers for it") . ' (the realm\'s are ' . join(', ', @want_ns) . ')'
                if _set(@{ $one{ns} }) ne _set(@want_ns);
            for my $h (sort keys %want_a) {
                my $got = $one{a}{$h} or next;
                next if !@{ $want_a{$h} };
                push @{ $one{problems} }, "$r sees $h at " . (@$got ? join(', ', @$got) : 'no address') . ' (the realm answers at ' . join(', ', @{ $want_a{$h} }) . ')'
                    if _set(@$got) ne _set(@{ $want_a{$h} });
            }
        }
        $one{ok} = @{ $one{problems} } ? 0 : 1;
        $one{at} = $now;
        $by{$r} = \%one;
        push @all_problems, @{ $one{problems} };
    }
    return { ok => ((@resolvers && !@all_problems) ? 1 : 0), at => $now, resolvers => \%by, problems => \@all_problems };
}

# the state machine of a domain's arrival: a glue check moves added/glue-pending on (active once both resolvers agree). A
# row added through the domains API waits in `added` for its registrar write (pending: the node that holds the account
# moves it to glue-pending when it has written); a domain whose DNS was handed back to the registrar (delegate
# registrar) is not moved by what the resolvers say. Add, assign and remove are Hearth::Domains::Manage's.
sub next_state ($state, $glue_ok, $row = {}) {
    return $state if !defined $state || $state eq 'active' || $state eq 'removing' || $state eq 'removed';
    return $state if ($row->{delegate} // 'suite') eq 'registrar';
    return $state if $state eq 'added' && ref $row->{pending} eq 'HASH' && !$glue_ok;
    return $glue_ok ? 'active' : 'glue-pending';
}

# an ISO stamp (the pending write's `at`) as epoch seconds, or undef
sub _epoch ($iso) {
    return undef unless defined $iso && $iso =~ /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)/;
    require Time::Local;
    return eval { Time::Local::timegm($6, $5, $4, $3, $2 - 1, $1) };
}
sub _ago ($t, $now) {
    return 'never' unless defined $t && length $t;
    my $s = $now - $t;
    return 'just now' if $s < 60;
    return int($s / 60) . ' min ago' if $s < 3600;
    return int($s / 3600) . ' h ago' if $s < 86400 * 2;
    return int($s / 86400) . ' days ago';
}
sub ago ($t, $now = time) { return _ago($t, $now) }

# The doctor's lines for one row: problems for what is wrong now on a domain the realm serves, notes for what will be
# (an expiry within a month) or waits (a delegation pending for over a day, a check that has not run for a day).
sub problems ($r, %o) {
    my $now = $o{now} // time;
    my (@p, @n);
    my $d = $r->{domain};
    my $pend = ref $r->{pending} eq 'HASH' ? $r->{pending} : undef;
    push @p, "$d: the registrar write was refused -- $pend->{error}" if $pend && $pend->{stopped} && defined $pend->{error};
    if (($r->{state} // '') eq 'removing') {
        my $since = $r->{state_epoch};
        push @n, "$d: being removed since " . _ago($since, $now) . '; the registrar still sends the world to the realm\'s nameservers' if defined $since && $now - $since > PENDING_NOTE_HOURS * 3600;
        return (\@p, \@n);
    }
    if (($r->{state} // '') eq 'removed') {
        my @named = @{ $o{config_named}{$d} // [] };
        push @n, "$d: removed, its time to be restored ran out " . _ago($r->{keep_epoch}, $now) . '; the row stays while ' . join(', ', @named) . ' still name' . (@named == 1 ? 's' : '') . " it in the config (take it out there: features.mail.domains / features.dns.zones)" if @named && defined $r->{keep_epoch} && $r->{keep_epoch} <= $now;
        return (\@p, \@n);
    }
    push @n, "$d: its DNS is handed back to the registrar (the realm still serves its zone and its mail)" if ($r->{delegate} // 'suite') eq 'registrar' && !$pend;
    push @n, "$d: waiting for the registrar write since " . _ago(_epoch($pend->{at}), $now) . ($pend->{waiting} ? " -- $pend->{waiting}" : '') if $pend && !$pend->{stopped} && defined _epoch($pend->{at}) && $now - _epoch($pend->{at}) > 3600;
    if (($r->{state} // '') eq 'active' && ($r->{delegate} // 'suite') eq 'suite' && defined $r->{glue_ok} && !$r->{glue_ok}) {
        my @why = map { @{ $_->{problems} // [] } } values %{ ref $r->{glue} eq 'HASH' && ref $r->{glue}{resolvers} eq 'HASH' ? $r->{glue}{resolvers} : {} };
        push @p, "$d: the delegation is not the realm's" . (@why ? ' -- ' . $why[0] : '');
    }
    if (defined $r->{reg_ok} && !$r->{reg_ok}) { push @p, "$d: not in good standing at the registrar" . (defined $r->{reg_error} && length $r->{reg_error} ? " -- $r->{reg_error}" : '') }
    if (defined $r->{reg_days_left}) {
        if ($r->{reg_days_left} >= 0 && $r->{reg_days_left} <= EXPIRY_PROBLEM_DAYS) { push @p, "$d: the registration expires in $r->{reg_days_left} day" . ($r->{reg_days_left} == 1 ? '' : 's') . " ($r->{reg_expires})" . ($r->{reg_auto_renew} ? ', auto-renew is on' : ', auto-renew is off') }
        elsif ($r->{reg_days_left} > EXPIRY_PROBLEM_DAYS && $r->{reg_days_left} <= EXPIRY_NOTE_DAYS) { push @n, "$d: the registration expires in $r->{reg_days_left} days ($r->{reg_expires})" . ($r->{reg_auto_renew} ? ', auto-renew is on' : ', auto-renew is off') }
    }
    push @n, "$d: the registrar could not be asked -- $r->{reg_error}" if !defined $r->{reg_ok} && defined $r->{reg_error} && length $r->{reg_error};
    if (($r->{state} // '') eq 'glue-pending' && defined $r->{state_epoch} && $now - $r->{state_epoch} > PENDING_NOTE_HOURS * 3600) { push @n, "$d: waiting for the delegation since " . _ago($r->{state_epoch}, $now) }
    push @n, "$d: the glue was last checked " . _ago($r->{glue_checked_epoch}, $now) if defined $r->{glue_checked_epoch} && $now - $r->{glue_checked_epoch} > STALE_HOURS * 3600;
    return (\@p, \@n);
}

# One domain in words for a person: the headline the table shows, a level for its colour, and the lines of the detail.
sub words ($r, %o) {
    my $now = $o{now} // time;
    my @l;
    my $d = $r->{domain};
    my $state = $r->{state} // 'added';
    push @l, ($r->{base} ? "$d is the realm's own domain" : "$d belongs to " . (defined $r->{owner} ? $r->{owner} : 'no user')) . '.';
    push @l, $r->{no_registrar} ? 'TEST: it was added with no registrar (--registrar none): no registrar account of the realm holds it, and Hearth never asks a registrar about it.'
           : length($r->{registrar} // '') ? "It is registered through the registrar account \"$r->{registrar}\"." : 'No registrar account is recorded for it: its registration is not checked.';
    my $pend = ref $r->{pending} eq 'HASH' ? $r->{pending} : undef;
    my $rm = ref $r->{removal} eq 'HASH' ? $r->{removal} : {};
    my $byhand = $r->{no_registrar} || !length($r->{registrar} // '');
    my %sw = ('added' => ($pend && $byhand ? 'It was added; once the realm\'s nameservers answer for it, it waits for its nameservers to be set at the registrar by hand (no registrar is asked).'
                         : $pend ? 'It was added; the registrar is asked to point it at the realm once the realm\'s nameservers answer for it.' : 'It was just added; nothing has been checked yet.'),
              'glue-pending' => 'It is waiting for the public resolvers to see the realm\'s nameservers (checked every 5 minutes).',
              'active' => 'It is live' . (defined $r->{active_epoch} ? ' since ' . POSIX::strftime('%Y-%m-%d', gmtime $r->{active_epoch}) : '') . '.',
              'removing' => 'It is being removed' . (defined $rm->{by} ? " (by $rm->{by})" : '') . ': mail to it is refused, and '
                          . ($rm->{force} ? 'its zone is dropped at the next check (forced).' : 'its zone is dropped once the public resolvers no longer send it to the realm\'s nameservers.')
                          . restore_words($r, $now),
              'removed' => 'It was removed' . (defined $rm->{by} ? " by $rm->{by}" : '') . (defined $rm->{at} ? " on " . substr($rm->{at}, 0, 10) : '') . ': the realm serves no zone and takes no mail for it (a message to it is refused: "' . $d . ' was removed from this realm"), even where a node\'s config still names it.'
                          . restore_words($r, $now));
    push @l, $sw{$state} // "Its state is $state.";
    push @l, 'Its DNS is handed back to the registrar\'s own nameservers: the realm still serves its zone and its mail, but the world asks the registrar.' if ($r->{delegate} // 'suite') eq 'registrar';
    if ($pend && !$byhand) {
        my $what = ($pend->{to} // 'suite') eq 'suite' ? 'to name the realm\'s nameservers' : 'to use its own DNS again';
        push @l, $pend->{stopped} ? "The registrar write ($what) was refused: " . ($pend->{error} // 'no reason given') . '. Set glue again to retry.'
                                  : "The registrar is to be asked $what" . (defined $pend->{request_id} ? " (request $pend->{request_id})" : '') . ($pend->{waiting} ? "; $pend->{waiting}." : ', by the node that holds the registrar account, within a minute.');
    }
    # the glue
    my $g = ref $r->{glue} eq 'HASH' ? $r->{glue} : undef;
    if (!defined $r->{glue_checked_epoch}) { push @l, 'The nameservers have not been checked yet.' }
    else {
        my $ns = join(', ', @{ ref $r->{expected} eq 'HASH' ? $r->{expected}{nameservers} // [] : [] });
        push @l, $r->{glue_ok} ? 'Both public resolvers (' . join(' and ', sort keys %{ $g ? $g->{resolvers} // {} : {} }) . ") send it to the realm's nameservers" . (length $ns ? " ($ns)" : '') . ', checked ' . _ago($r->{glue_checked_epoch}, $now) . '.'
                               : 'The public resolvers do not agree with the realm yet, checked ' . _ago($r->{glue_checked_epoch}, $now) . ':';
        if (!$r->{glue_ok} && $g) { push @l, map { "  $_" } map { @{ $g->{resolvers}{$_}{problems} // [] } } sort keys %{ $g->{resolvers} // {} } }
    }
    # the registrar
    if (length($r->{registrar} // '')) {
        if (!defined $r->{reg_checked_epoch}) { push @l, 'The registrar has not been asked yet (at most once an hour).' }
        elsif (!defined $r->{reg_ok} && defined $r->{reg_error}) { push @l, 'The registrar could not be asked (' . _ago($r->{reg_checked_epoch}, $now) . "): $r->{reg_error}" }
        else {
            push @l, ($r->{reg_ok} ? 'The registrar says it is in good standing' . (defined $r->{reg_status} ? " (status $r->{reg_status})" : '')
                                   : 'The registrar says it is NOT in good standing' . (defined $r->{reg_error} ? " -- $r->{reg_error}" : defined $r->{reg_status} ? " (status $r->{reg_status})" : ''))
                   . ', asked ' . _ago($r->{reg_checked_epoch}, $now) . '.';
            push @l, 'The registration ' . (!defined $r->{reg_days_left} ? 'has no expiry date on record' : $r->{reg_days_left} < 0 ? "expired on $r->{reg_expires}" : "runs until $r->{reg_expires} ($r->{reg_days_left} day" . ($r->{reg_days_left} == 1 ? '' : 's') . ' left)')
                   . (defined $r->{reg_auto_renew} ? '; auto-renew is ' . ($r->{reg_auto_renew} ? 'on' : 'off') : '') . '.';
            my @x;
            push @x, 'transfer lock ' . ($r->{reg_locked} ? 'on' : 'off') if defined $r->{reg_locked};
            push @x, 'WHOIS privacy ' . ($r->{reg_whois_privacy} ? 'on' : 'off') if defined $r->{reg_whois_privacy};
            push @l, ucfirst(join(', ', @x)) . '.' if @x;
            push @l, 'The registrar lists its nameservers as ' . join(', ', @{ $r->{reg_nameservers} }) . '.' if @{ $r->{reg_nameservers} // [] };
            push @l, 'The registrar lists no nameservers of its own choosing (its own DNS).' if defined $r->{reg_ok} && !@{ $r->{reg_nameservers} // [] };
        }
    }
    my ($p, $n) = problems($r, now => $now);
    my $level = @$p ? 'problem' : ($state eq 'active' && ($r->{glue_ok} || ($r->{delegate} // 'suite') eq 'registrar')) ? (@$n ? 'note' : 'ok') : ($state eq 'added' || $state eq 'glue-pending' || $state eq 'removing') ? 'waiting' : $state eq 'removed' ? 'removed' : 'unknown';
    $level = 'unknown' if $state eq 'active' && !defined $r->{glue_ok} && ($r->{delegate} // 'suite') eq 'suite';
    my %head = (problem => (@$p ? $p->[0] =~ s/^\S+: //r : 'a problem'), ok => 'ok', note => ($n->[0] // '') =~ s/^\S+: //r,
                waiting => ($state eq 'removing' ? 'being removed' : $state eq 'added' ? ($pend ? ($byhand ? 'added, waiting for the realm\'s nameservers to answer' : 'added, waiting for the registrar') : 'added, not checked yet') : 'waiting for the delegation'), unknown => 'not checked yet',
                removed => 'removed' . (defined $r->{keep_epoch} && $r->{keep_epoch} > $now ? ', can be restored until ' . POSIX::strftime('%Y-%m-%d', gmtime $r->{keep_epoch}) : ''));
    return { headline => $head{$level}, level => $level, lines => \@l, problems => $p, notes => $n, badge => badge($r) };
}
# TEST for a domain added with no registrar (identity 023's no_registrar): shown beside it in the lists and on its status
sub badge ($r) { return $r->{no_registrar} ? 'TEST (no registrar)' : undef }
# how long a removal can be undone, in a sentence (empty when the row carries no time: a removal before identity 023)
sub restore_words ($r, $now = time) {
    return '' unless defined $r->{keep_epoch};
    return $r->{keep_epoch} > $now ? ' It can be restored (hearth domains restore, or Restore on the admin page) until ' . POSIX::strftime('%Y-%m-%d %H:%M UTC', gmtime $r->{keep_epoch}) . '; then the row goes.'
                                   : ' Its time to be restored is over: the checker purges the row once no node\'s config names the domain.';
}

# One row as the API, `hearth domains --json` and the page's JSON give it: the row's fields grouped (glue, registration)
# with JSON booleans and ISO stamps, and its words (level, headline, the lines).
sub item ($r, %o) {
    my $w = words($r, %o);
    my $tf = sub ($v) { defined $v ? ($v ? JSON::PP::true : JSON::PP::false) : undef };
    my $iso = sub ($t) { defined $t ? POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime $t) : undef };
    my $g = ref $r->{glue} eq 'HASH' ? $r->{glue} : {};
    my %res = map { my $x = $g->{resolvers}{$_}; ($_ => { ok => $tf->($x->{ok}), nameservers => $x->{ns} // [], addresses => $x->{a} // {}, error => $x->{error}, problems => $x->{problems} // [], checked_at => $iso->($x->{at}) }) } sort keys %{ $g->{resolvers} // {} };
    return {
        domain => $r->{domain}, base => $tf->($r->{base}), owner => $r->{owner}, account_id => (defined $r->{account_id} ? $r->{account_id} + 0 : undef),
        registrar => (length($r->{registrar} // '') ? $r->{registrar} : undef), state => $r->{state}, state_since => $iso->($r->{state_epoch}), active_since => $iso->($r->{active_epoch}),
        added_by => $r->{added_by}, notes => $r->{notes},
        glue => { ok => $tf->($r->{glue_ok}), checked_at => $iso->($r->{glue_checked_epoch}), resolvers => \%res, expected => $r->{expected} },
        registration => { ok => $tf->($r->{reg_ok}), checked_at => $iso->($r->{reg_checked_epoch}), status => $r->{reg_status}, expires => $r->{reg_expires}, days_left => $r->{reg_days_left},
                          locked => $tf->($r->{reg_locked}), auto_renew => $tf->($r->{reg_auto_renew}), whois_privacy => $tf->($r->{reg_whois_privacy}), nameservers => $r->{reg_nameservers} // [], error => $r->{reg_error} },
        level => $w->{level}, headline => $w->{headline}, words => $w->{lines}, problems => $w->{problems}, warnings => $w->{notes},
        # identity 022: what the realm does for it, where its DNS should be, the registrar write that waits, a removal under way
        serves => $r->{serves} // [], delegate => $r->{delegate} // 'suite',
        pending => (ref $r->{pending} eq 'HASH' ? { action => $r->{pending}{action}, to => $r->{pending}{to}, asked_by => $r->{pending}{by}, asked_at => $r->{pending}{at}, request_id => (defined $r->{pending}{request_id} ? $r->{pending}{request_id} + 0 : undef),
                                                    waiting => $r->{pending}{waiting}, error => $r->{pending}{error}, stopped => $tf->($r->{pending}{stopped} ? 1 : 0) } : undef),
        removal => (ref $r->{removal} eq 'HASH' ? { by => $r->{removal}{by}, at => $r->{removal}{at}, force => $tf->($r->{removal}{force} ? 1 : 0), restore_registrar_dns => $tf->($r->{removal}{restore_registrar_dns} ? 1 : 0), aliases => $r->{removal}{aliases} // [],
                                                    state_before => $r->{removal}{prev_state}, restore_until => $iso->($r->{keep_epoch}), registration_expired => $tf->($r->{removal}{registration_expired} ? 1 : 0) } : undef),
        # identity 023: a domain added with no registrar (a test domain): TEST beside it
        no_registrar => $tf->($r->{no_registrar} ? 1 : 0), badge => badge($r), restore_until => $iso->($r->{keep_epoch}),
        # identity 025: the domain's id -- a change that cannot be taken back (set-glue, remove) carries it beside the name
        uuid => $r->{uuid},
    };
}

1;
