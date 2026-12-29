package Hearth::Identity::Credit;
use v5.36;
use POSIX ();

# The social credit score (docs/invites.md, "The score"), as arithmetic over an account's event log: nothing here
# touches a database. The log is identity.scs_events (Hearth::Identity::Standing reads and writes it); the constants are
# identity.scs_rules, with the defaults below for any name the table lacks. The score is never stored: it is this
# replay at a moment, so tuning a constant is a replay too.
#
#   rules(\%from_table)                    the constants: the table's values over the defaults
#   day_points($streak, $r)                a good day's points: min(streak, streak_cap) x day_step
#   penalty_base($action, $depth, $r)      limit|ban of someone $depth levels down (1 = someone you invited): the penalty
#                                          halves per level, never below the action's floor
#   recent_loss(\@events, $now, $r)        the points the tree took from this account in the last loss_cap_days
#   capped($base, $recent, $r)             what a new penalty may take, under loss_cap
#   value($event, $now, $r, \%undone)      what one row counts at $now: a good day its streak's points under today's constants,
#                                          an adjustment its points, a penalty its
#                                          points fading to nothing over heal_days (0 once undone), a restore nothing (it
#                                          only shows the points given back)
#   score(\@events, $now, $r)              the sum
#   changes(\@events, $now, $r)            the rows newest first, each with `now` (what it counts today) and `words`
#
# An event is a hash: { event_id, kind => good-day|penalty|restore|adjust, at (unix seconds), points, streak, depth,
# cause (limit|ban), undoes (the event_id of the penalty a restore gives back) }.

use constant DAY => 86400;

my %DEFAULT = (
    day_step => 0.25, streak_cap => 20,
    limit_penalty => 100, limit_floor => 10, ban_penalty => 500, ban_floor => 30,
    loss_cap => 300, loss_cap_days => 90, heal_days => 180,
    review_score => -100, review_days => 30, reinstate_grace_days => 30,
    limited_daily_sends => 20, invite_block_days => 14,
);
sub defaults () { return { %DEFAULT } }
sub rules ($table = {}) {
    my %r = %DEFAULT;
    for my $k (keys %{ $table // {} }) { my $v = $table->{$k}; $r{$k} = $v + 0 if defined $v && $v =~ /^-?\d+(?:\.\d+)?$/ }
    return \%r;
}

sub round2 ($x) { return 0 + sprintf('%.2f', $x + ($x < 0 ? -1e-9 : 1e-9)) }

sub day_points ($streak, $r = rules()) {
    my $n = $streak < 1 ? 1 : $streak;
    $n = $r->{streak_cap} if $n > $r->{streak_cap};
    return $n * $r->{day_step};
}

sub penalty_base ($action, $depth, $r = rules()) {
    my $k = $action eq 'ban' ? 'ban' : 'limit';
    my $d = $depth < 1 ? 1 : $depth;
    my $v = $r->{"${k}_penalty"} / 2 ** ($d - 1);
    return $v < $r->{"${k}_floor"} ? $r->{"${k}_floor"} + 0 : $v;
}

sub _undone ($events) { my %u; $u{ $_->{undoes} } = $_->{at} for grep { $_->{kind} eq 'restore' && defined $_->{undoes} } @$events; return \%u }

sub recent_loss ($events, $now, $r = rules()) {
    my $u = _undone($events);
    my $from = $now - $r->{loss_cap_days} * DAY;
    my $sum = 0;
    for my $e (@$events) {
        next unless $e->{kind} eq 'penalty' && $e->{at} > $from && $e->{at} <= $now;
        next if defined $e->{event_id} && defined $u->{ $e->{event_id} } && $u->{ $e->{event_id} } <= $now;
        $sum += -$e->{points};
    }
    return $sum;
}

sub capped ($base, $recent, $r = rules()) {
    my $room = $r->{loss_cap} - $recent;
    $room = 0 if $room < 0;
    return $base < $room ? $base : $room;
}

sub value ($e, $now, $r = rules(), $undone = undef) {
    return 0 if $e->{at} > $now;
    my $k = $e->{kind};
    return defined $e->{streak} ? day_points($e->{streak}, $r) : $e->{points} + 0 if $k eq 'good-day';     # replayed from the streak: a new day_step counts at once
    return $e->{points} + 0 if $k eq 'adjust';
    return 0 unless $k eq 'penalty';
    if ($undone && defined $e->{event_id} && defined(my $at = $undone->{ $e->{event_id} })) { return 0 if $at <= $now }
    my $age = ($now - $e->{at}) / DAY;
    my $left = $r->{heal_days} > 0 ? 1 - $age / $r->{heal_days} : 1;
    $left = 0 if $left < 0;
    return $e->{points} * $left;
}

sub score ($events, $now, $r = rules()) {
    my $u = _undone($events);
    my $s = 0;
    $s += value($_, $now, $r, $u) for @$events;
    return round2($s);
}

# the rows for the account page: newest first, each with what it counts now and a sentence that names nobody
sub changes ($events, $now, $r = rules()) {
    my $u = _undone($events);
    my @out;
    for my $e (sort { $b->{at} <=> $a->{at} || ($b->{event_id} // 0) <=> ($a->{event_id} // 0) } @$events) {
        next if $e->{at} > $now;
        push @out, { %$e, now => round2(value($e, $now, $r, $u)), undone => (defined $e->{event_id} && defined $u->{ $e->{event_id} } ? 1 : 0), words => words($e) };
    }
    return \@out;
}

# a change in words, privacy-safe: someone you invited, or someone further down your invite tree -- never a name
sub who_words ($depth) { return ($depth // 1) <= 1 ? 'someone you invited' : 'someone in your invite tree' }
sub words ($e) {
    my $k = $e->{kind};
    return 'a day in good standing' . (defined $e->{streak} ? " (day $e->{streak} in a row)" : '') if $k eq 'good-day';
    if ($k eq 'penalty') {
        my $w = ucfirst(who_words($e->{depth})) . ' was ' . (($e->{cause} // '') eq 'ban' ? 'banned' : 'limited') . ' for abuse';
        $w .= ' (nothing taken: the most you can lose in ' . ($e->{cap_days} // 90) . ' days was reached)' if ($e->{points} // 0) == 0;
        return $w;
    }
    return 'Points given back: ' . who_words($e->{depth}) . ' was reinstated' if $k eq 'restore';
    return 'An administrator adjusted the score' . (length($e->{note} // '') ? ": $e->{note}" : '') if $k eq 'adjust';
    return $k;
}

# the bands the account page shows: what a score unlocks, from the perks table (min_score, extra_invites, storage_gb,
# arrears) and the base quota; below 0 is the limited band
sub bands ($perks, $quota, $r = rules()) {
    my $n = ($r->{limited_daily_sends} // 0) + 0;
    my $out = $r->{sends_unlimited} ? q{mail out as usual (an administrator lifted the cap)} : $n > 0 ? "at most $n recipient" . ($n == 1 ? q{} : q{s}) . q{ a day out} : q{no mail out};
    my @b = ({ from => undef, to => 0, words => "Below 0: the account is limited -- mail in as usual, $out, shared links paused, no invites." });
    my @p = sort { $a->{min_score} <=> $b->{min_score} } @{ $perks // [] };
    for my $i (0 .. $#p) {
        my $p = $p[$i];
        my @w = ($quota + ($p->{extra_invites} // 0)) . ' invites';
        push @w, "$p->{storage_gb} GB more storage (not yet)" if $p->{storage_gb};
        push @w, 'billing at the end of the month (when paid plans come)' if $p->{arrears};
        push @b, { from => $p->{min_score} + 0, to => (defined $p[$i + 1] ? $p[$i + 1]{min_score} + 0 : undef), words => join(', ', @w) . (length($p->{about} // '') ? " -- $p->{about}" : '') };
    }
    return \@b;
}
# the extra invites the score earns (the highest band at or under it)
sub extra_invites ($perks, $score) {
    my $x = 0;
    for my $p (sort { $a->{min_score} <=> $b->{min_score} } @{ $perks // [] }) { $x = $p->{extra_invites} // 0 if $score >= $p->{min_score} }
    return $x + 0;
}

1;
