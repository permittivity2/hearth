# The social credit score and the account's standing (docs/invites.md): the arithmetic replayed from event logs (the
# plan's examples as fixtures), then -- on a throwaway PostgreSQL, skipped where none can be made -- Limit, Ban and
# Reinstate through an invite tree (the penalties per depth, the ban after a limit, the 90-day cap, the points given
# back, the limit below 0 and its undoing), the mails and what they never say, the daily job (good days, catching up,
# once per day across nodes, the review), the words to whathappened, and the mail side: the Postfix maps as the mail
# role runs them (a banned account takes no mail, whathappened reaches the administrators, send_check counts a limited
# sender), the submission's restrictions.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use Hearth::Util qw(slurp spew_atomic);
use Hearth::Identity::Credit;

my $C = 'Hearth::Identity::Credit';
my $DAY = 86400;
my $r = Hearth::Identity::Credit::rules();

# ---- the arithmetic -------------------------------------------------------------------------------------------------
is Hearth::Identity::Credit::day_points(1, $r), 0.25, 'day 1 of a streak: 0.25';
is Hearth::Identity::Credit::day_points(2, $r), 0.5, 'day 2: 0.5';
is Hearth::Identity::Credit::day_points(20, $r), 5, 'day 20: 5 (the most a day)';
is Hearth::Identity::Credit::day_points(45, $r), 5, 'day 45: still 5';
my $days = sub ($n, $from = 0) { return [ map { { event_id => $_, kind => 'good-day', at => $from + $_ * $DAY, points => Hearth::Identity::Credit::day_points($_, $r), streak => $_ } } 1 .. $n ] };
my $t0 = 1_800_000_000;
is Hearth::Identity::Credit::score($days->(20, $t0), $t0 + 21 * $DAY, $r), 52.5, 'twenty good days in a row: 52.5 points (the plan\'s example)';
is Hearth::Identity::Credit::score($days->(29, $t0), $t0 + 30 * $DAY, $r), 97.5, 'day 29: 97.5';
is Hearth::Identity::Credit::score($days->(30, $t0), $t0 + 31 * $DAY, $r), 102.5, 'day 30: past 100 (about a month to good credit)';
is_deeply [ map { Hearth::Identity::Credit::penalty_base('limit', $_, $r) } 1 .. 6 ], [ 100, 50, 25, 12.5, 10, 10 ], 'a limit costs 100, 50, 25, 12.5 down the tree, never under 10';
is_deeply [ map { Hearth::Identity::Credit::penalty_base('ban', $_, $r) } 1 .. 6 ], [ 500, 250, 125, 62.5, 31.25, 30 ], 'a ban costs 500 halved per level, never under 30';
is Hearth::Identity::Credit::capped(100, 0, $r), 100, 'nothing lost lately: the whole penalty';
is Hearth::Identity::Credit::capped(100, 250, $r), 50, '250 lost in 90 days: only 50 more may go';
is Hearth::Identity::Credit::capped(100, 300, $r), 0, 'the cap reached: nothing';
# healing
my $pen = { event_id => 99, kind => 'penalty', at => $t0, points => -100, depth => 1, cause => 'limit' };
is Hearth::Identity::Credit::value($pen, $t0, $r), -100, 'a penalty counts whole on its day';
is Hearth::Identity::Credit::value($pen, $t0 + 90 * $DAY, $r), -50, 'half after 90 days';
is Hearth::Identity::Credit::value($pen, $t0 + 180 * $DAY, $r), 0, 'nothing after 180';
is Hearth::Identity::Credit::value($pen, $t0 + 400 * $DAY, $r), 0, 'and never turns into points';
my $restore = { event_id => 100, kind => 'restore', at => $t0 + 10 * $DAY, points => 94.44, undoes => 99 };
is Hearth::Identity::Credit::score([ $pen, $restore ], $t0 + 5 * $DAY, $r), Hearth::Identity::Credit::round2(-100 * (1 - 5 / 180)), 'before the reinstatement the penalty counts (fading)';
is Hearth::Identity::Credit::score([ $pen, $restore ], $t0 + 11 * $DAY, $r), 0, 'after it, nothing: the points are back';
is Hearth::Identity::Credit::recent_loss([ $pen ], $t0 + DAY(), $r), 100, 'the loss counts toward the 90-day cap';
is Hearth::Identity::Credit::recent_loss([ $pen, $restore ], $t0 + 11 * $DAY, $r), 0, '...but not once given back';
is Hearth::Identity::Credit::recent_loss([ $pen ], $t0 + 91 * $DAY, $r), 0, '...nor after 90 days';
# the plan's newcomer: a month of good days, then the child is limited -- not ruined
my @month = @{ $days->(30, $t0) };
my $child = { event_id => 200, kind => 'penalty', at => $t0 + 30.5 * $DAY, points => -100, depth => 1, cause => 'limit' };
is Hearth::Identity::Credit::score([ @month, $child ], $t0 + 30.5 * $DAY, $r), 2.5, 'a month in, a limited child: 102.5 - 100 = 2.5, still above 0';
my $grand = { event_id => 201, kind => 'penalty', at => $t0 + 30.6 * $DAY, points => -50, depth => 2, cause => 'limit' };
ok Hearth::Identity::Credit::score([ @month, $child, $grand ], $t0 + 30.6 * $DAY, $r) < 0, 'and a limited grandchild on top takes it below 0';
# a constant tuned in the table: the same log replays to another score
is Hearth::Identity::Credit::score($days->(20, $t0), $t0 + 21 * $DAY, Hearth::Identity::Credit::rules({ day_step => 0.5 })), 105, 'day_step 0.5 in the table: the same twenty days are worth 105';
is Hearth::Identity::Credit::rules({ loss_cap => '250', bogus => 'x', heal_days => 'many' })->{loss_cap}, 250, 'a number from the table wins; words are ignored';
# the words: nobody named
like Hearth::Identity::Credit::words({ kind => 'penalty', depth => 1, cause => 'limit', points => -100 }), qr/^Someone you invited was limited for abuse$/, 'depth 1: someone you invited';
like Hearth::Identity::Credit::words({ kind => 'penalty', depth => 3, cause => 'ban', points => -125 }), qr/^Someone in your invite tree was banned for abuse$/, 'deeper: someone in your invite tree';
like Hearth::Identity::Credit::words({ kind => 'penalty', depth => 1, cause => 'limit', points => 0 }), qr/nothing taken/, 'a capped penalty says so';
# the bands and the invites a score earns
my $perks = [ { min_score => 0, extra_invites => 0 }, { min_score => 100, extra_invites => 2, arrears => 1 }, { min_score => 250, extra_invites => 5 } ];
is Hearth::Identity::Credit::extra_invites($perks, 99), 0, 'under 100: no extra invites';
is Hearth::Identity::Credit::extra_invites($perks, 100), 2, '100: two more';
is Hearth::Identity::Credit::extra_invites($perks, 400), 5, '250 and up: five more';
my $b = Hearth::Identity::Credit::bands($perks, 5, $r);
like $b->[0]{words}, qr/^Below 0: the account is limited.*at most 20 recipients a day/, 'the band below 0 says what limited means';
is $b->[2]{words}, '7 invites, billing at the end of the month (when paid plans come)', 'a band says what it unlocks';
sub DAY () { 86400 }

# ---- in the database: a tree, limits, bans, reinstatements, the daily job ---------------------------------------------
SKIP: {
    require Pg; no warnings 'once';
    my $pg = Pg::start() or skip $Pg::why, 1;
    my $dbh = $pg->{dbh};
    require Hearth::Identity::Store; require Hearth::Identity::Standing;
    my $store = Hearth::Identity::Store->new(dbh => $dbh);
    my @mails;
    { package FakeMailer2; sub new ($c, $l) { bless { l => $l }, $c } sub send ($self, %m) { push @{ $self->{l} }, { %m }; return 1 } }
    my $cfg = { base_domain => 'example.com', features => { mail => { domains => [] } } };
    my $st = Hearth::Identity::Standing->new(dbh => $dbh, cfg => $cfg, mailer => FakeMailer2->new(\@mails));
    my $mk = sub ($name, $parent = undef, %o) {
        my $id = $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => undef, roles => [ 'user', ($o{admin} ? 'admin' : ()) ]);
        $dbh->do("UPDATE identity.accounts SET invited_by = ?, recovery_email = ?, created_at = now() - interval '40 days' WHERE account_id = ?", undef, $parent, "$name\@outside.example.org", $id);
        return $id;
    };
    my $root = $mk->('root'); my $a = $mk->('a', $root); my $b = $mk->('b', $a); my $c = $mk->('c', $b); my $boss = $mk->('boss', undef, admin => 1);
    my $mail_to = sub ($to) { return [ grep { $_->{to} eq $to } @mails ] };
    my $by = { account_id => $boss, email => 'boss@example.com' };
    is $st->score_of($root), 0, 'a score starts at 0';
    # Limit c: b (depth 1) -100, a (2) -50, root (3) -25
    my $out = $st->set_standing($c, 'limited', reason => 'Sent mail to people who never asked for it.', by => $by);
    is_deeply [ map { [ $_->{account_id}, $_->{depth}, $_->{points} ] } @{ $out->{penalties} } ], [ [ $b, 1, -100 ], [ $a, 2, -50 ], [ $root, 3, -25 ] ], 'limiting c costs b 100, a 50, root 25';
    is $st->account($c)->{standing}, 'limited', 'c is limited'; is $st->account($c)->{standing_reason}, 'Sent mail to people who never asked for it.', 'with the reason';
    is $st->account($b)->{standing}, 'limited', 'b fell below 0: limited by its score';
    is $st->account($a)->{standing}, 'limited', 'a too (it had no good days yet)';
    my ($bnote) = grep { $_->{subject} =~ /went down/ } @{ $mail_to->('b@example.com') };
    like $bnote->{body}, qr/^Hello,\n\nSomeone you invited was limited for abuse, so your score went down by 100 \(from 0 to -100\)\./, 'b hears it: someone you invited';
    like $bnote->{body}, qr/come back by themselves over 180 days, and all at once if an administrator reinstates that account/, 'healing and the reinstatement said';
    like $bnote->{body}, qr/If your score goes below 0 your account becomes limited: mail still comes in, but at most 20 recipients a day go out/, 'and what happens below 0';
    my ($rootnote) = grep { $_->{subject} =~ /went down/ } @{ $mail_to->('root@example.com') };
    like $rootnote->{body}, qr/^Hello,\n\nSomeone in your invite tree was limited for abuse, so your score went down by 25/, 'root hears it: someone in your invite tree';
    for my $m (grep { $_->{to} ne 'c@example.com' } @mails) { unlike $m->{body}, qr/\bc\@example\.com|c\@outside/, "the mail to $m->{to} ($m->{subject}) names nobody below" }
    my ($cnote) = @{ $mail_to->('c@example.com') };
    like $cnote->{subject}, qr/is limited$/, 'c is told'; like $cnote->{body}, qr/Why: Sent mail to people who never asked for it\./, 'why';
    like $cnote->{body}, qr/write to whathappened\@example\.com/, 'and where to write';
    my ($bauto) = grep { $_->{subject} =~ /is limited/ } @{ $mail_to->('b@example.com') };
    like $bauto->{body}, qr/Your score is below 0/, 'b is told its own account is limited by the score';
    is $st->counts($c)->{limited}, 1, 'the history counts the limit';
    # Ban c after the limit: the ban's 500/250/125 less what the limit took, under the 300-in-90-days cap
    @mails = ();
    $out = $st->set_standing($c, 'banned', reason => 'Kept at it.', by => $by);
    is_deeply [ map { [ $_->{account_id}, $_->{points} ] } @{ $out->{penalties} } ], [ [ $b, -200 ], [ $a, -200 ], [ $root, -100 ] ], 'the ban: b 400 more but capped at 300 in all (-200), a 200, root 100';
    is $st->score_of($b), -300, 'b at -300: the most the tree can take in 90 days';
    my ($cban) = grep { $_->{subject} =~ /banned/ } @mails;
    is $cban->{to}, 'c@outside.example.org', 'a banned account is told at its recovery address (its mailbox refuses mail)';
    # one more limited child of b: nothing more can go
    my $d = $mk->('d', $b);
    $out = $st->set_standing($d, 'limited', reason => 'Also abuse.', by => $by);
    is $out->{penalties}[0]{points}, 0, 'b\'s cap is reached: a penalty row of 0';
    like Hearth::Identity::Credit::words({ kind => 'penalty', depth => 1, cause => 'limit', points => 0 }), qr/nothing taken/, 'its words say why';
    ok !grep({ $_->{to} eq 'b@example.com' && $_->{subject} =~ /went down/ } @mails[-3 .. -1]), 'and b gets no mail for 0 points';
    $st->set_standing($d, 'good', reason => 'A mistake.', by => $by);
    # a review asked in between (b at -300) does not keep b from being reinstated by itself below
    my $first = $st->daily;
    is $first->{reviews}, 3, 'root, a and b at -100 or under: reviews asked of the administrators';
    is $first->{good_days}, 7, 'seven days caught up for the one account in good standing all week (boss; the tree\'s accounts are limited)';
    # Reinstate c: every point it cost comes back; b and a, limited by their scores alone, are reinstated by themselves
    @mails = ();
    $out = $st->set_standing($c, 'good', reason => 'The appeal was granted.', by => $by);
    is_deeply { map { $_->{account_id} => $_->{points} } @{ $out->{restored} } }, { $b => 300, $a => 250, $root => 125 }, 'reinstating c gives every point back';
    is $st->score_of($_), 0, "#$_ is back at 0" for $b, $a, $root;
    is $st->account($b)->{standing}, 'good', 'b, limited by its score alone, is in good standing again';
    is $st->account($a)->{standing}, 'good', 'a too';
    like( (grep { $_->{to} eq 'b@example.com' && $_->{subject} =~ /went up by 300/ } @mails)[0]{body} // '', qr/Someone you invited was reinstated by an administrator/, 'b hears the points are back');
    is_deeply $st->counts($c), { limited => 1, banned => 1, reinstated => 1 }, 'c\'s history: limited once, banned once, reinstated once';
    is_deeply [ map { $_->{action} } @{ $st->history($c) } ], [ 'reinstate', 'ban', 'limit' ], 'newest first';
    is $st->history($c)->[0]{by_email}, 'boss@example.com', 'by whom';
    like $st->invite_state($c)->{reason}, qr/^Invites open again in 14 days/, 'c may not invite for 14 days after';
    like((eval { $st->set_standing($c, 'good', reason => 'x'); 1 } ? '' : $@->{error}), qr/in good standing already/, 'reinstating a good account is refused');
    like((eval { $st->set_standing($c, 'limited', reason => ' '); 1 } ? '' : $@->{error}), qr/Give a reason/, 'a reason is required');
    # not for abuse: nothing above it pays
    my $e = $mk->('e', $a);
    $out = $st->set_standing($e, 'limited', reason => 'Asked to be paused.', abuse => 0, by => $by);
    is_deeply $out->{penalties}, [], 'a limit not for abuse costs nobody anything';
    $st->set_standing($e, 'good', reason => 'Back.', by => $by);
    # the daily job: good days, catching up a week, once per day across nodes
    my ($yday) = $dbh->selectrow_array('SELECT (current_date - 1)::text');
    my $n = $st->daily;
    is $n->{good_days}, 0, 'the week was counted already';
    is $st->score_of($boss), 7, 'boss: 0.25 + 0.5 + ... + 1.75 = 7';
    is $st->score_of($root), 0, 'root: its standing changed today, its good days start tomorrow';
    is $st->daily->{good_days}, 0, 'a second run the same day adds nothing';
    my $other = Hearth::Identity::Standing->new(dbh => $pg->{connect}->(), cfg => $cfg, mailer => FakeMailer2->new([]));
    $dbh->selectrow_array("SELECT pg_advisory_lock(hashtext('hearth.identity.standing'))");
    is $other->daily->{skipped}, 'another node is running it', 'while one node holds the lock another skips';
    $dbh->selectrow_array("SELECT pg_advisory_unlock(hashtext('hearth.identity.standing'))");
    my ($today) = $dbh->selectrow_array('SELECT current_date::text');
    is $st->daily(day => $today)->{good_days}, 1, 'the next day: one more for boss (the others changed standing on it)';
    my ($streak) = $dbh->selectrow_array("SELECT streak FROM identity.scs_events WHERE account_id = ? AND kind = 'good-day' ORDER BY day DESC LIMIT 1", undef, $boss);
    is $streak, 8, 'boss\'s streak goes on: day 8, worth 2';
    is $st->score_of($boss), 9, 'boss at 9';
    my ($cdays) = $dbh->selectrow_array("SELECT count(*) FROM identity.scs_events WHERE account_id = ? AND kind = 'good-day' AND day <= ?::date", undef, $c, $yday);
    is $cdays, 0, 'no good day before the reinstatement (its standing changed today)';
    # below 0 by an adjustment: the daily job limits; far below: a review is asked of the administrators, once
    my $f = $mk->('f', $root);
    $dbh->do("INSERT INTO identity.scs_events (account_id, kind, points, note) VALUES (?, 'adjust', -120, 'test')", undef, $f);
    @mails = ();
    $n = $st->daily(day => $today);
    is $n->{limited}, 1, 'the daily job limits an account below 0';
    is $st->account($f)->{standing}, 'limited', 'f is limited';
    is $st->daily(day => $today)->{reviews}, 1, 'at -100 or under an administrator is asked to look';
    my ($rev) = grep { $_->{to} eq 'whathappened@example.com' } @mails;
    like $rev->{subject}, qr/^Review: f\@example\.com/, 'the review goes to whathappened (every administrator)';
    like $rev->{body}, qr/never bans anyone by itself/, 'it says the score bans nobody';
    is $st->daily(day => $today)->{reviews}, 0, 'asked once';
    ok !grep({ $_->{action} eq 'ban' } @{ $st->history($f) }), 'the score never bans';
    # healed: a penalty fades; once the score is back at 0 an account limited by its score alone is in good standing again
    my $g = $mk->('g', $f);
    $dbh->do("INSERT INTO identity.scs_events (account_id, kind, points, note) VALUES (?, 'adjust', -50, 'test')", undef, $g);
    $st->daily(day => $today);
    is $st->account($g)->{standing}, 'limited', 'g below 0: limited';
    $dbh->do("INSERT INTO identity.scs_events (account_id, kind, points, note) VALUES (?, 'adjust', 60, 'healed')", undef, $g);
    is $st->daily(day => $today)->{reinstated}, 1, 'back at 0 or above: the daily job reinstates it';
    is $st->account($g)->{standing}, 'good', 'g is in good standing again';
    # reinstated by an administrator while still below 0: not limited again during the grace
    $st->set_standing($f, 'good', reason => 'Reviewed: fine.', by => $by);
    is $st->daily(day => $today)->{limited}, 0, 'reinstated by an administrator: the score does not limit it again for 30 days';
    # the words to whathappened: from the page of a banned account, three a day
    $st->set_standing($c, 'banned', reason => 'Again.', by => $by);
    @mails = ();
    ok $st->write_to_admins($c, "It was not me.\nPlease look."), 'a banned account writes to the administrators';
    is $mails[0]{to}, 'whathappened@example.com', 'to whathappened'; is $mails[0]{reply_to}, 'c@outside.example.org', 'the answer goes to its recovery address';
    like $mails[0]{body}, qr/It was not me\.\nPlease look\./, 'its words';
    $st->write_to_admins($c, 'again') for 1 .. 2;
    is((eval { $st->write_to_admins($c, 'four'); 1 } ? 0 : $@->{status}), 429, 'three a day');
    # the summary the page and the API show
    my $sum = $st->summary($root);
    is $sum->{score}, $st->score_of($root), 'the summary carries the score';
    ok((grep { $_->{kind} eq 'restore' } @{ $sum->{changes} }), 'and the changes, the points given back among them');
    is $sum->{whathappened}, 'whathappened@example.com', 'whathappened@<base_domain>';

    # ---- the mail side: the maps as the mail role runs them --------------------------------------------------------
    require Hearth::Config; require Hearth::Mail;
    $dbh->do("CREATE ROLE mail LOGIN PASSWORD 'mailpw'");
    my $mailcfg = { base_domain => 'example.com' };
    my $m = Hearth::Mail->new(name => 'mail', config => Hearth::Config->new(conf_path => do { my $p = "$pg->{dir}/hearth.conf"; spew_atomic($p, "base_domain: example.com\n"); $p }), fcfg => { enabled => 1 });
    $m->{dbh} = $dbh;
    is $m->standing_ready, 0, 'the mail role without its grants: the maps stay as they were';
    $dbh->do("GRANT USAGE ON SCHEMA identity TO mail; GRANT SELECT (account_id, email, display_name, status) ON identity.accounts TO mail; GRANT SELECT (alias_id, address, account_id, forward_to, enabled) ON identity.aliases TO mail");
    # the migration grants the rest when the role exists: replayed as the schema's owner would
    $dbh->do(slurp("$FindBin::Bin/../schema/identity/015_invites_and_standing.sql") =~ s/.*(DO \$grant\$.*)/$1/sr);
    delete $m->{standing_ready};
    is $m->standing_ready, 1, 'with them (the migration grants them when the role exists): the standing is in the maps';
    my $mdbh = $pg->{connect}->(user => 'mail', password => 'mailpw');
    my $ask = sub ($sql, $key) { $sql =~ s/%s/$key/g; return [ sort @{ $mdbh->selectcol_arrayref($sql) } ] };
    my ($aq, $bq, $mq) = ($m->alias_query, $m->blocked_query, $m->mailbox_query);
    is_deeply $ask->($aq, 'whathappened@example.com'), [ 'boss@example.com' ], 'whathappened@<base_domain> reaches every administrator';
    is_deeply $ask->($aq, 'postmaster@example.com'), [ 'boss@example.com' ], 'so do the role addresses (postmaster, hostmaster, abuse, ...)';
    is_deeply $ask->($aq, 'noreply@example.com'), [], '...but not the suite\'s own sender';
    $dbh->do("INSERT INTO identity.aliases (address, account_id) VALUES ('abuse\@example.com', ?)", undef, $root);
    is_deeply $ask->($aq, 'abuse@example.com'), [ 'root@example.com' ], 'an alias row an administrator made for one wins';
    is_deeply $ask->($aq, 'c@example.com'), [], 'a banned account\'s address is unknown to the alias map';
    is_deeply $ask->($aq, '@c.example.com'), [], '...and its own domain too';
    is_deeply $ask->($mq, 'c@example.com'), [], '...and the mailbox map';
    is_deeply $ask->($bq, 'c@example.com'), [ 'REJECT 5.1.1 This address is not accepting mail' ], 'it is refused at RCPT by name';
    is_deeply $ask->($bq, 'shop@c.example.com'), [ 'REJECT 5.1.1 This address is not accepting mail' ], 'and every address at its own domain';
    is_deeply $ask->($aq, 'root@example.com'), [ 'root@example.com' ], 'a good account delivers as ever';
    is_deeply $ask->($bq, 'root@example.com'), [], 'and is not refused';
    is_deeply $ask->($aq, 'f@example.com'), [ 'f@example.com' ], 'a limited account still takes mail';
    # send_check: what the submission asks per recipient
    my $chk = sub ($login) { my ($x) = $mdbh->selectrow_array('SELECT identity.send_check(?)', undef, $login); $x };
    is $chk->('root@example.com'), 'DUNNO', 'a good sender: DUNNO';
    is $chk->('nobody@example.com'), 'DUNNO', 'an unknown login: DUNNO (Postfix decides as ever)';
    like $chk->('c@example.com'), qr/^REJECT 5\.7\.1 This account is banned/, 'a banned sender is refused';
    $st->set_standing($f, 'limited', reason => 'Test.', abuse => 0, by => $by);
    is_deeply [ map { $chk->('F@example.com') } 1 .. 20 ], [ ('DUNNO') x 20 ], 'a limited sender: twenty recipients go';
    like $chk->('f@example.com'), qr/^REJECT 5\.7\.1 This account is limited to 20 recipients a day/, 'the 21st is refused';
    my ($sent) = $dbh->selectrow_array('SELECT sent FROM identity.send_counts WHERE account_id = ?', undef, $f);
    is $sent, 20, 'the count stops at the cap (a refused one is not counted)';
    $dbh->do("UPDATE identity.scs_rules SET value = 25 WHERE name = 'limited_daily_sends'");
    is $chk->('f@example.com'), 'DUNNO', 'the cap is the table\'s: raised to 25, the next goes';
    # the submission's restrictions
    is $m->submission_recipient_restrictions, 'check_recipient_access inline:{whathappened@example.com=OK}, check_sasl_access pgsql:' . $m->standing_cf . ', permit_sasl_authenticated, reject', 'submission: whathappened always, then the sender\'s standing, then the usual';
    is +{ $m->submission_params }->{smtpd_recipient_restrictions}, '$hearth_submission_recipient_restrictions', 'the services name the main.cf parameter';
    is $m->postfix_settings->{hearth_submission_recipient_restrictions}, $m->submission_recipient_restrictions, 'which main.cf carries';
    like $m->standing_query, qr/^SELECT identity\.send_check\('%s'\)$/, 'the map asks send_check';
    $pg->{stop}->();
}

done_testing;
