# Hearth Chat stage M1 in the store (Hearth::Chat::Store, schema chat/002) on a throwaway PostgreSQL: chat 002 applied
# on a populated 001 schema; who may start a chat (anyone_in_realm | contacts_or_chatted), the lookup (one answer for
# unknown and refused), message requests (request, accept, decline, block; replying accepts), blocks (no signal: the
# key packages and the lookup answer as for an unknown address; a blocked sender's messages not delivered, commits
# still), the per-account limits (429 with the seconds), suspended and locked accounts cannot post, the size of a
# conversation, abuse reports and the administrator's list, the content-free `chat` notification (one per account and
# conversation while unread; the registry refuses text), NOTIFY on every post, the clean-up and the numbers.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use File::Copy qw(copy);
use FindBin ();
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use MIME::Base64 qw(encode_base64url);
use Pg;
use Hearth::DB::Schema;
use Hearth::Chat::Store;
use Hearth::Notifications;
use Hearth::Notifications::Kinds;
use Hearth::Identity::Devices;

my $pg = Pg::start(modules => [qw(identity)]) or plan skip_all => $Pg::why;
my $dbh = $pg->{dbh};
my $mk = sub ($email) { my ($id) = $dbh->selectrow_array('INSERT INTO identity.accounts (email) VALUES (?) RETURNING account_id', undef, $email); $id };
sub refused :prototype(&$$) ($code, $status, $what) { my $r = eval { $code->(); 1 } ? undef : $@; is ref $r eq 'HASH' ? $r->{status} : "lived (" . ($r // '') . ")", $status, $what; return $r }
# a statement whose arguments are bound as they come, a scalar ref as bytea (a conversation id)
sub sq ($sql, @a) { my $sth = $dbh->prepare($sql); my $i = 0; for (@a) { $i++; ref eq 'SCALAR' ? $sth->bind_param($i, $$_, { pg_type => 17 }) : $sth->bind_param($i, $_) } $sth->execute; return $sth }
sub ct ($n = 300) { open my $fh, '<:raw', '/dev/urandom' or die; my $b; read $fh, $b, $n; return $b }

# ---- chat 002 on a populated 001: the schema as M0 left it, with a conversation and a settings row in it
{
    my $d = tempdir(CLEANUP => 1);
    mkdir "$d/chat";
    copy("$FindBin::Bin/../schema/chat/001_relay.sql", "$d/chat/001_relay.sql") or die $!;
    Hearth::DB::Schema->new(dbh => $dbh, dir => $d)->apply('chat');
}
my ($ann, $bob, $cat, $dan, $eve, $fay, $gus) = map { $mk->("$_\@example.com") } qw(ann bob cat dan eve fay gus);
my $old = Hearth::Chat::Store->new(dbh => $dbh);
ok !$old->m1, 'before chat 002 the store says so';
my $oa = $old->device_add($ann, kind => 'cli'); my $ob = $old->device_add($bob, kind => 'web');
my $og = ct(16);
$old->create($oa, $og, epoch => 1, devices => [ $ob->{device_id} ], welcomes => { $ob->{device_id} => ct(200) });
$dbh->do(q{INSERT INTO chat.settings (account_id, who_may_start) VALUES (?, 'known')}, undef, $gus);
# 002 and 003 only: chat 004 (the alpha's reset) would dump this populated data; it has its own test (t/97-chat-reset.t)
my $d23 = tempdir(CLEANUP => 1);
mkdir "$d23/chat";
copy($_, "$d23/chat/") or die $! for map { "$FindBin::Bin/../schema/chat/$_" } qw(001_relay.sql 002_requests_limits_reports.sql 003_claims_and_identity_window.sql);
my @done = Hearth::DB::Schema->new(dbh => $dbh, dir => $d23)->apply('chat');
is_deeply [ map { $_->{version} } @done ], [2, 3], 'chat 002 and 003 applied over the populated 001';
is $dbh->selectrow_array('SELECT who_may_start FROM chat.settings WHERE account_id = ?', undef, $gus), 'known', '001\'s settings row kept as it was';
is_deeply $dbh->selectall_arrayref(q{SELECT account_id, state FROM chat.group_accounts ORDER BY account_id}), [ [ $ann, 'member' ], [ $bob, 'member' ] ], 'the conversation\'s accounts are members';
is $dbh->selectrow_array('SELECT count(*) FROM chat.known'), 2, 'and have chatted with each other, both ways';

my $s = Hearth::Chat::Store->new(dbh => $dbh, epoch_lag => 2, max_body => 4096, max_members => 4, limits => { messages_per_minute => 30, lookups_per_hour => 40 });
ok $s->m1, 'chat 002 is there';
my %dev;
for my $who (qw(ann bob cat dan eve fay gus)) {
    my $id = { ann => $ann, bob => $bob, cat => $cat, dan => $dan, eve => $eve, fay => $fay, gus => $gus }->{$who};
    $dev{$who} = $s->device_add($id, kind => 'cli', label => $who);
    $s->kp_upload($dev{$who}, [ map { ct(279) } 1 .. 5 ], ct(279));
    $s->identity_set($id, substr($who x 32, 0, 32), ct(200)) unless $who eq 'ann';     # everyone but ann has a chat identity (hers is made below)
}
my %acct = (ann => $ann, bob => $bob, cat => $cat, dan => $dan, eve => $eve, fay => $fay, gus => $gus);
my $conv = sub ($from, @to) {
    my $g = ct(16);
    my @d = map { $dev{$_}{device_id} } @to;
    $s->create($dev{$from}, $g, epoch => 1, devices => \@d, welcomes => { map { $_ => ct(300) } @d });
    return $g;
};
my $kinds = sub ($dev, $g = undef) { [ map { $_->{kind} } grep { !defined $g || $_->{group_id} eq $g } @{ $s->changes($dev, 0, 500)->{items} } ] };

# ---- settings
is_deeply $s->settings($cat), { who_may_start => 'anyone', message_requests => 1, updated_at => undef, blocked => [], contacts => [] }, 'the defaults';
refused { $s->settings_set($cat, who_may_start => 'friends') } 400, 'an unknown setting value';
is $s->settings_set($cat, who_may_start => 'known')->{who_may_start}, 'known'; $s->settings_set($cat, who_may_start => 'anyone');
refused { $s->settings_set($cat, block => 'x@example.com') } 400, 'block is a list';
my $set = $s->settings_set($cat, contacts_add => [ 'ann@example.com', 'nobody@example.com', 'CAT@example.com' ]);
is_deeply $set->{contacts}, ['ann@example.com'], 'an unknown address and one\'s own are passed over without a word';
is $s->settings_set($cat, message_requests => 'false')->{message_requests}, 0, 'message requests off';
is $s->settings_set($cat, message_requests => JSON::PP::true)->{message_requests}, 1, 'and on again (a JSON true)';
$s->settings_set($cat, contacts_remove => ['ann@example.com']);

# ---- the lookup: the same answer for unknown, refused, without a chat identity, and one's own
is_deeply $s->lookup($dev{ann}, 'Bob@Example.com'), { address => 'bob@example.com', exists => 1, accepts => 1, has_identity => 1, available => 1 }, 'bob takes chats from ann';
is_deeply $s->lookup($dev{ann}, 'nobody@example.com'), { address => 'nobody@example.com', exists => 0, accepts => 0, has_identity => 0, available => 0 }, 'an unknown address: nothing';
is $s->lookup($dev{ann}, 'ann@example.com')->{available}, 0, 'one\'s own: not available';
my $hal = $mk->('hal@example.com');
is_deeply $s->lookup($dev{ann}, 'hal@example.com'), { address => 'hal@example.com', exists => 0, accepts => 0, has_identity => 0, available => 0 },
    'an account that never set chat up answers exactly as an address the realm does not have (no roster oracle)';
is_deeply $s->lookup($dev{bob}, 'ann@example.com'), { address => 'ann@example.com', exists => 0, accepts => 0, has_identity => 0, available => 0 }, '...a chat device alone is not enough: the identity makes the chat user';
is_deeply $s->lookup($dev{ann}, 'gus@example.com'), { address => 'gus@example.com', exists => 1, accepts => 0, has_identity => 1, available => 0 }, 'gus takes chats only from people he knows: exists, does not accept (the relay contract)';
is_deeply $s->kp_claim($dev{ann}, ['gus@example.com']), { key_packages => [], missing => [], refused => ['gus@example.com'] }, '...and his key packages are refused, none handed out';
$s->settings_set($gus, contacts_add => ['ann@example.com']);
is $s->lookup($dev{ann}, 'gus@example.com')->{available}, 1, '...until he puts ann on his contacts list';
refused { $s->lookup($dev{ann}, ['x']) } 400, 'one address, not a list';

# ---- a stranger's conversation lands in Requests; replying accepts it
my $g1 = $conv->(cat => 'dan');
is sq('SELECT state FROM chat.group_accounts WHERE group_id = ? AND account_id = ?', \$g1, $dan)->fetchrow_array, 'request', 'dan has not chatted with cat: a request';
my $w = $s->changes($dev{dan}, 0)->{items}[0];
is $w->{kind}, 'welcome'; ok $w->{request}, 'the Welcome says it is a request';
is $s->conversation($dev{dan}, $g1)->{state}, 'request', 'the conversation list says so too';
is_deeply [ map { $_->{added_by} } @{ $s->requests($dan) } ], ['cat@example.com'], 'dan\'s Requests: cat\'s';
$s->send_message($dev{dan}, $g1, epoch => 1, body => ct(), client_id => 'dan-reply-1');
is $s->conversation($dev{dan}, $g1)->{state}, 'member', 'dan replied: accepted';
is_deeply $s->requests($dan), [], 'nothing waits any more';
my $g1b = $conv->(cat => 'dan');
is $s->conversation($dev{dan}, $g1b)->{state}, 'member', 'now they have chatted: cat\'s next conversation is no request';

# ---- one UNANSWERED request must not make the stranger known (the review's PoC: it did, until this)
{
    my ($ida, $joe, $kim) = map { $mk->("$_\@example.com") } qw(ida joe kim);
    my %d = map { $_->[0] => $s->device_add($_->[1], kind => 'cli', label => $_->[0]) } ([ ida => $ida ], [ joe => $joe ], [ kim => $kim ]);
    $s->kp_upload($d{$_}, [ map { ct(279) } 1 .. 3 ], ct(279)) for keys %d;
    my $mkc = sub ($from, $to) { my $g = ct(16); $s->create($d{$from}, $g, epoch => 1, devices => [ $d{$to}{device_id} ], welcomes => { $d{$to}{device_id} => ct(300) }); $g };
    my $state = sub ($g, $acct) { sq('SELECT state FROM chat.group_accounts WHERE group_id = ? AND account_id = ?', \$g, $acct)->fetchrow_array };
    my $c1 = $mkc->(ida => 'joe');
    is $state->($c1, $joe), 'request', 'ida, a stranger, writes to joe: a request';
    my $c2 = $mkc->(ida => 'joe');
    is $state->($c2, $joe), 'request', 'her SECOND conversation, the first unanswered: still a request (not a member)';
    is scalar @{ $s->requests($joe) }, 2, 'both wait in joe\'s Requests';
    is $s->conversation($d{joe}, $c2)->{state}, 'request', 'and the list says so';
    $s->settings_set($joe, who_may_start => 'known');
    is $s->lookup($d{ida}, 'joe@example.com')->{accepts}, 0, 'joe takes chats only from people he knows: ida, who only asked, is not one';
    my $c3 = $mkc->(ida => 'joe');
    is $state->($c3, $joe), 'blocked', 'her third conversation under that setting is made for nobody (never delivered)';
    ok !$s->conversation($d{joe}, $c3), 'joe never sees it';
    $s->request_answer($joe, $c1, 'decline');
    my $c4 = $mkc->(ida => 'joe');
    is $state->($c4, $joe), 'blocked', 'one declined, one pending: still not known';
    $s->settings_set($joe, who_may_start => 'anyone');
    my $c5 = $mkc->(ida => 'joe');
    is $state->($c5, $joe), 'request', 'back to anyone: a request again, not a conversation';
    my $k1 = $mkc->(kim => 'joe');
    is $state->($k1, $joe), 'request', 'a fresh stranger: a request (the control)';
    $s->request_answer($joe, $c2, 'accept');
    my $c6 = $mkc->(ida => 'joe');
    is $state->($c6, $joe), 'member', 'once joe accepted one, ida is known: her next conversation lands as a conversation';
    is $state->($mkc->(joe => 'ida'), $ida), 'member', 'and joe\'s to her does too (she asked)';
}

# accept, decline, block
my $g2 = $conv->(ann => 'eve');
is $s->request_answer($eve, $g2, 'accept')->{state}, 'member', 'eve accepts';
is $s->request_answer($eve, $g2, 'accept')->{state}, 'member', 'twice: the same answer';
refused { $s->request_answer($eve, $g2, 'decline') } 409, 'a conversation taken is no request to decline';
refused { $s->request_answer($fay, $g2, 'accept') } 404, 'no request of fay\'s';
my $g3 = $conv->(bob => 'fay');
$s->send_message($dev{bob}, $g3, epoch => 1, body => ct(), client_id => 'bob-to-fay-1');
is $s->request_answer($fay, $g3, 'decline')->{state}, 'declined', 'fay declines';
my $seen = scalar @{ $kinds->($dev{fay}, $g3) };
$s->send_message($dev{bob}, $g3, epoch => 1, body => ct(), client_id => 'bob-to-fay-2');
is scalar @{ $kinds->($dev{fay}, $g3) }, $seen, 'nothing more of it reaches her';
my $g4 = $conv->(eve => 'fay');
is $s->request_answer($fay, $g4, 'block')->{state}, 'blocked', 'fay blocks eve\'s request';
is_deeply $s->settings($fay)->{blocked}, ['eve@example.com'], 'eve is on fay\'s blocks';
is_deeply $s->kp_claim($dev{eve}, ['fay@example.com']), { key_packages => [], missing => ['fay@example.com'], refused => [] }, 'eve claims fay\'s key packages: missing, as for an unknown address';
is_deeply $s->lookup($dev{eve}, 'fay@example.com'), { address => 'fay@example.com', exists => 0, accepts => 0, has_identity => 0, available => 0 }, 'and the lookup answers as for an address the realm does not have';
is $s->identity_of($eve, 'fay@example.com'), undef, '...and so does her identity';
# a blocked sender who names the device anyway: taken without a word, never delivered
my $g5 = ct(16);
my $r5 = $s->create($dev{eve}, $g5, epoch => 1, devices => [ $dev{fay}{device_id} ], welcomes => { $dev{fay}{device_id} => ct(300) });
ok $r5->{seq}, 'eve is told nothing: the conversation is made';
is_deeply $kinds->($dev{fay}, $g5), [], 'fay receives nothing of it, not even the Welcome';
ok !$s->conversation($dev{fay}, $g5), 'nor sees it';
refused { $s->request_answer($fay, $g5, 'accept') } 404, 'nor is it a request of hers';

# in a conversation they share, the blocked one's messages do not reach the blocker; commits do
my $g6 = $conv->(ann => 'eve', 'fay');
$s->request_answer($fay, $g6, 'accept');
my $before = scalar @{ $kinds->($dev{fay}, $g6) };
$s->send_message($dev{eve}, $g6, epoch => 1, body => ct(), client_id => 'eve-in-g6-1');
$s->send_message($dev{ann}, $g6, epoch => 1, body => ct(), client_id => 'ann-in-g6-1');
$s->commit($dev{eve}, $g6, epoch => 1, body => ct(500));
is_deeply [ @{ $kinds->($dev{fay}, $g6) }[ $before .. $before + 1 ] ], [qw(app commit)], 'fay gets ann\'s message and eve\'s commit, not eve\'s message';
$s->settings_set($fay, unblock => ['eve@example.com']);
is $s->lookup($dev{eve}, 'fay@example.com')->{available}, 1, 'unblocked: eve finds fay again';

# who may start: contacts_or_chatted
$s->settings_set($bob, who_may_start => 'contacts_or_chatted');
is $s->settings($bob)->{who_may_start}, 'known', 'the plan\'s word, stored as the contract\'s';
is_deeply $s->kp_claim($dev{gus}, ['bob@example.com'])->{refused}, ['bob@example.com'], 'gus is no contact of bob\'s and never chatted with him: refused';
ok scalar @{ $s->kp_claim($dev{ann}, ['bob@example.com'])->{key_packages} }, 'ann has chatted with bob (M0\'s conversation): found';
$s->settings_set($bob, who_may_start => 'anyone');

# ---- suspended and locked accounts post nothing
my $g7 = $conv->(ann => 'bob');
$dbh->do(q{UPDATE identity.accounts SET locked_at = now() WHERE account_id = ?}, undef, $ann);
my $e = refused { $s->send_message($dev{ann}, $g7, epoch => 1, body => ct(), client_id => 'ann-locked-1') } 403, 'a locked account cannot send';
like $e->{error}, qr/locked/, '...and is told why';
refused { $s->commit($dev{ann}, $g7, epoch => 1, body => ct()) } 403, 'nor commit';
refused { $s->create($dev{ann}, ct(16), epoch => 1, devices => [ $dev{bob}{device_id} ], welcomes => { $dev{bob}{device_id} => ct() }) } 403, 'nor start one';
$dbh->do(q{UPDATE identity.accounts SET locked_at = NULL, status = 'disabled' WHERE account_id = ?}, undef, $ann);
like +(refused { $s->send_message($dev{ann}, $g7, epoch => 1, body => ct(), client_id => 'ann-susp-1') } 403, 'a suspended account cannot send')->{error}, qr/suspended/;
$dbh->do(q{UPDATE identity.accounts SET status = 'active' WHERE account_id = ?}, undef, $ann);

# ---- the limits: 429 with the seconds to wait; a retry of a post that went through is not counted again
{
    my $l = Hearth::Chat::Store->new(dbh => $dbh, limits => { messages_per_minute => 3, conversations_per_day => 2, lookups_per_hour => 2 });
    my $g = $conv->(ann => 'bob');
    my $err;
    $dbh->do(q{DELETE FROM chat.rate});
    sleep 61 - (gmtime)[0] if (gmtime)[0] > 54;      # the posts below stay inside one minute's window
    $l->send_message($dev{ann}, $g, epoch => 1, body => ct(), client_id => 'lim-0001');
    $l->send_message($dev{ann}, $g, epoch => 1, body => ct(), client_id => 'lim-0001') for 1 .. 5;
    $l->send_message($dev{ann}, $g, epoch => 1, body => ct(), client_id => "lim-000$_") for 2 .. 3;
    $err = refused { $l->send_message($dev{ann}, $g, epoch => 1, body => ct(), client_id => 'lim-0004') } 429, 'the fourth post in a minute: 429';
    like $err->{error}, qr/posts a minute \(3\)/, 'the limit in words';
    ok $err->{retry_after} >= 1 && $err->{retry_after} <= 60, "with the seconds to wait ($err->{retry_after})";
    $l->lookup($dev{cat}, 'ann@example.com') for 1 .. 2;
    refused { $l->lookup($dev{cat}, 'ann@example.com') } 429, 'lookups an hour';
    refused { $l->kp_claim($dev{cat}, ['bob@example.com']) } 429, 'claiming key packages counts as a lookup';
    $l->create($dev{dan}, ct(16), epoch => 1, devices => [ $dev{cat}{device_id} ], welcomes => { $dev{cat}{device_id} => ct() }) for 1 .. 2;
    refused { $l->create($dev{dan}, ct(16), epoch => 1, devices => [ $dev{cat}{device_id} ], welcomes => { $dev{cat}{device_id} => ct() }) } 429, 'new conversations a day';
    $dbh->do(q{DELETE FROM chat.rate});
}

# ---- the size of a conversation (max_members 4 here)
refused { $s->create($dev{ann}, ct(16), epoch => 1, devices => [ map { $dev{$_}{device_id} } qw(bob cat dan eve) ], welcomes => { map { $dev{$_}{device_id} => ct() } qw(bob cat dan eve) }) } 400, 'five people: one too many';
my $g8 = $conv->(ann => qw(bob cat dan));
refused { $s->commit($dev{ann}, $g8, epoch => 1, body => ct(), added => [ $dev{eve}{device_id} ], welcomes => { $dev{eve}{device_id} => ct() }) } 400, 'adding a fifth: refused';
my $ann2 = $s->device_add($ann, kind => 'web');
ok $s->commit($dev{ann}, $g8, epoch => 1, body => ct(), added => [ $ann2->{device_id} ], welcomes => { $ann2->{device_id} => ct() })->{seq}, 'another device of a member is no new person';

# ---- the identity key and signed device list (shapes only), and proposals (current epoch, members, never back to the poster)
refused { $s->identity_set($ann, 'k' x 31, 'list') } 400, 'a key is 32 bytes';
refused { $s->identity_set($ann, 'k' x 32, 'l' x 65537) } 400, 'a list is 64 KiB at most';
my $id1 = $s->identity_set($ann, 'k' x 32, ct(200));
ok $id1->{first} && !$id1->{key_changed}, 'the first identity';
ok $s->identity_set($ann, 'K' x 32, ct(200))->{key_changed}, 'a new key replaces the old (said, for the audit)';
is $s->identity_of($bob, 'ANN@example.com')->{identity_key}, 'K' x 32, 'anyone of the realm reads it';
is $s->identity_of($bob, 'nobody@example.com'), undef, 'no such account: nothing';
is $s->lookup($dev{bob}, 'ann@example.com')->{has_identity}, 1, 'the lookup says it has one';
$s->settings_set($ann, block => ['hal@example.com']);
is $s->identity_of($hal, 'ann@example.com'), undef, 'blocked: nothing, as for no account';
my ($ge) = $dbh->selectrow_array('SELECT epoch FROM chat.groups WHERE created_by_device = ? ORDER BY created_at DESC LIMIT 1', undef, $dev{ann}{device_id});
my $gp = $conv->(bob => 'ann');
my $pr = $s->proposal($dev{ann}, $gp, epoch => 1, body => ct(150));
ok $pr->{seq}, 'a member proposes (a leave)';
my ($item) = grep { $_->{kind} eq 'proposal' } @{ $s->changes($dev{bob}, 0, 500)->{items} };
is $item->{sender_device}, $dev{ann}{device_id}, 'delivered with its sender'; is $item->{epoch}, 1, 'and its epoch';
ok !(grep { $_->{kind} eq 'proposal' } @{ $s->changes($dev{ann}, 0, 500)->{items} }), 'never back to the poster';
$s->commit($dev{bob}, $gp, epoch => 1, body => ct(300));
my $stale = refused { $s->proposal($dev{ann}, $gp, epoch => 1, body => ct(150)) } 409, 'a proposal belongs to its epoch';
is $stale->{epoch}, 2, '...the epoch now';
refused { $s->proposal($dev{cat}, $gp, epoch => 2, body => ct(150)) } 403, 'a non-member: 403';
my ($wi) = grep { $_->{kind} eq 'welcome' && $_->{group_id} eq $gp } @{ $s->changes($dev{ann}, 0, 500)->{items} };
is $wi->{sender_device}, $dev{bob}{device_id}, 'a Welcome names the device whose post brought it';

# ---- reports
my $rep = $s->report($dev{dan}, group_id => $g1, reported_device => $dev{cat}{device_id}, reason => 'spam', comment => 'links', proof => ct(500));
is $rep->{state}, 'open'; ok !$rep->{verified}, 'not verified (the signature check is a later stage)';
refused { $s->report($dev{dan}, group_id => $g1, reported_device => $dev{dan}{device_id}, proof => ct()) } 400, 'not about oneself';
refused { $s->report($dev{gus}, group_id => $g1, reported_device => $dev{cat}{device_id}, proof => ct()) } 404, 'only a member reports';
refused { $s->report($dev{dan}, group_id => $g1, reported_device => $dev{cat}{device_id}, reason => 'boring', proof => ct()) } 400, 'a reason from the list';
refused { $s->report($dev{dan}, group_id => $g1, reported_device => $dev{cat}{device_id}, proof => ct(70000)) } 413, 'proof over 64 KB';
my $list = $s->reports;
is scalar @$list, 1; is $list->[0]{reporter}, 'dan@example.com'; is $list->[0]{reported}, 'cat@example.com'; is $list->[0]{reason}, 'spam';
is $s->report_set($rep->{report_id}, 'resolved', by => $ann)->{resolved_by}, 'ann@example.com', 'resolved, by whom';
is_deeply $s->reports, [], 'no open report left';
is scalar @{ $s->reports(state => 'all') }, 1;
refused { $s->report_set(999999, 'resolved') } 404, 'no such report';

# ---- removed while away, then added again: the device still gets everything up to and including the commit that removed
# it, then the Welcome of its new membership, then what follows -- nothing of the time it was out, no gap, no repeat
{
    $dbh->do(q{DELETE FROM chat.rate});
    my $bob2 = $s->device_add($bob, kind => 'web', label => 'bob away');
    $s->kp_upload($bob2, [ map { ct(279) } 1 .. 3 ], ct(279));
    my $g = ct(16);
    $s->create($dev{ann}, $g, epoch => 1, devices => [ $dev{bob}{device_id}, $bob2->{device_id} ], welcomes => { $dev{bob}{device_id} => ct(), $bob2->{device_id} => ct() });
    my $c0 = $s->changes($bob2, 0, 500)->{cursor};      # bob2 read its Welcome, then went away
    my $m1 = $s->send_message($dev{ann}, $g, epoch => 1, body => ct(), client_id => 'away-msg-1')->{seq};
    my $rm = $s->commit($dev{ann}, $g, epoch => 1, body => ct(), removed => [ $bob2->{device_id} ])->{seq};
    my $m2 = $s->send_message($dev{ann}, $g, epoch => 2, body => ct(), client_id => 'away-msg-2')->{seq};
    my $add = $s->commit($dev{ann}, $g, epoch => 2, body => ct(), added => [ $bob2->{device_id} ], welcomes => { $bob2->{device_id} => ct() })->{seq};
    my $m3 = $s->send_message($dev{ann}, $g, epoch => 3, body => ct(), client_id => 'away-msg-3')->{seq};
    my @got = map { [ $_->{seq}, $_->{kind} ] } grep { $_->{group_id} eq $g } @{ $s->changes($bob2, $c0, 500)->{items} };
    my ($w) = grep { $_->[1] eq 'welcome' } @got;
    is_deeply \@got, [ [ $m1, 'app' ], [ $rm, 'commit' ], [ $w->[0], 'welcome' ], [ $m3, 'app' ] ],
        'back: the message before, the commit that removed it, the new Welcome, the message after -- not the one while out, not the commit that added it';
    ok $w->[0] > $add && $w->[0] < $m3, 'the Welcome sits after the commit that added it';
    my ($cur, @paged) = ($c0);
    while (1) { my $p = $s->changes($bob2, $cur, 1); push @paged, map { $_->{seq} } grep { $_->{group_id} eq $g } @{ $p->{items} }; $cur = $p->{cursor}; last unless $p->{more} }
    is_deeply \@paged, [ map { $_->[0] } @got ], 'a page at a time: the same items, in order, none twice, none skipped';
    my ($rmi) = grep { $_->{seq} == $rm } @{ $s->changes($bob2, $c0, 500)->{items} };
    is_deeply $rmi->{removed_devices}, [ $bob2->{device_id} ], 'the removal says so in clear';
    is $dbh->selectrow_array('SELECT count(*) FROM chat.member_spans WHERE device_id = ?', undef, $bob2->{device_id}), 1, 'its old span is kept';
    $s->ack($bob2, $cur);
    $s->prune(retention_days => 30);
    is $dbh->selectrow_array('SELECT count(*) FROM chat.member_spans WHERE device_id = ?', undef, $bob2->{device_id}), 0, 'acked past it: the span goes with the clean-up';
}

# ---- the content-free notification: one per account and conversation while unread
my $uuid = sub { sprintf '3f0c9a52-7d1e-4b8a-9c2f-%012x', $_[0] };
Hearth::Identity::Devices::register($dbh, $bob, uuid => $uuid->(1), kind => 'android');
Hearth::Identity::Devices::register($dbh, $bob, uuid => $uuid->(2), kind => 'cli');
my $g9 = $conv->(ann => 'bob');
my $notes = sub { $dbh->selectall_arrayref(q{SELECT payload::text, delivered_at FROM identity.notifications WHERE account_id = ? AND kind = 'chat' ORDER BY seq}, undef, $bob) };
is scalar @{ $notes->() }, 2, 'bob\'s two devices each got a wake-up for the new conversation';
is_deeply JSON::PP::decode_json($notes->()->[0][0]), { event => 'new', conversation_id => encode_base64url($g9) }, 'the payload: the event and the opaque id, nothing else';
$s->send_message($dev{ann}, $g9, epoch => 1, body => ct(), client_id => 'ann-g9-0001');
is scalar @{ $notes->() }, 2, 'a second post while the wake-up is unread: none more';
$dbh->do(q{UPDATE identity.notifications SET delivered_at = now() WHERE account_id = ?}, undef, $bob);
$s->send_message($dev{ann}, $g9, epoch => 1, body => ct(), client_id => 'ann-g9-0002');
is scalar @{ $notes->() }, 4, 'once delivered, the next post wakes again';
is $dbh->selectrow_array(q{SELECT count(*) FROM identity.notifications WHERE account_id = ?}, undef, $ann), 0, 'the poster is not woken';
like((eval { Hearth::Notifications::Kinds::check('chat', { conversation_id => 'hello ann, see you at 5' }) } // $@), qr/opaque id/, 'the registry refuses a sentence as a conversation id');
like((eval { Hearth::Notifications::Kinds::check('chat', { event => 'new', sender => 'ann' }) } // $@), qr/takes no field 'sender'/, 'and any field it does not list');
like((eval { Hearth::Notifications::Kinds::check('chat', { event => 'message from ann' }) } // $@), qr/event is one of new/, 'and an event it does not know');
is_deeply [ sort keys %{ Hearth::Notifications::Kinds::get('chat')->{fields} } ], [qw(conversation conversation_id count event)], 'the chat kind takes ids, a count and the event: nothing a person wrote';

# ---- NOTIFY on every post
{
    my $l = $pg->{connect}->();
    $l->do('LISTEN hearth_chat');
    my $p = $s->send_message($dev{ann}, $g9, epoch => 1, body => ct(), client_id => 'ann-g9-0003');
    my $n;
    for (1 .. 50) { $n = $l->pg_notifies and last; select undef, undef, undef, 0.05 }
    is $n->[0], 'hearth_chat', 'a notification on the channel';
    is $n->[2], 'g.' . encode_base64url($g9) . ".$p->{seq}", 'naming the conversation and the post: nothing else';
    $l->disconnect;
}

# ---- the clean-up and the numbers
$dbh->do(q{INSERT INTO chat.rate (account_id, what, window_start, n) VALUES (?, 'message', now() - interval '3 days', 5)}, undef, $ann);
sq(q{INSERT INTO chat.attachments (attachment_id, uploader_device, group_id, size, drive_blob, expires_at) VALUES (?, ?, ?, 10, 'blob-1', now() - interval '1 minute')}, 'a' x 22, $dev{ann}{device_id}, \$g9);
sq(q{INSERT INTO chat.attachments (attachment_id, uploader_device, group_id, size, created_at) VALUES (?, ?, ?, 10, now() - interval '50 days')}, 'b' x 22, $dev{ann}{device_id}, \$g9);
sq(q{INSERT INTO chat.attachments (attachment_id, uploader_device, group_id, size) VALUES (?, ?, ?, 10)}, 'c' x 22, $dev{ann}{device_id}, \$g9);
my @gone;
my $p = $s->prune(retention_days => 30, attachment_days => 45, attachment_gone => sub ($r) { push @gone, $r->{attachment_id} });
is $p->{rate}, 1, 'an old rate window goes';
is $p->{attachments}, 2, 'the attachments past their day go';
is_deeply [ sort @gone ], [ 'a' x 22, 'b' x 22 ], 'and the hook is told each one (M3 deletes the blob there)';
my $st = $s->stats;
ok exists $st->{$_}, "stats: $_" for qw(devices conversations posts undelivered oldest_undelivered_seconds stored_bytes table_bytes open_reports requests active_devices welcomes key_packages);
ok !(grep { ref } values %$st), 'numbers only';

# ---- the hardening after the review (chat 003): the identity's limits, the storage quota, the page caps, the claim caps
{
    $dbh->do(q{DELETE FROM chat.rate}); $dbh->do(q{DELETE FROM chat.claims});
    # chat-identity counts as a lookup (it was unlimited) and serves no suspended, archived or locked account
    my $l = Hearth::Chat::Store->new(dbh => $dbh, limits => { lookups_per_hour => 2 });
    ok $l->identity_of($cat, 'bob@example.com'), 'cat reads bob\'s identity';
    ok $l->identity_of($cat, 'dan@example.com'), '...and dan\'s';
    my $e = refused { $l->identity_of($cat, 'eve@example.com') } 429, 'the third identity read in an hour under a limit of 2: 429';
    like $e->{error}, qr/looked up an hour/, '...the lookup limit\'s words';
    $e = refused { $l->identity_of($cat, 'nobody@example.com') } 429, '...an address the realm does not have counts too';
    ok defined eval { $l->identity_of($cat, 'cat@example.com'); 1 }, 'the account\'s OWN identity is no lookup: read past the limit';
    $dbh->do(q{DELETE FROM chat.rate});
    $dbh->do(q{UPDATE identity.accounts SET archived_at = now() WHERE account_id = ?}, undef, $dan);
    is $s->identity_of($cat, 'dan@example.com'), undef, 'an archived account\'s identity: nothing (as for no account)';
    $dbh->do(q{UPDATE identity.accounts SET archived_at = NULL, locked_at = now() WHERE account_id = ?}, undef, $dan);
    is $s->identity_of($cat, 'dan@example.com'), undef, 'a locked account\'s: nothing';
    is $s->lookup($dev{cat}, 'dan@example.com')->{exists}, 0, '...and the lookup says it is not there';
    $dbh->do(q{UPDATE identity.accounts SET locked_at = NULL WHERE account_id = ?}, undef, $dan);
    ok $s->identity_of($cat, 'dan@example.com'), 'active again: served';
    # an account without a second factor replaces its identity KEY once an hour (the daemon asks this before the write)
    ok $s->_rate($dan, 'identity'), 'the first replacement in the hour';
    $e = refused { $s->_rate($dan, 'identity') } 429, 'the second: 429';
    like $e->{error}, qr/identity replacements an hour \(1\)/, '...in words';

    # the storage quota: an account's posts nobody has fetched yet are capped (max_undelivered); fetched or pruned, it posts again
    my $q = Hearth::Chat::Store->new(dbh => $dbh, max_body => 4096, max_message => 4096, max_undelivered => 3000, limits => { messages_per_minute => 0, conversations_per_day => 0 });
    my $qa = $s->device_add($mk->('quo@example.com'), kind => 'cli'); my $qb = $s->device_add($mk->('rec@example.com'), kind => 'cli');
    my $qg = ct(16);
    $q->create($qa, $qg, epoch => 1, devices => [ $qb->{device_id} ], welcomes => { $qb->{device_id} => ct(1000) });
    is $q->undelivered_bytes($qa->{account_id}), 1000, 'the Welcome counts';
    $q->send_message($qa, $qg, epoch => 1, body => ct(1000), client_id => 'quota-00001');
    $q->send_message($qa, $qg, epoch => 1, body => ct(1000), client_id => 'quota-00002');
    is $q->undelivered_bytes($qa->{account_id}), 3000, '3000 bytes stored, nothing fetched';
    $e = refused { $q->send_message($qa, $qg, epoch => 1, body => ct(100), client_id => 'quota-00003') } 429, 'at the quota: the next post is refused';
    like $e->{error}, qr/has 0 MB of chat posts stored.*keeps 0 MB per account/, '...saying how much and the limit'; is $e->{retry_after}, 60, '...a minute to wait';
    refused { $q->commit($qa, $qg, epoch => 1, body => ct(100)) } 429, 'a commit too';
    refused { $q->proposal($qa, $qg, epoch => 1, body => ct(100)) } 429, 'a proposal too';
    is $q->send_message($qa, $qg, epoch => 1, body => ct(100), client_id => 'quota-00001')->{duplicate}, 1, 'a retry of a post that went through is still answered';
    ok $q->send_message($qb, $qg, epoch => 1, body => ct(100), client_id => 'other-00001')->{seq}, 'the other account is not held by it';
    my $all = $q->changes($qb, 0);
    $q->ack($qb, $all->{cursor});
    $q->prune(retention_days => 30);
    is $q->undelivered_bytes($qa->{account_id}), 0, 'fetched and acked by the recipient, pruned: the account\'s store is empty';
    ok $q->send_message($qa, $qg, epoch => 1, body => ct(100), client_id => 'quota-00004')->{seq}, '...and it posts again';
    my $wide = Hearth::Chat::Store->new(dbh => $dbh, max_body => 4096, max_undelivered => 0);
    ok $wide->send_message($qa, $qg, epoch => 1, body => ct(1000), client_id => 'quota-00005')->{seq}, 'max_undelivered 0: no quota';

    # a page of chat-changes: 100 items at most whatever is asked, and 4 MiB of ciphertext at most (the first item always goes)
    my $big = Hearth::Chat::Store->new(dbh => $dbh, max_body => 2 * 1048576, max_message => 2 * 1048576, max_undelivered => 0, limits => { messages_per_minute => 0, conversations_per_day => 0 });
    my $pa = $s->device_add($mk->('pager@example.com'), kind => 'cli'); my $pb = $s->device_add($mk->('reader@example.com'), kind => 'cli');
    my $pg2 = ct(16);
    $big->create($pa, $pg2, epoch => 1, devices => [ $pb->{device_id} ], welcomes => { $pb->{device_id} => ct(300) });
    my $w0 = $big->changes($pb, 0); is scalar @{ $w0->{items} }, 1, 'the Welcome first';
    $big->send_message($pa, $pg2, epoch => 1, body => ct(64), client_id => sprintf('page-%06d', $_)) for 1 .. 120;
    my $pg1 = $big->changes($pb, $w0->{cursor}, 500);
    is scalar @{ $pg1->{items} }, 100, 'asked for 500: 100'; ok $pg1->{more}, '...and more';
    my $pgx = $big->changes($pb, $pg1->{cursor}, 500);
    is scalar @{ $pgx->{items} }, 20, 'the rest'; ok !$pgx->{more}, '...no more';
    my $c0 = $pgx->{cursor};
    $big->send_message($pa, $pg2, epoch => 1, body => ct(1572864), client_id => sprintf('huge-%06d', $_)) for 1 .. 4;     # 4 x 1.5 MiB
    my $pgb = $big->changes($pb, $c0, 100);
    is scalar @{ $pgb->{items} }, 2, 'four 1.5 MiB posts: two fit in 4 MiB (a third would pass it)'; ok $pgb->{more}, '...and more';
    my $pgc = $big->changes($pb, $pgb->{cursor}, 100);
    is scalar @{ $pgc->{items} }, 2, 'the other two'; ok !$pgc->{more}, '...and that is all';
    is length($pgc->{items}[0]{body}), 1572864, 'whole';
    my $huge = Hearth::Chat::Store->new(dbh => $dbh, max_body => 5 * 1048576, max_message => 5 * 1048576, max_undelivered => 0, limits => { messages_per_minute => 0 });
    $huge->send_message($pa, $pg2, epoch => 1, body => ct(4 * 1048576 + 10), client_id => 'huge-big-1') for 1;
    $huge->send_message($pa, $pg2, epoch => 1, body => ct(64), client_id => 'huge-small-1');
    my $pgd = $big->changes($pb, $pgc->{cursor}, 100);
    is scalar @{ $pgd->{items} }, 1, 'a post larger than a page goes alone (the first item always)'; ok $pgd->{more}, '...the small one after it next';
    is scalar @{ $big->changes($pb, $pgd->{cursor}, 100)->{items} }, 1, '...and it comes';
    $dbh->do(q{DELETE FROM chat.messages WHERE sender_device = ?}, undef, $pa->{device_id});

    # claims of one person's key packages: so many an hour and a day per (claimer, target); 429 past them, nothing handed out
    my $cl = Hearth::Chat::Store->new(dbh => $dbh, limits => { lookups_per_hour => 0, claims_per_person_hour => 2, claims_per_person_day => 3 });
    my $tgt = $s->device_add($mk->('target@example.com'), kind => 'cli');
    $s->kp_upload($tgt, [ map { ct(279) } 1 .. 10 ], ct(279)); $s->identity_set($tgt->{account_id}, 't' x 32, ct(100));
    is scalar @{ $cl->kp_claim($dev{cat}, ['target@example.com'])->{key_packages} }, 1, 'claim one';
    is scalar @{ $cl->kp_claim($dev{cat}, ['target@example.com'])->{key_packages} }, 1, 'claim two';
    $e = refused { $cl->kp_claim($dev{cat}, ['target@example.com']) } 429, 'the third claim of target\'s in an hour (limit 2): 429';
    like $e->{error}, qr/too many key package claims for target\@example.com \(2 an hour\)/, '...naming the address and the limit'; ok $e->{retry_after} >= 1;
    is $s->kp_count($tgt)->{count}, 8, 'nothing more handed out';
    ok scalar @{ $cl->kp_claim($dev{eve}, ['target@example.com'])->{key_packages} }, 'another claimer is not held by cat\'s count';
    $dbh->do(q{DELETE FROM chat.claims WHERE what = 'hour'});
    ok scalar @{ $cl->kp_claim($dev{cat}, ['target@example.com'])->{key_packages} }, 'the next hour: once more (the day\'s third)';
    $dbh->do(q{DELETE FROM chat.claims WHERE what = 'hour'});
    like +(refused { $cl->kp_claim($dev{cat}, ['target@example.com']) } 429, 'the fourth in a day (limit 3): 429')->{error}, qr/\(3 a day\)/;
    is_deeply $cl->kp_claim($dev{cat}, ['nobody@example.com'])->{missing}, ['nobody@example.com'], 'an unknown address is not counted and answers as before';
    $dbh->do(q{DELETE FROM chat.claims});
    # the last resort: once an hour per (claimer, target), the PoC's drain ends there
    my $lr = $s->device_add($mk->('lastone@example.com'), kind => 'cli');
    $s->kp_upload($lr, [ ct(279) ], ct(279)); $s->identity_set($lr->{account_id}, 'l' x 32, ct(100));
    my $big_cl = Hearth::Chat::Store->new(dbh => $dbh, limits => { lookups_per_hour => 0 });
    is $big_cl->kp_claim($dev{cat}, ['lastone@example.com'])->{key_packages}[0]{last_resort}, 0, 'the one fresh key package';
    is $big_cl->kp_claim($dev{cat}, ['lastone@example.com'])->{key_packages}[0]{last_resort}, 1, 'then the last resort';
    $e = refused { $big_cl->kp_claim($dev{cat}, ['lastone@example.com']) } 429, 'the last resort again in the same hour: 429';
    like $e->{error}, qr/last one this hour/, '...in words'; ok $e->{retry_after} >= 1, '...with the wait';
    is $big_cl->kp_claim($dev{eve}, ['lastone@example.com'])->{key_packages}[0]{last_resort}, 1, 'another claimer still gets it (a conversation can always start)';
    $dbh->do(q{DELETE FROM chat.claims WHERE what = 'last_resort'});
    is $big_cl->kp_claim($dev{cat}, ['lastone@example.com'])->{key_packages}[0]{last_resort}, 1, 'the next hour: cat again';
    $dbh->do(q{DELETE FROM chat.claims});
    my $p3 = $s->prune(retention_days => 30);
    $dbh->do(q{INSERT INTO chat.claims (account_id, target_account_id, what, window_start, n) VALUES (?, ?, 'hour', now() - interval '3 days', 1)}, undef, $cat, $tgt->{account_id});
    $s->prune(retention_days => 30);
    is $dbh->selectrow_array('SELECT count(*) FROM chat.claims'), 0, 'old claim windows go with the clean-up';
    $dbh->do(q{DELETE FROM chat.rate});
}

# ---- nothing readable in the new tables
my $canary = 'HEARTH-PLAINTEXT-CANARY-' . join('', map { ('a' .. 'z')[rand 26] } 1 .. 12);
$s->send_message($dev{ann}, $g9, epoch => 1, body => "x$canary" . ct(40), client_id => 'ann-canary-1');
my $dump = join "\n", map { my $t = $_; map { join "\x1f", map { $_ // '' } @$_ } @{ $dbh->selectall_arrayref("SELECT * FROM chat.$t") } } qw(group_accounts known blocks rate settings);
unlike $dump, qr/\Q$canary\E/, 'the M1 tables hold routing and choices only';

$pg->{stop}->();
done_testing;
