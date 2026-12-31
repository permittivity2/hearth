# Hearth Chat and a deleted account (an outside test of the alpha, 0.140.0: every member's account purged, the
# conversation rows stayed): `hearth account deprovision --purge` (Hearth::Identity::Store::purge) takes the account's
# chat rows by cascade and, at once, every conversation it was in that nobody is left in; a conversation that still has
# other members stays. The minute's clean-up (Hearth::Chat::Store::prune -> leftovers) takes what an account deleted any
# other way left: an empty conversation with its posts, Welcomes, requests and attachments (the hook told), key packages
# claimed by a device that is gone, reports that name no account any more. Nothing of a live account goes.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use Pg;
use Hearth::Chat::Store;
use Hearth::Identity::Store;

my $pg = Pg::start(modules => [qw(identity chat)]) or plan skip_all => $Pg::why;
my $dbh = $pg->{dbh};
my $mk = sub ($email) { my ($id) = $dbh->selectrow_array('INSERT INTO identity.accounts (email) VALUES (?) RETURNING account_id', undef, $email); $id };
sub ct ($n = 300) { open my $fh, '<:raw', '/dev/urandom' or die; my $b; read $fh, $b, $n; return $b }
sub sq ($sql, @a) { my $sth = $dbh->prepare($sql); my $i = 0; for (@a) { $i++; ref eq 'SCALAR' ? $sth->bind_param($i, $$_, { pg_type => 17 }) : $sth->bind_param($i, $_) } $sth->execute; return $sth }
sub n ($sql, @a) { my $sth = sq($sql, @a); my ($n) = $sth->fetchrow_array; $sth->finish; return $n + 0 }
my $group = sub ($g) { n('SELECT count(*) FROM chat.groups WHERE group_id = ?', \$g) };

my $s = Hearth::Chat::Store->new(dbh => $dbh, limits => { lookups_per_hour => 0, conversations_per_day => 0, messages_per_minute => 0, reports_per_day => 0 });
ok $s->m1, 'chat 002 is there';
my $ids = Hearth::Identity::Store->new(dbh => $dbh);
my (%acct, %dev);
for my $who (qw(ann bob cat dan)) {
    $acct{$who} = $mk->("$who\@example.com");
    $dev{$who} = $s->device_add($acct{$who}, kind => 'cli', label => $who);
    $s->kp_upload($dev{$who}, [ map { ct(279) } 1 .. 3 ], ct(279));
}
my $conv = sub ($from, @to) {
    my $g = ct(16);
    my @d = map { $dev{$_}{device_id} } @to;
    $s->kp_claim($dev{$from}, [ map { "$_\@example.com" } @to ]);
    $s->create($dev{$from}, $g, epoch => 1, devices => \@d, welcomes => { map { $_ => ct(300) } @d });
    $s->send_message($dev{$from}, $g, epoch => 1, body => ct(), client_id => "$from-" . unpack('H16', $g));
    return $g;
};
my $ab = $conv->(ann => 'bob');
my $ac = $conv->(ann => 'cat');
my $bc = $conv->(bob => 'cat');
$s->report($dev{ann}, group_id => $ab, reported_device => $dev{bob}{device_id}, reason => 'spam', proof => ct(100));
$s->report($dev{cat}, group_id => $bc, reported_device => $dev{bob}{device_id}, reason => 'spam', proof => ct(100));

# ---- purge ann: her rows go, both her conversations stay (bob and cat are still in them)
$ids->purge($acct{ann});
is n('SELECT count(*) FROM chat.devices WHERE account_id = ?', $acct{ann}), 0, 'ann\'s device went with her account';
is n('SELECT count(*) FROM chat.group_members WHERE device_id = ?', $dev{ann}{device_id}), 0, 'and her memberships';
is n('SELECT count(*) FROM chat.key_packages WHERE device_id = ?', $dev{ann}{device_id}), 0, 'her key packages';
is n('SELECT count(*) FROM chat.key_packages WHERE claimed_by_device = ?', $dev{ann}{device_id}), 0, 'and the ones she claimed of others (used once, of no use now)';
is n('SELECT count(*) FROM chat.group_accounts WHERE account_id = ?', $acct{ann}), 0, 'her place in the conversations';
is n('SELECT count(*) FROM chat.rate WHERE account_id = ?', $acct{ann}), 0, 'her rate counters';
is $group->($ab) + $group->($ac), 2, 'a conversation that still has other members stays';
is n('SELECT count(*) FROM chat.reports'), 2, 'the reports still name an account each: kept for the administrator';

# ---- purge bob: the conversation with ann has nobody left; the one with cat stays
$ids->purge($acct{bob});
is $group->($ab), 0, 'ann and bob both purged: their conversation goes at once';
is n('SELECT count(*) FROM chat.messages WHERE group_id = ?', \$ab), 0, 'with its posts';
is n('SELECT count(*) FROM chat.welcomes WHERE group_id = ?', \$ab), 0, 'and its Welcomes';
is $group->($bc), 1, 'bob and cat\'s conversation stays (cat is in it)';
is n('SELECT count(*) FROM chat.reports'), 1, 'ann\'s report of bob names nobody now: it goes; cat\'s of bob stays';

# ---- purge cat: nothing of the three is left
$ids->purge($acct{cat});
is n('SELECT count(*) FROM chat.groups'), 0, 'every member purged: no conversation row is left';
is n('SELECT count(*) FROM chat.' . $_), 0, "and nothing in chat.$_" for qw(messages welcomes group_members member_spans group_accounts reports known blocks);
is n('SELECT count(*) FROM chat.devices'), 1, 'dan\'s device is all that is left';
is n('SELECT count(*) FROM chat.key_packages WHERE device_id = ?', $dev{dan}{device_id}), 4, 'with its key packages';

# ---- an account deleted another way (no purge hook): the minute's clean-up finds what it left
$acct{eve} = $mk->('eve@example.com');
$dev{eve} = $s->device_add($acct{eve}, kind => 'cli', label => 'eve');
$s->kp_upload($dev{eve}, [ ct(279) ], ct(279));
$acct{fay} = $mk->('fay@example.com');
$dev{fay} = $s->device_add($acct{fay}, kind => 'cli', label => 'fay');
$s->kp_upload($dev{fay}, [ ct(279) ], ct(279));
my $ed = $conv->(eve => 'dan');
my $ef = $conv->(eve => 'fay');
sq(q{INSERT INTO chat.attachments (attachment_id, uploader_device, group_id, size, drive_blob) VALUES (?, ?, ?, 10, 'blob-x')}, 'x' x 22, $dev{eve}{device_id}, \$ef);
$dbh->do('DELETE FROM identity.accounts WHERE account_id IN (?, ?)', undef, $acct{eve}, $acct{fay});
is $group->($ef), 1, 'eve and fay deleted without the purge: their conversation row stays for now';
my @gone;
my $p = $s->prune(retention_days => 30, attachment_gone => sub ($r) { push @gone, $r->{drive_blob} });
is $p->{groups}, 1, 'the clean-up deletes the conversation nobody is in';
is $group->($ef), 0, 'it is gone';
is_deeply \@gone, ['blob-x'], 'its attachment went through the hook (the blob is deleted there)';
is $group->($ed), 1, 'eve and dan\'s stays: dan is in it';
is n('SELECT count(*) FROM chat.key_packages WHERE device_id = ? AND claimed_at IS NOT NULL AND NOT last_resort', $dev{dan}{device_id}), 0, 'dan\'s key package eve claimed goes';
is_deeply $s->prune(retention_days => 30), { acked => 0, old => 0, welcomes => 0, rate => 0, attachments => 0, groups => 0, key_packages => 0, reports => 0 }, 'a second run: nothing more';

# ---- a conversation whose only traces are kept spans waits for them
my $g = ct(16);
sq(q{INSERT INTO chat.groups (group_id, epoch) VALUES (?, 3)}, \$g);
sq(q{INSERT INTO chat.member_spans (group_id, device_id, joined_seq, left_seq) VALUES (?, ?, 1, 2)}, \$g, $dev{dan}{device_id});
$s->leftovers;
is $group->($g), 1, 'a kept span holds the conversation';
sq(q{DELETE FROM chat.member_spans WHERE group_id = ?}, \$g);
is $s->leftovers->{groups}, 1, 'once it goes, the conversation goes';

$pg->{stop}->();
done_testing;
