# Hearth Chat's relay store (Hearth::Chat::Store, schema chat/001) on a throwaway PostgreSQL: devices, the key package
# directory, conversations, the order of commits (409 on a stale epoch), messages (epoch lag, idempotent client_id),
# delivery (a cursor per device, never past a removal, never to a non-member, never one's own posts), acks and the
# clean-up -- and the no-plaintext rule: a canary string the "clients" never encrypt here is still nowhere in a dump of
# the schema, because the store only ever holds the bytes it was handed (the sandbox proof sends real MLS ciphertext).
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use Pg;
use Hearth::Chat::Store;

my $pg = Pg::start(modules => [qw(identity chat)]) or plan skip_all => $Pg::why;
my $dbh = $pg->{dbh};
my $s = Hearth::Chat::Store->new(dbh => $dbh, epoch_lag => 2, max_body => 4096, max_message => 4096);
my $mk = sub ($email) { my ($id) = $dbh->selectrow_array('INSERT INTO identity.accounts (email) VALUES (?) RETURNING account_id', undef, $email); $id };
my ($ann, $bob, $cat, $dan) = map { $mk->($_) } qw(ann@example.com bob@example.com cat@example.com dan@example.com);
sub refused :prototype(&$$) ($code, $status, $what) { my $r = eval { $code->(); 1 } ? undef : $@; is ref $r eq 'HASH' ? $r->{status} : "lived ($r)", $status, $what; return $r }

# a stand-in for ciphertext: random bytes (what a client posts is opaque to the store either way)
sub ct ($n = 300) { open my $fh, '<:raw', '/dev/urandom' or die; my $b; read $fh, $b, $n; return $b }
my $gid = ct(16);

# ---- devices
my $a1 = $s->device_add($ann, label => 'laptop', kind => 'cli');
like $a1->{device_id}, qr/^[A-Za-z0-9_-]{22}$/, 'a device id: 22 characters of base64url, made by the server';
my $b1 = $s->device_add($bob, label => 'phone', kind => 'android');
my $b2 = $s->device_add($bob, kind => 'web');
my $c1 = $s->device_add($cat, kind => 'ios');
refused { $s->device_add($ann, kind => 'fax') } 400, 'an unknown kind';
is scalar($s->devices($bob)), 2, 'bob has two devices';
ok !$s->device_for($ann, $b1->{device_id}), 'a device of another account is nobody\'s here';
is $s->device_for($bob, $b1->{device_id})->{label}, 'phone';

# ---- key packages
my $kp = sub ($dev, $n) { $s->kp_upload($dev, [ map { ct(279) } 1 .. $n ], ct(279)) };
is $kp->($b1, 3)->{count}, 3, 'three free key packages and a last resort';
$kp->($b2, 1); $kp->($c1, 2); $kp->($a1, 1);
refused { $s->kp_upload($b1, [ 'x' x 10 ]) } 400, 'a key package of 10 bytes is no key package';
is_deeply $s->kp_count($b1), { count => 3, last_resort => 1 };
my $claim = $s->kp_claim($a1, [ 'BOB@example.com', 'nobody@example.com' ]);
is scalar @{ $claim->{key_packages} }, 2, 'one per device of bob';
is_deeply [ sort map { $_->{device_id} } @{ $claim->{key_packages} } ], [ sort $b1->{device_id}, $b2->{device_id} ], 'both of bob\'s devices';
is_deeply $claim->{missing}, ['nobody@example.com'], 'an unknown address is missing, nothing more said';
is $s->kp_count($b1)->{count}, 2, 'handed out once';
my $lr = $s->kp_claim($a1, ['bob@example.com']);
ok((grep { $_->{device_id} eq $b2->{device_id} && $_->{last_resort} } @{ $lr->{key_packages} }), 'b2 has none left: its last resort');
ok((grep { $_->{device_id} eq $b1->{device_id} && !$_->{last_resort} } @{ $lr->{key_packages} }), '...b1 still a fresh one');
# the last resort goes to one claimer once an hour (chat 003; the review's finding 4: it went again and again)
my $e = refused { $s->kp_claim($a1, ['bob@example.com']) } 429, 'bob\'s last resort again within the hour: refused';
like $e->{error}, qr/had their last one this hour/, '...in words'; ok $e->{retry_after} >= 1, '...with the seconds to wait';
is $s->kp_count($b1)->{count}, 1, 'and nothing of that call was handed out (b1 keeps its one)';
$dbh->do(q{DELETE FROM chat.claims WHERE what = 'last_resort'});
ok((grep { $_->{last_resort} } @{ $s->kp_claim($a1, ['bob@example.com'])->{key_packages} }), 'the next hour: the last resort again');
is $s->kp_count($b1)->{count}, 0, 'b1\'s last fresh one went with it';
my $own = $s->kp_claim($a1, ['ann@example.com']);
is_deeply $own->{missing}, ['ann@example.com'], 'the claiming device never gets its own';

# ---- a conversation: ann (a1) with bob's two devices
my %w = map { $_ => ct(500) } ($b1->{device_id}, $b2->{device_id});
refused { $s->create($a1, $gid, epoch => 1, devices => [ $b1->{device_id} ], welcomes => \%w) } 400, 'a Welcome for a device not being added';
refused { $s->create($a1, $gid, epoch => 1, devices => [ $b1->{device_id}, $b2->{device_id} ], welcomes => { $b1->{device_id} => 'w' }) } 400, 'a device without its Welcome';
refused { $s->create($a1, 'short', epoch => 1, devices => [ $b1->{device_id} ], welcomes => { $b1->{device_id} => 'w' }) } 400, 'an id of 5 bytes';
my $made = $s->create($a1, $gid, epoch => 1, devices => [ $b1->{device_id}, $b2->{device_id} ], welcomes => \%w);
is $made->{epoch}, 1, 'made at epoch 1';
refused { $s->create($a1, $gid, epoch => 1, devices => [ $b1->{device_id} ], welcomes => { $b1->{device_id} => 'w' }) } 409, 'the same id twice';
my $conv = $s->conversation($b1, $gid);
is_deeply [ sort map { $_->{address} } @{ $conv->{members} } ], [ qw(ann@example.com bob@example.com bob@example.com) ], 'three member devices, two accounts';
ok !$s->conversation($c1, $gid), 'cat is not in it: nothing of it';

# bob's devices get their Welcomes; ann gets nothing of her own
my $ch = $s->changes($b1, 0);
is_deeply [ map { $_->{kind} } @{ $ch->{items} } ], ['welcome'], 'b1: its Welcome';
is $ch->{items}[0]{body}, $w{ $b1->{device_id} }, 'the bytes as posted';
is scalar @{ $s->changes($a1, 0)->{items} }, 0, 'the creator: nothing to fetch';

# ---- messages
my $m1 = $s->send_message($a1, $gid, epoch => 1, body => ct(256), client_id => 'cid-0000001');
my $again = $s->send_message($a1, $gid, epoch => 1, body => ct(256), client_id => 'cid-0000001');
is $again->{seq}, $m1->{seq}, 'the same client_id again: the first post\'s number, nothing stored twice';
ok $again->{duplicate}, 'said to be a repeat';
refused { $s->send_message($c1, $gid, epoch => 1, body => ct(), client_id => 'cid-0000009') } 404, 'a non-member may not post';
refused { $s->send_message($a1, $gid, epoch => 2, body => ct(), client_id => 'cid-0000002') } 409, 'an epoch the conversation has not reached';
refused { $s->send_message($a1, $gid, epoch => 1, body => 'x' x 5000, client_id => 'cid-0000003') } 413, 'over max_message';
{
    # an application message's own cap (max_message, 256 KiB by default) is smaller than a commit's or a Welcome's (max_body)
    my $t = Hearth::Chat::Store->new(dbh => $dbh, max_body => 8192, max_message => 2048);
    refused { $t->send_message($a1, $gid, epoch => 1, body => 'x' x 3000, client_id => 'cid-0000003') } 413, 'a 3000-byte message over max_message 2048';
    like +(refused { $t->commit($a1, $gid, epoch => 1, body => ct(9000)) } 413, 'a 9000-byte commit over max_body 8192')->{error}, qr/limit of 8192/, '...a commit is held to max_body';
    $t = Hearth::Chat::Store->new(dbh => $dbh, max_body => 1000);
    refused { $t->send_message($a1, $gid, epoch => 1, body => 'x' x 1500, client_id => 'cid-0000003') } 413, 'max_message is never more than max_body';
}
$s->send_message($b1, $gid, epoch => 1, body => ct(256), client_id => 'cid-b100001');
$ch = $s->changes($b2, 0);
is_deeply [ map { $_->{kind} } @{ $ch->{items} } ], [ qw(welcome app app) ], 'b2: the Welcome, ann\'s message, b1\'s';
is $s->changes($b1, $ch->{items}[0]{seq})->{items}[0]{sender_device}, $a1->{device_id}, 'b1 gets ann\'s, not its own';
is scalar(grep { ($_->{sender_device} // '') eq $b1->{device_id} } @{ $s->changes($b1, 0)->{items} }), 0, 'never its own post back';
my $page = $s->changes($b2, 0, 2);
ok $page->{more}, 'a page of 2: more to come'; is scalar @{ $page->{items} }, 2;
is $s->changes($b2, $page->{cursor})->{items}[0]{seq}, $ch->{items}[2]{seq}, 'the cursor goes on from there';

# ---- commits: add cat, then a stale commit (409), then remove b2
my $cw = { $c1->{device_id} => ct(400) };
my $add = $s->commit($b1, $gid, epoch => 1, body => ct(600), added => [ $c1->{device_id} ], welcomes => $cw);
is $add->{epoch}, 2, 'the conversation is at epoch 2';
my $stale = refused { $s->commit($a1, $gid, epoch => 1, body => ct(600), removed => [ $b2->{device_id} ]) } 409, 'a commit made at epoch 1 now: 409';
is $stale->{epoch}, 2, '...with the epoch now'; is $stale->{error}, 'the conversation moved on';
refused { $s->commit($a1, $gid, epoch => 2, body => ct(600), added => [ $c1->{device_id} ], welcomes => { $c1->{device_id} => 'w' }) } 409, 'cat is in it already';
refused { $s->commit($a1, $gid, epoch => 2, body => ct(600), removed => [ $a1->{device_id} ]) } 400, 'a device never removes itself by commit';
refused { $s->commit($c1, $gid . 'x', epoch => 2, body => ct(600)) } 404, 'no such conversation';
my $c_ch = $s->changes($c1, 0);
is_deeply [ map { $_->{kind} } @{ $c_ch->{items} } ], ['welcome'], 'cat: her Welcome, nothing from before she joined (not even the commit that added her)';
my $old_msg = $s->send_message($a1, $gid, epoch => 1, body => ct(256), client_id => 'cid-0000004');
ok $old_msg->{seq}, 'a message one epoch back is accepted (epoch_lag 2)';
my $rm = $s->commit($a1, $gid, epoch => 2, body => ct(600), removed => [ $b2->{device_id} ]);
my $after = $s->send_message($a1, $gid, epoch => 3, body => ct(256), client_id => 'cid-0000005');
my @b2 = @{ $s->changes($b2, 0, 500)->{items} };
is $b2[-1]{seq}, $rm->{seq}, 'b2 receives up to the commit that removed it ...';
is $b2[-1]{kind}, 'commit'; is_deeply $b2[-1]{removed_devices}, [ $b2->{device_id} ], '... which says so in clear';
ok !(grep { $_->{seq} == $after->{seq} } @b2), '... and nothing past it';
refused { $s->send_message($b2, $gid, epoch => 3, body => ct(), client_id => 'cid-b200001') } 404, 'a removed device may not post';
refused { $s->commit($b2, $gid, epoch => 3, body => ct()) } 404, 'nor commit';
ok !$s->conversation($b2, $gid), 'nor see the conversation';
ok((grep { $_->{seq} == $after->{seq} } @{ $s->changes($c1, 0)->{items} }), 'cat gets it');
refused { $s->send_message($a1, $gid, epoch => 0, body => ct(), client_id => 'cid-0000006') } 409, 'three epochs back: too far (epoch_lag 2)';

# ---- revoking a device
$s->device_revoke($bob, $b1->{device_id});
ok $s->device_for($bob, $b1->{device_id})->{revoked_at}, 'revoked';
is $s->kp_count($b1)->{count}, 0, 'its key packages went with it';
refused { $s->device_revoke($bob, $b1->{device_id}) } 409, 'twice';
refused { $s->create($a1, ct(16), epoch => 1, devices => [ $b1->{device_id} ], welcomes => { $b1->{device_id} => 'w' }) } 409, 'nobody adds a removed device';

# ---- ack and clean-up
my $c_all = $s->changes($c1, 0, 500);
is $s->ack($c1, $c_all->{cursor})->{acked}, $c_all->{cursor}, 'acked';
is scalar(@{ $s->changes($c1, 0)->{items} }) && (grep { $_->{kind} eq 'welcome' } @{ $s->changes($c1, 0)->{items} }) ? 1 : 0, 0, 'cat\'s Welcome is gone once acked';
is $s->ack($c1, 1)->{acked}, $c_all->{cursor}, 'a cursor never goes back';
refused { $s->ack($c1, 999999999) } 400, 'a cursor ahead of the realm';
my $before = $s->counts->{posts};
$s->ack($a1, $c_all->{cursor});
my $p = $s->prune(retention_days => 30);
ok $p->{acked} >= 1, "posts every member device has acked are deleted ($p->{acked})";
ok $s->counts->{posts} < $before, 'fewer posts stored';
my $cnt = $s->counts;
is_deeply [ sort keys %$cnt ], [ sort qw(devices conversations posts stored_bytes key_packages) ], 'the counts: numbers only';

# ---- the no-plaintext rule: a dump of the whole schema holds no readable text of a message. The store was only ever
# handed random bytes above; this sends the canary the way a client never would (as a "body") through a second
# conversation, then checks the check: it finds it (the test is not vacuous), and finds nothing else.
my $canary = 'HEARTH-PLAINTEXT-CANARY-' . join('', map { ('a' .. 'z')[rand 26] } 1 .. 12);
my $dump = sub { my $out = ''; for my $t (qw(identities devices key_packages groups group_members messages welcomes cursors attachments links push settings reports)) {
    my $sth = $dbh->prepare("SELECT * FROM chat.$t"); $sth->execute; while (my $r = $sth->fetchrow_arrayref) { $out .= join("\x1f", map { $_ // '' } @$r) . "\n" } } return $out };
unlike $dump->(), qr/\Q$canary\E/, 'no canary anywhere in the chat schema';
my $g2 = ct(16);
my $dk = $s->device_add($dan, kind => 'cli'); $kp->($dk, 1);
$s->create($a1, $g2, epoch => 1, devices => [ $dk->{device_id} ], welcomes => { $dk->{device_id} => ct(300) });
$s->send_message($a1, $g2, epoch => 1, body => "plaintext would look like this: $canary", client_id => 'cid-canary1');
like $dump->(), qr/\Q$canary\E/, 'the dump would show a plaintext body (so the check above is real)';

$pg->{stop}->();
done_testing;
