package Hearth::API::Admin;
use v5.36;
use JSON::PP ();
use Hearth::Util ();
use Hearth::Identity::Password ();
use Hearth::Identity::Account ();
use Hearth::Identity::Admin ();
use Hearth::Fleet::Overview ();
use Hearth::API::Account ();

# The administrator's half of the API (docs/api.md): every page and every button of the admin page at
# login.<base_domain>/admin (docs/login.md "The admin page"), as JSON. register($app) adds the abilities with
# $app->ability(...); every one is for an account with the admin role holding an admin token (who => admin). The logic
# is the admin page's -- Hearth::Identity::Admin (the words, the delete walk, the limits, the requests a button queues,
# the Features reads), Hearth::Identity::Store, Hearth::Fleet::Requests -- so a button and a call do the same thing.
# An account in a path (<id>) is its numeric id, or its address.
#
#   GET    /api/v1/admin/accounts                     list-accounts: ?q= the search the page's box uses (address or name); without q the
#                                                     active and suspended accounts, ?archived=1 the archived ones, ?all=1 everyone; ?limit=
#   GET    /api/v1/admin/accounts/<id>                show-account: what the account page shows (roles, status, limits, use, sessions,
#                                                     addresses, the last sign-in, whether a password is set)
#   POST   /api/v1/admin/accounts/invite              invite: {email, name, admin, link, mail} -> 201 the account and its invitation link
#   POST   /api/v1/admin/accounts/<id>/status         set-status: {status: active|suspended|archived} -- Suspend/Unsuspend, Archive/Restore
#   POST   /api/v1/admin/accounts/<id>/password       set-password: {password} sets it (their sessions end), {reset_link: true} answers a
#                                                     reset link (an invitation link for an account without a password), {mail: true} mails it
#   POST   /api/v1/admin/accounts/<id>/roles          grant-role: {role}
#   DELETE /api/v1/admin/accounts/<id>/roles/<role>   revoke-role
#   PUT    /api/v1/admin/accounts/<id>/limits         set-limits: {mail, drive} sizes as the page takes them ("500M", "2G", 0, "default")
#   DELETE /api/v1/admin/accounts/<id>                delete-account: body {email} must be the account's; the purge requests follow
#   GET    /api/v1/admin/fleet                        fleet: the overview, as /admin/fleet.json answers it
#   GET    /api/v1/admin/fleet/nodes/<name>           fleet-node: one node's row (by hostname or address) with its problem lines
#   GET    /api/v1/admin/fleet/problems               fleet-problems: the problem lines and the floating addresses
#   GET    /api/v1/admin/fleet/features               fleet-features: one card per feature, from the overview and the facts
#   GET    /api/v1/admin/fleet/certificates           fleet-certificates: the bundles and every node's certificates
#   GET    /api/v1/admin/fleet/backups                fleet-backups: per node, the last archive and the repository
#   GET    /api/v1/admin/fleet/mail                   fleet-mail: per node, the queue, the mailboxes, DKIM, the vip
#   GET    /api/v1/admin/fleet/upgrades               fleet-upgrades: every node's hearthd and the apt candidate
#   GET    /api/v1/admin/requests                     list-requests: the queue, newest first (?state=, ?kind=, ?limit=)
#   POST   /api/v1/admin/requests                     add-request: {kind, ...} -> 201 -- fleet.upgrade, certificates.renew {bundle, force},
#                                                     backup.run {node}, mail|drive|calendar.purge-account {account, account_id}
#   POST   /api/v1/admin/requests/<id>/cancel         cancel-request: a queued one
#   GET    /api/v1/admin/activity                     admin-activity: the audit log in words (?q= one address, ?limit=, ?before=)
#
# Without the fleet.requests table (nodes before 0.89.0) the requests abilities answer 503 with the page's sentence.

*blocklinks = \&Hearth::API::Account::blocklinks; *quotas = \&Hearth::API::Account::quotas; *requests = \&Hearth::API::Account::requests;
*body = \&Hearth::API::Account::body; *iso = \&Hearth::API::Account::iso; *jbool = \&Hearth::API::Account::jbool; *limit_param = \&Hearth::API::Account::limit_param;

use constant NO_QUEUE => 'the request queue is not set up on this suite yet (it needs hearthd 0.89.0 on the nodes and the fleet feature with a database)';
my $ADDRESS = qr/^[^\s@]+@[^\s@]+\.[^\s@]+$/;
my %STATUS_IN = (active => 'active', suspended => 'disabled', disabled => 'disabled', archived => 'archived');

# the fleet overview as the page reads it: the suite's database, else the file here (Hearth::Fleet::Overview::load)
sub overview ($app) { return scalar Hearth::Fleet::Overview::load(store => Hearth::API::Account::fleet_store($app), path => Hearth::Fleet::Overview::file()) }
# the facts the nodes wrote, or none without the requests table
sub facts ($app) { my $rq = requests($app); return [ $rq ? eval { $rq->facts } : () ] }
# the suite's mailer (invitations, reset links); a test sets $app->{api_mailer}
sub mailer ($app) { return $app->{api_mailer} //= do { require Hearth::Mailer; Hearth::Mailer->for_suite($app->hearth) } }
sub login_base ($app) { return 'https://login.' . $app->base_domain }

# the account a path names (<id>: a number or an address), never a deprovisioned one; undef with a 404 rendered
sub target ($c) {
    my $id = $c->param('id') // '';
    my $store = $c->app->identity;
    my $a = $id =~ /^\d+$/ ? eval { $store->find_by_id($id) } : Hearth::Identity::Admin::target($store, $id);
    $a = undef if $a && $a->{status} eq 'deleted';
    return $a // $c->api_error(404, 'no such account');
}
# an account row for a list: the page's columns
sub account_item ($a) {
    return { account_id => $a->{account_id} + 0, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, status_word => Hearth::Identity::Admin::status_word($a->{status}),
             roles => [ ref $a->{roles} eq 'ARRAY' ? @{ $a->{roles} } : grep { length } split /,/, ($a->{roles} // '') ], created_at => iso($a->{created_at}) };
}
# the account page's view of one account
sub account_view ($c, $a) {
    my $app = $c->app; my $store = $app->identity;
    my @roles = eval { $store->roles_of($a->{account_id}) };
    my @sessions = eval { $store->sessions_of($a->{account_id}) };
    my @audit = eval { $store->audit_rows(email => $a->{email}, limit => 200) };
    my ($last) = grep { ($_->{event} // '') =~ /^login\.(ok|basic)$/ } @audit;
    my $domains = Hearth::API::Account::mail_domains($app);
    my $own = Hearth::Identity::Account::own_domain($a->{email}, $domains);
    my @masked = Hearth::Identity::Account::masked_addresses($store, $a->{account_id}, own_domain => $own, blocklinks => blocklinks($app));
    return { %{ account_item({ %$a, roles => \@roles }) }, recovery_email => $a->{recovery_email}, disabled_at => iso($a->{disabled_at}), archived_at => iso($a->{archived_at}),
             has_password => jbool(eval { $store->password_hash($a->{account_id}) }), sessions => scalar @sessions, last_login => iso($last ? $last->{at} : undef),
             domain => $own, addresses => scalar @masked, blocked => scalar(grep { $_->{state} eq 'blocked' } @masked),
             Hearth::API::Account::limits_and_usage($app, $a->{account_id}), recent => [ map { Hearth::API::Account::activity_item($_) } @audit[0 .. ($#audit < 9 ? $#audit : 9)] ] };
}
# a request row for the list: the page's words, the times as ISO 8601
sub request_item ($r) {
    my $row = Hearth::Identity::Admin::request_row($r);
    return { map { $_ => ($_ =~ /_at$/ ? iso($row->{$_}) : $row->{$_}) } grep { $_ ne 'args_text' } keys %$row };
}
sub no_overview ($c) { return $c->api_error(404, 'no fleet overview yet: no master of this suite has refreshed it (on a master -- sudo hearth fleet key, fleet.nodes in the config -- hearth-fleet-refresh.timer keeps it every minute in the suite\'s database, where every login node reads it)') }

sub register ($class, $app) {
    # ---- accounts -------------------------------------------------------------------------------------------------
    $app->ability(
        id => 'list-accounts', title => 'Find accounts', method => 'GET', path => '/admin/accounts', who => 'admin',
        summary => 'Search the accounts by address or name, or list them by status.',
        description => 'With q, the search the admin page\'s box uses: accounts whose address or name contains the text, the ones whose address starts with it first (deprovisioned accounts only with all=1). Without q: the active and suspended accounts; archived=1 the archived ones alone; all=1 everyone. The page itself never lists every account -- that list grows for ever -- so prefer q.',
        params => [ { name => 'q', in => 'query', about => 'Text of an address or a name.', example => 'ann' }, { name => 'archived', in => 'query', about => '1: the archived accounts alone.', example => '1' },
                    { name => 'all', in => 'query', about => '1: every account, deprovisioned ones too.', example => '1' }, { name => 'limit', in => 'query', about => 'How many, 50 by default, 500 at most.', example => '50' } ],
        response => '{"items": [{"account_id": 12, "email": "ann@example.com", "display_name": "Ann", "status": "active", "status_word": "active", "roles": ["admin", "user"], "created_at": "2026-12-01T09:00:00Z"}], "total": 1, "counts": {"active": 8, "disabled": 1, "archived": 0, "deleted": 2}}',
        handler => sub ($c) {
            my $store = $c->app->identity;
            my $q = $c->param('q') // ''; $q =~ s/^\s+|\s+$//g;
            my $limit = limit_param($c, 50, 500);
            my $rows = length $q ? eval { $store->search($q, limit => $limit, all => (Hearth::Util::bool($c->param('all')) ? 1 : 0)) }
                     : Hearth::Util::bool($c->param('archived')) ? eval { $store->list(status => 'archived') }
                     : Hearth::Util::bool($c->param('all')) ? eval { $store->list(all => 1) } : eval { $store->list };
            $rows //= [];
            my $total = scalar @$rows;
            splice @$rows, $limit if @$rows > $limit;
            return $c->render(json => { items => [ map { account_item($_) } @$rows ], total => $total, counts => (eval { $store->counts } // {}) });
        });
    $app->ability(
        id => 'show-account', title => 'Show an account', method => 'GET', path => '/admin/accounts/#id', who => 'admin',
        summary => 'What the admin page shows of one account.',
        description => 'Who it is, its status in words with its stamp, roles, since when, the last sign-in, open sessions, whether a password is set, the recovery address, its own domain and how many addresses and blocks it has, its mailbox and drive limits and use, and its ten most recent audit rows.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "display_name": "Ann", "status": "active", "status_word": "active", "roles": ["user"], "created_at": "2026-12-01T09:00:00Z", "recovery_email": null, "disabled_at": null, "archived_at": null, "has_password": true, "sessions": 1, "last_login": "2026-12-23T10:40:12Z", "domain": "ann.example.com", "addresses": 4, "blocked": 1, "limits": {"mail": {"limit_mb": 1048576, "own_limit": false, "over": false}}, "usage": {}, "recent": []}',
        handler => sub ($c) { my $a = target($c) or return; return $c->render(json => account_view($c, $a)) });
    $app->ability(
        id => 'invite', title => 'Invite someone', method => 'POST', path => '/admin/accounts/invite', who => 'admin', status => 201,
        summary => 'A new account without a password, and its invitation link.',
        description => 'The account is made at once (active, the user role, the admin role too with admin: true); the person sets a password through the link, which works once, for features.login.invite_days days. The link is mailed to the new address unless link: true asks for it in the answer instead (hand it over yourself); mail: true with link: true does both. An address that exists already answers 409.',
        params => [ { name => 'email', in => 'body', required => 1, about => 'The new account\'s address.', example => 'new@example.com' }, { name => 'name', in => 'body', about => 'The display name.', example => 'New Person' },
                    { name => 'admin', in => 'body', about => 'true: the admin role too.', example => 'false' }, { name => 'link', in => 'body', about => 'true: answer the invitation link instead of mailing it.', example => 'true' },
                    { name => 'mail', in => 'body', about => 'With link: true, mail it as well.', example => 'false' } ],
        response => '{"account_id": 13, "email": "new@example.com", "display_name": "New Person", "roles": ["user"], "link": "https://login.example.com/reset/...", "mailed": false, "expires_in_days": 7}',
        handler => sub ($c) {
            my $me = $c->api_current; my $app = $c->app; my $store = $app->identity;
            my $b = body($c) // return;
            my $email = lc(ref $b->{email} ? '' : $b->{email} // ''); $email =~ s/^\s+|\s+$//g;
            my $name = ref $b->{name} ? '' : $b->{name} // ''; $name =~ s/^\s+|\s+$//g;
            my $admin = Hearth::Util::bool($b->{admin});
            return $c->api_error(400, "'$email' is not an email address") unless $email =~ $ADDRESS;
            return $c->api_error(409, "$email exists already") if $store->find($email) || $store->find_alias($email);
            my $id = eval { $store->create(email => $email, display_name => (length $name ? $name : undef), secret_hash => undef, roles => [ 'user', ($admin ? 'admin' : ()) ]) };
            return $c->api_error(500, "$email could not be added: " . Hearth::Util::errmsg($@)) unless defined $id;
            my (undef, $days) = Hearth::Identity::Admin::link_life($app->hearth);
            my $raw = $store->create_token($id, 'invite', $days * 24);
            my $link = login_base($app) . "/reset/$raw";
            my $a = { account_id => $id, email => $email, display_name => (length $name ? $name : undef) };
            my $want_link = Hearth::Util::bool($b->{link});
            my ($mailed, $mail_error) = (0, undef);
            if (!$want_link || Hearth::Util::bool($b->{mail})) {
                eval { mailer($app)->send(to => $email, Hearth::Identity::Admin::invite_mail($app->base_domain, $a, $link, $days, login_base($app) . '/login')); $mailed = 1 }
                    or do { $mail_error = Hearth::Util::errmsg($@); eval { $store->mail_failed($id, 'invite', $mail_error) } };
            }
            $c->audit('account.invited', account_id => $id, email => $email, by => $me->{email}, admin => jbool($admin), mailed => jbool($mailed));
            return $c->render(json => { account_id => $id + 0, email => $email, display_name => $a->{display_name}, roles => [ 'user', ($admin ? 'admin' : ()) ],
                                        link => (($want_link || !$mailed) ? $link : undef), mailed => jbool($mailed), (defined $mail_error ? (mail_error => $mail_error) : ()), expires_in_days => $days }, status => 201);
        });
    $app->ability(
        id => 'set-status', title => 'Suspend, archive or restore an account', method => 'POST', path => '/admin/accounts/#id/status', who => 'admin',
        summary => 'What the page\'s Suspend/Unsuspend and Archive/Restore buttons do.',
        description => 'suspended: signed out everywhere; sign-in, IMAP, SMTP and delivery to it and its addresses are refused; everything kept. archived: the same lock, meant to stay, out of the day-to-day lists. active: back in. You cannot suspend or archive your own account (400).',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' }, { name => 'status', in => 'body', required => 1, about => 'active, suspended or archived.', example => 'suspended' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "status": "disabled", "status_word": "suspended", "said": "ann@example.com is suspended: signed out everywhere; sign-in and mail are refused until unsuspended."}',
        handler => sub ($c) {
            my $me = $c->api_current; my $a = target($c) or return;
            my $b = body($c) // return;
            my $to = $STATUS_IN{ lc(ref $b->{status} ? '' : $b->{status} // '') } or return $c->api_error(400, 'status must be active, suspended or archived');
            return $c->api_error(400, 'you cannot ' . ($to eq 'disabled' ? 'suspend' : 'archive') . ' your own account') if $a->{account_id} == $me->{account_id} && $to ne 'active';
            my $was = $a->{status};
            eval { $c->app->identity->set_status($a->{account_id}, $to); 1 } or return $c->api_error(500, 'the status could not be changed: ' . Hearth::Util::errmsg($@));
            my %said = (active   => ($was eq 'archived' ? 'is restored: active again, back in the lists.' : 'is active again: they can sign in and get mail.'),
                        disabled => 'is suspended: signed out everywhere; sign-in and mail are refused until unsuspended.',
                        archived => 'is archived: locked out like a suspended account, everything kept, out of the lists. Restore brings it back.');
            return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, status => $to, status_word => Hearth::Identity::Admin::status_word($to), said => "$a->{email} $said{$to}" });
        });
    $app->ability(
        id => 'set-password', title => 'Set a password or make a reset link', method => 'POST', path => '/admin/accounts/#id/password', who => 'admin',
        summary => 'Set an account\'s password (their sessions end), or answer a reset link.',
        description => 'With password: set, at least 10 characters, every session of the account signed out. With reset_link: true, a link the person sets a new password through -- a reset link (features.login.reset_hours) for an account with a password, an invitation link (invite_days) for one without; mail: true mails it to them as well. The link is answered either way.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' }, { name => 'password', in => 'body', about => 'The new password, 10 characters or more.', example => 'a long new password' },
                    { name => 'reset_link', in => 'body', about => 'true: make a link instead.', example => 'true' }, { name => 'mail', in => 'body', about => 'With reset_link: mail it too.', example => 'false' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "link": "https://login.example.com/reset/...", "kind": "reset", "expires_in": "2 hours", "mailed": false}',
        handler => sub ($c) {
            my $me = $c->api_current; my $app = $c->app; my $store = $app->identity; my $a = target($c) or return;
            my $b = body($c) // return;
            if (Hearth::Util::bool($b->{reset_link})) {
                my ($hours, $days) = Hearth::Identity::Admin::link_life($app->hearth);
                my $kind = eval { $store->password_hash($a->{account_id}) } ? 'reset' : 'invite';
                my $raw = $store->create_token($a->{account_id}, $kind, $kind eq 'reset' ? $hours : $days * 24);
                my $link = login_base($app) . "/reset/$raw";
                my $life = $kind eq 'reset' ? "$hours hours" : "$days days";
                my ($mailed, $mail_error) = (0, undef);
                if (Hearth::Util::bool($b->{mail})) {
                    eval { mailer($app)->send(to => $a->{email}, $kind eq 'reset' ? Hearth::Identity::Admin::reset_mail($app->base_domain, $a, $link, $hours) : Hearth::Identity::Admin::invite_mail($app->base_domain, $a, $link, $days, login_base($app) . '/login')); $mailed = 1 }
                        or do { $mail_error = Hearth::Util::errmsg($@); eval { $store->mail_failed($a->{account_id}, $kind, $mail_error) } };
                }
                return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, link => $link, kind => $kind, expires_in => $life, mailed => jbool($mailed), (defined $mail_error ? (mail_error => $mail_error) : ()) });
            }
            my $pw = ref $b->{password} ? '' : $b->{password} // '';
            return $c->api_error(400, 'the new password must be at least 10 characters (or ask for a reset_link)') if length($pw) < 10;
            $store->set_password($a->{account_id}, Hearth::Identity::Password::hash($pw));
            $store->delete_other_sessions($a->{account_id}, '');
            $c->audit('password.set', account_id => $a->{account_id}, by => $me->{email});
            return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, password_set => JSON::PP::true, said => "Password set for $a->{email}; their sessions were signed out." });
        });
    $app->ability(
        id => 'grant-role', title => 'Grant a role', method => 'POST', path => '/admin/accounts/#id/roles', who => 'admin',
        summary => 'Give an account a role (admin, user).',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' }, { name => 'role', in => 'body', required => 1, about => 'One of the known roles.', example => 'admin' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "roles": ["admin", "user"]}',
        handler => sub ($c) {
            my $store = $c->app->identity; my $a = target($c) or return;
            my $b = body($c) // return;
            my $role = ref $b->{role} ? '' : $b->{role} // '';
            return $c->api_error(400, "unknown role '$role'") unless grep { $_->{role} eq $role } $store->known_roles;
            $store->grant($a->{account_id}, $role);
            return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, roles => [ $store->roles_of($a->{account_id}) ] });
        });
    $app->ability(
        id => 'revoke-role', title => 'Revoke a role', method => 'DELETE', path => '/admin/accounts/#id/roles/:role', who => 'admin',
        summary => 'Take a role from an account.',
        description => 'You cannot take the admin role from your own account (400).',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' }, { name => 'role', in => 'path', required => 1, about => 'The role.', example => 'admin' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "roles": ["user"]}',
        handler => sub ($c) {
            my $me = $c->api_current; my $store = $c->app->identity; my $a = target($c) or return;
            my $role = $c->param('role') // '';
            return $c->api_error(400, "unknown role '$role'") unless grep { $_->{role} eq $role } $store->known_roles;
            return $c->api_error(400, 'you cannot take the admin role from your own account') if $role eq 'admin' && $a->{account_id} == $me->{account_id};
            $store->revoke($a->{account_id}, $role);
            return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, roles => [ $store->roles_of($a->{account_id}) ] });
        });
    $app->ability(
        id => 'set-limits', title => 'Set the mailbox and drive limits', method => 'PUT', path => '/admin/accounts/#id/limits', who => 'admin',
        summary => 'An account\'s mailbox or drive folder limit, as the page takes them.',
        description => 'Each key given is set: a size ("500M", "2G", "1.5T", a bare number of MB), 0 or "unlimited" for none, "default" for the suite\'s. Dovecot reads a mailbox limit at the next sign-in or delivery, the drive at once. A feature whose tables are not in the suite\'s database answers 400.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' }, { name => 'mail', in => 'body', about => 'The mailbox limit.', example => '2G' }, { name => 'drive', in => 'body', about => 'The drive folder limit.', example => 'default' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "set": {"mail": 2048}, "limits": {"mail": {"limit_mb": 2048, "own_limit": true, "over": false}}, "usage": {}}',
        handler => sub ($c) {
            my $me = $c->api_current; my $app = $c->app; my $a = target($c) or return;
            my $b = body($c) // return;
            my @given = grep { exists $b->{$_} } Hearth::Quotas::features();
            return $c->api_error(400, 'give mail or drive (a size, 0, or default)') unless @given;
            my %set;
            for my $f (@given) {
                my $size = ref $b->{$f} ? '' : $b->{$f} // 'default';
                my $r = eval { Hearth::Identity::Admin::set_limit(quotas($app), $f, $a->{account_id}, $size) } or return $c->api_error(400, lcfirst(Hearth::Util::errmsg($@) =~ s/\.$//r));
                $set{$f} = $r->{default} ? 'default' : $r->{mb};
                $c->audit('limit.set', account_id => $a->{account_id}, by => $me->{email}, feature => $f, limit => $set{$f});
            }
            return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, set => \%set, Hearth::API::Account::limits_and_usage($app, $a->{account_id}) });
        });
    $app->ability(
        id => 'delete-account', title => 'Delete an account', method => 'DELETE', path => '/admin/accounts/#id', who => 'admin',
        summary => 'Delete an account for good, the address typed in the body to confirm.',
        description => 'What the page\'s Delete does: the identity rows go now (status deleted, every session ended, the credentials dropped, the account row purged with its aliases, roles and tokens), and one request per store feature the suite has asks the nodes to remove the mailbox, the drive folder and the calendars within a minute (see list-requests). The body\'s email must be the account\'s address (400 otherwise); your own account cannot be deleted (400). Without the request queue the files stay and the answer names the command.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' }, { name => 'email', in => 'body', required => 1, about => 'The account\'s address, typed to confirm.', example => 'ann@example.com' } ],
        response => '{"deleted": "ann@example.com", "account_id": 12, "queued": ["mail", "drive"], "failed": [], "said": "ann@example.com is deleted: the account, its addresses, roles and sessions are gone now. The mailbox and drive folder are removed by the nodes within a minute: see Requests."}',
        handler => sub ($c) {
            my $me = $c->api_current; my $app = $c->app; my $a = target($c) or return;
            my $b = body($c) // return;
            my $typed = lc(ref $b->{email} ? '' : $b->{email} // ''); $typed =~ s/^\s+|\s+$//g;
            return $c->api_error(400, "the body's email must be the account's address, $a->{email}, to confirm the deletion") unless $typed eq lc $a->{email};
            return $c->api_error(400, 'you cannot delete your own account') if $a->{account_id} == $me->{account_id};
            my $rq = requests($app);
            my @features = Hearth::Identity::Admin::store_features(overview($app), quotas($app));
            my $r = eval { Hearth::Identity::Admin::delete_account(store => $app->identity, requests => $rq, account => $a, features => \@features, asked_by => $me->{email}) }
                or return $c->api_error(500, lcfirst Hearth::Util::errmsg($@));
            return $c->api_error(500, "$a->{email} is deleted and locked out, but its rows could not be removed: $r->{purge_error}") if defined $r->{purge_error};
            return $c->render(json => { deleted => $a->{email}, account_id => $a->{account_id} + 0, queued => $r->{queued}, failed => $r->{failed}, said => Hearth::Identity::Admin::delete_words($a, $r, \@features, $rq ? 1 : 0) });
        });
    # ---- the fleet -------------------------------------------------------------------------------------------------
    $app->ability(
        id => 'fleet', title => 'Show the fleet', method => 'GET', path => '/admin/fleet', who => 'admin',
        summary => 'The fleet overview: every node, every feature on it, ok/problem/down.',
        description => 'What login.<base_domain>/admin/fleet.json answers: the overview a master\'s hearth-fleet-refresh.timer keeps every minute in the suite\'s database (nodes, features, summary, who wrote it and when), with age_seconds and stale (older than three minutes). 404 until a master has written one.',
        response => '{"features": ["db", "login", "mail"], "nodes": [{"node": "198.51.100.1", "hostname": "node-a", "hearthd": "0.89.0", "reachable": true, "features": {"mail": {"state": "ok", "problems": [], "notes": []}}}], "summary": {"nodes": 1, "reachable": 1, "unreachable": 0, "features": 3, "problems": 0, "nodes_with_problems": 0}, "generated_at": 1766486412, "written_by": "node-a", "age_seconds": 40, "stale": false}',
        handler => sub ($c) {
            my $ov = overview($c->app) or return no_overview($c);
            my $now = time;
            return $c->render(json => { %$ov, age_seconds => Hearth::Fleet::Overview::age($ov, $now), stale => jbool(Hearth::Fleet::Overview::stale($ov, $now)) });
        });
    $app->ability(
        id => 'fleet-node', title => 'Show one node', method => 'GET', path => '/admin/fleet/nodes/#name', who => 'admin',
        summary => 'One node\'s row of the overview, with its problem lines.',
        params => [ { name => 'name', in => 'path', required => 1, about => 'The node\'s hostname or address.', example => 'node-a' } ],
        response => '{"node": "198.51.100.1", "hostname": "node-a", "hearthd": "0.89.0", "reachable": true, "features": {"mail": {"state": "ok", "problems": [], "notes": []}}, "counts": {"ok": 3, "problem": 0, "down": 0}, "problems": [], "problem_lines": []}',
        handler => sub ($c) {
            my $ov = overview($c->app) or return no_overview($c);
            my $name = lc($c->param('name') // '');
            my ($n) = grep { lc($_->{hostname} // '') eq $name || lc($_->{node} // '') eq $name || lc($_->{name} // '') eq $name } @{ $ov->{nodes} // [] };
            return $c->api_error(404, 'no such node in the overview') unless $n;
            my $who = $n->{hostname} // $n->{node};
            return $c->render(json => { %$n, problem_lines => [ grep { /^\Q$who\E: / } Hearth::Fleet::Overview::problem_lines($ov) ] });
        });
    $app->ability(
        id => 'fleet-problems', title => 'List the fleet\'s problems', method => 'GET', path => '/admin/fleet/problems', who => 'admin',
        summary => 'Everything that is not ok, node by node, in words; and the floating addresses.',
        response => '{"items": ["node-b: mail: DOWN -- dovecot.service inactive"], "total": 1, "vips": [{"feature": "mail", "address": "198.51.100.241", "holders": ["node-a"], "members": ["node-a", "node-b"]}], "summary": {"nodes": 2, "reachable": 2, "unreachable": 0, "features": 3, "problems": 1, "nodes_with_problems": 1}}',
        handler => sub ($c) {
            my $ov = overview($c->app) or return no_overview($c);
            my @lines = Hearth::Fleet::Overview::problem_lines($ov);
            return $c->render(json => { items => \@lines, total => scalar @lines, vips => [ Hearth::Fleet::Overview::vips($ov) ], summary => $ov->{summary} });
        });
    $app->ability(
        id => 'fleet-features', title => 'List the features', method => 'GET', path => '/admin/fleet/features', who => 'admin',
        summary => 'One card per feature of the suite: nodes, ok/problem/down, the first problem, a headline from the facts.',
        response => '{"items": [{"name": "certificates", "nodes": 2, "ok": 2, "problem": 0, "down": 0, "first_problem": null, "headline": "soonest expiry: mail.example.com in 5 days", "href": "/admin/features/certificates"}], "total": 1}',
        handler => sub ($c) {
            my $app = $c->app;
            my @cards = Hearth::Identity::Admin::feature_cards(overview($app), facts($app));
            return $c->render(json => { items => \@cards, total => scalar @cards });
        });
    $app->ability(
        id => 'fleet-certificates', title => 'Show the certificates', method => 'GET', path => '/admin/fleet/certificates', who => 'admin',
        summary => 'The suite\'s certificate bundles and every node\'s installed certificates, from the facts.',
        response => '{"items": [{"name": "suite", "domains": ["example.com"], "days_left": 40, "ordered_by": "node-a", "ordered_at": 1762000000, "node": "node-a"}], "total": 1, "nodes": [{"node": "node-a", "at": 1766486412, "certificates": [{"names": ["login.example.com"], "issuer": "Hearth CA", "days_left": 40, "bundle": "suite"}], "error": null}]}',
        handler => sub ($c) {
            my $r = Hearth::Identity::Admin::certificates(facts($c->app));
            return $c->render(json => { items => $r->{bundles}, total => scalar @{ $r->{bundles} }, nodes => $r->{nodes} });
        });
    $app->ability(
        id => 'fleet-backups', title => 'Show the backups', method => 'GET', path => '/admin/fleet/backups', who => 'admin',
        summary => 'Per node: the last archive, the repository, how many archives, the next run.',
        response => '{"items": [{"node": "node-a", "at": 1766486412, "repository": "ssh://backups/./node-a", "last": {"at": 1766480000, "archive": "node-a-2026-12-23", "ok": true, "bytes": 5242880}, "archives": 12, "next": 1766566412}], "total": 1}',
        handler => sub ($c) { my @n = Hearth::Identity::Admin::backups(facts($c->app)); return $c->render(json => { items => \@n, total => scalar @n }) });
    $app->ability(
        id => 'fleet-mail', title => 'Show the mail nodes', method => 'GET', path => '/admin/fleet/mail', who => 'admin',
        summary => 'Per mail node: the queue, the mailboxes and when their use was counted, the DKIM selectors, who holds the vip.',
        response => '{"items": [{"node": "node-a", "at": 1766486412, "queue": 2, "mailboxes": 40, "usage_counted_at": 1766486100, "storage": "shared", "vip_holder": true, "dkim": [{"selector": "h2026a", "domain": "example.com", "state": "signing", "signing": true, "key": true}]}], "total": 1}',
        handler => sub ($c) { my @n = Hearth::Identity::Admin::mail(facts($c->app)); return $c->render(json => { items => \@n, total => scalar @n }) });
    $app->ability(
        id => 'fleet-upgrades', title => 'Show the hearthd versions', method => 'GET', path => '/admin/fleet/upgrades', who => 'admin',
        summary => 'Every node\'s hearthd and the version the apt repository offers; the nodes behind it.',
        description => 'When candidate is newer than some node\'s hearthd, add-request with kind fleet.upgrade is what the page\'s Upgrade the fleet button does: a master runs the roll-out.',
        response => '{"items": [{"node": "node-a", "hearthd": "0.88.5", "candidate": "0.89.0", "uptime": 400000}], "total": 1, "candidate": "0.89.0", "behind": ["node-a"], "masters": ["node-a"]}',
        handler => sub ($c) {
            my $app = $c->app;
            my $r = Hearth::Identity::Admin::upgrades(overview($app), facts($app));
            return $c->render(json => { items => $r->{nodes}, total => scalar @{ $r->{nodes} }, candidate => $r->{candidate}, behind => [ map { $_->{node} } @{ $r->{behind} } ], masters => $r->{masters} });
        });
    # ---- the requests ------------------------------------------------------------------------------------------------
    $app->ability(
        id => 'list-requests', title => 'List the requests', method => 'GET', path => '/admin/requests', who => 'admin',
        summary => 'The queue of requests the buttons make, newest first: queued, running, done, failed, cancelled.',
        description => 'Every button of the admin page writes a row here and a node takes it within a minute (docs/fleet.md "Admin requests and facts"). Each row: what was asked (words), by whom and when, its state, the node that took it, the result.',
        params => [ { name => 'state', in => 'query', about => 'queued, running, done, failed or cancelled.', example => 'queued' }, { name => 'kind', in => 'query', about => 'One kind.', example => 'backup.run' }, { name => 'limit', in => 'query', about => 'How many, 50 by default, 500 at most.', example => '50' } ],
        response => '{"items": [{"request_id": 7, "kind": "backup.run", "args": {}, "target": "node-a", "asked_by": "ann@example.com", "asked_at": "2026-12-23T10:40:12Z", "state": "done", "node": "node-a", "started_at": "2026-12-23T10:41:00Z", "ended_at": "2026-12-23T10:43:10Z", "result": "archive node-a-2026-12-23 written", "words": "back up node-a now"}], "total": 1, "in_flight": 0}',
        handler => sub ($c) {
            my $rq = requests($c->app) or return $c->api_error(503, NO_QUEUE);
            my %o = (limit => limit_param($c, 50, 500));
            my $state = $c->param('state'); if (defined $state && length $state) { return $c->api_error(400, 'state is one of queued, running, done, failed, cancelled') unless grep { $_ eq $state } qw(queued running done failed cancelled); $o{state} = $state }
            my $kind = $c->param('kind'); $o{kind} = $kind if defined $kind && length $kind;
            my @items = map { request_item($_) } eval { $rq->list(%o) };
            return $c->render(json => { items => \@items, total => scalar @items, in_flight => (eval { $rq->in_flight } // 0) + 0 });
        });
    $app->ability(
        id => 'add-request', title => 'Ask the fleet for something', method => 'POST', path => '/admin/requests', who => 'admin', status => 201,
        summary => 'Queue a request: what every button of the admin page does.',
        description => 'kind fleet.upgrade (a master runs hearth fleet upgrade), certificates.renew with bundle and force (a dns node reissues the bundle; without a bundle, every one that is due), backup.run with node (that node backs up now), or mail.purge-account, drive.purge-account, calendar.purge-account with account (the address of an account deleted already) and account_id -- the removal of what a deleted account left on the nodes, which delete-account queues by itself. A node that serves the kind takes it within a minute; a kind nobody serves fails after an hour.',
        params => [ { name => 'kind', in => 'body', required => 1, about => 'The request kind.', example => 'backup.run' }, { name => 'bundle', in => 'body', about => 'certificates.renew: the bundle name.', example => 'suite' },
                    { name => 'force', in => 'body', about => 'certificates.renew: reissue though it is not due.', example => 'true' }, { name => 'node', in => 'body', about => 'backup.run: the node (hostname).', example => 'node-a' },
                    { name => 'account', in => 'body', about => '*.purge-account: the deleted account\'s address.', example => 'gone@example.com' }, { name => 'account_id', in => 'body', about => '*.purge-account: its id, when known (the drive folder is named by it).', example => '12' } ],
        response => '{"request_id": 8, "kind": "backup.run", "args": {}, "target": "node-a", "words": "back up node-a now", "state": "queued"}',
        notes => [ 'A purge of an account that still exists is refused (400): delete it instead, which queues the purges itself.' ],
        handler => sub ($c) {
            my $me = $c->api_current; my $app = $c->app;
            my $b = body($c) // return;
            my $kind = ref $b->{kind} ? '' : $b->{kind} // '';
            my $rq = requests($app) or return $c->api_error(503, NO_QUEUE);
            my ($args, $target);
            if ($kind =~ /^(mail|drive|calendar)\.purge-account$/) {
                my $email = lc(ref $b->{account} ? '' : $b->{account} // ''); $email =~ s/^\s+|\s+$//g;
                return $c->api_error(400, "$kind wants account: the deleted account's address") unless $email =~ $ADDRESS;
                return $c->api_error(400, "$email is still an account: delete it instead (delete-account queues the purges itself)") if Hearth::Identity::Admin::target($app->identity, $email);
                my $id = $b->{account_id}; return $c->api_error(400, 'account_id is a number') if defined $id && (ref $id || $id !~ /^\d+$/);
                $args = { email => $email, (defined $id ? (account_id => $id + 0) : ()) };
            }
            else {
                ($args, $target) = eval { Hearth::Identity::Admin::request_args($kind, sub ($f) { $f eq 'target' ? ($b->{node} // $b->{target}) : $b->{$f} }) };
                return $c->api_error(400, lcfirst(Hearth::Util::errmsg($@) =~ s/\.$//r) =~ s/^which node\? the form named none$/which node? give node/ri) if $@;
            }
            my $id = eval { $rq->add(kind => $kind, args => $args, target => $target, asked_by => $me->{email}) };
            return $c->api_error(500, 'the request could not be queued: ' . Hearth::Util::errmsg($@)) unless defined $id;
            $c->audit('request.added', request_id => $id + 0, kind => $kind, (defined $target ? (target => $target) : ()));
            return $c->render(json => { request_id => $id + 0, kind => $kind, args => $args, target => $target, words => Hearth::Identity::Admin::request_words($kind, $args, $target), state => 'queued' }, status => 201);
        });
    $app->ability(
        id => 'cancel-request', title => 'Cancel a request', method => 'POST', path => '/admin/requests/:id/cancel', who => 'admin',
        summary => 'Cancel a queued request; one running or finished cannot be (409).',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The request id.', example => '8' } ],
        response => '{"request_id": 8, "state": "cancelled"}',
        handler => sub ($c) {
            my $rq = requests($c->app) or return $c->api_error(503, NO_QUEUE);
            my $id = $c->param('id') // '';
            return $c->api_error(400, 'the request id is a number') unless $id =~ /^\d+$/;
            my $row = eval { $rq->get($id + 0) } or return $c->api_error(404, 'no such request');
            return $c->api_error(409, "request $id is $row->{state}, not queued: nothing to cancel") unless eval { $rq->cancel($id + 0) };
            $c->audit('request.cancelled', request_id => $id + 0, kind => $row->{kind});
            return $c->render(json => { request_id => $id + 0, state => 'cancelled' });
        });
    # ---- the activity ------------------------------------------------------------------------------------------------
    $app->ability(
        id => 'admin-activity', title => 'Show the activity', method => 'GET', path => '/admin/activity', who => 'admin',
        summary => 'The identity audit log in words, newest first: everyone\'s, or one address\'s.',
        params => [ { name => 'q', in => 'query', about => 'One address: its events alone (failed sign-ins name the address they were for).', example => 'ann@example.com' },
                    { name => 'limit', in => 'query', about => 'How many, 50 by default, 500 at most.', example => '50' }, { name => 'before', in => 'query', about => 'Only rows older than this id.', example => '1200' } ],
        response => '{"items": [{"id": 1201, "at": "2026-12-23T10:40:12Z", "event": "account.disabled", "words": "suspended", "who": "bob@example.com", "client": "", "details": {}}], "total": 1, "next": null}',
        handler => sub ($c) {
            my $store = $c->app->identity;
            my $q = $c->param('q') // ''; $q =~ s/^\s+|\s+$//g;
            my $limit = limit_param($c, 50, 500);
            my $before = ($c->param('before') // '') =~ /^\d+$/ ? $c->param('before') + 0 : undef;
            my %o = ((length $q ? (email => $q) : ()), (defined $before ? (before => $before) : ()));
            my @rows = eval { $store->audit_rows(%o, limit => $limit) };
            my $total = eval { $store->audit_count(length $q ? (email => $q) : ()) } // scalar @rows;
            my @items = map { Hearth::API::Account::activity_item($_) } @rows;
            return $c->render(json => { items => \@items, total => $total + 0, next => (@items == $limit ? $items[-1]{id} : undef) });
        });
    return 1;
}

1;
