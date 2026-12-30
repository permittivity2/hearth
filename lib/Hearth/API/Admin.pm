package Hearth::API::Admin;
use v5.36;
use Hearth::API::Abilities ();
use JSON::PP ();
use Mojo::Util ();
use Hearth::Util ();
use Hearth::Identity::Password ();
use Hearth::Identity::Account ();
use Hearth::Identity::Admin ();
use Hearth::Identity::Invites ();
use Hearth::Identity::Standing ();
use Hearth::Identity::Store ();
use Hearth::API::Auth ();
use Hearth::Fleet::Overview ();
use Hearth::API::Account ();
use Hearth::Domains::Check ();
use Hearth::Domains::Store ();

# The administrator's half of the API (docs/api.md): every page and every button of the admin page at
# login.<base_domain>/admin (docs/login.md "The admin page"), as JSON. The records are Hearth::API::Abilities' (admin():
# the contract, and the reference); register($app) adds each with $app->ability(...) bound to the handler here named
# after its id (list-accounts -> list_accounts). Every one is for an account with the admin role holding the one-hour
# admin token (who => admin). The logic is the admin page's -- Hearth::Identity::Admin (the words, the delete walk, the
# limits, the requests a button queues, the Features reads), Hearth::Identity::Store, Hearth::Fleet::Requests -- so a
# button and a call do the same thing. An account in a path (<id>) is its numeric id, or its address.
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
#                                                     backup.run {node}, mail|drive|calendar|webmail.purge-account {account, account_id}
#   POST   /api/v1/admin/requests/<id>/cancel         cancel-request: a queued one
#   GET    /api/v1/admin/activity                     admin-activity: the audit log in words (?q= one address, ?limit=, ?before=)
#   GET    /api/v1/admin/domains[?check=1]            list-domains: the mail domains with their counts and DKIM keys (the facts); check=1 asks DNS
#   GET    /api/v1/admin/domains/<domain>             show-domain: one domain, DNS asked (MX, SPF, DMARC, each selector's key)
#   GET    /api/v1/admin/managed-domains              domains-list: the realm's domains (identity.domains): owner, registrar, state, glue, registration
#   GET    /api/v1/admin/managed-domains/<domain>     domain-status: one of them in words; ?fresh=1 asks the resolvers now and queues domains.check
#   POST   /api/v1/admin/managed-domains              domain-add: {domain, registrar?, owner?, dry_run?} -- the row, then domains.set-glue for the registrar's node
#   PUT    /api/v1/admin/managed-domains/<d>/owner    domain-assign: {owner: address | id | none}: the owner and the catch-all in one step
#   PUT    /api/v1/admin/managed-domains/<d>/nameservers  domain-set-glue: {to: suite|registrar, confirm: <d>, id: <uuid>}: queued for the registrar's node
#   DELETE /api/v1/admin/managed-domains/<d>          domain-remove: {confirm: <d>, id: <uuid>, force?, restore_registrar_dns?}: state removing (Hearth::Domains::Manage), a tombstone
#   POST   /api/v1/admin/managed-domains/<d>/restore  domain-restore: a removal undone within keep_days
#   POST   /api/v1/admin/managed-domains/<d>/buy      domains-buy: {registrar?, years?, confirm?, cost?, quote_id?}: the fleet request domains.buy for the
#                                                     vip holder (a dry run unless confirm + cost + quote_id; Hearth::Domains::Buy guards the money)
#   GET    /api/v1/admin/managed-domains/<d>/buy/<n>  domains-buy-status: that request's state, its words, and the dry run's quote
#   GET    /api/v1/admin/registrars/types             registrar-types: the drivers, what adding one takes, what each can do
#   GET    /api/v1/admin/registrars                   registrars: every account (the domains nodes' facts) with its cap, rules, check
#   POST   /api/v1/admin/registrars                   registrar-add: {name, type, <its fields>, key[, secret]} -> 202: the fleet request
#                                                     domains.registrar-add for the vip holder, the key SEALED (Hearth::Registrar::Seal)
#   PUT    /api/v1/admin/registrars/default           set-registrar-default: {name|none, code}
#   GET    /api/v1/admin/registrars/requests/<n>      registrar-request: a registrar-add or -verify request's state and words
#   GET    /api/v1/admin/registrars/<name>            registrar: one account, its recent purchases
#   POST   /api/v1/admin/registrars/<name>/verify     registrar-verify -> 202: the fleet request domains.registrar-verify
#   PUT    /api/v1/admin/registrars/<name>/cap        set-registrar-cap: {max_usd?, days?, code}
#   PUT    /api/v1/admin/registrars/<name>/allow      set-registrar-allow: {who, code}
#   PUT    /api/v1/admin/registrars/<name>/deny       set-registrar-deny: {who, code}
#   GET    /api/v1/admin/billing/customers         billing-customers: the realm's Stripe customers (Hearth::API::Billing)
#   GET    /api/v1/admin/oauth-clients                oauth-clients: the apps registered with the login service (OAuth 2.1), each with how
#                                                     many accounts allowed it (docs/api.md "Apps and AI clients")
#   POST   /api/v1/admin/accounts/<id>/invites        set-invite-allowance: {left: N} invites per window (0 unlimited), {days: D}, {default: true}
#   GET    /api/v1/admin/invite-settings              invite-settings: the realm's invite numbers (N in any D days), and the config's
#   PUT    /api/v1/admin/invite-settings              set-invite-settings: {limit: N, days: D}, null = the config's
#   GET    /api/v1/admin/send-limit                   send-limit-settings: recipients a day for a LIMITED account (good standing: none)
#   PUT    /api/v1/admin/send-limit                   set-send-limit-settings: {per_day: 0..100000} or {default: true}
#   GET    /api/v1/admin/accounts/<id>/send-limit     send-limit: the account's own number, the realm's, what holds
#   POST   /api/v1/admin/accounts/<id>/send-limit     set-send-limit: {per_day: N}, {unlimited: true} (no limit even while limited), {default: true}
#   DELETE /api/v1/admin/oauth-clients/<client_id>    delete-oauth-client: the app goes, with every consent and token of its (409 for a realm client)
#   GET    /api/v1/admin/settings/second-factor-lifetime   second-factor-lifetime: how long a step-up holds, in minutes (identity 019)
#   PUT    /api/v1/admin/settings/second-factor-lifetime   set-second-factor-lifetime: {minutes: 5..1440} or {default: true}; new step-ups only
#   GET    /api/v1/admin/settings/domains-buy         domains-buy-settings: the purchase guard (the realm's settings over the config file)
#   PUT    /api/v1/admin/settings/domains-buy         set-domains-buy-settings: {max_usd?, per_day?, code} (a number or default; code: a FRESH second
#                                                     factor, Hearth::Identity::StepUp, beside the admin token); audited
#   GET    /api/v1/admin/settings/security            security-settings: the realm's sign-in security (Hearth::Identity::Security)
#   PUT    /api/v1/admin/settings/security            set-security-settings: any of its fields (a value or default) + code (a FRESH
#                                                     second factor, purpose settings.security); audited
#
# Without the fleet.requests table (nodes before 0.89.0) the requests abilities answer 503 with the page's sentence.

*blocklinks = \&Hearth::API::Account::blocklinks; *quotas = \&Hearth::API::Account::quotas; *requests = \&Hearth::API::Account::requests;
*body = \&Hearth::API::Account::body; *iso = \&Hearth::API::Account::iso; *jbool = \&Hearth::API::Account::jbool; *limit_param = \&Hearth::API::Account::limit_param;

use constant NO_QUEUE => 'the request queue is not set up on this realm yet (it needs hearthd 0.89.0 on the nodes and the fleet feature with a database)';
my $ADDRESS = qr/^[^\s@]+@[^\s@]+\.[^\s@]+$/;
my %STATUS_IN = (active => 'active', suspended => 'disabled', disabled => 'disabled', archived => 'archived');

# the fleet overview as the page reads it: the realm's database, else the file here (Hearth::Fleet::Overview::load)
sub overview ($app) { return scalar Hearth::Fleet::Overview::load(store => Hearth::API::Account::fleet_store($app), path => Hearth::Fleet::Overview::file()) }
# the facts the nodes wrote, or none without the requests table
sub facts ($app) { my $rq = requests($app); return [ $rq ? eval { $rq->facts } : () ] }
# the realm's mailer (invitations, reset links); a test sets $app->{api_mailer}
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
# an account row for a list: the page's columns, and the second factor's state (identity 014: a list row carries whether a
# factor is required, since when and the confirmed kinds; $days = the realm's grace)
sub account_item ($a, $days = 7) {
    return { account_id => $a->{account_id} + 0, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, status_word => Hearth::Identity::Admin::status_word($a->{status}),
             roles => [ ref $a->{roles} eq 'ARRAY' ? @{ $a->{roles} } : grep { length } split /,/, ($a->{roles} // '') ], created_at => iso($a->{created_at}), second_factor => second_factor_item($a, $days) };
}
# { required, enrolled: [kinds], grace_ends_at } -- grace_ends_at only while nothing is enrolled and the clock is set
sub second_factor_item ($a, $days, @kinds) {
    @kinds = grep { length } split /,/, ($a->{second_factor_kinds} // '') unless @kinds;
    my $g = Hearth::Identity::Store::second_factor_grace($a, $days);
    return { required => jbool($a->{second_factor_required}), enrolled => \@kinds, grace_ends_at => iso(($g && !@kinds && !$g->{open}) ? $g->{ends_epoch} : undef) };
}
sub grace_days ($app) { return Hearth::Identity::Admin::grace_days($app->hearth) }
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
    my @kinds = $store->can('factor_kinds') ? eval { $store->factor_kinds($a->{account_id}) } : ();
    return { %{ account_item({ %$a, roles => \@roles }, grace_days($app)) }, second_factor => second_factor_item($a, grace_days($app), @kinds), recovery_email => $a->{recovery_email}, disabled_at => iso($a->{disabled_at}), archived_at => iso($a->{archived_at}),
             has_password => jbool(eval { $store->password_hash($a->{account_id}) }), sessions => scalar @sessions, last_login => iso($last ? $last->{at} : undef),
             domain => $own, addresses => scalar @masked, blocked => scalar(grep { $_->{state} eq 'blocked' } @masked),
             Hearth::API::Account::limits_and_usage($app, $a->{account_id}), recent => [ map { Hearth::API::Account::activity_item($_) } @audit[0 .. ($#audit < 9 ? $#audit : 9)] ] };
}
# a request row for the list: the page's words, the times as ISO 8601
sub request_item ($r) {
    my $row = Hearth::Identity::Admin::request_row($r);
    # a sealed registrar key (domains.registrar-add) is never answered, sealed or not
    $row->{args} = { map { ($_ => $row->{args}{$_}) } grep { !/^(?:sealed_key|key_ref)$/ } keys %{ $row->{args} } } if ref $row->{args} eq 'HASH' && ($row->{kind} // '') eq 'domains.registrar-add';
    return { map { $_ => ($_ =~ /_at$/ ? iso($row->{$_}) : $row->{$_}) } grep { $_ ne 'args_text' } keys %$row };
}
sub no_overview ($c) { return $c->api_error(404, 'no fleet overview yet: no master of this realm has refreshed it (on a master -- sudo hearth fleet key, fleet.nodes in the config -- hearth-fleet-refresh.timer keeps it every minute in the realm\'s database, where every login node reads it)') }

sub register ($class, $app) {
    # the records are Hearth::API::Abilities' (the contract); the handler of each is the sub here named after its id
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::admin();
    return 1;
}

# ---- the handlers, one per ability, named after the ids ----------------------------------------------------------------

# ---- the realm's settings ------------------------------------------------------------------------------------------
sub lifetime_json ($st) {
    return { minutes => $st->{minutes} + 0, default => $st->{default} + 0, min => $st->{min} + 0, max => $st->{max} + 0, custom => jbool($st->{custom}),
             updated_at => $st->{updated_at}, updated_by => (defined $st->{updated_by} && length $st->{updated_by} ? $st->{updated_by} : undef) };
}
sub second_factor_lifetime ($c) { return $c->render(json => lifetime_json($c->app->identity->step_up_setting)) }
sub set_second_factor_lifetime ($c) {
    my $me = $c->api_current;
    my $store = $c->app->identity;
    my $b = body($c) // return;
    my $default = Hearth::Util::bool($b->{default});
    my $m = ref $b->{minutes} ? '' : $b->{minutes};
    return $c->api_error(400, 'give minutes (5 to 1440) or default: true') unless $default || (defined $m && length $m);
    return $c->api_error(503, 'the realm\'s settings are not in the database yet (identity 019): sudo hearth apply on an identity node') unless $store->settings_cols;
    my $r = eval { $store->set_step_up_minutes($default ? undef : $m, by => { account_id => $me->{account_id}, email => $me->{email} }, via => 'api') }
        or return $c->api_error(400, Hearth::Util::errmsg($@));
    return $c->render(json => { %{ lifetime_json($r) }, said => "A step-up now holds for $r->{minutes} minutes" . ($r->{custom} ? '.' : ' (the default).') });
}

# the domain purchase guard (Hearth::Domains::Buy): the realm's settings over the domains nodes' config file (their facts)
sub buy_config_of ($app) { require Hearth::Domains::Buy; return Hearth::Domains::Buy::config_from_facts(facts($app), $app->hearth) }
sub domains_buy_settings_json ($app, $dbh) {
    my $f = facts($app);
    my $v = Hearth::Domains::Buy::settings_view($dbh, $app->hearth, config => Hearth::Domains::Buy::config_from_facts($f, $app->hearth), candidates => [ Hearth::Domains::Buy::buy_registrars($f) ]);
    $v->{updated_by} = undef if defined $v->{updated_by} && !length $v->{updated_by};
    return $v;
}
sub domains_buy_settings ($c) {
    my $st = Hearth::API::Account::domains_store($c->app);
    my $dbh = $st ? $st->dbh : (($c->app->identity->can('dbh') ? $c->app->identity->dbh : undef));
    return $c->render(json => domains_buy_settings_json($c->app, $dbh));
}
sub set_domains_buy_settings ($c) {
    my $me = $c->api_current;
    my $app = $c->app;
    my $st = Hearth::API::Account::domains_store($app);
    my $dbh = $st ? $st->dbh : ($app->identity->can('dbh') ? $app->identity->dbh : undef);
    my $b = body($c) // return;
    my %set;
    for my $k (qw(max_usd per_day)) {
        next unless exists $b->{$k};
        return $c->api_error(400, "$k is a single value") if ref $b->{$k} && !JSON::PP::is_bool($b->{$k});
        $set{$k} = $b->{$k};
    }
    return $c->api_error(400, 'give max_usd and/or per_day (a number, or default)') unless %set;
    require Hearth::Domains::Buy;
    return $c->api_error(503, 'the realm\'s settings are not in the database yet (identity 019): sudo hearth apply on an identity node') unless $dbh && Hearth::Domains::Buy::settings_table_ok($dbh);
    # the values are read before the code is checked: a typo must not spend a code
    eval { Hearth::Domains::Buy::parse_max_usd(JSON::PP::is_bool($set{max_usd}) ? '' : $set{max_usd}) if exists $set{max_usd}; Hearth::Domains::Buy::parse_per_day(JSON::PP::is_bool($set{per_day}) ? '' : $set{per_day}) if exists $set{per_day}; 1 }
        or return $c->api_error(400, Hearth::Util::errmsg($@));
    my $store = $app->identity;
    # money: a FRESH second factor on top of the admin token (Hearth::Identity::StepUp; audited with the purpose)
    for my $k (qw(code recovery_code)) { return $c->api_error(400, "$k is a single value") if ref $b->{$k} }
    require Hearth::Identity::StepUp;
    # `code` takes a recovery code too (hearth-cli's one prompt); `recovery_code` is the API's usual field for one
    my %code = defined $b->{recovery_code} && !(defined $b->{code} && length $b->{code}) ? (recovery_code => $b->{recovery_code}) : Hearth::Identity::StepUp::typed($b->{code});
    my ($ok, $why, $reason) = Hearth::Identity::StepUp::confirm($store, $me->{account_id}, %code, purpose => 'domains.buy-settings',
                                                                session_id => $me->{session_id}, client => $c->tx->remote_address, via => 'api');
    unless ($ok) {
        $c->app->log->warn('domain purchase guard: the step-up for ' . Hearth::Util::one_line($me->{email}) . " was refused: $reason");
        $c->res->headers->header('Retry-After' => 600) if $reason eq 'too_many';
        return $c->api_error($reason eq 'missing' ? 400 : $reason eq 'too_many' ? 429 : 403, "changing the purchase guard needs a fresh second-factor code: $why", reason => $reason);
    }
    eval { Hearth::Domains::Buy::set_realm($dbh, $app->hearth, %set, by => { account_id => $me->{account_id}, email => $me->{email} }, via => 'api', audit => sub ($id, $event, $d) { $store->audit($id, $event, $d) }, candidates => [ Hearth::Domains::Buy::buy_registrars(facts($app)) ]); 1 }
        or return $c->api_error(400, Hearth::Util::errmsg($@));
    my $v = domains_buy_settings_json($app, $dbh);
    return $c->render(json => { %$v, said => ($v->{on} ? "Buying is on: at most \$$v->{max_usd} an order" : 'Buying is off (the ceiling is 0)') . ", $v->{per_day} order" . ($v->{per_day} == 1 ? '' : 's') . ' in any 24 hours.' });
}

# ---- the registrar accounts (docs/domains.md "Registrar accounts"; Hearth::Domains::Registrars, ::Policy) ---------------
use constant NO_RULES => 'the registrar rules are not in the realm\'s database yet (identity 027): hearth apply on an identity node after the upgrade';
use constant RESERVED_NAMES => qw(types default requests);
sub reg_dbh ($app) { my $s = $app->identity; return $s->can('dbh') ? $s->dbh : undef }
sub reg_context ($app) {
    require Hearth::Domains::Registrars; require Hearth::Domains::Policy; require Hearth::Domains::Buy;
    my $f = facts($app);
    my $acc = Hearth::Domains::Registrars::accounts($f);
    return { facts => $f, accounts => $acc, candidates => Hearth::Domains::Registrars::candidates($acc), config => Hearth::Domains::Buy::config_from_facts($f, $app->hearth) };
}
# a fresh code for the registrar rules (Hearth::Identity::StepUp, purpose registrars.settings): 1, or undef with the refusal rendered
sub fresh_code ($c, $b, $purpose = 'registrars.settings') {
    my $me = $c->api_current;
    for my $k (qw(code recovery_code)) { if (ref $b->{$k}) { $c->api_error(400, "$k is a single value"); return undef } }
    require Hearth::Identity::StepUp;
    my %code = defined $b->{recovery_code} && !(defined $b->{code} && length $b->{code}) ? (recovery_code => $b->{recovery_code}) : Hearth::Identity::StepUp::typed($b->{code});
    my ($ok, $why, $reason) = Hearth::Identity::StepUp::confirm($c->app->identity, $me->{account_id}, %code, purpose => $purpose, session_id => $me->{session_id}, client => $c->tx->remote_address, via => 'api');
    return 1 if $ok;
    $c->app->log->warn('registrar rules: the step-up for ' . Hearth::Util::one_line($me->{email}) . " was refused: $reason");
    $c->res->headers->header('Retry-After' => 600) if $reason eq 'too_many';
    $c->api_error($reason eq 'missing' ? 400 : $reason eq 'too_many' ? 429 : 403, "changing the registrar rules needs a fresh second-factor code: $why", reason => $reason);
    return undef;
}
sub reg_by ($c) { my $me = $c->api_current; my $store = $c->app->identity; return (by => { account_id => $me->{account_id}, email => $me->{email} }, via => 'api', audit => sub ($id, $event, $d) { $store->audit($id, $event, $d) }) }
sub reg_name_ok ($c, $n) { return 1 if Hearth::Domains::Policy::valid_name($n) && !grep { $_ eq $n } RESERVED_NAMES; $c->api_error(400, "'" . ($n // '') . "' is not a registrar account's name: lower-case letters, digits and dashes (not types, default or requests)"); return undef }

sub registrar_types ($c) { require Hearth::Domains::Registrars; return $c->render(json => { items => Hearth::Domains::Registrars::types() }) }
sub registrars ($c) {
    my $app = $c->app; my $x = reg_context($app);
    my $dbh = reg_dbh($app);
    if ($dbh) { eval { $dbh->do(q{UPDATE fleet.requests SET args = args - 'sealed_key' WHERE kind = 'domains.registrar-add' AND (args -> 'sealed_key') IS NOT NULL AND state <> 'queued'}) } }
    return $c->render(json => Hearth::Domains::Registrars::view($dbh, $app->hearth, facts => $x->{facts}, config => $x->{config}));
}
sub registrar ($c) {
    my $app = $c->app; my $x = reg_context($app);
    my $n = $c->param('name') // '';
    reg_name_ok($c, $n) or return;
    my $dbh = reg_dbh($app);
    my $v = Hearth::Domains::Registrars::view($dbh, $app->hearth, facts => $x->{facts}, config => $x->{config});
    my ($i) = grep { $_->{name} eq $n } @{ $v->{items} };
    return $c->api_error(404, "no registrar account named $n: no domains node holds it and the realm has no rule for it") unless $i;
    my @rows = Hearth::Domains::Buy::table_ok($dbh) ? @{ $dbh->selectall_arrayref(q{SELECT domain, cost_cents, state, order_id, sent_at::text AS sent_at FROM identity.domain_purchases WHERE registrar = ? ORDER BY sent_at DESC LIMIT 20}, { Slice => {} }, $n) } : ();
    return $c->render(json => { %$i, purchases => [ map { { domain => $_->{domain}, price => Hearth::Domains::Buy::usd($_->{cost_cents}), state => $_->{state}, order_id => $_->{order_id}, sent_at => $_->{sent_at} } } @rows ] });
}
sub registrar_add ($c) {
    my $app = $c->app; my $me = $c->api_current;
    my $b = body($c) // return;
    for my $k (qw(name type user client_ip sandbox username state_file key secret)) { return $c->api_error(400, "$k is a single value") if ref $b->{$k} && !JSON::PP::is_bool($b->{$k}) }
    my %known = map { $_ => 1 } qw(name type user client_ip sandbox username state_file key secret);
    my @extra = grep { !$known{$_} } sort keys %$b;
    return $c->api_error(400, 'not a field of registrar-add: ' . join(', ', @extra)) if @extra;
    my $n = $b->{name} // '';
    reg_name_ok($c, $n) or return;
    my $x = reg_context($app);
    return $c->api_error(400, "a registrar account named $n exists already (on " . (join(', ', @{ $x->{accounts}{$n}{nodes} }) || 'a domains node') . ')') if $x->{accounts}{$n};
    require Hearth::Registrar::Provider;
    my $type = $b->{type} // '';
    my $spec = Hearth::Registrar::Provider->add_fields($type) or return $c->api_error(400, "unknown type '$type' (one of: " . join(', ', Hearth::Registrar::Provider->types) . ')');
    my %takes = map { $_->{name} => $_ } @{ $spec->{fields} };
    my @no = grep { defined $b->{$_} && !$takes{$_} } qw(user client_ip sandbox username state_file);
    return $c->api_error(400, "type $type takes no " . join(', ', @no) . ' (registrar-types says what each type takes)') if @no;
    my %args = (name => $n, type => $type, asked_by => $me->{email});
    for my $f (values %takes) {
        my $v = $b->{ $f->{name} };
        next unless defined $v;
        if ($f->{name} eq 'sandbox') { $args{sandbox} = (JSON::PP::is_bool($v) ? ($v ? 1 : 0) : (lc("$v") =~ /^(?:1|true|yes|on)$/ ? 1 : 0)); delete $args{sandbox} unless $args{sandbox}; next }
        $args{ $f->{option} } = "$v";
    }
    # what plan_account would refuse on the node, refused here first (nothing queued for a typo); a login at the registrar
    # is a short plain word (it lands in /etc/hearth/config.d/registrar.yml)
    for my $k (qw(user username)) { return $c->api_error(400, "$k is letters, digits and . _ @ + - (1 to 128 of them)") if defined $args{$k} && $args{$k} !~ /^[\w.\@+-]{1,128}$/a }
    return $c->api_error(400, 'user (the login at the registrar) is required for type namecheap') if $type eq 'namecheap' && !length($args{user} // '');
    return $c->api_error(400, 'client_ip must be the IPv4 address the registrar has whitelisted') if $type eq 'namecheap' && !Hearth::Util::valid_ipv4($args{'client-ip'} // '');
    if ($type eq 'fake') {
        my $sf = $args{'state-file'} // '';
        return $c->api_error(400, 'state_file is required for type fake: a JSON file under /var/lib/hearth/') unless Hearth::Registrar::Provider->class_of('fake')->state_file_ok($sf);
    }
    my $key;
    if ($spec->{secret_lines}) {
        my @l = grep { length } map { s/^\s+|\s+$//gr } split /\r?\n/, join("\n", grep { defined } $b->{key}, $b->{secret});
        return $c->api_error(400, "the key is missing: type $type needs $spec->{secret_what} (key" . ($spec->{secret_lines} == 2 ? ', with the second line in key or in secret' : '') . ')') unless @l;
        return $c->api_error(400, "type $type needs a key of $spec->{secret_lines} line" . ($spec->{secret_lines} == 1 ? '' : 's') . " ($spec->{secret_what}), not " . scalar(@l)) unless @l == $spec->{secret_lines};
        $key = join "\n", @l;
        my $impl = Hearth::Registrar::Provider->class_of($type);
        if ($impl->can('key_problems')) { my @p = $impl->can('key_problems')->($key); return $c->api_error(400, "that is not a $type key: " . join('; ', @p)) if @p }
    }
    elsif (defined $b->{key} || defined $b->{secret}) { return $c->api_error(400, "type $type takes no key") }
    my $rq = requests($app) or return $c->api_error(503, NO_QUEUE);
    if (defined $key) {
        require Hearth::Registrar::Seal;
        my $kek = eval { Hearth::Registrar::Seal::login_secret() };
        return $c->api_error(503, 'no login secret on this API node to seal the key with (/etc/hearth/secrets/login.secret: hearth export | import carries it)') unless defined $kek;
        $args{key_ref} = Hearth::Registrar::Seal::new_ref();
        $args{sealed_key} = Hearth::Registrar::Seal::seal($key, $kek, $n, $args{key_ref});
        undef $key; undef $kek;
    }
    # a second account that buys by API would leave the default registrar undecided: the one there was becomes the realm's choice
    my $dbh = reg_dbh($app);
    my ($def, $from) = Hearth::Domains::Policy::default_registrar($dbh, candidates => $x->{candidates});
    my $pinned;
    if (defined $def && ($from // '') eq 'only' && Hearth::Registrar::Provider->capabilities($type)->{purchase}) {
        eval { Hearth::Domains::Policy::set_default($dbh, $def, candidates => $x->{candidates}, reg_by($c)); $pinned = $def };
    }
    my $rid = eval { $rq->add(kind => 'domains.registrar-add', args => \%args, target => undef, asked_by => $me->{email}) };
    return $c->api_error(503, 'the request could not be queued: ' . Hearth::Util::errmsg($@)) unless defined $rid;
    $c->audit('registrar.add-asked', registrar => $n, type => $type, request_id => $rid + 0);
    return $c->render(status => 202, json => { name => $n, type => $type, request_id => $rid + 0, default_pinned => $pinned,
        said => "The registrar account $n ($type) is queued for the node that holds the domains vip (request $rid): registrar-request shows what it said within a minute, registrars lists the account. Its rules are the defaults: the cap \$0.01 a day (off), nobody but the administrators may buy there."
              . (defined $pinned ? " $pinned, the only account that bought by API until now, is now the realm's choice of default registrar." : '') });
}
sub registrar_request ($c) {
    my $rq = requests($c->app) or return $c->api_error(503, NO_QUEUE);
    my $id = $c->param('request_id') // '';
    my $r = $id =~ /^\d{1,12}$/ ? eval { $rq->get($id) } : undef;
    return $c->api_error(404, 'no such registrar request') unless $r && $r->{kind} =~ /^domains\.registrar-(?:add|verify)$/;
    my @lines = grep { length } split /\n/, $r->{result} // '';
    my $said = $r->{state} =~ /^(?:queued|running)$/ ? "The node has not answered yet ($r->{state}): ask again in a minute." : $r->{state} eq 'done' ? 'Done.' : "The request is $r->{state}: the words say why.";
    return $c->render(json => { request_id => $r->{request_id} + 0, kind => $r->{kind}, name => (ref $r->{args} eq 'HASH' ? $r->{args}{name} : undef), state => $r->{state},
                                ok => jbool($r->{state} eq 'done'), result => \@lines, said => $said });
}
sub registrar_verify ($c) {
    my $app = $c->app; my $me = $c->api_current;
    my $n = $c->param('name') // '';
    reg_name_ok($c, $n) or return;
    my $x = reg_context($app);
    my $a = $x->{accounts}{$n} or return $c->api_error(404, "no domains node holds a registrar account named $n");
    my $rq = requests($app) or return $c->api_error(503, NO_QUEUE);
    my $rid = eval { $rq->add(kind => 'domains.registrar-verify', args => { name => $n, asked_by => $me->{email} }, target => undef, asked_by => $me->{email}) };
    return $c->api_error(503, 'the request could not be queued: ' . Hearth::Util::errmsg($@)) unless defined $rid;
    $c->audit('registrar.verify-asked', registrar => $n, request_id => $rid + 0);
    my $caps = Hearth::Registrar::Provider->capabilities($a->{type} // '');
    return $c->render(status => 202, json => { name => $n, request_id => $rid + 0, capabilities => ($caps ? { map { ($_ => jbool($caps->{$_})) } keys %$caps } : undef),
        said => "A check of $n is queued for the node that holds it (request $rid): registrar-request shows its words within a minute." });
}
sub set_registrar_default ($c) {
    my $app = $c->app;
    my $b = body($c) // return;
    return $c->api_error(400, 'name is the account, or none') unless defined $b->{name} && !ref $b->{name} && length $b->{name};
    my $n = lc $b->{name};
    my $x = reg_context($app);
    my $dbh = reg_dbh($app);
    return $c->api_error(503, 'the realm\'s settings are not in the database yet (identity 019): sudo hearth apply on an identity node') unless $dbh && Hearth::Domains::Policy::settings_ok($dbh);
    unless ($n eq 'none') {
        reg_name_ok($c, $n) or return;
        return $c->api_error(400, "no domains node holds a registrar account named $n (registrars)") unless $x->{accounts}{$n};
    }
    fresh_code($c, $b) or return;
    my ($d, $from) = eval { Hearth::Domains::Policy::set_default($dbh, $n, candidates => $x->{candidates}, reg_by($c)) };
    return $c->api_error(400, Hearth::Util::errmsg($@)) if $@;
    return $c->render(json => { default => $d, default_from => $from, said => defined $d ? "The default registrar for buying is $d." . (($from // '') eq 'only' ? ' (the only account that buys by API)' : '') : 'There is no default registrar for buying: name one, or keep a single account that buys by API.' });
}
sub reg_rule_target ($c) {
    my $n = $c->param('name') // '';
    reg_name_ok($c, $n) or return undef;
    my $dbh = reg_dbh($c->app);
    return $c->api_error(503, NO_RULES) unless $dbh && Hearth::Domains::Policy::table_ok($dbh);
    return ($n, $dbh);
}
sub set_registrar_cap ($c) {
    my $app = $c->app;
    my ($n, $dbh) = reg_rule_target($c) or return;
    return unless defined $dbh;
    my $b = body($c) // return;
    my %set = map { exists $b->{$_} ? ($_ => $b->{$_}) : () } qw(max_usd days);
    eval { Hearth::Domains::Policy::parse_cap(%set); 1 } or return $c->api_error(400, Hearth::Util::errmsg($@));
    fresh_code($c, $b) or return;
    my $x = reg_context($app);
    eval { Hearth::Domains::Policy::set_cap($dbh, $app->hearth, $n, %set, candidates => $x->{candidates}, config => $x->{config}, reg_by($c)); 1 } or return $c->api_error(400, Hearth::Util::errmsg($@));
    my $v = Hearth::Domains::Policy::cap_view($dbh, $app->hearth, $n, candidates => $x->{candidates}, config => $x->{config});
    return $c->render(json => { name => $n, cap => $v, said => "The cap of $n: $v->{words}." });
}
sub _set_rule ($c, $which) {
    my ($n, $dbh) = reg_rule_target($c) or return;
    return unless defined $dbh;
    my $b = body($c) // return;
    return $c->api_error(400, 'who is all, none, default, or one or more addresses and account ids') unless exists $b->{who};
    eval { Hearth::Domains::Policy::parse_who($b->{who}); 1 } or return $c->api_error(400, Hearth::Util::errmsg($@));
    fresh_code($c, $b) or return;
    my $r = eval { Hearth::Domains::Policy::set_rule($dbh, $n, $which, $b->{who}, reg_by($c)) } or return $c->api_error(400, Hearth::Util::errmsg($@));
    my $w = \&Hearth::Domains::Policy::who_words;
    my $note = (!ref $r->{deny} && $r->{deny} eq 'all') ? ' -- deny wins: nobody but the administrators buys there yet.' : '.';
    return $c->render(json => { name => $n, allow => $r->{allow}, deny => $r->{deny}, rules_from => $r->{from},
                                said => "$n: allow " . $w->($r->{allow}) . ($r->{from}{allow} eq 'default' ? ' (the default)' : '') . '; deny ' . $w->($r->{deny}) . ($r->{from}{deny} eq 'default' ? ' (the default)' : '') . $note });
}
sub set_registrar_allow ($c) { return _set_rule($c, 'allow') }
sub set_registrar_deny ($c) { return _set_rule($c, 'deny') }

# the realm's sign-in security settings (Hearth::Identity::Security; docs/login.md "Sign-in security settings")
sub security_settings ($c) {
    require Hearth::Identity::Security;
    return $c->render(json => Hearth::Identity::Security::json(Hearth::Identity::Security::current($c->app->identity, $c->app->hearth)));
}
sub set_security_settings ($c) {
    require Hearth::Identity::Security;
    my $me = $c->api_current; my $app = $c->app; my $store = $app->identity;
    my $b = body($c) // return;
    my %given = map { $_ => $b->{$_} } grep { $_ ne 'code' && $_ ne 'recovery_code' } keys %$b;
    return $c->api_error(400, 'session_ids_hashed is not set here: sudo hearth account sessions hash on an identity node turns it on') if exists $given{session_ids_hashed};
    # the values are read before the code is checked: a typo must not spend a code
    my $to = eval { Hearth::Identity::Security::prepare($store, $app->hearth, \%given) } or return $c->api_error(400, Hearth::Util::errmsg($@));
    return $c->api_error(503, 'the realm\'s settings are not in the database yet (identity 019): sudo hearth apply on an identity node') unless $store->can('settings_cols') && $store->settings_cols;
    for my $k (qw(code recovery_code)) { return $c->api_error(400, "$k is a single value") if ref $b->{$k} }
    require Hearth::Identity::StepUp;
    my %code = defined $b->{recovery_code} && !(defined $b->{code} && length $b->{code}) ? (recovery_code => $b->{recovery_code}) : Hearth::Identity::StepUp::typed($b->{code});
    my ($ok, $why, $reason) = Hearth::Identity::StepUp::confirm($store, $me->{account_id}, %code, purpose => Hearth::Identity::Security::PURPOSE,
                                                                session_id => $me->{session_id}, client => $c->tx->remote_address, via => 'api');
    unless ($ok) {
        $c->app->log->warn('sign-in security settings: the step-up for ' . Hearth::Util::one_line($me->{email}) . " was refused: $reason");
        $c->res->headers->header('Retry-After' => 600) if $reason eq 'too_many';
        return $c->api_error($reason eq 'missing' ? 400 : $reason eq 'too_many' ? 429 : 403, "changing the sign-in security settings needs a fresh second-factor code: $why", reason => $reason);
    }
    my $before = Hearth::Identity::Security::current($store, $app->hearth);
    my $v = eval { Hearth::Identity::Security::apply($store, $app->hearth, $to, by => { account_id => $me->{account_id}, email => $me->{email} }, via => 'api') }
        or return $c->api_error(400, Hearth::Util::errmsg($@));
    $c->app->log->info('sign-in security settings set by ' . Hearth::Util::one_line($me->{email}) . ': ' . join(', ', map { "$_=" . ($to->{$_} // 'default') } sort keys %$to));
    return $c->render(json => { %{ Hearth::Identity::Security::json($v) }, said => security_said($before, $v, $to) });
}
# "Saved: failed sign-ins per account 50 -> 100, the shortest password 10 -> 12." (or "Nothing changed.")
sub security_said ($before, $after, $to) {
    my $show = sub ($k, $x) { Hearth::Identity::Security::field($k)->{kind} eq 'bool' ? ($x ? 'on' : 'off') : $x };
    my @w = map { Hearth::Identity::Security::WORDS->{$_} . ' ' . $show->($_, $before->{$_}) . ' -> ' . $show->($_, $after->{$_}) } grep { "$before->{$_}" ne "$after->{$_}" } sort keys %$to;
    return @w ? 'Saved: ' . join(', ', @w) . '.' : 'Nothing changed.';
}

# ---- accounts -------------------------------------------------------------------------------------------------
sub list_accounts ($c) {
    my $store = $c->app->identity;
    my $q = $c->param('q') // ''; $q =~ s/^\s+|\s+$//g;
    my $limit = limit_param($c, 50, 500);
    my $rows = length $q ? eval { $store->search($q, limit => $limit, all => (Hearth::Util::bool($c->param('all')) ? 1 : 0)) }
             : Hearth::Util::bool($c->param('archived')) ? eval { $store->list(status => 'archived') }
             : Hearth::Util::bool($c->param('all')) ? eval { $store->list(all => 1) } : eval { $store->list };
    $rows //= [];
    my $total = scalar @$rows;
    splice @$rows, $limit if @$rows > $limit;
    my $days = grace_days($c->app);
    return $c->render(json => { items => [ map { account_item($_, $days) } @$rows ], total => $total, counts => (eval { $store->counts } // {}) });
}
sub show_account ($c) { my $a = target($c) or return; return $c->render(json => account_view($c, $a)) }
sub invite ($c) {
    my $me = $c->api_current; my $app = $c->app; my $store = $app->identity;
    my $b = body($c) // return;
    my $email = lc(ref $b->{email} ? '' : $b->{email} // ''); $email =~ s/^\s+|\s+$//g;
    my $name = ref $b->{name} ? '' : $b->{name} // ''; $name =~ s/^\s+|\s+$//g;
    my $admin = Hearth::Util::bool($b->{admin});
    return $c->api_error(400, "'$email' is not an email address") unless $email =~ $ADDRESS;
    if (defined(my $why = Hearth::Identity::Invites::reserved_refusal($email, Hearth::Identity::Invites::managed_domains($app->hearth)))) { return $c->api_error(400, $why) }
    return $c->api_error(409, "$email exists already") if $store->find($email) || $store->find_alias($email);
    my $id = eval { $store->create(email => $email, display_name => (length $name ? $name : undef), secret_hash => undef, roles => [ 'user', ($admin ? 'admin' : ()) ], admin_second_factor => Hearth::Identity::Admin::admin_second_factor($app->hearth), via => 'api') };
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
}
sub set_status ($c) {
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
}
# Limit, Ban, Reinstate (docs/invites.md): the reason kept, the tree above charged or given back, everyone told by mail
sub set_standing ($c) {
    my $me = $c->api_current; my $a = target($c) or return;
    my $st = Hearth::API::Account::standing_store($c) or return Hearth::API::Account::no_invites($c);
    my $b = body($c) // return;
    my $to = lc(ref $b->{standing} ? '' : $b->{standing} // '');
    return $c->api_error(400, 'standing must be limited, banned or good') unless $to =~ /^(?:limited|banned|good)$/;
    return $c->api_error(400, 'you cannot limit or ban your own account') if $a->{account_id} == $me->{account_id} && $to ne 'good';
    my $r = eval { $st->set_standing($a->{account_id}, $to, reason => (ref $b->{reason} ? '' : $b->{reason} // ''), abuse => (exists $b->{abuse} ? Hearth::Util::bool($b->{abuse}) : 1),
                                     by => { account_id => $me->{account_id}, email => $me->{email} }, via => 'api') }
        or return Hearth::API::Account::refused($c, $@);
    my %said = (limited => 'is limited: mail out capped, shared links paused, no invites.', banned => 'is banned: no mail in or out (but to whathappened), links off, sign-in shows why.', good => 'is in good standing again.');
    return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, from => $r->{from}, to => $r->{to}, event_id => $r->{event_id},
                                penalties => [ map { +{ account_id => $_->{account_id}, depth => $_->{depth}, points => $_->{points} + 0 } } @{ $r->{penalties} } ],
                                restored => [ map { +{ account_id => $_->{account_id}, depth => $_->{depth}, points => $_->{points} + 0 } } @{ $r->{restored} } ],
                                said => "$a->{email} $said{$to}" });
}
sub standing_history ($c) {
    my $a = target($c) or return;
    my $st = Hearth::API::Account::standing_store($c) or return Hearth::API::Account::no_invites($c);
    my $v = $st->admin_view($a->{account_id}) or return $c->api_error(404, 'no such account');
    return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, %{ Hearth::API::Account::standing_json($v) },
                                counts => $v->{counts}, invited_by => $v->{invited_by}, invited => $v->{invited}, tree => $v->{tree},
                                history => [ map { +{ event_id => $_->{event_id} + 0, action => $_->{action}, from_standing => $_->{from_standing}, to_standing => $_->{to_standing},
                                                      reason => $_->{reason}, abuse => jbool($_->{abuse}), by_email => $_->{by_email}, at => iso($_->{at}) } } @{ $v->{history} } ] });
}
# the admin page's Invites block (docs/invites.md "An account's own numbers"): {left: N} N invites per window (0 unlimited;
# `limit` is the same field by its new name), {days: D} the account's own window (0 = the realm's), {default: true} both
# the realm's again
sub set_invite_allowance ($c) {
    my $me = $c->api_current; my $a = target($c) or return;
    my $st = Hearth::API::Account::standing_store($c) or return Hearth::API::Account::no_invites($c);
    my $b = body($c) // return;
    my $default = Hearth::Util::bool($b->{default});
    my $left = exists $b->{left} ? $b->{left} : $b->{limit}; $left = '' if ref $left;
    my $days = ref $b->{days} ? '' : $b->{days};
    my $has_left = defined $left && length $left; my $has_days = defined $days && length $days;
    return $c->api_error(400, 'give left (the invites per window, 0 = unlimited), days (the window, 0 = the realm\'s), or default: true') unless $default || $has_left || $has_days;
    my $by = { account_id => $me->{account_id}, email => $me->{email} };
    my $r = eval { $default ? $st->set_invite_allowance($a->{account_id}, undef, by => $by, via => 'api')
                            : $st->set_invite_limit($a->{account_id}, ($has_left ? (limit => $left) : ()), ($has_days ? (days => $days) : ()), by => $by, via => 'api') }
        or return Hearth::API::Account::refused($c, $@);
    my $i = $r->{state};
    my $back = !defined $r->{to} && !defined $r->{to_days};
    my $set = $back ? 'default' : $i->{unlimited} ? 'unlimited' : "$i->{quota} per $i->{window_days} days";
    my $said = "$a->{email}: " . ($back ? 'invites by the realm\'s numbers again, ' : '') . Hearth::Identity::Standing::allowance_words($i) . '.';
    return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, set => $set,
                                invites => { %{ Hearth::API::Account::invites_json($i) }, wait_days_left => ($i->{wait_days_left} // 0) + 0, admin => jbool($i->{admin}) }, said => $said });
}
# the realm's invite numbers (docs/invites.md "How many"): what holds, and what the config alone gives
sub invite_settings_json ($s) {
    return { limit => $s->{quota} + 0, window_days => $s->{window_days} + 0, wait_days => $s->{wait_days} + 0, link_days => $s->{days} + 0, enabled => jbool($s->{enabled}),
             limit_set => jbool($s->{quota_set}), window_days_set => jbool($s->{window_days_set}), config_limit => $s->{config_quota} + 0, config_window_days => $s->{config_window_days} + 0,
             editable => jbool($s->{settings_ok}) };
}
sub invite_settings ($c) {
    my $st = Hearth::API::Account::standing_store($c) or return Hearth::API::Account::no_invites($c);
    return $c->render(json => invite_settings_json($st->invite_settings));
}
# {limit: N, days: D}: either or both; null or "" puts one back to the config's
sub set_invite_settings ($c) {
    my $me = $c->api_current;
    my $st = Hearth::API::Account::standing_store($c) or return Hearth::API::Account::no_invites($c);
    my $b = body($c) // return;
    my %set;
    for ([ limit => 'quota' ], [ days => 'window_days' ], [ window_days => 'window_days' ]) {
        my ($in, $k) = @$_;
        next unless exists $b->{$in};
        $set{$k} = ref $b->{$in} ? 'x' : $b->{$in};
    }
    return $c->api_error(400, 'give limit (the invites per window), days (the window), or both; null puts one back to the config\'s') unless %set;
    my $r = eval { $st->set_invite_settings(%set, by => { account_id => $me->{account_id}, email => $me->{email} }, via => 'api') } or return Hearth::API::Account::refused($c, $@);
    return $c->render(json => { %{ invite_settings_json($r) }, said => "Every account: at most $r->{quota} invite" . ($r->{quota} == 1 ? '' : 's') . " in any $r->{window_days} days (plus what a score earns)." });
}
# ---- mail out while limited (identity 020): good standing has no limit; these are the limited account's numbers ----
sub send_settings_json ($s) {
    return { per_day => $s->{per_day} + 0, default => $s->{default} + 0, min => $s->{min} + 0, max => $s->{max} + 0, custom => jbool($s->{custom}),
             updated_at => $s->{updated_at}, updated_by => $s->{updated_by}, editable => jbool($s->{editable}) };
}
sub send_limit_settings ($c) {
    my $st = Hearth::API::Account::standing_store($c) or return Hearth::API::Account::no_invites($c);
    return $c->render(json => send_settings_json($st->send_settings));
}
sub set_send_limit_settings ($c) {
    my $me = $c->api_current;
    my $st = Hearth::API::Account::standing_store($c) or return Hearth::API::Account::no_invites($c);
    my $b = body($c) // return;
    my $default = Hearth::Util::bool($b->{default});
    my $n = ref $b->{per_day} ? 'x' : $b->{per_day};
    return $c->api_error(400, 'give per_day (recipients a day for a limited account, 0 to 100000) or default: true') unless $default || (defined $n && length $n);
    my $r = eval { $st->set_send_settings($default ? undef : $n, by => { account_id => $me->{account_id}, email => $me->{email} }, via => 'api') } or return Hearth::API::Account::refused($c, $@);
    return $c->render(json => { %{ send_settings_json($r) }, said => Hearth::Identity::Standing::sends_said($r) });
}
sub send_state_json ($a, $v) {
    return { account_id => $a->{account_id} + 0, email => $a->{email}, standing => $v->{standing}, own => (defined $v->{own} ? $v->{own} + 0 : undef), unlimited => jbool($v->{unlimited}),
             per_day => (defined $v->{per_day} ? $v->{per_day} + 0 : undef), suite => $v->{suite} + 0, custom => jbool($v->{custom}), applies => jbool($v->{applies}),
             sent_today => $v->{sent_today} + 0, editable => jbool($v->{editable}), said => Hearth::Identity::Standing::send_words($v) };
}
sub send_limit ($c) {
    my $a = target($c) or return;
    my $st = Hearth::API::Account::standing_store($c) or return Hearth::API::Account::no_invites($c);
    my $v = $st->send_state($a->{account_id}) or return $c->api_error(404, 'no such account');
    return $c->render(json => send_state_json($a, $v));
}
sub set_send_limit ($c) {
    my $me = $c->api_current; my $a = target($c) or return;
    my $st = Hearth::API::Account::standing_store($c) or return Hearth::API::Account::no_invites($c);
    my $b = body($c) // return;
    my $default = Hearth::Util::bool($b->{default}); my $unl = Hearth::Util::bool($b->{unlimited});
    my $n = ref $b->{per_day} ? 'x' : $b->{per_day};
    return $c->api_error(400, 'give per_day (recipients a day while limited, 0 to 100000), unlimited: true, or default: true') unless $default || $unl || (defined $n && length $n);
    my $r = eval { $st->set_send_limit($a->{account_id}, ($default ? () : $unl ? (unlimited => 1) : (per_day => $n)), by => { account_id => $me->{account_id}, email => $me->{email} }, via => 'api') }
        or return Hearth::API::Account::refused($c, $@);
    return $c->render(json => send_state_json($a, $r->{state}));
}
sub set_password ($c) {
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
    if (defined(my $why = Hearth::API::Auth::password_refusal($c, $pw, 'the new password', email => $a->{email}, name => $a->{display_name}))) { return $c->api_error(400, "$why (or ask for a reset_link)") }
    $store->set_password($a->{account_id}, Hearth::Identity::Password::hash($pw), ($store->can('lock_cols') ? (via => 'api') : ()));
    # an administrator sets a password when something went wrong: every session, personal token, connected app and trusted
    # browser of the account goes with the old one (docs/login.md "What a new password ends")
    my $n = Hearth::API::Auth::revoke_access($store, $a->{account_id}, keep => '', reason => 'admin', via => 'api', by => $me->{email});
    $c->audit('password.set', account_id => $a->{account_id}, by => $me->{email});
    return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, password_set => JSON::PP::true, revoked => $n,
                                said => "Password set for $a->{email}: " . Hearth::Identity::Store::revoked_words($n, all => 1) . '.' });
}
sub grant_role ($c) {
    my $store = $c->app->identity; my $a = target($c) or return;
    my $b = body($c) // return;
    my $role = ref $b->{role} ? '' : $b->{role} // '';
    return $c->api_error(400, "unknown role '$role'") unless grep { $_->{role} eq $role } $store->known_roles;
    $store->grant($a->{account_id}, $role, via => 'api', admin_second_factor => Hearth::Identity::Admin::admin_second_factor($c->app->hearth));
    my $after = eval { $store->find_by_id($a->{account_id}) } // $a;
    return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, roles => [ $store->roles_of($a->{account_id}) ],
                                second_factor => second_factor_item($after, grace_days($c->app), ($store->can('factor_kinds') ? eval { $store->factor_kinds($a->{account_id}) } : ())) });
}
sub revoke_role ($c) {
    my $me = $c->api_current; my $store = $c->app->identity; my $a = target($c) or return;
    my $role = $c->param('role') // '';
    return $c->api_error(400, "unknown role '$role'") unless grep { $_->{role} eq $role } $store->known_roles;
    return $c->api_error(400, 'you cannot take the admin role from your own account') if $role eq 'admin' && $a->{account_id} == $me->{account_id};
    $store->revoke($a->{account_id}, $role);
    return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, roles => [ $store->roles_of($a->{account_id}) ] });
}
sub set_limits ($c) {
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
}
sub delete_account ($c) {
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
}
# ---- the fleet -------------------------------------------------------------------------------------------------
sub fleet ($c) {
    my $ov = overview($c->app) or return no_overview($c);
    my $now = time;
    return $c->render(json => { %$ov, age_seconds => Hearth::Fleet::Overview::age($ov, $now), stale => jbool(Hearth::Fleet::Overview::stale($ov, $now)) });
}
sub fleet_node ($c) {
    my $ov = overview($c->app) or return no_overview($c);
    my $name = lc($c->param('name') // '');
    my ($n) = grep { lc($_->{hostname} // '') eq $name || lc($_->{node} // '') eq $name || lc($_->{name} // '') eq $name } @{ $ov->{nodes} // [] };
    return $c->api_error(404, 'no such node in the overview') unless $n;
    my $who = $n->{hostname} // $n->{node};
    return $c->render(json => { %$n, problem_lines => [ grep { /^\Q$who\E: / } Hearth::Fleet::Overview::problem_lines($ov) ] });
}
sub fleet_problems ($c) {
    my $ov = overview($c->app) or return no_overview($c);
    my @lines = Hearth::Fleet::Overview::problem_lines($ov);
    return $c->render(json => { items => \@lines, total => scalar @lines, vips => [ Hearth::Fleet::Overview::vips($ov) ], summary => $ov->{summary} });
}
sub fleet_features ($c) {
    my $app = $c->app;
    my @cards = Hearth::Identity::Admin::feature_cards(overview($app), facts($app));
    return $c->render(json => { items => \@cards, total => scalar @cards });
}
sub fleet_certificates ($c) {
    my $r = Hearth::Identity::Admin::certificates(facts($c->app));
    return $c->render(json => { items => $r->{bundles}, total => scalar @{ $r->{bundles} }, nodes => $r->{nodes} });
}
sub fleet_backups ($c) { my @n = Hearth::Identity::Admin::backups(facts($c->app)); return $c->render(json => { items => \@n, total => scalar @n }) }
sub fleet_mail ($c) { my @n = Hearth::Identity::Admin::mail(facts($c->app)); return $c->render(json => { items => \@n, total => scalar @n }) }
sub fleet_upgrades ($c) {
    my $app = $c->app;
    my $r = Hearth::Identity::Admin::upgrades(overview($app), facts($app));
    return $c->render(json => { items => $r->{nodes}, total => scalar @{ $r->{nodes} }, candidate => $r->{candidate}, behind => [ map { $_->{node} } @{ $r->{behind} } ], masters => $r->{masters} });
}
# ---- the requests ------------------------------------------------------------------------------------------------
sub list_requests ($c) {
    my $rq = requests($c->app) or return $c->api_error(503, NO_QUEUE);
    my %o = (limit => limit_param($c, 50, 500));
    my $state = $c->param('state'); if (defined $state && length $state) { return $c->api_error(400, 'state is one of queued, running, done, failed, cancelled') unless grep { $_ eq $state } qw(queued running done failed cancelled); $o{state} = $state }
    my $kind = $c->param('kind'); $o{kind} = $kind if defined $kind && length $kind;
    my @items = map { request_item($_) } eval { $rq->list(%o) };
    return $c->render(json => { items => \@items, total => scalar @items, in_flight => (eval { $rq->in_flight } // 0) + 0 });
}
sub add_request ($c) {
    my $me = $c->api_current; my $app = $c->app;
    my $b = body($c) // return;
    my $kind = ref $b->{kind} ? '' : $b->{kind} // '';
    my $rq = requests($app) or return $c->api_error(503, NO_QUEUE);
    my ($args, $target);
    if ($kind =~ /^(mail|drive|calendar|webmail)\.purge-account$/) {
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
}
sub cancel_request ($c) {
    my $rq = requests($c->app) or return $c->api_error(503, NO_QUEUE);
    my $id = $c->param('id') // '';
    return $c->api_error(400, 'the request id is a number') unless $id =~ /^\d+$/;
    my $row = eval { $rq->get($id + 0) } or return $c->api_error(404, 'no such request');
    return $c->api_error(409, "request $id is $row->{state}, not queued: nothing to cancel") unless eval { $rq->cancel($id + 0) };
    $c->audit('request.cancelled', request_id => $id + 0, kind => $row->{kind});
    return $c->render(json => { request_id => $id + 0, state => 'cancelled' });
}
# ---- the activity ------------------------------------------------------------------------------------------------
# ---- the mail domains -----------------------------------------------------------------------------------------------
# the counts per domain from the identity store (none when the store cannot say: an old store, no database)
sub domain_counts ($app) { my $store = $app->identity; return ($store->can('domain_counts') ? eval { $store->domain_counts } : undef) // {} }
# the resolver this node asks: the first nameserver of /etc/resolv.conf (HEARTH_RESOLV_CONF in a test)
sub resolver () { my ($ns) = (eval { Hearth::Util::slurp($ENV{HEARTH_RESOLV_CONF} // '/etc/resolv.conf') } // '') =~ /^\s*nameserver\s+(\S+)/m; return $ns }
# one DNS question through Hearth::DNS::Probe (a test sets $app->{dns_probe}): the data strings of the answers of that type, or dies
sub dns_txt ($app, $server, $name, $type) {
    my $probe = $app->{dns_probe} // sub ($server, $name, $type) { require Hearth::DNS::Probe; return Hearth::DNS::Probe::query($server, $name, $type, 2) };
    my $r = $probe->($server, $name, $type);
    my @d = map { $_->{data} // '' } grep { ($_->{type} // '') eq $type } @{ $r->{answers} // [] };
    return [ map { join '', /"([^"]*)"/g } @d ] if $type eq 'TXT';
    return [ map { s/^(\d+)\s*$/$1 ./r } @d ];        # a null MX ("0 .") comes out of the probe with the root as nothing: spelt as the RFC does
}
# what DNS publishes for a domain now: the MX records, the SPF and DMARC TXTs, and per DKIM selector whether the key the mail
# nodes report is the one out there; { resolver, checked_at, mx, spf, dmarc, error } and `published` set on the selector rows
sub dns_check ($app, $item) {
    my $server = resolver();
    my %dns = (resolver => $server, checked_at => iso(time), mx => undef, spf => undef, dmarc => undef, error => undef);
    unless ($server) { $dns{error} = 'no resolver: /etc/resolv.conf names no nameserver'; return \%dns }
    my $d = $item->{domain};
    my @errors;
    my $ask = sub ($name, $type) { my $r = eval { dns_txt($app, $server, $name, $type) }; push @errors, "$name $type: " . Hearth::Util::errmsg($@) if $@; return $r };
    if (my $mx = $ask->($d, 'MX')) {
        my $host = lc($item->{mail_host} // '');
        $dns{mx} = { records => $mx, points_here => jbool(length $host && scalar(grep { lc($_) =~ /(?:^|\s)\Q$host\E\.?$/ } @$mx)) };
    }
    if (my $txt = $ask->($d, 'TXT')) { my ($spf) = grep { /^v=spf1\b/i } @$txt; $dns{spf} = { present => jbool(defined $spf), record => $spf } }
    if (my $txt = $ask->("_dmarc.$d", 'TXT')) { my ($rec) = grep { /^v=DMARC1\b/i } @$txt; my ($p) = defined $rec ? $rec =~ /\bp=([a-z]+)/i : (); $dns{dmarc} = { present => jbool(defined $rec), policy => (defined $p ? lc $p : undef), record => $rec } }
    for my $row (@{ $item->{dkim} }) {
        my $txt = $ask->("$row->{selector}._domainkey.$d", 'TXT') or next;
        my ($rec) = grep { /^v=DKIM1\b/i || /\bp=/ } @$txt;
        $row->{record_present} = jbool(defined $rec);
        $row->{published} = defined $row->{public} ? jbool(defined $rec && index($rec =~ s/\s+//gr, "p=$row->{public}") >= 0) : undef;
    }
    $dns{error} = join('; ', @errors) if @errors;
    return \%dns;
}
sub domain_item ($c, $domain, $facts, $counts, $check) {
    my $app = $c->app;
    my $item = Hearth::Identity::Admin::domain($domain, $facts, $counts, base => $app->base_domain);
    $item->{dns} = $check ? dns_check($app, $item) : undef;
    delete $_->{public} for @{ $item->{dkim} };          # the key itself is not for the answer: published says what matters
    return $item;
}
sub list_domains ($c) {
    my $app = $c->app;
    my $check = ($c->param('check') // '') =~ /^(?:1|true|yes)$/i ? 1 : 0;
    my ($facts, $counts) = (facts($app), domain_counts($app));
    my @items = map { domain_item($c, $_, $facts, $counts, $check) } @{ Hearth::API::Account::mail_domains($app) };
    return $c->render(json => { items => \@items, total => scalar @items, checked => jbool($check), nodes => scalar(grep { ($_->{feature} // '') eq 'mail' } @$facts) });
}
# one domain, whichever way the realm knows it: its row in the domains table (`managed`: domain-status's item, null when it has
# none) and, when it is a mail domain here, the counts, the DKIM keys and what DNS publishes (`mail_domain` true). A domain
# of the table that takes no mail here (a zone alone, removed, or a mail domain whose nodes say nothing yet) is never "no
# such mail domain": it answers its status with `mail_domain` false and a sentence saying why there is no mail block.
sub show_domain ($c) {
    my $app = $c->app;
    my $d = lc($c->param('domain') // '');
    my $st = Hearth::API::Account::domains_store($app);
    my $row = $st && Hearth::Util::valid_domain($d) ? eval { $st->get($d) } : undef;
    my $mail = grep { $_ eq $d } @{ Hearth::API::Account::mail_domains($app) };
    return $c->api_error(404, "no such domain: $d is neither one of the realm's domains (domains-list) nor one of its mail domains (list-domains)") unless $mail || $row;
    my $managed = $row ? Hearth::Domains::Check::item($row) : undef;
    unless ($mail) {
        my $why = Hearth::Domains::Store::gone_state($row->{state}) ? "$d is $row->{state}: it takes no mail in this realm"
                : !(grep { $_ eq 'mail' } @{ $row->{serves} // [] }) ? "$d is one of the realm's domains, but the realm takes no mail for it (it serves: " . (join(', ', @{ $row->{serves} // [] }) || 'nothing yet: sudo hearth domains import fills that in') . ')'
                : "$d is one of the realm's domains; its mail block comes once the mail nodes take it (within a minute of being added)";
        return $c->render(json => { domain => $d, mail_domain => jbool(0), managed => $managed, said => $why, state => $row->{state}, level => $managed->{level}, headline => $managed->{headline}, badge => $managed->{badge}, words => $managed->{words} });
    }
    return $c->render(json => { %{ domain_item($c, $d, facts($app), domain_counts($app), 1) }, mail_domain => jbool(1), managed => $managed });
}

# ---- the realm's domains (docs/domains.md) ---------------------------------------------------------------------------------
use constant NO_DOMAINS => 'the domains table is not in the realm\'s database yet (identity 021: hearthd with the domains release on an identity node, then hearth apply)';
sub domains_list ($c) {
    my $app = $c->app;
    my $st = Hearth::API::Account::domains_store($app) or return $c->api_error(503, NO_DOMAINS);
    require Hearth::Domains::Query;
    # search, filters, sort and paging (Hearth::Domains::Query, the admin page's too); with none of them the answer is the
    # one it always was: every row, the realm's own domain first, then by name
    my %p = map { ($_ => scalar $c->param($_)) } qw(q state registrar level expires_within_days glue sort limit offset);
    my ($q, @bad) = Hearth::Domains::Query::parse(\%p, api => 1);
    return $c->api_error(400, join('; ', @bad)) if @bad;
    my $fmt = $c->param('format') // 'json';
    return $c->api_error(400, 'format is json or csv') unless $fmt =~ /^(?:json|csv)$/;
    my $owner = $c->param('owner');
    if (defined $owner && length $owner) {
        if (lc $owner eq 'none') { $q->{owner} = 'none' }
        elsif ($owner =~ /^\d+$/) { $q->{owner} = $owner + 0 }
        else { my $a = eval { $app->identity->find(lc $owner) } or return $c->api_error(404, 'no such account'); $q->{owner} = $a->{account_id} }
    }
    my @rows = $st->list(defined $q->{state} ? (state => $q->{state}) : ());
    my $now = time;
    my $res = Hearth::Domains::Query::run(\@rows, $q, now => $now);
    if ($fmt eq 'csv') {
        my $name = 'domains-' . ($app->base_domain =~ s/[^A-Za-z0-9.-]//gr) . '.csv';
        $c->res->headers->content_disposition(qq{attachment; filename="$name"});
        $c->res->headers->header('Cache-Control' => 'private, no-store');
        $c->res->headers->content_type('text/csv; charset=utf-8');
        return $c->render(data => Mojo::Util::encode('UTF-8', Hearth::Domains::Query::csv($res->{rows}, resolvers => [ Hearth::Domains::Query::resolvers_of(\@rows, resolvers_of($app)) ], now => $now)));
    }
    my %counts; $counts{ $_->{state} }++ for @{ $res->{all} };
    return $c->render(json => { items => [ map { Hearth::Domains::Check::item($_, now => $now) } @{ $res->{rows} } ], total => $res->{total}, counts => \%counts,
                                (defined $q->{limit} ? (limit => $q->{limit}) : ()), (defined $q->{offset} ? (offset => $q->{offset}) : ()) });
}
sub domain_status ($c) {
    my $app = $c->app;
    my $st = Hearth::API::Account::domains_store($app) or return $c->api_error(503, NO_DOMAINS);
    my $d = lc($c->param('domain') // '');
    my $row = $st->get($d) or return $c->api_error(404, 'no such domain: it is not one of the realm\'s domains');
    my $fresh = ($c->param('fresh') // '') =~ /^(?:1|true|yes)$/i ? 1 : 0;
    my $rid;
    if ($fresh) {
        my $exp = Hearth::Domains::Check::expected_for(cfg => $app->hearth, facts => facts($app));
        my $g = Hearth::Domains::Check::glue($d, $exp, probe => $app->{domains_probe}, resolvers => resolvers_of($app));
        Hearth::Domains::Check::record_glue($st, $row, $g, $exp);
        if (length($row->{registrar} // '') && (my $rq = requests($app))) {
            $rid = eval { $rq->add(kind => 'domains.check', args => { domain => $d }, target => undef, asked_by => $c->api_current->{email}) };
            $c->audit('request.added', request_id => $rid + 0, kind => 'domains.check') if defined $rid;
        }
        $row = $st->get($d);
    }
    return $c->render(json => { %{ Hearth::Domains::Check::item($row) }, fresh => jbool($fresh), request_id => (defined $rid ? $rid + 0 : undef) });
}
# the context the domains' changes run in (Hearth::Domains::Manage): this API's handles, the admin who asks
sub manage_ctx ($c, $st) {
    my $app = $c->app; my $me = $c->api_current;
    require Hearth::Domains::Manage;
    return { store => $st, identity => $app->identity, requests => requests($app), cfg => $app->hearth, facts => facts($app), by => $me->{email}, by_id => $me->{account_id}, via => 'api' };
}
# the domain's id a confirming change carries: `id`, or `uuid` (the name domains-list answers it under)
sub _id_of ($b) { my $v = $b->{id} // $b->{uuid}; return defined $v && !ref $v ? "$v" : undef }
sub _flag ($v) { return (defined $v && !ref $v && $v =~ /^(?:1|true|yes|on)$/i) || (ref $v && JSON::PP::is_bool($v) && $v) ? 1 : 0 }
sub _refused ($c, $e) { my $m = Hearth::Util::errmsg($e) =~ s/^domains: //r; return $c->api_error(($m =~ /^\S+ is not one of the realm's domains$/ ? 404 : 400), $m) }
sub domain_add ($c) {
    my $st = Hearth::API::Account::domains_store($c->app) or return $c->api_error(503, NO_DOMAINS);
    return $c->api_error(503, 'the domains table has no columns of identity 022 yet: hearth apply on an identity node after the upgrade') unless $st->has_022;
    my $b = body($c) // return;
    my $x = manage_ctx($c, $st);
    my %o = (domain => $b->{domain}, registrar => $b->{registrar}, owner => $b->{owner});
    if (_flag($b->{dry_run})) {
        my $plan = Hearth::Domains::Manage::plan_add($x, %o);
        return $c->api_error(400, join('; ', @{ $plan->{problems} })) if @{ $plan->{problems} };
        return $c->render(json => { domain => $plan->{domain}, state => undef, registrar => (length($plan->{registrar} // '') ? $plan->{registrar} : undef), owner => $plan->{owner}, request_id => undef, dry_run => jbool(1), steps => $plan->{steps}, said => "Nothing was written: adding $plan->{domain} would take these steps.", item => undef });
    }
    my $r = eval { Hearth::Domains::Manage::add($x, %o) } or return _refused($c, $@);
    my $row = $st->get($r->{domain});
    return $c->render(status => 201, json => { domain => $r->{domain}, state => $row->{state}, registrar => (length($r->{registrar} // '') ? $r->{registrar} : undef), owner => $r->{owner}, request_id => (defined $r->{request_id} ? $r->{request_id} + 0 : undef), dry_run => jbool(0), steps => $r->{steps}, said => $r->{said}, item => Hearth::Domains::Check::item($row) });
}
sub domain_assign ($c) {
    my $st = Hearth::API::Account::domains_store($c->app) or return $c->api_error(503, NO_DOMAINS);
    my $b = body($c) // return;
    return $c->api_error(400, 'owner is an address, an account id or none') unless exists $b->{owner} && !ref $b->{owner};
    my $r = eval { Hearth::Domains::Manage::assign(manage_ctx($c, $st), $c->param('domain'), $b->{owner}) } or return _refused($c, $@);
    return $c->render(json => { %$r, item => Hearth::Domains::Check::item($st->get($r->{domain})) });
}
sub domain_set_glue ($c) {
    my $st = Hearth::API::Account::domains_store($c->app) or return $c->api_error(503, NO_DOMAINS);
    my $b = body($c) // return;
    my $r = eval { Hearth::Domains::Manage::set_glue(manage_ctx($c, $st), $c->param('domain'), (ref $b->{to} ? '' : $b->{to} // ''), confirm => (ref $b->{confirm} ? '' : $b->{confirm}), id => _id_of($b)) } or return _refused($c, $@);
    return $c->render(status => 202, json => { domain => $r->{domain}, to => $r->{to}, request_id => (defined $r->{request_id} ? $r->{request_id} + 0 : undef), said => $r->{said}, item => Hearth::Domains::Check::item($st->get($r->{domain})) });
}
sub domain_remove ($c) {
    my $st = Hearth::API::Account::domains_store($c->app) or return $c->api_error(503, NO_DOMAINS);
    my $b = body($c) // return;
    my $r = eval { Hearth::Domains::Manage::remove(manage_ctx($c, $st), $c->param('domain'), confirm => (ref $b->{confirm} ? '' : $b->{confirm}), id => _id_of($b), force => _flag($b->{force}), restore_registrar_dns => _flag($b->{restore_registrar_dns})) } or return _refused($c, $@);
    return $c->render(status => 202, json => { domain => $r->{domain}, state => 'removing', aliases => $r->{aliases}, request_id => (defined $r->{request_id} ? $r->{request_id} + 0 : undef), force => jbool($r->{force}), restore_registrar_dns => jbool($r->{restore_registrar_dns}),
                                               restore_until => $st->get($r->{domain}) ? Hearth::Domains::Check::item($st->get($r->{domain}))->{restore_until} : undef, said => $r->{said} });
}
sub domain_restore ($c) {
    my $st = Hearth::API::Account::domains_store($c->app) or return $c->api_error(503, NO_DOMAINS);
    return $c->api_error(503, 'the domains table has no columns of identity 023 yet: hearth apply on an identity node after the upgrade') unless $st->has_023;
    my $r = eval { Hearth::Domains::Manage::restore(manage_ctx($c, $st), $c->param('domain')) } or return _refused($c, $@);
    return $c->render(json => { domain => $r->{domain}, state => $r->{state}, aliases => $r->{aliases}, skipped => $r->{skipped}, said => $r->{said}, item => Hearth::Domains::Check::item($st->get($r->{domain})) });
}
# buying a domain: queued for the node that holds the registrar account (Hearth::Domains::request_buy, behind the guard of
# Hearth::Domains::Buy); the answer carries what the purchases table says of the domain so far
sub domains_buy ($c) {
    my $app = $c->app;
    my $st = Hearth::API::Account::domains_store($app) or return $c->api_error(503, NO_DOMAINS);
    require Hearth::Domains::Buy;
    my $dbh = $st->dbh;
    return $c->api_error(503, 'the purchases table is not in the realm\'s database yet (identity 024): hearth apply on an identity node after the upgrade') unless Hearth::Domains::Buy::table_ok($dbh);
    my $rq = requests($app) or return $c->api_error(503, NO_QUEUE);
    my $b = body($c) // return;
    my $d = lc($c->param('domain') // '');
    return $c->api_error(400, "'$d' is not a domain name") unless Hearth::Util::valid_domain($d) && $d =~ /\./;
    for my $k (qw(registrar years confirm cost quote_id)) { return $c->api_error(400, "$k is a single value") if ref $b->{$k} }
    my ($confirm, $cost, $quote) = @$b{qw(confirm cost quote_id)};
    my $given = grep { defined } $confirm, $cost, $quote;
    return $c->api_error(400, 'confirm, cost and quote_id go together: the domain typed again, the registrar\'s price and the dry run\'s quote (leave all three out for a dry run)') if $given && $given < 3;
    my $real = $given ? 1 : 0;
    if ($real) {
        return $c->api_error(400, "type the domain's name, $d, in confirm to buy it") unless lc($confirm =~ s/^\s+|\s+$//gr) eq $d;
        return $c->api_error(400, 'cost is the price in dollars as the dry run said it (e.g. 9.73)') unless defined Hearth::Domains::Buy::usd_to_cents($cost);
        return $c->api_error(400, 'quote_id is the id the dry run gave (domains-buy-status shows it once the node answered): run the dry run again for one') unless defined Hearth::Domains::Buy::norm_quote($quote);
        return $c->api_error(503, 'the quotes table is not in the realm\'s database yet (identity 025): hearth apply on an identity node after the upgrade') unless Hearth::Domains::Buy::quotes_ok($dbh);
    }
    my $years = $b->{years} // 1;
    return $c->api_error(400, 'years is 1 (the registrar\'s minimum term) for now') unless "$years" eq '1';
    my $me = $c->api_current;
    my %args = (domain => $d, years => 1, asked_by => $me->{email}, asked_at => time, (defined $b->{registrar} && length $b->{registrar} ? (registrar => "$b->{registrar}") : ()),
                ($real ? (confirm => "$confirm", cost => "$cost", quote => Hearth::Domains::Buy::norm_quote($quote)) : ()));
    my $rid = eval { $rq->add(kind => 'domains.buy', args => \%args, target => undef, asked_by => $me->{email}) };
    return $c->api_error(503, 'the request could not be queued: ' . Hearth::Util::errmsg($@)) unless defined $rid;
    $c->audit('domain.buy-asked', domain => $d, request_id => $rid + 0, dry_run => ($real ? 0 : 1), ($real ? (cost => "$cost", quote_id => $args{quote}) : ()), registrar => $args{registrar});
    my @rows = Hearth::Domains::Buy::rows($dbh, $d);
    my ($ordered) = grep { $_->{state} eq 'ordered' } @rows;
    my $said = $real ? "The order of $d at \$$cost is queued for the node that holds the registrar account (request $rid): it is made there only if every guard holds -- the result is in list-requests within a minute."
                     : "A dry run of buying $d is queued for the node that holds the registrar account (request $rid): its words and its quote_id are in domains-buy-status (GET .../$d/buy/$rid) within a minute. Nothing is bought.";
    $said = "$d was bought already (order $ordered->{order_id}): asking again sends no second order. $said" if $ordered;
    return $c->render(status => 202, json => { domain => $d, registrar => $args{registrar}, dry_run => jbool(!$real), request_id => $rid + 0,
        price => (@rows ? Hearth::Domains::Buy::usd($rows[0]{cost_cents}) : undef), order_id => ($ordered ? $ordered->{order_id} : undef),
        purchases => [ map { Hearth::Domains::Buy::item($_) } @rows ], said => $said });
}
# one purchase request of the domain: its state, its words, and -- a dry run with nothing in the way -- the quote the order names
sub domains_buy_status ($c) {
    my $app = $c->app;
    my $rq = requests($app) or return $c->api_error(503, NO_QUEUE);
    require Hearth::Domains::Buy;
    my $d = lc($c->param('domain') // '');
    my $id = $c->param('request_id') // '';
    my $r = $id =~ /^\d{1,12}$/ ? eval { $rq->get($id) } : undef;
    return $c->api_error(404, 'no such purchase request of that domain') unless $r && $r->{kind} eq 'domains.buy' && ref $r->{args} eq 'HASH' && ($r->{args}{domain} // '') eq $d;
    my $a = $r->{args};
    my $real = defined $a->{confirm} ? 1 : 0;
    my $ready = !$real && $r->{state} eq 'done' ? Hearth::Domains::Buy::ready_line($r->{result}) : undef;
    my @lines = grep { length } split /\n/, $r->{result} // '';
    my $said = $r->{state} =~ /^(?:queued|running)$/ ? "The node that holds the registrar account has not answered yet ($r->{state}): ask again in a minute."
             : $ready && defined $ready->{quote_id} ? "Ready to buy $d for \$$ready->{price} at $ready->{registrar}: send domains-buy with confirm $d, cost $ready->{price} and quote_id $ready->{quote_id} within 15 minutes."
             : $ready ? "Ready to buy $d, but the node made no quote (identity 025 missing, or an older hearthd there): an order needs one."
             : $r->{state} eq 'done' && !$real ? "$d cannot be bought now: the words say why." : "The request is $r->{state}.";
    return $c->render(json => { domain => $d, request_id => $r->{request_id} + 0, state => $r->{state}, dry_run => jbool(!$real), registrar => $a->{registrar} // ($ready ? $ready->{registrar} : undef),
                                result => \@lines, ready => jbool($ready ? 1 : 0), price => ($ready ? $ready->{price} : ($real ? $a->{cost} : undef)), quote_id => ($ready ? $ready->{quote_id} : ($real ? $a->{quote} : undef)), said => $said });
}
# the public resolvers the realm asks (features.domains.resolvers here, else 8.8.8.8 and 1.1.1.1)
sub resolvers_of ($app) { my $r = $app->feature('domains')->{resolvers}; return ref $r eq 'ARRAY' && @$r ? [ @$r ] : [ Hearth::Domains::Check::RESOLVERS ] }

# ---- the OAuth clients (the apps; docs/api.md "Apps and AI clients") ---------------------------------------------------------

sub oauth_client_item ($k) {
    return { client_id => $k->{client_id}, name => $k->{name}, public => jbool($k->{public}), redirect_uris => $k->{redirect_uris}, client_uri => $k->{client_uri}, logo_uri => $k->{logo_uri},
             scope => $k->{scope}, registered_by => $k->{registered_by}, created_at => iso($k->{created_at}), last_used_at => iso($k->{last_used_at}),
             accounts => ($k->{accounts} // 0) + 0, tokens => ($k->{tokens} // 0) + 0 };
}
sub oauth_clients ($c) {
    my @rows = map { oauth_client_item($_) } @{ $c->app->identity->oauth_apps // [] };
    return $c->render(json => { items => \@rows, total => scalar @rows });
}
sub delete_oauth_client ($c) {
    my $store = $c->app->identity;
    my $id = $c->param('client_id') // '';
    my $k = $id =~ /^[A-Za-z0-9_.-]{1,128}$/ ? eval { $store->oauth_client($id) } : undef;
    return $c->api_error(404, 'no such OAuth client') unless $k;
    return $c->api_error(409, 'this client is one of the realm\'s own (a feature registered it), not an app: it is not removed here') unless ($k->{kind} // 'suite') eq 'app';
    my ($n) = grep { $_->{client_id} eq $id } @{ $store->oauth_apps // [] };
    $store->remove_oauth_app($id, via => 'api');
    $c->audit('app.removed', client => $id, name => $k->{name});
    return $c->render(json => { ok => \1, accounts_disconnected => ($n ? $n->{accounts} + 0 : 0) });
}

sub admin_activity ($c) {
    my $store = $c->app->identity;
    my $q = $c->param('q') // ''; $q =~ s/^\s+|\s+$//g;
    my $limit = limit_param($c, 50, 500);
    my $before = ($c->param('before') // '') =~ /^\d+$/ ? $c->param('before') + 0 : undef;
    my %o = ((length $q ? (email => $q) : ()), (defined $before ? (before => $before) : ()));
    my @rows = eval { $store->audit_rows(%o, limit => $limit) };
    my $total = eval { $store->audit_count(length $q ? (email => $q) : ()) } // scalar @rows;
    my @items = map { Hearth::API::Account::activity_item($_) } @rows;
    return $c->render(json => { items => \@items, total => $total + 0, next => (@items == $limit ? $items[-1]{id} : undef) });
}

# ---- billing (docs/billing.md): the realm's Stripe customers ---------------------------------------------------------------
sub billing_customers ($c) { require Hearth::API::Billing; return Hearth::API::Billing::customers($c) }

# the domains of an account's own and the administrator's offers/requests (docs/domains.md "Domains of your own"): their
# handlers live in Hearth::API::AccountDomains and are installed here under the ids' names when this module loads
require Hearth::API::AccountDomains; Hearth::API::AccountDomains->install;

# ---- the lock (Hearth::Identity::Lock; docs/login.md "Locking an account") ------------------------------------------------
sub admin_lock_account ($c) {
    my $me = $c->api_current; my $a = target($c) or return;
    my $b = body($c) // return;
    return $c->api_error(400, 'you cannot lock your own account here: lock-account does') if $a->{account_id} == $me->{account_id};
    require Hearth::Identity::Lock;
    my $r = eval { Hearth::Identity::Lock::lock($c->app->identity, $a->{account_id}, how => 'admin', by => $me->{email}, why => (ref $b->{why} ? undef : $b->{why}), client => $c->tx->remote_address, via => 'api') }
        or return $c->api_error(500, 'the account could not be locked: ' . Hearth::Util::errmsg($@));
    return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, locked => jbool(1), already => jbool($r->{already}),
                                revoked => { map { $_ => ($r->{revoked}{$_} // 0) + 0 } qw(sessions tokens apps browsers) }, said => "$a->{email} " . ($r->{already} ? 'was locked already.' : 'is locked.') });
}
sub admin_unlock_account ($c) {
    my $me = $c->api_current; my $a = target($c) or return;
    require Hearth::Identity::Lock;
    my $r = eval { Hearth::Identity::Lock::unlock($c->app->identity, $a->{account_id}, how => 'admin', by => $me->{email}) }
        or return $c->api_error(500, 'the account could not be unlocked: ' . Hearth::Util::errmsg($@));
    return $c->render(json => { account_id => $a->{account_id} + 0, email => $a->{email}, unlocked => jbool(1), already => jbool($r->{already}), said => "$a->{email} " . ($r->{already} ? 'was not locked.' : 'is unlocked.') });
}
sub unlock_request_item ($r) {
    return { (map { $_ => $r->{$_} } qw(email locked_at locked_why at via client note state answered_at answered_by answer_note)), id => $r->{id} + 0, account_id => $r->{account_id} + 0, locked => jbool($r->{locked}), admin => jbool($r->{admin}) };
}
sub admin_unlock_requests ($c) {
    require Hearth::Identity::Lock;
    my $state = ($c->param('state') // 'open') eq 'all' ? 'all' : 'open';
    my $rows = eval { Hearth::Identity::Lock::requests($c->app->identity, state => $state, limit => 500) } // [];
    return $c->render(json => { items => [ map { unlock_request_item($_) } @$rows ], total => scalar @$rows });
}
sub admin_unlock_request_answer ($c) {
    my $me = $c->api_current;
    my $b = body($c) // return;
    require Hearth::Identity::Lock;
    my $answer = lc(ref $b->{answer} ? '' : $b->{answer} // '');
    return $c->api_error(400, 'answer is approve or deny') unless $answer =~ /^(?:approve|deny)$/;
    my $r = eval { Hearth::Identity::Lock::answer($c->app->identity, $c->param('id'), $answer, by => $me->{email}, note => (ref $b->{note} ? undef : $b->{note}), via => 'api') };
    unless ($r) { my $e = Hearth::Util::errmsg($@); return $c->api_error($e =~ /no such/ ? 404 : $e =~ /already/ ? 409 : 400, $e) }
    return $c->render(json => { %{ unlock_request_item($r) }, said => "$r->{email} " . ($r->{state} eq 'approved' ? 'is unlocked.' : 'stays locked: the request is turned down.') });
}

1;
