package Hearth::Identity::Admin;
use v5.36;
use JSON::PP ();
use POSIX ();
use Hearth::Util ();
use Hearth::Quotas ();
use Hearth::Fleet::Overview ();

# What the admin page (login.<base_domain>/admin, docs/login.md "The admin page") and the API (api.<base_domain>,
# /api/v1/admin/..., docs/api.md) do and say, in one place: the words for statuses, audit events and requests; the
# account an admin action names; the Features pages' reads of the fleet overview and the facts (fleet.facts); the
# limits of one account; the request a button queues; the delete walk. Plain functions over the stores the caller
# hands in (Hearth::Identity::Store, Hearth::Fleet::Requests, Hearth::Quotas; fakes in tests) -- nothing here opens a
# database or renders a page.
#
#   status_word($status)  when_text($stamp)  ago_text($stamp)  days_text($days)  vnum($version)
#   event_words($event, \%details)   audit_row($row)                the audit log in words (who, words, client)
#   kinds()  button_kinds()  request_words($kind, \%args, $target)  args_text(\%args)  request_row($row)
#   target($store, $email)                                          the account an admin action names, or undef
#   request_args($kind, sub ($field) { ... })                       (\%args, $target) for a kind a button queues; dies in words
#   feature_cards($ov, \@facts)  facts_headline($feature, \@facts)  certificates(\@facts)  backups(\@facts)  mail(\@facts)  domain($d, \@facts, $counts)
#   upgrades($ov, \@facts)       store_features($ov, $quotas)
#   account_limits($quotas, $account_id)                            { mail => { limit_mb, quota_mb, default_mb, bytes, items, counted_ago, over }, drive => ... }
#   set_limit($quotas, $feature, $account_id, $size)                { mb => N } or { default => 1, default_mb => N }; dies in words
#   delete_account(store => ..., requests => ..., account => $a, features => [...], asked_by => $email)  delete_words($a, $result, \@features, $has_queue)
#   link_life($cfg)  invite_mail($bd, $a, $link, $days, $login_url)  reset_mail($bd, $a, $link, $hours, $recovery)
#
# @facts is what Hearth::Fleet::Requests::facts gives: [ { feature, node, facts (a hash), at } ]; $ov the overview
# Hearth::Fleet::Overview::load gives, or undef.

# ---- words: stamps, statuses, request kinds and audit events ---------------------------------------------------

# a stamp as the page says it: unix seconds (the requests and facts) or a database string ('2026-12-23 10:40:12+00')
# both come out "2026-12-23 10:40"; nothing for nothing
sub when_text ($x) {
    return '' unless defined $x && length $x;
    return POSIX::strftime('%Y-%m-%d %H:%M', localtime $x) if $x =~ /^\d{9,}(?:\.\d+)?$/;
    return substr("$x", 0, 16);
}
# "40 s ago" for a unix stamp, the stamp's words otherwise
sub ago_text ($x) {
    return '' unless defined $x && length $x;
    return Hearth::Fleet::Overview::ago(time - $x) if $x =~ /^\d{9,}(?:\.\d+)?$/;
    return when_text($x);
}
# a status in the page's words: a disabled account is suspended
my %STATUS_WORD = (active => 'active', disabled => 'suspended', archived => 'archived', deleted => 'deleted');
sub status_word ($status) { return $STATUS_WORD{ $status // '' } // ($status // '') }
# the number in a version, for sorting ("0.89.0" > "0.88.5")
sub vnum ($v) { my @p = ($v // '') =~ /(\d+)/g; return join '', map { sprintf '%06d', $p[$_] // 0 } 0 .. 3 }
# "in 12 days" / "expired 3 days ago" / "expires today"
sub days_text ($d) { return 'unknown' unless defined $d; $d = int $d; return $d < 0 ? 'expired ' . (-$d) . ' day' . ($d == -1 ? '' : 's') . ' ago' : $d == 0 ? 'expires today' : "in $d day" . ($d == 1 ? '' : 's') }

# ---- the second factor's requirement (docs/login.md "The second factor"), as every door reads it from the config ----

# does the realm ask its administrators for the factor (features.login.admin_second_factor; on unless it says false)
sub admin_second_factor ($cfg) { my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' ? $cfg->{features}{login} : undef; my $v = ref $f eq 'HASH' ? $f->{admin_second_factor} : undef; return defined $v ? Hearth::Util::bool($v) : 1 }
# the days an account that must have a factor has to enrol one before its sign-in may do nothing else
# (features.login.second_factor_grace_days; 7; 0 = none)
sub grace_days ($cfg) { my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' ? $cfg->{features}{login} : undef; my $d = ref $f eq 'HASH' ? $f->{second_factor_grace_days} : undef; return (defined $d && $d =~ /^\d+$/) ? $d + 0 : 7 }
# "N days" / "1 day"
sub days_word ($n) { return "$n day" . ($n == 1 ? '' : 's') }
# the grace of an account (Hearth::Identity::Store::second_factor_grace) in words, for the pages, the API's account rows and the
# terminal: "required since 2026-12-25 10:00; the grace ends 2027-01-01 10:00 (6 days left)" / "...; the grace ended 2027-01-01
# 10:00" / "required" (marked before the clock existed)
sub grace_words ($g) {
    return '' unless ref $g eq 'HASH';
    return 'required' if $g->{open};
    my ($since, $ends) = (when_text($g->{since_epoch}), when_text($g->{ends_epoch}));
    return $g->{over} ? "required since $since; the grace ended $ends" : "required since $since; the grace ends $ends (" . days_word($g->{days_left}) . ' left)';
}

# the request kinds the page knows (docs/fleet.md, "Admin requests"): the ones a button queues (fields: the form fields
# that become args, target: the form names the node), and the purge-account kinds the Delete action queues itself
my %KIND = (
    'certificates.renew'     => { words => 'renew a certificate bundle', fields => [qw(bundle force)], button => 1 },
    'backup.run'             => { words => 'back up a node now', fields => [], button => 1, target => 1 },
    'fleet.upgrade'          => { words => 'upgrade the fleet', fields => [], button => 1 },
    'mail.purge-account'     => { words => "remove a deleted account's mailbox" },
    'mail.kick-account'      => { words => "end an account's open mail connections (after a new password, a revocation, a lock, a suspension)" },
    'drive.purge-account'    => { words => "remove a deleted account's drive folder" },
    'calendar.purge-account' => { words => "remove a deleted account's calendars and contacts" },
    'webmail.purge-account'  => { words => "remove a deleted account's webmail rows (identities, settings)" },
    'domains.check'          => { words => 'check a domain now (its glue and its registration)' },     # the Domains page's Check now (docs/domains.md)
    'domains.set-glue'       => { words => 'point a domain\'s nameservers at the realm or back at the registrar' },     # Add / Set glue / Remove (docs/domains.md)
);
sub kinds () { return { map { $_ => { %{ $KIND{$_} } } } keys %KIND } }
sub button_kinds () { return sort grep { $KIND{$_}{button} } keys %KIND }
# one request in words, with what it names: "renew the certificate bundle suite (forced)", "back up node-a now",
# "remove the mailbox of ann@example.com"
sub request_words ($kind, $args = {}, $target = undef) {
    $args = {} unless ref $args eq 'HASH';
    return (defined $args->{bundle} ? "renew the certificate bundle $args->{bundle}" : 'renew every certificate bundle that is due') . ($args->{force} ? ' (forced)' : '') if $kind eq 'certificates.renew';
    return 'back up ' . ($target // 'a node') . ' now' if $kind eq 'backup.run';
    return 'upgrade the fleet' . ($target ? " from $target" : '') if $kind eq 'fleet.upgrade';
    return 'check the domain ' . ($args->{domain} // '?') . ' now (glue and registration)' if $kind eq 'domains.check';
    return 'set up the registrar account ' . ($args->{name} // '?') . (defined $args->{type} ? " ($args->{type})" : '') if $kind eq 'domains.registrar-add';
    return 'check the registrar account ' . ($args->{name} // '?') if $kind eq 'domains.registrar-verify';
    return 'set the nameservers of ' . ($args->{domain} // '?') . (($args->{to} // 'suite') eq 'registrar' ? ' back to the registrar\'s own DNS' : ' to the realm\'s') if $kind eq 'domains.set-glue';
    return 'end the open mail connections of ' . ($args->{email} // ('account ' . ($args->{account_id} // '?'))) . (defined $args->{reason} ? " (after: $args->{reason})" : '') if $kind eq 'mail.kick-account';
    if ($kind =~ /^(\w+)\.purge-account$/) {
        my %what = (mail => 'mailbox', drive => 'drive folder', calendar => 'calendars and contacts', webmail => 'webmail identities and settings');
        return 'remove the ' . ($what{$1} // "$1 data") . ' of ' . ($args->{email} // ('account ' . ($args->{account_id} // '?')));
    }
    my $k = $KIND{$kind};
    return $k ? $k->{words} : $kind;
}
# the arguments of a request for the table, without anything that looks like a secret
sub args_text ($args) {
    return '' unless ref $args eq 'HASH' && %$args;
    return join(', ', map { "$_ " . (ref $args->{$_} ? JSON::PP->new->canonical->encode($args->{$_}) : $args->{$_} // '') } grep { !/pass|secret|token|key|hash/i } sort keys %$args);
}
# a request row for a table: the row with its words and its arguments summarized
sub request_row ($r) { return { %$r, words => request_words($r->{kind}, $r->{args}, $r->{target}), args_text => args_text($r->{args}) } }

# an audit event in words, with what its details say (the address, the role, the mail that failed)
sub event_words ($event, $d) {
    $d = {} unless ref $d eq 'HASH';
    my %w = (
        'login.ok' => 'signed in', 'login.basic' => 'signed in with a password (an app)', 'login.failed' => 'sign-in failed', 'login.throttled' => 'sign-in refused: too many failures',
        'login.refused' => 'sign-in refused: a second factor must be set up first (the grace has run)',
        'password.set' => 'password set', 'account.created' => 'account created', 'account.disabled' => 'suspended', 'account.active' => 'active again',
        'account.archived' => 'archived', 'account.deleted' => 'deleted', 'account.purged' => 'removed for good', 'account.renamed' => 'display name changed',
        'recovery.set' => 'recovery address set', 'recovery.cleared' => 'recovery address cleared', 'account.invited' => 'invited',
        'limit.set' => 'limit set', 'request.added' => 'request queued', 'request.cancelled' => 'request cancelled', 'token.created' => 'API token made', 'token.revoked' => 'API token revoked', 'sessions.cleared' => 'signed out everywhere else',
        'reset.requested' => 'asked for a reset link', 'blocklink.on' => 'footer link in mail turned on', 'blocklink.off' => 'footer link in mail turned off',
        'alias.added' => 'address added', 'alias.removed' => 'address removed', 'alias.enabled' => 'address resumed', 'alias.disabled' => 'address paused',
        'alias.blocked' => 'address blocked', 'alias.unblocked' => 'address unblocked', 'token.reset' => 'reset link made', 'token.invite' => 'invitation made',
        'logout' => 'signed out',
        'second_factor.enrolled' => 'second factor enrolled', 'second_factor.removed' => 'second factor turned off', 'second_factor.reset' => 'second factor reset by an operator',
        'second_factor.failed' => 'a second-factor code was wrong', 'recovery_code.used' => 'a recovery code was used', 'admin.step_up' => 'stepped up as administrator',
        'second_factor.mailed' => 'a second-factor code was mailed', 'second_factor.approved' => 'a sign-in was approved from the mail', 'second_factor.refused' => 'a sign-in was refused from the mail ("This wasn\'t me")',
        'second_factor.required' => 'a second factor is required of this account (an operator)', 'second_factor.optional' => 'a second factor is optional for this account again (an operator)',
        'recovery.confirmed' => 'recovery address confirmed', 'recovery_codes.renewed' => 'new recovery codes made',
        'browser.trusted' => 'a browser was trusted for 30 days', 'browser.forgotten' => 'a trusted browser was forgotten', 'browsers.forgotten' => 'every trusted browser was forgotten',
        'app.registered' => 'an app registered itself', 'app.connected' => 'an app was allowed in', 'app.revoked' => 'an app was disconnected', 'app.removed' => 'an app was removed by an administrator',
        'invite.allowance' => 'number of invites set by an administrator', 'invite.settings' => 'the realm\'s invite numbers set by an administrator', 'settings.changed' => 'a realm setting was changed', 'send.limit' => 'mail out while limited set by an administrator',
        'domain.added' => 'domain added', 'domain.assigned' => 'domain assigned', 'domain.glue' => 'domain\'s nameservers to be changed', 'domain.glue-set' => 'domain\'s nameservers changed at the registrar',
        'domain.glue-refused' => 'registrar write refused', 'domain.removing' => 'domain removal started', 'domain.removed' => 'domain removed (its zone dropped; restorable for a while)',
        'domain.restored' => 'domain restored (its removal undone)', 'domain.purged' => 'removed domain purged (its time to be restored over)',
        'access.revoked' => 'a new password signed everything else out',
        'account.locked' => 'locked', 'account.unlocked' => 'unlocked', 'unlock.requested' => 'asked the administrators to be unlocked', 'unlock.answered' => 'an unlock request was answered',
        'unlock.code_sent' => 'an unlock code was mailed to the recovery address', 'unlock.asked' => 'the unlock or lock page was used',
        'vault.granted' => 'the Vault was made available', 'vault.revoked' => 'the Vault was taken away (no longer available)',
        'token.refreshed' => 'a token was refreshed', 'token.replayed' => 'a spent refresh token was presented again', 'mcp.call' => 'an MCP tool was called',
    );
    my $w = $w{$event} // $event;
    $w = ($event eq 'role.granted' ? 'role granted' : 'role revoked') . (defined $d->{role} ? ": $d->{role}" : '') if $event =~ /^role\.(granted|revoked)$/;
    $w .= " $d->{address}" if $event =~ /^alias\./ && defined $d->{address};
    $w .= ' (' . join(', ', @{ $d->{roles} }) . ')' if $event eq 'account.created' && ref $d->{roles} eq 'ARRAY' && @{ $d->{roles} };
    if ($event eq 'vault.granted') {
        $w .= ' ' . (defined $d->{until} ? "until $d->{until}" : 'with no end') . (defined $d->{for} && $d->{for} ne 'no end' ? " ($d->{for})" : '') . (defined $d->{by} ? " by $d->{by}" : '') . (defined $d->{note} ? " -- $d->{note}" : '');
    }
    $w .= (defined $d->{by} ? " by $d->{by}" : '') . (defined $d->{note} ? " -- $d->{note}" : '') if $event eq 'vault.revoked';
    $w .= " via $d->{via}" if $event eq 'alias.blocked' && defined $d->{via} && $d->{via} ne 'cli';
    $w .= $d->{kind} eq 'mail' ? ': the code by mail' : ': the authenticator app' if $event =~ /^second_factor\.(?:enrolled|removed)$/ && defined $d->{kind};
    $w .= " ($d->{feature}: " . ($d->{limit} eq 'default' ? "the realm's default" : Hearth::Util::size_text($d->{limit})) . ')' if $event eq 'limit.set' && defined $d->{feature} && defined $d->{limit};
    $w .= " ($d->{kind}" . (defined $d->{request_id} ? " #$d->{request_id}" : '') . ')' if $event =~ /^request\./ && defined $d->{kind};
    $w .= " ($d->{name})" if $event =~ /^token\.(created|revoked)$/ && defined $d->{name};
    $w .= ': ' . ($d->{name} // $d->{client}) . (($event eq 'app.connected' && defined $d->{scope}) ? " ($d->{scope})" : '') if $event =~ /^app\./ && (defined $d->{name} || defined $d->{client});
    $w .= ": $d->{tool}" . (defined $d->{status} ? " ($d->{status})" : '') if $event eq 'mcp.call' && defined $d->{tool};
    $w .= " -- $d->{reason}" if $event eq 'token.revoked' && defined $d->{reason};
    if ($event eq 'access.revoked') {
        require Hearth::Identity::Store;
        my %why = (reset => 'a forgot-password reset', change => 'a password change', admin => 'an administrator set the password', cli => 'an operator set the password (hearth account passwd)', invite => 'an invitation was accepted', lock => 'the account was locked');
        $w = (defined $d->{reason} && $why{ $d->{reason} } ? $why{ $d->{reason} } : 'a new password') . ': ' . Hearth::Identity::Store::revoked_words($d, all => (($d->{reason} // '') ne 'change')) . (defined $d->{by} ? " (by $d->{by})" : '');
    }
    $w .= ' with a recovery code' if $event eq 'admin.step_up' && ($d->{method} // '') eq 'recovery';
    if ($event =~ /^account\.(?:locked|unlocked)$/) {
        my %how = (link => 'from the link in a notice mail', page => 'from the account page', api => 'over the API', admin => 'by an administrator', cli => 'by an operator (hearth account)', code => 'with a code mailed to the recovery address', request => 'by an administrator, at the account\'s request');
        $w .= ' ' . $how{ $d->{how} } if defined $d->{how} && $how{ $d->{how} };
        $w .= " ($d->{by})" if defined $d->{by} && ($d->{how} // '') =~ /^(?:admin|request|api)$/;
        $w .= " -- $d->{why}" if defined $d->{why} && length $d->{why};
    }
    $w .= ($d->{answer} eq 'approve' ? ': approved' : ': turned down') . (defined $d->{by} ? " by $d->{by}" : '') if $event eq 'unlock.answered' && defined $d->{answer};
    $w = 'sign-in refused: the account is locked' if $event eq 'login.refused' && ($d->{reason} // '') eq 'locked';
    if ($event =~ /^domain\./ && defined $d->{domain}) {
        $w .= ": $d->{domain}";
        $w .= ' to ' . ($d->{to} // 'no user') if $event eq 'domain.assigned';
        $w .= ' (to the ' . ($d->{to} // 'suite') . ($d->{to} && $d->{to} eq 'registrar' ? '\'s own DNS' : '\'s nameservers') . ($event eq 'domain.glue-set' && defined $d->{wrote} && !$d->{wrote} ? ', already so: nothing written' : '') . ')' if $event =~ /^domain\.glue(?:-set)?$/;
        $w .= " -- $d->{why}" if $event eq 'domain.glue-refused' && defined $d->{why};
        $w .= ' (forced)' if $event =~ /^domain\.remov/ && ($d->{force} || $d->{forced});
        $w .= " (by $d->{by})" if defined $d->{by} && ($d->{via} // '') ne 'api' && ($d->{via} // '') ne 'page';
    }
    $w .= ' (' . ($d->{domain} // '') . ')' if $event eq 'request.added' && defined $d->{domain} && $d->{kind} && $d->{kind} =~ /^domains\./;
    $w =~ s/\(an operator\)$/($d->{reason})/ if $event eq 'second_factor.required' && defined $d->{reason};
    $w .= ' (a session that may only set up a second factor)' if $event eq 'login.ok' && $d->{enrol_only};
    if ($event eq 'invite.allowance' && defined $d->{left}) {
        # the count per window (identity 018; before it the number was the invites left) and the window when it was set
        my $both_default = $d->{left} eq 'default' && (!defined $d->{days} || $d->{days} eq 'default');
        my @p = $both_default ? ("back to the realm's numbers")
              : (($d->{left} eq 'default' ? "the realm's number" : $d->{left} eq 'unlimited' ? 'unlimited' : "$d->{left} invite" . ($d->{left} eq '1' ? '' : 's')),
                 (defined $d->{days} ? ($d->{days} eq 'default' ? "the realm's window" : "in any $d->{days} days") : ()));
        $w .= ': ' . join(' ', @p) =~ s/(\S) (the realm's window)/$1, $2/r . (defined $d->{by} ? " (by $d->{by})" : '');
    }
    $w .= ': ' . join(', ', map { $_ eq 'quota' ? ($d->{quota} eq 'config' ? "the config's number" : "$d->{quota} invites") : ($d->{window_days} eq 'config' ? "the config's window" : "in any $d->{window_days} days") } grep { defined $d->{$_} } qw(quota window_days))
          . (defined $d->{by} ? " (by $d->{by})" : '') if $event eq 'invite.settings';
    $w .= " ($d->{left} left)" if $event eq 'recovery_code.used' && defined $d->{left};
    $w = "the second factor's lifetime set to $d->{to} minutes" . ($d->{default} ? " (the default)" : '') . (defined $d->{from} ? " (was $d->{from})" : '') if $event eq 'settings.changed' && ($d->{name} // '') eq 'second_factor_minutes' && defined $d->{to};
    if ($event eq 'settings.changed' && defined $d->{name} && defined $d->{to}) {
        require Hearth::Identity::Security;
        if (my ($f) = grep { $_->{name} eq $d->{name} } @{ Hearth::Identity::Security::FIELDS() }) {
            my $show = sub ($v) { $f->{kind} eq 'bool' ? ($v ? 'on' : 'off') : $v };
            $w = 'sign-in security: ' . Hearth::Identity::Security::WORDS()->{ $f->{key} } . ' set to ' . $show->($d->{to}) . ($d->{default} ? ' (the default)' : '') . (defined $d->{from} ? ' (was ' . $show->($d->{from}) . ')' : '') . (defined $d->{by} ? " (by $d->{by})" : '');
        }
    }
    $w = "a limited account's mail out set to $d->{to} recipients a day" . ($d->{default} ? ' (the default)' : '') . (defined $d->{from} ? " (was $d->{from})" : '') . (defined $d->{by} ? " (by $d->{by})" : '') if $event eq 'settings.changed' && ($d->{name} // '') eq 'limited_daily_sends' && defined $d->{to};
    $w = "the ceiling of one domain purchase set to \$$d->{to}" . ($d->{to} =~ /^0(?:\.00)?$/ ? ' (buying off)' : '') . ($d->{default} ? " (the config file's)" : '') . (defined $d->{from} ? " (was \$$d->{from})" : '') . (defined $d->{by} ? " (by $d->{by})" : '') if $event eq 'settings.changed' && ($d->{name} // '') eq 'domains_buy_max_usd' && defined $d->{to};
    $w = "domain purchases a day set to $d->{to}" . ($d->{default} ? " (the config file's)" : '') . (defined $d->{from} ? " (was $d->{from})" : '') . (defined $d->{by} ? " (by $d->{by})" : '') if $event eq 'settings.changed' && ($d->{name} // '') eq 'domains_buy_per_day' && defined $d->{to};
    # the registrar rules (identity 027, Hearth::Domains::Policy)
    if ($event eq 'settings.changed' && ($d->{name} // '') =~ /^(?:registrar_(cap|allow|deny)|domains_default_registrar)$/) {
        my $what = !defined $1 ? 'the default registrar for buying' : $1 eq 'cap' ? 'the spend cap of the registrar account ' . ($d->{registrar} // '?') : "who may " . ($1 eq 'deny' ? 'not ' : '') . 'buy at the registrar account ' . ($d->{registrar} // '?');
        $w = "$what set to " . ($d->{to} // 'none') . ($d->{default} ? ' (the default)' : '') . (defined $d->{from} ? " (was $d->{from})" : '') . (defined $d->{by} ? " (by $d->{by})" : '');
    }
    $w = 'registrar account ' . ($d->{registrar} // '?') . ' set up' . (defined $d->{type} ? " ($d->{type})" : '') if $event eq 'registrar.added';
    $w = 'asked to set up the registrar account ' . ($d->{registrar} // '?') if $event eq 'registrar.add-asked';
    $w = 'asked to check the registrar account ' . ($d->{registrar} // '?') if $event eq 'registrar.verify-asked';
    $w .= ': ' . ($d->{to} eq 'default' ? "the realm's number" : $d->{to} eq 'unlimited' ? 'no limit even while limited' : "$d->{to} recipients a day") . (defined $d->{from} ? " (was $d->{from})" : '') . (defined $d->{by} ? " (by $d->{by})" : '') if $event eq 'send.limit' && defined $d->{to};
    $w = 'a mail could not be sent' . (defined $d->{what} ? " ($d->{what})" : '') . (defined $d->{error} ? ": $d->{error}" : '') if $event eq 'mail.failed';
    $w .= " through the API" . (defined $d->{token} ? " (token $d->{token})" : '') if ($d->{via} // '') eq 'api' && $event !~ /^alias\.blocked$/;
    return $w;
}
# one audit row (Hearth::Identity::Store::audit_rows) for a page or the API: when, who (the account's address, or the one
# the event names), the event in words, the client address, the details decoded
sub audit_row ($r) {
    my $d = eval { JSON::PP->new->decode($r->{details} // '{}') };
    $d = {} unless ref $d eq 'HASH';
    return { %$r, who => $r->{email} // $d->{email} // '', words => event_words($r->{event} // '', $d), client => $d->{client} // '', detail => $d };
}

# ---- Accounts ----------------------------------------------------------------------------------------------------------

# the account an admin action names: anything but a deprovisioned one (the row carries its status and stamps), or undef
sub target ($store, $email) {
    my $a = ($email // '') =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ ? eval { $store->find($email) } : undef;
    return $a && $a->{status} ne 'deleted' ? $a : undef;
}

# the limits of one account: for each feature whose tables are in the realm's database (Hearth::Quotas, docs/login.md
# "Limits"), its own limit (quota_mb, undef for the default), the realm's default (default_mb, undef until a node of the
# feature applied since 0.88.0), the limit that holds (limit_mb, 0 = unlimited), and what it holds (bytes, items,
# counted_ago in seconds; undef when never counted) with `over`. A feature without tables is absent. $quotas undef: {}.
sub account_limits ($quotas, $id) {
    return {} unless $quotas;
    my %out;
    for my $f (Hearth::Quotas::features()) {
        next unless eval { $quotas->table_ok($f) };
        my $default = eval { $quotas->default_mb($f) };
        my $own = eval { $quotas->quota_for($f, $id) };
        my $u = eval { $quotas->usage_for($f, $id) };
        my $limit = $quotas->limit_mb($own, $default);
        $out{$f} = { quota_mb => $own, default_mb => $default, limit_mb => $limit, bytes => $u ? $u->{bytes} : undef, items => $u ? $u->{items} : undef,
                     counted_ago => $u ? $u->{age} : undef, over => Hearth::Quotas::over($limit, $u ? $u->{bytes} : undef) };
    }
    return \%out;
}
# set an account's mailbox or drive limit from the words a person types ("500M", "2G", "1.5T", "0" or "unlimited",
# "default" for the realm's): { mb => N } when set, { default => 1, default_mb => N | undef } when cleared. Dies in plain
# words for a feature that is not mail or drive, a feature whose tables are not in the database, a size that is not one.
sub set_limit ($quotas, $f, $id, $size) {
    $f //= '';
    die "feature must be mail or drive.\n" unless grep { $_ eq $f } Hearth::Quotas::features();
    die "The $f feature's tables are not in this realm's database: nothing to set.\n" unless $quotas && eval { $quotas->table_ok($f) };
    $size //= ''; $size =~ s/^\s+|\s+$//g;
    if (lc $size eq 'default') {
        eval { $quotas->clear_quota($f, $id); 1 } or die 'Could not change the limit: ' . Hearth::Util::errmsg($@) . "\n";     # no row to remove is fine: it was the default already
        return { default => 1, default_mb => scalar eval { $quotas->default_mb($f) } };
    }
    my $mb = $size =~ /^(0|unlimited|none)$/i ? 0 : Hearth::Util::parse_size($size);
    die "A limit looks like 500M, 2G or 1T (0 for unlimited, default for the realm's); '$size' is not one.\n" unless defined $mb;
    eval { $quotas->set_quota($f, $id, $mb); 1 } or die 'Could not set the limit: ' . Hearth::Util::errmsg($@) . "\n";
    return { mb => $mb };
}

# the features that keep something of an account outside identity, as far as the realm has them: the overview's columns,
# else (no overview yet) the features whose quota tables are in the database, else all four -- the webmail's Roundcube
# rows (the user, its identities) among them
sub store_features ($ov, $quotas) {
    my @all = qw(mail drive calendar webmail);
    if ($ov) { my %have = map { $_ => 1 } @{ $ov->{features} // [] }; return grep { $have{$_} } @all }
    if ($quotas) { my @t = grep { eval { $quotas->table_ok($_) } } Hearth::Quotas::features(); return @t if @t }
    return @all;
}

# The delete walk (the admin page's Delete, the API's delete-account): the identity rows go now -- status deleted
# (sessions and credentials gone), every session ended, then purge: the account row and everything hanging from it --
# and one request per store feature asks its nodes to remove the mailbox, the drive folder, the calendars
# (<feature>.purge-account { email, account_id }). Dies in plain words when the status cannot be set (nothing happened
# then). Returns { queued => [ features ], failed => [ "feature (why)" ], purge_error => undef | words }: without a
# requests store nothing is queued and the caller says what stays on the nodes.
sub delete_account (%o) {
    my ($store, $rq, $a) = @o{qw(store requests account)};
    my @features = @{ $o{features} // [] };
    eval { $store->set_status($a->{account_id}, 'deleted'); 1 } or die "Could not delete $a->{email}: " . Hearth::Util::errmsg($@) . "\n";
    eval { $store->delete_other_sessions($a->{account_id}, '') };
    my (@queued, @failed);
    for my $f ($rq ? @features : ()) {
        my $id = eval { $rq->add(kind => "$f.purge-account", args => { email => lc $a->{email}, account_id => $a->{account_id} + 0 }, target => undef, asked_by => $o{asked_by}) };
        defined $id ? push(@queued, $f) : push(@failed, "$f (" . Hearth::Util::errmsg($@) . ')');
    }
    my $purge_error;
    eval { $store->purge($a->{account_id}); 1 } or $purge_error = Hearth::Util::errmsg($@);
    return { queued => \@queued, failed => \@failed, purge_error => $purge_error };
}
# the words after a delete, for a notice or an API answer: what went now, what the nodes remove, what stays
sub delete_words ($a, $r, $features, $has_queue) {
    my %what = (mail => 'mailbox', drive => 'drive folder', calendar => 'calendars and contacts', webmail => 'webmail identities');
    my $list = sub (@f) { my @w = map { $what{$_} } @f; @w > 1 ? join(', ', @w[0 .. $#w - 1]) . ' and ' . $w[-1] : $w[0] // '' };
    my @queued = @{ $r->{queued} }; my @failed = @{ $r->{failed} };
    my $notice = "$a->{email} is deleted: the account, its addresses, roles and sessions are gone now.";
    if (@queued)  { $notice .= ' The ' . $list->(@queued) . ' ' . (@queued == 1 && $queued[0] !~ /^(?:calendar|webmail)$/ ? 'is' : 'are') . ' removed by the nodes within a minute: see Requests.' }
    if (@failed)  { $notice .= ' Could not queue the removal of: ' . join('; ', @failed) . '.' }
    if (!$has_queue && @$features) { $notice .= ' The ' . $list->(@$features) . ' stay on the nodes (the request queue is not set up on this realm yet): run sudo hearth account deprovision ' . lc($a->{email}) . ' --purge there.' }
    return $notice;
}

# ---- Invitations and reset links: their lives and the invitation mail --------------------------------------------------

# how long a reset link and an invitation live (features.login.reset_hours, invite_days; docs/login.md): (hours, days)
sub link_life ($cfg) {
    my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' && ref $cfg->{features}{login} eq 'HASH' ? $cfg->{features}{login} : {};
    return (($f->{reset_hours} // 2) + 0, ($f->{invite_days} // 7) + 0);
}
# the invitation mail (subject, body) for an account made without a password: the link works once, for $days days;
# $login_url is where they sign in afterwards (https://login.<base_domain>/login)
sub invite_mail ($bd, $a, $link, $days, $login_url) {
    return (subject => "Your account at $bd",
            body => 'Hello' . (defined $a->{display_name} && length $a->{display_name} ? " $a->{display_name}" : '') . ",\n\nAn account was made for you at $bd: $a->{email}.\nSet your password here; the link works once, for $days days:\n\n  $link\n\nThen sign in at $login_url\n");
}
# the reset mail (subject, body): the link works once, for $hours hours; $recovery: it went to the account's recovery address
sub reset_mail ($bd, $a, $link, $hours, $recovery = 0) {
    return (subject => "Reset your password at $bd",
            body => "Hello,\n\nSomeone -- hopefully you -- asked to reset the password of $a->{email} at $bd.\nSet a new one here; the link works once, for $hours hours:\n\n  $link\n\n"
                  . ($recovery ? "This message came to you because this address is the recovery address of $a->{email}.\n" : '')
                  . "If that was not you, nothing happens: your password stays as it is.\n");
}

# ---- Requests: what a button queues -------------------------------------------------------------------------------------

# the arguments of a request a button queues, from the fields a form or a body carries ($field->('bundle') gives one):
# (\%args, $target) -- the allowed fields of the kind alone, `force` a JSON boolean, a kind that names a node wants
# `target`. Dies in plain words for a kind no button queues, a field that is not a name, a missing node.
sub request_args ($kind, $field) {
    $kind //= '';
    my $k = $KIND{$kind};
    die "Unknown request kind '$kind'.\n" unless $k && $k->{button};
    my %args;
    for my $f (@{ $k->{fields} }) {
        my $v = $field->($f);
        next unless defined $v && length $v;
        if ($f eq 'force') { $args{force} = $v ? JSON::PP::true : JSON::PP::false; next }
        die "'$v' is not a $f.\n" unless $v =~ /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/;
        $args{$f} = $v;
    }
    my $target;
    if ($k->{target}) {
        $target = $field->('target') // '';
        die "Which node? The form named none.\n" unless $target =~ /^[A-Za-z0-9][A-Za-z0-9_.-]{0,253}$/;
    }
    return (\%args, $target);
}

# ---- Features: what the nodes report ------------------------------------------------------------------------------------

sub _facts ($facts, $feature) { return grep { ($_->{feature} // '') eq $feature } @{ $facts // [] } }

# one card per feature of the overview (and any feature only the facts know): how many nodes run it, how many cells are
# ok / problem / down, the first problem line, and a headline from the facts when there are any
sub feature_cards ($ov, $facts) {
    my @names = @{ $ov ? $ov->{features} // [] : [] };
    my %seen = map { $_ => 1 } @names;
    push @names, sort grep { !$seen{$_}++ && $_ ne 'node' } map { $_->{feature} // '' } @{ $facts // [] };
    my %page = (certificates => '/admin/features/certificates', backup => '/admin/features/backups', mail => '/admin/features/mail', fleet => '/admin/features/fleet');
    my @cards;
    for my $f (@names) {
        my %card = (name => $f, nodes => 0, ok => 0, problem => 0, down => 0, first_problem => undef, href => $page{$f});
        for my $n (@{ $ov ? $ov->{nodes} // [] : [] }) {
            next unless $n->{reachable};
            my $cell = $n->{features}{$f} or next;
            next if ($cell->{state} // 'off') eq 'off';
            $card{nodes}++;
            $card{ $cell->{state} }++ if exists $card{ $cell->{state} };
            $card{first_problem} //= ($n->{hostname} // $n->{node}) . ': ' . (join('; ', @{ $cell->{problems} // [] }) || ($cell->{state} eq 'down' ? 'a unit is not running' : 'not as it should be')) if $cell->{state} ne 'ok';
        }
        $card{headline} = facts_headline($f, $facts);
        push @cards, \%card;
    }
    return @cards;
}
# the one line a card says from its feature's facts, or undef
sub facts_headline ($f, $facts) {
    if ($f eq 'certificates') {
        my ($soon);
        for my $r (_facts($facts, 'certificates')) { for my $x (@{ $r->{facts}{certificates} // [] }, @{ $r->{facts}{bundles} // [] }) { next unless defined $x->{days_left}; $soon = { %$x, node => $r->{node} } if !$soon || $x->{days_left} < $soon->{days_left} } }
        return $soon ? 'soonest expiry: ' . ($soon->{name} // $soon->{names}[0] // '?') . ' ' . days_text($soon->{days_left}) : undef;
    }
    if ($f eq 'backup') {
        my ($old);
        for my $r (_facts($facts, 'backup')) { my $l = $r->{facts}{last}; my $at = ref $l eq 'HASH' ? $l->{at} : undef; $old = { node => $r->{node}, at => $at } if !$old || !defined $at || (defined $old->{at} && $at < $old->{at}) }
        return $old ? 'oldest last archive: ' . $old->{node} . ', ' . (defined $old->{at} ? ago_text($old->{at}) : 'never') : undef;
    }
    if ($f eq 'mail') {
        my @r = _facts($facts, 'mail') or return undef;
        my ($queue, $boxes) = (0, 0); for my $r (@r) { $queue += $r->{facts}{queue} // 0; $boxes = $r->{facts}{mailboxes} if ($r->{facts}{mailboxes} // 0) > $boxes }
        return "queue: $queue message" . ($queue == 1 ? '' : 's') . ", $boxes mailbox" . ($boxes == 1 ? '' : 'es');
    }
    if ($f eq 'fleet') {
        my @r = _facts($facts, 'node') or return undef;
        my %v; $v{ $_->{facts}{hearthd} // '?' }++ for @r;
        my ($newest) = sort { vnum($b) cmp vnum($a) } grep { defined && length } map { $_->{facts}{candidate} } @r;
        my @versions = sort { vnum($b) cmp vnum($a) } keys %v;
        my $line = @versions == 1 ? "hearthd $versions[0] on " . scalar(@r) . ' node' . (@r == 1 ? '' : 's') : scalar(@versions) . ' versions of hearthd: ' . join(', ', map { "$_ on $v{$_}" } @versions);
        $line .= "; $newest is in the repository" if $newest && grep { vnum($newest) gt vnum($_) } keys %v;
        return $line;
    }
    return undef;
}
# the certificate bundles (one row per name: the latest order wins when several nodes report it), then every node's
# installed certificates: { bundles => [...], nodes => [ { node, at, certificates, error } ] }
sub certificates ($facts) {
    my @rows = _facts($facts, 'certificates');
    my %bundle;
    for my $r (@rows) { for my $b (@{ $r->{facts}{bundles} // [] }) { next unless defined $b->{name}; my $have = $bundle{ $b->{name} }; $bundle{ $b->{name} } = { %$b, node => $r->{node} } if !$have || ($b->{ordered_at} // 0) > ($have->{ordered_at} // 0) } }
    my @nodes = map { { node => $_->{node}, at => $_->{at}, certificates => [ sort { ($a->{days_left} // 1e9) <=> ($b->{days_left} // 1e9) } @{ $_->{facts}{certificates} // [] } ], error => $_->{facts}{error} } } @rows;
    return { bundles => [ sort { $a->{name} cmp $b->{name} } values %bundle ], nodes => \@nodes };
}
# per node: the last archive (when, size, ok), the repository, how many archives, the next run
sub backups ($facts) { return map { { node => $_->{node}, at => $_->{at}, %{ $_->{facts} // {} } } } _facts($facts, 'backup') }
# per node: the queue, the mailboxes and when their use was counted, the DKIM selectors, the vip
sub mail ($facts) { return map { { node => $_->{node}, at => $_->{at}, %{ $_->{facts} // {} } } } _facts($facts, 'mail') }
# one mail domain as the API's list-domains and show-domain give it: the counts the identity store made (domain_counts: accounts
# and alias rows by the domain of the address) for the domain and the own domains under it, the DKIM selectors every mail node
# reports for it (one row per selector: its state, which nodes hold the key, whether every node does, the key itself for a DNS
# check), the mail host and the DMARC policy the nodes are set to. `published` is null here: only a DNS lookup can say.
sub domain ($domain, $facts, $counts, %o) {
    my $d = lc $domain;
    my %n = (accounts => 0, aliases => 0, blocked => 0);
    for my $k (keys %{ $counts // {} }) {
        next unless $k eq $d || $k =~ /\.\Q$d\E$/;
        $n{$_} += $counts->{$k}{$_} // 0 for keys %n;
    }
    my (%sel, @order, $host, $policy);
    for my $r (_facts($facts, 'mail')) {
        my $f = $r->{facts} // {};
        $host //= $f->{mail_host}; $policy //= $f->{dmarc_policy};
        for my $k (grep { lc($_->{domain} // '') eq $d } @{ $f->{dkim} // [] }) {
            my $row = $sel{ $k->{selector} } //= do { push @order, $k->{selector}; { selector => $k->{selector}, state => $k->{state}, signing => ($k->{signing} ? JSON::PP::true : JSON::PP::false), nodes => [], missing => [], public => undef, published => undef } };
            push @{ $k->{key} ? $row->{nodes} : $row->{missing} }, $r->{node};
            $row->{public} //= $k->{public} if defined $k->{public} && length $k->{public};
        }
    }
    my @dkim = map { my $r = $sel{$_}; +{ %$r, nodes => [ sort @{ $r->{nodes} } ], missing => [ sort @{ $r->{missing} } ], key_everywhere => (@{ $r->{missing} } ? JSON::PP::false : JSON::PP::true) } } @order;
    my ($signing) = map { $_->{selector} } grep { $_->{signing} } @dkim;
    return { domain => $d, base => (($o{base} // '') eq $d ? JSON::PP::true : JSON::PP::false), %n, mail_host => $host, dmarc_policy => $policy, dkim_selector => $signing, dkim => \@dkim };
}
# every node's hearthd and the apt candidate (node facts; the overview's version when a node has written no facts), the
# newest candidate, the nodes behind it, and the masters that would run the roll-out:
# { nodes => [...], candidate, behind => [...], masters => [...] }
sub upgrades ($ov, $facts) {
    my %row = map { $_->{node} => { node => $_->{node}, at => $_->{at}, %{ $_->{facts} // {} } } } _facts($facts, 'node');
    for my $n (@{ $ov ? $ov->{nodes} // [] : [] }) {
        my $who = $n->{hostname} // $n->{node};
        $row{$who} //= { node => $who, hearthd => $n->{hearthd}, from_overview => 1, reachable => $n->{reachable} };
        $row{$who}{address} //= $n->{node};
    }
    my @nodes = sort { $a->{node} cmp $b->{node} } values %row;
    my ($candidate) = sort { vnum($b) cmp vnum($a) } grep { defined && length } map { $_->{candidate} } @nodes;
    my @behind = $candidate ? grep { defined $_->{hearthd} && vnum($_->{hearthd}) lt vnum($candidate) } @nodes : ();
    my @masters = map { $_->{node} } grep { $_->{facts}{master} } _facts($facts, 'fleet');
    return { nodes => \@nodes, candidate => $candidate, behind => \@behind, masters => \@masters };
}

1;
