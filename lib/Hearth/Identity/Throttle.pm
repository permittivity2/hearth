package Hearth::Identity::Throttle;
# The sign-in throttle (docs/login.md "Brute force"; security review 2026-12-30, #6), one rule for every door that takes a
# password: the sign-in page, the API's sign-in and HTTP Basic at the login's /auth (calendar and contacts sync, auth: basic
# sites, WebDAV by password). Two counts of login.failed rows, each over its own window:
#
#   - the CLIENT's own failures, against client_failures in client_minutes (10 in 15): a guesser at one address is
#     stopped there;
#   - the ACCOUNT's failures from every client, against account_failures in account_minutes (50 in 15): guessing spread
#     over many addresses is slowed, and locking the owner out takes five times as many guesses as one client may make.
#
# The numbers are the realm's sign-in security settings (Hearth::Identity::Security: identity.settings, else the config
# file's features.login.max_failures / max_failures_account, else the defaults); settings() reads them.
#
# Either at its number refuses the attempt before the password is looked at, for the rest of the window. A trusted
# browser of that very account (the sign-in page's cookie, the API's `browser` token) is let through the account's
# count -- never the client's -- by the caller.
use v5.36;

use constant MINUTES     => 15;
use constant MAX_CLIENT  => 10;
use constant MAX_ACCOUNT => 50;

# (max_client, max_account) from a features.login block (a hash, or undef); a number that is not a whole one above 0 is the default
sub limits ($login = undef) {
    $login = {} unless ref $login eq 'HASH';
    my $n = sub ($v, $d) { return (defined $v && !ref $v && $v =~ /^\s*(\d+)\s*$/ && $1 > 0) ? $1 + 0 : $d };
    return ($n->($login->{max_failures}, MAX_CLIENT), $n->($login->{max_failures_account}, MAX_ACCOUNT));
}

# { client => n, account => n, by => 'client' | 'account' | undef }: by says which number was reached (the client's first).
# A store without recent_failures_for (one from before 0.133.0 in a test) counts the old way: the address or the client
# together against the client's number. A store that cannot answer counts 0 (the throttle fails open, as it always did).
# Options: max_client, max_account, client_minutes, account_minutes (the defaults above). The answer carries `minutes`: the
# window of the count that was reached (what Retry-After and the words say), else the client's.
sub check ($store, $email, $client, %o) {
    my ($mc, $ma) = ($o{max_client} // MAX_CLIENT, $o{max_account} // MAX_ACCOUNT);
    my ($wc, $wa) = ($o{client_minutes} // MINUTES, $o{account_minutes} // MINUTES);
    my $from = eval { $store->recent_failures_from($client, $wc) } // 0;
    my $for;
    if ($store->can('recent_failures_for')) { $for = eval { $store->recent_failures_for($email // '', $wa) } // 0 }
    else { $for = eval { $store->recent_failures($email // '', $client, $wc) } // 0; ($ma, $wa) = ($mc, $wc) }
    my $by = $from >= $mc ? 'client' : $for >= $ma ? 'account' : undef;
    return { client => $from + 0, account => $for + 0, by => $by, minutes => (($by // '') eq 'account' ? $wa : $wc) + 0 };
}
# check() with the realm's settings (Hearth::Identity::Security::current, or a view of it given as settings =>)
sub check_realm ($store, $hearth, $email, $client, %o) {
    require Hearth::Identity::Security;
    my $v = $o{settings} // Hearth::Identity::Security::current($store, $hearth);
    return check($store, $email, $client, max_client => $v->{client_failures}, max_account => $v->{account_failures}, client_minutes => $v->{client_minutes}, account_minutes => $v->{account_minutes});
}

1;
