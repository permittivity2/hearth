package Hearth::Identity::StepUp;
use v5.36;
use Hearth::Identity::TOTP ();

# A fresh second factor for one action (docs/login.md "The second factor", "A fresh code for one action"): the one door
# every check of a typed code goes through -- the API's (Hearth::API::Auth::check_code), the login's pages
# (Hearth::Login::App's code_ok) and the actions that ask for a code of their own on top of the admin token
# (`confirm`). It wraps the identity store's own pieces -- second_factor_ok (the authenticator app: verify_totp, a code
# is good once; a recovery code: spent by the check), a ten-digit code mailed for the session (check_mail_code, then the
# challenge is completed) -- and adds nothing of its own to them.
#
#   check($store, $account_id, code => , recovery_code => , session_id => , via => )
#       -> ($how, $missing, $reason)   how: 'totp' | 'mail' | 'recovery' when the code is right (and now spent), else
#          undef with $missing (the sentence, when no code was given at all) or $reason (the key below). Nothing is
#          audited and nothing throttled here: the caller does what its answer needs (the sign-in, the page, the API).
#          `code` is six digits (the app) or ten (a code mailed for session_id); recovery_code a recovery code.
#   typed($text)  -> (code => $text) or (recovery_code => $text): one box that takes any kind (six or ten digits: a code)
#   confirm($store, $account_id, code => , recovery_code => , purpose => 'domains.buy-settings', session_id => ,
#           client => , via => )
#       -> (1, $how) or (0, $words, $reason): the throttle first (SECOND_FACTOR_TRIES wrong codes in ten minutes, the
#          sign-in's count), then check(). Every outcome is audited with the purpose: step_up.confirmed {purpose, method};
#          a wrong, reused or expired code is second_factor.failed {purpose, reason} (the row the throttle counts); no
#          factor, no code or too many tries is step_up.refused {purpose, reason}.
#
# The reasons (REASONS has the words):
#   no_factor   the account has no confirmed second factor        missing     no code was given
#   wrong       the code is not right                            reused      the code was accepted (or spent) before
#   too_many    too many wrong codes lately                      expired     the mailed code's ten minutes are over

use constant REASONS => {
    no_factor => 'no second factor is enrolled for this account: enrol one (the account page\'s Security block, or hearth-cli 2fa enrol) first',
    missing   => 'a code is required: six digits from the authenticator app, a code mailed for this session, or a recovery code',
    wrong     => 'that code is not right',
    reused    => 'that code was used already: wait for the next one the app shows (or use another recovery code)',
    too_many  => 'too many wrong codes for this account; wait ten minutes',
    expired   => 'the mailed code has expired: send a new one',
};
sub words ($reason) { return REASONS->{$reason} // $reason }

# one box that takes any kind of code (a page's, hearth-cli's prompt): six or ten digits are a code, anything else a
# recovery code -- (code => , recovery_code => ) for check/confirm
sub typed ($v) {
    my $t = defined $v && !ref $v ? "$v" : '';
    return (Hearth::Identity::TOTP::normalize($t) =~ /^(?:\d{6}|\d{10})$/ || $t !~ /\S/) ? (code => $t) : (recovery_code => $t);
}
sub _str ($v) { return defined $v && !ref $v ? "$v" =~ s/^\s+|\s+$//gr : '' }

sub check ($store, $id, %o) {
    my ($code, $rc) = (_str($o{code}), _str($o{recovery_code}));
    return (undef, 'code (from the authenticator app or the mail) or recovery_code is required', 'missing') unless length $code || length $rc;
    my %via = map { defined $o{$_} ? ($_ => $o{$_}) : () } qw(via token);     # what the recovery code's audit row says it came through
    my $digits = Hearth::Identity::TOTP::normalize($code);
    if (length $code && $digits =~ /^\d{10}$/ && $store->can('challenge_of_session')) {
        my $ch = defined $o{session_id} ? eval { $store->challenge_of_session($o{session_id}) } : undef;
        unless ($ch && $ch->{status} eq 'sent' && $store->check_mail_code($ch->{challenge_id}, $digits)) {
            my $now = $ch ? (eval { $store->challenge($ch->{challenge_id}) } // $ch) : undef;
            return (undef, undef, ($now && ($now->{status} // '') eq 'expired') ? 'expired' : ($now && ($now->{status} // '') =~ /^(?:approved|used)$/) ? 'reused' : 'wrong');
        }
        $store->complete_challenge($ch->{challenge_id});
        return ('mail', undef, undef);
    }
    # the store's one door for a typed code (second_factor_ok: six digits the app's, anything else a recovery code), kept to
    # the field it came in: `code` is the app's alone, `recovery_code` a recovery code alone
    my $ok = sub ($typed) { $store->can('second_factor_ok') ? $store->second_factor_ok($id, $typed, %via) : undef };
    if (length $code) {
        my $how = $digits =~ /^\d{6}$/ ? ($store->can('second_factor_ok') ? $ok->($code) : ($store->verify_totp($id, $code) ? 'totp' : undef)) : undef;
        return ('totp', undef, undef) if ($how // '') eq 'totp';
        return (undef, undef, ($store->can('totp_code_reused') && eval { $store->totp_code_reused($id, $code) }) ? 'reused' : 'wrong');
    }
    my $how = Hearth::Identity::TOTP::normalize($rc) =~ /^\d{6}$/ ? undef : $store->can('second_factor_ok') ? $ok->($rc) : ($store->spend_recovery_code($id, $rc, %via) ? 'recovery' : undef);
    return ('recovery', undef, undef) if ($how // '') eq 'recovery';
    return (undef, undef, ($store->can('recovery_code_spent') && eval { $store->recovery_code_spent($id, $rc) }) ? 'reused' : 'wrong');
}

sub _has_factor ($store, $id) {
    return $store->has_factor($id) ? 1 : 0 if $store->can('has_factor');
    my $f = $store->second_factor_of($id);
    return $f && $f->{confirmed} ? 1 : 0;
}
sub _audit ($store, $id, $event, $d) { eval { $store->can('audit') ? $store->audit($id, $event, $d) : $store->_audit($id, $event, $d); 1 } }

sub confirm ($store, $id, %o) {
    my $purpose = $o{purpose} // 'step-up';
    my %ctx = ((defined $o{client} ? (client => $o{client}) : ()), (defined $o{via} ? (via => $o{via}) : ()));
    my $refused = sub ($reason) { _audit($store, $id, 'step_up.refused', { purpose => $purpose, reason => $reason, %ctx }); return (0, words($reason), $reason) };
    return $refused->('no_factor') unless eval { _has_factor($store, $id) };
    my $tries = eval { $store->second_factor_tries($id, 10) } // 0;
    my $limit = Hearth::Identity::Store->can('SECOND_FACTOR_TRIES') ? Hearth::Identity::Store::SECOND_FACTOR_TRIES() : 5;
    return $refused->('too_many') if $tries >= $limit;
    my ($how, $missing, $reason) = eval { check($store, $id, code => $o{code}, recovery_code => $o{recovery_code}, session_id => $o{session_id}, via => $o{via}) };
    if (my $e = $@) { $reason = 'wrong'; warn "step-up ($purpose): $e" }
    return $refused->('missing') if defined $missing;
    if ($how) {
        _audit($store, $id, 'step_up.confirmed', { purpose => $purpose, method => $how, %ctx });
        return (1, $how);
    }
    # the row the throttle counts (second_factor_tries), with what this was for and why it failed
    _audit($store, $id, 'second_factor.failed', { purpose => $purpose, reason => $reason, %ctx });
    return (0, words($reason), $reason);
}

1;
