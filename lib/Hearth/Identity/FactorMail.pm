package Hearth::Identity::FactorMail;
use v5.36;
use POSIX ();

# The mails of the second factor (docs/login.md "The second factor"), as (subject => ..., body => ...) pairs for
# Hearth::Mailer->send: the login daemon and the API daemon send the same words, from here. Pure functions; nothing
# here touches a database or a socket.
#
#   code_mail(%o)          the ten-digit code and the approve link for a sign-in or a step-up: bd, email, code, link, kind
#                          (login | step-up), client, browser (Hearth::Identity::Store::browser_name), minutes
#   confirm_mail(%o)       the recovery address's confirmation link: bd, email (the account), link, hours
#   mail_factor_on(%o)     a notice to the account's own mailbox: the mail factor was turned on, to which address: bd, email, address
#   recovery_changed(%o)   a notice to the account's own mailbox: the recovery address changed: bd, email, address (undef: cleared)
#
# Every mail says what asked and from where, and what to do if it was not the person: the approve link lands on a page
# with an Approve and a "This wasn't me" button -- opening the link does nothing by itself.

# 1234 567 890: the code as a person reads it off a phone
sub spaced ($code) { return join ' ', ($code // '') =~ /^(\d{4})(\d{3})(\d{3})$/ ? ($1, $2, $3) : ($code // '') }

sub code_mail (%o) {
    my $bd = $o{bd} // 'example.com';
    my $what = ($o{kind} // 'login') eq 'step-up' ? "the admin page of $bd (or an admin command of hearth-cli)" : "a sign-in to $o{email} at $bd";
    my $from = join ', ', grep { defined && length } $o{client}, $o{browser};
    return (subject => (($o{kind} // 'login') eq 'step-up' ? "Your code for the admin page at $bd" : "Your sign-in code for $bd"),
            body => "Hello,\n\nSomeone -- hopefully you -- asked for $what" . (length $from ? ", from $from" : '') . ", just now.\n\n"
                  . "The code: " . spaced($o{code}) . "\n\nType it where you were asked. It works once, for " . ($o{minutes} // 10) . " minutes.\n\n"
                  . "Or approve it from here (the page asks you to confirm; opening the link alone does nothing):\n\n  $o{link}\n\n"
                  . "If this was not you, open the link and press \"This wasn't me\": the attempt ends. Then change your password at $bd; someone has it.\n");
}

sub confirm_mail (%o) {
    my $bd = $o{bd} // 'example.com';
    return (subject => "Confirm your recovery address for $bd",
            body => "Hello,\n\n$o{email} at $bd named this address as its recovery address: where a forgotten-password link goes, and -- once confirmed -- where a sign-in code may be mailed as the second factor.\n\n"
                  . "Confirm it here; the link works once, for " . ($o{hours} // 24) . " hours:\n\n  $o{link}\n\n"
                  . "If you do not know $o{email}, ignore this message: nothing happens without the click.\n");
}

sub mail_factor_on (%o) {
    my $bd = $o{bd} // 'example.com';
    return (subject => "A mailed code is now a second factor for $o{email}",
            body => "Hello,\n\nThe account $o{email} at $bd now takes a one-time code mailed to $o{address} as its second factor" . ($o{also_totp} ? ", beside the authenticator app" : '') . ".\n\n"
                  . "If you did this, nothing else to do. If you did not, someone has your password: sign in, change it, and look at the Security block of your account page.\n");
}

sub recovery_changed (%o) {
    my $bd = $o{bd} // 'example.com';
    return (subject => "The recovery address of $o{email} " . (defined $o{address} ? 'changed' : 'was cleared'),
            body => "Hello,\n\n" . (defined $o{address} ? "The recovery address of $o{email} at $bd is now $o{address}. A forgotten-password link goes there once it is confirmed, and it may become the account's second factor." : "The recovery address of $o{email} at $bd was cleared: a forgotten-password link goes to the mailbox here.")
                  . "\n\nIf you did this, nothing else to do. If you did not, someone has your password: sign in, change it, and look at the Security block of your account page.\n");
}

1;
