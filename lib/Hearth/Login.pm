package Hearth::Login;
use v5.36;
use parent 'Hearth::Daemon';

# Feature module `login` (CLI side; the daemon is Hearth::Login::App behind
# /usr/bin/hearth-login and hearth-login.service). Everything a Hearth daemon
# shares -- the service account, the health check, the restart of a daemon
# from an older hearthd, the site at login.<base_domain> -- is Hearth::Daemon's;
# this adds the second site, account.<base_domain>, and the checks on the
# login's own settings.
#
#   features:
#     login:
#       enabled: true
#       listen: http://127.0.0.1:8081   # where the daemon listens (loopback; nginx proxies to it)
#       session_days: 30
#       smtp: 127.0.0.1:25              # where reset and invitation mails go out (default: the mail feature
#                                       #  here, else mail.<base_domain>:25); mail_from: noreply@<base_domain>
#       reset_hours: 2                  # a reset link's life; invite_days: 7

sub default_port ($self) { return 8081 }
sub url_label    ($self) { return 'sign in at' }

# Two sites on the one daemon: login.<base_domain> (sign in, /whoami, /auth, the admin page, /metrics for the
# metrics node) and account.<base_domain>, where / is the account page -- the launcher's Account tile and the
# account menu point there, and the name says what the page is. nginx answers / with the redirect itself (no
# round trip to the daemon; absolute_redirect is off on every site, so the Location stays a path behind an
# edge too); everything else, /account and its POSTs, /login for a stranger sent to sign in, /logout, is the
# same daemon and the same cookie (Domain=<base_domain>). login.<base_domain>/account keeps working.
sub http_sites ($self) {
    my ($login) = $self->SUPER::http_sites;
    return ($login, { name => 'account', host => 'account', proxy => $self->listen, extra => "    location = / { return 302 /account; }\n" });
}
sub verbs ($self) {
    return (
        { name => 'status', summary => 'is the daemon answering, which version, how many live sessions', code => 'cmd_status', root => 1, read => 1 },
        { name => 'url', summary => 'where to sign in', code => 'cmd_url', read => 1 },
    );
}

sub check ($self) {
    my $r = $self->SUPER::check;
    push @{ $r->{problems} }, 'session_days must be a whole number of days' if defined $self->fcfg->{session_days} && $self->fcfg->{session_days} !~ /^\d+$/;
    push @{ $r->{problems} }, "$_ must be a whole number" for grep { defined $self->fcfg->{$_} && $self->fcfg->{$_} !~ /^\d+$/ } qw(reset_hours invite_days);
    push @{ $r->{problems} }, "smtp must be host:port (got '" . $self->fcfg->{smtp} . "')" if defined $self->fcfg->{smtp} && $self->fcfg->{smtp} !~ /^[A-Za-z0-9.\[\]:_-]+:\d+$/;
    return $r;
}

1;
