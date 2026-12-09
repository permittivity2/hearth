package Hearth::Calendar::Web;
use v5.36;
use parent 'Hearth::Daemon';

# The daemon half of the calendar feature's web view: hearth-calendar-web.service runs
# Hearth::Calendar::App (bin/hearth-calendar-web) as the user hearth-calendar on the loopback,
# and nginx serves it under /app/ of the calendar site (the site itself is Radicale's -- see
# Hearth::Calendar::http_sites). This is a Hearth::Daemon for the shared half (the service
# user, /healthz, the restart after an upgrade) driven from Hearth::Calendar, which is the
# feature's module: it has no site, no verbs and no database of its own.
#
#   features:
#     calendar:
#       web_listen: http://127.0.0.1:8085   # where the web view's daemon listens (loopback; nginx proxies /app/ to it)

sub daemon       ($self) { return 'calendar-web' }
sub service_user ($self) { return 'hearth-calendar' }
sub site_host    ($self) { return 'calendar' }
sub default_port ($self) { return 8085 }
sub listen ($self) { return $self->fcfg->{web_listen} // 'http://127.0.0.1:' . $self->default_port }
sub url ($self) { return $self->SUPER::url . '/app' }
sub http_sites ($self) { return () }          # the calendar site carries /app/
sub verbs ($self) { return () }               # hearth calendar status covers it

# the daemon talks to Radicale, not to the database: only the address can be wrong here
sub check ($self) {
    my @problems;
    push @problems, "web_listen must be http://host:port (got '" . $self->listen . "')" unless $self->listen =~ m{^http://[A-Za-z0-9.\[\]:_-]+:\d+/?$};
    my $h = $self->health;
    push @problems, 'the calendar web daemon answers but is not healthy (hearth apply restarts it)' if $h->{answers} && !$h->{up};
    return { problems => \@problems, notes => [] };
}

1;
