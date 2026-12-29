package Hearth::Chat;
use v5.36;
use parent 'Hearth::Daemon';
use Hearth::DB::Client;
use Hearth::DB::Schema;
use Hearth::Util qw(bool);

# Feature module `chat`: chat.<base_domain>, behind the login, in the realm's look (the shared header with the app
# launcher and the account menu); the launcher shows a Chat tile wherever the feature runs in the realm
# (Hearth::Theme::sites). The daemon (Hearth::Chat::App behind /usr/bin/hearth-chat) serves the placeholder page
# ("Coming end of Q1 2027 or before") and, where `preview: true`, the end-to-end encrypted chat's relay: a JSON family
# that stores and hands out bytes it cannot read (schema chat, Hearth::Chat::Store; docs/chat.md). The schema is
# applied before the daemon first starts and again on every apply, as the notes' is. The daemon's status and url, the
# site, its DNS name and its certificate name come from Hearth::Daemon and the web feature, as every app's do.
#
#   features:
#     chat:
#       enabled: true
#       listen: http://127.0.0.1:8089   # where the daemon listens (loopback; nginx proxies to it)
#       balance: hash                   # how the edges share chat.<bd> over the chat nodes (default hash: sticky per client address)
#       preview: false                  # true: the relay answers (stage M0 of the chat plan: sandboxes only)
#       epoch_lag: 5                    # how many epochs back a message may be made and still be accepted
#       max_body_kb: 1024               # the largest commit, Welcome or message the relay stores
#
#   hearth chat status | url

sub init ($self, %o) { $self->SUPER::init(%o); $self->{connect} = $o{connect}; $self->{migrate} = $o{migrate} }
sub default_port ($self) { return 8089 }
sub site_auth    ($self) { return 1 }
# the edges keep one client address on one chat node (docs/edge.md "Balance"): a client's long connections and its
# relay reads land where its last ones did, and a node leaving the pool moves only its own clients
sub default_balance ($self) { return 'hash' }

sub dbh ($self) {
    return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load);
}

# the schema: before the daemon first starts (prepare), and again on every apply (reconcile)
sub migrate ($self) {
    return $self->{migrate}->($self) if $self->{migrate};
    my $schema = Hearth::DB::Schema->new(dbh => $self->dbh, cfg => $self->config->load);
    if ($self->dry_run) {
        my @p = $schema->pending('chat');
        return @p ? ('would migrate chat to ' . sprintf('%03d', $p[-1]{version})) : ();
    }
    $schema->ensure;
    my @d = $schema->apply('chat');
    return @d ? ('migrated chat to ' . sprintf('%03d', $d[-1]{version})) : ();
}
sub prepare ($self) {
    my @changed = $self->SUPER::prepare;
    my @m = eval { $self->migrate };       # no database yet: reconcile tries again, after the units
    $self->{migrated} = 1 unless $@;
    push @changed, @m;
    return @changed;
}
sub reconcile ($self) { return ((delete $self->{migrated} ? () : $self->migrate), $self->SUPER::reconcile) }

sub check ($self) {
    my $r = $self->SUPER::check;
    my $f = $self->fcfg;
    push @{ $r->{problems} }, "$_ must be a whole number" for grep { defined $f->{$_} && $f->{$_} !~ /^\d+$/ } qw(epoch_lag max_body_kb);
    push @{ $r->{problems} }, 'preview must be true or false' if defined $f->{preview} && "$f->{preview}" !~ /^(?:true|false|yes|no|on|off|1|0)$/i;
    push @{ $r->{notes} }, 'preview is on: the chat relay answers here (a stage-M0 preview; the page still says when chat comes)' if bool($f->{preview});
    return $r;
}

# forget: nothing on disk; the ciphertext and the routing are the database's
sub data ($self) { return ({ what => 'the chat relay\'s ciphertext and routing (schema chat)', db => 1 }) }

1;
