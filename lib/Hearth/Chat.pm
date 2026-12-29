package Hearth::Chat;
use v5.36;
use parent 'Hearth::Daemon';

# Feature module `chat`: chat.<base_domain>, behind the login, in the realm's look (the shared
# header with the app launcher and the account menu). For now one page that says when chat comes
# (Hearth::Chat::App behind /usr/bin/hearth-chat); the launcher shows a Chat tile wherever the
# feature runs in the realm (Hearth::Theme::sites). No schema, no verbs of its own: the daemon's
# status and url, the site, its DNS name and its certificate name all come from Hearth::Daemon and
# the web feature, as every app's do.
#
#   features:
#     chat:
#       enabled: true
#       listen: http://127.0.0.1:8089   # where the daemon listens (loopback; nginx proxies to it)
#
#   hearth chat status | url

sub default_port ($self) { return 8089 }
sub site_auth    ($self) { return 1 }

1;
