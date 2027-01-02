package Hearth::API::CLI;
use v5.36;
use JSON::PP ();
use Hearth;

# What hearth-cli, the realm's command-line client (cli/ in the repo, its own package; docs/api.md "hearth-cli"),
# calls an ability -- so the reference can print the exact command beside the cURL and the Perl of every page.
# hearth-cli builds its command tree from the ability index at run time (cli/hearth_cli/abilities.py: NAMES says
# where an id goes, ARGUMENTS how the few that would read badly take their arguments, the rest follow one rule);
# this module is that mapping in Perl, word for word, and t/63-api-reference.t runs the Python module over the
# same records to keep the two equal. Change one, change the other.
#
#   Hearth::API::CLI::words($a)        the command's words after `hearth-cli` ('blocks', 'add'), or undef for an ability
#                                      hearth-cli covers with a built-in (the sign-in: `hearth-cli login`) or not at all
#   Hearth::API::CLI::usage($a)        the command as the help shows it: hearth-cli blocks add <address>
#   Hearth::API::CLI::example($a)      a line that runs, filled from the record's examples: hearth-cli blocks add deals@you.example.com
#   Hearth::API::CLI::builtin($a)      for an ability words() does not name: the built-in line, or what hearth-cli does instead
#   Hearth::API::CLI::command($a)      { words, usage, example } or { builtin => '...' } (undef: not in hearth-cli at all)
#   Hearth::API::CLI::usage_of(\@all)  { id => usage } for every ability that is a generated command (the test's dump)
#
# Beside NAMES and ARGUMENTS the mapping has FLAGS (a body field that is a switch: `--replace`, no value), EXTRA (options of
# hearth-cli's own that are no field of the record: `--wait`) and MULTIPART (the positionals are local files): all mirrored.
# A body parameter of `type => 'file'` on a command that is not MULTIPART (mail-send's `file`) is `--attach <path>`, repeatable:
# the command then goes up as multipart/form-data with the other fields as form fields (file_fields in shape()).

# NAMES of cli/hearth_cli/abilities.py: where an id goes. undef: a built-in covers it.
my %NAMES = (
    # chat (docs/chat.md): the relay of the end-to-end encrypted chat; hearth-cli chat comes with the core's Python binding
    # (python3-hearth-chat, stage M1 of the chat plan) -- a raw call would only move ciphertext about, so no command is generated
    'chat-devices' => undef, 'chat-device-add' => undef, 'chat-device-remove' => undef, 'chat-keypackages-upload' => undef, 'chat-keypackages-count' => undef, 'chat-keypackages-claim' => undef, 'chat-conversations' => undef, 'chat-conversation' => undef, 'chat-conversation-create' => undef, 'chat-commit' => undef, 'chat-send' => undef, 'chat-changes' => undef, 'chat-wait' => undef, 'chat-ack' => undef,
    'chat-identity-set' => undef, 'chat-identity' => undef, 'chat-proposal' => undef,
    # ...the account's side of chat is plain JSON and gets commands (stage M1): settings, lookup, requests, reports, the web client's files
    'chat-settings' => [qw(chat settings show)], 'chat-settings-set' => [qw(chat settings set)], 'chat-lookup' => [qw(chat lookup)],
    'chat-requests' => [qw(chat requests ls)], 'chat-request-accept' => [qw(chat requests accept)], 'chat-request-decline' => [qw(chat requests decline)], 'chat-request-block' => [qw(chat requests block)],
    'chat-report' => [qw(chat report)], 'chat-web-version' => [qw(chat web-version)],
    'admin-chat-status' => [qw(admin chat status)], 'admin-chat-reports' => [qw(admin chat reports)], 'admin-chat-report' => [qw(admin chat resolve)],
    'sign-in' => undef, 'refresh-token' => undef, 'sign-out' => undef, 'check-token' => undef, 'sign-in-second-factor' => undef,
    'change-password' => [qw(password change)],
    'list-sessions' => [qw(sessions list)], 'end-session' => [qw(sessions end)], 'sign-out-other-sessions' => [qw(sessions end-others)],
    'list-tokens' => [qw(tokens list)], 'create-token' => [qw(tokens create)], 'revoke-token' => [qw(tokens revoke)],
    'list-apps' => [qw(apps ls)], 'revoke-app' => [qw(apps revoke)],
    'oauth-clients' => [qw(admin oauth-clients)], 'delete-oauth-client' => [qw(admin revoke-oauth-client)],
    'accept-invitation' => [qw(invitation accept)],
    # the lock (docs/login.md "Locking an account"): lock your own account; a notice mail's link; the ways back for a locked one
    'lock-account' => [qw(lock)], 'lock-by-link' => [qw(unlock lock-link)],
    'unlock-send-code' => [qw(unlock code)], 'unlock-with-code' => [qw(unlock with-code)], 'unlock-request' => [qw(unlock request)],
    'admin-lock-account' => [qw(admin accounts lock)], 'admin-unlock-account' => [qw(admin accounts unlock)],
    'admin-unlock-requests' => [qw(admin accounts unlock-requests)], 'admin-unlock-request-answer' => [qw(admin accounts unlock-request)],
    'account' => [qw(account show)], 'set-account' => [qw(account set)], 'activity' => [qw(account activity)],
    'my-addresses' => [qw(addresses list)],
    'blocked-list' => [qw(blocks list)], 'block-address' => [qw(blocks add)], 'unblock-address' => [qw(blocks remove)],
    'block-link' => [qw(footer show)], 'set-block-link' => [qw(footer set)],
    # invites and standing (docs/invites.md)
    'invites' => [qw(invites list)], 'invite-send' => [qw(invites send)], 'invite-revoke' => [qw(invites revoke)], 'invite-accept' => [qw(invitation join)],
    'standing' => [qw(account standing)],
    'drive-list' => [qw(drive ls)], 'drive-tree' => [qw(drive tree)], 'drive-item' => [qw(drive show)], 'drive-find' => [qw(drive find)],
    'drive-download' => [qw(drive get)], 'drive-upload' => [qw(drive put)], 'drive-mkdir' => [qw(drive mkdir)], 'drive-move' => [qw(drive mv)], 'drive-copy' => [qw(drive cp)],
    # an upload in parts: `drive put` does it by itself for a big file (--chunked for any), so the four are no commands of their own
    'drive-upload-start' => undef, 'drive-upload-part' => undef, 'drive-upload-finish' => undef, 'drive-upload-cancel' => undef, 'drive-upload-status' => undef,
    'drive-rename' => [qw(drive rename)], 'drive-delete' => [qw(drive rm)], 'drive-trash' => [qw(drive trash)], 'drive-restore' => [qw(drive restore)],
    'drive-destroy' => [qw(drive destroy)], 'drive-empty-trash' => [qw(drive empty-trash)], 'drive-shares' => [qw(drive shares)],
    'drive-share' => [qw(drive share)], 'drive-unshare' => [qw(drive unshare)], 'drive-grant' => [qw(drive grant)],
    'drive-revoke-grant' => [qw(drive revoke-grant)], 'drive-shared' => [qw(drive shared)], 'drive-zip' => [qw(drive zip)],
    'notes-list' => [qw(notes ls)], 'notes-create' => [qw(notes new)], 'notes-get' => [qw(notes show)], 'notes-update' => [qw(notes edit)],
    'notes-delete' => [qw(notes rm)], 'notes-restore' => [qw(notes restore)], 'notes-versions' => [qw(notes versions)],
    'notebooks' => [qw(notes notebooks)], 'notes-export' => [qw(notes export)],
    'calendars' => [qw(cal ls)], 'calendar-create' => [qw(cal mkcal)], 'calendar-events' => [qw(cal events)], 'calendar-event' => [qw(cal show)],
    'calendar-add' => [qw(cal new)], 'calendar-update' => [qw(cal edit)], 'calendar-delete' => [qw(cal rm)],
    'calendar-settings' => [qw(cal settings)], 'set-calendar-settings' => [qw(cal set)],
    'calendar-suggestions' => [qw(cal suggestions)], 'save-suggestion' => [qw(cal save-suggestion)], 'dismiss-suggestion' => [qw(cal dismiss-suggestion)],
    # a calendar renamed, recoloured, deleted; guests and invitations (docs/calendar.md "Guests and invitations")
    'calendar-change' => [qw(cal setcal)], 'calendar-remove' => [qw(cal rmcal)], 'calendar-invite-resend' => [qw(cal invite)],
    'calendar-set-attendee-status' => [qw(cal rsvp)], 'calendar-invitations' => [qw(cal invitations)], 'calendar-invitation-answer' => [qw(cal answer)],
    # BEGIN calendar import
    'calendar-import' => [qw(cal import)], 'calendar-imports' => [qw(cal imports)], 'calendar-import-status' => [qw(cal import-status)],
    # END calendar import
    'address-books' => [qw(contacts books)], 'contacts-list' => [qw(contacts ls)], 'contacts-get' => [qw(contacts show)], 'contacts-create' => [qw(contacts new)],
    'contacts-update' => [qw(contacts edit)], 'contacts-delete' => [qw(contacts rm)], 'contacts-trash' => [qw(contacts trash)], 'contacts-restore' => [qw(contacts restore)],
    'contacts-labels' => [qw(contacts labels)], 'contacts-label' => [qw(contacts label)], 'contacts-unlabel' => [qw(contacts unlabel)],
    'contacts-star' => [qw(contacts star)], 'contacts-unstar' => [qw(contacts unstar)], 'contacts-vcard' => [qw(contacts vcard)], 'contacts-import' => [qw(contacts import)],
    # BEGIN contacts import
    'contacts-imports' => [qw(contacts imports)], 'contacts-import-status' => [qw(contacts import-status)], 'contacts-import-cancel' => [qw(contacts import-cancel)],
    'contacts-import-failed' => [qw(contacts import-failed)],
    'contacts-export' => [qw(contacts export)],
    # END contacts import
    # ---- contacts-merge: Merge & fix (docs/contacts.md); merge-all and ai-consent are built-ins of hearth-cli (a confirm, the notice read first) ----
    'contacts-duplicates' => [qw(contacts dups)], 'contacts-merge' => [qw(contacts merge)], 'contacts-not-duplicates' => [qw(contacts not-dups)],
    'contacts-merge-suggestion' => [qw(contacts merge-suggest)],
    'contacts-merges' => [qw(contacts merges)], 'contacts-merge-status' => [qw(contacts merge-status)], 'contacts-merge-cancel' => [qw(contacts merge-cancel)],
    'contacts-merge-all' => undef, 'contacts-ai-consent' => undef, 'contacts-ai-agree' => undef, 'contacts-ai-withdraw' => undef,
    # ---- end contacts-merge ----
    # BEGIN pim-contacts-identities: the trash for good, the photo; the identities (the webmail's From lines); the AI approvals
    'contacts-empty-trash' => [qw(contacts empty-trash)], 'contacts-destroy' => [qw(contacts destroy)],
    'contacts-photo' => [qw(contacts photo)], 'contacts-set-photo' => [qw(contacts set-photo)], 'contacts-remove-photo' => [qw(contacts rm-photo)],
    'mail-identity-list' => [qw(identities ls)], 'mail-identity' => [qw(identities show)], 'mail-identity-create' => [qw(identities new)],
    'mail-identity-update' => [qw(identities edit)], 'mail-identity-delete' => [qw(identities rm)],
    'ai-consents' => [qw(ai consents)], 'ai-consent-agree' => undef, 'ai-consent-withdraw' => undef,
    # END pim-contacts-identities
    'search' => [qw(search)],
    'mailboxes' => [qw(mail boxes)], 'mail-list' => [qw(mail ls)], 'mail-changes' => [qw(mail changes)], 'mail-read' => [qw(mail read)], 'mail-attachment' => [qw(mail attachment)],
    'mail-raw' => [qw(mail raw)], 'mail-part' => [qw(mail part)], 'mail-headers' => undef,
    'mail-send' => [qw(mail send)], 'mail-move' => [qw(mail mv)], 'mail-flag' => [qw(mail flag)], 'mail-delete' => [qw(mail rm)], 'mail-usage' => [qw(mail usage)],
    'mail-identities' => [qw(mail identities)], 'mail-recipients' => [qw(mail recipients)], 'mail-drafts' => [qw(mail drafts)], 'mail-draft-save' => [qw(mail draft-save)], 'mail-draft-delete' => [qw(mail draft-rm)],
    'list-accounts' => [qw(admin accounts list)], 'show-account' => [qw(admin accounts show)], 'invite' => [qw(admin accounts invite)],
    'set-status' => [qw(admin accounts status)], 'set-password' => [qw(admin accounts password)],
    'grant-role' => [qw(admin accounts grant-role)], 'revoke-role' => [qw(admin accounts revoke-role)],
    'set-limits' => [qw(admin accounts limits)], 'delete-account' => [qw(admin accounts delete)],
    'set-standing' => [qw(admin accounts standing)], 'standing-history' => [qw(admin accounts history)], 'set-invite-allowance' => [qw(admin accounts invites)],
    'invite-settings' => [qw(admin invites show)], 'set-invite-settings' => [qw(admin invites set)],
    'send-limit-settings' => [qw(admin send-limit show)], 'set-send-limit-settings' => [qw(admin send-limit set)],
    'send-limit' => [qw(admin accounts send-limit)], 'set-send-limit' => [qw(admin accounts set-send-limit)],
    'fleet' => [qw(admin fleet show)], 'fleet-node' => [qw(admin fleet node)], 'fleet-problems' => [qw(admin fleet problems)],
    'fleet-features' => [qw(admin fleet features)], 'fleet-certificates' => [qw(admin fleet certificates)],
    'fleet-backups' => [qw(admin fleet backups)], 'fleet-mail' => [qw(admin fleet mail)], 'fleet-upgrades' => [qw(admin fleet upgrades)],
    'list-requests' => [qw(admin requests list)], 'add-request' => [qw(admin requests add)], 'cancel-request' => [qw(admin requests cancel)],
    'admin-activity' => [qw(admin activity)],
    'second-factor-lifetime' => [qw(admin 2fa-lifetime show)], 'set-second-factor-lifetime' => [qw(admin 2fa-lifetime set)], 'domains-buy-settings' => [qw(admin domains buy-settings show)], 'set-domains-buy-settings' => [qw(admin domains buy-settings set)],
    'security-settings' => [qw(admin security show)], 'set-security-settings' => [qw(admin security set)],
    # the mail domains' counts and DKIM (admin domains mail; admin domain <d>) and the realm's domains (docs/domains.md)
    'list-domains' => [qw(admin domains mail)], 'show-domain' => [qw(admin domain)],
    'domains-list' => [qw(admin domains ls)], 'domain-status' => [qw(admin domains status)], 'my-domains' => [qw(account domains)],
    'domain-add' => [qw(admin domains add)], 'domain-assign' => [qw(admin domains assign)], 'domain-set-glue' => [qw(admin domains set-glue)], 'domain-remove' => [qw(admin domains remove)], 'domain-restore' => [qw(admin domains restore)], 'domains-buy' => [qw(admin domains buy)], 'domains-buy-status' => [qw(admin domains buy-status)],
    # the registrar accounts (docs/domains.md "Registrar accounts"): `registrars add` is a built-in (the key at the prompt)
    'registrar-types' => [qw(admin domains registrars types)], 'registrars' => [qw(admin domains registrars ls)], 'registrar' => [qw(admin domains registrars show)],
    'registrar-add' => undef, 'registrar-verify' => [qw(admin domains registrars verify)], 'registrar-request' => [qw(admin domains registrars status)],
    'set-registrar-default' => [qw(admin domains registrars default)], 'set-registrar-cap' => [qw(admin domains registrars cap)],
    'set-registrar-allow' => [qw(admin domains registrars allow)], 'set-registrar-deny' => [qw(admin domains registrars deny)],
    # leasing domains (docs/domains.md "Leasing domains"): lease, renew, remove, give (an offer of the lease), offers, requests; the administrator's side
    'domains-mine' => [qw(domains list)], 'domains-search' => [qw(domains search)], 'domains-offers' => [qw(domains offers)], 'domains-requests' => [qw(domains requests)],
    'domains-check' => [qw(domains check)], 'domains-check-status' => [qw(domains check-status)], 'domains-status' => [qw(domains status)], 'domains-lease' => [qw(domains lease)], 'domains-renew' => [qw(domains renew)],
    'domains-remove' => [qw(domains remove)], 'domains-give' => [qw(domains give)],
    'domains-offer-withdraw' => [qw(domains offer withdraw)], 'domains-offer-accept' => [qw(domains offer accept)], 'domains-offer-decline' => [qw(domains offer decline)],
    'domains-request' => [qw(domains request ask)], 'domains-request-withdraw' => [qw(domains request withdraw)],
    'domains-request-approve' => [qw(domains request approve)], 'domains-request-decline' => [qw(domains request decline)],
    'admin-domain-offers' => [qw(admin domains offers)], 'admin-domain-requests' => [qw(admin domains requests)], 'admin-domain-give' => [qw(admin domains give)],
    'admin-domain-revoke' => [qw(admin domains revoke)], 'admin-domain-request-answer' => [qw(admin domains answer-request)],
    'domains-account-settings' => [qw(admin domains account-settings show)], 'set-domains-account-settings' => [qw(admin domains account-settings set)],
    'domains-lease-settings' => [qw(admin domains lease-settings show)], 'set-domains-lease-settings' => [qw(admin domains lease-settings set)],
    # billing (docs/billing.md): `billing buy` prints a link, never a charge
    'billing' => [qw(billing show)], 'invoices' => [qw(billing invoices)], 'billing-checkout' => [qw(billing buy)], 'billing-customers' => [qw(admin billing customers)],
    # devices and notifications (docs/notifications.md): `devices register`, `notifications check` and `notifications ack` are built-ins
    'devices' => [qw(devices ls)], 'device' => [qw(devices show)], 'device-rename' => [qw(devices rename)], 'device-remove' => [qw(devices rm)], 'device-register' => undef,
    'notifications-check' => undef, 'notification-get' => [qw(notifications get)], 'notification-ack' => undef,
    'admin-devices' => [qw(admin accounts devices)], 'admin-notifications-send' => [qw(admin accounts notify)],
    # app passwords (docs/login.md "App passwords"): create prints the password once; --code asks for a fresh code at the prompt
    'app-passwords' => [qw(app-passwords ls)], 'app-password-create' => [qw(app-passwords create)], 'app-password-rename' => [qw(app-passwords rename)],
    'app-password-revoke' => [qw(app-passwords revoke)], 'app-passwords-require' => [qw(app-passwords require)],
    'admin-app-passwords' => [qw(admin accounts app-passwords)], 'admin-app-password-revoke' => [qw(admin accounts app-password-revoke)],
    'vault-status' => [qw(vault status)], 'vault-list' => [qw(admin vault ls)], 'vault-grant' => [qw(admin vault grant)], 'vault-revoke' => [qw(admin vault revoke)],
);
# abilities under these paths are hearth-cli built-ins of their own (2fa ..., the admin step-up): not generated
my @HIDDEN_PREFIXES = ('/auth/second-factor', '/auth/admin-token', '/auth/browsers', '/auth/recovery-address');
# ARGUMENTS: the positionals of the few commands the rule would spell badly, in order, with how many each takes
my %ARGUMENTS = (
    'search' => [ [ q => '+' ] ],
    'chat-lookup' => [ [ address => '1' ] ], 'chat-report' => [],
    'invite-send' => [ [ address => '1' ] ], 'set-standing' => [ [ standing => '1' ] ], 'set-invite-allowance' => [ [ left => '?' ] ], 'set-second-factor-lifetime' => [ [ minutes => '?' ] ],
    'set-send-limit-settings' => [ [ per_day => '?' ] ], 'set-send-limit' => [ [ per_day => '?' ] ],
    'drive-list' => [ [ path => '?' ] ], 'drive-tree' => [ [ dir => '?' ] ], 'drive-find' => [ [ q => '1' ] ], 'drive-item' => [ [ path => '?' ] ],
    'drive-download' => [ [ path => '?' ] ], 'drive-upload' => [ [ file => '+' ] ], 'drive-mkdir' => [ [ name => '1' ] ],
    'drive-move' => [ [ paths => '*' ], [ to => '1' ] ], 'drive-copy' => [ [ paths => '*' ], [ to => '1' ] ], 'drive-zip' => [ [ paths => '*' ] ], 'drive-delete' => [ [ path => '?' ] ], 'drive-restore' => [ [ name => '?' ] ],
    'drive-share' => [ [ path => '?' ] ], 'drive-grant' => [ [ path => '?' ], [ email => '1' ] ], 'drive-rename' => [ [ path => '?' ], [ name => '1' ] ],
    'notes-create' => [ [ title => '1' ] ], 'notes-update' => [],
    'mail-list' => [ [ mailbox => '?' ] ], 'mail-move' => [ [ to => '1' ] ], 'mail-send' => [],
    'calendar-add' => [ [ title => '1' ] ], 'calendar-update' => [], 'calendar-create' => [ [ name => '1' ] ],
    'calendar-import' => [ [ file => '1' ] ],      # BEGIN/END calendar import: the one local file, streamed as the multipart part `file`
    'contacts-create' => [], 'contacts-update' => [], 'contacts-label' => [ [ labels => '+' ] ], 'contacts-import' => [ [ file => '1' ] ],     # the one local file, streamed as the multipart part `file` (contacts import --wait)
    # ---- contacts-merge ----
    'contacts-merge' => [ [ keep => '1' ], [ drop => '1' ] ], 'contacts-not-duplicates' => [ [ a => '1' ], [ b => '1' ] ], 'contacts-merge-suggestion' => [ [ a => '1' ], [ b => '1' ] ],
    # ---- end contacts-merge ----
    # BEGIN pim-contacts-identities
    'contacts-empty-trash' => [], 'contacts-set-photo' => [ [ file => '1' ] ], 'mail-identity-create' => [ [ email => '1' ] ], 'mail-identity-update' => [],
    # END pim-contacts-identities
    # a change to a domain that cannot be taken back is confirmed with its name AND its id: --confirm <domain> --id <uuid>
    'domain-set-glue' => [ [ to => '1' ] ], 'domain-remove' => [],
    'set-registrar-default' => [ [ name => '1' ] ], 'set-registrar-allow' => [ [ who => '+' ] ], 'set-registrar-deny' => [ [ who => '+' ] ],
    # domains of your own: the name to give to, the pattern, the name to check and its endings, the asker (when several ask)
    'domains-search' => [ [ q => '1' ] ], 'domains-check' => [ [ name => '1' ], [ tlds => '*' ] ], 'domains-give' => [ [ to => '1' ] ], 'domains-remove' => [],
    'domains-request-approve' => [ [ account => '?' ] ], 'domains-request-decline' => [ [ account => '?' ] ],
    'admin-domain-give' => [ [ to => '1' ] ], 'admin-domain-revoke' => [], 'admin-domain-request-answer' => [ [ answer => '1' ] ],
);
my %LIST_FIELDS = map { $_ => 1 } ('drive-move paths', 'drive-zip paths', 'drive-move ids', 'drive-zip ids', 'drive-copy paths', 'drive-copy ids', 'mail-send to', 'mail-send cc', 'mail-send bcc',
    'mail-draft-save to', 'mail-draft-save cc', 'mail-draft-save bcc',
    'contacts-create emails', 'contacts-create tels', 'contacts-create urls', 'contacts-create labels',
    'contacts-update emails', 'contacts-update tels', 'contacts-update urls', 'contacts-update labels', 'contacts-label labels',
    'set-registrar-allow who', 'set-registrar-deny who',
    'chat-settings-set block', 'chat-settings-set unblock', 'chat-settings-set contacts_add', 'chat-settings-set contacts_remove',
    'domains-check tlds');
my %TEXT_FIELDS = map { $_ => 1 } qw(text body content);
my %BYTES = map { $_ => 1 } qw(drive-download drive-zip mail-attachment mail-raw mail-part notes-export contacts-vcard contacts-photo contacts-import-failed contacts-export);
my %MULTIPART = map { $_ => 1 } qw(drive-upload calendar-import contacts-set-photo contacts-import);
# BEGIN calendar import
# FLAGS: a body field that is a switch on the command line (`--replace`, no value: true when given, left out otherwise)
my %FLAGS = map { $_ => 1 } ('calendar-import replace', 'set-invite-allowance default', 'set-second-factor-lifetime default',
    'set-send-limit-settings default', 'set-send-limit default', 'set-send-limit unlimited',
    'search ai', 'domain-status fresh', 'domain-add dry_run', 'domain-remove force', 'domain-remove restore_registrar_dns', 'contacts-empty-trash confirm', 'contacts-destroy confirm', 'mail-identity-create default', 'mail-identity-update default',
    'mail-list unseen', 'billing-checkout monthly', 'change-password revoke_all',
    'domains-offers all', 'domains-requests all');
# EXTRA: options of hearth-cli's own on a command, no field of the record's (`--wait`: poll calendar-import-status until the import is done)
my %EXTRA = ('calendar-import' => [ [ wait => 'wait for the import to finish and print the counts' ] ],
             'contacts-import' => [ [ wait => 'wait for the import to finish and print the counts' ] ],
             'drive-upload' => [ [ chunked => 'send every file in parts of part_size (drive-upload-start, -part, -finish); a file over 60 MB goes that way by itself' ],
                                 [ resume => 'go on with an upload in parts that stopped midway: only the parts the server lacks, then the finish', 'upload_id' ] ]);
my %OPTION_NAMES = ('mail-send draft_uid' => 'draft');
# END calendar import
my %METHOD_WORD = (GET => 'show', POST => 'add', PUT => 'set', PATCH => 'set', DELETE => 'remove');
# the built-ins, for the abilities words() leaves out
my %BUILTIN = (
    # chat: no command yet (the core's Python binding and `hearth-cli chat`, `hearth-cli chat interactive` are stage M1)
    'chat-devices' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'chat-device-add' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'chat-device-remove' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'chat-keypackages-upload' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'chat-keypackages-count' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'chat-keypackages-claim' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'chat-conversations' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'chat-conversation' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'chat-conversation-create' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'chat-commit' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'chat-send' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'chat-changes' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'chat-wait' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'chat-identity-set' => '(no command yet: the chat core publishes it -- python3-hearth-chat: hearth-cli chat setup; the core\'s test client speaks this today)',
    'chat-identity' => '(no command yet: the chat core reads it -- python3-hearth-chat: hearth-cli chat verify; the core\'s test client speaks this today)',
    'chat-proposal' => '(no command yet: the chat core makes it -- python3-hearth-chat: hearth-cli chat leave; the core\'s test client speaks this today)',
    'chat-ack' => '(no command yet: hearth-cli chat, built on the chat core, comes with the chat core\'s Python binding (python3-hearth-chat: hearth-cli chat send|read|watch|interactive ...); the core\'s test client speaks this today)',
    'sign-in' => 'hearth-cli login you@example.com', 'sign-out' => 'hearth-cli logout', 'check-token' => 'hearth-cli whoami',
    'drive-upload-start' => 'hearth-cli drive put holiday.mp4 --dir Videos   # a file over 60 MB goes up in parts by itself; --chunked makes any file go that way',
    'drive-upload-part' => '(no command: hearth-cli drive put sends the parts by itself, with the progress on standard error)',
    'drive-upload-finish' => '(no command: hearth-cli drive put finishes the upload by itself once every part is up)',
    'drive-upload-cancel' => '(no command: a part hearth-cli could not send leaves the upload for a day, its id on standard error; the server drops it then)',
    'drive-upload-status' => 'hearth-cli drive put --resume m3Kq8vZ2pL0xR7tWb4Yn6Qa1 holiday.mp4   # asks where the upload stands, sends the missing parts, finishes',
    'mail-headers' => 'hearth-cli mail headers 4120 --mailbox INBOX   # prints the header section as received; --json gives the answer with headers_list',
    'refresh-token' => '(no command: hearth-cli refreshes the token by itself when a call answers 401)',
    'admin-token' => '(no command: hearth-cli asks for the authenticator code by itself when an admin command needs the token; `hearth-cli admin status` says how long it has left)',
    'second-factor' => 'hearth-cli 2fa status', 'enrol-totp' => 'hearth-cli 2fa enrol', 'confirm-totp' => 'hearth-cli 2fa confirm', 'remove-totp' => 'hearth-cli 2fa disable',
    # ---- contacts-merge ----
    'contacts-merge-all' => 'hearth-cli contacts merge-all [--tier sure|likely] [--yes] [--wait]   # says how many pairs and asks first, unless --yes; many pairs: in the background, --wait follows it',
    'contacts-ai-consent' => 'hearth-cli contacts ai-consent', 'contacts-ai-agree' => 'hearth-cli contacts ai-consent --agree   # prints the notice and asks before agreeing',
    'contacts-ai-withdraw' => 'hearth-cli contacts ai-consent --withdraw',
    # ---- end contacts-merge ----
    # BEGIN pim-contacts-identities: the AI approvals, the notice read before agreeing
    'ai-consent-agree' => 'hearth-cli ai consent search --agree   # prints the notice and asks before agreeing; the uses: search, calendar, calendar-auto, contacts',
    'ai-consent-withdraw' => 'hearth-cli ai consent search --withdraw',
    # END pim-contacts-identities
    # the mail factor, the mailed code, new recovery codes, the recovery address's confirmation, the trusted browsers (identity 013)
    'sign-in-second-factor' => '(no command: hearth-cli login asks for the code, or mails one with --mail, by itself; --trust keeps this device trusted for 30 days)',
    'enable-mail-factor' => 'hearth-cli 2fa mail on', 'remove-mail-factor' => 'hearth-cli 2fa mail off', 'send-mail-code' => 'hearth-cli 2fa send',
    'new-recovery-codes' => 'hearth-cli 2fa recovery-codes', 'confirm-recovery-address' => 'hearth-cli 2fa confirm-address',
    'registrar-add' => 'hearth-cli admin domains registrars add pb --type porkbun   # the key is asked for at the prompt (porkbun: the API key, then the secret API key), never an argument',
    'list-browsers' => 'hearth-cli 2fa browsers', 'forget-browser' => 'hearth-cli 2fa forget <id>', 'forget-browsers' => 'hearth-cli 2fa forget --all',
    # devices and notifications: the profile's own device by itself (hearth-cli login names it; docs/notifications.md)
    'device-register' => 'hearth-cli devices register [--name laptop]   # this profile\'s own device (hearth-cli login registers it by itself)',
    'notifications-check' => 'hearth-cli notifications check [<device-uuid>] [--after 41] [--wait 30]   # this profile\'s device when none is named; prints the new cursor',
    'notification-ack' => 'hearth-cli notifications ack [<device-uuid>] 8b1d2c3e-4f50-4a61-9b72-83c4d5e6f708',
);
# a hand-written example where the generated one would mislead (the upload's positionals are local files, not form parts)
my %EXAMPLE = ('drive-upload' => 'hearth-cli drive put --dir Photos a.jpg b.jpg',
               'mail-send' => "hearth-cli mail send --to ann\@example.com --subject 'Lunch on Friday?' --text 'The menu is attached.' --attach menu.pdf   # or --drive-id 57: a file already in your drive",

               'calendar-import' => 'hearth-cli cal import export.zip --wait   # or --calendar family, --replace',
               'contacts-import' => 'hearth-cli contacts import contacts.vcf --wait   # or a Google CSV; --book work',
               'contacts-set-photo' => 'hearth-cli contacts set-photo 8d2e1f ann.jpg',
               'set-password' => 'hearth-cli admin accounts password 12 --reset-link true   # or --password: the new password is asked for at the prompt',
               'add-request' => 'hearth-cli admin requests add backup.run --node node-a');

sub placeholders ($a) { return $a->{path} =~ /[:#*]([A-Za-z_]\w*)/g }
sub is_secret ($p) { return 1 if ($p->{type} // '') =~ /^(?:code|secret)$/; return lc("$p->{name} " . ($p->{about} // '')) =~ /password/ ? 1 : 0 }     # a password, or a fresh second-factor code (type code)
sub is_list ($id, $p) { return 1 if $LIST_FIELDS{"$id $p->{name}"}; return lc($p->{about} // '') =~ /\b(?:a list of|one or more|repeatable)\b/ ? 1 : 0 }
sub is_text ($p) { return ($p->{in} // '') eq 'body' && $TEXT_FIELDS{ $p->{name} } ? 1 : 0 }
sub is_flag ($id, $p) { return $FLAGS{"$id $p->{name}"} ? 1 : 0 }
sub is_file ($p) { return ($p->{type} // '') eq 'file' ? 1 : 0 }
sub extras ($id) { return @{ $EXTRA{$id} // [] } }
sub option_name ($p) { return '--' . ($p->{option} // ($p->{name} =~ tr/_/-/r)) }
sub hidden ($a) { for my $h (@HIDDEN_PREFIXES) { return 1 if index($a->{path}, $h) == 0 } return 0 }

sub _variants ($w) {
    my %v = ($w => 1);
    $v{ substr($w, 0, -3) . 'y' } = 1 if $w =~ /ies$/;
    $v{ substr($w, 0, -2) } = 1 if $w =~ /es$/;
    if ($w =~ /s$/) { $v{ substr($w, 0, -1) } = 1 } else { $v{"${w}s"} = 1 }
    return keys %v;
}
sub fallback_words ($a) {
    my @segs = grep { length && !/^[:#*{]/ } split m{/}, $a->{path};
    @segs = ('other') unless @segs;
    my @group = ($segs[0] eq 'admin' && @segs > 1) ? @segs[0, 1] : ($segs[0]);
    my %drop = map { $_ => 1 } map { _variants($_) } @group;
    my @rest = grep { !$drop{$_} } split /-/, $a->{id};
    return (@group, @rest ? join('-', @rest) : ($METHOD_WORD{ $a->{method} } // 'run'));
}

# the words of every generated command, by id, as hearth-cli's commands() makes them: an id NAMES leaves out is placed by
# its path, and two ids that would land on the same words keep the second apart by its id (so the list must be walked in
# the index's order, the whole list at once)
sub words_of ($all) {
    my (%w, %seen);
    for my $a (@$all) {
        next if exists $NAMES{ $a->{id} } && !defined $NAMES{ $a->{id} };
        next if hidden($a);
        my @w = $NAMES{ $a->{id} } ? @{ $NAMES{ $a->{id} } } : fallback_words($a);
        @w = (@w[0 .. $#w - 1], $a->{id}) if $seen{ join ' ', @w }++;
        $w{ $a->{id} } = \@w;
    }
    return \%w;
}
sub words ($a, $all = undef) { return $all ? words_of($all)->{ $a->{id} } : words_of([$a])->{ $a->{id} } }

# the shape of the command: path parameters, positionals, options (the Command class of abilities.py)
sub shape ($a) {
    my $id = $a->{id};
    my @path = placeholders($a);
    my %is_path = map { $_ => 1 } @path;
    my @params = @{ $a->{params} // [] };
    my %by_name = map { $_->{name} => $_ } @params;
    my @path_records = map { $by_name{$_} // { name => $_, in => 'path', required => 1 } } @path;
    my @fields = grep { ($_->{in} // '') =~ /^(?:body|query)$/ && !$is_path{ $_->{name} } && !is_file($_) } @params;
    my @files = $MULTIPART{$id} ? () : grep { is_file($_) } @params;
    my @secret_required = grep { is_secret($_) && $_->{required} } @fields;
    my @secret_optional = grep { is_secret($_) && !$_->{required} } @fields;
    my @plain = map { +{ %$_, list => is_list($id, $_), flag => is_flag($id, $_), (defined $OPTION_NAMES{"$id $_->{name}"} ? (option => $OPTION_NAMES{"$id $_->{name}"}) : ()) } } grep { !is_secret($_) } @fields;
    my (@pos, @opt);
    if (my $spec = $ARGUMENTS{$id}) {
        my %named = map { $_->[0] => 1 } @$spec;
        my %known = map { $_->{name} => $_ } @plain;
        @pos = map { my ($n, $nargs) = @$_; +{ %{ $known{$n} // { name => $n, in => 'body', required => ($nargs =~ /^[?*]$/ ? 0 : 1), about => '', list => ($nargs =~ /^[+*]$/ ? 1 : 0) } }, nargs => $nargs } } @$spec;
        my @rest = map { +{ %$_, required => ($_->{required} ? 1 : 0) } } grep { !$named{ $_->{name} } } @plain;
        @opt = ((grep { $_->{required} } @rest), (grep { !$_->{required} } @rest));
    }
    else {
        @pos = map { +{ %$_, nargs => ($_->{list} ? "+" : "1") } } grep { ($_->{in} // '') eq 'body' && $_->{required} } @plain;
        @opt = map { +{ %$_, required => 0 } } grep { !(($_->{in} // '') eq 'body' && $_->{required}) } @plain;
    }
    return { path => \@path_records, positionals => \@pos, options => \@opt, secret_required => \@secret_required, secret_optional => \@secret_optional,
             bytes => ($BYTES{$id} ? 1 : 0), multipart => ($MULTIPART{$id} ? 1 : 0), extras => [ extras($id) ], file_fields => \@files };
}
sub positional_usage ($p) { my $w = "<$p->{name}>"; return $p->{nargs} eq '+' ? "$w..." : $p->{nargs} eq '*' ? "[$w...]" : $p->{nargs} eq '?' ? "[$w]" : $w }

# the command as hearth-cli's help and man page show it (Command.usage_words)
sub usage ($a, $all = undef) {
    my $w = words($a, $all) or return undef;
    my $s = shape($a);
    my @parts = ('hearth-cli', @$w);
    push @parts, map { "<$_->{name}>" } @{ $s->{path} };
    push @parts, map { positional_usage($_) } @{ $s->{positionals} };
    push @parts, map { $_->{flag} ? '[' . option_name($_) . ']' : $_->{required} ? option_name($_) . ' <value>' : '[' . option_name($_) . ' <value>]' } @{ $s->{options} };
    push @parts, map { '[--attach <path>]' } @{ $s->{file_fields} };
    push @parts, map { '[' . option_name($_) . ']' } @{ $s->{secret_optional} };
    push @parts, map { defined $_->[2] ? "[--$_->[0] <$_->[2]>]" : '[--' . $_->[0] . ']' } @{ $s->{extras} };
    push @parts, '[-o <file>]' if $s->{bytes};
    return join ' ', @parts;
}
sub usage_of ($all) { my %u; for my $a (@$all) { my $u = usage($a, $all); $u{ $a->{id} } = $u if defined $u } return \%u }

# a value as it goes on a command line: bare when it is one plain word, in single quotes otherwise
sub shell_word ($v) {
    $v = defined $v ? "$v" : '';
    return $v if length $v && $v =~ m{^[A-Za-z0-9@%+=:,./_-]+$};
    return "'" . ($v =~ s/'/'\\''/gr) . "'";
}
# the example values of a parameter for the command line: a list's items one by one, a scalar once; nothing for a
# parameter without an example or whose example is an object (the record's `body` carries those: --body)
sub example_values ($p) {
    my $ex = $p->{example};
    return () unless defined $ex;
    # a list written as JSON text in the record ('["ann@example.com"]') is a list here
    $ex = JSON::PP->new->decode($ex) if !ref $ex && $ex =~ /^\[.*\]$/s && eval { JSON::PP->new->decode($ex); 1 };
    my @v = ref $ex eq 'ARRAY' ? @$ex : ($ex);
    return () if grep { ref } @v;
    return grep { length } map { JSON::PP::is_bool($_) ? ($_ ? 'true' : 'false') : "$_" } @v;
}
# the options an example leaves out: one that stands in for another parameter ("the item's id instead of its path", "it
# wins over the name"), or one another parameter names as its alternative ("the name (this or id)")
sub alternatives ($a) {
    my %alt;
    for my $p (@{ $a->{params} // [] }) {
        my $about = $p->{about} // '';
        $alt{ $p->{name} } = 1 if $about =~ /\binstead\b|\bwins over\b/;
        $alt{$1} = 1 if $about =~ /\(this or (\w+)\)/;
    }
    return \%alt;
}
# a value for the command line: a record's '...' (some token) is shown as <name>; a text of several lines comes from a file
sub example_word ($a, $p, $v, $multipart = 0) {
    return "<$p->{name}>" if $v eq '...';
    $v =~ s/^\@// if $multipart;
    if (is_text($p) && $v =~ /\n/) {
        my ($named) = grep { $_->{name} eq 'name' && defined $_->{example} && !ref $_->{example} && $_->{example} =~ /\.\w+$/ } @{ $a->{params} // [] };
        return '@' . ($named ? $named->{example} : "$p->{name}.txt");
    }
    return shell_word($v);
}

# a line that runs, from the record's examples: hearth-cli <words> <path values> <positionals> --option value ...; a
# password is asked for at the prompt (a comment says so), an option without an example is left out
sub example ($a, $all = undef) {
    return $EXAMPLE{ $a->{id} } if $EXAMPLE{ $a->{id} };
    my $w = words($a, $all) or return undef;
    my $s = shape($a);
    my @parts = ('hearth-cli', @$w);
    my $alt = alternatives($a);
    for my $p (@{ $s->{path} }) { my @v = example_values($p); push @parts, @v ? example_word($a, $p, $v[0]) : "<$p->{name}>" }
    for my $p (@{ $s->{positionals} }) {
        my @v = example_values($p);
        if (!@v) { push @parts, "<$p->{name}>" unless $p->{nargs} =~ /^[?*]$/; next }
        push @parts, map { example_word($a, $p, $_, $s->{multipart}) } ($p->{nargs} =~ /^[+*]$/ ? @v : $v[0]);
    }
    for my $p (grep { !$alt->{ $_->{name} } } @{ $s->{options} }) {
        my @v = example_values($p);
        if ($p->{flag}) { push @parts, option_name($p) if @v && $v[0] eq 'true'; next }
        push @parts, map { (option_name($p), example_word($a, $p, $_)) } ($p->{list} ? @v : @v ? $v[0] : ());
    }
    push @parts, '-o', shell_word(bytes_name($a)) if $s->{bytes} && defined bytes_name($a);
    my $line = join ' ', @parts;
    $line .= '   # the ' . join(' and the ', map { $_->{name} eq 'current' ? 'current password' : $_->{name} eq 'new' ? 'new password' : $_->{name} eq 'code' ? 'authenticator code' : $_->{name} } @{ $s->{secret_required} }) . ' is asked for at the prompt' if @{ $s->{secret_required} };
    return $line;
}
# the file a bytes ability saves to in its example: the last word of the path parameter's example (a.jpg), when there is one
sub bytes_name ($a) {
    for my $p (@{ $a->{params} // [] }) { next unless $p->{name} =~ /^(?:path|name)$/ && defined $p->{example} && !ref $p->{example}; my ($n) = $p->{example} =~ m{([^/]+)/?$}; return $n if defined $n && length $n }
    return undef;
}

sub builtin ($a) { return $BUILTIN{ $a->{id} } }

# everything the reference says of hearth-cli for one ability: the generated command, a built-in, or nothing
sub command ($a, $all = undef) {
    if (my $u = usage($a, $all)) { return { words => words($a, $all), usage => $u, example => example($a, $all) } }
    if (my $b = builtin($a)) { return { builtin => $b } }
    return undef;
}

1;
