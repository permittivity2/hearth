# The account and admin halves of the API (Hearth::API::Account, Hearth::API::Admin) and the logic they share with the
# login's pages: Hearth::Identity::Account (the own domain, the masked addresses, the footer switch) and
# Hearth::Identity::Admin (the words, the delete walk, the limits, the requests a button queues, the Features reads) --
# over fake stores, as t/09 fakes them for the pages. Then the API itself under Test::Mojo with a mocked token resolver
# (api_token_resolve is the store's; here a table of raw tokens): a read token may GET but not POST, a plain account gets
# 403 on /admin/*, the block/unblock round trip, the status paths, the delete's typed address, the request kinds, the
# envelopes.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use JSON::PP ();
use Hearth;
use Hearth::Util ();
use Hearth::Identity::Account;
use Hearth::Identity::Admin;

my $T = JSON::PP::true; my $F = JSON::PP::false;

{
    package FakeStore;
    # Hearth::Identity::Store as the pages and the API use it: accounts by id (roles a comma list, as session() gives them),
    # alias rows, sessions, the audit as structured events (audit_rows) and as strings (the tests' shorthand)
    sub new ($class) {
        return bless { accounts => { 1 => { account_id => 1, email => 'ann@example.com', display_name => 'Ann', status => 'active', roles => 'admin,user', created_at => '2026-12-01 09:00:00+00', recovery_email => undef },
                                     2 => { account_id => 2, email => 'bob@example.com', display_name => 'Bob', status => 'active', roles => 'user', created_at => '2026-12-02 09:00:00+00' },
                                     3 => { account_id => 3, email => 'off@example.com', display_name => undef, status => 'disabled', roles => 'user', created_at => '2026-12-03 09:00:00+00', disabled_at => '2026-12-20 18:30:00+00' } },
                       aliases => {}, sessions => {}, events => [], audit => [], next_alias => 0, tokens => {}, hashes => { 1 => 'h1', 2 => 'h2' } }, $class;
    }
    sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a ? { %$a } : undef }
    sub roles_of ($self, $id) { return grep { length } split /,/, $self->{accounts}{$id}{roles} // '' }
    sub known_roles ($self) { return ({ role => 'admin', description => 'may administer' }, { role => 'user', description => 'ordinary' }) }
    sub aliases_of ($self, $id) { return map { { %$_ } } sort { $a->{address} cmp $b->{address} } grep { $_->{account_id} == $id } values %{ $self->{aliases} } }
    sub find_alias ($self, $address) { my $a = $self->{aliases}{ lc $address } or return undef; return { %$a, email => $self->{accounts}{ $a->{account_id} }{email} } }
    sub add_alias ($self, $id, $address, $forward_to = undef) { $self->{aliases}{ lc $address } = { alias_id => ++$self->{next_alias}, address => lc $address, account_id => $id, forward_to => $forward_to, enabled => 1 }; return $self->{next_alias} }
    sub address_kind ($self, $id, $address, $domains = undef) {
        my $addr = lc $address; my ($domain) = $addr =~ /@(.+)$/ or return undef;
        my $me = $self->{accounts}{$id} or return undef;
        return { kind => 'primary' } if lc($me->{email}) eq $addr;
        return undef if $self->find($addr);
        if (my $a = $self->find_alias($addr)) { return $a->{account_id} == $id ? { kind => 'alias', alias => $a } : undef }
        if (my $c = $self->find_alias("\@$domain")) { return $c->{account_id} == $id ? { kind => 'catchall', alias => $c } : undef if $c->{enabled} // 1 }
        my ($mine) = lc($me->{email}) =~ /@(.+)$/;
        return { kind => 'domain' } if $domain eq Hearth::Util::own_domain($me->{email}) && (!$domains || grep { $_ eq $mine } @$domains);
        return undef;
    }
    sub block_alias ($self, $id, $address, %o) {
        my $addr = lc $address; my $k = $self->address_kind($id, $addr, $o{domains});
        die "$addr is an account's own address\n" if $k && $k->{kind} eq 'primary'; die "$addr is not one of your addresses\n" unless $k;
        my $how;
        if ($k->{kind} eq 'alias') { $self->{aliases}{$addr}{enabled} = 0; $how = 'paused' } else { $self->{aliases}{$addr} = { alias_id => ++$self->{next_alias}, address => $addr, account_id => $id, enabled => 0 }; $how = 'added' }
        @{ $self->{aliases}{$addr} }{qw(blocked_at blocked_via blocked_link)} = ('2026-12-10 09:30:00+00', $o{via} // 'block_link', undef);
        $self->_audit($id, 'alias.blocked', { address => $addr, via => $o{via} // 'block_link', how => $how }); return $how;
    }
    sub unblock_alias ($self, $id, $address, %o) { my $a = $self->{aliases}{ lc $address }; return 0 unless $a && $a->{account_id} == $id && !($a->{enabled} // 1); $a->{enabled} = 1; delete @$a{qw(blocked_at blocked_via blocked_link)}; $self->_audit($id, 'alias.unblocked', { address => lc $address, via => $o{via} // 'page' }); 1 }
    sub set_status ($self, $id, $status) { my $a = $self->{accounts}{$id} or die "no such account\n"; die "boom\n" if $a->{email} eq 'boom@example.com'; $a->{status} = $status;
                                           if ($status ne 'active') { delete $self->{sessions}{$_} for grep { $self->{sessions}{$_}{account_id} == $id } keys %{ $self->{sessions} }; delete $self->{hashes}{$id} if $status eq 'deleted' }
                                           my %stamp = (disabled => 'disabled_at', archived => 'archived_at', deleted => 'deleted_at'); if ($status eq 'active') { delete @$a{qw(disabled_at archived_at deleted_at)} } else { $a->{ $stamp{$status} } = '2026-12-23 09:15:00+00' }
                                           push @{ $self->{audit} }, "account.$status:$id"; $self->_audit($id, "account.$status", {}); 1 }
    sub delete_other_sessions ($self, $id, $keep) { my @gone = grep { $self->{sessions}{$_}{account_id} == $id && $_ ne ($keep // '') } keys %{ $self->{sessions} }; delete $self->{sessions}{$_} for @gone; return scalar @gone }
    sub purge ($self, $id) { die "fk\n" if ($self->{accounts}{$id}{email} // '') eq 'stuck@example.com'; push @{ $self->{audit} }, "account.purged:$id"; $self->_audit($id, 'account.purged', {}); delete $self->{aliases}{$_} for grep { $self->{aliases}{$_}{account_id} == $id } keys %{ $self->{aliases} }; return delete $self->{accounts}{$id} ? 1 : 0 }
    sub create ($self, %a) { die "duplicate key value violates unique constraint\n" if $self->find($a{email}); my $id = 1 + (sort { $b <=> $a } keys %{ $self->{accounts} })[0];
                             $self->{accounts}{$id} = { account_id => $id, email => $a{email}, display_name => $a{display_name}, status => 'active', roles => join(',', sort @{ $a{roles} // [] }), created_at => '2026-12-07 00:00:00+00' };
                             $self->{hashes}{$id} = $a{secret_hash} if defined $a{secret_hash}; $self->_audit($id, 'account.created', { email => $a{email}, roles => $a{roles} // [] }); return $id }
    sub password_hash ($self, $id) { return $self->{hashes}{$id} }
    sub set_password ($self, $id, $hash) { $self->{hashes}{$id} = $hash; $self->_audit($id, 'password.set', {}); 1 }
    sub set_display_name ($self, $id, $name) { $self->{accounts}{$id}{display_name} = (defined $name && length $name) ? $name : undef; $self->_audit($id, 'account.renamed', { display_name => $name }); 1 }
    sub set_recovery_email ($self, $id, $email) { $self->{accounts}{$id}{recovery_email} = $email; $self->_audit($id, 'account.recovery', {}); 1 }
    sub grant ($self, $id, $role) { my %r = map { $_ => 1 } split /,/, $self->{accounts}{$id}{roles}; $r{$role} = 1; $self->{accounts}{$id}{roles} = join(',', sort keys %r); $self->_audit($id, 'role.granted', { role => $role }); 1 }
    sub revoke ($self, $id, $role) { $self->{accounts}{$id}{roles} = join(',', sort grep { $_ ne $role } split /,/, $self->{accounts}{$id}{roles}); $self->_audit($id, 'role.revoked', { role => $role }); 1 }
    sub create_token ($self, $id, $kind, $hours) { my $raw = "tok$kind" . ++$self->{ntok} . ('x' x 30); $self->{tokens}{$raw} = { account_id => $id, kind => $kind, hours => $hours }; $self->_audit($id, "token.$kind", { hours => $hours }); return $raw }
    sub mail_failed ($self, $id, $what, $error) { $self->_audit($id, 'mail.failed', { what => $what, error => "$error" =~ s/\s+$//r }); 1 }
    sub create_session ($self, %s) { $self->{sessions}{ $s{session_id} } = { %s, expires_at => '2027-01-01 00:00:00+00', created_at => '2026-12-20 10:00:00+00', last_seen_at => '2026-12-24 10:00:00+00' }; 1 }
    sub sessions_of ($self, $id) { return map { { %$_ } } grep { $_->{account_id} == $id } values %{ $self->{sessions} } }
    sub count_sessions ($self) { return scalar keys %{ $self->{sessions} } }
    sub counts ($self) { my %n = (active => 0, disabled => 0, archived => 0, deleted => 0); $n{ $_->{status} }++ for values %{ $self->{accounts} }; return \%n }
    sub list ($self, %o) { return [ map { { %$_ } } sort { $a->{email} cmp $b->{email} } grep { defined $o{status} ? $_->{status} eq $o{status} : $o{all} ? 1 : $_->{status} =~ /^(active|disabled)$/ } values %{ $self->{accounts} } ] }
    sub search ($self, $q, %o) { my $t = lc $q; return [] unless length $t; my $lim = $o{limit} // 10;
                                 my @hit = sort { (CORE::index(lc $b->{email}, $t) == 0) <=> (CORE::index(lc $a->{email}, $t) == 0) || $a->{email} cmp $b->{email} }
                                            grep { ($o{all} || $_->{status} ne 'deleted') && (CORE::index(lc $_->{email}, $t) >= 0 || CORE::index(lc($_->{display_name} // ''), $t) >= 0) } values %{ $self->{accounts} };
                                 splice @hit, $lim if @hit > $lim; return [ map { { %$_ } } @hit ] }
    sub _audit ($self, $id, $event, $d = {}) { my $k = ++$self->{nev}; push @{ $self->{events} }, { audit_id => $k, at => sprintf('2026-12-23 %02d:%02d:00+00', int($k / 60) % 24, $k % 60), event => $event, account_id => $id, details => JSON::PP->new->canonical->encode($d), email => (defined $id && $self->{accounts}{$id} ? $self->{accounts}{$id}{email} : undef) } }
    sub audit_rows ($self, %o) { my @r = reverse @{ $self->{events} };
                                 @r = grep { (defined $_->{email} && lc $_->{email} eq lc $o{email}) || (JSON::PP->new->decode($_->{details})->{email} // '') eq lc $o{email} } @r if defined $o{email};
                                 splice @r, $o{limit} if defined $o{limit} && @r > $o{limit}; return map { { %$_ } } @r }
    # the API's resolver (Hearth::Identity::Store::api_token_resolve, another agent's): a table of raw tokens here
    sub api_token_resolve ($self, $raw) { my $t = $self->{api_tokens}{ $raw // '' } or return undef; my $a = $self->{accounts}{ $t->{account_id} } or return undef; return undef unless $a->{status} eq 'active';
                                          return { account_id => $a->{account_id}, email => $a->{email}, display_name => $a->{display_name}, roles => [ grep { length } split /,/, $a->{roles} ], status => $a->{status}, %$t } }
    sub dbh { undef }
}
{
    package FakeBlockLinks;    # Hearth::Mail::BlockLink::Store: the addresses the links saw, the footer opt-out
    sub new ($class, %o) { return bless { seen => {}, optout => {}, tables => 1, %o }, $class }
    sub table_ok ($self) { $self->{tables} } sub optout_table_ok ($self) { $self->{tables} }
    sub seen ($self, $id, $limit = 200) { return map { { %$_ } } @{ $self->{seen}{$id} // [] } }
    sub opted_out ($self, $id) { return $self->{optout}{$id} ? 1 : 0 }
    sub set_optout ($self, $id, $out) { if ($out) { $self->{optout}{$id} = 1 } else { delete $self->{optout}{$id} } 1 }
}
{
    package FakeRequests;     # Hearth::Fleet::Requests as the pages use it
    sub new ($class, %o) { return bless { rows => [], facts => [], next => 0, %o }, $class }
    sub table_ok ($self) { 1 }
    sub add ($self, %o) { die "a request kind looks like feature.verb\n" unless ($o{kind} // '') =~ /^\w+\.[\w-]+$/; die "args must be a hash\n" unless ref $o{args} eq 'HASH'; die "asked_by is required\n" unless length($o{asked_by} // '');
                          die "the queue is full\n" if $self->{full};
                          my $id = ++$self->{next}; push @{ $self->{rows} }, { request_id => $id, kind => $o{kind}, args => { %{ $o{args} } }, target => $o{target}, asked_by => $o{asked_by}, asked_at => time - 100 + $id, state => 'queued', node => undef, started_at => undef, ended_at => undef, result => undef }; return $id }
    sub list ($self, %o) { my @r = reverse @{ $self->{rows} }; @r = grep { $_->{state} eq $o{state} } @r if defined $o{state}; @r = grep { $_->{kind} eq $o{kind} } @r if defined $o{kind}; splice @r, $o{limit} if defined $o{limit} && @r > $o{limit}; return map { { %$_, args => { %{ $_->{args} } } } } @r }
    sub get ($self, $id) { my ($r) = grep { $_->{request_id} == $id } @{ $self->{rows} }; return $r ? { %$r } : undef }
    sub cancel ($self, $id) { my ($r) = grep { $_->{request_id} == $id && $_->{state} eq 'queued' } @{ $self->{rows} } or return 0; $r->{state} = 'cancelled'; $r->{ended_at} = time; 1 }
    sub in_flight ($self) { return scalar grep { $_->{state} =~ /^(queued|running)$/ } @{ $self->{rows} } }
    sub facts ($self, %o) { return map { { %$_ } } sort { $a->{node} cmp $b->{node} || $a->{feature} cmp $b->{feature} } grep { !defined $o{feature} || $_->{feature} eq $o{feature} } @{ $self->{facts} } }
    sub set_facts ($self, %o) { @{ $self->{facts} } = grep { !($_->{feature} eq $o{feature} && $_->{node} eq $o{node}) } @{ $self->{facts} }; push @{ $self->{facts} }, { feature => $o{feature}, node => $o{node}, facts => $o{facts}, at => $o{at} // time - 30 }; 1 }
}
{
    package FakeQuotas;       # Hearth::Quotas with its SQL replaced: feature => { default_mb, quotas => { id => mb }, usages => { id => { bytes, items, age } } }
    our @ISA = ('Hearth::Quotas');
    sub new ($class, %f) { bless { f => \%f }, $class }
    sub dbh { undef }
    sub table_ok ($self, $f) { return $self->{f}{$f} ? 1 : 0 }
    sub default_mb ($self, $f) { return $self->{f}{$f}{default_mb} }
    sub quota_for ($self, $f, $id) { return $self->{f}{$f}{quotas}{$id} }
    sub usage_for ($self, $f, $id) { my $u = $self->{f}{$f}{usages}{$id} or return undef; return { %$u } }
    sub set_quota ($self, $f, $id, $mb) { die "boom\n" if $self->{f}{$f}{broken}; $self->{f}{$f}{quotas}{$id} = $mb; 1 }
    sub clear_quota ($self, $f, $id) { return exists $self->{f}{$f}{quotas}{$id} ? do { delete $self->{f}{$f}{quotas}{$id}; 1 } : 0 }
}
require Hearth::Quotas;

# ================================================================================================================
# Hearth::Identity::Account
# ================================================================================================================
my $store = FakeStore->new;
my $domains = ['example.com', 'other.example'];
is Hearth::Identity::Account::own_domain('ann@example.com', $domains), 'ann.example.com', 'the own domain of an address under a mail domain';
is Hearth::Identity::Account::own_domain('Ann@Example.COM', $domains), 'ann.example.com', 'case folded';
is Hearth::Identity::Account::own_domain('ann@elsewhere.test', $domains), undef, 'none for an address under another domain';
is Hearth::Identity::Account::own_domain(undef, $domains), undef, 'none for nothing';

my $bl = FakeBlockLinks->new;
is_deeply [ Hearth::Identity::Account::masked_addresses($store, 1, own_domain => 'ann.example.com', blocklinks => $bl) ], [], 'no rows, nothing seen: nothing';
$store->add_alias(1, 'sales@example.com'); $store->add_alias(1, '@other.example'); $store->add_alias(1, 'fwd@example.com', 'ann@example.com'); $store->add_alias(2, 'bobs@example.com');
$bl->{seen}{1} = [ { address => 'shop@ann.example.com', kind => 'domain', last_seen => '2026-12-20 10:00:00+00', messages => 3 }, { address => 'sales@example.com', kind => 'alias', last_seen => '2026-12-19 10:00:00+00', messages => 1 },
                   { address => 'gone@example.com', kind => 'alias', last_seen => '2026-12-18 10:00:00+00', messages => 1 }, { address => 'x@other.example', kind => 'catchall', last_seen => '2026-12-17 10:00:00+00', messages => 2 } ];
$store->block_alias(1, 'deals@ann.example.com', via => 'page', domains => $domains);
my @m = Hearth::Identity::Account::masked_addresses($store, 1, own_domain => 'ann.example.com', blocklinks => $bl);
is_deeply [ map { "$_->{address} $_->{state} $_->{kind}" } @m ],
          ['deals@ann.example.com blocked domain', 'shop@ann.example.com delivering domain', 'sales@example.com delivering alias', 'x@other.example delivering catchall', '@other.example delivering catchall', 'fwd@example.com delivering forward'],
          'blocked first, then by when mail last came, then by name; an alias the links saw that is a row no more is dropped' or diag explain \@m;
is $m[2]{messages}, 1, 'a row the links saw carries the count'; is $m[2]{row}, 1, 'and says it is a row'; ok !$m[1]{row}, 'an address at the own domain is no row';
is $m[0]{blocked_via}, 'page', 'where the block came from'; is $m[5]{forward_to}, 'ann@example.com', 'a forward says where to';
is_deeply [ map { $_->{address} } Hearth::Identity::Account::blocked_rows(@m) ], ['deals@ann.example.com'], 'the blocked ones';
is_deeply [ map { $_->{address} } Hearth::Identity::Account::masked_addresses($store, 1, own_domain => 'ann.example.com', blocklinks => undef) ], ['deals@ann.example.com', '@other.example', 'fwd@example.com', 'sales@example.com'], 'without the links: the rows alone';
$bl->{tables} = 0;
is scalar(() = Hearth::Identity::Account::masked_addresses($store, 1, own_domain => 'ann.example.com', blocklinks => $bl)), 4, 'a links store without its table: the rows alone';
$bl->{tables} = 1;
my @d = Hearth::Identity::Account::domains_of($store, 1, 'ann.example.com');
is_deeply [ map { [ $_->{domain}, $_->{own} // 0, $_->{paused} // 0 ] } @d ], [ ['ann.example.com', 1, 0], ['other.example', 0, 0] ], 'the own domain and the catch-all';
$store->{aliases}{'@other.example'}{enabled} = 0;
is +(Hearth::Identity::Account::domains_of($store, 1, 'ann.example.com'))[1]{paused}, 1, 'a paused catch-all says so';
is_deeply [ Hearth::Identity::Account::domains_of($store, 2, undef) ], [], 'no own domain, no catch-all: nothing';
# the footer switch
is Hearth::Identity::Account::footer_link($bl, 1), 1, 'on by default';
is Hearth::Identity::Account::set_footer_link($store, $bl, 1, 0), 0, 'off'; is Hearth::Identity::Account::footer_link($bl, 1), 0; is $store->{events}[-1]{event}, 'blocklink.off', 'audited';
is Hearth::Identity::Account::set_footer_link($store, $bl, 1, 1), 1, 'on again'; is Hearth::Identity::Account::footer_link($bl, 1), 1; is $store->{events}[-1]{event}, 'blocklink.on';
is Hearth::Identity::Account::footer_link(undef, 1), undef, 'no links store: unknown'; $bl->{tables} = 0; is Hearth::Identity::Account::footer_link($bl, 1), undef, 'no opt-out table: unknown';
ok !eval { Hearth::Identity::Account::set_footer_link($store, $bl, 1, 0); 1 }; is $@, "The block link is not set up in this suite.\n", 'and the switch says so'; $bl->{tables} = 1;

# ================================================================================================================
# Hearth::Identity::Admin
# ================================================================================================================
is Hearth::Identity::Admin::status_word('disabled'), 'suspended'; is Hearth::Identity::Admin::status_word('active'), 'active'; is Hearth::Identity::Admin::status_word(undef), '';
is Hearth::Identity::Admin::when_text('2026-12-23 10:40:12+00'), '2026-12-23 10:40'; like Hearth::Identity::Admin::when_text(time), qr/^\d{4}-\d\d-\d\d \d\d:\d\d$/; is Hearth::Identity::Admin::when_text(undef), '';
is Hearth::Identity::Admin::ago_text(time - 40), '40 s ago'; is Hearth::Identity::Admin::ago_text('2026-12-23 10:40:12+00'), '2026-12-23 10:40';
is Hearth::Identity::Admin::days_text(5), 'in 5 days'; is Hearth::Identity::Admin::days_text(1), 'in 1 day'; is Hearth::Identity::Admin::days_text(0), 'expires today'; is Hearth::Identity::Admin::days_text(-1), 'expired 1 day ago'; is Hearth::Identity::Admin::days_text(undef), 'unknown';
ok Hearth::Identity::Admin::vnum('0.89.0') gt Hearth::Identity::Admin::vnum('0.88.5'), 'versions sort by number';
is Hearth::Identity::Admin::request_words('certificates.renew', { bundle => 'suite', force => $T }), 'renew the certificate bundle suite (forced)';
is Hearth::Identity::Admin::request_words('certificates.renew', {}), 'renew every certificate bundle that is due';
is Hearth::Identity::Admin::request_words('backup.run', {}, 'node-a'), 'back up node-a now'; is Hearth::Identity::Admin::request_words('fleet.upgrade', {}), 'upgrade the fleet';
is Hearth::Identity::Admin::request_words('mail.purge-account', { email => 'x@example.com' }), 'remove the mailbox of x@example.com'; is Hearth::Identity::Admin::request_words('odd.thing', {}), 'odd.thing';
is Hearth::Identity::Admin::args_text({ bundle => 'suite', secret => 'no', force => $T }), 'bundle suite, force true', 'the args summarized, nothing secret-looking';
is_deeply [ Hearth::Identity::Admin::button_kinds() ], [qw(backup.run certificates.renew fleet.upgrade)], 'the kinds a button queues';
ok Hearth::Identity::Admin::kinds()->{'mail.purge-account'}, 'the purge kinds are known'; ok !Hearth::Identity::Admin::kinds()->{'mail.purge-account'}{button}, 'but no button queues them';
is Hearth::Identity::Admin::event_words('alias.blocked', { address => 'a@b.example', via => 'page' }), 'address blocked a@b.example via page';
is Hearth::Identity::Admin::event_words('role.granted', { role => 'admin' }), 'role granted: admin'; is Hearth::Identity::Admin::event_words('account.created', { roles => ['user'] }), 'account created (user)';
is Hearth::Identity::Admin::event_words('mail.failed', { what => 'reset', error => 'no relay' }), 'a mail could not be sent (reset): no relay'; is Hearth::Identity::Admin::event_words('weird.event', {}), 'weird.event';
is Hearth::Identity::Admin::event_words('password.set', { via => 'api', token => 'laptop' }), 'password set through the API (token laptop)', 'an API write says so';
my $row = Hearth::Identity::Admin::audit_row({ audit_id => 1, at => 'x', event => 'login.failed', account_id => undef, details => '{"email":"who@example.com","client":"203.0.113.9"}', email => undef });
is $row->{who}, 'who@example.com', 'who: the address the event names'; is $row->{words}, 'sign-in failed'; is $row->{client}, '203.0.113.9'; is $row->{detail}{client}, '203.0.113.9', 'the details decoded';
is Hearth::Identity::Admin::audit_row({ details => 'not json' })->{who}, '', 'bad details: nothing breaks';
# the target of an admin action
is Hearth::Identity::Admin::target($store, 'Bob@Example.com')->{account_id}, 2, 'an account, any case'; is Hearth::Identity::Admin::target($store, 'nobody@example.com'), undef; is Hearth::Identity::Admin::target($store, 'garbage'), undef;
$store->{accounts}{9} = { account_id => 9, email => 'gone@example.com', status => 'deleted', roles => '' }; is Hearth::Identity::Admin::target($store, 'gone@example.com'), undef, 'never a deprovisioned one'; delete $store->{accounts}{9};
# the requests a button queues
my ($args, $target) = Hearth::Identity::Admin::request_args('certificates.renew', sub ($f) { { bundle => 'suite', force => 1, evil => 'x' }->{$f} });
is_deeply $args, { bundle => 'suite', force => $T }, 'the allowed fields, force a boolean'; ok !defined $target;
($args, $target) = Hearth::Identity::Admin::request_args('certificates.renew', sub ($f) { { force => $F }->{$f} }); is_deeply $args, { force => $F }, 'a JSON false stays false';
($args, $target) = Hearth::Identity::Admin::request_args('backup.run', sub ($f) { { target => 'node-a' }->{$f} }); is_deeply $args, {}; is $target, 'node-a', 'the node named';
($args, $target) = Hearth::Identity::Admin::request_args('fleet.upgrade', sub ($f) { undef }); is_deeply $args, {};
ok !eval { Hearth::Identity::Admin::request_args('mail.purge-account', sub ($f) { undef }); 1 }; is $@, "Unknown request kind 'mail.purge-account'.\n", 'a kind no button queues';
ok !eval { Hearth::Identity::Admin::request_args('reboot.everything', sub ($f) { undef }); 1 }; like $@, qr/^Unknown request kind 'reboot\.everything'\./;
ok !eval { Hearth::Identity::Admin::request_args('backup.run', sub ($f) { undef }); 1 }; is $@, "Which node? The form named none.\n";
ok !eval { Hearth::Identity::Admin::request_args('certificates.renew', sub ($f) { { bundle => 'no spaces here' }->{$f} }); 1 }; is $@, "'no spaces here' is not a bundle.\n";
# the limits of one account
my $q = FakeQuotas->new(mail => { default_mb => 1048576, quotas => { 2 => 2048 }, usages => { 1 => { bytes => 3145728, items => 12, age => 60 }, 2 => { bytes => 3 * 1048576 * 1024, items => 5, age => 10 } } });
is_deeply Hearth::Identity::Admin::account_limits(undef, 1), {}, 'no quotas store: nothing';
my $lim = Hearth::Identity::Admin::account_limits($q, 1);
is_deeply [ sort keys %$lim ], ['mail'], 'the features whose tables are there';
is_deeply $lim->{mail}, { quota_mb => undef, default_mb => 1048576, limit_mb => 1048576, bytes => 3145728, items => 12, counted_ago => 60, over => 0 }, 'ann: the default holds' or diag explain $lim;
is_deeply Hearth::Identity::Admin::account_limits($q, 2)->{mail}, { quota_mb => 2048, default_mb => 1048576, limit_mb => 2048, bytes => 3221225472, items => 5, counted_ago => 10, over => 1 }, 'bob: his own limit, and over it';
is_deeply Hearth::Identity::Admin::account_limits($q, 3)->{mail}, { quota_mb => undef, default_mb => 1048576, limit_mb => 1048576, bytes => undef, items => undef, counted_ago => undef, over => 0 }, 'never counted';
is_deeply Hearth::Identity::Admin::set_limit($q, 'mail', 1, ' 5G '), { mb => 5120 }, 'a size set'; is $q->{f}{mail}{quotas}{1}, 5120;
is_deeply Hearth::Identity::Admin::set_limit($q, 'mail', 1, 'unlimited'), { mb => 0 }, 'unlimited is 0'; is_deeply Hearth::Identity::Admin::set_limit($q, 'mail', 1, '0'), { mb => 0 };
is_deeply Hearth::Identity::Admin::set_limit($q, 'mail', 1, 'Default'), { default => 1, default_mb => 1048576 }, 'back to the default'; ok !exists $q->{f}{mail}{quotas}{1};
ok !eval { Hearth::Identity::Admin::set_limit($q, 'mail', 1, 'lots'); 1 }; is $@, "A limit looks like 500M, 2G or 1T (0 for unlimited, default for the suite's); 'lots' is not one.\n";
ok !eval { Hearth::Identity::Admin::set_limit($q, 'notes', 1, '1G'); 1 }; is $@, "feature must be mail or drive.\n";
ok !eval { Hearth::Identity::Admin::set_limit($q, 'drive', 1, '1G'); 1 }; is $@, "The drive feature's tables are not in this suite's database: nothing to set.\n";
ok !eval { Hearth::Identity::Admin::set_limit(undef, 'mail', 1, '1G'); 1 }; like $@, qr/tables are not in this suite's database/, 'no store at all: the same words';
$q->{f}{mail}{broken} = 1; ok !eval { Hearth::Identity::Admin::set_limit($q, 'mail', 1, '1G'); 1 }; is $@, "Could not set the limit: boom\n"; delete $q->{f}{mail}{broken};
# the store features
is_deeply [ Hearth::Identity::Admin::store_features({ features => [qw(login drive mail)] }, $q) ], [qw(mail drive)], 'the overview says which';
is_deeply [ Hearth::Identity::Admin::store_features(undef, $q) ], ['mail'], 'no overview: the quota tables'; is_deeply [ Hearth::Identity::Admin::store_features(undef, undef) ], [qw(mail drive calendar)], 'neither: all three';
# the delete walk
my $rq = FakeRequests->new;
my $bob = $store->find('bob@example.com'); $store->create_session(session_id => 'b' x 48, account_id => 2, client => 'x');
my $r = Hearth::Identity::Admin::delete_account(store => $store, requests => $rq, account => $bob, features => [qw(mail drive)], asked_by => 'ann@example.com');
is_deeply $r, { queued => [qw(mail drive)], failed => [], purge_error => undef }, 'two purges queued, the row purged' or diag explain $r;
ok !$store->{accounts}{2}, 'the account row is gone'; ok !$store->{sessions}{'b' x 48}, 'his session too'; ok !$store->{aliases}{'bobs@example.com'}, 'his alias rows went with the purge';
is_deeply [ map { [ $_->{kind}, $_->{args}{email}, $_->{args}{account_id}, $_->{asked_by} ] } reverse $rq->list ], [ ['mail.purge-account', 'bob@example.com', 2, 'ann@example.com'], ['drive.purge-account', 'bob@example.com', 2, 'ann@example.com'] ], 'the requests';
is $store->{audit}[-1], 'account.purged:2'; is $store->{audit}[-2], 'account.deleted:2', 'deleted, then purged';
is Hearth::Identity::Admin::delete_words($bob, $r, [qw(mail drive)], 1), 'bob@example.com is deleted: the account, its addresses, roles and sessions are gone now. The mailbox and drive folder are removed by the nodes within a minute: see Requests.';
is Hearth::Identity::Admin::delete_words($bob, { queued => ['calendar'], failed => [] }, ['calendar'], 1), 'bob@example.com is deleted: the account, its addresses, roles and sessions are gone now. The calendars and contacts are removed by the nodes within a minute: see Requests.';
is Hearth::Identity::Admin::delete_words($bob, { queued => [], failed => [] }, [qw(mail drive calendar)], 0), 'bob@example.com is deleted: the account, its addresses, roles and sessions are gone now. The mailbox, drive folder and calendars and contacts stay on the nodes (the request queue is not set up on this suite yet): run sudo hearth account deprovision bob@example.com --purge there.';
is Hearth::Identity::Admin::delete_words($bob, { queued => ['mail'], failed => ['drive (the queue is full)'] }, [qw(mail drive)], 1), 'bob@example.com is deleted: the account, its addresses, roles and sessions are gone now. The mailbox is removed by the nodes within a minute: see Requests. Could not queue the removal of: drive (the queue is full).';
my $cid = $store->create(email => 'carl@example.com', roles => ['user']);
$r = Hearth::Identity::Admin::delete_account(store => $store, requests => undef, account => $store->find('carl@example.com'), features => [qw(mail)], asked_by => 'ann@example.com');
is_deeply $r, { queued => [], failed => [], purge_error => undef }, 'no requests store: nothing queued'; ok !$store->{accounts}{$cid};
$rq->{full} = 1; my $did = $store->create(email => 'dee@example.com', roles => ['user']);
$r = Hearth::Identity::Admin::delete_account(store => $store, requests => $rq, account => $store->find('dee@example.com'), features => [qw(mail)], asked_by => 'ann@example.com');
is_deeply $r->{failed}, ['mail (the queue is full)'], 'a queue that refuses: said, the account still purged'; ok !$store->{accounts}{$did}; $rq->{full} = 0;
$store->create(email => 'boom@example.com', roles => ['user']);
ok !eval { Hearth::Identity::Admin::delete_account(store => $store, requests => $rq, account => $store->find('boom@example.com'), features => [], asked_by => 'ann@example.com'); 1 };
is $@, "Could not delete boom\@example.com: boom\n", 'a status that cannot be set: dies, nothing happened'; ok $store->find('boom@example.com'), 'still there';
$store->create(email => 'stuck@example.com', roles => ['user']);
$r = Hearth::Identity::Admin::delete_account(store => $store, requests => $rq, account => $store->find('stuck@example.com'), features => [], asked_by => 'ann@example.com');
is $r->{purge_error}, 'fk', 'a purge that fails: said'; is $store->find('stuck@example.com')->{status}, 'deleted', 'deleted and locked out all the same';
# the Features reads: an overview and facts, as t/09 feeds the pages
require Hearth::Fleet::Overview;
my $u = sub ($u, $st = 'active') { { unit => $u, status => $st, tied => $T } };
my $feat = sub (@n) { [ map { { name => $_, enabled => $T, problem => $F, units => [ $u->("$_.service") ], warnings => [] } } @n ] };
my $ov = Hearth::Fleet::Overview::build(now => time - 20, features => [qw(certificates backup mail fleet drive login)], from => { hostname => 'node-a', address => '198.51.100.1' }, answers => [
    { node => '198.51.100.1', pin => { name => 'node-a.example.com', hearthd => '0.88.5', last_contact => time - 20 }, status => { hearth => '0.88.5', hostname => 'node-a', ok => $T, warnings => [], features => $feat->(qw(certificates backup mail fleet drive login)) }, doctor => { healthy => $T, problems => [] } },
    { node => '198.51.100.2', pin => { name => 'node-b.example.com', hearthd => '0.89.0', last_contact => time - 20 }, status => { hearth => '0.89.0', hostname => 'node-b', ok => $F, warnings => [ 'mail: dovecot.service is not running' ], features => [ @{ $feat->(qw(certificates fleet login)) }, { name => 'mail', enabled => $T, problem => $T, units => [ $u->('dovecot.service', 'inactive') ], warnings => [ 'mail: dovecot.service is not running' ] } ] }, doctor => { healthy => $F, problems => [ 'mail: dovecot.service inactive' ] } },
]);
$rq->set_facts(feature => 'certificates', node => 'node-a', facts => { certificates => [ { names => ['login.example.com'], issuer => 'Hearth CA', days_left => 40, bundle => 'suite' } ], bundles => [ { name => 'suite', domains => ['example.com'], days_left => 40, ordered_by => 'node-a', ordered_at => time - 50 * 86400 } ] });
$rq->set_facts(feature => 'certificates', node => 'node-b', facts => { certificates => [ { names => ['mail.example.com'], issuer => 'Hearth CA', days_left => 5, bundle => undef } ], bundles => [ { name => 'suite', domains => ['example.com'], days_left => 40, ordered_by => 'node-a', ordered_at => time - 50 * 86400 - 10 } ] });
$rq->set_facts(feature => 'backup', node => 'node-a', facts => { repository => 'ssh://backups/./node-a', last => { at => time - 3600, archive => 'node-a-2026-12-23', ok => $T, bytes => 5 * 1048576 }, archives => 12, next => time + 80000 });
$rq->set_facts(feature => 'backup', node => 'node-b', facts => { repository => 'ssh://backups/./node-b', last => undef, archives => 0 });
$rq->set_facts(feature => 'mail', node => 'node-a', facts => { queue => 2, mailboxes => 40, usage_counted_at => time - 300, storage => 'shared', vip_holder => $T, dkim => [ { selector => 'h2026a', domain => 'example.com', state => 'signing', signing => $T, key => $T } ] });
$rq->set_facts(feature => 'node', node => 'node-a', facts => { hearthd => '0.88.5', candidate => '0.89.0', hostname => 'node-a', uptime => 400000 });
$rq->set_facts(feature => 'node', node => 'node-b', facts => { hearthd => '0.89.0', candidate => '0.89.0', hostname => 'node-b', uptime => 4000 });
$rq->set_facts(feature => 'fleet', node => 'node-a', facts => { hearthd => '0.88.5', candidate => '0.89.0', master => $T, nodes => 2 });
my @facts = $rq->facts;
my @cards = Hearth::Identity::Admin::feature_cards($ov, \@facts);
is_deeply [ map { $_->{name} } @cards ], [qw(certificates backup mail fleet drive login)], 'one card per feature, overview order';
my %card = map { $_->{name} => $_ } @cards;
is_deeply [ @{ $card{mail} }{qw(nodes ok problem down)} ], [2, 1, 0, 1], 'the mail cells counted (a unit not running is down)'; is $card{mail}{first_problem}, 'node-b: dovecot.service inactive; dovecot.service is not running', q{the first problem: the doctor's words and the status's};
is $card{certificates}{headline}, 'soonest expiry: mail.example.com in 5 days'; is $card{backup}{headline}, 'oldest last archive: node-b, never'; is $card{mail}{headline}, 'queue: 2 messages, 40 mailboxes';
is $card{fleet}{headline}, '2 versions of hearthd: 0.89.0 on 1, 0.88.5 on 1; 0.89.0 is in the repository'; is $card{drive}{headline}, undef, 'no headline for a feature without facts'; is $card{certificates}{href}, '/admin/features/certificates';
is scalar(() = Hearth::Identity::Admin::feature_cards(undef, \@facts)), 4, 'no overview: the features the facts know (node is hearthd itself, not a feature)';
my $cert = Hearth::Identity::Admin::certificates(\@facts);
is scalar @{ $cert->{bundles} }, 1, 'one row per bundle though two nodes report it'; is $cert->{bundles}[0]{node}, 'node-a', 'the latest order wins'; is scalar @{ $cert->{nodes} }, 2; is $cert->{nodes}[1]{certificates}[0]{days_left}, 5;
my @b = Hearth::Identity::Admin::backups(\@facts); is scalar @b, 2; is $b[0]{archives}, 12; is $b[0]{node}, 'node-a';
my @ml = Hearth::Identity::Admin::mail(\@facts); is scalar @ml, 1; is $ml[0]{queue}, 2; is $ml[0]{dkim}[0]{selector}, 'h2026a';
my $up = Hearth::Identity::Admin::upgrades($ov, \@facts);
is $up->{candidate}, '0.89.0'; is_deeply [ map { $_->{node} } @{ $up->{behind} } ], ['node-a'], 'the node behind'; is_deeply $up->{masters}, ['node-a']; is scalar @{ $up->{nodes} }, 2; is $up->{nodes}[0]{address}, '198.51.100.1', 'the address from the overview';
$rq->set_facts(feature => 'node', node => 'node-a', facts => { hearthd => '0.89.0', candidate => '0.89.0', hostname => 'node-a', uptime => 400000 });
is_deeply Hearth::Identity::Admin::upgrades($ov, [ $rq->facts ])->{behind}, [], 'everyone on the candidate';

done_testing;
