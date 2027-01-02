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
    sub find_by_id ($self, $id) { my $a = $self->{accounts}{$id} or return undef; return { %$a } }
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
    sub set_display_name ($self, $id, $name) { $self->{accounts}{$id}{display_name} = (defined $name && length $name) ? $name : undef; 1 }
    sub set_recovery_email ($self, $id, $email) { $self->{accounts}{$id}{recovery_email} = $email; $self->_audit($id, defined $email ? 'recovery.set' : 'recovery.cleared', { (defined $email ? (address => $email) : ()) }); 1 }
    # grant: the admin role marks the account as needing a second factor (identity 014) unless admin_second_factor => 0, as the store does
    sub grant ($self, $id, $role, %o) { my %r = map { $_ => 1 } split /,/, $self->{accounts}{$id}{roles}; $r{$role} = 1; $self->{accounts}{$id}{roles} = join(',', sort keys %r); $self->_audit($id, 'role.granted', { role => $role, %o }); push @{ $self->{grants} }, [ $id, $role, { %o } ];
                                          if ($role eq 'admin' && ($o{admin_second_factor} // 1) && !$self->{accounts}{$id}{second_factor_required}) { @{ $self->{accounts}{$id} }{qw(second_factor_required second_factor_required_epoch)} = (1, 1_800_000_000) } 1 }
    sub revoke ($self, $id, $role, %o) { $self->{accounts}{$id}{roles} = join(',', sort grep { $_ ne $role } split /,/, $self->{accounts}{$id}{roles}); $self->_audit($id, 'role.revoked', { role => $role, %o }); 1 }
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
                                 @r = grep { $_->{audit_id} < $o{before} } @r if defined $o{before};
                                 @r = grep { (defined $_->{email} && lc $_->{email} eq lc $o{email}) || (JSON::PP->new->decode($_->{details})->{email} // '') eq lc $o{email} } @r if defined $o{email};
                                 splice @r, $o{limit} if defined $o{limit} && @r > $o{limit}; return map { { %$_ } } @r }
    sub audit_count ($self, %o) { return scalar $self->audit_rows(%o, limit => undef) }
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
ok !eval { Hearth::Identity::Account::set_footer_link($store, $bl, 1, 0); 1 }; is $@, "The block link is not set up in this realm.\n", 'and the switch says so'; $bl->{tables} = 1;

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
# ---- the stamps the API speaks: ISO 8601 in UTC, whatever zone the database spoke
is Hearth::Util::iso_time('2026-12-23 10:40:12+00'), '2026-12-23T10:40:12Z'; is Hearth::Util::iso_time('2026-12-24 16:05:46-06'), '2026-12-24T22:05:46Z', 'a local stamp moved to UTC';
is Hearth::Util::iso_time('2026-12-23 10:40:12.123456+05:30'), '2026-12-23T05:10:12Z'; is Hearth::Util::iso_time(0 + 86400), '1970-01-02T00:00:00Z' if 0; like Hearth::Util::iso_time(time), qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;
is Hearth::Util::iso_time(undef), undef; is Hearth::Util::iso_time(''), undef; is Hearth::Util::iso_time('later'), 'later', 'anything else as it came';
is Hearth::Identity::Admin::event_words('limit.set', { feature => 'mail', limit => 2048, via => 'api', token => 'ops' }), 'limit set (mail: 2 GB) through the API (token ops)';
is Hearth::Identity::Admin::event_words('limit.set', { feature => 'drive', limit => 'default' }), "limit set (drive: the realm's default)";
is Hearth::Identity::Admin::event_words('request.added', { kind => 'backup.run', request_id => 8, via => 'api' }), 'request queued (backup.run #8) through the API';
is Hearth::Identity::Admin::event_words('token.created', { name => 'phone' }), 'API token made (phone)'; is Hearth::Identity::Admin::event_words('account.invited', { via => 'api' }), 'invited through the API';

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
ok !eval { Hearth::Identity::Admin::set_limit($q, 'mail', 1, 'lots'); 1 }; is $@, "A limit looks like 500M, 2G or 1T (0 for unlimited, default for the realm's); 'lots' is not one.\n";
ok !eval { Hearth::Identity::Admin::set_limit($q, 'notes', 1, '1G'); 1 }; is $@, "feature must be mail or drive.\n";
ok !eval { Hearth::Identity::Admin::set_limit($q, 'drive', 1, '1G'); 1 }; is $@, "The drive feature's tables are not in this realm's database: nothing to set.\n";
ok !eval { Hearth::Identity::Admin::set_limit(undef, 'mail', 1, '1G'); 1 }; like $@, qr/tables are not in this realm's database/, 'no store at all: the same words';
$q->{f}{mail}{broken} = 1; ok !eval { Hearth::Identity::Admin::set_limit($q, 'mail', 1, '1G'); 1 }; is $@, "Could not set the limit: boom\n"; delete $q->{f}{mail}{broken};
# the store features
is_deeply [ Hearth::Identity::Admin::store_features({ features => [qw(login drive mail)] }, $q) ], [qw(mail drive)], 'the overview says which';
is_deeply [ Hearth::Identity::Admin::store_features(undef, $q) ], ['mail'], 'no overview: the quota tables'; is_deeply [ Hearth::Identity::Admin::store_features(undef, undef) ], [qw(mail drive calendar webmail)], 'neither: all four';
is_deeply [ Hearth::Identity::Admin::store_features({ features => [qw(login webmail mail calendar)] }, $q) ], [qw(mail calendar webmail)], 'the webmail is one: its Roundcube rows';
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
is Hearth::Identity::Admin::delete_words($bob, { queued => ['webmail'], failed => [] }, ['webmail'], 1), 'bob@example.com is deleted: the account, its addresses, roles and sessions are gone now. The webmail identities are removed by the nodes within a minute: see Requests.', 'the webmail\'s Roundcube rows, in words';
is Hearth::Identity::Admin::request_words('webmail.purge-account', { email => 'x@example.com' }), 'remove the webmail identities and settings of x@example.com'; ok Hearth::Identity::Admin::kinds()->{'webmail.purge-account'}, 'a kind the page knows';
is Hearth::Identity::Admin::delete_words($bob, { queued => [], failed => [] }, [qw(mail drive calendar)], 0), 'bob@example.com is deleted: the account, its addresses, roles and sessions are gone now. The mailbox, drive folder and calendars and contacts stay on the nodes (the request queue is not set up on this realm yet): run sudo hearth account deprovision bob@example.com --purge there.';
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


# ================================================================================================================
# The API: Hearth::API::Account and Hearth::API::Admin under Test::Mojo, the token resolver mocked
# ================================================================================================================
SKIP: {
    skip 'Mojolicious is not installed (apt install libmojolicious-perl)', 1 unless eval { require Test::Mojo; 1 };
    $ENV{MOJO_REVERSE_PROXY} = 1;
    $ENV{MOJO_LOG_LEVEL} = 'fatal';
    require Hearth::API::App;
    require File::Temp;
    my $d = File::Temp::tempdir(CLEANUP => 1);
    $ENV{HEARTH_FLEET_OVERVIEW} = "$d/overview.json";
    {
        package FakeFleetStore; sub new ($class, $row = undef) { bless { row => $row }, $class } sub dbh { undef } sub row ($self) { $self->{row} }
        package FakeMailer; sub new ($class) { bless { sent => [] }, $class } sub send ($self, %m) { die "no relay\n" if $self->{broken}; push @{ $self->{sent} }, \%m; 1 }
    }
    my $t = Test::Mojo->new('Hearth::API::App');
    my $app = $t->app;
    $app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {}, mail => { domains => ['other.example'] }, login => { invite_days => 7, reset_hours => 2 } } });
    $app->docs_dir("$d/docs");
    my $S = FakeStore->new;
    $app->identity($S);
    my $BL = FakeBlockLinks->new; $app->store_for('blocklinks', 'Hearth::Mail::BlockLink::Store', $BL);
    my $Q = FakeQuotas->new(mail => { default_mb => 1048576, quotas => {}, usages => { 1 => { bytes => 3145728, items => 12, age => 60 } } }); $app->store_for('quotas', 'Hearth::Quotas', $Q);
    my $RQ = FakeRequests->new; $app->store_for('requests', 'Hearth::Fleet::Requests', $RQ);
    $app->store_for('fleet', 'Hearth::Fleet::Store', FakeFleetStore->new);
    my $M = FakeMailer->new; $app->{api_mailer} = $M;
    my %tok = (read => 'r' x 48, write => 'w' x 48, admin => 'a' x 48, bobadmin => 'b' x 48, bob => 'c' x 48);
    $S->{api_tokens} = { $tok{read}  => { account_id => 1, kind => 'personal', scope => 'read',  name => 'phone', session_id => undef, expires_at => '2027-06-01 00:00:00+00' },
                         $tok{write} => { account_id => 1, kind => 'session',  scope => 'write', name => undef,   session_id => 's1', expires_at => '2026-12-25 09:00:00+00' },
                         $tok{admin} => { account_id => 1, kind => 'admin',    scope => 'admin', name => undef,   session_id => 's1', expires_at => '2026-12-24 10:00:00+00' },   # the one-hour admin token of the step-up
                         $tok{bobadmin} => { account_id => 2, kind => 'admin', scope => 'admin', name => undef, session_id => 's2' },   # an admin token of an account without the role (the role went after the step-up)
                         $tok{bob}   => { account_id => 2, kind => 'session',  scope => 'write', name => undef,   session_id => 's2' } };
    my $H = sub ($which) { return { Authorization => "Bearer $tok{$which}" } };
    my $last_event = sub { my $e = $S->{events}[-1]; return { %$e, d => JSON::PP->new->decode($e->{details}) } };

    # ---- the index knows every ability of the two halves
    $t->get_ok('/api/v1' => $H->('admin'))->status_is(200, "the index, with an administrator's token");
    my %ids = map { $_->{id} => $_ } @{ $t->tx->res->json->{abilities} };
    ok $ids{$_}, "ability $_ in the index" for qw(account set-account activity my-addresses blocked-list block-address unblock-address block-link set-block-link
                                                   list-accounts show-account invite set-status set-password grant-role revoke-role set-limits delete-account
                                                   fleet fleet-node fleet-problems fleet-features fleet-certificates fleet-backups fleet-mail fleet-upgrades list-requests add-request cancel-request admin-activity);
    is $ids{'unblock-address'}{path}, '/api/v1/blocks/{address}', 'an address in a path takes the relaxed placeholder, shown in braces like every other'; is $ids{'show-account'}{who}, 'admin'; is $ids{'show-account'}{scope}, 'admin'; is $ids{account}{scope}, 'read'; is $ids{'block-address'}{scope}, 'write';

    # ---- the account: the guards, then the answer
    $t->get_ok('/api/v1/account')->status_is(401)->json_is('/error' => 'not signed in')->header_is('WWW-Authenticate' => 'Bearer');
    $t->get_ok('/api/v1/account' => $H->('read'))->status_is(200)->json_is('/email' => 'ann@example.com')->json_is('/account_id' => 1)->json_is('/display_name' => 'Ann')->json_is('/roles' => ['admin', 'user'])
      ->json_is('/status' => 'active')->json_is('/created_at' => '2026-12-01T09:00:00Z')->json_is('/domain' => 'ann.example.com')->json_is('/recovery_email' => undef)
      ->json_is('/limits/mail' => { limit_mb => 1048576, own_limit => Mojo::JSON->false, over => Mojo::JSON->false })->json_hasnt('/limits/drive', 'no drive tables: no drive limit')
      ->json_is('/usage/mail' => { bytes => 3145728, messages => 12, counted_ago => 60 })->json_is('/token' => { kind => 'personal', scope => 'read', name => 'phone', expires_at => '2027-06-01T00:00:00Z' })->header_is('Cache-Control' => 'no-store');
    $t->get_ok('/api/v1/account' => $H->('bob'))->status_is(200)->json_is('/domain' => 'bob.example.com')->json_is('/usage' => {}, 'never counted: no usage')->json_is('/token/kind' => 'session')
      ->json_is('/app' => { connect_url => 'https://account.example.com/app/connect?u=bob%40example.com', android_url => undef, github_url => 'https://github.com/permittivity2/hearth-android', entry_code => { default_timeout_minutes => 15, max_timeout_minutes => 40320 } }, 'the phone app\'s block: the connect link for this address, no store yet, the stock source, the Entry Code timeouts');
    {
        # with the app named and a store, and with the block switched off
        my $keep = $app->hearth; $app->hearth({ %$keep, features => { %{ $keep->{features} }, login => { %{ $keep->{features}{login} }, app => { package => 'com.example.app', android_url => 'https://play.example/app', github_url => '' } } } });
        $t->get_ok('/api/v1/account' => $H->('bob'))->status_is(200)->json_is('/app/android_url' => 'https://play.example/app')->json_is('/app/github_url' => undef, 'the links as the realm set them');
        $app->hearth({ %$keep, features => { %{ $keep->{features} }, login => { %{ $keep->{features}{login} }, app => { enabled => 0 } } } });
        $t->get_ok('/api/v1/account' => $H->('bob'))->status_is(200)->json_hasnt('/app', 'features.login.app.enabled false: no block');
        $app->hearth($keep);
    }
    $t->patch_ok('/api/v1/account' => $H->('read') => json => { display_name => 'Annie' })->status_is(403)->json_is('/error' => 'this token may only read');
    is $S->{accounts}{1}{display_name}, 'Ann', 'nothing changed';
    $t->patch_ok('/api/v1/account' => $H->('write') => json => { display_name => ' Annie ' })->status_is(200)->json_is('/display_name' => 'Annie')->json_is('/changed' => ['display_name']);
    is $last_event->()->{event}, 'account.renamed', 'audited'; is $last_event->()->{d}{via}, 'api', 'through the API';
    $t->patch_ok('/api/v1/account' => $H->('write') => json => { display_name => undef })->status_is(200)->json_is('/display_name' => undef, 'null clears');
    $t->patch_ok('/api/v1/account' => $H->('write') => json => { display_name => 'x' x 101 })->status_is(400)->json_like('/error' => qr/up to 100 characters/);
    $t->patch_ok('/api/v1/account' => $H->('write') => json => { recovery_email => 'not an address' })->status_is(400)->json_is('/error' => 'the recovery address is not an email address');
    $t->patch_ok('/api/v1/account' => $H->('write') => json => { recovery_email => 'ANN@example.com' })->status_is(400)->json_like('/error' => qr/cannot be the account's own address/);
    # no second factor: a new recovery address needs the current password (the review of 2026-12-31, S1); clearing needs nothing
    $t->patch_ok('/api/v1/account' => $H->('write') => json => { recovery_email => 'me@example.com' })->status_is(400)->json_like('/error' => qr/^changing the recovery address needs your current password \(current_password\)/, 'a token alone: 400');
    ok !defined $S->{accounts}{1}{recovery_email}, 'nothing saved';
    local $S->{hashes}{1} = Hearth::Identity::Password::hash('open sesame');
    $t->patch_ok('/api/v1/account' => $H->('write') => json => { recovery_email => ' Me@Example.com ', current_password => 'open sesame' })->status_is(200)->json_is('/recovery_email' => 'me@example.com')->json_is('/changed' => ['recovery_email']);
    is $S->{accounts}{1}{recovery_email}, 'me@example.com', 'set through the store (set_recovery_email)';
    $t->get_ok('/api/v1/account' => $H->('read'))->json_is('/recovery_email' => 'me@example.com');
    $t->patch_ok('/api/v1/account' => $H->('write') => json => { recovery_email => '' })->status_is(200)->json_is('/recovery_email' => undef, 'an empty string clears');
    $t->patch_ok('/api/v1/account' => $H->('write') => json => {})->status_is(400)->json_like('/error' => qr/nothing to change/);
    $t->patch_ok('/api/v1/account' => $H->('write') => json => [1, 2])->status_is(400)->json_is('/error' => 'the body must be a JSON object');
    $t->patch_ok('/api/v1/account' => $H->('write') => 'not json at all')->status_is(400)->json_is('/error' => 'the body must be a JSON object');
    # the activity: the rows above, in words, newest first, paged by id
    $t->get_ok('/api/v1/account/activity' => $H->('read'))->status_is(200)->json_has('/items/0/id')->json_is('/items/0/event' => 'recovery.cleared')->json_is('/items/0/who' => 'ann@example.com')->json_like('/items/0/at' => qr/^2026-12-23T\d\d:\d\d:00Z$/)
      ->json_is('/items/1/words' => 'recovery address set')->json_is('/next' => undef);
    my $total = $t->tx->res->json->{total}; ok $total >= 4, "total says how many ($total)";
    $t->get_ok('/api/v1/account/activity?limit=2' => $H->('read'))->status_is(200)->json_is('/total' => $total)->json_has('/items/1')->json_hasnt('/items/2');
    my $next = $t->tx->res->json->{next}; is $next, $t->tx->res->json->{items}[1]{id}, 'next is the last id of the page';
    $t->get_ok("/api/v1/account/activity?limit=2&before=$next" => $H->('read'))->status_is(200); ok $t->tx->res->json->{items}[0]{id} < $next, 'the older rows';
    $t->get_ok('/api/v1/account/activity' => $H->('bob'))->status_is(200)->json_is('/total' => 0, 'bob has nothing yet')->json_is('/items' => []);

    # ---- the addresses and the blocks
    $S->add_alias(1, 'sales@example.com'); $S->add_alias(1, '@other.example');
    $BL->{seen}{1} = [ { address => 'shop@ann.example.com', kind => 'domain', last_seen => '2026-12-20 10:00:00+00', messages => 3 } ];
    $t->get_ok('/api/v1/addresses' => $H->('read'))->status_is(200)->json_is('/domain' => 'ann.example.com')->json_is('/total' => 3)
      ->json_is('/items/0' => { address => 'shop@ann.example.com', kind => 'domain', blocked => Mojo::JSON->false, blocked_at => undef, blocked_via => undef, last_seen => '2026-12-20T10:00:00Z', messages => 3 })
      ->json_is('/items/1/address' => '@other.example')->json_is('/items/1/kind' => 'catchall')->json_is('/items/2/kind' => 'alias');
    $t->get_ok('/api/v1/blocks' => $H->('read'))->status_is(200)->json_is('/items' => [])->json_is('/total' => 0);
    $t->post_ok('/api/v1/blocks' => $H->('read') => json => { address => 'deals@ann.example.com' })->status_is(403)->json_is('/error' => 'this token may only read');
    $t->post_ok('/api/v1/blocks' => $H->('write') => json => { address => ' Deals@Ann.example.com ' })->status_is(201)->json_is('/address' => 'deals@ann.example.com')->json_is('/blocked' => Mojo::JSON->true)->json_is('/how' => 'added');
    is $S->{aliases}{'deals@ann.example.com'}{blocked_via}, 'api', 'the row says the API blocked it'; is $last_event->()->{event}, 'alias.blocked'; is $last_event->()->{d}{via}, 'api';
    $t->post_ok('/api/v1/blocks' => $H->('write') => json => { address => 'deals@ann.example.com' })->status_is(200)->json_is('/how' => 'already', 'blocked already: 200, nothing changes');
    $t->post_ok('/api/v1/blocks' => $H->('write') => json => { address => 'sales@example.com' })->status_is(201)->json_is('/how' => 'paused', 'an alias row is paused');
    $t->get_ok('/api/v1/blocks' => $H->('read'))->status_is(200)->json_is('/total' => 2)->json_is('/items/0/blocked' => Mojo::JSON->true)->json_is('/items/0/blocked_via' => 'api')->json_is('/items/0/blocked_at' => '2026-12-10T09:30:00Z');
    $t->get_ok('/api/v1/addresses' => $H->('read'))->json_is('/total' => 4)->json_is('/items/0/blocked' => Mojo::JSON->true, 'blocked first in the addresses list too');
    $t->post_ok('/api/v1/blocks' => $H->('write') => json => { address => 'ann@example.com' })->status_is(400)->json_is('/error' => 'ann@example.com is your own address; it cannot be blocked');
    $t->post_ok('/api/v1/blocks' => $H->('write') => json => { address => 'bob@example.com' })->status_is(404)->json_is('/error' => 'bob@example.com is not one of your addresses (yours are anything@ann.example.com)');
    $t->post_ok('/api/v1/blocks' => $H->('write') => json => { address => 'x@evil.test' })->status_is(404)->json_like('/error' => qr/not one of your addresses/);
    $t->post_ok('/api/v1/blocks' => $H->('write') => json => { address => 'garbage' })->status_is(400)->json_is('/error' => 'an address looks like shop@ann.example.com');
    $t->post_ok('/api/v1/blocks' => $H->('write') => json => {})->status_is(400)->json_like('/error' => qr/^an address looks like/);
    $t->post_ok('/api/v1/blocks' => $H->('write') => json => { address => 'anything@other.example' })->status_is(201)->json_is('/how' => 'added', 'an address the catch-all takes');
    $t->delete_ok('/api/v1/blocks/deals@ann.example.com' => $H->('read'))->status_is(403);
    $t->delete_ok('/api/v1/blocks/Deals@Ann.example.com' => $H->('write'))->status_is(200)->json_is('/address' => 'deals@ann.example.com')->json_is('/blocked' => Mojo::JSON->false);
    is $S->{aliases}{'deals@ann.example.com'}{enabled}, 1, 'resumed'; is $last_event->()->{event}, 'alias.unblocked'; is $last_event->()->{d}{via}, 'api';
    $t->delete_ok('/api/v1/blocks/deals@ann.example.com' => $H->('write'))->status_is(404)->json_is('/error' => 'deals@ann.example.com is not a blocked address of yours');
    $t->delete_ok('/api/v1/blocks/bob@example.com' => $H->('write'))->status_is(404, 'not yours: the same answer');
    $t->get_ok('/api/v1/blocks' => $H->('read'))->json_is('/total' => 2);
    # the footer switch
    $t->get_ok('/api/v1/settings/block-link' => $H->('read'))->status_is(200)->json_is('/enabled' => Mojo::JSON->true);
    $t->put_ok('/api/v1/settings/block-link' => $H->('read') => json => { enabled => Mojo::JSON->false })->status_is(403);
    $t->put_ok('/api/v1/settings/block-link' => $H->('write') => json => { enabled => Mojo::JSON->false })->status_is(200)->json_is('/enabled' => Mojo::JSON->false);
    is $BL->{optout}{1}, 1, 'the opt-out row'; is $last_event->()->{event}, 'blocklink.off'; is $last_event->()->{d}{via}, 'api'; ok !exists $last_event->()->{d}{token}, 'a session token has no name';
    $t->get_ok('/api/v1/settings/block-link' => $H->('read'))->json_is('/enabled' => Mojo::JSON->false);
    $t->put_ok('/api/v1/settings/block-link' => $H->('read') => json => { enabled => 'true' })->status_is(403);
    $S->{api_tokens}{ 'n' x 48 } = { account_id => 1, kind => 'personal', scope => 'write', name => 'ops', session_id => undef };
    $t->put_ok('/api/v1/settings/block-link' => { Authorization => 'Bearer ' . ('n' x 48) } => json => { enabled => 'true' })->status_is(200)->json_is('/enabled' => Mojo::JSON->true, 'the word true works too');
    is $last_event->()->{d}{token}, 'ops', 'a personal token is named in the audit';
    $t->put_ok('/api/v1/settings/block-link' => $H->('admin') => json => { enabled => 'true' })->status_is(200, 'the admin token writes like a write token');
    ok !exists $last_event->()->{d}{token}, 'and has no name in the audit';
    $t->put_ok('/api/v1/settings/block-link' => $H->('write') => json => {})->status_is(400)->json_is('/error' => 'enabled must be true or false');
    $BL->{tables} = 0;
    $t->get_ok('/api/v1/settings/block-link' => $H->('read'))->status_is(404)->json_is('/error' => 'the block link is not set up in this realm');
    $t->put_ok('/api/v1/settings/block-link' => $H->('write') => json => { enabled => 1 })->status_is(404)->json_is('/error' => 'the block link is not set up in this realm');
    $BL->{tables} = 1;

    # ---- admin: the guards
    $t->get_ok('/api/v1/admin/accounts')->status_is(401);
    my $needed = 'needs the one-hour admin token: POST /auth/admin-token with a code from your authenticator app (or a recovery code), then send that token';
    $t->get_ok('/api/v1/admin/accounts' => $H->('read'))->status_is(403)->json_is('/error' => $needed)->json_is('/how' => '/auth/admin-token', 'an admin\'s read token: the step-up\'s token is what it lacks');
    $t->get_ok('/api/v1/admin/accounts' => $H->('write'))->status_is(403)->json_is('/error' => $needed, 'an admin\'s write token is not enough');
    $t->get_ok('/api/v1/admin/accounts' => $H->('bobadmin'))->status_is(403)->json_is('/error' => 'needs the admin role', 'an admin token of a plain account');
    $t->post_ok('/api/v1/admin/requests' => $H->('bob') => json => { kind => 'fleet.upgrade' })->status_is(403)->json_is('/error' => 'needs the admin role');
    my $A = $H->('admin');
    # ---- accounts: search and lists
    $t->get_ok('/api/v1/admin/accounts' => $A)->status_is(200)->json_is('/total' => 3)->json_is('/items/0/email' => 'ann@example.com')->json_is('/items/0/roles' => ['admin', 'user'])->json_is('/items/0/created_at' => '2026-12-01T09:00:00Z')
      ->json_is('/items/2/status_word' => 'suspended')->json_is('/counts' => { active => 2, disabled => 1, archived => 0, deleted => 0 })
      ->json_is('/items/0/second_factor' => { required => Mojo::JSON->false, enrolled => [], grace_ends_at => undef }, 'every row says where the second factor stands (identity 014)');
    $t->get_ok('/api/v1/admin/accounts?q=bo' => $A)->status_is(200)->json_is('/total' => 1)->json_is('/items/0/email' => 'bob@example.com');
    $t->get_ok('/api/v1/admin/accounts?q=zz' => $A)->status_is(200)->json_is('/items' => [])->json_is('/total' => 0);
    $t->get_ok('/api/v1/admin/accounts?archived=1' => $A)->status_is(200)->json_is('/items' => []);
    $t->get_ok('/api/v1/admin/accounts?limit=1' => $A)->status_is(200)->json_is('/total' => 3, 'total is the whole list')->json_hasnt('/items/1', 'one shown');
    # one account, by id or by address
    $t->get_ok('/api/v1/admin/accounts/2' => $A)->status_is(200)->json_is('/email' => 'bob@example.com')->json_is('/roles' => ['user'])->json_is('/status_word' => 'active')->json_is('/has_password' => Mojo::JSON->true)
      ->json_is('/sessions' => 0)->json_is('/last_login' => undef)->json_is('/domain' => 'bob.example.com')->json_is('/addresses' => 0)->json_is('/blocked' => 0)->json_is('/limits/mail/limit_mb' => 1048576)->json_is('/usage' => {})->json_is('/recent' => []);
    $t->get_ok('/api/v1/admin/accounts/Bob@Example.com' => $A)->status_is(200)->json_is('/account_id' => 2, 'by address, any case');
    $t->get_ok('/api/v1/admin/accounts/1' => $A)->status_is(200)->json_is('/addresses' => 5)->json_is('/blocked' => 2)->json_is('/usage/mail/messages' => 12)->json_has('/recent/0/words');
    $t->get_ok('/api/v1/admin/accounts/999' => $A)->status_is(404)->json_is('/error' => 'no such account');
    $t->get_ok('/api/v1/admin/accounts/nobody@example.com' => $A)->status_is(404);
    $t->get_ok('/api/v1/admin/accounts/3' => $A)->status_is(200)->json_is('/status' => 'disabled')->json_is('/disabled_at' => '2026-12-20T18:30:00Z');
    # invite: the link, or the mail
    $t->post_ok('/api/v1/admin/accounts/invite' => $A => json => { email => ' New@Example.com ', name => 'New Person', link => Mojo::JSON->true })->status_is(201)->json_is('/email' => 'new@example.com')->json_is('/display_name' => 'New Person')->json_is('/roles' => ['user'])
      ->json_like('/link' => qr{^https://login\.example\.com/reset/tokinvite\d+x+$})->json_is('/mailed' => Mojo::JSON->false)->json_is('/expires_in_days' => 7);
    is scalar @{ $M->{sent} }, 0, 'nothing mailed'; my $new = $S->find('new@example.com'); ok $new && !$S->{hashes}{ $new->{account_id} }, 'made, without a password';
    is $S->{tokens}{ (grep { /^tokinvite/ } keys %{ $S->{tokens} })[0] }{hours}, 168, 'the invitation lives seven days';
    is $last_event->()->{event}, 'account.invited'; is $last_event->()->{d}{by}, 'ann@example.com', 'who invited';
    $t->post_ok('/api/v1/admin/accounts/invite' => $A => json => { email => 'mailed@example.com', admin => Mojo::JSON->true })->status_is(201)->json_is('/roles' => ['user', 'admin'])->json_is('/link' => undef)->json_is('/mailed' => Mojo::JSON->true);
    is scalar @{ $M->{sent} }, 1, 'mailed'; is $M->{sent}[0]{to}, 'mailed@example.com'; like $M->{sent}[0]{subject}, qr/^Your account at example\.com$/; like $M->{sent}[0]{body}, qr{https://login\.example\.com/reset/tokinvite}; like $M->{sent}[0]{body}, qr/for 7 days/;
    $M->{broken} = 1;
    $t->post_ok('/api/v1/admin/accounts/invite' => $A => json => { email => 'unmailed@example.com' })->status_is(201)->json_is('/mailed' => Mojo::JSON->false)->json_like('/link' => qr{^https://login}, 'the mail failed: the link is answered instead')->json_is('/mail_error' => 'no relay');
    $M->{broken} = 0;
    $t->post_ok('/api/v1/admin/accounts/invite' => $A => json => { email => 'bob@example.com' })->status_is(409)->json_is('/error' => 'bob@example.com exists already');
    $t->post_ok('/api/v1/admin/accounts/invite' => $A => json => { email => 'sales@example.com' })->status_is(409, 'an alias is taken too');
    $t->post_ok('/api/v1/admin/accounts/invite' => $A => json => { email => 'nope' })->status_is(400)->json_is('/error' => "'nope' is not an email address");
    # status: the four buttons
    $t->post_ok('/api/v1/admin/accounts/2/status' => $A => json => { status => 'suspended' })->status_is(200)->json_is('/status' => 'disabled')->json_is('/status_word' => 'suspended')->json_is('/said' => 'bob@example.com is suspended: signed out everywhere; sign-in and mail are refused until unsuspended.');
    is $S->{accounts}{2}{status}, 'disabled';
    $t->get_ok('/api/v1/account' => $H->('bob'))->status_is(401, 'his tokens die with the status');
    $t->post_ok('/api/v1/admin/accounts/2/status' => $A => json => { status => 'active' })->status_is(200)->json_like('/said' => qr/is active again/);
    $t->post_ok('/api/v1/admin/accounts/2/status' => $A => json => { status => 'archived' })->status_is(200)->json_is('/status' => 'archived');
    $t->get_ok('/api/v1/admin/accounts?archived=1' => $A)->json_is('/items/0/email' => 'bob@example.com')->json_is('/total' => 1);
    $t->post_ok('/api/v1/admin/accounts/2/status' => $A => json => { status => 'active' })->status_is(200)->json_like('/said' => qr/is restored: active again, back in the lists/);
    $t->post_ok('/api/v1/admin/accounts/2/status' => $A => json => { status => 'deleted' })->status_is(400)->json_is('/error' => 'status must be active, suspended or archived');
    $t->post_ok('/api/v1/admin/accounts/1/status' => $A => json => { status => 'suspended' })->status_is(400)->json_is('/error' => 'you cannot suspend your own account');
    $t->post_ok('/api/v1/admin/accounts/1/status' => $A => json => { status => 'archived' })->status_is(400)->json_is('/error' => 'you cannot archive your own account');
    # password, or a link
    $S->create_session(session_id => 'b' x 48, account_id => 2, client => 'x');
    $t->post_ok('/api/v1/admin/accounts/2/password' => $A => json => { password => 'short' })->status_is(400)->json_like('/error' => qr/at least 10 characters/);
    $t->post_ok('/api/v1/admin/accounts/2/password' => $A => json => { password => 'a long enough password' })->status_is(200)->json_is('/password_set' => Mojo::JSON->true)->json_like('/said' => qr/^Password set for bob\@example\.com: (?:\d+ sessions? signed out|nothing else was signed in)\.$/)->json_has('/revoked/sessions')->json_has('/revoked/apps');
    ok !$S->{sessions}{'b' x 48}, 'his session ended'; ok Hearth::Identity::Password::verify('a long enough password', $S->{hashes}{2}), 'the hash is the new password';
    $t->post_ok('/api/v1/admin/accounts/2/password' => $A => json => { reset_link => Mojo::JSON->true })->status_is(200)->json_is('/kind' => 'reset')->json_is('/expires_in' => '2 hours')->json_like('/link' => qr{^https://login\.example\.com/reset/tokreset})->json_is('/mailed' => Mojo::JSON->false);
    $t->post_ok("/api/v1/admin/accounts/$new->{account_id}/password" => $A => json => { reset_link => 1, mail => 1 })->status_is(200)->json_is('/kind' => 'invite', 'no password yet: an invitation')->json_is('/expires_in' => '7 days')->json_is('/mailed' => Mojo::JSON->true);
    is $M->{sent}[-1]{to}, 'new@example.com';
    $t->post_ok('/api/v1/admin/accounts/2/password' => $A => json => { reset_link => 1, mail => 1 })->status_is(200)->json_is('/kind' => 'reset'); like $M->{sent}[-1]{subject}, qr/^Reset your password at example\.com$/;
    $t->post_ok('/api/v1/admin/accounts/2/password' => $A => json => {})->status_is(400);
    # roles
    $t->post_ok('/api/v1/admin/accounts/2/roles' => $A => json => { role => 'admin' })->status_is(200)->json_is('/roles' => ['admin', 'user'])
      ->json_is('/second_factor/required' => Mojo::JSON->true, 'the admin role marks the account as needing a second factor')->json_is('/second_factor/enrolled' => [])->json_like('/second_factor/grace_ends_at' => qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'with the grace\'s end');
    $t->get_ok('/api/v1/admin/accounts/2' => $A)->status_is(200)->json_is('/second_factor/required' => Mojo::JSON->true)->json_like('/second_factor/grace_ends_at' => qr/^2027-/, 'show-account says the same');
    $t->get_ok('/api/v1/admin/accounts?q=bo' => $A)->status_is(200)->json_is('/items/0/second_factor/required' => Mojo::JSON->true, 'and so does the list row');
    $t->post_ok('/api/v1/admin/accounts/2/roles' => $A => json => { role => 'king' })->status_is(400)->json_is('/error' => "unknown role 'king'");
    $t->delete_ok('/api/v1/admin/accounts/2/roles/admin' => $A)->status_is(200)->json_is('/roles' => ['user']);
    $t->delete_ok('/api/v1/admin/accounts/1/roles/admin' => $A)->status_is(400)->json_is('/error' => 'you cannot take the admin role from your own account');
    $t->delete_ok('/api/v1/admin/accounts/2/roles/king' => $A)->status_is(400);
    # limits
    $t->put_ok('/api/v1/admin/accounts/2/limits' => $A => json => { mail => '2G' })->status_is(200)->json_is('/set' => { mail => 2048 })->json_is('/limits/mail' => { limit_mb => 2048, own_limit => Mojo::JSON->true, over => Mojo::JSON->false });
    is $Q->{f}{mail}{quotas}{2}, 2048; is $last_event->()->{event}, 'limit.set'; is $last_event->()->{account_id}, 2, 'audited on the account'; is $last_event->()->{d}{by}, 'ann@example.com';
    $t->put_ok('/api/v1/admin/accounts/2/limits' => $A => json => { mail => 'default' })->status_is(200)->json_is('/set' => { mail => 'default' })->json_is('/limits/mail/own_limit' => Mojo::JSON->false);
    $t->put_ok('/api/v1/admin/accounts/2/limits' => $A => json => { mail => 0 })->status_is(200)->json_is('/set' => { mail => 0 })->json_is('/limits/mail/limit_mb' => 0, 'unlimited');
    $t->put_ok('/api/v1/admin/accounts/2/limits' => $A => json => { drive => '1G' })->status_is(400)->json_is('/error' => "the drive feature's tables are not in this realm's database: nothing to set");
    $t->put_ok('/api/v1/admin/accounts/2/limits' => $A => json => { mail => 'lots' })->status_is(400)->json_like('/error' => qr/^a limit looks like 500M, 2G or 1T/);
    $t->put_ok('/api/v1/admin/accounts/2/limits' => $A => json => {})->status_is(400)->json_like('/error' => qr/give mail or drive/);
    # delete: the address typed
    $t->delete_ok('/api/v1/admin/accounts/2' => $A => json => { email => 'bob' })->status_is(400)->json_is('/error' => "the body's email must be the account's address, bob\@example.com, to confirm the deletion");
    $t->delete_ok('/api/v1/admin/accounts/2' => $A => json => {})->status_is(400);
    ok $S->{accounts}{2}, 'nothing happened';
    $t->delete_ok('/api/v1/admin/accounts/1' => $A => json => { email => 'ann@example.com' })->status_is(400)->json_is('/error' => 'you cannot delete your own account');
    $t->delete_ok('/api/v1/admin/accounts/2' => $A => json => { email => ' BOB@example.com ' })->status_is(200)->json_is('/deleted' => 'bob@example.com')->json_is('/account_id' => 2)->json_is('/queued' => ['mail'], 'no overview: the quota tables say which store features')->json_is('/failed' => [])
      ->json_is('/said' => 'bob@example.com is deleted: the account, its addresses, roles and sessions are gone now. The mailbox is removed by the nodes within a minute: see Requests.');
    ok !$S->{accounts}{2}, 'purged'; my ($purge) = $RQ->list(kind => 'mail.purge-account'); is_deeply $purge->{args}, { email => 'bob@example.com', account_id => 2 }; is $purge->{asked_by}, 'ann@example.com';
    $t->get_ok('/api/v1/admin/accounts/2' => $A)->status_is(404, 'gone');
    $t->get_ok('/api/v1/account' => $H->('bob'))->status_is(401, 'his token too');

    $RQ->{facts} = [ map { { %$_ } } $rq->facts ];     # the facts the unit half fed its store, for the API's
    # ---- the fleet: nothing yet, then an overview and facts
    $t->get_ok('/api/v1/admin/fleet' => $A)->status_is(404)->json_like('/error' => qr/^no fleet overview yet/);
    $t->get_ok('/api/v1/admin/fleet/nodes/node-a' => $A)->status_is(404); $t->get_ok('/api/v1/admin/fleet/problems' => $A)->status_is(404);
    $t->get_ok('/api/v1/admin/fleet/features' => $A)->status_is(200)->json_is('/total' => 4, 'no overview: the features the facts know');
    $t->get_ok('/api/v1/admin/fleet/certificates' => $A)->status_is(200)->json_is('/total' => 1)->json_is('/items/0/name' => 'suite')->json_is('/items/0/node' => 'node-a')->json_has('/nodes/1/certificates/0/days_left');
    Hearth::Fleet::Overview::write($ov, $ENV{HEARTH_FLEET_OVERVIEW});
    $t->get_ok('/api/v1/admin/fleet' => $A)->status_is(200)->json_is('/features' => [qw(certificates backup mail fleet drive login)])->json_is('/nodes/0/hostname' => 'node-a')->json_is('/nodes/1/features/mail/state' => 'down')->json_is('/summary/nodes' => 2)->json_is('/stale' => Mojo::JSON->false)->json_has('/age_seconds');
    $t->get_ok('/api/v1/admin/fleet/nodes/node-b' => $A)->status_is(200)->json_is('/hostname' => 'node-b')->json_is('/counts/down' => 1)->json_is('/problem_lines' => ['node-b: mail: DOWN -- dovecot.service inactive; dovecot.service is not running']);
    $t->get_ok('/api/v1/admin/fleet/nodes/198.51.100.1' => $A)->status_is(200)->json_is('/hostname' => 'node-a', 'by address')->json_is('/problem_lines' => []);
    $t->get_ok('/api/v1/admin/fleet/nodes/nope' => $A)->status_is(404)->json_is('/error' => 'no such node in the overview');
    $t->get_ok('/api/v1/admin/fleet/problems' => $A)->status_is(200)->json_is('/total' => 1)->json_like('/items/0' => qr/^node-b: mail: DOWN/)->json_is('/vips' => [])->json_is('/summary/problems' => 1);
    $t->get_ok('/api/v1/admin/fleet/features' => $A)->status_is(200)->json_is('/total' => 6)->json_is('/items/2/name' => 'mail')->json_is('/items/2/down' => 1)->json_is('/items/2/headline' => 'queue: 2 messages, 40 mailboxes')->json_is('/items/0/headline' => 'soonest expiry: mail.example.com in 5 days');
    $t->get_ok('/api/v1/admin/fleet/backups' => $A)->status_is(200)->json_is('/total' => 2)->json_is('/items/0/node' => 'node-a')->json_is('/items/0/archives' => 12)->json_is('/items/1/last' => undef);
    $t->get_ok('/api/v1/admin/fleet/mail' => $A)->status_is(200)->json_is('/total' => 1)->json_is('/items/0/queue' => 2)->json_is('/items/0/dkim/0/selector' => 'h2026a')->json_is('/items/0/vip_holder' => Mojo::JSON->true);
    $t->get_ok('/api/v1/admin/fleet/upgrades' => $A)->status_is(200)->json_is('/total' => 2)->json_is('/candidate' => '0.89.0')->json_is('/behind' => [], 'everyone on it by now')->json_is('/masters' => ['node-a'])->json_is('/items/0/address' => '198.51.100.1');
    $RQ->set_facts(feature => 'node', node => 'node-a', facts => { hearthd => '0.88.5', candidate => '0.89.0', hostname => 'node-a', uptime => 400000 });
    $t->get_ok('/api/v1/admin/fleet/upgrades' => $A)->json_is('/behind' => ['node-a']);

    # ---- the requests: the queue, every kind a button queues, the purges, cancel
    $t->get_ok('/api/v1/admin/requests' => $A)->status_is(200)->json_is('/items/0/kind' => 'mail.purge-account')->json_is('/items/0/words' => 'remove the mailbox of bob@example.com')->json_like('/items/0/asked_at' => qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/)->json_is('/items/0/state' => 'queued')->json_hasnt('/items/0/args_text');
    my $n_before = $t->tx->res->json->{total}; is $t->tx->res->json->{in_flight}, $n_before, 'all queued';
    $t->get_ok('/api/v1/admin/requests?state=bogus' => $A)->status_is(400)->json_like('/error' => qr/^state is one of/);
    $t->get_ok('/api/v1/admin/requests?state=done' => $A)->status_is(200)->json_is('/items' => [])->json_is('/total' => 0);
    $t->post_ok('/api/v1/admin/requests' => $A => json => { kind => 'backup.run', node => 'node-a' })->status_is(201)->json_is('/kind' => 'backup.run')->json_is('/target' => 'node-a')->json_is('/args' => {})->json_is('/words' => 'back up node-a now')->json_is('/state' => 'queued')->json_has('/request_id');
    my $rid = $t->tx->res->json->{request_id}; is $RQ->get($rid)->{asked_by}, 'ann@example.com', 'asked by the admin'; is $last_event->()->{event}, 'request.added'; is $last_event->()->{d}{kind}, 'backup.run';
    $t->post_ok('/api/v1/admin/requests' => $A => json => { kind => 'backup.run' })->status_is(400)->json_is('/error' => 'which node? give node');
    $t->post_ok('/api/v1/admin/requests' => $A => json => { kind => 'certificates.renew', bundle => 'suite', force => Mojo::JSON->true, evil => 1 })->status_is(201)->json_is('/args' => { bundle => 'suite', force => Mojo::JSON->true })->json_is('/words' => 'renew the certificate bundle suite (forced)')->json_is('/target' => undef);
    $t->post_ok('/api/v1/admin/requests' => $A => json => { kind => 'certificates.renew', bundle => 'no good' })->status_is(400)->json_is('/error' => "'no good' is not a bundle");
    $t->post_ok('/api/v1/admin/requests' => $A => json => { kind => 'fleet.upgrade' })->status_is(201)->json_is('/words' => 'upgrade the fleet');
    $t->post_ok('/api/v1/admin/requests' => $A => json => { kind => 'reboot.everything' })->status_is(400)->json_is('/error' => "unknown request kind 'reboot.everything'");
    $t->post_ok('/api/v1/admin/requests' => $A => json => {})->status_is(400)->json_like('/error' => qr/^unknown request kind ''/);
    $t->post_ok('/api/v1/admin/requests' => $A => json => { kind => 'mail.purge-account', account => 'ann@example.com' })->status_is(400)->json_is('/error' => 'ann@example.com is still an account: delete it instead (delete-account queues the purges itself)');
    $t->post_ok('/api/v1/admin/requests' => $A => json => { kind => 'mail.purge-account' })->status_is(400)->json_is('/error' => "mail.purge-account wants account: the deleted account's address");
    $t->post_ok('/api/v1/admin/requests' => $A => json => { kind => 'drive.purge-account', account => 'Gone@Example.com', account_id => 77 })->status_is(201)->json_is('/args' => { email => 'gone@example.com', account_id => 77 })->json_is('/words' => 'remove the drive folder of gone@example.com');
    $t->post_ok('/api/v1/admin/requests' => $A => json => { kind => 'calendar.purge-account', account => 'gone@example.com', account_id => 'x' })->status_is(400)->json_is('/error' => 'account_id is a number');
    $t->post_ok('/api/v1/admin/requests' => $A => json => { kind => 'calendar.purge-account', account => 'gone@example.com' })->status_is(201)->json_is('/args' => { email => 'gone@example.com' }, 'the id may be unknown');
    $t->post_ok('/api/v1/admin/requests' => $A => json => { kind => 'webmail.purge-account', account => 'gone@example.com', account_id => 77 })->status_is(201)->json_is('/args' => { email => 'gone@example.com', account_id => 77 }, 'the webmail\'s purge by hand too');
    $t->get_ok('/api/v1/admin/requests?kind=backup.run' => $A)->status_is(200)->json_is('/total' => 1)->json_is('/items/0/request_id' => $rid);
    $t->post_ok("/api/v1/admin/requests/$rid/cancel" => $A)->status_is(200)->json_is('/request_id' => $rid)->json_is('/state' => 'cancelled'); is $RQ->get($rid)->{state}, 'cancelled'; is $last_event->()->{event}, 'request.cancelled';
    $t->post_ok("/api/v1/admin/requests/$rid/cancel" => $A)->status_is(409)->json_is('/error' => "request $rid is cancelled, not queued: nothing to cancel");
    $t->post_ok('/api/v1/admin/requests/999/cancel' => $A)->status_is(404)->json_is('/error' => 'no such request');
    $t->post_ok('/api/v1/admin/requests/x/cancel' => $A)->status_is(400);
    $t->get_ok("/api/v1/admin/requests?state=cancelled" => $A)->json_is('/total' => 1)->json_like('/items/0/ended_at' => qr/^\d{4}/);
    # without the queue: 503 with the page's sentence, the fleet reads still answer
    $RQ->{tables} = 0; { no warnings 'redefine'; local *FakeRequests::table_ok = sub ($self) { $self->{tables} // 1 }; delete $app->{stores}{requests}; $app->store_for('requests', 'Hearth::Fleet::Requests', $RQ);
        $t->get_ok('/api/v1/admin/requests' => $A)->status_is(503)->json_like('/error' => qr/^the request queue is not set up on this realm yet/);
        $t->post_ok('/api/v1/admin/requests' => $A => json => { kind => 'fleet.upgrade' })->status_is(503);
        $t->post_ok("/api/v1/admin/requests/$rid/cancel" => $A)->status_is(503);
        $t->get_ok('/api/v1/admin/fleet/certificates' => $A)->status_is(200)->json_is('/items' => [])->json_is('/total' => 0, 'no facts without the table');
        $t->get_ok('/api/v1/admin/fleet/features' => $A)->status_is(200)->json_is('/total' => 6, 'the overview alone');
        my $carl = $S->create(email => 'carl@example.com', roles => ['user']);
        $t->delete_ok("/api/v1/admin/accounts/$carl" => $A => json => { email => 'carl@example.com' })->status_is(200)->json_is('/queued' => [])->json_like('/said' => qr/The mailbox and drive folder stay on the nodes \(the request queue is not set up on this realm yet\): run sudo hearth account deprovision carl\@example\.com --purge there\.$/, 'the overview names the store features (mail, drive); without the queue they stay');
    }
    $RQ->{tables} = 1;

    # ---- an app with the identity store alone (no block links, quotas, requests or fleet store can be made: no database here):
    # the lists come from the alias rows, the switch and the fleet answer 404, the requests 503 -- never a 500
    {
        my $t2 = Test::Mojo->new('Hearth::API::App'); my $app2 = $t2->app;
        $app2->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {} } });
        my $S2 = FakeStore->new; $S2->{api_tokens} = { $tok{admin} => { account_id => 1, kind => 'admin', scope => 'admin', name => undef, session_id => 's1' } }; $app2->identity($S2);
        $S2->add_alias(1, 'sales@example.com');
        $t2->get_ok('/api/v1/account' => $A)->status_is(200)->json_is('/limits' => {})->json_is('/usage' => {});
        $t2->get_ok('/api/v1/addresses' => $A)->status_is(200)->json_is('/total' => 1)->json_is('/items/0/address' => 'sales@example.com');
        $t2->get_ok('/api/v1/blocks' => $A)->status_is(200)->json_is('/total' => 0);
        $t2->get_ok('/api/v1/settings/block-link' => $A)->status_is(404)->json_is('/error' => 'the block link is not set up in this realm');
        $t2->put_ok('/api/v1/settings/block-link' => $A => json => { enabled => 0 })->status_is(404);
        $t2->get_ok('/api/v1/admin/accounts/1' => $A)->status_is(200)->json_is('/addresses' => 1)->json_is('/limits' => {});
        $t2->put_ok('/api/v1/admin/accounts/1/limits' => $A => json => { mail => '2G' })->status_is(400)->json_like('/error' => qr/tables are not in this realm's database/);
        unlink $ENV{HEARTH_FLEET_OVERVIEW};
        $t2->get_ok('/api/v1/admin/fleet' => $A)->status_is(404)->json_like('/error' => qr/^no fleet overview yet/);
        $t2->get_ok('/api/v1/admin/fleet/features' => $A)->status_is(200)->json_is('/items' => []);
        $t2->get_ok('/api/v1/admin/fleet/upgrades' => $A)->status_is(200)->json_is('/candidate' => undef);
        $t2->get_ok('/api/v1/admin/requests' => $A)->status_is(503);
        my $x = $S2->create(email => 'x@example.com', roles => ['user']);
        $t2->delete_ok("/api/v1/admin/accounts/$x" => $A => json => { email => 'x@example.com' })->status_is(200)->json_is('/queued' => [])->json_like('/said' => qr/stay on the nodes/);
        Hearth::Fleet::Overview::write($ov, $ENV{HEARTH_FLEET_OVERVIEW});
    }

    # ---- the activity, everyone's or one address's
    $t->get_ok('/api/v1/admin/activity' => $A)->status_is(200)->json_has('/items/0/words')->json_is('/items/0/event' => 'account.purged')->json_like('/total' => qr/^\d+$/);
    my $all = $t->tx->res->json->{total};
    $t->get_ok('/api/v1/admin/activity?q=new@example.com' => $A)->status_is(200)->json_is('/items/0/who' => 'new@example.com'); ok $t->tx->res->json->{total} < $all, 'one address: fewer';
    ok !(grep { $_->{who} ne 'new@example.com' } @{ $t->tx->res->json->{items} }), 'all hers';
    $t->get_ok('/api/v1/admin/activity?limit=3' => $A)->status_is(200)->json_has('/items/2')->json_hasnt('/items/3'); my $nx = $t->tx->res->json->{next}; ok $nx, 'a cursor';
    $t->get_ok("/api/v1/admin/activity?limit=3&before=$nx" => $A)->status_is(200); ok $t->tx->res->json->{items}[0]{id} < $nx;
    $t->get_ok('/api/v1/admin/activity' => $H->('write'))->status_is(403);
}

done_testing;
